//! Fast-lane event handlers that react to `ActionableEvent::Chain` events
//! without waiting for the next full pipeline tick.

use std::time::Instant;

use hopr_api::{
    chain::{
        ChainReadAccountOperations, ChainReadChannelOperations, ChainReadSafeOperations, ChainValues,
        ChainWriteChannelOperations,
    },
    node::{ActionableEventSource, HasChainApi, HasGraphView, HasNetworkView, PacketTransport},
    types::{
        internal::prelude::{ChannelDirection, ChannelEntry, ChannelStatus},
        primitive::prelude::{Address, HoprBalance},
    },
};

use super::{
    ChannelLifecycleStrategyInner, ChannelObservation,
    pipeline::{proactive_fund_needed, projected_in_flight_drain, topup_with_drain},
};

impl<N> ChannelLifecycleStrategyInner<N>
where
    N: HasChainApi + HasNetworkView + HasGraphView + ActionableEventSource + PacketTransport + Send + Sync + 'static,
    N::ChainApi: ChainReadChannelOperations
        + ChainReadSafeOperations
        + ChainReadAccountOperations
        + ChainValues
        + ChainWriteChannelOperations
        + Clone
        + Send
        + Sync
        + 'static,
{
    /// Funds the channel immediately if its balance dropped below the threshold,
    /// or is projected to fall below it before a funding transaction confirms.
    pub(super) async fn on_balance_decreased(&self, ch: ChannelEntry, me: Address) {
        if ch.direction(&me) != Some(ChannelDirection::Outgoing) {
            return;
        }
        if ch.status != ChannelStatus::Open {
            return;
        }
        if self.fund_in_flight.is_held(ch.get_id()) {
            return;
        }
        if self.is_outside_allowlist(&ch.destination) {
            return;
        }

        // Read the pipeline tick's drain anchor. Balance-decrease events do not
        // move it: the anchor must span at least the transaction time, so only a
        // tick (or a top-up) re-anchors the window.
        let prev_obs = self.last_observed.get(ch.get_id()).map(|v| v.value().clone());

        // Reuse the economics, transaction time and ticket price resolved by the
        // most-recent pipeline tick rather than issuing fresh chain RPC calls on
        // every balance-decrease event. The block bounds the lock guard's
        // lifetime so the mutex is released before any async work; `tick` is a
        // plain copy of the inner value.
        let tick = { *self.last_tick_funding.lock() };
        let Some(tick) = tick else {
            tracing::debug!(%ch, "channel-lifecycle: event-driven funding skipped: no tick-resolved economics yet");
            return;
        };

        // Same look-ahead as the tick's fund pass: the channel is funded when its
        // balance minus what it will spend before this transaction confirms falls
        // below the threshold, even if the current balance is still above it.
        let projected_drain = projected_in_flight_drain(
            &self.cfg.proactive_funding,
            &ch,
            prev_obs.as_ref(),
            tick.est_tx_secs,
            tick.min_ticket_price_wei,
        );

        if proactive_fund_needed(ch.balance, projected_drain, tick.funding.lower_balance_threshold) {
            let topup = topup_with_drain(&tick.funding, projected_drain);
            // Bounded by `concurrency.chain_read_timeout`: this runs on the same
            // task as the event loop, so an unbounded read here would stop the
            // strategy from draining events at all.
            match self.safe_balance_budget(self.read_deadline()).await {
                Some(budget) if !tick.funding.topup_balance.is_zero() => {
                    // Fund the full top-up when the safe can afford it; otherwise
                    // the largest whole number of winning-ticket face values it
                    // can supply, capped at that top-up. This keeps the old
                    // event-path gate: the safe must still cover the configured
                    // top-up, so a shortfall in the drain extra alone does not
                    // leave the channel unfunded.
                    let amount = if budget.spendable >= topup {
                        topup
                    } else if tick.funding.face_value.is_zero() {
                        HoprBalance::zero()
                    } else {
                        let remainder = budget.spendable.amount() % tick.funding.face_value.amount();
                        budget.spendable - HoprBalance::from(remainder)
                    };

                    if amount < tick.funding.topup_balance {
                        tracing::debug!(
                            %ch,
                            %amount,
                            %topup,
                            spendable = %budget.spendable,
                            "channel-lifecycle: event-driven funding skipped: safe too low"
                        );
                    } else {
                        if amount < topup {
                            tracing::debug!(
                                %ch,
                                %amount,
                                %topup,
                                spendable = %budget.spendable,
                                "channel-lifecycle: event-driven partial top-up: safe cannot cover the drain extra"
                            );
                        }
                        self.try_fund_channel(&ch, amount);
                    }
                }
                Some(budget) => {
                    tracing::debug!(
                        %ch,
                        spendable = %budget.spendable,
                        "channel-lifecycle: event-driven funding skipped: resolved top-up is zero"
                    );
                }
                None => {
                    tracing::debug!(%ch, "channel-lifecycle: event-driven funding skipped: safe balance unknown");
                }
            }
        }
    }

    pub(super) fn on_balance_increased(&self, ch: ChannelEntry) {
        self.fund_in_flight.release(ch.get_id());
        // A top-up restarts the drain window: re-anchor the tick-owned observation
        // fully, so the next projection measures the drain from the new balance.
        self.last_observed
            .entry(*ch.get_id())
            .and_modify(|obs| {
                obs.balance = ch.balance;
                obs.ticket_index = ch.ticket_index;
                obs.at = Instant::now();
            })
            .or_insert_with(|| ChannelObservation {
                balance: ch.balance,
                ticket_index: ch.ticket_index,
                at: Instant::now(),
                // This handler only fires for a balance increase on an open channel.
                closed: false,
            });
        tracing::info!(%ch, "channel-lifecycle: channel balance increased");
    }

    pub(super) fn on_channel_opened(&self, ch: ChannelEntry) {
        self.open_in_flight.release(&ch.destination);
        tracing::info!(%ch, "channel-lifecycle: channel opened");
    }

    pub(super) fn on_channel_closure_initiated(&self, ch: ChannelEntry) {
        self.close_in_flight.release(ch.get_id());
        tracing::info!(%ch, "channel-lifecycle: channel closure initiated");
    }

    /// Starts (or restarts) the reopen cooldown for `dest`, so its peer is not
    /// immediately re-opened after a channel to it closes. Single definition of the
    /// cooldown window, shared by the `Closed` event path and the snapshot pass's
    /// reconciliation of closures whose event was lost.
    pub(super) fn start_reopen_cooldown(&self, dest: Address) {
        self.cooldown
            .insert(dest, Instant::now() + self.cfg.population.peer_reopen_cooldown);
    }

    /// Whether the operator retired channels to `dest` by leaving it off the allowlist:
    /// they are closed and never topped up.
    pub(super) fn is_outside_allowlist(&self, dest: &Address) -> bool {
        self.cfg
            .eligibility
            .allowlist
            .as_ref()
            .is_some_and(|l| !l.contains(dest))
    }

    /// Whether `dest` is still within an active reopen cooldown window.
    pub(super) fn is_on_cooldown(&self, dest: &Address) -> bool {
        self.cooldown.get(dest).is_some_and(|until| Instant::now() < *until)
    }

    /// Starts the peer cooldown so the channel is not immediately re-opened.
    pub(super) fn on_channel_closed(&self, ch: ChannelEntry) {
        self.finalize_in_flight.release(ch.get_id());
        self.last_observed.remove(ch.get_id());
        self.peer_ticket_activity.remove(&ch.destination);
        self.start_reopen_cooldown(ch.destination);
        tracing::info!(%ch, "channel-lifecycle: channel closed");
    }

    /// Records ticket activity for the selector and refundability checks.
    ///
    /// The drain-rate ticket signal is measured by the pipeline tick from the
    /// channel's `ticket_index`, not from this counter, so a redemption is not
    /// counted twice.
    pub(super) fn on_ticket_redeemed(&self, ch: ChannelEntry) {
        self.peer_ticket_activity
            .entry(ch.destination)
            .and_modify(|v| *v += 1)
            .or_insert(1);
    }
}
