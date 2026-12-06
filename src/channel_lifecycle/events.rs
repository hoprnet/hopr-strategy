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
        primitive::prelude::Address,
    },
};

use super::{ChannelLifecycleStrategyInner, ChannelObservation};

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
    /// Funds the channel immediately if balance dropped below threshold.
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

        self.last_observed
            .entry(*ch.get_id())
            .and_modify(|obs| {
                obs.balance = ch.balance;
                obs.at = Instant::now();
            })
            .or_insert_with(|| ChannelObservation {
                balance: ch.balance,
                ticket_index: ch.ticket_index,
                at: Instant::now(),
                // This handler only fires for a balance decrease on an open channel.
                closed: false,
            });

        // Reuse the economics resolved by the most-recent pipeline tick rather
        // than issuing fresh chain RPC calls on every balance-decrease event.
        // The block bounds the lock guard's lifetime so the mutex is released
        // before any async work; `funding` is a plain copy of the inner value.
        let resolved = { *self.last_resolved_funding.lock() };
        let Some(funding) = resolved else {
            tracing::debug!(%ch, "channel-lifecycle: event-driven funding skipped: no tick-resolved economics yet");
            return;
        };

        if ch.balance < funding.lower_balance_threshold {
            // Bounded by `concurrency.chain_read_timeout`: this runs on the same
            // task as the event loop, so an unbounded read here would stop the
            // strategy from draining events at all.
            match self.safe_balance_budget(self.read_deadline()).await {
                Some(budget) if !funding.topup_balance.is_zero() && budget.spendable >= funding.topup_balance => {
                    self.try_fund_channel(&ch, funding.topup_balance);
                }
                Some(budget) => {
                    tracing::debug!(
                        %ch,
                        spendable = %budget.spendable,
                        "channel-lifecycle: event-driven funding skipped: safe too low"
                    );
                }
                None => {
                    tracing::debug!(%ch, "channel-lifecycle: event-driven funding skipped: safe balance unknown");
                }
            }
        }
    }

    pub(super) fn on_balance_increased(&self, ch: ChannelEntry) {
        self.write_stall.progress();
        self.fund_in_flight.release(ch.get_id());
        self.last_observed.entry(*ch.get_id()).and_modify(|obs| {
            obs.balance = ch.balance;
        });
        tracing::info!(%ch, "channel-lifecycle: channel balance increased");
    }

    pub(super) fn on_channel_opened(&self, ch: ChannelEntry) {
        self.write_stall.progress();
        self.open_in_flight.release(&ch.destination);
        tracing::info!(%ch, "channel-lifecycle: channel opened");
    }

    pub(super) fn on_channel_closure_initiated(&self, ch: ChannelEntry) {
        self.write_stall.progress();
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
        self.write_stall.progress();
        self.finalize_in_flight.release(ch.get_id());
        self.last_observed.remove(ch.get_id());
        self.peer_ticket_activity.remove(&ch.destination);
        self.start_reopen_cooldown(ch.destination);
        tracing::info!(%ch, "channel-lifecycle: channel closed");
    }

    /// Records ticket activity for the proactive drain-rate estimate.
    pub(super) fn on_ticket_redeemed(&self, ch: ChannelEntry) {
        self.peer_ticket_activity
            .entry(ch.destination)
            .and_modify(|v| *v += 1)
            .or_insert(1);
        self.last_observed.entry(*ch.get_id()).and_modify(|obs| {
            obs.ticket_index = ch.ticket_index;
        });
    }
}
