//! Five-pass decision pipeline: snapshot → fund → close → finalize → open.
//!
//! Also contains the helper utilities and action dispatchers (`try_*` methods)
//! that the pipeline calls to submit chain transactions.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use futures::StreamExt as _;
use hopr_api::{
    PeerId,
    chain::{
        AccountSelector, ChainReadAccountOperations, ChainReadChannelOperations, ChainReadSafeOperations, ChainValues,
        ChainWriteChannelOperations, ChannelSelector, ChannelStatusDiscriminants, SafeSelector,
    },
    graph::{
        EdgeImmediateProtocolObservable as _, EdgeLinkObservable as _, EdgeObservableRead as _, NetworkGraphView as _,
    },
    network::NetworkView as _,
    node::{ActionableEventSource, HasChainApi, HasGraphView, HasNetworkView, PacketTransport},
    types::{
        crypto::prelude::OffchainPublicKey,
        internal::prelude::{ChannelEntry, ChannelId, ChannelStatus},
        primitive::prelude::{Address, HoprBalance, U256, WxHOPR},
    },
};
use tracing::{Instrument as _, debug, info, warn};

use super::{
    ActionLeases, ChannelLifecycleStrategyInner, ChannelObservation, PeerAddrCache, TickFunding,
    config::{ProactiveFundingConfig, ResolvedFunding, StartupPhase, whole_tickets},
    consolidation::{ConsolidationCandidate, consolidation_closes},
    selector::{
        BucketCell, BucketView, CloseCandidate, ForwardingView, LatencyBucket, OpenCandidate, PeerEdgeInfo,
        SelectorContext, SignalSet, StakeView, SubnetBucket,
    },
};
use crate::strategy::StrategyState;

/// TTL for the cached peer-id → (offchain key, chain address) map.  On-chain
/// account registrations change rarely; refreshing every 5 minutes is more
/// than enough for new entries to be picked up while avoiding a full account
/// stream on every tick.
const PEER_ADDR_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// Outcome of one call to [`ChannelLifecycleStrategyInner::try_open_channel`]. Kept
/// distinct from a plain `Option<HoprBalance>` so the redirect-to-fund path can report
/// "wanted to spend, but the safe can't afford it" back to the caller as data, instead
/// of writing to the shared state directly (see [`StatePublisher`] for why that matters).
#[derive(Debug, PartialEq, Eq)]
enum OpenAttempt {
    /// A tx was dispatched (open or redirected top-up); this much wxHOPR was committed
    /// against the caller's `safe_remaining` budget.
    Spent(HoprBalance),
    /// Nothing needed doing (already at target stake, pending closure) or dispatch was
    /// throttled (lease already held, action budget exhausted).
    Skipped,
    /// The on-chain re-read found the channel needs a top-up, redirecting from a plain
    /// open — but the safe cannot afford that top-up.
    Underfunded,
}

/// Result of [`ChannelLifecycleStrategyInner::safe_balance_budget`]: the safe's two
/// distinct numbers, kept separate so each feeds only the decision it governs.
///
/// `balance` answers "does the safe actually have the stake" — the scarcity question
/// behind `stranded` and the consolidation pass's close-count math. `spendable` (the
/// lesser of `balance` and the wxHOPR allowance to HoprChannels) answers "how much of
/// that can a tx move right now" — the only number safe to pass to `try_fund_channel`
/// or `try_open_channel`. A Safe with ample balance but a too-small allowance must
/// never read as stranded: that would close channels to reclaim stake that was never
/// actually scarce, over a problem an operator fixes by raising the allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SafeBudget {
    pub(super) balance: HoprBalance,
    pub(super) spendable: HoprBalance,
}

/// Publishes one tick's accumulated [`StrategyState`] exactly once, when this guard
/// drops — whichever of `pipeline_inner`'s several exit points fires. A `self.set_state`
/// call site duplicated (or, as happened before, omitted) at each early return is a
/// mistake waiting to happen; a guard that publishes on drop is structural instead of
/// conventional — there is nothing left in `pipeline_inner` for a future early return to
/// forget.
struct StatePublisher<'a, N> {
    strategy: &'a ChannelLifecycleStrategyInner<N>,
    state: StrategyState,
}

impl<'a, N> StatePublisher<'a, N> {
    /// Starts a tick optimistically: `Running` until something says otherwise.
    fn new(strategy: &'a ChannelLifecycleStrategyInner<N>) -> Self {
        Self {
            strategy,
            state: StrategyState::Running,
        }
    }

    /// Raises the tick's state to `next` if `next` is more severe than what's already
    /// recorded, never downgrades. The close pass's own gate (peer address map missing)
    /// is independent of the fund pass's (chain inputs missing) — without taking the
    /// max, whichever pass runs later would silently overwrite the other's finding,
    /// e.g. a genuine `Failed` from the fund pass downgraded to `Degraded` just because
    /// the close pass happened to run afterward.
    fn set(&mut self, next: StrategyState) {
        self.state = self.state.max(next);
    }
}

impl<N> Drop for StatePublisher<'_, N> {
    fn drop(&mut self) {
        self.strategy.set_state(self.state);
    }
}

/// Whether the graph's loopback-based starvation verdict is usable evidence for this peer.
#[derive(Clone, Copy)]
enum LoopbackVerdict {
    /// The peer has a channel, so a loopback can route: a zeroed edge is measured-dead.
    Trusted,
    /// The peer has no channel, so every loopback fails for lack of one: a zeroed edge
    /// falls back to the direct probe stream instead of reading as measured-dead.
    Unroutable,
}

/// wxHOPR held by all open outgoing channels together.
#[cfg(any(test, feature = "telemetry"))]
fn total_channel_balance(open_channels: &[&ChannelEntry]) -> HoprBalance {
    open_channels
        .iter()
        .map(|ch| ch.balance)
        .fold(HoprBalance::zero(), |sum, b| sum + b)
}

/// Number of open channels the fund pass would top up: balance at or below `threshold`,
/// the same comparison it makes.
#[cfg(any(test, feature = "telemetry"))]
fn channels_at_or_below(open_channels: &[&ChannelEntry], threshold: HoprBalance) -> usize {
    open_channels.iter().filter(|ch| ch.balance <= threshold).count()
}

/// wxHOPR base units as an `f64`, the value type every telemetry gauge takes.
#[cfg(any(test, feature = "telemetry"))]
fn base_units(balance: HoprBalance) -> f64 {
    balance.amount().low_u128() as f64
}

/// wxHOPR the channel is projected to spend while a funding transaction
/// submitted now is in flight, in wei as an `f64`.
///
/// The balance-decrease and ticket-index-increase signals both estimate the
/// same spend, so their weighted rates are combined with `max` rather than
/// summed.  The rate is measured over a window that is at least the estimated
/// transaction time: projecting a rate over the transaction time from a shorter
/// observation would extrapolate a short burst into an arbitrarily large drain.
/// [`ProactiveFundingConfig::depletion_lookback`] still caps the window, winning
/// whenever it is shorter than the transaction time.
///
/// Zero when proactive funding is disabled or there is no prior observation:
/// both mean no drain rate is known, and the caller falls back to the plain
/// threshold comparison.
///
/// `prev` is the drain anchor owned by the pipeline tick: the observation
/// captured at the **start of the current tick**, before `last_observed` was
/// refreshed.  Balance-decrease and ticket events do not move it, so the window
/// measures the drain since the last tick (or the last balance increase) rather
/// than since the previous event.
pub(super) fn projected_in_flight_drain(
    cfg: &ProactiveFundingConfig,
    channel: &ChannelEntry,
    prev: Option<&ChannelObservation>,
    est_tx_secs: f64,
    min_ticket_price_wei: f64,
) -> f64 {
    if !cfg.enabled {
        return 0.0;
    }

    let Some(obs) = prev else {
        return 0.0;
    };

    let lookback_secs = cfg.depletion_lookback.as_secs_f64().max(1.0);
    let elapsed = obs.at.elapsed().as_secs_f64().max(0.01);
    // A rate projected over the transaction time must be measured over at least
    // that long: extrapolating a shorter burst across the whole transaction
    // would inflate it. The lookback still wins when it is the shorter bound.
    let window = elapsed.max(est_tx_secs).min(lookback_secs);

    // `obs` is the older snapshot; `channel` is the current on-chain state.
    // A drain decreases the balance, so the delta is `previous - current`.
    let balance_prev = obs.balance.amount().low_u128() as f64;
    let balance_current = channel.balance.amount().low_u128() as f64;
    let balance_delta = (balance_prev - balance_current).max(0.0);
    let balance_drain_rate = (cfg.balance_drain_weight * balance_delta / window).max(0.0);

    let ticket_delta = channel.ticket_index.saturating_sub(obs.ticket_index) as f64;
    let ticket_drain_rate = (cfg.ticket_index_drain_weight * ticket_delta * min_ticket_price_wei / window).max(0.0);

    balance_drain_rate.max(ticket_drain_rate) * est_tx_secs * cfg.safety_margin
}

/// Ceils a finite, non-negative wxHOPR projection to whole wei.
///
/// `NaN` and non-positive values are zero.  `+inf` saturates to `U256::MAX`,
/// and finite values beyond `u128::MAX` saturate to `u128::MAX` in the cast;
/// both are far beyond any channel balance and therefore still read as fully
/// drained.
fn drain_wei(projected: f64) -> U256 {
    if projected.is_nan() || projected <= 0.0 {
        U256::zero()
    } else if projected.is_infinite() {
        U256::MAX
    } else {
        // `as u128` saturates for finite values above u128::MAX.
        U256::from(projected.ceil() as u128)
    }
}

/// Whether `balance` minus `projected_drain` would fall to or below
/// `lower_threshold` before a funding transaction submitted now could confirm.
///
/// Compares in whole wei, so the boundary matches the tick's reactive
/// `balance <= lower_threshold` check instead of drifting on an f64 rounding
/// difference.  The drain is ceiled: a fractional wei of projected spend is
/// still spend.
///
/// A zero projection (proactive funding disabled, or no prior observation)
/// reduces this to the plain `balance <= lower_threshold` comparison.
pub(super) fn proactive_fund_needed(balance: HoprBalance, projected_drain: f64, lower_threshold: HoprBalance) -> bool {
    balance.amount().saturating_sub(drain_wei(projected_drain)) <= lower_threshold.amount()
}

/// The full top-up for a channel: [`ResolvedFunding::topup_balance`] plus the
/// projected in-flight drain, the extra rounded up to whole
/// [`ResolvedFunding::face_value`]s and capped at one configured top-up.
///
/// A channel's stake leaves only in whole winning tickets, so an extra below one
/// face value would buy no ticket.  Rounding up costs at most one extra face
/// value and leaves the channel at its target once the transaction confirms.  A
/// zero or NaN projection leaves the top-up unchanged; `+inf` yields exactly the
/// cap.
///
/// The cap at [`ResolvedFunding::topup_balance`] bounds the damage a noisy
/// projection can do: a redemption burst, or a rate measured from a stale or
/// noisy anchor, could otherwise demand an arbitrarily large extra.  A top-up
/// therefore at most doubles, which still covers any realistic in-flight drain
/// without pouring the safe into one channel.
pub(super) fn topup_with_drain(funding: &ResolvedFunding, projected_drain_wei: f64) -> HoprBalance {
    let face_wei = funding.face_value.amount();
    if projected_drain_wei.is_nan() || projected_drain_wei <= 0.0 || face_wei.is_zero() {
        return funding.topup_balance;
    }
    if projected_drain_wei.is_infinite() {
        return funding.topup_balance + funding.topup_balance;
    }

    let tickets = whole_tickets(projected_drain_wei / face_wei.low_u128() as f64);
    let extra = HoprBalance::from(face_wei.saturating_mul(U256::from(tickets as u128)));
    funding.topup_balance + extra.min(funding.topup_balance)
}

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
    // ─────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────

    /// Returns the safe's [`SafeBudget`], `Some(zero, zero)` if the safe is not
    /// registered, or `None` if the chain could not answer.
    ///
    /// `None` means *unknown*, not zero: only the passes that spend from the safe
    /// (fund, open) are skipped.  Reporting zero would make an unreachable chain
    /// look like an empty safe.
    ///
    /// `spendable` is the lesser of the safe's wxHOPR balance and its wxHOPR
    /// allowance to the HoprChannels contract. A fund/open tx that clears a
    /// balance-only check but exceeds the allowance still reverts on-chain,
    /// so gating spend on both avoids retrying the same doomed transaction every
    /// tick. `balance` is reported unmodified for callers (`stranded`, consolidation)
    /// that reason about actual scarcity rather than what a single tx can move.
    ///
    /// A tighter allowance than balance is logged at `debug!`, not `warn!`: it is
    /// only a problem once it actually falls short of what a pass wants to spend,
    /// and the fund/open passes already warn at that point ("safe cannot afford
    /// ..."). Warning here unconditionally would fire every tick for any node
    /// whose allowance simply trails its ticket-redemption income.
    pub(super) async fn safe_balance_budget(&self, deadline: Instant) -> Option<SafeBudget> {
        let me = *self.node.chain_api().me();
        let chain = self.node.chain_api().clone();

        let safe = self
            .read("safe_info", deadline, chain.safe_info(SafeSelector::NodeAddress(me)))
            .await?;

        let Some(safe) = safe else {
            debug!(%me, "channel-lifecycle: safe not registered");
            return Some(SafeBudget {
                balance: HoprBalance::zero(),
                spendable: HoprBalance::zero(),
            });
        };

        let balance = self.read("safe_balance", deadline, chain.balance(safe.address)).await?;
        let allowance = self
            .read(
                "safe_allowance",
                deadline,
                chain.safe_allowance::<WxHOPR, _>(safe.address),
            )
            .await?;

        if allowance < balance {
            debug!(
                %allowance, %balance, safe = %safe.address,
                "channel-lifecycle: safe wxHOPR allowance to HoprChannels is below its balance; \
                 funding/opening is capped at the allowance until it is raised"
            );
        }

        Some(SafeBudget {
            balance,
            spendable: balance.min(allowance),
        })
    }

    /// Returns the chain's estimated transaction confirmation time, falling
    /// back to the configured default if the chain cannot be asked.
    pub(super) async fn est_tx_time(&self, deadline: Instant) -> Duration {
        self.read(
            "typical_resolution_time",
            deadline,
            self.node.chain_api().typical_resolution_time(),
        )
        .await
        .unwrap_or(self.cfg.proactive_funding.fallback_chain_op_duration)
    }

    /// In-flight chain writes across all four kinds.  Expired slots do not
    /// count: an operation that never reported back must not hold the budget.
    fn total_in_flight(&self) -> usize {
        self.open_in_flight.held_count()
            + self.fund_in_flight.held_count()
            + self.close_in_flight.held_count()
            + self.finalize_in_flight.held_count()
    }

    /// Drops expired action leases, once per tick before any pass reads them.
    fn sweep_action_leases(&self) {
        self.open_in_flight.sweep();
        self.fund_in_flight.sweep();
        self.close_in_flight.sweep();
        self.finalize_in_flight.sweep();
    }

    /// When the reads of the work starting now must be done, per
    /// [`ConcurrencyConfig::chain_read_timeout`].
    pub(super) fn read_deadline(&self) -> Instant {
        Instant::now() + self.cfg.concurrency.chain_read_timeout
    }

    /// Runs a chain read against a shared `deadline`, mapping failure, timeout
    /// and a spent deadline alike to `None`.
    ///
    /// Sharing the deadline costs one budget for a whole hung tick instead of
    /// one per read, which matters because the pipeline shares its task with the
    /// event loop: while a tick runs, no events are drained and no slots
    /// released.  Callers decide how to degrade.
    async fn read<T, E: std::fmt::Display>(
        &self,
        what: &'static str,
        deadline: Instant,
        op: impl Future<Output = Result<T, E>>,
    ) -> Option<T> {
        use futures_time::future::FutureExt as _;

        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            warn!(
                what,
                "channel-lifecycle: chain read skipped: budget for this tick is spent"
            );
            return None;
        }

        match op.timeout(futures_time::time::Duration::from(budget)).await {
            Ok(Ok(value)) => Some(value),
            Ok(Err(e)) => {
                warn!(%e, what, "channel-lifecycle: chain read failed");
                None
            }
            Err(_) => {
                warn!(what, ?budget, "channel-lifecycle: chain read timed out");
                None
            }
        }
    }

    /// Fetches pre-computed graph edge information for `peer_offchain`.
    /// Returns default (zero) values when no edge record exists.
    ///
    /// `verdict` says whether the graph's loopback-based starvation verdict is usable
    /// evidence for this peer. For an unroutable (channel-less) peer, a zeroed combined
    /// score falls back to the direct probe stream's own score instead of reading as
    /// measured-dead.
    fn peer_edge_info(&self, peer_offchain: &OffchainPublicKey, verdict: LoopbackVerdict) -> PeerEdgeInfo {
        let my_key = self.node.graph().identity();
        match self.node.graph().edge(my_key, peer_offchain) {
            Some(e) => {
                let (average_latency, probe_success_rate, ack_rate) = if let Some(qos) = e.immediate_qos() {
                    // An unmeasured rate collapses to `0.0`, which is what the previous
                    // `average_probe_rate() -> f64` returned for the same case.
                    (qos.average_latency(), qos.average_probe_rate(), qos.ack_rate())
                } else {
                    (None, None, None)
                };
                let combined_score = e.score();
                let edge_score = match (combined_score, verdict) {
                    (Some(0.0), LoopbackVerdict::Unroutable) => {
                        // A zero combined score with a non-zero direct score can only come
                        // from the graph's starvation short-circuit: the normal
                        // `(immediate + intermediate) / 2` combination would be > 0.
                        let direct_score = e.immediate_qos().and_then(|qos| qos.score());
                        debug!(
                            peer = %peer_offchain,
                            combined_score = ?combined_score,
                            direct_score = ?direct_score,
                            "channel-lifecycle: loopback starvation on a channel-less peer; \
                             scoring on the direct probe stream"
                        );
                        direct_score
                    }
                    (score, _) => score,
                };
                PeerEdgeInfo {
                    edge_score,
                    last_update: e.last_update(),
                    average_latency,
                    probe_success_rate,
                    ack_rate,
                }
            }
            None => PeerEdgeInfo::default(),
        }
    }

    // ─────────────────────────────────────────────────────────────────────
    // Action dispatchers
    // ─────────────────────────────────────────────────────────────────────

    /// Takes `key`'s slot, charges it against the action budget, and runs
    /// `submit` under it.  Returns `false` if the slot was held or the budget
    /// spent.
    ///
    /// Every chain write goes through here so that taking the slot, honouring
    /// [`ConcurrencyConfig::max_concurrent_actions`] and releasing on *either*
    /// outcome cannot drift apart between the four kinds of action.  A missed
    /// release strands the slot until its lease expires.
    fn spawn_leased<K, Fut>(
        &self,
        leases: &Arc<ActionLeases<K>>,
        key: K,
        submit: impl FnOnce() -> Fut + Send + 'static,
    ) -> bool
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let Some(holder) = leases.acquire(key.clone(), self.cfg.concurrency.action_lease_timeout) else {
            debug!("channel-lifecycle: action lease already held, skipping dispatch");
            return false;
        };
        let in_flight = self.total_in_flight();
        if in_flight > self.cfg.concurrency.max_concurrent_actions {
            debug!(
                in_flight,
                budget = self.cfg.concurrency.max_concurrent_actions,
                "channel-lifecycle: action budget exhausted, skipping dispatch"
            );
            leases.release_owned(&key, holder);
            return false;
        }

        let leases = Arc::clone(leases);
        let action = async move {
            submit().await;
            // Released however it went.  A confirmation resolves only once the
            // state it wrote is readable, so the next pass sees that state
            // rather than repeating the operation.
            leases.release_owned(&key, holder);
        };
        // The transaction outlives the tick, but its lines keep the `tick` of the pass that started it.
        hopr_utils::runtime::prelude::spawn(action.instrument(tracing::Span::current()));

        true
    }

    /// Spawn a funding transaction for `channel`.  Returns `true` if the task
    /// was submitted; `false` if it was already in-flight or the concurrency
    /// cap was reached.
    pub(super) fn try_fund_channel(&self, channel: &ChannelEntry, topup: HoprBalance) -> bool {
        let channel_id = *channel.get_id();
        let channel = *channel;
        let chain = self.node.chain_api().clone();

        self.spawn_leased(&self.fund_in_flight, channel_id, move || async move {
            debug!(%channel, %topup, "channel-lifecycle: funding channel");
            #[cfg(all(feature = "telemetry", not(test)))]
            super::METRIC_CHANNEL_FUNDS.increment();

            match chain.fund_channel(&channel_id, topup).await {
                Ok(confirmation) => {
                    let _ = confirmation
                        .await
                        .inspect(|_| {
                            info!(
                                %channel_id,
                                destination = %channel.destination,
                                %topup,
                                "channel-lifecycle: channel funded"
                            )
                        })
                        .inspect_err(|e| warn!(%channel_id, %e, "channel-lifecycle: funding tx failed"));
                }
                Err(e) => warn!(%channel_id, %e, "channel-lifecycle: failed to submit funding tx"),
            }
        })
    }

    /// Spawn a closure transaction for `channel`.  Returns `true` if submitted.
    ///
    /// This is the first of the two steps that retire a channel: it moves an
    /// `Open` channel to `PendingToClose` and starts its notice period.
    fn try_close_channel(&self, channel: &ChannelEntry) -> bool {
        let channel_id = *channel.get_id();
        let channel = *channel;
        let chain = self.node.chain_api().clone();

        self.spawn_leased(&self.close_in_flight, channel_id, move || async move {
            debug!(%channel, "channel-lifecycle: closing channel");
            #[cfg(all(feature = "telemetry", not(test)))]
            super::METRIC_CHANNEL_CLOSES.increment();

            match chain.close_channel(&channel_id).await {
                Ok(confirmation) => {
                    let _ = confirmation
                        .await
                        .inspect(|_| {
                            info!(
                                %channel_id,
                                destination = %channel.destination,
                                balance = %channel.balance,
                                "channel-lifecycle: channel closure started"
                            )
                        })
                        .inspect_err(|e| warn!(%channel_id, %e, "channel-lifecycle: close tx failed"));
                }
                Err(e) => warn!(%channel_id, %e, "channel-lifecycle: failed to submit close tx"),
            }
        })
    }

    /// Spawn a finalization transaction for a `PendingToClose` channel.
    /// Returns `true` if submitted.
    ///
    /// The second closure step: once the notice period has elapsed, this moves
    /// the channel to `Closed` and releases its stake.
    fn try_finalize_channel(&self, channel: &ChannelEntry) -> bool {
        let channel_id = *channel.get_id();
        let channel = *channel;
        let chain = self.node.chain_api().clone();

        self.spawn_leased(&self.finalize_in_flight, channel_id, move || async move {
            debug!(%channel, "channel-lifecycle: finalizing closure");
            #[cfg(all(feature = "telemetry", not(test)))]
            super::METRIC_CHANNEL_FINALIZES.increment();

            match chain.close_channel(&channel_id).await {
                Ok(confirmation) => {
                    let _ = confirmation
                        .await
                        .inspect(|_| {
                            info!(
                                %channel_id,
                                destination = %channel.destination,
                                balance = %channel.balance,
                                "channel-lifecycle: channel closed"
                            )
                        })
                        .inspect_err(|e| warn!(%channel_id, %e, "channel-lifecycle: finalize tx failed"));
                }
                Err(e) => warn!(%channel_id, %e, "channel-lifecycle: failed to submit finalize tx"),
            }
        })
    }

    /// Spawn an open transaction for a new channel to `dest`. Returns an
    /// [`OpenAttempt`] describing what happened — including, distinctly from "nothing to
    /// do", the case where the redirect below wanted to spend but couldn't afford to.
    ///
    /// `tick_funding` carries the wxHOPR amounts already resolved from the
    /// capacity config for this tick, plus the transaction time and ticket price
    /// the drain projection needs.  `amount` is `funding.initial_balance` (passed
    /// by the caller so this helper stays generic).  `safe_remaining` is the
    /// caller's current budget: the on-chain re-read below can redirect a plain
    /// open into a top-up, whose cost (`topup_with_drain`'s, not the bare
    /// `funding.topup_balance`) may differ from `amount` — gating on `amount`
    /// alone before calling this function is not enough to guarantee the
    /// *actual* dispatch is affordable.
    ///
    /// `prev_observations` is this tick's pre-refresh observation snapshot, so
    /// the redirect sizes its top-up exactly like the fund pass and the event
    /// path.
    ///
    /// Re-reads the channel before taking a slot so the strategy converges
    /// within this tick rather than the next.  `channel_by_parties` is served by
    /// the in-process cache, so this is a fast lookup in the common case.
    fn try_open_channel(
        &self,
        dest: Address,
        amount: HoprBalance,
        tick_funding: &TickFunding,
        safe_remaining: HoprBalance,
        prev_observations: &HashMap<ChannelId, ChannelObservation>,
    ) -> OpenAttempt {
        let funding = &tick_funding.funding;
        // The snapshot `all_channels` in `pipeline_inner` can be stale (race
        // between chain events and the snapshot pass), so re-read before
        // spending a tx slot.
        let chain = self.node.chain_api();
        match chain.channel_by_parties(chain.me(), &dest) {
            Ok(Some(existing)) => match existing.status {
                ChannelStatus::Open => {
                    if existing.balance >= funding.lower_balance_threshold {
                        debug!(%dest, balance = %existing.balance, "channel-lifecycle: already open at desired stake, skipping");
                        return OpenAttempt::Skipped;
                    }
                    if funding.topup_balance.is_zero() {
                        debug!(
                            %dest,
                            "channel-lifecycle: already open below threshold, but the resolved top-up is zero"
                        );
                        return OpenAttempt::Skipped;
                    }
                    let projected_drain = projected_in_flight_drain(
                        &self.cfg.proactive_funding,
                        &existing,
                        prev_observations.get(existing.get_id()),
                        tick_funding.est_tx_secs,
                        tick_funding.min_ticket_price_wei,
                    );
                    let topup = topup_with_drain(funding, projected_drain);
                    // Same partial-funding rule as the fund pass and the event
                    // path: fund the full top-up when the budget covers it,
                    // otherwise the largest whole number of face values it can
                    // supply, capped at that top-up. The redirect still needs to
                    // cover the configured top-up to be worth a transaction, so
                    // a shortfall in the drain extra alone does not skip it.
                    let affordable = if safe_remaining >= topup {
                        topup
                    } else if funding.face_value.is_zero() {
                        HoprBalance::zero()
                    } else {
                        let remainder = safe_remaining.amount() % funding.face_value.amount();
                        safe_remaining - HoprBalance::from(remainder)
                    };
                    if affordable < funding.topup_balance {
                        warn!(
                            %dest, %safe_remaining, %topup, %affordable,
                            "channel-lifecycle: open pass redirected to fund, but safe cannot afford the top-up"
                        );
                        return OpenAttempt::Underfunded;
                    }
                    if affordable < topup {
                        // Only the drain extra is short. That extra is best-effort
                        // and left out of `required_safe_balance`, so the redirect
                        // funds the whole face values it can without reporting the
                        // pass as degraded.
                        debug!(
                            %dest,
                            balance = %existing.balance,
                            %topup,
                            %affordable,
                            "channel-lifecycle: redirect funds whole winning tickets; safe cannot cover the drain extra"
                        );
                    } else {
                        debug!(
                            %dest,
                            balance = %existing.balance,
                            %topup,
                            %affordable,
                            "channel-lifecycle: already open below threshold, funding immediately"
                        );
                    }
                    return if self.try_fund_channel(&existing, affordable) {
                        OpenAttempt::Spent(affordable)
                    } else {
                        OpenAttempt::Skipped
                    };
                }
                ChannelStatus::PendingToClose(_) => {
                    debug!(%dest, "channel-lifecycle: channel pending closure, deferring open");
                    return OpenAttempt::Skipped;
                }
                _ => {} // Closed — fall through to open
            },
            Ok(None) => {} // No channel yet — fall through to open
            Err(e) => {
                warn!(%dest, %e, "channel-lifecycle: channel_by_parties check failed, proceeding with open");
            }
        }

        let chain = chain.clone();
        let dispatched = self.spawn_leased(&self.open_in_flight, dest, move || async move {
            debug!(%dest, %amount, "channel-lifecycle: opening channel");
            #[cfg(all(feature = "telemetry", not(test)))]
            super::METRIC_CHANNEL_OPENS.increment();

            match chain.open_channel(&dest, amount).await {
                Ok(confirmation) => {
                    let _ = confirmation
                        .await
                        .inspect(|_| info!(destination = %dest, %amount, "channel-lifecycle: channel opened"))
                        .inspect_err(|e| warn!(%dest, %e, "channel-lifecycle: open tx failed"));
                }
                Err(e) => warn!(%dest, %e, "channel-lifecycle: failed to submit open tx"),
            }
        });
        if dispatched {
            OpenAttempt::Spent(amount)
        } else {
            OpenAttempt::Skipped
        }
    }

    /// Consolidation pass (hopr-strategy#85), called from the pipeline after the
    /// close pass. It acts only on the channels the fund pass deferred to it
    /// (`deferred`): under-funded, refundable, and only when the Safe is stranded.
    /// An empty `deferred` set (the common, non-stranded case) makes it a no-op.
    ///
    /// Closes the minimal set of under-funded channels so the stake they return
    /// can lift the best survivors to `face_value` (see [`super::consolidation`]
    /// for why the count is `floor(pool / face_value)`), then tops those survivors
    /// up to exactly `face_value`, cheapest-to-complete first so scarce safe
    /// reaches the most channels. The decision is re-evaluated each tick and
    /// converges as closures reclaim stake over the next ones.
    ///
    /// The closes share the close concurrency cap but override `min_open_channels`,
    /// the same trade the issue asks for: a few usable channels beat many useless
    /// ones. They run only once the startup guard has fully elapsed, like the
    /// regular close pass under `ShieldingConnected`. The top-ups are bounded to
    /// one face value per survivor, never toward full capacity, so the scarce safe
    /// reaches as many channels as it can.
    #[allow(clippy::too_many_arguments)] // cohesive per-tick inputs; a wrapper struct would not clarify
    fn consolidate_stranded_stake(
        &self,
        close_candidates: &[CloseCandidate],
        deferred: &HashSet<ChannelId>,
        face_value: HoprBalance,
        reclaiming: HoprBalance,
        startup_phase: StartupPhase,
        safe_balance: HoprBalance,
        safe_remaining: &mut HoprBalance,
        state: &mut StatePublisher<'_, N>,
    ) {
        if face_value.amount().is_zero() || deferred.is_empty() {
            return;
        }

        // Act only on the channels the fund pass actually deferred here: under-funded,
        // refundable, and only when the Safe was stranded. A channel the operator
        // marked retire-don't-refund (a positive `close_when_drained_below`) is not
        // refundable, so it never lands in `deferred` and is not rescued here. Skip
        // any with an in-flight action, since another pass has already acted on it.
        let is_free = |c: &&CloseCandidate| {
            deferred.contains(c.channel.get_id())
                && !self.fund_in_flight.is_held(c.channel.get_id())
                && !self.close_in_flight.is_held(c.channel.get_id())
        };

        let underfunded: Vec<ConsolidationCandidate> = close_candidates
            .iter()
            .filter(is_free)
            .map(|c| ConsolidationCandidate {
                id: *c.channel.get_id(),
                balance: c.channel.balance,
                rank: self
                    .cfg
                    .eligibility
                    .composite_quality_score(c.edge_info.quality_score(), c.ticket_score),
            })
            .collect();

        if underfunded.is_empty() {
            return;
        }

        // Closes reclaim stranded stake, overriding the population floor. They run
        // only once the startup guard has fully elapsed: a cold view must not drive
        // mass closures, and during the `ShieldingConnected` window the regular
        // close pass still shields connected peers, so consolidation holds off too
        // rather than close a connected (but under-funded) channel out from under it.
        // `reclaiming` (stake from prior ticks' closures, not yet back in the Safe)
        // is counted in the pool so the pass does not over-close while they finalize.
        //
        // Sized against `safe_balance` (the Safe's actual wxHOPR, read at the top of
        // this tick), not `*safe_remaining` (this tick's allowance-capped *spend*
        // budget, already run down by whatever the fund pass dispatched above). A
        // too-small allowance must never make this pass close channels to reclaim
        // stake the Safe was never actually short of — that is an operator fix (raise
        // the allowance), not a reason to retire relays. Using the tick-start balance
        // as-is, without subtracting this tick's already-dispatched spends, only ever
        // biases `achievable` up and `close_count` down: this pass may defer a close
        // to a later, more accurately-sized tick, but it never over-closes.
        let closes_ranked: Vec<ChannelId> = if startup_phase == StartupPhase::Expired {
            consolidation_closes(&underfunded, safe_balance, reclaiming, face_value)
        } else {
            Vec::new()
        };
        let closes: HashSet<ChannelId> = closes_ranked.iter().copied().collect();

        // Dispatch in the decision's worst-first order (not chain-snapshot order), so
        // the concurrency cap trims the least-bad candidates, leaving the best as
        // survivors.
        let by_id: HashMap<ChannelId, &CloseCandidate> =
            close_candidates.iter().map(|c| (*c.channel.get_id(), c)).collect();
        let mut close_count = self.close_in_flight.held_count();
        for id in &closes_ranked {
            if close_count >= self.cfg.closure.close_max_concurrent {
                break;
            }
            if let Some(c) = by_id.get(id)
                && self.try_close_channel(&c.channel)
            {
                close_count += 1;
                state.set(StrategyState::Degraded);
                debug!(channel = %c.channel, "channel-lifecycle: consolidation close");
            }
        }

        // Top the kept survivors up to exactly one face value, cheapest first so
        // the scarce safe makes the most channels usable this tick.
        let mut survivors: Vec<&CloseCandidate> = close_candidates
            .iter()
            .filter(|c| is_free(c) && !closes.contains(c.channel.get_id()))
            .collect();
        survivors.sort_by(|a, b| {
            b.channel
                .balance
                .partial_cmp(&a.channel.balance)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        for c in survivors {
            let topup = face_value - c.channel.balance;
            if topup.amount().is_zero() {
                continue;
            }
            if *safe_remaining < topup {
                // This survivor, and every needier one left, cannot be made
                // usable this tick; demand is unmet until more stake is reclaimed.
                state.set(StrategyState::Degraded);
                break;
            }
            if self.try_fund_channel(&c.channel, topup) {
                *safe_remaining -= topup;
                debug!(channel = %c.channel, %topup, "channel-lifecycle: consolidation top-up to face value");
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────
    // Pipeline
    // ─────────────────────────────────────────────────────────────────────

    /// `tick` is a fresh, monotonically increasing number per call — every `debug!`/
    /// `warn!` this tick's pipeline emits inherits it as a span field, so log lines from
    /// concurrent or closely spaced ticks (e.g. a tick-interval fire racing an
    /// event-driven handler) can still be told apart.
    #[tracing::instrument(
        level = "debug",
        skip(self),
        fields(tick = self.tick_counter.fetch_add(1, Ordering::Relaxed))
    )]
    pub(super) async fn run_pipeline(&self) {
        if let Err(e) = self.pipeline_inner().await {
            warn!(%e, "channel-lifecycle: pipeline error");
        }
    }

    async fn pipeline_inner(&self) -> crate::errors::Result<()> {
        let chain = self.node.chain_api();
        let me = *chain.me();

        // Publishes this tick's externally observable state on drop, from wherever
        // this function returns — see `StatePublisher`.
        let mut state = StatePublisher::new(self);

        // ── 1. Snapshot ──────────────────────────────────────────────────────
        // Reclaim slots of operations that never reported back, so this tick's
        // budget and per-channel checks see only genuinely pending work.
        self.sweep_action_leases();

        // One budget for every read this tick makes, not one each: see `read`.
        let deadline = self.read_deadline();

        // `safe_budget` is `None` when the chain could not answer: the fund and
        // open passes are skipped for this tick, close and finalize still run.
        let (est_tx_time_val, safe_budget) =
            futures::join!(self.est_tx_time(deadline), self.safe_balance_budget(deadline));
        let est_tx_secs = est_tx_time_val.as_secs_f64();
        // `safe_balance` (actual scarcity, used by `stranded` and consolidation) and
        // `safe_spendable` (allowance-capped, used to seed the per-tick spend budget
        // below) are kept apart on purpose — see `SafeBudget`.
        let safe_balance = safe_budget.map(|b| b.balance);
        let safe_spendable = safe_budget.map(|b| b.spendable);

        // The channel list is the one input no pass can do without.
        let Some(all_channels) = self
            .read("stream_channels", deadline, async {
                let mut all_channels: Vec<ChannelEntry> = Vec::new();
                let mut s = chain.stream_channels(ChannelSelector::default().with_source(me))?;
                while let Some(ch) = s.next().await {
                    all_channels.push(ch);
                }
                Ok::<_, <N::ChainApi as ChainReadChannelOperations>::Error>(all_channels)
            })
            .await
        else {
            debug!("channel-lifecycle: tick skipped: channel list unavailable");
            state.set(StrategyState::Failed);
            return Ok(());
        };

        // Capture the previous-tick observation snapshot *before* refreshing
        // `last_observed` — `proactive_fund_needed` needs to compare against
        // the older balance/ticket_index, otherwise the delta is always 0.
        let prev_observations: HashMap<ChannelId, ChannelObservation> = all_channels
            .iter()
            .filter_map(|ch| self.last_observed.get(ch.get_id()).map(|v| (*ch.get_id(), v.clone())))
            .collect();

        for ch in &all_channels {
            let id = *ch.get_id();
            let is_closed = matches!(ch.status, ChannelStatus::Closed);

            // Reconcile a closure the `Closed` event may have missed. `existing_dests`
            // no longer blocks a `Closed` destination from reopening, but the reopen
            // cooldown is otherwise only started by `on_channel_closed`; a lost or
            // delayed event would let the peer be reopened immediately. The first tick
            // a channel is observed `Closed`, start the cooldown for its destination
            // if none is already active (an event-set cooldown, with the true close
            // time, takes precedence). Keyed off the stored `closed` flag so it fires
            // once per closure, not every tick the `Closed` entry lingers on-chain.
            let was_closed = prev_observations.get(&id).is_some_and(|obs| obs.closed);
            if is_closed && !was_closed && !self.is_on_cooldown(&ch.destination) {
                // An event-set cooldown carries the true close time, so only fill the
                // gap when none is already active.
                self.start_reopen_cooldown(ch.destination);
            }

            self.last_observed
                .entry(id)
                .and_modify(|obs| {
                    if obs.balance != ch.balance || obs.ticket_index != ch.ticket_index {
                        obs.balance = ch.balance;
                        obs.ticket_index = ch.ticket_index;
                        obs.at = Instant::now();
                    }
                    obs.closed = is_closed;
                })
                .or_insert_with(|| ChannelObservation {
                    balance: ch.balance,
                    ticket_index: ch.ticket_index,
                    at: Instant::now(),
                    closed: is_closed,
                });
        }

        // Fetch ticket economics once per tick.
        //
        // Both ticket_price and win_prob are always needed: every sizing mode
        // floors the stake at one winning ticket (`ticket_price × hops / win_prob`),
        // which depends on win_prob.  They are fetched concurrently.
        //
        // When either value is unavailable the fund and open passes are skipped;
        // close and finalize still run.
        let (ticket_price, win_prob): (Option<_>, Option<f64>) = {
            let (price, wp) = futures::join!(
                self.read("minimum_ticket_price", deadline, chain.minimum_ticket_price()),
                self.read(
                    "minimum_incoming_ticket_win_prob",
                    deadline,
                    chain.minimum_incoming_ticket_win_prob()
                )
            );
            (price, wp.map(|wp| wp.as_f64()))
        };
        let min_ticket_price_wei = ticket_price.as_ref().map_or(0.0, |p| p.amount().low_u128() as f64);

        // The least an onward channel must hold to count as forwarding-capable: one
        // winning-ticket face value at this tick's economics. Falls back to 1 wei
        // (exclude only fully-drained edges) when economics are unavailable.
        let min_onward_balance = ticket_price
            .as_ref()
            .zip(win_prob)
            .map(|(price, wp)| super::config::winning_ticket_face_value(*price, wp, super::config::ASSUMED_HOPS))
            .unwrap_or_else(|| HoprBalance::from(1_u32));

        // Resolve data-capacity config fields to wxHOPR amounts for this tick.
        // `None` when any required economic input is unavailable.
        let funding = ticket_price
            .zip(win_prob)
            .map(|(price, wp)| self.cfg.funding.resolve::<N>(price, wp));

        // Share resolved economics with the event-driven funding handler so it
        // can reuse per-tick values rather than issuing fresh chain RPC calls.
        // Only overwritten on success: a tick that could not read the economics
        // must not take away the last known-good values the event handler runs
        // on, or one failed read disables event-driven funding until a tick
        // succeeds. The transaction time and ticket price ride along because
        // projecting a drain from an event needs them too.
        if let Some(funding) = funding {
            *self.last_tick_funding.lock() = Some(TickFunding {
                funding,
                est_tx_secs,
                min_ticket_price_wei,
            });
        }

        // Without the peer map the selector cannot score anyone, so the close
        // and open passes are skipped; fund and finalize do not need it.
        let peer_addr_map = self.peer_addr_map(chain, deadline).await;

        let addr_to_key: HashMap<Address, OffchainPublicKey> = peer_addr_map
            .iter()
            .flat_map(|map| map.values())
            .map(|(pk, addr)| (*addr, *pk))
            .collect();

        let open_channels: Vec<&ChannelEntry> = all_channels
            .iter()
            .filter(|c| c.status == ChannelStatus::Open)
            .collect();
        let open_count = open_channels.len() + self.open_in_flight.held_count();
        self.emit_channel_balance_metrics(&open_channels);

        debug!(
            open = open_count,
            in_flight = self.total_in_flight(),
            safe = safe_balance.map(|b| b.to_string()).unwrap_or_else(|| "unknown".into()),
            channels = all_channels.len(),
            "channel-lifecycle: tick"
        );

        // Computed once here so close and open passes don't each iterate all
        // activity.  Floored at 1 so ticket-score division cannot produce NaN.
        let max_activity: u64 = self
            .peer_ticket_activity
            .iter()
            .map(|e| *e.value())
            .max()
            .unwrap_or(0)
            .max(1);

        // The fund and open passes share this budget so opens cannot promise
        // stake the funding txs already staked in this same tick.  Zero when the
        // safe balance is unknown, which keeps both passes from spending.  Seeded
        // from `safe_spendable`, not `safe_balance`: this is what a dispatched tx
        // can actually move, allowance included.
        let mut safe_remaining = safe_spendable.unwrap_or_else(HoprBalance::zero);

        // Under-funded channels the fund pass declines to top up in the stranded
        // regime, handed to the consolidation pass (hopr-strategy#85). Only
        // refundable channels reach the fund loop, so operator retire-don't-refund
        // channels never land here and are not rescued by consolidation.
        let mut deferred_to_consolidation: HashSet<ChannelId> = HashSet::new();

        // `state` (declared above): `Degraded` means a pass evaluated fine but was
        // short of what it needed (an affordability gate, or missing peer data); `Failed`
        // means a required chain read was unavailable so a pass couldn't even be
        // evaluated. The fund, close, and open passes each set this independently — see
        // `StatePublisher::set` for why that's safe.

        // ── 2. Fund pass ─────────────────────────────────────────────────────
        if let (Some(funding), Some(safe_balance)) = (funding, safe_balance) {
            // Whether a channel drained into the close pass's balance-drained territory
            // (`balance <= close_when_drained_below`) should still be topped up here, or
            // left for the close pass to retire and reallocate:
            //
            // * balance above the drain threshold — not drain-close territory, always fundable.
            // * operator set a positive drain floor — an explicit "retire, don't refund"; never rescue a channel
            //   drained to it, regardless of the peer.
            // * default floor (zero): refund a fully-drained channel only when its peer is still worth keeping —
            //   connected, or with recent ticket activity — so a proven relay is kept alive; a drained channel to a
            //   disconnected, inactive peer is left for the close pass to retire. Connectivity is resolved as in the
            //   close pass: an unresolvable peer counts as connected (shielded).
            let refundable = |ch: &ChannelEntry| -> bool {
                if ch.balance > self.cfg.closure.close_when_drained_below {
                    return true;
                }
                if !self.cfg.closure.close_when_drained_below.is_zero() {
                    return false;
                }
                let connected = addr_to_key
                    .get(&ch.destination)
                    .map(|pk| self.node.network_view().is_connected(&PeerId::from(pk)))
                    .unwrap_or(true);
                let active = self.peer_ticket_activity.get(&ch.destination).is_some_and(|v| *v > 0);
                connected || active
            };

            // Needy, not-already-in-flight channels — collected before anything is
            // spent, so the demand figure below (and the loop after it) see every
            // candidate rather than only those the safe turned out to afford.
            // Each candidate carries the full top-up it wants: the configured
            // top-up plus the drain projected over the funding transaction.
            let mut fund_candidates: Vec<(&ChannelEntry, &'static str, HoprBalance)> = open_channels
                .iter()
                .copied()
                .filter(|ch| {
                    !self.fund_in_flight.is_held(ch.get_id())
                        && !self.close_in_flight.is_held(ch.get_id())
                        && !self.is_outside_allowlist(&ch.destination)
                        && refundable(ch)
                })
                .filter_map(|ch| {
                    let projected_drain = projected_in_flight_drain(
                        &self.cfg.proactive_funding,
                        ch,
                        prev_observations.get(ch.get_id()),
                        est_tx_secs,
                        min_ticket_price_wei,
                    );
                    let reason = if ch.balance <= funding.lower_balance_threshold {
                        "below_lower_threshold"
                    } else if proactive_fund_needed(ch.balance, projected_drain, funding.lower_balance_threshold) {
                        "proactive_drain"
                    } else {
                        return None;
                    };
                    Some((ch, reason, topup_with_drain(&funding, projected_drain)))
                })
                .collect();

            // Fund the neediest first. It only changes anything when the safe is too
            // low to cover every candidate this tick — then the scarce balance rescues
            // the channel closest to being unable to issue a ticket, rather than
            // whichever happened to come first in the channel list.
            fund_candidates
                .sort_by(|(a, ..), (b, ..)| a.balance.partial_cmp(&b.balance).unwrap_or(std::cmp::Ordering::Equal));

            // What the safe must hold for this node to meet the demand it can see:
            // one top-up per needy channel, plus one opening stake per channel
            // missing from the population floor. Zero when nothing is outstanding.
            //
            // The per-channel in-flight drain extra is deliberately not part of this
            // figure: it varies by channel state. Extras are paid only from surplus
            // above this full demand (later bases plus the floor opens) and never
            // while stranded.
            let open_deficit = self.cfg.population.min_open_channels.saturating_sub(open_count);
            let required_safe = funding.required_safe_balance(fund_candidates.len(), open_deficit);
            debug!(
                safe = %safe_balance,
                required = %required_safe,
                topups = fund_candidates.len(),
                opens = open_deficit,
                "channel-lifecycle: safe balance demand"
            );
            #[cfg(all(feature = "telemetry", not(test)))]
            super::METRIC_REQUIRED_SAFE_BALANCE.set(required_safe.amount().low_u128() as f64);
            #[cfg(all(feature = "telemetry", not(test)))]
            super::METRIC_LOWER_BALANCE_THRESHOLD.set(base_units(funding.lower_balance_threshold));
            #[cfg(all(feature = "telemetry", not(test)))]
            super::METRIC_CHANNELS_AT_OR_BELOW_THRESHOLD
                .set(channels_at_or_below(&open_channels, funding.lower_balance_threshold) as f64);

            // Stranded: the safe cannot meet the demand it can see. Only then does
            // the consolidation pass (hopr-strategy#85) take over the under-funded
            // channels (below one face value, so unable to issue a ticket) to
            // spread the scarce safe to exactly face value across the most channels,
            // rather than let this pass pour whole face values into the neediest one.
            // When the safe can meet demand, this pass funds them toward capacity as
            // usual, so the common case is unchanged.
            let stranded = safe_balance < required_safe;

            if funding.topup_balance.is_zero() || funding.face_value.is_zero() {
                debug!("channel-lifecycle: fund pass skipped: resolved topup is zero");
            } else {
                // Candidates that will actually spend in this loop. A channel
                // deferred to consolidation spends nothing, so it is left out of
                // the base reservation below.
                let payable_candidates = fund_candidates
                    .iter()
                    .filter(|(ch, ..)| !(stranded && ch.balance < funding.face_value))
                    .count();
                // The population-floor opens the open pass will make after this
                // loop spend from the same budget, so their stakes are reserved
                // from the surplus too. Never decremented: the open pass runs
                // after the whole fund loop.
                let open_reserve = funding.initial_balance * open_deficit;
                // Configured top-ups of the payable candidates still to come.
                // Reserving them, and the floor opens, before paying any drain
                // extra keeps an early candidate's extra from consuming a later
                // candidate's base or an opening stake.
                let mut reserved_after = funding.topup_balance * payable_candidates.saturating_sub(1);

                for (ch, reason, topup) in fund_candidates {
                    if stranded && ch.balance < funding.face_value {
                        // Deferred to the consolidation pass; leave the safe for it.
                        deferred_to_consolidation.insert(*ch.get_id());
                        continue;
                    }

                    // Base part: the configured top-up when the safe can afford it,
                    // otherwise the largest whole number of winning-ticket face
                    // values it can still supply. A remainder below one face value
                    // funds no issuable ticket, so it is left unspent.
                    let base = if safe_remaining >= funding.topup_balance {
                        funding.topup_balance
                    } else {
                        let remainder = safe_remaining.amount() % funding.face_value.amount();
                        safe_remaining - HoprBalance::from(remainder)
                    };

                    // Extra part: the projected drain, paid only out of surplus
                    // above the full `required_safe` (every later base plus the
                    // floor opens), and never while stranded: stranded means the
                    // safe is short of demand, so there is no surplus.
                    let extra = if stranded {
                        HoprBalance::zero()
                    } else {
                        let surplus = safe_remaining - base - reserved_after - open_reserve;
                        let extra = (topup - funding.topup_balance).min(surplus);
                        extra - HoprBalance::from(extra.amount() % funding.face_value.amount())
                    };
                    let amount = base + extra;

                    if amount.is_zero() {
                        // The neediest channel cannot be given even one ticket; no later
                        // (less needy) candidate could either, so stop the pass.
                        warn!(
                            %safe_remaining,
                            face_value = %funding.face_value,
                            "channel-lifecycle: fund pass stopped: safe cannot fund even one winning ticket"
                        );
                        state.set(StrategyState::Degraded);
                        break;
                    }

                    if base < funding.topup_balance {
                        // The safe cannot cover even the configured top-up: demand is
                        // unmet, so the strategy is Degraded.
                        warn!(
                            %ch,
                            reason,
                            amount = %amount,
                            topup = %topup,
                            extra = %(topup - funding.topup_balance),
                            %safe_remaining,
                            "channel-lifecycle: partial top-up: safe below the configured top-up, funding whole winning tickets"
                        );
                        state.set(StrategyState::Degraded);
                    } else if amount < topup {
                        // The safe covers the configured top-up but not the drain
                        // extra. That extra is best-effort and deliberately left out
                        // of `required_safe_balance`, so this is not a degraded state:
                        // fund the whole face values it can and carry on.
                        debug!(
                            %ch,
                            reason,
                            amount = %amount,
                            topup = %topup,
                            extra = %(topup - funding.topup_balance),
                            %safe_remaining,
                            "channel-lifecycle: partial top-up: safe cannot cover the drain extra, funding whole winning tickets"
                        );
                    } else {
                        debug!(
                            %ch,
                            reason,
                            topup = %topup,
                            extra = %(topup - funding.topup_balance),
                            safe_remaining = %safe_remaining,
                            "channel-lifecycle: fund candidate"
                        );
                    }

                    if self.try_fund_channel(ch, amount) {
                        safe_remaining -= amount;
                        // Release this candidate's reservation only when it spent.
                        // A failed dispatch leaves it held, which is conservative.
                        reserved_after -= funding.topup_balance;
                    }
                }
            }
        } else {
            state.set(StrategyState::Failed);
            debug!(
                economics_known = funding.is_some(),
                safe_known = safe_balance.is_some(),
                "channel-lifecycle: fund pass skipped: chain inputs unavailable"
            );
        }

        // ── Selector context ─────────────────────────────────────────────────
        // Build pre-processed data for the pluggable selector.  Eligibility
        // hard-gates (allowlist / blocklist / cooldown / in-flight / connected)
        // are applied here so every selector inherits them.  The selector only
        // ranks and filters further by its own policy.

        let close_candidates: Vec<CloseCandidate> = open_channels
            .iter()
            .map(|ch| {
                let offchain_key = addr_to_key.get(&ch.destination).copied();
                let edge_info = offchain_key
                    .as_ref()
                    .map(|pk| self.peer_edge_info(pk, LoopbackVerdict::Trusted))
                    .unwrap_or_default();
                let ticket_score = self
                    .peer_ticket_activity
                    .get(&ch.destination)
                    .map(|v| *v as f64 / max_activity as f64);
                CloseCandidate {
                    channel: **ch,
                    offchain_key,
                    edge_info,
                    ticket_score,
                }
            })
            .collect();

        // Index for the close pass: ChannelId → entry (selector returns IDs).
        let channel_by_id: HashMap<ChannelId, &ChannelEntry> =
            open_channels.iter().map(|ch| (*ch.get_id(), *ch)).collect();

        // `all_channels` carries every state including `Closed` (the snapshot's
        // `ChannelSelector` has no state filter). A `Closed` destination must
        // NOT block reopening — only `Open`/`PendingToClose` represent an
        // already-occupied (src, dst) slot on-chain.
        let existing_dests: HashSet<Address> = all_channels
            .iter()
            .filter(|c| !matches!(c.status, ChannelStatus::Closed))
            .map(|c| c.destination)
            .collect();
        // No peer map means no candidate can be resolved to a chain address, so
        // the open pass has nothing to consider this tick.
        let connected = match peer_addr_map.as_ref() {
            Some(_) => self.node.network_view().connected_peers(),
            None => Default::default(),
        };

        let open_candidates: Vec<OpenCandidate> = connected
            .into_iter()
            .filter_map(|peer_id| {
                let &(offchain_key, chain_addr) = peer_addr_map.as_ref()?.get(&peer_id)?;
                if chain_addr == me {
                    return None;
                }
                if existing_dests.contains(&chain_addr) {
                    return None;
                }
                if self.open_in_flight.is_held(&chain_addr) {
                    return None;
                }
                if self.is_on_cooldown(&chain_addr) {
                    return None;
                }
                if self
                    .cfg
                    .eligibility
                    .allowlist
                    .as_ref()
                    .is_some_and(|l| !l.contains(&chain_addr))
                {
                    return None;
                }
                if self.cfg.eligibility.blocklist.contains(&chain_addr) {
                    return None;
                }
                // Every peer_id in this loop came from `connected_peers()`, so it is
                // connected by construction; a separate `is_connected` check is always true
                // and can be skipped. Note: `require_currently_connected = false` has no
                // observable effect with the current iteration source — a follow-up can widen
                // the source to `peer_addr_map` if that use-case is needed.

                // Every peer here has no `Open`/`PendingToClose` channel — `existing_dests`
                // filtered those out above — so a loopback to it cannot route. Its starved
                // loopback verdict is therefore an artifact of the missing channel, not
                // evidence that the peer is measured-dead.
                let edge_info = self.peer_edge_info(&offchain_key, LoopbackVerdict::Unroutable);
                let ticket_score = self
                    .peer_ticket_activity
                    .get(&chain_addr)
                    .map(|v| *v as f64 / max_activity as f64);

                // Composite-score eligibility gate — same formula as today's
                // `DefaultSelector`, kept here so the threshold acts as a hard
                // filter that all selectors inherit.
                let composite = self
                    .cfg
                    .eligibility
                    .composite_quality_score(edge_info.quality_score(), ticket_score);
                if composite < self.cfg.eligibility.min_peer_quality_score {
                    return None;
                }

                let subnet = self
                    .node
                    .network_view()
                    .multiaddress_of(&peer_id)
                    .map(|addrs| SubnetBucket::from_multiaddrs(&addrs))
                    .unwrap_or(SubnetBucket::Unknown);

                Some(OpenCandidate {
                    addr: chain_addr,
                    offchain_key,
                    edge_info,
                    ticket_score,
                    subnet,
                })
            })
            .collect();

        let deficit = self.cfg.population.target_open_channels.saturating_sub(open_count);

        // Build addr → PeerId index for multiaddr lookups.
        let addr_to_peer_id: HashMap<Address, PeerId> = peer_addr_map
            .iter()
            .flat_map(|map| map.iter())
            .map(|(peer_id, (_, addr))| (*addr, *peer_id))
            .collect();

        // (latency, subnet) cells for all open channels — always computed, cheap.
        let bucket_cells: HashMap<ChannelId, BucketCell> = close_candidates
            .iter()
            .filter_map(|c| {
                let peer_id = addr_to_peer_id.get(&c.channel.destination)?;
                let addrs = self.node.network_view().multiaddress_of(peer_id).unwrap_or_default();
                let subnet = SubnetBucket::from_multiaddrs(&addrs);
                let lat = LatencyBucket::from_latency(c.edge_info.average_latency);
                Some((*c.channel.get_id(), BucketCell { latency: lat, subnet }))
            })
            .collect();
        let bucket_view = BucketView::new(bucket_cells);
        self.emit_bucket_metrics(&bucket_view, &close_candidates);

        // Two independent chain reads: stake scores (multi-objective STAKE
        // signal) and funded-outgoing-channel counts (sink demotion, consumed by
        // whichever selector is active).  Each is skipped when its consumer is off;
        // when both run they overlap rather than serialize.
        let (stake_view, forwarding_view) = futures::join!(
            async {
                if self.selector.required_signals().contains(SignalSet::STAKE) {
                    self.fetch_stake_view(chain, deadline, &close_candidates, &open_candidates)
                        .await
                } else {
                    StakeView::empty()
                }
            },
            async {
                // Only consumed by the open pass's candidate ranking, so it is
                // pointless when there is no open deficit to fill this tick — skip
                // the network-wide channel scan entirely in that case, the common
                // steady state once the population is at target.
                if self.cfg.eligibility.demote_non_forwarding_peers && deficit > 0 {
                    self.fetch_forwarding_view(chain, deadline, &open_candidates, min_onward_balance)
                        .await
                } else {
                    ForwardingView::empty()
                }
            },
        );

        let selector_ctx = SelectorContext {
            cfg: &self.cfg,
            deficit,
            open_candidates: &open_candidates,
            close_candidates: &close_candidates,
            start_epoch_elapsed: self.start_epoch.elapsed(),
            bucket_view,
            stake_view,
            forwarding_view,
        };

        self.emit_score_axis_metrics(&selector_ctx);
        let closes_ranked = self.selector.select_closes(&selector_ctx).await;
        let opens_ranked = self.selector.select_opens(&selector_ctx).await;

        // ── 3. Close pass ─────────────────────────────────────────────────────
        // Startup is staged (see `RestartGuardConfig`): observe everything, then
        // retire only unconnected peers, then apply the usual rules.
        let startup_phase = self.cfg.restart.phase_at(self.start_epoch.elapsed());
        if startup_phase != StartupPhase::Observing {
            // `should_close` returns `false` outright for a candidate with no resolved
            // offchain key (see `DefaultSelector::should_close`), so a missing peer map
            // silently limits this pass to balance-drained closes only — quality- and
            // staleness-based closes are skipped without a trace. Only worth flagging
            // when there was actually something to consider.
            if peer_addr_map.is_none() && !close_candidates.is_empty() {
                debug!(
                    "channel-lifecycle: close pass degraded: peer address map unavailable, only balance-drained \
                     closes possible"
                );
                state.set(StrategyState::Degraded);
            }

            let mut close_count = self.close_in_flight.held_count();
            debug!(
                in_flight = close_count,
                open = open_count,
                min = self.cfg.population.min_open_channels,
                candidates = closes_ranked.len(),
                phase = ?startup_phase,
                "channel-lifecycle: close pass"
            );

            // A channel to a disconnected peer cannot be used to construct
            // SURBs, so connectivity is itself a close trigger — not merely a
            // signal the selector's quality/staleness rules might happen to
            // pick up. Computed for every open channel, not only ranked ones,
            // so a disconnected peer with an otherwise-fine (or unmeasured)
            // quality score doesn't linger. An unresolvable peer counts as
            // connected, so a cold or failed account read shields rather than
            // forces a close.
            //
            // `is_connected` is a point-in-time snapshot with no hysteresis of its
            // own, so a single missed observation is debounced: a peer must be seen
            // disconnected for `close_after_disconnected_ticks` consecutive ticks
            // before its channel is retired, and any connected tick resets the count.
            // The streak map is pruned to live channels each tick so it cannot grow
            // without bound.
            let debounce = self.cfg.closure.close_after_disconnected_ticks.max(1);
            let live_dests: HashSet<Address> = open_channels.iter().map(|ch| ch.destination).collect();
            self.disconnect_streak.retain(|dest, _| live_dests.contains(dest));
            let disconnected: HashSet<ChannelId> = open_channels
                .iter()
                .filter(|ch| {
                    // An unresolvable peer counts as connected (shielded), matching the
                    // open pass — so only a resolvable, not-connected peer is disconnected.
                    let disconnected_now = addr_to_peer_id
                        .get(&ch.destination)
                        .is_some_and(|peer_id| !self.node.network_view().is_connected(peer_id));
                    if disconnected_now {
                        // Advance the streak; retire only once it has persisted across
                        // the whole debounce window.
                        let mut streak = self.disconnect_streak.entry(ch.destination).or_insert(0);
                        *streak += 1;
                        *streak >= debounce
                    } else {
                        // Connected (or shielded) — reset the streak and keep the channel.
                        self.disconnect_streak.remove(&ch.destination);
                        false
                    }
                })
                .map(|ch| *ch.get_id())
                .collect();

            // Retired by the operator, so neither the population floor nor the
            // startup shielding keeps them; only the in-flight ceiling paces them.
            for ch in open_channels
                .iter()
                .copied()
                .filter(|ch| self.is_outside_allowlist(&ch.destination))
            {
                if close_count >= self.cfg.closure.close_max_concurrent {
                    debug!(
                        close_count,
                        cap = self.cfg.closure.close_max_concurrent,
                        "channel-lifecycle: outside-allowlist closes stopped: concurrency cap reached"
                    );
                    break;
                }
                if self.close_in_flight.is_held(ch.get_id()) || self.fund_in_flight.is_held(ch.get_id()) {
                    continue;
                }
                debug!(dest = %ch.destination, "channel-lifecycle: closing channel outside the allowlist");
                if self.try_close_channel(ch) {
                    close_count += 1;
                }
            }

            let ranked: HashSet<ChannelId> = closes_ranked.iter().copied().collect();
            let candidates = closes_ranked.iter().chain(disconnected.difference(&ranked));

            // The selector already capped its ranked list at its own per-tick
            // budget; appending connectivity-triggered closes must not push the
            // tick's total past it. Enforce that same cap over the combined set so
            // an out-of-band close reason shares the budget rather than bypassing
            // it (`close_max_concurrent` is a separate in-flight ceiling).
            let per_tick_cap = self.selector.max_closes_per_tick();
            let mut dispatched_this_tick = 0usize;

            for channel_id in candidates {
                if close_count >= self.cfg.closure.close_max_concurrent {
                    debug!(
                        close_count,
                        cap = self.cfg.closure.close_max_concurrent,
                        "channel-lifecycle: close pass stopped: concurrency cap reached"
                    );
                    break;
                }
                if per_tick_cap.is_some_and(|cap| dispatched_this_tick >= cap) {
                    break;
                }
                let remaining_open = open_count.saturating_sub(close_count);
                if remaining_open <= self.cfg.population.min_open_channels {
                    debug!(
                        remaining_open,
                        min = self.cfg.population.min_open_channels,
                        "channel-lifecycle: close pass stopped: population floor reached"
                    );
                    break;
                }
                if let Some(ch) = channel_by_id.get(channel_id) {
                    if self.close_in_flight.is_held(ch.get_id()) || self.fund_in_flight.is_held(ch.get_id()) {
                        continue;
                    }
                    // Shielding protects a connected peer's channel from the
                    // selector's own quality/staleness verdict; it never
                    // protects a disconnected one — that's what "shielding
                    // connected peers" means.
                    if startup_phase == StartupPhase::ShieldingConnected && !disconnected.contains(channel_id) {
                        debug!(
                            dest = %ch.destination,
                            "channel-lifecycle: close deferred: peer connected within startup grace"
                        );
                        continue;
                    }
                    if self.try_close_channel(ch) {
                        close_count += 1;
                        dispatched_this_tick += 1;
                    }
                }
            }
        } else {
            debug!(
                elapsed = ?self.start_epoch.elapsed(),
                grace = ?self.cfg.restart.startup_close_grace_period,
                "channel-lifecycle: close pass skipped: startup grace period active"
            );
        }

        // ── 3b. Consolidation pass (hopr-strategy#85) ─────────────────────────
        // Handles the under-funded channels the fund pass deferred: when the pooled
        // stake cannot keep them all usable, close the worst so the reclaimed stake
        // lifts the best to face value, then top the survivors up to exactly face
        // value, spreading scarce safe across the most channels.  Needs the resolved
        // economics for `face_value` and a known safe balance; otherwise there is
        // nothing to size against and the channels wait for a tick that can read the
        // chain.
        if let (Some(funding), Some(safe_balance)) = (funding, safe_balance) {
            // Stake from closures already in flight (PendingToClose, or an open
            // channel whose close was initiated), not yet back in the Safe. Counted
            // in the pool so the pass does not over-close while they finalize.
            let reclaiming: HoprBalance = all_channels
                .iter()
                .filter(|c| {
                    matches!(c.status, ChannelStatus::PendingToClose(_)) || self.close_in_flight.is_held(c.get_id())
                })
                .fold(HoprBalance::zero(), |acc, c| acc + c.balance);

            self.consolidate_stranded_stake(
                &close_candidates,
                &deferred_to_consolidation,
                funding.face_value,
                reclaiming,
                startup_phase,
                safe_balance,
                &mut safe_remaining,
                &mut state,
            );
        }

        // ── 4. Finalize pass ──────────────────────────────────────────────────
        if self.cfg.finalizer.enabled {
            let overdue = self.cfg.finalizer.max_closure_overdue;
            let mut finalize_count = self.finalize_in_flight.held_count();
            debug!(
                in_flight = finalize_count,
                pending = all_channels
                    .iter()
                    .filter(|ch| matches!(ch.status, ChannelStatus::PendingToClose(_)))
                    .count(),
                "channel-lifecycle: finalize pass"
            );

            for ch in &all_channels {
                if finalize_count >= self.cfg.finalizer.finalize_max_concurrent {
                    debug!(
                        finalize_count,
                        cap = self.cfg.finalizer.finalize_max_concurrent,
                        "channel-lifecycle: finalize pass stopped: concurrency cap reached"
                    );
                    break;
                }
                if self.finalize_in_flight.is_held(ch.get_id()) {
                    continue;
                }
                if let ChannelStatus::PendingToClose(closure_time) = ch.status {
                    // elapsed() is Err when the deadline is still in the future;
                    // skip rather than treating it as zero (would fire prematurely).
                    if let Ok(elapsed) = closure_time.elapsed()
                        && elapsed >= overdue
                        && self.try_finalize_channel(ch)
                    {
                        finalize_count += 1;
                    }
                }
            }
        } else {
            debug!("channel-lifecycle: finalize pass skipped: finalizer disabled");
        }

        // ── 5. Open pass ──────────────────────────────────────────────────────
        debug!(
            deficit,
            open = open_count,
            target = self.cfg.population.target_open_channels,
            "channel-lifecycle: open pass"
        );

        if deficit == 0 {
            return Ok(());
        }

        // Chain read failed (not "no eligible peers") — this tick can't attempt to
        // fill a real deficit.
        if peer_addr_map.is_none() {
            debug!("channel-lifecycle: open pass skipped: peer address map unavailable");
            state.set(StrategyState::Failed);
            return Ok(());
        }

        let Some(funding) = funding else {
            debug!("channel-lifecycle: open pass skipped: ticket economics unavailable");
            return Ok(());
        };

        if safe_balance.is_none() {
            debug!("channel-lifecycle: open pass skipped: safe balance unknown");
            return Ok(());
        }

        if funding.initial_balance.is_zero() {
            debug!("channel-lifecycle: open pass skipped: resolved initial balance is zero");
            return Ok(());
        }

        debug!(
            candidates = opens_ranked.len(),
            deficit, "channel-lifecycle: open pass candidates"
        );

        // The same funding inputs the tick caches for the event handler, so a
        // redirect can size its top-up with the in-flight drain projection.
        let tick_funding = TickFunding {
            funding,
            est_tx_secs,
            min_ticket_price_wei,
        };

        for (addr, _) in opens_ranked.iter().take(deficit) {
            if safe_remaining < funding.initial_balance {
                warn!(
                    %safe_remaining,
                    initial = %funding.initial_balance,
                    "channel-lifecycle: open pass stopped: safe cannot afford an opening stake"
                );
                state.set(StrategyState::Degraded);
                break;
            }
            match self.try_open_channel(
                *addr,
                funding.initial_balance,
                &tick_funding,
                safe_remaining,
                &prev_observations,
            ) {
                OpenAttempt::Spent(committed) => safe_remaining -= committed,
                OpenAttempt::Underfunded => state.set(StrategyState::Degraded),
                OpenAttempt::Skipped => {}
            }
        }

        Ok(())
    }

    /// Return the cached peer-id → (offchain key, chain address) map,
    /// refreshing it from the on-chain account stream when the cache is empty
    /// or older than [`PEER_ADDR_CACHE_TTL`].  Filtered to accounts with a
    /// published off-chain key, which is the only set we can address as peers.
    /// `None` when the account stream failed and no cached map is available; the
    /// passes needing it are skipped for this tick.
    async fn peer_addr_map(
        &self,
        chain: &N::ChainApi,
        deadline: Instant,
    ) -> Option<HashMap<PeerId, (OffchainPublicKey, Address)>> {
        let cached = {
            let guard = self.peer_addr_cache.lock();
            guard.as_ref().and_then(|c| {
                if c.refreshed_at.elapsed() < PEER_ADDR_CACHE_TTL {
                    Some(c.map.clone())
                } else {
                    None
                }
            })
        };

        if let Some(map) = cached {
            return Some(map);
        }

        let map = self
            .read("stream_accounts", deadline, async {
                let mut map: HashMap<PeerId, (OffchainPublicKey, Address)> = HashMap::new();
                let mut accounts = chain.stream_accounts(AccountSelector::default().with_public_only(true))?;
                while let Some(account) = accounts.next().await {
                    let peer_id = PeerId::from(&account.public_key);
                    map.insert(peer_id, (account.public_key, account.chain_addr));
                }
                Ok::<_, <N::ChainApi as ChainReadAccountOperations>::Error>(map)
            })
            .await?;

        *self.peer_addr_cache.lock() = Some(PeerAddrCache {
            refreshed_at: Instant::now(),
            map: map.clone(),
        });

        Some(map)
    }

    /// Counts each open candidate's funded outgoing channels — channels the peer
    /// itself sources, in the `Open` state, to a third party other than this node
    /// — keyed by chain address.  Computed only when sink demotion is enabled.
    ///
    /// One network-wide `Open`-channel stream (served by the local indexer) is
    /// counted per source; a peer absent from the result has zero outgoing
    /// channels and is a ticket sink.  Counts are restricted to candidate
    /// addresses to bound the returned map.  When the stream is unavailable the
    /// view is empty, so no peer is demoted for a chain read that simply did not
    /// answer.
    async fn fetch_forwarding_view(
        &self,
        chain: &N::ChainApi,
        deadline: Instant,
        open_candidates: &[OpenCandidate],
        min_onward_balance: HoprBalance,
    ) -> ForwardingView {
        let candidate_addrs: HashSet<Address> = open_candidates.iter().map(|c| c.addr).collect();
        if candidate_addrs.is_empty() {
            return ForwardingView::empty();
        }
        let me = *chain.me();

        // Per candidate source, count its usable onward Open channels.  A channel
        // is uniquely keyed by (source, destination), so each surviving edge is a
        // distinct destination — no dedup needed.
        let counts: Option<HashMap<Address, u32>> = self
            .read("stream_channels (forwarding view)", deadline, async {
                let mut counts: HashMap<Address, u32> = HashMap::new();
                let selector = ChannelSelector::default().with_allowed_states(&[ChannelStatusDiscriminants::Open]);
                let mut stream = chain.stream_channels(selector)?;
                while let Some(ch) = stream.next().await {
                    // Count only a candidate's *usable onward* edges: an edge below
                    // one winning-ticket face value cannot fund a hop (a dust ticket
                    // sink is not forwarding-capable), and a channel back to this node
                    // is not an onward hop for a route this node builds.  (The chain
                    // forbids self-loops, so no `source == destination` guard.)
                    if !candidate_addrs.contains(&ch.source) || ch.balance < min_onward_balance || ch.destination == me
                    {
                        continue;
                    }
                    *counts.entry(ch.source).or_insert(0) += 1;
                }
                Ok::<_, <N::ChainApi as ChainReadChannelOperations>::Error>(counts)
            })
            .await;

        counts
            .map(ForwardingView::from_counts)
            .unwrap_or_else(ForwardingView::empty)
    }

    /// Fetches on-chain safe balances for all candidate peers and returns
    /// normalized scores in [0, 1].  Called only when the active selector
    /// requests the `STAKE` signal.
    ///
    /// Peers whose safe address cannot be resolved score `0.0`.
    /// Balance fetches that time out also score `0.0`.
    async fn fetch_stake_view(
        &self,
        chain: &N::ChainApi,
        deadline: Instant,
        close_candidates: &[CloseCandidate],
        open_candidates: &[OpenCandidate],
    ) -> StakeView {
        // Collect all unique chain addresses we need scores for.
        let addresses: HashSet<Address> = close_candidates
            .iter()
            .map(|c| c.channel.destination)
            .chain(open_candidates.iter().map(|c| c.addr))
            .collect();

        if addresses.is_empty() {
            return StakeView::empty();
        }

        // Stream all accounts to build chain_addr → safe_address mapping.
        let safe_map: HashMap<Address, Address> = {
            let accounts = self
                .read("stream_accounts (stake view)", deadline, async {
                    let mut m = HashMap::new();
                    let mut stream = chain.stream_accounts(AccountSelector::default())?;
                    while let Some(account) = stream.next().await {
                        if let Some(safe_addr) = account.safe_address {
                            m.insert(account.chain_addr, safe_addr);
                        }
                    }
                    Ok::<_, <N::ChainApi as ChainReadAccountOperations>::Error>(m)
                })
                .await;
            match accounts {
                Some(m) => m,
                None => return StakeView::empty(),
            }
        };

        // Fetch balances concurrently (≤ 8 in-flight, 500 ms timeout per peer).
        let fetch_timeout = futures_time::time::Duration::from_millis(500);
        let raw_scores: HashMap<Address, f64> = futures::stream::iter(addresses)
            .map(|addr| {
                let safe_addr = safe_map.get(&addr).copied();
                let chain = chain.clone();
                async move {
                    use futures_time::future::FutureExt as _;
                    let Some(safe_addr) = safe_addr else {
                        return (addr, 0.0_f64);
                    };
                    let result = chain.balance::<WxHOPR, _>(safe_addr).timeout(fetch_timeout).await;
                    let amount = match result {
                        Ok(Ok(bal)) => bal.amount().low_u128() as f64,
                        Ok(Err(e)) => {
                            tracing::trace!(%addr, %e, "channel-lifecycle: stake fetch error");
                            0.0
                        }
                        Err(_) => {
                            tracing::trace!(%addr, "channel-lifecycle: stake fetch timeout");
                            0.0
                        }
                    };
                    (addr, amount)
                }
            })
            .buffer_unordered(8)
            .collect()
            .await;

        // Normalize via log1p scale, using the max observed value.
        let max_amount = raw_scores.values().cloned().fold(0.0_f64, f64::max);
        let normalizer = if max_amount > 0.0 {
            max_amount
        } else {
            return StakeView::empty();
        };

        let scores = raw_scores
            .into_iter()
            .map(|(addr, amount)| {
                let score = (amount.ln_1p() / normalizer.ln_1p()).min(1.0);
                (addr, score)
            })
            .collect();

        StakeView::from_scores(scores)
    }

    /// Emit bucket-diversity metrics after each tick snapshot.
    #[allow(unused_variables)]
    fn emit_bucket_metrics(&self, bucket_view: &BucketView, close_candidates: &[CloseCandidate]) {
        #[cfg(all(feature = "telemetry", not(test)))]
        {
            use std::collections::HashSet;

            use super::{
                METRIC_BUCKET_COUNT, METRIC_EFFECTIVE_BUCKETS, METRIC_LATENCY_VARIANCE_MS, METRIC_SUBNET_COUNT,
            };

            METRIC_EFFECTIVE_BUCKETS.set(bucket_view.effective_buckets());

            // Per-cell counts.
            let mut seen_cells = HashSet::new();
            for c in close_candidates {
                if let Some(cell) = bucket_view
                    .cell_for(c.channel.get_id())
                    .filter(|c| seen_cells.insert((*c).clone()))
                {
                    let label = format!("{:?}_{:?}", cell.latency, cell.subnet);
                    METRIC_BUCKET_COUNT.set(&[label.as_str()], bucket_view.cell_count(cell) as f64);
                }
            }

            // Latency variance (ms) across all open channels.
            let latencies_ms: Vec<f64> = close_candidates
                .iter()
                .filter_map(|c| c.edge_info.average_latency)
                .map(|d| d.as_secs_f64() * 1000.0)
                .collect();
            if !latencies_ms.is_empty() {
                let n = latencies_ms.len() as f64;
                let mean = latencies_ms.iter().sum::<f64>() / n;
                let variance = latencies_ms.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
                METRIC_LATENCY_VARIANCE_MS.set(variance);
            } else {
                METRIC_LATENCY_VARIANCE_MS.set(0.0);
            }

            // Distinct subnet count.
            let subnets: HashSet<String> = close_candidates
                .iter()
                .filter_map(|c| bucket_view.cell_for(c.channel.get_id()))
                .filter(|cell| !matches!(cell.subnet, SubnetBucket::Unknown))
                .map(|cell| format!("{:?}", cell.subnet))
                .collect();
            METRIC_SUBNET_COUNT.set(subnets.len() as f64);
        }
    }

    /// Publish the wxHOPR held by all open channels together.  Called on every successful
    /// tick before the fund pass, so the figure is fresh even when the pass is skipped for
    /// lack of chain reads.
    #[allow(unused_variables)]
    fn emit_channel_balance_metrics(&self, open_channels: &[&ChannelEntry]) {
        #[cfg(all(feature = "telemetry", not(test)))]
        super::METRIC_CHANNELS_BALANCE_SUM.set(base_units(total_channel_balance(open_channels)));
    }

    /// Emit per-axis score averages across open candidates, but only when the
    /// multi-objective selector is active.
    #[allow(unused_variables)]
    fn emit_score_axis_metrics(&self, ctx: &SelectorContext<'_>) {
        #[cfg(all(feature = "telemetry", not(test)))]
        {
            use super::METRIC_SCORE_AXIS;

            let Some(mo_cfg) = self.cfg.selector.multi_objective_config() else {
                for axis in &["latency", "trust", "stake", "anon_penalty"] {
                    METRIC_SCORE_AXIS.set(&[axis], 0.0);
                }
                return;
            };

            if ctx.open_candidates.is_empty() {
                for axis in &["latency", "trust", "stake", "anon_penalty"] {
                    METRIC_SCORE_AXIS.set(&[axis], 0.0);
                }
                return;
            }

            let n = ctx.open_candidates.len() as f64;
            let mut sum_lat = 0.0_f64;
            let mut sum_trust = 0.0_f64;
            let mut sum_stake = 0.0_f64;
            let mut sum_anon = 0.0_f64;

            for c in ctx.open_candidates {
                let lat = match LatencyBucket::from_latency(c.edge_info.average_latency) {
                    LatencyBucket::VeryFast => 1.0,
                    LatencyBucket::Fast => 0.75,
                    LatencyBucket::Medium => 0.50,
                    LatencyBucket::Slow => 0.25,
                    LatencyBucket::VerySlow => 0.0,
                };
                let w = &mo_cfg.weights;
                // Absent ticket data counts as zero here: this is telemetry, not
                // an absolute-threshold decision, so it mirrors the multi-objective
                // trust-score ranking rather than the eligibility-gate renormalization above.
                let trust = w.trust_probe * c.edge_info.probe_score()
                    + w.trust_ack * c.edge_info.ack_score()
                    + w.trust_ticket * c.ticket_score.unwrap_or(0.0);
                let stake = ctx.stake_view.score(&c.addr);
                let cell = BucketCell {
                    latency: LatencyBucket::from_latency(c.edge_info.average_latency),
                    subnet: c.subnet.clone(),
                };
                let anon_penalty = ctx.bucket_view.bucket_coverage(&cell);

                sum_lat += lat;
                sum_trust += trust;
                sum_stake += stake;
                sum_anon += anon_penalty;
            }

            METRIC_SCORE_AXIS.set(&["latency"], sum_lat / n);
            METRIC_SCORE_AXIS.set(&["trust"], sum_trust / n);
            METRIC_SCORE_AXIS.set(&["stake"], sum_stake / n);
            METRIC_SCORE_AXIS.set(&["anon_penalty"], sum_anon / n);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        sync::Arc,
        time::{Duration, Instant},
    };

    use anyhow::Context as _;
    use bytesize::ByteSize;
    use dashmap::DashMap;
    use futures::StreamExt as _;
    use hex_literal::hex;
    use hopr_api::{
        PeerId,
        chain::{
            AccountSelector, ChainEvent, ChainEvents, ChainReadAccountOperations, ChainReadChannelOperations,
            ChainReadSafeOperations, ChainWriteAccountOperations, ChannelSelector, HoprChainApi, SafeSelector,
        },
        graph::NetworkGraphView as _,
        node::{
            ActionableEvent, ActionableEventDiscriminant, ActionableEventSource, ComponentStatus,
            ComponentStatusReporter, EventWaitResult, HasChainApi, HasGraphView, HasNetworkView, NodeOnchainIdentity,
            PacketTransport,
        },
        types::{
            crypto::{
                keypairs::Keypair,
                prelude::{ChainKeypair, OffchainPublicKey},
            },
            internal::prelude::{ChannelEntry, ChannelStatus, WinningProbability},
            primitive::prelude::{Address, BytesRepresentable, HoprBalance, XDaiBalance},
        },
    };

    use super::super::{ChannelLifecycleStrategyInner, config::ResolvedFunding, *};
    // `super` here is `pipeline`; `super::super` is `channel_lifecycle`.
    // Private items (ChannelLifecycleStrategyInner, OpenAttempt) are accessible from
    // descendant modules.
    use super::{
        OpenAttempt, base_units, channels_at_or_below, proactive_fund_needed, projected_in_flight_drain,
        topup_with_drain, total_channel_balance,
    };
    use crate::{
        errors::StrategyError,
        strategy::{Strategy as _, StrategyState},
        testing::{BlokliTestStateBuilder, ChainOp, Fault, create_test_blokli_connector},
    };

    /// Lease duration for tests that seed in-flight slots directly.  Long
    /// enough that nothing expires mid-test.
    const TEST_LEASE: Duration = Duration::from_secs(3600);

    /// Build a [`ResolvedFunding`] directly from wxHOPR amounts for use in
    /// `try_open_channel` unit tests that bypass the pipeline.
    fn make_resolved(lower: HoprBalance, topup: HoprBalance, initial: HoprBalance) -> ResolvedFunding {
        ResolvedFunding {
            lower_balance_threshold: lower,
            topup_balance: topup,
            initial_balance: initial,
            // face_value == topup makes a top-up exactly one whole ticket, so the
            // partial-funding path only ever funds the full amount or nothing —
            // the all-or-nothing behaviour these pass-level unit tests were written
            // against. Tests exercising partial funding set economics explicitly.
            face_value: topup,
        }
    }

    /// [`TickFunding`] with no transaction time, for `try_open_channel` tests
    /// that do not exercise the drain projection.
    fn no_drain_tick_funding(funding: ResolvedFunding) -> TickFunding {
        TickFunding {
            funding,
            est_tx_secs: 0.0,
            min_ticket_price_wei: 0.0,
        }
    }

    lazy_static::lazy_static! {
        static ref BOB_KP: ChainKeypair = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))
        .expect("test keypair");
        static ref ALICE: Address = hex!("18f8ae833c85c51fbeba29cef9fbfb53b3bad950").into();
        static ref BOB: Address = BOB_KP.public().to_address();
        static ref CHRIS: Address = hex!("b6021e0860dd9d96c9ff0a73e2e5ba3a466ba234").into();
        static ref DAVE: Address = hex!("68499f50ff68d523385dc60686069935d17d762a").into();
    }

    struct TestTransport;
    impl PacketTransport for TestTransport {
        fn packet_payload_size() -> usize {
            1036
        }
    }

    /// Minimal node wrapper — same pattern as in auto_funding tests.
    /// The second field is a shared stub graph, the third a stub network view — see
    /// their own doc comments for how tests configure them.  Constructed via
    /// `ChainNode::new` for the common case (empty graph, no connected peers),
    /// `ChainNode::with_graph` for a custom graph, or `ChainNode::with_graph_and_network`
    /// for both.
    struct ChainNode<C>(C, Arc<StubGraph>, StubNetworkView);

    impl<C> ChainNode<C> {
        fn new(chain: C) -> Self {
            ChainNode(chain, Arc::new(StubGraph::default()), StubNetworkView::default())
        }

        fn with_graph(chain: C, graph: Arc<StubGraph>) -> Self {
            ChainNode(chain, graph, StubNetworkView::default())
        }

        fn with_graph_and_network(chain: C, graph: Arc<StubGraph>, network: StubNetworkView) -> Self {
            ChainNode(chain, graph, network)
        }
    }

    impl<C> HasChainApi for ChainNode<C>
    where
        C: HoprChainApi + ComponentStatusReporter + Clone + Send + Sync + 'static,
    {
        type ChainApi = C;
        type ChainError = <C as HoprChainApi>::ChainError;

        fn identity(&self) -> &NodeOnchainIdentity {
            static IDENTITY: std::sync::OnceLock<NodeOnchainIdentity> = std::sync::OnceLock::new();
            IDENTITY.get_or_init(NodeOnchainIdentity::default)
        }

        fn chain_api(&self) -> &C {
            &self.0
        }

        fn status(&self) -> ComponentStatus {
            self.0.component_status()
        }

        fn wait_for_on_chain_event<F>(
            &self,
            _predicate: F,
            _context: String,
            _timeout: Duration,
        ) -> EventWaitResult<<C as HoprChainApi>::ChainError, <C as HoprChainApi>::ChainError>
        where
            F: Fn(&ChainEvent) -> bool + Send + Sync + 'static,
        {
            unimplemented!("tests do not call wait_for_on_chain_event")
        }
    }

    impl<C> ActionableEventSource for ChainNode<C>
    where
        C: ChainEvents + Send + Sync + 'static,
    {
        fn subscribe_to_actionable_events(
            &self,
            _filter: Option<&[ActionableEventDiscriminant]>,
        ) -> Result<futures::stream::BoxStream<'static, ActionableEvent>, String> {
            Ok(self
                .0
                .subscribe()
                .map_err(|e| e.to_string())?
                .map(ActionableEvent::Chain)
                .boxed())
        }
    }

    /// Programmable stub network view.  Empty by default (`connected_peers()` returns
    /// nothing) — the same behavior the previous unit-struct always had.  Tests that
    /// need a peer to appear connected use `connect`, mirroring `StubGraph::insert_edge`.
    #[derive(Clone, Default)]
    struct StubNetworkView {
        connected: Arc<DashMap<PeerId, ()>>,
    }

    impl StubNetworkView {
        fn connect(&self, peer: PeerId) {
            self.connected.insert(peer, ());
        }
    }

    impl hopr_api::network::NetworkView for StubNetworkView {
        fn listening_as(&self) -> HashSet<hopr_api::Multiaddr> {
            HashSet::new()
        }

        fn multiaddress_of(&self, _peer: &PeerId) -> Option<HashSet<hopr_api::Multiaddr>> {
            None
        }

        fn discovered_peers(&self) -> HashSet<PeerId> {
            HashSet::new()
        }

        fn connected_peers(&self) -> HashSet<PeerId> {
            self.connected.iter().map(|e| *e.key()).collect()
        }

        fn is_connected(&self, peer: &PeerId) -> bool {
            // Unconfigured (no peer marked connected) means "connectivity is not
            // under test": report every peer connected, so the connectivity close
            // trigger stays inert unless a test opts in via `connect`. Once any peer
            // is marked, fall back to exact membership.
            self.connected.is_empty() || self.connected.contains_key(peer)
        }

        fn health(&self) -> hopr_api::network::Health {
            hopr_api::network::Health::Red
        }

        fn subscribe_network_events(
            &self,
        ) -> impl futures::Stream<Item = hopr_api::network::NetworkEvent> + Send + 'static {
            futures::stream::pending()
        }
    }

    impl<C> HasNetworkView for ChainNode<C>
    where
        C: HoprChainApi + ComponentStatusReporter + Clone + Send + Sync + 'static,
    {
        type NetworkView = StubNetworkView;

        fn network_view(&self) -> &Self::NetworkView {
            &self.2
        }

        fn status(&self) -> ComponentStatus {
            ComponentStatus::Ready
        }
    }

    /// Programmable stub graph.  By default all edge queries return `None`
    /// (behaviour identical to the former unit-struct).  Tests that need
    /// configurable edges use `insert_edge` to pre-populate the map.
    #[derive(Clone, Default)]
    struct StubGraph {
        edges: Arc<DashMap<(OffchainPublicKey, OffchainPublicKey), StubEdge>>,
    }

    impl StubGraph {
        fn insert_edge(&self, src: OffchainPublicKey, dest: OffchainPublicKey, edge: StubEdge) {
            self.edges.insert((src, dest), edge);
        }
    }

    impl hopr_api::graph::NetworkGraphView for StubGraph {
        type NodeId = OffchainPublicKey;
        type Observed = StubEdge;

        fn ticket_face_value(&self) -> Option<hopr_api::graph::traits::Balance> {
            None
        }

        fn path_slot(&self, _key: &OffchainPublicKey) -> Option<u64> {
            None
        }

        fn node_count(&self) -> usize {
            0
        }

        fn contains_node(&self, _key: &OffchainPublicKey) -> bool {
            false
        }

        fn nodes(&self) -> futures::stream::BoxStream<'static, OffchainPublicKey> {
            Box::pin(futures::stream::empty())
        }

        fn edge(&self, src: &OffchainPublicKey, dest: &OffchainPublicKey) -> Option<StubEdge> {
            self.edges.get(&(*src, *dest)).map(|v| v.clone())
        }

        fn identity(&self) -> &OffchainPublicKey {
            static KEY: std::sync::OnceLock<OffchainPublicKey> = std::sync::OnceLock::new();
            KEY.get_or_init(|| {
                use hopr_api::types::crypto::keypairs::Keypair as _;
                *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(&[1u8; 32])
                    .expect("test key")
                    .public()
            })
        }
    }

    impl hopr_api::graph::NetworkGraphConnectivity for StubGraph {
        type NodeId = OffchainPublicKey;
        type Observed = StubEdge;

        fn connected_edges(&self) -> Vec<(OffchainPublicKey, OffchainPublicKey, StubEdge)> {
            Vec::new()
        }

        fn reachable_edges(&self) -> Vec<(OffchainPublicKey, OffchainPublicKey, StubEdge)> {
            Vec::new()
        }
    }

    impl hopr_api::graph::NetworkGraphTraverse for StubGraph {
        type NodeId = OffchainPublicKey;
        type Observed = StubEdge;

        fn simple_paths<V: hopr_api::graph::ValueFn<Weight = StubEdge>>(
            &self,
            _source: &OffchainPublicKey,
            _destination: &OffchainPublicKey,
            _length: usize,
            _take_count: Option<usize>,
            _value_fn: V,
        ) -> Vec<(Vec<OffchainPublicKey>, [u64; 5], V::Value)> {
            Vec::new()
        }

        fn simple_paths_from<V: hopr_api::graph::ValueFn<Weight = StubEdge>>(
            &self,
            _source: &OffchainPublicKey,
            _length: usize,
            _take_count: Option<usize>,
            _value_fn: V,
        ) -> Vec<(Vec<OffchainPublicKey>, [u64; 5], V::Value)> {
            Vec::new()
        }

        fn simple_loopback_to_self(
            &self,
            _length: usize,
            _take_count: Option<usize>,
        ) -> Vec<(Vec<OffchainPublicKey>, [u64; 5])> {
            Vec::new()
        }
    }

    #[derive(Clone)]
    struct StubEdge {
        last_update: Duration,
        score: f64,
        immediate: Option<StubMeasurement>,
    }

    impl Default for StubEdge {
        fn default() -> Self {
            Self {
                last_update: Duration::ZERO,
                score: 0.5,
                immediate: None,
            }
        }
    }

    impl hopr_api::graph::EdgeObservableRead for StubEdge {
        type ImmediateMeasurement = StubMeasurement;
        type IntermediateMeasurement = StubMeasurement;

        fn last_update(&self) -> Duration {
            self.last_update
        }

        fn immediate_qos(&self) -> Option<&Self::ImmediateMeasurement> {
            self.immediate.as_ref()
        }

        fn intermediate_qos(&self) -> Option<&Self::IntermediateMeasurement> {
            None
        }

        fn score(&self) -> Option<f64> {
            Some(self.score)
        }
    }

    impl hopr_api::graph::traits::EdgeObservableWrite for StubEdge {
        fn record(&mut self, _measurement: hopr_api::graph::traits::EdgeWeightType) {}
    }

    #[derive(Clone)]
    struct StubMeasurement {
        score: Option<f64>,
    }

    impl hopr_api::graph::EdgeLinkObservable for StubMeasurement {
        fn record(&mut self, _: hopr_api::graph::traits::EdgeTransportMeasurement) {}

        fn average_latency(&self) -> Option<Duration> {
            None
        }

        fn average_probe_rate(&self) -> Option<f64> {
            None
        }

        fn score(&self) -> Option<f64> {
            self.score
        }
    }

    impl hopr_api::graph::traits::EdgeNetworkObservableRead for StubMeasurement {
        fn is_connected(&self) -> Option<bool> {
            None
        }
    }

    impl hopr_api::graph::EdgeImmediateProtocolObservable for StubMeasurement {
        fn ack_rate(&self) -> Option<f64> {
            None
        }
    }

    impl hopr_api::graph::traits::EdgeProtocolObservable for StubMeasurement {
        fn balance(&self) -> Option<hopr_api::graph::traits::Balance> {
            None
        }
    }

    impl<C> HasGraphView for ChainNode<C>
    where
        C: HoprChainApi + ComponentStatusReporter + Clone + Send + Sync + 'static,
    {
        type Graph = StubGraph;

        fn graph(&self) -> &Self::Graph {
            self.1.as_ref()
        }

        fn status(&self) -> ComponentStatus {
            ComponentStatus::Ready
        }
    }

    impl<C: PacketTransport> PacketTransport for ChainNode<C> {
        fn packet_payload_size() -> usize {
            C::packet_payload_size()
        }
    }

    async fn register_test_safe<C>(chain: &C, node_addr: Address) -> anyhow::Result<()>
    where
        C: HoprChainApi + ChainReadAccountOperations + ChainWriteAccountOperations,
    {
        let account = chain
            .stream_accounts(AccountSelector::default().with_chain_key(node_addr))?
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("missing account for {node_addr}"))?;
        let safe = account
            .safe_address
            .ok_or_else(|| anyhow::anyhow!("missing safe for {node_addr}"))?;
        chain.register_safe(&safe).await?.await?;
        Ok(())
    }

    #[tokio::test]
    async fn default_config_should_have_sensible_values() {
        let cfg = ChannelLifecycleConfig::default();
        assert_eq!(cfg.population.min_open_channels, 5);
        assert_eq!(cfg.population.target_open_channels, 8);
        assert!(cfg.finalizer.enabled);
        assert!(cfg.proactive_funding.enabled);
        assert_eq!(cfg.eligibility.min_peer_quality_score, 0.5);
    }

    #[tokio::test]
    async fn strategy_should_fund_channel_below_threshold() -> anyhow::Result<()> {
        let initial_balance = HoprBalance::from(2_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(2_u32) // below threshold of 3
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let node = Arc::new(ChainNode::new(Arc::clone(&connector)));

        // With the Blokli sim's default ticket price of "1 wxHOPR" and win_prob = 1.0,
        // ByteSize::b(1) resolves to 1 packet × 1 wxHOPR × 3 hops = 3 wxHOPR.
        // The channel has balance 2 wei ≪ 3 wxHOPR → triggers funding.
        // The safe has 1000 wxHOPR ≫ 3 wxHOPR topup → topup is affordable.
        let cfg = ChannelLifecycleConfig {
            tick_interval: Duration::from_millis(100),
            jitter: Duration::ZERO,
            funding: FundingConfig {
                lower_capacity_threshold: ByteSize::b(1),
                topup_capacity: ByteSize::b(1),
                ..Default::default()
            },
            restart: RestartGuardConfig {
                startup_observation_period: Duration::ZERO,
                startup_close_grace_period: Duration::ZERO,
            },
            ..Default::default()
        };

        let mut strategy: Box<dyn crate::strategy::Strategy + Send> = ChannelLifecycleStrategy::new(cfg).build(node)?;

        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        // Drive at least one full pipeline pass so the fund-pass has a chance
        // to submit a `fund_channel` tx and the chain layer to confirm it.
        tokio::time::sleep(Duration::from_secs(1)).await;
        handle.abort();
        let _ = handle.await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels for BOB")?
            .collect()
            .await;

        assert!(
            channels.iter().any(|c| c.balance > initial_balance),
            "expected the under-funded channel to be topped up; got {channels:?}"
        );

        Ok(())
    }

    /// Regression for #34: with no configured floor left, the fund pass gates on
    /// exactly what it spends. A safe holding less than one top-up must leave an
    /// underfunded channel alone, and the strategy must report `Degraded` — not a
    /// threshold that happened to be set high, but genuine affordability.
    #[tokio::test]
    async fn fund_pass_should_skip_and_degrade_when_the_safe_cannot_afford_one_topup() -> anyhow::Result<()> {
        let initial_balance = HoprBalance::from(2_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(2_u32) // below threshold of 3
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                // One wxHOPR short of the 3 wxHOPR the topup resolves to.
                HoprBalance::new_base(1),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        // Same economics as `strategy_should_fund_channel_below_threshold`:
        // topup_capacity = 1 byte → 3 wxHOPR at the sim's default ticket price/win_prob.
        let cfg = ChannelLifecycleConfig {
            funding: FundingConfig {
                lower_capacity_threshold: ByteSize::b(1),
                topup_capacity: ByteSize::b(1),
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));
        inner.run_pipeline().await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels for BOB")?
            .collect()
            .await;
        assert!(
            channels.iter().all(|c| c.balance == initial_balance),
            "the underfunded channel must be left untouched; got {channels:?}"
        );
        assert_eq!(
            inner.state(),
            StrategyState::Degraded,
            "safe is short of the one top-up it wants to make"
        );

        Ok(())
    }

    /// Regression for hoprnet#8475: a safe can hold plenty of wxHOPR balance yet have
    /// too small an allowance granted to the HoprChannels contract. A balance-only
    /// affordability check would pass and dispatch a fund tx that then reverts
    /// on-chain every tick, spamming "funding tx failed" warnings. The budget must be
    /// capped at the allowance so the fund pass skips and reports `Degraded`, exactly
    /// as it already does for an insufficient balance.
    #[tokio::test]
    async fn fund_pass_should_skip_and_degrade_when_the_safe_allowance_is_too_small() -> anyhow::Result<()> {
        let initial_balance = HoprBalance::from(2_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(2_u32) // below threshold of 3
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        // Mirrors `BlokliTestStateBuilder::with_generated_accounts`'s own derivation
        // of a generated safe address, so the allowance override below lands on
        // BOB's actual safe rather than an unrelated address.
        let bob_safe_address: Address = {
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*BOB).as_ref()]).hash();
            Address::new(&pseudo.as_ref()[0..Address::SIZE])
        };

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                // Balance alone is ample for the 3 wxHOPR topup...
                HoprBalance::new_base(1000),
            )
            // ...but the allowance to HoprChannels is one wxHOPR short of it.
            .with_safe_allowances([(bob_safe_address, HoprBalance::new_base(1))])
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        // Guards against the derivation above drifting from a future hopr-utilities
        // release: if it ever stops matching, the allowance override silently lands
        // on the wrong address and this test would otherwise pass for the wrong reason.
        let registered_safe = connector
            .safe_info(SafeSelector::NodeAddress(*BOB))
            .await?
            .context("BOB's safe must be registered")?;
        assert_eq!(
            registered_safe.address, bob_safe_address,
            "derived safe address must match the one `with_generated_accounts` actually assigned to BOB"
        );

        let cfg = ChannelLifecycleConfig {
            funding: FundingConfig {
                lower_capacity_threshold: ByteSize::b(1),
                topup_capacity: ByteSize::b(1),
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));
        inner.run_pipeline().await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels for BOB")?
            .collect()
            .await;
        assert!(
            channels.iter().all(|c| c.balance == initial_balance),
            "the underfunded channel must be left untouched when the allowance is too small; got {channels:?}"
        );
        assert_eq!(
            inner.state(),
            StrategyState::Degraded,
            "safe allowance is short of the one top-up it wants to make"
        );

        Ok(())
    }

    /// A safe that cannot afford a full top-up but holds at least one winning-ticket
    /// face value must still fund a needy channel with the largest whole number of
    /// face values it can supply, keeping the channel issuing tickets rather than
    /// stranding both it and the leftover safe balance. The strategy still reports
    /// `Degraded`, because a partial top-up leaves demand unmet.
    ///
    /// The channel sits *at* one face value (3 wxHOPR): needy (below the top-up
    /// target) but still usable, so the fund pass owns it. A channel below face
    /// value is instead the consolidation pass's (hopr-strategy#85).
    #[tokio::test]
    async fn fund_pass_partially_tops_up_when_the_safe_cannot_afford_a_full_topup() -> anyhow::Result<()> {
        let start_balance = HoprBalance::new_base(3); // one face value: needy but usable

        let c1 = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(start_balance.amount())
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                // Between one face value (3 wxHOPR) and a full top-up (6 wxHOPR):
                // enough for exactly one more whole winning ticket, not two.
                HoprBalance::new_base(4),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        // 1037 bytes = 2 packets at a 1036-byte payload → topup = 2 × 3 = 6 wxHOPR,
        // while one face value (the fund quantum) stays 3 wxHOPR.
        let cfg = ChannelLifecycleConfig {
            funding: FundingConfig {
                lower_capacity_threshold: ByteSize::b(1),
                topup_capacity: ByteSize::b(1037),
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));
        inner.run_pipeline().await;
        assert_eq!(
            inner.state(),
            StrategyState::Degraded,
            "a partial top-up leaves demand unmet, so the strategy stays Degraded"
        );

        // `try_fund_channel` only *submits* the tx; let the spawned task run and the
        // zero-delay simulator confirm before reading the channel back.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels for BOB")?
            .collect()
            .await;
        let funded = channels.first().context("BOB channel missing after fund pass")?;
        assert_eq!(
            funded.balance,
            start_balance + HoprBalance::new_base(3),
            "channel must receive exactly one whole face value (3 wxHOPR), not a full 6 wxHOPR top-up; got {funded:?}"
        );

        Ok(())
    }

    // ── Drain-aware top-ups (hoprnet/hoprnet#8080) ───────────────────────────

    /// The concrete chain connector the drain tests drive the strategy through.
    type DrainConnector =
        crate::testing::TestChainConnector<crate::testing::BlokliTestClient<crate::testing::FullStateEmulator>>;

    /// One open BOB→ALICE channel staked `balance` wei on a chain where one
    /// winning ticket is worth `1 × 3 / 0.5 = 6` wei, with the Safe holding
    /// `safe` wei. The test connector reports a 5 s typical transaction time.
    async fn drain_scenario(
        balance: HoprBalance,
        safe: HoprBalance,
    ) -> anyhow::Result<(Arc<DrainConnector>, ChannelEntry)> {
        drain_scenario_with_announce(balance, safe, false).await
    }

    /// Like [`drain_scenario`], but with announced accounts so the open pass's
    /// `public_only` account stream can resolve an open candidate.
    async fn drain_scenario_announced(
        balance: HoprBalance,
        safe: HoprBalance,
    ) -> anyhow::Result<(Arc<DrainConnector>, ChannelEntry)> {
        drain_scenario_with_announce(balance, safe, true).await
    }

    async fn drain_scenario_with_announce(
        balance: HoprBalance,
        safe: HoprBalance,
        announced: bool,
    ) -> anyhow::Result<(Arc<DrainConnector>, ChannelEntry)> {
        let channel = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(balance.amount())
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&[&*ALICE, &*BOB, &*CHRIS], announced, XDaiBalance::new_base(1), safe)
            .with_ticket_price(HoprBalance::from(1_u32))
            .with_minimum_win_prob(WinningProbability::try_from_f64(0.5)?)
            .with_channels([channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;
        Ok((connector, channel))
    }

    /// Drain-test economics. Ticket price 1 wei and win probability 0.5 make one
    /// winning-ticket face value `1 × 3 / 0.5 = 6` wei. A `topup_capacity` of
    /// three 1036-byte packets resolves to 9 wei, rounded up to two whole face
    /// values = 12 wei; `lower_capacity_threshold` of one packet resolves to 6 wei.
    fn drain_cfg(proactive_enabled: bool) -> ChannelLifecycleConfig {
        let mut cfg = ChannelLifecycleConfig {
            funding: FundingConfig {
                topup_capacity: ByteSize::b(3 * 1036),
                lower_capacity_threshold: ByteSize::b(1036),
                ..Default::default()
            },
            ..Default::default()
        };
        cfg.population.min_open_channels = 1;
        cfg.population.target_open_channels = 1;
        cfg.restart.startup_observation_period = Duration::ZERO;
        cfg.restart.startup_close_grace_period = Duration::ZERO;
        cfg.proactive_funding.enabled = proactive_enabled;
        cfg.proactive_funding.depletion_lookback = Duration::from_secs(10);
        cfg.proactive_funding.safety_margin = 1.5;
        cfg
    }

    /// Seeds the observation a tick or event compares against: `prev_balance`
    /// wei, `age` ago. The 10 s lookback caps the window, so any `age` above it
    /// yields the same exact drain rate.
    fn seed_observation<N>(
        inner: &ChannelLifecycleStrategyInner<N>,
        channel: &ChannelEntry,
        prev_balance: HoprBalance,
        age: Duration,
    ) {
        inner.last_observed.insert(
            *channel.get_id(),
            ChannelObservation {
                balance: prev_balance,
                ticket_index: channel.ticket_index,
                at: Instant::now() - age,
                closed: false,
            },
        );
    }

    /// Reads back the single channel BOB has to ALICE.
    async fn read_single_channel(connector: &DrainConnector) -> anyhow::Result<ChannelEntry> {
        connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels for BOB")?
            .next()
            .await
            .context("BOB channel missing after fund pass")
    }

    /// Reads back BOB's channel to `dest`.
    async fn read_channel(connector: &DrainConnector, dest: Address) -> anyhow::Result<ChannelEntry> {
        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels for BOB")?
            .collect()
            .await;
        channels
            .into_iter()
            .find(|ch| ch.destination == dest)
            .context("channel missing after fund pass")
    }

    /// Two needy BOB channels under the drain-test economics: ALICE at
    /// `alice_balance` wei (below the 6-wei threshold and seeded to drain) and
    /// CHRIS at 6 wei (at the threshold, no drain). Both want the 12-wei
    /// configured top-up; ALICE's projection wants 24 wei.
    async fn two_needy_channels(
        alice_balance: HoprBalance,
        safe: HoprBalance,
    ) -> anyhow::Result<(Arc<DrainConnector>, ChannelEntry, ChannelEntry)> {
        let alice = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .balance(alice_balance)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;
        let chris = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .balance(HoprBalance::from(6_u32))
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&[&*ALICE, &*BOB, &*CHRIS], false, XDaiBalance::new_base(1), safe)
            .with_ticket_price(HoprBalance::from(1_u32))
            .with_minimum_win_prob(WinningProbability::try_from_f64(0.5)?)
            .with_channels([alice, chris])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;
        Ok((connector, alice, chris))
    }

    /// hoprnet/hoprnet#8080: a channel draining while the funding transaction is
    /// in flight must be topped up by the configured amount plus that drain, the
    /// extra rounded up to whole winning-ticket face values.
    ///
    /// One face value is 6 wei, `topup_balance` is 12 wei and the lower threshold
    /// is 6 wei. The channel holds 12 wei, above the threshold, and held 24 wei
    /// when first observed 60 s ago. The 10 s lookback caps the window, so the
    /// balance drain rate is 12 / 10 = 1.2 wei/s; the test chain reports a 5 s
    /// transaction time and the margin is 1.5, projecting 1.2 × 5 × 1.5 = 9 wei.
    /// That is 1.5 face values, so the extra rounds up to 12 wei and the top-up is
    /// 12 + 12 = 24 wei, leaving the channel at 36 wei.
    ///
    /// Forgetting the safety margin would project 6 wei (one face value, extra
    /// 6), and rounding the extra down would also fund 12 + 6 = 18: both fail.
    #[tokio::test]
    async fn fund_pass_adds_the_projected_in_flight_drain_rounded_up_to_face_values() -> anyhow::Result<()> {
        let start = HoprBalance::from(12_u32);
        let (connector, channel) = drain_scenario(start, HoprBalance::from(1000_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));
        seed_observation(
            &inner,
            &channel,
            start + HoprBalance::from(12_u32),
            Duration::from_secs(60),
        );

        inner.run_pipeline().await;

        // `try_fund_channel` only *submits* the tx; let the spawned task run and the
        // zero-delay simulator confirm before reading the channel back.
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(24_u32),
            "top-up must be 12 (configured) + 12 (9 wei of drain rounded up to two 6-wei face values)"
        );

        Ok(())
    }

    /// A channel with no observed drain gets exactly the configured top-up: the
    /// extra is zero, not a face value conjured from nothing.
    #[tokio::test]
    async fn fund_pass_adds_no_extra_when_the_channel_is_not_draining() -> anyhow::Result<()> {
        let start = HoprBalance::from(6_u32); // at the 6-wei threshold
        let (connector, channel) = drain_scenario(start, HoprBalance::from(1000_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));
        // Same balance 60 s ago: no drain to project.
        seed_observation(&inner, &channel, start, Duration::from_secs(60));

        inner.run_pipeline().await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(12_u32),
            "no drain means exactly the configured 12-wei top-up"
        );

        Ok(())
    }

    /// With proactive funding disabled the drain is ignored entirely: a
    /// below-threshold channel still gets exactly `topup_balance`.
    #[tokio::test]
    async fn fund_pass_keeps_the_configured_topup_when_proactive_funding_is_disabled() -> anyhow::Result<()> {
        let start = HoprBalance::from(6_u32); // at the 6-wei threshold
        let (connector, channel) = drain_scenario(start, HoprBalance::from(1000_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(false), Arc::clone(&connector));
        // The same 12-wei drain the enabled test projects 9 wei from; it must be ignored.
        seed_observation(
            &inner,
            &channel,
            start + HoprBalance::from(12_u32),
            Duration::from_secs(60),
        );

        inner.run_pipeline().await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(12_u32),
            "disabled proactive funding must not add a drain extra"
        );

        Ok(())
    }

    /// The balance-decrease event applies the same look-ahead as the tick: a
    /// channel still above its threshold but projected to fall below it while
    /// the funding transaction is in flight is funded immediately, sized with
    /// the drain extra. The handler reuses the transaction time and ticket price
    /// cached by the tick instead of reading them from the chain.
    #[tokio::test]
    async fn balance_decrease_event_funds_a_channel_the_projected_drain_would_push_below_threshold()
    -> anyhow::Result<()> {
        let start = HoprBalance::from(12_u32);
        let (connector, channel) = drain_scenario(start, HoprBalance::from(1000_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));

        // Populate the tick-resolved economics, transaction time (5 s) and ticket
        // price (1 wei) the handler reuses. The channel is above the threshold and
        // has no prior observation, so this tick funds nothing.
        inner.run_pipeline().await;
        assert!(
            inner.last_tick_funding.lock().is_some(),
            "the tick must cache its funding inputs for the event handler"
        );
        assert!(
            !inner.fund_in_flight.is_held(channel.get_id()),
            "the warm-up tick must not have funded the channel"
        );

        // Same 12-wei drain as the tick test: 12 − 9 = 3 wei, below the 6-wei
        // threshold, so the event must fund even though the current balance is above it.
        seed_observation(
            &inner,
            &channel,
            start + HoprBalance::from(12_u32),
            Duration::from_secs(60),
        );
        inner.on_balance_decreased(channel, *BOB).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(24_u32),
            "the event must fund 12 (configured) + 12 (the rounded-up 9-wei drain)"
        );

        Ok(())
    }

    /// A huge projection must not let a noisy event-path observation drain the
    /// safe into one channel: the extra is capped at one configured top-up, so
    /// the full top-up is at most double the configured amount.
    #[test]
    fn topup_with_drain_caps_the_extra_at_one_configured_topup() {
        let funding = ResolvedFunding {
            initial_balance: HoprBalance::from(100_u32),
            topup_balance: HoprBalance::from(12_u32),
            lower_balance_threshold: HoprBalance::from(6_u32),
            face_value: HoprBalance::from(6_u32),
        };

        assert_eq!(
            topup_with_drain(&funding, 1e30),
            funding.topup_balance + funding.topup_balance,
            "a huge projected drain must yield exactly twice the configured top-up, not an unbounded extra"
        );
        assert_eq!(
            topup_with_drain(&funding, f64::INFINITY),
            funding.topup_balance + funding.topup_balance,
            "+inf must saturate to exactly the cap"
        );
        assert_eq!(
            topup_with_drain(&funding, f64::NAN),
            funding.topup_balance,
            "NaN must add nothing"
        );
    }

    /// Regression: when the safe can afford the configured top-up but not the
    /// drain extra, the event path must still fund the largest whole number of
    /// face values it can supply, as it did before the extra existed. Skipping
    /// entirely would leave a channel that the old handler kept alive.
    #[tokio::test]
    async fn balance_decrease_event_partially_tops_up_when_the_safe_cannot_cover_the_extra() -> anyhow::Result<()> {
        let start = HoprBalance::from(12_u32);
        // Exactly the configured 12-wei top-up: enough for the base amount, not
        // for the additional 12 wei the 9-wei drain rounds up to.
        let (connector, channel) = drain_scenario(start, HoprBalance::from(12_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));

        inner.run_pipeline().await;
        assert!(
            !inner.fund_in_flight.is_held(channel.get_id()),
            "the warm-up tick must not have funded the channel"
        );

        seed_observation(
            &inner,
            &channel,
            start + HoprBalance::from(12_u32),
            Duration::from_secs(60),
        );
        inner.on_balance_decreased(channel, *BOB).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(12_u32),
            "the event must still fund the configured 12-wei top-up when only the drain extra is unaffordable"
        );

        Ok(())
    }

    /// The open pass's redirect-to-fund path sizes its top-up with the same
    /// in-flight drain projection as the fund pass and the event path.
    #[tokio::test]
    async fn open_pass_redirect_adds_the_projected_in_flight_drain() -> anyhow::Result<()> {
        // Below the 6-wei threshold, so the open pass redirects it to a top-up.
        let start = HoprBalance::from(3_u32);
        let (connector, channel) = drain_scenario(start, HoprBalance::from(1000_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));

        let resolved = ResolvedFunding {
            initial_balance: HoprBalance::from(10_u32),
            topup_balance: HoprBalance::from(12_u32),
            lower_balance_threshold: HoprBalance::from(6_u32),
            face_value: HoprBalance::from(6_u32),
        };
        // Same 12-wei drain as the tick test: 9 wei projected, rounded up to two
        // 6-wei face values, so the redirect must ask for 12 + 12 = 24 wei.
        let prev_observations = HashMap::from([(
            *channel.get_id(),
            ChannelObservation {
                balance: start + HoprBalance::from(12_u32),
                ticket_index: channel.ticket_index,
                at: Instant::now() - Duration::from_secs(60),
                closed: false,
            },
        )]);

        let tick_funding = TickFunding {
            funding: resolved,
            est_tx_secs: 5.0,
            min_ticket_price_wei: 1.0,
        };
        let result = inner.try_open_channel(
            *ALICE,
            resolved.initial_balance,
            &tick_funding,
            HoprBalance::from(1000_u32),
            &prev_observations,
        );
        assert_eq!(
            result,
            OpenAttempt::Spent(HoprBalance::from(24_u32)),
            "the redirect must spend the configured top-up plus the rounded-up drain"
        );

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(24_u32),
            "on-chain balance must show the drain-aware redirect top-up"
        );

        Ok(())
    }

    /// An open BOB→ALICE channel with the given balance and ticket index, for
    /// direct projection tests.
    fn projection_channel(balance: HoprBalance, ticket_index: u64) -> ChannelEntry {
        ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .balance(balance)
            .ticket_index(ticket_index)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()
            .expect("test channel")
    }

    /// An observation anchored `age` ago.
    fn projection_anchor(balance: HoprBalance, ticket_index: u64, age: Duration) -> ChannelObservation {
        ChannelObservation {
            balance,
            ticket_index,
            at: Instant::now() - age,
            closed: false,
        }
    }

    /// Proactive config for direct projection tests: no margin, 10 s lookback,
    /// unit weights.
    fn projection_cfg() -> ProactiveFundingConfig {
        ProactiveFundingConfig {
            enabled: true,
            safety_margin: 1.0,
            depletion_lookback: Duration::from_secs(10),
            balance_drain_weight: 1.0,
            ticket_index_drain_weight: 1.0,
            ..Default::default()
        }
    }

    /// The balance and ticket-index signals measure the same spend, so the
    /// projection takes their max. Summing them would roughly double-count a
    /// redemption that shows up in both.
    #[test]
    fn drain_signals_are_combined_with_max_not_sum() {
        let cfg = projection_cfg();
        let anchor = projection_anchor(HoprBalance::from(100_u32), 0, Duration::from_secs(10));

        // 50 wei over 10 s = 5 wei/s, projected over 5 s = 25 wei.
        let balance_only = projected_in_flight_drain(
            &cfg,
            &projection_channel(HoprBalance::from(50_u32), 0),
            Some(&anchor),
            5.0,
            2.0,
        );
        assert_eq!(balance_only, 25.0);

        // 10 tickets × 2 wei over 10 s = 2 wei/s, projected over 5 s = 10 wei.
        let ticket_only = projected_in_flight_drain(
            &cfg,
            &projection_channel(HoprBalance::from(50_u32), 10),
            Some(&projection_anchor(
                HoprBalance::from(50_u32),
                0,
                Duration::from_secs(10),
            )),
            5.0,
            2.0,
        );
        assert_eq!(ticket_only, 10.0);

        // Both signals: max(5, 2) = 5 wei/s → 25, not the 35 a sum would give.
        let both = projected_in_flight_drain(
            &cfg,
            &projection_channel(HoprBalance::from(50_u32), 10),
            Some(&anchor),
            5.0,
            2.0,
        );
        assert_eq!(both, 25.0);

        // The ticket signal alone still sizes a top-up: 10 wei of drain is two
        // 6-wei face values.
        let funding = ResolvedFunding {
            initial_balance: HoprBalance::from(100_u32),
            topup_balance: HoprBalance::from(12_u32),
            lower_balance_threshold: HoprBalance::from(6_u32),
            face_value: HoprBalance::from(6_u32),
        };
        assert_eq!(
            topup_with_drain(&funding, ticket_only),
            HoprBalance::from(24_u32),
            "the ticket-index signal alone must size the extra"
        );
    }

    /// A drain observed over less than the transaction time is measured over the
    /// transaction time, not extrapolated from the short window.
    #[test]
    fn drain_window_is_floored_at_the_transaction_time() {
        let cfg = projection_cfg();
        let projected = projected_in_flight_drain(
            &cfg,
            &projection_channel(HoprBalance::from(90_u32), 0),
            Some(&projection_anchor(
                HoprBalance::from(100_u32),
                0,
                Duration::from_secs(1),
            )),
            5.0,
            0.0,
        );

        // 10 wei over the 5 s floor = 2 wei/s, projected over 5 s = 10 wei.
        // A bare 1 s window would project 50.
        assert!((projected - 10.0).abs() < 1e-9, "got {projected}");
    }

    /// A projection that is mathematically exactly two face values must add two,
    /// not three: the ceiling snaps away ULP-scale noise.
    #[test]
    fn a_projection_of_exactly_two_face_values_adds_exactly_two() {
        let funding = ResolvedFunding {
            initial_balance: HoprBalance::from(100_u32),
            topup_balance: HoprBalance::from(12_u32),
            lower_balance_threshold: HoprBalance::from(6_u32),
            face_value: HoprBalance::from(6_u32),
        };
        // Two face values, one ULP high, as the rate arithmetic can leave it.
        let two_faces = 12.0 + 12.0 * f64::EPSILON;
        assert_eq!(
            topup_with_drain(&funding, two_faces),
            funding.topup_balance + HoprBalance::from(12_u32),
            "exactly two face values of drain must add two face values, not three"
        );
    }

    /// The threshold check is integer wei with `<=`, so the boundary does not
    /// drift at realistic 1e18-wei magnitudes.
    #[test]
    fn threshold_comparison_is_integer_wei_at_realistic_magnitude() {
        let one = 1_000_000_000_000_000_000_u128; // 1e18 wei
        let balance = HoprBalance::from(3 * one);
        let threshold = HoprBalance::from(2 * one);

        // Exactly at the boundary: 3e18 − 1e18 = 2e18, and the check is `<=`.
        assert!(proactive_fund_needed(balance, one as f64, threshold));

        // One f64 ULP less drain leaves 2e18 + 128 wei, above the threshold.
        assert!(!proactive_fund_needed(balance, (one - 128) as f64, threshold));
    }

    /// A channel already at the threshold is reactive-funded anyway, and its
    /// top-up still includes the drain projected over the transaction.
    #[tokio::test]
    async fn fund_pass_adds_the_drain_extra_to_a_channel_at_the_threshold() -> anyhow::Result<()> {
        let start = HoprBalance::from(6_u32); // exactly the 6-wei threshold
        let (connector, channel) = drain_scenario(start, HoprBalance::from(1000_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));
        seed_observation(
            &inner,
            &channel,
            start + HoprBalance::from(12_u32),
            Duration::from_secs(60),
        );

        inner.run_pipeline().await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(24_u32),
            "an at-threshold channel must still get the configured top-up plus the rounded-up drain"
        );

        Ok(())
    }

    /// When the safe covers the configured top-up but not the drain extra, the
    /// fund pass funds the whole face values it can without reporting `Degraded`:
    /// the extra is best-effort and deliberately left out of
    /// `required_safe_balance`, so a shortfall in it is not unmet demand.
    #[tokio::test]
    async fn fund_pass_stays_running_when_only_the_drain_extra_is_unaffordable() -> anyhow::Result<()> {
        let start = HoprBalance::from(12_u32);
        // Exactly the configured 12-wei top-up: enough for the base amount, not
        // for the additional 12 wei the 9-wei drain rounds up to.
        let (connector, channel) = drain_scenario(start, HoprBalance::from(12_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));
        seed_observation(
            &inner,
            &channel,
            start + HoprBalance::from(12_u32),
            Duration::from_secs(60),
        );

        inner.run_pipeline().await;
        assert_eq!(
            inner.state(),
            StrategyState::Running,
            "a shortfall only in the best-effort drain extra must not read as Degraded"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_single_channel(&connector).await?.balance,
            start + HoprBalance::from(12_u32),
            "the fund pass must still spend the configured top-up"
        );

        Ok(())
    }

    /// CodeRabbit regression: the safe covers every configured top-up but not
    /// every drain extra. The neediest candidate (ALICE, 5 wei) projects a
    /// 24-wei full top-up; the second (CHRIS, 6 wei) wants only its 12-wei base.
    /// Paying ALICE's extra first would consume CHRIS's base and leave it
    /// unfunded, so the pass must reserve CHRIS's base before paying ALICE's
    /// extra. Both get 12 and the strategy stays `Running`.
    #[tokio::test]
    async fn fund_pass_reserves_later_base_topups_before_paying_an_earlier_drain_extra() -> anyhow::Result<()> {
        let (connector, alice, _chris) =
            two_needy_channels(HoprBalance::from(5_u32), HoprBalance::from(24_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));
        // 5 + 12 wei: the same 12-wei drain the single-channel test projects
        // 9 wei from, so ALICE wants 12 (base) + 12 (rounded-up extra) = 24.
        seed_observation(&inner, &alice, HoprBalance::from(17_u32), Duration::from_secs(60));

        inner.run_pipeline().await;
        assert_eq!(
            inner.state(),
            StrategyState::Running,
            "both configured top-ups fit, so the safe is not short of demand"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_channel(&connector, *ALICE).await?.balance,
            HoprBalance::from(17_u32),
            "ALICE gets its 12-wei base; its extra is not paid out of CHRIS's base"
        );
        assert_eq!(
            read_channel(&connector, *CHRIS).await?.balance,
            HoprBalance::from(18_u32),
            "CHRIS still gets its full 12-wei base"
        );

        Ok(())
    }

    /// With surplus beyond every base top-up, the neediest candidate gets one
    /// face value of its drain extra (12 + 6 = 18) and the later candidate still
    /// gets its full base.
    #[tokio::test]
    async fn fund_pass_pays_a_drain_extra_only_from_surplus_after_reserving_bases() -> anyhow::Result<()> {
        let (connector, alice, _chris) =
            two_needy_channels(HoprBalance::from(5_u32), HoprBalance::from(30_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));
        seed_observation(&inner, &alice, HoprBalance::from(17_u32), Duration::from_secs(60));

        inner.run_pipeline().await;
        assert_eq!(inner.state(), StrategyState::Running);
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            read_channel(&connector, *ALICE).await?.balance,
            HoprBalance::from(23_u32),
            "ALICE gets 12 base + one 6-wei face value of surplus"
        );
        assert_eq!(
            read_channel(&connector, *CHRIS).await?.balance,
            HoprBalance::from(18_u32),
            "CHRIS still gets its full 12-wei base"
        );

        Ok(())
    }

    /// CodeRabbit regression: when `stranded` is true there is no surplus over
    /// demand, so no drain extra may be paid. ALICE (3 wei) is deferred to
    /// consolidation; CHRIS (6 wei, draining) must get only its 12-wei base so
    /// consolidation still has the 3 wei it needs to lift ALICE to face value.
    #[tokio::test]
    async fn stranded_fund_pass_pays_no_drain_extra_so_consolidation_can_lift_a_deferred_channel() -> anyhow::Result<()>
    {
        // required_safe = 12 + 12 = 24, so a 20-wei safe is stranded.
        let (connector, _alice, chris) =
            two_needy_channels(HoprBalance::from(3_u32), HoprBalance::from(20_u32)).await?;
        let inner = fresh_inner_with_chain(drain_cfg(true), Arc::clone(&connector));
        // 6 + 12 wei: the same 12-wei drain, so CHRIS wants 12 + 12 = 24.
        seed_observation(&inner, &chris, HoprBalance::from(18_u32), Duration::from_secs(60));

        inner.run_pipeline().await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            read_channel(&connector, *ALICE).await?.balance,
            HoprBalance::from(6_u32),
            "consolidation must still lift the deferred channel to one face value"
        );
        assert_eq!(
            read_channel(&connector, *CHRIS).await?.balance,
            HoprBalance::from(18_u32),
            "CHRIS gets only its 12-wei base, leaving consolidation the 3 wei it needs"
        );

        Ok(())
    }

    /// CodeRabbit regression: the population-floor open spends from the same
    /// safe budget, so its stake must be reserved before any drain extra. ALICE
    /// gets only her 12-wei base, the open pass still has the 102-wei opening
    /// stake, the floor open to CHRIS goes through, and the strategy stays
    /// `Running`.
    #[tokio::test]
    async fn fund_pass_reserves_the_population_floor_open_before_paying_a_drain_extra() -> anyhow::Result<()> {
        let (connector, alice) = drain_scenario_announced(HoprBalance::from(5_u32), HoprBalance::from(114_u32)).await?;
        let mut cfg = drain_cfg(true);
        // 34 packets × 3 hops × 1 wei = 102 wei, a whole number of 6-wei faces.
        cfg.funding.initial_capacity = ByteSize::b(34 * 1036);
        cfg.population.min_open_channels = 2;
        cfg.population.target_open_channels = 2;

        // Make CHRIS an eligible open peer: a measured edge clears the quality
        // gate, and the stub network reports him connected so the open pass sees
        // the population deficit it must fill.
        let graph = Arc::new(StubGraph::default());
        graph.insert_edge(
            *graph.identity(),
            crate::testing::test_offchain_key(&CHRIS),
            StubEdge::default(),
        );
        let network = StubNetworkView::default();
        network.connect(crate::testing::test_peer_id(&CHRIS));
        let inner = fresh_inner_with_chain_graph_and_network(cfg, Arc::clone(&connector), graph, network);

        seed_observation(&inner, &alice, HoprBalance::from(17_u32), Duration::from_secs(60));

        inner.run_pipeline().await;
        assert_eq!(
            inner.state(),
            StrategyState::Running,
            "the opening stake must stay available, so the open pass is not degraded"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;

        assert_eq!(
            read_channel(&connector, *ALICE).await?.balance,
            HoprBalance::from(17_u32),
            "ALICE gets only her 12-wei base; the 102-wei open reserve is not spent on the extra"
        );
        assert_eq!(
            read_channel(&connector, *CHRIS).await?.balance,
            HoprBalance::from(102_u32),
            "the population-floor open to CHRIS must go through with the reserved stake"
        );

        Ok(())
    }

    /// Back-to-back balance decreases share the tick-owned anchor: the second
    /// event must not re-measure a burst from the first event's balance, which
    /// would inflate its top-up.
    #[tokio::test]
    async fn back_to_back_balance_decreases_do_not_inflate_the_top_up() -> anyhow::Result<()> {
        let start = HoprBalance::from(12_u32);
        let (connector, channel) = drain_scenario(start, HoprBalance::from(1000_u32)).await?;

        // A 60-wei top-up (ten 6-wei face values), so the 2× cap does not bind and
        // an inflated second projection changes the amount.
        let mut cfg = drain_cfg(true);
        cfg.funding.topup_capacity = ByteSize::b(19 * 1036);
        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));

        inner.run_pipeline().await;
        assert!(!inner.fund_in_flight.is_held(channel.get_id()));

        // Anchor 24 wei, 60 s ago. The first decrease to 12 projects 9 wei of
        // drain → 12-wei extra → 72-wei top-up.
        seed_observation(
            &inner,
            &channel,
            start + HoprBalance::from(12_u32),
            Duration::from_secs(60),
        );
        inner.on_balance_decreased(channel, *BOB).await;
        assert_eq!(
            inner.last_observed.get(channel.get_id()).expect("anchor").balance,
            start + HoprBalance::from(12_u32),
            "a balance-decrease event must not move the tick-owned anchor"
        );
        inner.fund_in_flight.release(channel.get_id());

        // The second decrease to 6 still sees the original anchor: 18 wei over
        // the 10 s lookback → 13.5 wei projected → 18-wei extra → 78-wei top-up.
        // Had the first event re-anchored at 12, the second would measure 6 wei
        // over the 5 s floor → 9 wei → 12-wei extra → 72.
        let drained = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(6_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;
        inner.on_balance_decreased(drained, *BOB).await;
        tokio::time::sleep(Duration::from_millis(500)).await;

        // 12 + 72 + 78 = 162; the re-anchoring bug would leave 156.
        assert_eq!(
            read_single_channel(&connector).await?.balance,
            HoprBalance::from(162_u32),
            "back-to-back events must not inflate the second top-up"
        );

        Ok(())
    }

    /// Companion to the Degraded test above: once the safe is topped up past the
    /// affordability gate, the very next tick must fund the channel and the
    /// strategy must report `Running` again — the state is recomputed fresh every
    /// tick, not sticky.
    #[tokio::test]
    async fn state_recovers_to_running_once_a_safe_topup_unlocks_the_gates() -> anyhow::Result<()> {
        let initial_balance = HoprBalance::from(2_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(2_u32) // below threshold of 3
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1), // one short of the 3 wxHOPR topup
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let client_handle = blokli_sim.clone();
        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig {
            funding: FundingConfig {
                lower_capacity_threshold: ByteSize::b(1),
                topup_capacity: ByteSize::b(1),
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));

        inner.run_pipeline().await;
        assert_eq!(
            inner.state(),
            StrategyState::Degraded,
            "safe cannot yet afford the one top-up it wants to make"
        );

        // Top up the safe directly in test state — the operator action this state
        // exists to make the *lack* of visible, and its resolution.
        let bob_bytes: [u8; Address::SIZE] = (*BOB).as_ref().try_into().expect("address is 20 bytes");
        client_handle.hidden_state_update(|state| {
            if let Some(bal) = state.get_account_safe_token_balance_mut(&bob_bytes) {
                *bal = blokli_client::api::types::HoprBalance {
                    __typename: "HoprBalance".into(),
                    balance: blokli_client::api::types::TokenValueString(HoprBalance::new_base(10).to_string()),
                };
            }
        });

        inner.run_pipeline().await;
        assert_eq!(
            inner.state(),
            StrategyState::Running,
            "safe now affords the topup; state must recover"
        );

        // The tick's gate passing only means the fund tx was *submitted*
        // (`try_fund_channel` spawns it); give the spawned task a chance to run
        // and the simulator's zero-delay confirmation to land.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels for BOB")?
            .collect()
            .await;
        assert!(
            channels.iter().any(|c| c.balance > initial_balance),
            "expected the channel to be topped up once the safe could afford it; got {channels:?}"
        );

        Ok(())
    }

    /// The very first required read — the channel list, before ticket economics or
    /// safe balance are even attempted — failing must report `Failed`. Distinct from
    /// `state_is_failed_when_chain_inputs_are_unavailable` below, which exercises the
    /// fund pass's own chain-input check instead.
    #[tokio::test]
    async fn state_is_failed_when_the_channel_list_is_unavailable() -> anyhow::Result<()> {
        let module_address: Address = [1; Address::SIZE].into();

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&[&*BOB], false, XDaiBalance::new_base(1), HoprBalance::new_base(1000))
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        connector.faults().set(ChainOp::StreamChannels, Fault::Fail);

        let inner = fresh_inner_with_chain(ChannelLifecycleConfig::default(), Arc::clone(&connector));
        inner.run_pipeline().await;

        assert_eq!(
            inner.state(),
            StrategyState::Failed,
            "the channel list could not be read this tick"
        );

        Ok(())
    }

    /// A tick that cannot even evaluate the gates — because a required chain read
    /// failed — must report `Failed`, distinct from `Degraded` (which means the
    /// tick evaluated fine but a pass was short of funds).
    #[tokio::test]
    async fn state_is_failed_when_chain_inputs_are_unavailable() -> anyhow::Result<()> {
        let module_address: Address = [1; Address::SIZE].into();

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        // Clone before moving into the connector — BlokliTestClient clones share state.
        let client_handle = blokli_sim.clone();
        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        // Corrupt the ticket price so every subsequent query_chain_info() returns a
        // value that parse_chain_info_model() cannot parse, causing
        // minimum_ticket_price() to return Err — the same fault used by
        // `pipeline_skips_fund_open_but_still_finalizes_when_ticket_price_unavailable`.
        client_handle.hidden_state_update(|state| {
            state.chain_info.ticket_price = blokli_client::api::types::TokenValueString("invalid-price".into());
        });

        let inner = fresh_inner_with_chain(ChannelLifecycleConfig::default(), Arc::clone(&connector));
        inner.run_pipeline().await;

        assert_eq!(
            inner.state(),
            StrategyState::Failed,
            "ticket economics could not be read this tick"
        );

        Ok(())
    }

    /// `peer_addr_map`'s account-stream read failing must report `Failed`, not silently
    /// fall through to `Running`, once the open pass has a real deficit to fill.
    #[tokio::test]
    async fn state_is_failed_when_the_account_stream_fails_and_channels_are_needed() -> anyhow::Result<()> {
        let module_address: Address = [1; Address::SIZE].into();

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&[&*BOB], false, XDaiBalance::new_base(1), HoprBalance::new_base(1000))
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        // Fail the account stream `peer_addr_map` depends on, after the setup above has
        // already used it once to register the safe.
        connector.faults().set(ChainOp::StreamAccounts, Fault::Fail);

        // Default population (target 8, min 5) with zero existing channels: the open
        // pass genuinely wants to open channels this tick, not merely "nothing to do".
        let inner = fresh_inner_with_chain(ChannelLifecycleConfig::default(), Arc::clone(&connector));
        inner.run_pipeline().await;

        assert_eq!(
            inner.state(),
            StrategyState::Failed,
            "account stream failed while channels were needed"
        );

        Ok(())
    }

    /// The close pass depends on `peer_addr_map` too: `DefaultSelector::should_close`
    /// returns `false` outright for a candidate with no resolved offchain key, so a
    /// missing peer map silently limits the pass to balance-drained closes only. A tick
    /// with a healthy (non-drained) open channel and a failed account stream must report
    /// `Degraded` — the pass ran, but could not fully evaluate its one candidate.
    #[tokio::test]
    async fn state_is_degraded_when_the_close_pass_cannot_resolve_peer_data() -> anyhow::Result<()> {
        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(125_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let module_address: Address = [1; Address::SIZE].into();
        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([ch])
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        connector.faults().set(ChainOp::StreamAccounts, Fault::Fail);

        let cfg = ChannelLifecycleConfig {
            restart: RestartGuardConfig {
                startup_observation_period: Duration::ZERO,
                startup_close_grace_period: Duration::ZERO,
            },
            population: PopulationConfig {
                min_open_channels: 0,
                // Matches the one existing channel — no open-pass deficit to confound
                // this test with the account-stream Failed path added above.
                target_open_channels: 1,
                ..Default::default()
            },
            // A zero topup makes the fund pass a no-op (rather than a genuinely
            // unaffordable one), isolating the close pass's own Degraded signal —
            // without this, the default topup capacity resolves far above the
            // channel's balance and the fund pass's own affordability gate fires
            // first, for an unrelated reason.
            funding: FundingConfig {
                topup_capacity: ByteSize::b(0),
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));
        inner.run_pipeline().await;

        assert_eq!(
            inner.state(),
            StrategyState::Degraded,
            "the close pass could not resolve peer data for its one candidate"
        );

        Ok(())
    }

    /// The open pass's own per-candidate affordability gate (`safe_remaining <
    /// funding.initial_balance`) is only reachable once a real, connected, eligible peer
    /// makes it into `opens_ranked` — `StubNetworkView::connect` (added alongside this
    /// test) is what finally makes that reachable through the full pipeline.
    #[tokio::test]
    async fn state_is_degraded_when_the_open_pass_cannot_afford_a_new_channel() -> anyhow::Result<()> {
        let module_address: Address = [1; Address::SIZE].into();

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB],
                // `public`: ALICE's account must be announced, or peer_addr_map's
                // `with_public_only(true)` filter excludes her from the candidate list
                // regardless of what StubNetworkView reports as connected.
                true,
                XDaiBalance::new_base(1),
                // Far short of the default initial capacity's resolved wxHOPR cost.
                HoprBalance::new_base(1),
            )
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let alice_pk = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*ALICE).as_ref()]);
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(pseudo.as_ref())
                .expect("alice offchain key")
                .public()
        };
        let my_key = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(&[1u8; 32])
                .expect("my key")
                .public()
        };

        let network = StubNetworkView::default();
        network.connect(PeerId::from(&alice_pk));

        let graph = Arc::new(StubGraph::default());
        // High score clears the default composite eligibility threshold (0.5).
        graph.insert_edge(
            my_key,
            alice_pk,
            StubEdge {
                last_update: Duration::from_secs(1),
                score: 1.0,
                immediate: None,
            },
        );

        let cfg = ChannelLifecycleConfig {
            population: PopulationConfig {
                min_open_channels: 0,
                target_open_channels: 1,
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain_graph_and_network(cfg, Arc::clone(&connector), graph, network);
        inner.run_pipeline().await;

        assert_eq!(
            inner.state(),
            StrategyState::Degraded,
            "safe is short of the opening stake for the one eligible, connected peer"
        );

        Ok(())
    }

    /// hopr-strategy#84: a peer with no ticket-redemption history and an edge
    /// score of 0.6 must still clear the open-eligibility gate. Pre-fix, the
    /// composite was `0.6 * 0.6 = 0.36` (below the default 0.5 threshold), the
    /// candidate was dropped before the open pass ever saw it, and the tick found
    /// nothing to do — `Running`. Post-fix the composite is the edge score alone
    /// (`0.6`), the candidate clears the gate, and the tick fails to afford it —
    /// `Degraded` — exercising the exact code path
    /// `state_is_degraded_when_the_open_pass_cannot_afford_a_new_channel` covers
    /// at edge score 1.0, but at the boundary this fix actually moves.
    #[tokio::test]
    async fn state_is_degraded_for_no_ticket_history_peer_at_edge_only_threshold() -> anyhow::Result<()> {
        let module_address: Address = [1; Address::SIZE].into();

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB],
                true,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1),
            )
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let alice_pk = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*ALICE).as_ref()]);
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(pseudo.as_ref())
                .expect("alice offchain key")
                .public()
        };
        let my_key = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(&[1u8; 32])
                .expect("my key")
                .public()
        };

        let network = StubNetworkView::default();
        network.connect(PeerId::from(&alice_pk));

        let graph = Arc::new(StubGraph::default());
        // No `peer_ticket_activity` entry is seeded for Alice: she has no ticket
        // history. 0.6 clears the default 0.5 gate only as an edge-only score.
        graph.insert_edge(
            my_key,
            alice_pk,
            StubEdge {
                last_update: Duration::from_secs(1),
                score: 0.6,
                immediate: None,
            },
        );

        let cfg = ChannelLifecycleConfig {
            population: PopulationConfig {
                min_open_channels: 0,
                target_open_channels: 1,
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain_graph_and_network(cfg, Arc::clone(&connector), graph, network);
        inner.run_pipeline().await;

        assert_eq!(
            inner.state(),
            StrategyState::Degraded,
            "a peer with no ticket history and edge score 0.6 must clear the open-eligibility gate"
        );

        Ok(())
    }

    /// Runs one open pass for a connected, channel-less peer whose combined edge
    /// score is `0.0` (the graph's starved verdict) and whose direct probe stream
    /// scores `direct_score`.
    async fn run_open_pass_against_a_starved_edge(direct_score: f64) -> anyhow::Result<StrategyState> {
        let module_address: Address = [1; Address::SIZE].into();

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB],
                true,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1),
            )
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let alice_pk = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*ALICE).as_ref()]);
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(pseudo.as_ref())
                .expect("alice offchain key")
                .public()
        };
        let my_key = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(&[1u8; 32])
                .expect("my key")
                .public()
        };

        let network = StubNetworkView::default();
        network.connect(PeerId::from(&alice_pk));

        let graph = Arc::new(StubGraph::default());
        graph.insert_edge(
            my_key,
            alice_pk,
            StubEdge {
                last_update: Duration::from_secs(1),
                score: 0.0,
                immediate: Some(StubMeasurement {
                    score: Some(direct_score),
                }),
            },
        );

        let cfg = ChannelLifecycleConfig {
            population: PopulationConfig {
                min_open_channels: 0,
                target_open_channels: 1,
                ..Default::default()
            },
            ..Default::default()
        };

        let inner = fresh_inner_with_chain_graph_and_network(cfg, Arc::clone(&connector), graph, network);
        inner.run_pipeline().await;
        Ok(inner.state())
    }

    /// A starved loopback must not read as measured-dead when the peer
    /// has no channel for the loopback to route over. The direct probe stream is
    /// healthy, so the candidate clears the gate and the tick fails to afford it.
    #[tokio::test]
    async fn open_pass_ignores_loopback_starvation_without_a_channel() -> anyhow::Result<()> {
        assert_eq!(
            run_open_pass_against_a_starved_edge(1.0).await?,
            StrategyState::Degraded,
            "a channel-less peer whose direct probes are healthy must clear the open-eligibility gate"
        );
        Ok(())
    }

    /// The fallback is not a blanket pass: a channel-less peer whose direct probes
    /// themselves measured it dead stays excluded.
    #[tokio::test]
    async fn open_pass_still_excludes_a_peer_whose_direct_probes_measured_it_dead() -> anyhow::Result<()> {
        assert_eq!(
            run_open_pass_against_a_starved_edge(0.0).await?,
            StrategyState::Running,
            "a channel-less peer whose direct probes measured it dead must stay filtered out"
        );
        Ok(())
    }

    /// A freshly built strategy reports `Running` before any tick runs — the
    /// optimistic default the trait itself uses.
    #[tokio::test]
    async fn state_defaults_to_running_before_any_tick() -> anyhow::Result<()> {
        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&[&*BOB], false, XDaiBalance::new_base(1), HoprBalance::new_base(1))
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);
        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);

        let inner = fresh_inner_with_chain(ChannelLifecycleConfig::default(), Arc::clone(&connector));
        assert_eq!(inner.state(), StrategyState::Running);

        Ok(())
    }

    #[test]
    fn restart_grace_should_block_close_pass() {
        let cfg = ChannelLifecycleConfig {
            restart: RestartGuardConfig {
                startup_observation_period: Duration::from_secs(60),
                startup_close_grace_period: Duration::from_secs(3600),
            },
            ..Default::default()
        };
        let phase = cfg.restart.phase_at(Duration::ZERO);
        assert_eq!(
            phase,
            crate::channel_lifecycle::config::StartupPhase::Observing,
            "close pass should be suppressed during startup observation period"
        );
    }

    #[tokio::test]
    async fn display_should_return_channel_lifecycle() -> anyhow::Result<()> {
        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let chain_connector = Arc::new(chain_connector);
        let node = Arc::new(ChainNode::new(Arc::clone(&chain_connector)));

        let strategy: Box<dyn crate::strategy::Strategy + Send> =
            ChannelLifecycleStrategy::new(ChannelLifecycleConfig::default()).build(node)?;

        assert_eq!(strategy.to_string(), "channel_lifecycle");
        fn assert_send<T: Send>(_: T) {}
        assert_send(strategy);

        Ok(())
    }

    /// An invalid config must come back as `InvalidConfiguration` from `build`,
    /// never as a panic — the caller reports it through its own error type.
    #[tokio::test]
    async fn build_should_reject_invalid_config_without_panicking() -> anyhow::Result<()> {
        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let chain_connector = Arc::new(chain_connector);

        // A success probability of 0.2 is below the range `validate_sizing_mode` accepts.
        let bad_sizing_mode = ChannelLifecycleConfig {
            funding: FundingConfig {
                sizing_mode: CapacitySizingMode::Probabilistic {
                    success_probability: 0.2,
                },
                ..Default::default()
            },
            ..Default::default()
        };

        // A `Custom` selector whose inner trust weights do not sum to ~1.0 — this
        // one is checked outside the `Validate` tree, so it exercises the second
        // error path in `build`.
        let mut weights = SelectorWeights::BALANCED;
        weights.trust_probe = 0.9;
        weights.trust_ack = 0.9;
        weights.trust_ticket = 0.9;
        let bad_weights = ChannelLifecycleConfig {
            selector: SelectorProfile::Custom(MultiObjectiveSelectorConfig {
                weights,
                ..Default::default()
            }),
            ..Default::default()
        };

        for (what, cfg) in [
            ("success_probability = 0.2", bad_sizing_mode),
            ("unnormalised weights", bad_weights),
        ] {
            let node = Arc::new(ChainNode::new(Arc::clone(&chain_connector)));
            let Err(err) = ChannelLifecycleStrategy::new(cfg).build(node) else {
                anyhow::bail!("build must reject {what}");
            };
            assert!(
                matches!(err, StrategyError::InvalidConfiguration(_)),
                "{what}: expected InvalidConfiguration, got {err:?}"
            );
        }

        Ok(())
    }

    #[test]
    fn cooldown_should_prevent_reopen() {
        let _cfg = ChannelLifecycleConfig {
            population: PopulationConfig {
                peer_reopen_cooldown: Duration::from_secs(3600),
                ..Default::default()
            },
            ..Default::default()
        };

        let cooldown: Arc<DashMap<Address, Instant>> = Arc::new(DashMap::new());
        let dest = *CHRIS;
        cooldown.insert(dest, Instant::now() + Duration::from_secs(3600));

        let on_cooldown = cooldown.get(&dest).map(|v| Instant::now() < *v).unwrap_or(false);
        assert!(on_cooldown, "peer should be on cooldown");
    }

    /// Documents the restart guard's per-instance semantics: a freshly-built
    /// strategy starts a new grace window, regardless of how long the previous
    /// instance had been running.  The close pass is suppressed on the new
    /// instance until its own `startup_close_grace_period` elapses.
    #[test]
    fn restart_grace_should_re_apply_on_new_instance() {
        let cfg = ChannelLifecycleConfig {
            restart: RestartGuardConfig {
                startup_observation_period: Duration::from_secs(10),
                startup_close_grace_period: Duration::from_secs(60),
            },
            ..Default::default()
        };

        // Old instance was running long enough that its grace window had elapsed.
        let old_start_epoch = Instant::now() - Duration::from_secs(65);
        assert!(
            old_start_epoch.elapsed() >= cfg.restart.startup_close_grace_period,
            "old instance's grace should have elapsed"
        );

        // After dropping the old instance and constructing a new one,
        // `start_epoch` resets — the new grace window starts from now.
        let new_start_epoch = Instant::now();
        assert!(
            new_start_epoch.elapsed() < cfg.restart.startup_close_grace_period,
            "new instance's grace should not have elapsed — restart guard re-applies per instance"
        );
    }

    /// Documents that no per-instance runtime state (in-flight sets, cooldown,
    /// observation history, ticket-activity counters, peer-addr cache) survives
    /// dropping the strategy.  A new instance starts cold; only on-chain state
    /// (channels, balances) is observable to it.  This is intentional: the
    /// strategy treats the chain as the source of truth and rebuilds its
    /// off-chain bookkeeping from observations after restart.
    #[test]
    fn new_instance_should_have_empty_state_after_old_dropped() {
        use parking_lot::Mutex;

        fn fresh_inner(cfg: ChannelLifecycleConfig) -> ChannelLifecycleStrategyInner<()> {
            ChannelLifecycleStrategyInner {
                cfg,
                node: Arc::new(()),
                selector: Arc::new(selector::DefaultSelector),
                open_in_flight: Default::default(),
                fund_in_flight: Default::default(),
                close_in_flight: Default::default(),
                finalize_in_flight: Default::default(),
                cooldown: Arc::new(DashMap::new()),
                start_epoch: Instant::now(),
                last_observed: Arc::new(DashMap::new()),
                peer_ticket_activity: Arc::new(DashMap::new()),
                peer_addr_cache: Arc::new(Mutex::new(None)),
                last_tick_funding: Arc::new(Mutex::new(None)),
                state: Arc::new(crate::strategy::AtomicStrategyState::new(StrategyState::Running)),
                tick_counter: std::sync::atomic::AtomicU64::new(0),
                disconnect_streak: Arc::new(DashMap::new()),
            }
        }

        let cfg = ChannelLifecycleConfig::default();

        // Simulate accumulated state on the first instance.
        let inner1 = fresh_inner(cfg.clone());
        inner1
            .cooldown
            .insert(*CHRIS, Instant::now() + Duration::from_secs(3600));
        inner1.peer_ticket_activity.insert(*ALICE, 42);
        inner1.open_in_flight.acquire(*DAVE, TEST_LEASE);
        let old_start_epoch = inner1.start_epoch;

        drop(inner1);
        std::thread::sleep(Duration::from_millis(5));

        // The new instance is built from scratch — none of the previous state
        // is reachable.
        let inner2 = fresh_inner(cfg);

        assert!(
            inner2.open_in_flight.is_empty(),
            "open_in_flight should not persist across drop"
        );
        assert!(
            inner2.fund_in_flight.is_empty(),
            "fund_in_flight should not persist across drop"
        );
        assert!(
            inner2.close_in_flight.is_empty(),
            "close_in_flight should not persist across drop"
        );
        assert!(
            inner2.finalize_in_flight.is_empty(),
            "finalize_in_flight should not persist across drop"
        );
        assert!(
            inner2.cooldown.is_empty(),
            "cooldown should not persist across drop — recently closed peers may be reopened by the new instance"
        );
        assert!(
            inner2.peer_ticket_activity.is_empty(),
            "ticket activity counters should not persist across drop"
        );
        assert!(
            inner2.last_observed.is_empty(),
            "balance/ticket-index history should not persist across drop — proactive funding warms up over the first \
             few ticks"
        );
        assert!(
            inner2.peer_addr_cache.lock().is_none(),
            "peer-addr cache should not persist across drop"
        );
        assert!(
            inner2.start_epoch > old_start_epoch,
            "start_epoch should reset on a new instance — restart guard re-applies"
        );
    }

    /// In-flight transactions submitted by the pre-restart strategy instance may
    /// confirm on-chain after the node restarts and a fresh instance is running.
    /// The new instance must handle those events gracefully: in-flight set removals
    /// are no-ops (the fresh instance never populated those sets), but observable
    /// side-effects — such as peer cooldown on `ChannelClosed` — still take effect,
    /// keeping the channel from being immediately re-opened.
    #[tokio::test]
    async fn inflight_events_arrive_at_new_instance_after_restart() -> anyhow::Result<()> {
        use parking_lot::Mutex;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);

        // One channel per in-flight set tracked by the old instance.
        let ch_close = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(10_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;
        let ch_fund = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(5_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;
        let ch_open = ChannelEntry::builder()
            .between(*BOB, *DAVE)
            .amount(10_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        // ── Simulate old instance: accumulate in-flight state, then drop ─────
        {
            let old = ChannelLifecycleStrategyInner {
                cfg: ChannelLifecycleConfig::default(),
                node: Arc::new(ChainNode::new(Arc::clone(&connector))),
                selector: Arc::new(selector::DefaultSelector),
                open_in_flight: Default::default(),
                fund_in_flight: Default::default(),
                close_in_flight: Default::default(),
                finalize_in_flight: Default::default(),
                cooldown: Arc::new(DashMap::new()),
                start_epoch: Instant::now(),
                last_observed: Arc::new(DashMap::new()),
                peer_ticket_activity: Arc::new(DashMap::new()),
                peer_addr_cache: Arc::new(Mutex::new(None)),
                last_tick_funding: Arc::new(Mutex::new(None)),
                state: Arc::new(crate::strategy::AtomicStrategyState::new(StrategyState::Running)),
                tick_counter: std::sync::atomic::AtomicU64::new(0),
                disconnect_streak: Arc::new(DashMap::new()),
            };
            old.close_in_flight.acquire(*ch_close.get_id(), TEST_LEASE);
            old.finalize_in_flight.acquire(*ch_close.get_id(), TEST_LEASE);
            old.fund_in_flight.acquire(*ch_fund.get_id(), TEST_LEASE);
            old.open_in_flight.acquire(ch_open.destination, TEST_LEASE);
            // Drop: none of this state transfers to the new instance.
        }

        // ── Fresh instance starts cold ────────────────────────────────────────
        let fresh = ChannelLifecycleStrategyInner {
            cfg: ChannelLifecycleConfig::default(),
            node: Arc::new(ChainNode::new(Arc::clone(&connector))),
            selector: Arc::new(selector::DefaultSelector),
            open_in_flight: Default::default(),
            fund_in_flight: Default::default(),
            close_in_flight: Default::default(),
            finalize_in_flight: Default::default(),
            cooldown: Arc::new(DashMap::new()),
            start_epoch: Instant::now(),
            last_observed: Arc::new(DashMap::new()),
            peer_ticket_activity: Arc::new(DashMap::new()),
            peer_addr_cache: Arc::new(Mutex::new(None)),
            last_tick_funding: Arc::new(Mutex::new(None)),
            state: Arc::new(crate::strategy::AtomicStrategyState::new(StrategyState::Running)),
            tick_counter: std::sync::atomic::AtomicU64::new(0),
            disconnect_streak: Arc::new(DashMap::new()),
        };

        assert!(fresh.close_in_flight.is_empty());
        assert!(fresh.finalize_in_flight.is_empty());
        assert!(fresh.fund_in_flight.is_empty());
        assert!(fresh.open_in_flight.is_empty());
        assert!(fresh.cooldown.is_empty());

        // Deliver the old instance's in-flight events that confirm post-restart.

        // Old close tx confirmed.
        fresh.on_channel_closure_initiated(ch_close);
        assert!(
            fresh.close_in_flight.is_empty(),
            "close_in_flight stays empty — remove was a no-op"
        );

        // Old finalize tx confirmed.
        fresh.on_channel_closed(ch_close);
        assert!(
            fresh.finalize_in_flight.is_empty(),
            "finalize_in_flight stays empty — remove was a no-op"
        );
        // Cooldown still takes effect: prevents immediately re-opening a just-closed channel.
        assert!(
            fresh.cooldown.contains_key(&ch_close.destination),
            "cooldown must be set on ChannelClosed even when the new instance did not initiate the close"
        );

        // Old fund tx confirmed.
        fresh.on_balance_increased(ch_fund);
        assert!(
            fresh.fund_in_flight.is_empty(),
            "fund_in_flight stays empty — remove was a no-op"
        );

        // Old open tx confirmed.
        fresh.on_channel_opened(ch_open);
        assert!(
            fresh.open_in_flight.is_empty(),
            "open_in_flight stays empty — remove was a no-op"
        );

        Ok(())
    }

    // ── Consolidation pass wiring (hopr-strategy#85) ──────────────────────────

    /// `count` open channels from `BOB`, each staked `stake` wei, to distinct
    /// announced peers, with the node's Safe holding `safe` wei and a 1-wei ticket
    /// price (so one winning-ticket face value is 3 wei). Peers are announced, so
    /// `ChainNode`'s stub network view reports them connected, so connectivity closes
    /// cannot fire, isolating the consolidation pass.
    async fn stranded_stake_scenario(
        count: u8,
        stake: u32,
        safe: u32,
    ) -> anyhow::Result<
        Arc<crate::testing::TestChainConnector<crate::testing::BlokliTestClient<crate::testing::FullStateEmulator>>>,
    > {
        let peers: Vec<Address> = (20..20 + count).map(|n| [n; Address::SIZE].into()).collect();
        let mut account_refs: Vec<&Address> = vec![&*BOB];
        account_refs.extend(peers.iter());

        let channels = peers
            .iter()
            .map(|p| {
                ChannelEntry::builder()
                    .between(*BOB, *p)
                    .amount(stake)
                    .ticket_index(0)
                    .status(ChannelStatus::Open)
                    .epoch(0)
                    .build()
            })
            .collect::<Result<Vec<_>, _>>()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&account_refs, true, XDaiBalance::new_base(1), HoprBalance::from(safe))
            .with_ticket_price(HoprBalance::from(1_u32))
            .with_channels(channels)
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;
        Ok(connector)
    }

    /// Config for the consolidation wiring tests: the startup guard off, the close
    /// cap wide enough to dispatch every consolidation close in one pass, and the
    /// default `min_open_channels = 5` kept so the pass demonstrably overrides it.
    fn consolidation_cfg() -> ChannelLifecycleConfig {
        let mut cfg = ChannelLifecycleConfig::default();
        cfg.population.min_open_channels = 5;
        cfg.population.target_open_channels = 7;
        cfg.restart.startup_observation_period = Duration::ZERO;
        cfg.restart.startup_close_grace_period = Duration::ZERO;
        cfg.closure.close_max_concurrent = 8;
        cfg.finalizer.enabled = false;
        cfg.proactive_funding.enabled = false;
        cfg.funding.lower_capacity_threshold = ByteSize::b(1);
        cfg.funding.topup_capacity = ByteSize::b(1);
        cfg
    }

    /// hopr-strategy#85: with the Safe empty and every channel staked below one
    /// winning-ticket face value (2 < 3 wei), the consolidation pass closes the
    /// minimum needed so the reclaimed stake can lift the rest to face value.
    /// Pool is 7×2 = 14 wei, face value 3 → `floor(14/3) = 4` survive, so 3 close.
    /// That drops the open count to 4, below `min_open_channels = 5`, which the
    /// pass deliberately overrides: a few usable channels beat many useless ones.
    #[tokio::test]
    async fn consolidation_closes_the_excess_under_a_depleted_safe() -> anyhow::Result<()> {
        let connector = stranded_stake_scenario(7, 2, 0).await?;
        let inner = fresh_inner_with_chain(consolidation_cfg(), Arc::clone(&connector));

        inner.run_pipeline().await;

        assert_eq!(
            inner.close_in_flight.held_count(),
            3,
            "pool 14 / face 3 → keep 4, close 3; overriding the min_open_channels floor of 5"
        );
        Ok(())
    }

    /// The counterpart: when the Safe can meet demand, nothing is closed. The Safe
    /// is not stranded, so the fund pass (not consolidation) tops the channels up,
    /// and consolidation no-ops because every channel already holds a fund slot.
    #[tokio::test]
    async fn consolidation_does_not_close_when_the_safe_can_fund() -> anyhow::Result<()> {
        let connector = stranded_stake_scenario(7, 2, 1000).await?;
        let inner = fresh_inner_with_chain(consolidation_cfg(), Arc::clone(&connector));

        inner.run_pipeline().await;

        assert_eq!(
            inner.close_in_flight.held_count(),
            0,
            "a funded Safe must not trigger any consolidation closure"
        );
        assert!(
            !inner.fund_in_flight.is_empty(),
            "the fund pass should top the under-funded channels up instead"
        );
        Ok(())
    }

    /// Regression for a review finding on hoprnet#8475's allowance fix: the
    /// consolidation pass must size its close count against the Safe's actual
    /// balance, not the allowance-capped spend budget. A Safe already stranded by
    /// balance alone (5 wei against 7 channels needing ~3 wei each) correctly closes
    /// 1 of 7 (`floor((5+14)/3) = 6` survive). An allowance tighter than that balance
    /// (1 wei) must not inflate the close count: sizing the pool against the capped
    /// budget instead would compute `floor((1+14)/3) = 5` survive, closing 2 — one
    /// relay retired for no reason but an operator-fixable allowance, not an actual
    /// shortage of stake.
    #[tokio::test]
    async fn consolidation_close_count_is_sized_by_balance_not_allowance() -> anyhow::Result<()> {
        let count = 7_u8;
        let stake = 2_u32;
        let peers: Vec<Address> = (20..20 + count).map(|n| [n; Address::SIZE].into()).collect();
        let mut account_refs: Vec<&Address> = vec![&*BOB];
        account_refs.extend(peers.iter());

        let channels = peers
            .iter()
            .map(|p| {
                ChannelEntry::builder()
                    .between(*BOB, *p)
                    .amount(stake)
                    .ticket_index(0)
                    .status(ChannelStatus::Open)
                    .epoch(0)
                    .build()
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Mirrors `BlokliTestStateBuilder::with_generated_accounts`'s own derivation
        // of a generated safe address, so the allowance override below lands on
        // BOB's actual safe rather than an unrelated address.
        let bob_safe_address: Address = {
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*BOB).as_ref()]).hash();
            Address::new(&pseudo.as_ref()[0..Address::SIZE])
        };

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&account_refs, true, XDaiBalance::new_base(1), HoprBalance::from(5_u32))
            .with_ticket_price(HoprBalance::from(1_u32))
            // Balance alone already makes this stranded; the allowance is tighter
            // still, and must not be allowed to close more than the balance justifies.
            .with_safe_allowances([(bob_safe_address, HoprBalance::from(1_u32))])
            .with_channels(channels)
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;

        let inner = fresh_inner_with_chain(consolidation_cfg(), Arc::clone(&connector));
        inner.run_pipeline().await;

        assert_eq!(
            inner.close_in_flight.held_count(),
            1,
            "pool sized by the 5-wei balance (floor((5+14)/3) = 6 survive) must close exactly 1, not the 2 a \
             1-wei-allowance-capped pool would compute"
        );
        Ok(())
    }

    /// Healthy channels (`>= face value`) are never closed to consolidate, only
    /// under-funded ones are candidates. One channel at 5 wei (`>= 3`) alongside
    /// six at 2 wei, Safe empty: the pool over the six is 12, face value 3, so
    /// `floor(12/3) = 4` survive and 2 of the six close, while the healthy channel
    /// is left untouched.
    #[tokio::test]
    async fn consolidation_preserves_healthy_channels() -> anyhow::Result<()> {
        let peers: Vec<Address> = (20u8..27).map(|n| [n; Address::SIZE].into()).collect();
        let mut account_refs: Vec<&Address> = vec![&*BOB];
        account_refs.extend(peers.iter());

        // peer[0] is healthy (5 wei ≥ face value 3); the rest are under-funded.
        let channels = peers
            .iter()
            .enumerate()
            .map(|(i, p)| {
                ChannelEntry::builder()
                    .between(*BOB, *p)
                    .amount(if i == 0 { 5_u32 } else { 2_u32 })
                    .ticket_index(0)
                    .status(ChannelStatus::Open)
                    .epoch(0)
                    .build()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let healthy_id = *channels[0].get_id();

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(&account_refs, true, XDaiBalance::new_base(1), HoprBalance::zero())
            .with_ticket_price(HoprBalance::from(1_u32))
            .with_channels(channels)
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);
        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;

        let inner = fresh_inner_with_chain(consolidation_cfg(), Arc::clone(&connector));
        inner.run_pipeline().await;

        assert_eq!(
            inner.close_in_flight.held_count(),
            2,
            "six under-funded, pool 12 / face 3 → keep 4, close 2"
        );
        assert!(
            !inner.close_in_flight.is_held(&healthy_id),
            "a channel already at face value must never be closed to consolidate"
        );
        Ok(())
    }

    fn fresh_inner_with_chain<C>(
        cfg: ChannelLifecycleConfig,
        connector: Arc<C>,
    ) -> ChannelLifecycleStrategyInner<ChainNode<Arc<C>>> {
        fresh_inner_with_chain_and_graph(cfg, connector, Arc::new(StubGraph::default()))
    }

    /// Regression (review, @NumberFour8): excluding `Closed` channels from
    /// `existing_dests` makes their destination immediately reopen-eligible, but the
    /// reopen cooldown is otherwise only started by `on_channel_closed`. A lost or
    /// delayed `Closed` event would then bypass the cooldown. The snapshot pass must
    /// reconcile an observed on-chain closure into the cooldown itself.
    #[tokio::test]
    async fn observing_a_closed_channel_starts_the_reopen_cooldown_without_the_event() -> anyhow::Result<()> {
        let closed = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(0_u32)
            .ticket_index(0)
            .status(ChannelStatus::Closed)
            .epoch(1)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([closed])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);
        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;

        let mut cfg = ChannelLifecycleConfig::default();
        cfg.population.peer_reopen_cooldown = Duration::from_secs(900);

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));
        // No `Closed` event was delivered, so nothing has started the cooldown yet.
        assert!(inner.cooldown.get(&*ALICE).is_none());

        inner.run_pipeline().await;

        let until = inner
            .cooldown
            .get(&*ALICE)
            .expect("observing the on-chain closure must start the reopen cooldown");
        assert!(Instant::now() < *until, "reconciled cooldown must be active");
        Ok(())
    }

    /// Regression (review, @NumberFour8): connectivity-triggered closes are appended
    /// to the selector's ranked list, so they must still obey the selector's
    /// per-tick close budget — not just the separate `close_max_concurrent` ceiling.
    /// With two disconnected channels, `close_per_tick = 1` and `close_max_concurrent
    /// = 2`, a single tick must dispatch exactly one close, not two.
    #[tokio::test]
    async fn connectivity_closes_obey_the_selector_per_tick_limit() -> anyhow::Result<()> {
        let c1 = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(5_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;
        let c2 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(5_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            // Announced (true) so the peer→address map resolves both destinations;
            // an empty network view then reports them disconnected.
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                true,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1, c2])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);
        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;

        let mut cfg = ChannelLifecycleConfig::default();
        cfg.population.min_open_channels = 0; // both may close
        cfg.restart.startup_observation_period = Duration::ZERO;
        cfg.restart.startup_close_grace_period = Duration::ZERO;
        cfg.closure.close_after_disconnected_ticks = 1; // no debounce delay
        cfg.closure.close_max_concurrent = 2; // in-flight ceiling above the per-tick budget

        let mo = MultiObjectiveSelectorConfig {
            close_per_tick: 1,
            ..Default::default()
        };
        let selector: Arc<dyn selector::Selector> = Arc::new(selector::MultiObjectiveSelector::new(mo));

        // Empty network view → both destinations resolve as disconnected.
        let node = Arc::new(crate::testing::LifecycleNode::with_views(
            Arc::clone(&connector),
            crate::testing::TestGraph::new(&BOB),
            crate::testing::TestNetworkView::new(),
        ));
        let inner = fresh_inner_over(cfg, selector, node);

        inner.run_pipeline().await;

        assert_eq!(
            inner.close_in_flight.held_count(),
            1,
            "connectivity closes must share the selector's close_per_tick=1 budget, not reach close_max_concurrent=2"
        );
        Ok(())
    }

    /// Runs one tick over open channels to ALICE, CHRIS and DAVE, every peer connected, an
    /// allowlist of ALICE only, and a population floor above the channel count. Returns
    /// whether a close, then whether a top-up, is in flight for each channel, in that order.
    /// With `then_drain`, the tick's top-ups are forgotten and every channel then reports a
    /// drained balance, so the top-ups returned are the event-driven ones alone.
    async fn tick_with_allowlist_of_alice(
        configure: impl FnOnce(&mut ChannelLifecycleConfig),
        then_drain: bool,
    ) -> anyhow::Result<([bool; 3], [bool; 3])> {
        let peers = [*ALICE, *CHRIS, *DAVE];
        let channels = peers
            .iter()
            .map(|peer| {
                ChannelEntry::builder()
                    .between(*BOB, *peer)
                    .amount(5_u32)
                    .ticket_index(0)
                    .status(ChannelStatus::Open)
                    .epoch(0)
                    .build()
            })
            .collect::<Result<Vec<_>, _>>()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                true,
                XDaiBalance::new_base(1),
                // Enough for the tick's top-up and the event-driven ones after it.
                HoprBalance::new_base(100_000_000),
            )
            .with_channels(channels.clone())
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);
        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        register_test_safe(&*connector, *BOB).await?;

        let mut cfg = ChannelLifecycleConfig::default();
        cfg.population.min_open_channels = 5;
        cfg.restart.startup_observation_period = Duration::ZERO;
        cfg.restart.startup_close_grace_period = Duration::ZERO;
        cfg.closure.close_max_concurrent = 4;
        cfg.eligibility.allowlist = Some(HashSet::from([*ALICE]));
        configure(&mut cfg);

        // Every peer connected, so no connectivity close muddies the result.
        let network = crate::testing::TestNetworkView::new();
        for peer in &peers {
            network.connect(peer);
        }
        let node = Arc::new(crate::testing::LifecycleNode::with_views(
            Arc::clone(&connector),
            crate::testing::TestGraph::new(&BOB),
            network,
        ));
        let inner = fresh_inner_over(cfg, Arc::new(selector::DefaultSelector), node);

        inner.run_pipeline().await;
        if then_drain {
            for ch in &channels {
                inner.fund_in_flight.release(ch.get_id());
                let mut drained = *ch;
                drained.balance = HoprBalance::zero();
                inner.on_balance_decreased(drained, *BOB).await;
            }
        }

        Ok((
            [0, 1, 2].map(|i| inner.close_in_flight.is_held(channels[i].get_id())),
            [0, 1, 2].map(|i| inner.fund_in_flight.is_held(channels[i].get_id())),
        ))
    }

    #[tokio::test]
    async fn allowlist_closes_every_channel_not_on_it() -> anyhow::Result<()> {
        let ([alice, chris, dave], _) = tick_with_allowlist_of_alice(|_| {}, false).await?;

        assert!(!alice, "the allowlisted channel must stay");
        assert!(
            chris && dave,
            "channels outside the allowlist must close, even below the floor"
        );
        Ok(())
    }

    #[tokio::test]
    async fn allowlist_closes_obey_close_max_concurrent() -> anyhow::Result<()> {
        let (closing, _) = tick_with_allowlist_of_alice(|cfg| cfg.closure.close_max_concurrent = 1, false).await?;

        assert_eq!(closing.iter().filter(|c| **c).count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn no_allowlist_closes_nothing() -> anyhow::Result<()> {
        let (closing, _) = tick_with_allowlist_of_alice(|cfg| cfg.eligibility.allowlist = None, false).await?;

        assert_eq!(closing, [false; 3]);
        Ok(())
    }

    /// The fund pass runs before the close pass; a top-up it dispatched would make the
    /// close pass skip the channel as fund-in-flight.
    #[tokio::test]
    async fn allowlist_stops_top_ups_outside_it() -> anyhow::Result<()> {
        let (_, [alice, chris, dave]) = tick_with_allowlist_of_alice(
            |cfg| cfg.closure.close_max_concurrent = 0, // isolate the fund pass
            false,
        )
        .await?;

        assert!(alice, "the allowlisted channel is drained and must still be topped up");
        assert!(!chris && !dave, "channels outside the allowlist must not be topped up");
        Ok(())
    }

    #[tokio::test]
    async fn allowlist_stops_event_driven_top_ups_outside_it() -> anyhow::Result<()> {
        let (_, [alice, chris, dave]) =
            tick_with_allowlist_of_alice(|cfg| cfg.closure.close_max_concurrent = 0, true).await?;

        assert!(
            alice,
            "a drained allowlisted channel must still be topped up on the event"
        );
        assert!(
            !chris && !dave,
            "channels outside the allowlist must not be topped up on the event"
        );
        Ok(())
    }

    /// Build an inner directly over an arbitrary node and selector — used by tests
    /// that need a controllable network view (`LifecycleNode` + `TestNetworkView`)
    /// or a non-default selector, which the `ChainNode`-based helpers can't provide.
    fn fresh_inner_over<N>(
        cfg: ChannelLifecycleConfig,
        selector: Arc<dyn selector::Selector>,
        node: Arc<N>,
    ) -> ChannelLifecycleStrategyInner<N> {
        ChannelLifecycleStrategyInner {
            cfg,
            node,
            selector,
            open_in_flight: Default::default(),
            fund_in_flight: Default::default(),
            close_in_flight: Default::default(),
            finalize_in_flight: Default::default(),
            cooldown: Arc::new(DashMap::new()),
            start_epoch: std::time::Instant::now(),
            last_observed: Arc::new(DashMap::new()),
            peer_ticket_activity: Arc::new(DashMap::new()),
            peer_addr_cache: Arc::new(parking_lot::Mutex::new(None)),
            last_tick_funding: Arc::new(parking_lot::Mutex::new(None)),
            state: Arc::new(crate::strategy::AtomicStrategyState::new(StrategyState::Running)),
            tick_counter: std::sync::atomic::AtomicU64::new(0),
            disconnect_streak: Arc::new(DashMap::new()),
        }
    }

    /// Build an inner over a `ChainNode` with a configurable network view — for tests
    /// that drive connectivity through the `ChainNode`-based stub.
    fn fresh_inner_with_chain_graph_and_network<C>(
        cfg: ChannelLifecycleConfig,
        connector: Arc<C>,
        graph: Arc<StubGraph>,
        network: StubNetworkView,
    ) -> ChannelLifecycleStrategyInner<ChainNode<Arc<C>>> {
        fresh_inner_over(
            cfg,
            Arc::new(selector::DefaultSelector),
            Arc::new(ChainNode::with_graph_and_network(connector, graph, network)),
        )
    }

    /// `fetch_forwarding_view` counts each candidate's own funded `Open` outgoing
    /// channels to distinct third parties: a peer sourcing usable onward channels
    /// is forwarding-capable, a peer sourcing none is a ticket sink (count 0).
    /// Drained channels and channels back to this node are not usable onward
    /// edges and must not count.
    #[tokio::test]
    async fn fetch_forwarding_view_counts_outgoing_channels() -> anyhow::Result<()> {
        // `me` for the test connector is BOB (its chain key); a channel CHRIS -> BOB
        // is not an onward hop for a route this node builds.
        let drained_dest: Address = [9; Address::SIZE].into();
        let dust_dest: Address = [8; Address::SIZE].into();

        let mk = |src: Address, dst: Address, balance: HoprBalance| -> anyhow::Result<ChannelEntry> {
            Ok(ChannelEntry::builder()
                .between(src, dst)
                .balance(balance)
                .ticket_index(0)
                .status(ChannelStatus::Open)
                .epoch(0)
                .build()?)
        };

        // CHRIS sources two usable onward channels (ALICE, DAVE) plus a dust one, a
        // drained one, and one back to `me` (BOB) — the last three must be excluded.
        // ALICE sources none. With the sim's 1 wxHOPR ticket price / win_prob 1.0 /
        // 3 hops, one face value is 3 wxHOPR, so 5 wxHOPR counts and 1 wei does not.
        let channels = [
            mk(*CHRIS, *ALICE, HoprBalance::new_base(5))?,
            mk(*CHRIS, *DAVE, HoprBalance::new_base(5))?,
            mk(*CHRIS, dust_dest, HoprBalance::from(1_u32))?, // dust: below one face value
            mk(*CHRIS, drained_dest, HoprBalance::zero())?,   // drained → cannot relay
            mk(*CHRIS, *BOB, HoprBalance::new_base(5))?,      // back to this node → not an onward hop
        ];

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE, &drained_dest, &dust_dest],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels(channels)
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let inner = fresh_inner_with_chain(ChannelLifecycleConfig::default(), Arc::clone(&connector));

        let ok = *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(&[7u8; 32])
            .expect("test key")
            .public();
        let cand = |a: Address| selector::OpenCandidate {
            addr: a,
            offchain_key: ok,
            edge_info: selector::PeerEdgeInfo::default(),
            ticket_score: Some(0.0),
            subnet: selector::SubnetBucket::Unknown,
        };
        let candidates = vec![cand(*CHRIS), cand(*ALICE)];

        let deadline = inner.read_deadline();
        let min_onward = super::super::config::winning_ticket_face_value(
            HoprBalance::new_base(1),
            1.0,
            super::super::config::ASSUMED_HOPS,
        );
        let view = inner
            .fetch_forwarding_view(inner.node.chain_api(), deadline, &candidates, min_onward)
            .await;

        assert_eq!(
            view.outgoing_channels(&CHRIS),
            2,
            "only the two adequately-funded onward channels count; dust, drained and to-me are excluded"
        );
        assert_eq!(
            view.outgoing_channels(&ALICE),
            0,
            "ALICE sources no channels — a ticket sink"
        );
        Ok(())
    }

    fn fresh_inner_with_chain_and_graph<C>(
        cfg: ChannelLifecycleConfig,
        connector: Arc<C>,
        graph: Arc<StubGraph>,
    ) -> ChannelLifecycleStrategyInner<ChainNode<Arc<C>>> {
        fresh_inner_over(
            cfg,
            Arc::new(selector::DefaultSelector),
            Arc::new(ChainNode::with_graph(connector, graph)),
        )
    }

    /// try_open_channel: channel is already Open with stake >= lower_balance_threshold.
    /// Expected: no FundChannel tx submitted; open_in_flight empty after the call.
    #[tokio::test]
    async fn open_pass_skips_already_open_at_target_stake() -> anyhow::Result<()> {
        let lower_threshold = HoprBalance::from(3_u32);
        let initial_balance = HoprBalance::from(10_u32);

        let existing_channel = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(5_u32) // balance 5 > threshold 3 → at desired stake
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([existing_channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig::default();

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));

        // Build the resolved funding with the specific thresholds for this test.
        let resolved = make_resolved(
            lower_threshold,
            HoprBalance::from(8_u32), // topup (arbitrary, not used in this path)
            initial_balance,
        );
        let result = inner.try_open_channel(
            *ALICE,
            initial_balance,
            &no_drain_tick_funding(resolved),
            HoprBalance::new_base(1000),
            &HashMap::new(),
        );

        // No open tx should have been submitted; no fund tx either.
        assert_eq!(
            result,
            OpenAttempt::Skipped,
            "try_open_channel should skip an already-open-at-stake channel"
        );
        assert!(inner.open_in_flight.is_empty(), "open_in_flight must be cleared");
        assert!(inner.fund_in_flight.is_empty(), "fund_in_flight must be empty");

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;
        assert_eq!(
            channels.iter().find(|c| c.destination == *ALICE).map(|c| c.balance),
            Some(HoprBalance::from(5_u32)),
            "on-chain balance must be unchanged"
        );

        Ok(())
    }

    /// try_open_channel: channel is PendingToClose (deadline in the future).
    /// Expected: no open tx submitted; open_in_flight cleared; on-chain channel unchanged.
    #[tokio::test]
    async fn open_pass_defers_open_when_pending_to_close() -> anyhow::Result<()> {
        let initial_balance = HoprBalance::from(10_u32);
        // Closure deadline is 10 minutes in the future — genuinely pending-close, not overdue.
        let closure_deadline = std::time::SystemTime::now() + Duration::from_secs(600);

        let existing_channel = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(5_u32)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(closure_deadline))
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([existing_channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig::default();

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));

        // The PendingToClose guard fires before funding is consulted; supply a
        // resolved funding mirroring the pre-rename test's balances.
        let resolved = make_resolved(
            HoprBalance::from(1_u32), // lower (unused in this path)
            HoprBalance::from(8_u32), // topup (unused in this path)
            initial_balance,
        );
        let result = inner.try_open_channel(
            *ALICE,
            initial_balance,
            &no_drain_tick_funding(resolved),
            HoprBalance::new_base(1000),
            &HashMap::new(),
        );

        // The PendingToClose guard must fire: no tx, in-flight marker cleared.
        assert_eq!(
            result,
            OpenAttempt::Skipped,
            "try_open_channel must skip a channel that is PendingToClose"
        );
        assert!(inner.open_in_flight.is_empty(), "open_in_flight must be cleared");
        assert!(inner.fund_in_flight.is_empty(), "fund_in_flight must be empty");

        // On-chain channel must still be PendingToClose — nothing mutated it.
        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;
        let alice_ch = channels
            .iter()
            .find(|c| c.destination == *ALICE)
            .expect("BOB→ALICE channel must still exist on-chain");
        assert!(
            matches!(alice_ch.status, ChannelStatus::PendingToClose(_)),
            "channel status must remain PendingToClose, got {:?}",
            alice_ch.status
        );

        Ok(())
    }

    /// try_open_channel: channel is already Open but stake < lower_balance_threshold.
    /// Expected: one FundChannel tx submitted immediately (no waiting for next tick);
    /// open_in_flight empty; on-chain balance increases by topup_balance.
    #[tokio::test]
    async fn open_pass_tops_up_already_open_below_threshold() -> anyhow::Result<()> {
        let lower_threshold = HoprBalance::from(3_u32);
        let topup_balance = HoprBalance::from(8_u32);

        let existing_channel = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(2_u32) // balance 2 ≤ threshold 3 → underfunded
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([existing_channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig::default();

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));

        // Build the resolved funding with the specific thresholds for this test.
        let resolved = make_resolved(
            lower_threshold,
            topup_balance,
            HoprBalance::from(10_u32), // initial (arbitrary)
        );
        let result = inner.try_open_channel(
            *ALICE,
            HoprBalance::from(10_u32),
            &no_drain_tick_funding(resolved),
            HoprBalance::new_base(1000),
            &HashMap::new(),
        );

        // Should spend topup_balance (fund tx submitted) and clear open_in_flight.
        assert_eq!(
            result,
            OpenAttempt::Spent(topup_balance),
            "try_open_channel should spend topup_balance when delegating to fund"
        );
        assert!(inner.open_in_flight.is_empty(), "open_in_flight must be cleared");

        // Wait for the fund tx to confirm.
        tokio::time::sleep(Duration::from_secs(1)).await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;
        assert!(
            channels
                .iter()
                .any(|c| c.destination == *ALICE && c.balance > HoprBalance::from(2_u32)),
            "on-chain balance must be increased after fund; got {channels:?}"
        );

        Ok(())
    }

    /// Regression (CodeRabbit review on #53): the on-chain re-read can redirect a
    /// plain open into a top-up, whose cost (`topup_balance`) can exceed the
    /// `amount` (`initial_balance`) the caller checked affordability against
    /// before calling. A `safe_remaining` that covers `initial_balance` but not
    /// `topup_balance` must NOT dispatch the unaffordable fund tx — `try_open_channel`
    /// must gate on the cost it actually selects, not the cost the caller assumed.
    ///
    /// Direct-call only: this checks `try_open_channel`'s own return value, not the
    /// tick's externally observable `state()`. A follow-up CodeRabbit pass flagged that
    /// `try_open_channel` used to call `self.set_state(Degraded)` directly, which the
    /// open pass's own single, once-per-tick `self.set_state(state)` publication could
    /// silently overwrite back to `Running` — two writers racing one value. The fix
    /// (this `OpenAttempt::Underfunded` variant, folded into the open pass's `state`
    /// alongside every other gate) removes the second writer entirely: `try_open_channel`
    /// no longer touches the atomic at all, so there is nothing left to race. A
    /// full-`run_pipeline` reproduction of the original bug was intentionally not added:
    /// this redirect path is only reachable when a peer's channel snapshot
    /// (`all_channels`, taken once at the top of the tick) has gone stale relative to
    /// `try_open_channel`'s live re-read — a genuine concurrent-mutation race the test
    /// harness has no deterministic hook for (`ChainOp` has no fault for
    /// `channel_by_parties`). Forcing it would mean a timing-dependent, flaky test for a
    /// bug class the structural fix already makes impossible by construction.
    #[tokio::test]
    async fn open_pass_does_not_redirect_to_an_unaffordable_topup() -> anyhow::Result<()> {
        let lower_threshold = HoprBalance::from(3_u32);
        // topup_balance deliberately exceeds initial_balance — the asymmetry the bug
        // depends on. safe_remaining (5) covers initial_balance (2) but not
        // topup_balance (10), the exact gap the fix must close.
        let initial_balance = HoprBalance::from(2_u32);
        let topup_balance = HoprBalance::from(10_u32);
        let safe_remaining = HoprBalance::from(5_u32);

        let existing_channel = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(2_u32) // balance 2 ≤ threshold 3 → underfunded, redirects to fund
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([existing_channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig::default();
        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));

        let resolved = make_resolved(lower_threshold, topup_balance, initial_balance);
        let result = inner.try_open_channel(
            *ALICE,
            initial_balance,
            &no_drain_tick_funding(resolved),
            safe_remaining,
            &HashMap::new(),
        );

        assert_eq!(
            result,
            OpenAttempt::Underfunded,
            "must not dispatch a fund tx costing more than safe_remaining"
        );
        assert!(inner.open_in_flight.is_empty(), "open_in_flight must be cleared");
        assert!(inner.fund_in_flight.is_empty(), "fund_in_flight must not be held");

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;
        assert!(
            channels
                .iter()
                .any(|c| c.destination == *ALICE && c.balance == HoprBalance::from(2_u32)),
            "on-chain balance must be unchanged; got {channels:?}"
        );

        Ok(())
    }

    /// try_open_channel: no pre-existing channel for destination.
    /// Expected: one open (FundChannel) tx submitted; on-chain channel created.
    #[tokio::test]
    async fn open_pass_opens_fresh_channel_when_missing() -> anyhow::Result<()> {
        let initial_balance = HoprBalance::from(10_u32);

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig::default();

        let inner = fresh_inner_with_chain(cfg, Arc::clone(&connector));

        // Build resolved funding — for the "no prior channel" path only amount matters.
        let resolved = make_resolved(
            HoprBalance::from(3_u32), // lower (arbitrary, no channel to check)
            HoprBalance::from(8_u32), // topup (arbitrary)
            initial_balance,
        );
        let result = inner.try_open_channel(
            *ALICE,
            initial_balance,
            &no_drain_tick_funding(resolved),
            HoprBalance::new_base(1000),
            &HashMap::new(),
        );
        assert_eq!(
            result,
            OpenAttempt::Spent(initial_balance),
            "try_open_channel should spend initial_balance for a fresh channel"
        );

        // Wait for the open tx to confirm.
        tokio::time::sleep(Duration::from_secs(1)).await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;
        assert!(
            channels
                .iter()
                .any(|c| c.destination == *ALICE && c.status == ChannelStatus::Open),
            "BOB→ALICE channel must be Open after open tx; got {channels:?}"
        );

        Ok(())
    }

    /// Pipeline integration: a `ByteSize` capacity config is resolved to the
    /// correct wxHOPR **topup** amount via the live ticket economics fetched from
    /// the Blokli simulator, and the fund pass applies it to an underfunded channel.
    ///
    /// The Blokli test sim defaults to `ticket_price = "1 wxHOPR"`.  With the
    /// protocol's 3 hops and `topup_capacity = 1 byte` (= 1 packet):
    ///
    /// ```text
    /// topup_balance = 1 packet × 1 wxHOPR × 3 hops = 3 wxHOPR
    /// ```
    ///
    /// The channel starts with 0 balance (< resolved threshold), triggering a
    /// fund tx.  After confirmation the on-chain balance must equal exactly
    /// 3 wxHOPR.
    #[tokio::test]
    async fn pipeline_funds_underfunded_channel_with_capacity_derived_wxhopr_amount() -> anyhow::Result<()> {
        use super::super::config::capacity_to_balance;

        // Blokli defaults: ticket_price = "1 wxHOPR", win_prob = 1.0; hops is the protocol max, 3.
        // Deterministic sizing (win_prob still sets the one-ticket floor):
        //   capacity_to_balance(1 byte, 1 wxHOPR, 1.0, 3, Deterministic)
        //     = max(floor = tp·h/p = 3, mean = N·h·tp = 3) = 3 wxHOPR, which is also
        //   the selector's first-edge requirement (one full-path winning ticket).
        let expected_topup = {
            use super::super::config::CapacitySizingMode;
            let price = HoprBalance::new_base(1); // 1 wxHOPR (Blokli default)
            capacity_to_balance::<TestTransport>(ByteSize::b(1), price, 1.0, 3, &CapacitySizingMode::Deterministic)
        };

        // Channel starts at 0 balance — below any non-zero threshold.
        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(0_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([ch])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig {
            tick_interval: Duration::from_millis(100),
            jitter: Duration::ZERO,
            restart: RestartGuardConfig {
                startup_observation_period: Duration::ZERO,
                startup_close_grace_period: Duration::ZERO,
            },
            funding: FundingConfig {
                // threshold = 0 → only the initial 0-balance channel triggers funding.
                // After the topup (3 wxHOPR), balance > 0 → no further funding on next tick.
                lower_capacity_threshold: ByteSize::b(0),
                // 1 byte = 1 packet → 3 wxHOPR topup (floored at the selector floor) at default sim economics.
                topup_capacity: ByteSize::b(1),
                ..Default::default()
            },
            // Disable proactive funding so only the reactive threshold path fires.
            proactive_funding: ProactiveFundingConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        // Match the population to the single seeded channel: with the default
        // min_open_channels (5) the four missing channels make the Safe-balance
        // demand (one GiB-sized opening stake each) far exceed the funded Safe, so
        // the node reads as stranded and the consolidation pass (hopr-strategy#85)
        // tops the channel to one face value instead. This test isolates the fund
        // pass, which tops to the full capacity-derived amount.
        let mut cfg = cfg;
        cfg.population.min_open_channels = 1;
        cfg.population.target_open_channels = 1;

        let node = Arc::new(ChainNode::new(Arc::clone(&connector)));
        let mut strategy: Box<dyn crate::strategy::Strategy + Send> = ChannelLifecycleStrategy::new(cfg).build(node)?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        tokio::time::sleep(Duration::from_secs(1)).await;
        handle.abort();
        let _ = handle.await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;

        let funded = channels
            .iter()
            .find(|c| c.destination == *ALICE && c.status == ChannelStatus::Open)
            .unwrap_or_else(|| panic!("BOB→ALICE open channel not found; got {channels:?}"));

        assert_eq!(
            funded.balance, expected_topup,
            "after fund pass the channel balance must equal capacity_to_balance(1 byte, 1 wxHOPR, 1.0, 3 hops) = \
             {expected_topup}; got {}; channels: {channels:?}",
            funded.balance
        );

        Ok(())
    }

    /// Gate returns empty list for a peer with no graph observations.
    ///
    /// Verifies that the default selector defers all graph-derived close reasons
    /// when `edge_info.last_update == Duration::ZERO` for the destination peer.
    #[tokio::test]
    async fn should_close_returns_false_for_peer_without_probing_data() -> anyhow::Result<()> {
        use selector::{CloseCandidate, PeerEdgeInfo, Selector as _, SelectorContext};

        let alice_pk = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*ALICE).as_ref()]);
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(pseudo.as_ref())
                .expect("alice offchain key")
                .public()
        };

        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(125_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        // No graph observations → last_update = ZERO.
        let candidate = CloseCandidate {
            channel: ch,
            offchain_key: Some(alice_pk),
            edge_info: PeerEdgeInfo::default(),
            ticket_score: Some(0.0),
        };

        let ctx = SelectorContext {
            cfg: &ChannelLifecycleConfig::default(),
            deficit: 0,
            open_candidates: &[],
            close_candidates: &[candidate],
            start_epoch_elapsed: Duration::ZERO,
            bucket_view: selector::BucketView::default(),
            stake_view: selector::StakeView::empty(),
            forwarding_view: selector::ForwardingView::empty(),
        };

        let closes = selector::DefaultSelector.select_closes(&ctx).await;
        assert!(
            closes.is_empty(),
            "select_closes must return empty for a peer with no graph observations"
        );
        Ok(())
    }

    /// Gate lifts after the first graph observation: the default selector closes the channel.
    ///
    /// Supplies a `CloseCandidate` with `last_update > Duration::ZERO` and `score = 0.0`
    /// (below `close_below_quality_score = 0.3`) and confirms the channel ID is returned.
    #[tokio::test]
    async fn should_close_returns_true_once_probing_data_arrives() -> anyhow::Result<()> {
        use selector::{CloseCandidate, PeerEdgeInfo, Selector as _, SelectorContext};

        let alice_pk = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*ALICE).as_ref()]);
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(pseudo.as_ref())
                .expect("alice offchain key")
                .public()
        };

        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(125_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let cfg = ChannelLifecycleConfig::default();

        // No observations yet — gate must return false.
        let no_data = CloseCandidate {
            channel: ch,
            offchain_key: Some(alice_pk),
            edge_info: PeerEdgeInfo::default(),
            ticket_score: Some(0.0),
        };
        let ctx_no_data = SelectorContext {
            cfg: &cfg,
            deficit: 0,
            open_candidates: &[],
            close_candidates: &[no_data],
            start_epoch_elapsed: Duration::ZERO,
            bucket_view: selector::BucketView::default(),
            stake_view: selector::StakeView::empty(),
            forwarding_view: selector::ForwardingView::empty(),
        };
        assert!(
            selector::DefaultSelector.select_closes(&ctx_no_data).await.is_empty(),
            "select_closes must return empty before probing data arrives"
        );

        // Edge with last_update > 0 and score below the close threshold.
        let with_data = CloseCandidate {
            channel: ch,
            offchain_key: Some(alice_pk),
            edge_info: PeerEdgeInfo {
                edge_score: Some(0.0), // below close_below_quality_score = 0.3
                last_update: Duration::from_secs(1),
                ..Default::default()
            },
            ticket_score: Some(0.0),
        };
        let ctx_with_data = SelectorContext {
            cfg: &cfg,
            deficit: 0,
            open_candidates: &[],
            close_candidates: &[with_data],
            start_epoch_elapsed: Duration::from_secs(10), // strategy running 10s > last_update 1s
            bucket_view: selector::BucketView::default(),
            stake_view: selector::StakeView::empty(),
            forwarding_view: selector::ForwardingView::empty(),
        };
        let closes = selector::DefaultSelector.select_closes(&ctx_with_data).await;
        assert_eq!(
            closes,
            vec![*ch.get_id()],
            "select_closes must return the channel ID once probing data arrives with low score"
        );
        Ok(())
    }

    /// Full-pipeline test: preexisting channel survives one tick when graph is empty.
    ///
    /// The strategy's close pass must not retire a channel whose peer has never
    /// been observed in the network graph, even after the restart grace window.
    #[tokio::test]
    async fn preexisting_channel_not_closed_in_pipeline_without_probing_data() -> anyhow::Result<()> {
        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(125_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        // Alice must be announced (public: true) so she appears in addr_to_key
        // during the pipeline's peer_addr_map pass.
        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                true,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([ch])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);
        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig {
            tick_interval: Duration::from_millis(100),
            jitter: Duration::ZERO,
            restart: RestartGuardConfig {
                startup_observation_period: Duration::ZERO,
                startup_close_grace_period: Duration::ZERO,
            },
            population: PopulationConfig {
                // Allow closing the last channel so the population guard does
                // not mask the probing gate we are testing.
                min_open_channels: 0,
                ..Default::default()
            },
            // No single top-up is affordable, so the fund pass takes no slot —
            // isolating the close pass. The open pass needs no equivalent lever
            // here: the graph is left empty below, so it never finds a candidate
            // to spend on regardless of affordability.
            funding: FundingConfig {
                topup_capacity: ByteSize::b(u64::MAX),
                ..Default::default()
            },
            ..Default::default()
        };

        // Leave the graph empty — no observations for any peer.
        let node = Arc::new(ChainNode::new(Arc::clone(&connector)));
        let mut strategy: Box<dyn crate::strategy::Strategy + Send> = ChannelLifecycleStrategy::new(cfg).build(node)?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        tokio::time::sleep(Duration::from_secs(1)).await;
        handle.abort();
        let _ = handle.await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;

        assert!(
            channels
                .iter()
                .any(|c| c.destination == *ALICE && c.status == ChannelStatus::Open),
            "preexisting channel must not be closed when the graph has no observations; got {channels:?}"
        );
        Ok(())
    }

    /// Full-pipeline test: close fires after the first graph observation arrives.
    ///
    /// Companion to `preexisting_channel_not_closed_in_pipeline_without_probing_data`.
    /// After the graph receives a low-score edge for Alice the strategy must
    /// initiate closure on the next tick.
    #[tokio::test]
    async fn preexisting_channel_closed_once_probing_data_arrives() -> anyhow::Result<()> {
        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(125_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                true,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([ch])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);
        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig {
            tick_interval: Duration::from_millis(100),
            jitter: Duration::ZERO,
            restart: RestartGuardConfig {
                startup_observation_period: Duration::ZERO,
                startup_close_grace_period: Duration::ZERO,
            },
            population: PopulationConfig {
                // Allow closing the last channel so the population guard
                // does not suppress our single-channel close.
                min_open_channels: 0,
                ..Default::default()
            },
            closure: ClosureConfig {
                close_below_quality_score: 0.3,
                ..Default::default()
            },
            // No single top-up is affordable, so the fund pass takes no slot —
            // isolating the close pass. Alice already has the channel under test,
            // so `existing_dests` excludes her from `open_candidates` regardless
            // of the graph edge injected below — no open-pass lever is needed.
            funding: FundingConfig {
                topup_capacity: ByteSize::b(u64::MAX),
                ..Default::default()
            },
            ..Default::default()
        };

        // Keep a handle to the graph so we can inject an edge mid-run.
        let graph = Arc::new(StubGraph::default());
        let node = Arc::new(ChainNode::with_graph(Arc::clone(&connector), Arc::clone(&graph)));
        let mut strategy: Box<dyn crate::strategy::Strategy + Send> = ChannelLifecycleStrategy::new(cfg).build(node)?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        // First window: no probing data — close must not fire.
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Inject a low-score edge to simulate a completed probe round.
        let alice_pk = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*ALICE).as_ref()]);
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(pseudo.as_ref())
                .expect("alice offchain key")
                .public()
        };
        let my_key = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(&[1u8; 32])
                .expect("my key")
                .public()
        };
        graph.insert_edge(
            my_key,
            alice_pk,
            StubEdge {
                last_update: Duration::from_secs(1),
                score: 0.0, // forces low_quality_score close
                immediate: None,
            },
        );

        // Second window: probing data present — close should fire and confirm.
        tokio::time::sleep(Duration::from_secs(2)).await;
        handle.abort();
        let _ = handle.await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;

        assert!(
            channels
                .iter()
                .any(|c| c.destination == *ALICE && matches!(c.status, ChannelStatus::PendingToClose(_))),
            "channel must be PendingToClose after a low-score observation arrives; got {channels:?}"
        );
        Ok(())
    }

    /// Regression test: finalizer must trigger as soon as `closure_time` is past
    /// by `max_closure_overdue`, with no additional notice-period delay.
    ///
    /// Before the fix the pipeline computed
    /// `overdue = closure_notice_period + max_closure_overdue`, doubling the
    /// wait because `closure_time` is already the deadline (initiation +
    /// notice_period).  Here the closure deadline just passed 1 second ago
    /// and the notice period is set to 60 s.  Under the old code:
    /// `overdue = 60 s + 0 = 60 s`, `elapsed ≈ 1 s < 60 s` → would NOT
    /// finalize.  Under the new code: `overdue = 0`, `elapsed ≈ 1 s >= 0`
    /// → finalizes immediately.
    #[tokio::test]
    async fn finalizer_triggers_immediately_once_overdue_elapsed() -> anyhow::Result<()> {
        // Deadline passed 1 second ago — past due but well within the 60 s notice
        // period the old buggy code would have waited.
        let closure_deadline = std::time::SystemTime::now() - Duration::from_secs(1);
        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(10_u32)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(closure_deadline))
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([ch])
            // 60 s notice period: old code would have computed overdue = 60 s,
            // preventing finalization for a channel only 1 s past its deadline.
            .with_closure_grace_period(Duration::from_secs(60))
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig {
            tick_interval: Duration::from_millis(100),
            jitter: Duration::ZERO,
            finalizer: FinalizerConfig {
                enabled: true,
                max_closure_overdue: Duration::ZERO,
                ..Default::default()
            },
            // Disable fund/open passes to isolate the finalizer. The channel under
            // test is PendingToClose (not Open), so the fund pass already has no
            // candidate regardless; this is belt-and-suspenders should that change.
            funding: FundingConfig {
                topup_capacity: ByteSize::b(u64::MAX),
                ..Default::default()
            },
            ..Default::default()
        };

        let node = Arc::new(ChainNode::new(Arc::clone(&connector)));
        let mut strategy: Box<dyn crate::strategy::Strategy + Send> = ChannelLifecycleStrategy::new(cfg).build(node)?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        tokio::time::sleep(Duration::from_secs(1)).await;
        handle.abort();
        let _ = handle.await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;

        assert!(
            !channels
                .iter()
                .any(|c| c.destination == *ALICE && matches!(c.status, ChannelStatus::PendingToClose(_))),
            "channel whose deadline already passed must not remain PendingToClose; got {channels:?}"
        );
        Ok(())
    }

    /// Full lifecycle: Open → PendingToClose (close pass) → Closed (finalizer pass).
    ///
    /// The channel starts `Open` with a low-quality peer; the close pass
    /// initiates closure (→ `PendingToClose`), and once the emulator's 2-second
    /// grace period elapses the finalizer pass submits the second `close_channel`
    /// call (→ `Closed`).
    #[tokio::test]
    async fn channel_lifecycle_open_to_pending_to_closed() -> anyhow::Result<()> {
        let ch = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(125_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                true,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([ch])
            // Emulator floors at 2 s; we set 0 to get as close to that floor
            // as possible so the test completes in a few seconds.
            .with_closure_grace_period(Duration::ZERO)
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        let cfg = ChannelLifecycleConfig {
            tick_interval: Duration::from_millis(100),
            jitter: Duration::ZERO,
            restart: RestartGuardConfig {
                startup_observation_period: Duration::ZERO,
                startup_close_grace_period: Duration::ZERO,
            },
            population: PopulationConfig {
                min_open_channels: 0,
                ..Default::default()
            },
            closure: ClosureConfig {
                close_below_quality_score: 0.3,
                ..Default::default()
            },
            finalizer: FinalizerConfig {
                enabled: true,
                // Accept channels overdue by any amount once the deadline passes.
                max_closure_overdue: Duration::ZERO,
                ..Default::default()
            },
            // No single top-up is affordable, so the fund pass takes no slot —
            // isolating the close pass. Alice already has the channel under test,
            // so `existing_dests` excludes her from `open_candidates` regardless
            // of the graph edge injected below — no open-pass lever is needed.
            funding: FundingConfig {
                topup_capacity: ByteSize::b(u64::MAX),
                ..Default::default()
            },
            ..Default::default()
        };

        let graph = Arc::new(StubGraph::default());
        let node = Arc::new(ChainNode::with_graph(Arc::clone(&connector), Arc::clone(&graph)));
        let mut strategy: Box<dyn crate::strategy::Strategy + Send> = ChannelLifecycleStrategy::new(cfg).build(node)?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        // First window: no probing data — close must not fire yet.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let alice_pk = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            let pseudo = hopr_api::types::crypto::types::Hash::create(&[(*ALICE).as_ref()]);
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(pseudo.as_ref())
                .expect("alice offchain key")
                .public()
        };
        let my_key = {
            use hopr_api::types::crypto::keypairs::Keypair as _;
            *hopr_api::types::crypto::prelude::OffchainKeypair::from_secret(&[1u8; 32])
                .expect("my key")
                .public()
        };
        graph.insert_edge(
            my_key,
            alice_pk,
            StubEdge {
                last_update: Duration::from_secs(1),
                score: 0.0,
                immediate: None,
            },
        );

        // Second window: close fires → PendingToClose; wait for the 2-second
        // emulator grace period to expire, then the finalizer fires → Closed.
        tokio::time::sleep(Duration::from_secs(4)).await;
        handle.abort();
        let _ = handle.await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;

        assert!(
            !channels.iter().any(|c| c.destination == *ALICE
                && matches!(c.status, ChannelStatus::Open | ChannelStatus::PendingToClose(_))),
            "channel must be fully Closed after the grace period; got {channels:?}"
        );
        Ok(())
    }

    /// When `minimum_ticket_price()` returns `Err`, the fund and open passes must be
    /// skipped for the entire tick, but the close and finalize passes must still run.
    ///
    /// Regression: prior to the face-value fix the error path was shared between
    /// win-prob and ticket price. After the refactor the gating is on ticket price
    /// alone; this test ensures neither fund nor open fires when the price is
    /// unavailable while finalize still fires.
    #[tokio::test]
    async fn pipeline_skips_fund_open_but_still_finalizes_when_ticket_price_unavailable() -> anyhow::Result<()> {
        let module_address: Address = [1; Address::SIZE].into();
        let initial_balance = HoprBalance::from(2_u32);

        // Open channel with balance below the threshold — would normally be funded.
        let underfunded = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(2_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        // PendingToClose channel whose deadline has already passed — ready to finalize.
        let pending = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(10_u32)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                std::time::SystemTime::now() - Duration::from_secs(1),
            ))
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([underfunded, pending])
            .with_closure_grace_period(Duration::from_secs(60))
            .build_dynamic_client(module_address)
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        // Clone before moving into the connector — BlokliTestClient clones share state.
        let client_handle = blokli_sim.clone();
        let connector = create_test_blokli_connector(&BOB_KP, blokli_sim, module_address).await?;
        let connector = Arc::new(connector);
        register_test_safe(&*connector, *BOB).await?;

        // Corrupt the ticket price so every subsequent query_chain_info() returns a
        // value that parse_chain_info_model() cannot parse, causing minimum_ticket_price()
        // to return Err for every tick.
        client_handle.hidden_state_update(|state| {
            state.chain_info.ticket_price = blokli_client::api::types::TokenValueString("invalid-price".into());
        });

        let cfg = ChannelLifecycleConfig {
            tick_interval: Duration::from_millis(100),
            jitter: Duration::ZERO,
            funding: FundingConfig {
                lower_capacity_threshold: ByteSize::b(1),
                topup_capacity: ByteSize::b(1),
                ..Default::default()
            },
            finalizer: FinalizerConfig {
                enabled: true,
                max_closure_overdue: Duration::ZERO,
                ..Default::default()
            },
            restart: RestartGuardConfig {
                startup_observation_period: Duration::ZERO,
                startup_close_grace_period: Duration::ZERO,
            },
            ..Default::default()
        };

        let node = Arc::new(ChainNode::new(Arc::clone(&connector)));
        let mut strategy: Box<dyn crate::strategy::Strategy + Send> = ChannelLifecycleStrategy::new(cfg).build(node)?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        tokio::time::sleep(Duration::from_secs(1)).await;
        handle.abort();
        let _ = handle.await;

        let channels: Vec<ChannelEntry> = connector
            .stream_channels(ChannelSelector::default().with_source(*BOB))
            .context("failed to stream channels")?
            .collect()
            .await;

        // Fund pass must have been skipped: underfunded channel balance is unchanged.
        assert!(
            channels
                .iter()
                .all(|c| c.destination != *ALICE || c.balance == initial_balance),
            "fund pass must be skipped when ticket price is unavailable; balance changed: {channels:?}"
        );

        // Finalize pass must still have run: channel past its deadline is no longer PendingToClose.
        assert!(
            !channels
                .iter()
                .any(|c| c.destination == *CHRIS && matches!(c.status, ChannelStatus::PendingToClose(_))),
            "finalize pass must still run even when ticket price is unavailable; got {channels:?}"
        );

        Ok(())
    }

    // ── Per-channel balance telemetry (hopr-strategy#124) ─────────────────────

    /// An open outgoing channel from this node (`BOB`) to `peer`, staked `stake` wei.
    fn open_channel(peer: Address, stake: u32) -> anyhow::Result<ChannelEntry> {
        Ok(ChannelEntry::builder()
            .between(*BOB, peer)
            .amount(stake)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?)
    }

    /// The published figure is the wxHOPR of all open channels together, so one series
    /// carries the node's allocation without a label per peer or per channel.
    #[test]
    fn total_channel_balance_should_sum_every_open_channel() -> anyhow::Result<()> {
        let first = open_channel(*ALICE, 7)?;
        let second = open_channel(*CHRIS, 11)?;

        assert_eq!(
            total_channel_balance(&[&first, &second]),
            HoprBalance::from(18_u32),
            "the sum of both channel balances"
        );
        assert_eq!(
            total_channel_balance(&[]),
            HoprBalance::zero(),
            "no open channel holds nothing"
        );
        Ok(())
    }

    /// The count the alert fires on must use the fund pass's own comparison: a channel
    /// sitting on the threshold is topped up, so it counts too.
    #[test]
    fn channels_at_or_below_should_count_the_threshold_itself() -> anyhow::Result<()> {
        let threshold = HoprBalance::from(10_u32);
        let below = open_channel(*ALICE, 4)?;
        let at = open_channel(*CHRIS, 10)?;
        let above = open_channel(*DAVE, 11)?;

        assert_eq!(
            channels_at_or_below(&[&below, &at, &above], threshold),
            2,
            "at or below the threshold is topped up; above it is left alone"
        );
        Ok(())
    }

    /// The threshold gauge must report the strategy's own resolved threshold, in base
    /// units, and follow the configured sizing mode.  An alert that re-derives the
    /// threshold itself is exactly what this metric replaces.
    #[test]
    fn lower_balance_threshold_metric_should_follow_the_configured_sizing_mode() {
        let price = HoprBalance::new_base(1);
        let deterministic = FundingConfig::default().resolve::<TestTransport>(price, 0.5);
        let probabilistic = FundingConfig {
            sizing_mode: CapacitySizingMode::Probabilistic {
                success_probability: 0.999,
            },
            ..FundingConfig::default()
        }
        .resolve::<TestTransport>(price, 0.5);

        assert_eq!(
            base_units(deterministic.lower_balance_threshold),
            deterministic.lower_balance_threshold.amount().low_u128() as f64,
            "deterministic: the gauge carries the resolved threshold in base units"
        );
        assert_eq!(
            base_units(probabilistic.lower_balance_threshold),
            probabilistic.lower_balance_threshold.amount().low_u128() as f64,
            "probabilistic: the gauge carries the resolved threshold in base units"
        );
        assert!(
            probabilistic.lower_balance_threshold > deterministic.lower_balance_threshold,
            "the gauge must follow the configured mode, not assume deterministic sizing"
        );
    }
}
