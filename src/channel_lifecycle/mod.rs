//! ## Channel Lifecycle Strategy
//!
//! A unified strategy that owns **open / fund / close / finalize** for outgoing
//! payment channels.  It replaces the combination of `AutoFundingStrategy` +
//! `ClosureFinalizerStrategy` with a single component that maintains a target
//! population of funded outgoing channels against online peers and retires
//! channels to peers that have been absent for too long.
//!
//! ### State machine
//!
//! ```text
//!                                   ┌────────────────────────┐
//!                                   │   no on-chain entry    │
//!                                   └───────────┬────────────┘
//!                                               │ open()  (eligibility passed)
//!                                               ▼
//!                                   ┌────────────────────────┐
//!                                   │     OpenInFlight       │
//!                                   └───────────┬────────────┘
//!                                               │ ChannelOpened
//!                                               ▼
//!                                   ┌────────────────────────┐
//!                                   │         Open           │◄──────────────┐
//!                                   └─────┬──────────┬───────┘               │
//!                below_lower_balance      │          │ staleness/quality drop
//!                       fund()            │          │  close()
//!                           ▼             │          ▼
//!                   ┌──────────────┐      │   ┌────────────────────┐
//!                   │ FundInFlight │      │   │   CloseInFlight    │
//!                   └──────┬───────┘      │   └─────────┬──────────┘
//!                          │ Balance↑     │             │ ChannelClosureInitiated
//!                          ▼              │             ▼
//!                         Open ───────────┘   ┌────────────────────┐
//!                                             │  PendingToClose    │
//!                                             └─────────┬──────────┘
//!                                                       │ deadline + max_closure_overdue
//!                                                       │ finalize()
//!                                                       ▼
//!                                             ┌────────────────────┐
//!                                             │ FinalizeInFlight   │
//!                                             └─────────┬──────────┘
//!                                                       │ ChannelClosed
//!                                                       ▼
//!                                             ┌────────────────────┐
//!                                             │  cooldown (peer)   │
//!                                             └────────────────────┘
//!                                                       │ peer_reopen_cooldown
//!                                                       ▼
//!                                                (eligible to reopen)
//! ```
//!
//! In-flight states are tracked off-chain as `ActionLeases`, keyed by
//! `ChannelId` (fund / close / finalize) or peer `Address` (open).  The on-chain
//! `ChannelStatus` plus those leases together drive transitions.
//!
//! An in-flight state is left by the operation's confirmation resolving, by the
//! chain event on its edge above, or — since neither is guaranteed — by its
//! lease expiring ([`ConcurrencyConfig::action_lease_timeout`]).  After an
//! expiry the next tick re-reads the channel and acts only if the operation is
//! still needed: the chain is the source of truth, not this bookkeeping.
//!
//! The cooldown is keyed by peer `Address` with an `Instant`-stamped map entry.
//!
//! ### Feature flag
//!
//! Enable with `strategy-channel-lifecycle`.

mod config;
pub use config::*;

mod consolidation;
mod events;
mod pipeline;
pub mod selector;
mod strategy;
use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use dashmap::DashMap;
use hopr_api::{
    PeerId,
    types::{
        crypto::prelude::OffchainPublicKey,
        internal::prelude::ChannelId,
        primitive::prelude::{Address, HoprBalance},
    },
};
use parking_lot::Mutex;
use selector::Selector;
pub use strategy::ChannelLifecycleStrategy;

#[cfg(all(feature = "telemetry", not(test)))]
lazy_static::lazy_static! {
    static ref METRIC_CHANNEL_OPENS: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new(
            "hopr_strategy_channel_lifecycle_opens",
            "Count of initiated channel opens",
        ).unwrap();
    static ref METRIC_CHANNEL_FUNDS: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new(
            "hopr_strategy_channel_lifecycle_fundings",
            "Count of initiated channel fundings",
        ).unwrap();
    static ref METRIC_CHANNEL_CLOSES: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new(
            "hopr_strategy_channel_lifecycle_closes",
            "Count of initiated channel closures",
        ).unwrap();
    static ref METRIC_CHANNEL_FINALIZES: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new(
            "hopr_strategy_channel_lifecycle_finalizations",
            "Count of initiated channel closure finalizations",
        ).unwrap();

    /// wxHOPR the safe must hold to satisfy the demand the last tick observed. Zero
    /// when the population is at its floor and no channel needs a top-up. Not updated
    /// on a tick whose chain reads fail — stale is the safe direction; a false zero
    /// would read as "needs nothing".
    static ref METRIC_REQUIRED_SAFE_BALANCE: hopr_api::types::telemetry::SimpleGauge =
        hopr_api::types::telemetry::SimpleGauge::new(
            "hopr_strategy_channel_lifecycle_required_safe_balance_hopr",
            "wxHOPR the safe must hold to satisfy the demand of the most recent successful tick, in base units (may be stale if a required chain read fails)",
        ).unwrap();

    /// wxHOPR held by all open outgoing channels together, in base units: one series per
    /// node, so the series space does not grow with the peers or the channels the node has
    /// ever had.
    static ref METRIC_CHANNELS_BALANCE_SUM: hopr_api::types::telemetry::SimpleGauge =
        hopr_api::types::telemetry::SimpleGauge::new(
            "hopr_strategy_channel_lifecycle_channels_balance_sum_hopr",
            "wxHOPR held by all open outgoing channels together, in base units, from the most recent successful tick",
        ).unwrap();

    /// Open channels the fund pass would top up, counted against the threshold below.
    ///
    /// The sum above cannot answer this: it hides a single underfunded channel, and this
    /// count is what the low-balance alert fires on.  One series per node.
    static ref METRIC_CHANNELS_AT_OR_BELOW_THRESHOLD: hopr_api::types::telemetry::SimpleGauge =
        hopr_api::types::telemetry::SimpleGauge::new(
            "hopr_strategy_channel_lifecycle_channels_at_or_below_threshold",
            "Number of open outgoing channels whose balance is at or below the lower balance threshold the strategy tops up at, on the most recent tick with known ticket economics (may be stale if a required chain read fails)",
        ).unwrap();

    /// Channel balance at or below which the fund pass tops the channel up: the same resolved
    /// figure the pass compares every channel against, so an alert on it fires only
    /// when the strategy itself would act.
    static ref METRIC_LOWER_BALANCE_THRESHOLD: hopr_api::types::telemetry::SimpleGauge =
        hopr_api::types::telemetry::SimpleGauge::new(
            "hopr_strategy_channel_lifecycle_lower_balance_threshold_hopr",
            "wxHOPR channel balance at or below which the strategy tops the channel up, in base units, resolved from ticket price and winning probability at the most recent tick with known ticket economics (may be stale if a required chain read fails)",
        ).unwrap();

    // ── Diversity / anonymity ─────────────────────────────────────────────────
    /// Shannon-entropy-based effective number of distinct (latency, subnet) cells.
    static ref METRIC_EFFECTIVE_BUCKETS: hopr_api::types::telemetry::SimpleGauge =
        hopr_api::types::telemetry::SimpleGauge::new(
            "hopr_strategy_channel_lifecycle_effective_buckets",
            "Effective number of distinct (latency, subnet) bucket cells among open channels (2^H)",
        ).unwrap();

    /// Per-cell channel count, labelled by the cell description.
    static ref METRIC_BUCKET_COUNT: hopr_api::types::telemetry::MultiGauge =
        hopr_api::types::telemetry::MultiGauge::new(
            "hopr_strategy_channel_lifecycle_bucket_count",
            "Number of open channels in each (latency, subnet) bucket cell",
            &["cell"],
        ).unwrap();

    /// Variance of round-trip times across all open channels, in milliseconds.
    static ref METRIC_LATENCY_VARIANCE_MS: hopr_api::types::telemetry::SimpleGauge =
        hopr_api::types::telemetry::SimpleGauge::new(
            "hopr_strategy_channel_lifecycle_latency_variance_ms",
            "Variance of round-trip times (ms) across all open channels",
        ).unwrap();

    /// Number of distinct /24 or /48 subnet prefixes among open channels.
    static ref METRIC_SUBNET_COUNT: hopr_api::types::telemetry::SimpleGauge =
        hopr_api::types::telemetry::SimpleGauge::new(
            "hopr_strategy_channel_lifecycle_subnet_count",
            "Number of distinct subnet prefixes among open channels",
        ).unwrap();

    /// Average per-axis score across all open-channel candidates for the last tick.
    /// Only non-zero when the multi-objective selector is active.
    static ref METRIC_SCORE_AXIS: hopr_api::types::telemetry::MultiGauge =
        hopr_api::types::telemetry::MultiGauge::new(
            "hopr_strategy_channel_lifecycle_score_axis",
            "Average per-axis score across open candidates in the last strategy tick",
            &["axis"],
        ).unwrap();
}

/// Identifies one holder of a slot, so a release can tell its own slot from a
/// successor's.
///
/// Ownership turns over when a lease expires and a later attempt takes the key.
/// The stale attempt may still report back — a slow confirmation eventually
/// resolves — and must not free the successor's live slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeaseId(u64);

/// A held slot: who holds it, and until when.
#[derive(Debug, Clone, Copy)]
struct Lease {
    holder: LeaseId,
    until: Instant,
}

/// Time-bounded exclusive slots for in-flight chain-write operations.
///
/// A slot is taken before a transaction is submitted and released when its
/// confirmation resolves or its chain event arrives.  Neither is guaranteed —
/// the event broadcast drops events under load, and a confirmation may never
/// resolve — so each slot also carries a deadline.
///
/// Without it one lost signal suppresses that channel's operation forever, and
/// since slots share a global budget
/// ([`ConcurrencyConfig::max_concurrent_actions`]), enough lost signals suppress
/// every operation on every channel.
struct ActionLeases<K> {
    leases: DashMap<K, Lease>,
    /// Source of [`LeaseId`]s, unique across every key of this set.
    next_holder: AtomicU64,
}

impl<K: Eq + Hash> std::fmt::Debug for ActionLeases<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionLeases")
            .field("slots", &self.leases.len())
            .finish_non_exhaustive()
    }
}

impl<K: Eq + Hash> Default for ActionLeases<K> {
    fn default() -> Self {
        Self {
            leases: DashMap::new(),
            next_holder: AtomicU64::new(0),
        }
    }
}

impl<K: Eq + Hash + Clone> ActionLeases<K> {
    /// Takes the slot for `key` for at most `timeout`, unless it is already
    /// held.  Returns the caller's [`LeaseId`] if it now holds the slot.
    fn acquire(&self, key: K, timeout: Duration) -> Option<LeaseId> {
        use dashmap::mapref::entry::Entry;

        let now = Instant::now();
        let holder = LeaseId(self.next_holder.fetch_add(1, Ordering::Relaxed));
        let lease = Lease {
            holder,
            until: now + timeout,
        };

        match self.leases.entry(key) {
            // Still held by an operation that has not reported back yet.
            Entry::Occupied(held) if held.get().until > now => None,
            Entry::Occupied(mut expired) => {
                expired.insert(lease);
                Some(holder)
            }
            Entry::Vacant(free) => {
                free.insert(lease);
                Some(holder)
            }
        }
    }

    /// Releases the slot for `key` if `holder` still holds it.
    ///
    /// Used by an operation reporting its own outcome; a no-op once the slot has
    /// turned over, so the successor keeps it.
    fn release_owned(&self, key: &K, holder: LeaseId) {
        self.leases.remove_if(key, |_, lease| lease.holder == holder);
    }

    /// Releases the slot for `key` whoever holds it.
    ///
    /// Used by chain events, which report on the channel rather than on one
    /// attempt and so carry no [`LeaseId`].  Releasing an unheld slot is a
    /// no-op, as an event arriving after a restart or a deadline does.
    fn release(&self, key: &K) {
        self.leases.remove(key);
    }

    /// Whether `key`'s slot is currently held.  Expired slots read as free even
    /// before [`ActionLeases::sweep`] removes them.
    fn is_held(&self, key: &K) -> bool {
        self.leases.get(key).is_some_and(|lease| lease.until > Instant::now())
    }

    /// Number of slots currently held, excluding expired ones.
    fn held_count(&self) -> usize {
        let now = Instant::now();
        self.leases.iter().filter(|entry| entry.value().until > now).count()
    }

    /// Drops expired entries.  Reclaims memory only — expired slots already read
    /// as free.
    fn sweep(&self) {
        let now = Instant::now();
        self.leases.retain(|_, lease| lease.until > now);
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }
}

#[cfg(test)]
mod action_leases {
    use super::*;

    const HELD: Duration = Duration::from_secs(3600);
    /// Expires the instant it is taken: a lease whose operation overran it.
    const EXPIRED: Duration = Duration::ZERO;

    #[test]
    fn action_leases_should_refuse_a_second_holder_while_the_slot_is_held() {
        let leases = ActionLeases::default();

        assert!(leases.acquire("channel", HELD).is_some(), "a free slot may be taken");
        assert!(
            leases.acquire("channel", HELD).is_none(),
            "a held slot may not be taken again"
        );
        assert_eq!(leases.held_count(), 1);
    }

    #[test]
    fn action_leases_should_hand_the_slot_over_when_the_lease_has_expired() {
        let leases = ActionLeases::default();

        assert!(leases.acquire("channel", EXPIRED).is_some());
        assert!(
            leases.acquire("channel", HELD).is_some(),
            "an expired slot is free to take"
        );
        assert!(leases.is_held(&"channel"));
    }

    /// An operation that overran its lease may still report back.  Releasing by
    /// key alone would free the successor's live slot, letting a third attempt
    /// start while the second is still in flight.
    #[test]
    fn action_leases_should_keep_the_slot_when_a_stale_holder_releases_it() {
        let leases = ActionLeases::default();

        let overran = leases.acquire("channel", EXPIRED).expect("a free slot");
        let successor = leases.acquire("channel", HELD).expect("an expired slot is free");

        leases.release_owned(&"channel", overran);
        assert!(leases.is_held(&"channel"), "the successor must keep the slot it holds");

        leases.release_owned(&"channel", successor);
        assert!(!leases.is_held(&"channel"), "its own holder may release it");
    }

    /// Events report on the channel, not on one attempt, so they release
    /// whoever holds the slot.
    #[test]
    fn action_leases_should_release_any_holder_when_a_chain_event_reports() {
        let leases = ActionLeases::default();

        leases.acquire("channel", HELD).expect("a free slot");
        leases.release(&"channel");

        assert!(!leases.is_held(&"channel"));
        assert!(leases.is_empty());
    }

    #[test]
    fn action_leases_should_drop_expired_slots_when_swept() {
        let leases = ActionLeases::default();

        leases.acquire("expired", EXPIRED).expect("a free slot");
        leases.acquire("held", HELD).expect("a free slot");
        leases.sweep();

        assert!(!leases.is_empty(), "a held slot survives the sweep");
        assert_eq!(leases.held_count(), 1);
        assert!(leases.is_held(&"held"));
    }
}

/// What a spending write is aimed at. Two writes with the same key target the same channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SpendKey {
    /// An open towards a peer.
    Open(Address),
    /// A top-up of a channel.
    Fund(ChannelId),
}

/// Circuit breaker for the chain writes that spend from the Safe: opens and top-ups.
///
/// [`ActionLeases`] bound how many writes are *in flight*. A slot is freed when its operation reports
/// back, when a chain event arrives, or when its deadline passes, and none of those says the chain
/// accepted anything. During a long silence that lets the strategy submit a full action budget of new
/// writes again at every lease expiry, and each of them can still land once the chain recovers.
///
/// The guard remembers the spending writes admitted since the last sign of progress, across the whole
/// strategy. It refuses a second write for a channel that already has one unresolved, and refuses any
/// write once the unresolved ones reach the action budget. Progress is a confirmation that resolved, a
/// chain event for an own channel, or a change in the own channels that a tick reads; it forgets every
/// unresolved write. While it refuses, one probe write is admitted per backoff period, always for a
/// channel with no unresolved write. The period starts at
/// [`StallMitigationConfig::initial_backoff`] and doubles with every probe up to
/// [`StallMitigationConfig::max_backoff`], so a node that lost every answer still finds out when the
/// chain answers again, at a falling cost. Closes and finalizations are not guarded: they return funds.
#[derive(Debug, Default)]
struct WriteStallGuard {
    state: Mutex<StallState>,
}

#[derive(Debug, Default)]
struct StallState {
    /// Spending writes admitted since the last progress.
    unresolved: HashSet<SpendKey>,
    /// The current backoff period, once the budget has been reached.
    backoff: Option<Duration>,
    /// When the next probe may be admitted. Set once the count reaches the budget.
    next_probe: Option<Instant>,
    /// Whether a write has been refused since the last progress. Makes the transition loggable once.
    holding_back: bool,
}

impl StallState {
    fn hold_back(&mut self) {
        if !self.holding_back {
            self.holding_back = true;
            tracing::warn!(
                unresolved = self.unresolved.len(),
                backoff = ?self.backoff,
                "channel-lifecycle: no chain write has resolved; holding back new opens and top-ups"
            );
        }
    }
}

impl WriteStallGuard {
    /// Whether the spending write for `key` may be dispatched now. Remembers it when it may.
    ///
    /// `limit` is [`ConcurrencyConfig::max_concurrent_actions`].
    fn admit(&self, key: SpendKey, limit: usize, cfg: &StallMitigationConfig) -> bool {
        let now = Instant::now();
        let mut state = self.state.lock();

        if state.unresolved.contains(&key) {
            state.hold_back();
            return false;
        }

        if state.unresolved.len() < limit {
            state.unresolved.insert(key);
            if state.unresolved.len() == limit {
                let backoff = *state.backoff.get_or_insert(cfg.initial_backoff);
                state.next_probe = Some(now + backoff);
            }
            return true;
        }

        match state.next_probe {
            Some(at) if now >= at => {
                state.unresolved.insert(key);
                let next = state
                    .backoff
                    .map_or(cfg.initial_backoff, |b| (b * 2).min(cfg.max_backoff));
                state.backoff = Some(next);
                state.next_probe = Some(now + next);
                tracing::debug!(
                    ?next,
                    "channel-lifecycle: admitting a probe write while no chain write has resolved"
                );
                true
            }
            _ => {
                state.hold_back();
                false
            }
        }
    }

    /// Takes back an admission whose write failed to submit.
    ///
    /// A submission that errors outright queued nothing, so it cannot land later and says nothing about
    /// whether the chain answers. A confirmation that errors or times out is different: the write may
    /// still land, so it stays counted.
    fn refund(&self, key: SpendKey, limit: usize) {
        let mut state = self.state.lock();
        state.unresolved.remove(&key);
        if state.unresolved.len() < limit {
            state.holding_back = false;
            state.next_probe = None;
        }
    }

    /// Records a sign that the chain is answering and lifts any hold.
    fn progress(&self) {
        let was_holding_back = std::mem::take(&mut *self.state.lock()).holding_back;
        if was_holding_back {
            tracing::info!("channel-lifecycle: chain writes are resolving again; resuming opens and top-ups");
        }
    }

    /// Whether spending writes are currently being refused.
    fn is_holding_back(&self) -> bool {
        self.state.lock().holding_back
    }
}

#[cfg(test)]
mod write_stall_guard {
    use super::*;

    const LIMIT: usize = 3;

    fn key(n: u8) -> SpendKey {
        SpendKey::Open(Address::from([n; 20]))
    }

    fn far() -> StallMitigationConfig {
        StallMitigationConfig {
            initial_backoff: Duration::from_secs(3600),
            max_backoff: Duration::from_secs(7200),
        }
    }

    fn fill(guard: &WriteStallGuard, cfg: &StallMitigationConfig) {
        for n in 0..LIMIT as u8 {
            assert!(guard.admit(key(n), LIMIT, cfg));
        }
    }

    #[test]
    fn write_stall_guard_should_admit_writes_up_to_the_limit_then_refuse() {
        let guard = WriteStallGuard::default();
        fill(&guard, &far());

        assert!(
            !guard.admit(key(100), LIMIT, &far()),
            "the write past the budget is refused"
        );
        assert!(guard.is_holding_back());
    }

    #[test]
    fn write_stall_guard_should_refuse_a_second_write_for_the_same_channel() {
        let guard = WriteStallGuard::default();

        assert!(guard.admit(key(1), LIMIT, &far()));
        assert!(
            !guard.admit(key(1), LIMIT, &far()),
            "a channel with an unresolved write is left alone even though the budget has room"
        );
        assert!(guard.admit(key(2), LIMIT, &far()), "another channel may still be tried");
    }

    #[test]
    fn write_stall_guard_should_not_hold_back_while_the_budget_is_merely_full() {
        let guard = WriteStallGuard::default();
        fill(&guard, &far());

        assert!(
            !guard.is_holding_back(),
            "a full budget is the normal busy state; only a refused write is a hold"
        );
    }

    #[test]
    fn write_stall_guard_should_admit_again_after_progress() {
        let guard = WriteStallGuard::default();
        fill(&guard, &far());
        assert!(!guard.admit(key(100), LIMIT, &far()));

        guard.progress();

        assert!(!guard.is_holding_back(), "progress lifts the hold");
        fill(&guard, &far());
    }

    #[test]
    fn write_stall_guard_should_free_a_slot_when_a_write_failed_to_submit() {
        let guard = WriteStallGuard::default();
        fill(&guard, &far());
        guard.refund(key(0), LIMIT);

        assert!(
            guard.admit(key(0), LIMIT, &far()),
            "a write that never left the node frees its slot, and its channel"
        );
        assert!(!guard.admit(key(100), LIMIT, &far()), "and only that one slot");
    }

    #[test]
    fn write_stall_guard_should_stop_holding_back_when_a_refund_leaves_room() {
        let guard = WriteStallGuard::default();
        fill(&guard, &far());
        assert!(!guard.admit(key(100), LIMIT, &far()));
        assert!(guard.is_holding_back());

        guard.refund(key(0), LIMIT);

        assert!(
            !guard.is_holding_back(),
            "room below the limit means nothing is being refused"
        );
    }

    #[test]
    fn write_stall_guard_should_back_off_exponentially_up_to_the_maximum() {
        const INITIAL: Duration = Duration::from_millis(40);
        let cfg = StallMitigationConfig {
            initial_backoff: INITIAL,
            max_backoff: INITIAL * 3,
        };
        let guard = WriteStallGuard::default();
        fill(&guard, &cfg);
        assert!(!guard.admit(key(100), LIMIT, &cfg), "no probe before the first backoff");

        // Each probe is admitted one backoff after the previous, and the wait after it is twice as long, capped.
        let mut waited = [INITIAL, INITIAL * 2, INITIAL * 3, INITIAL * 3].into_iter();
        let mut next_key = 100;
        while let Some(period) = waited.next() {
            std::thread::sleep(period + Duration::from_millis(10));
            assert!(
                guard.admit(key(next_key), LIMIT, &cfg),
                "a probe is admitted once the {period:?} backoff has passed"
            );
            next_key += 1;
            assert!(
                !guard.admit(key(next_key), LIMIT, &cfg),
                "only one probe is admitted per backoff"
            );
            if let Some(next) = waited.clone().next() {
                std::thread::sleep(next / 2);
                assert!(
                    !guard.admit(key(next_key), LIMIT, &cfg),
                    "the next backoff ({next:?}) is longer than {:?}",
                    next / 2 + Duration::from_millis(10)
                );
            }
        }
    }

    #[test]
    fn write_stall_guard_should_restart_the_backoff_after_progress() {
        const INITIAL: Duration = Duration::from_millis(40);
        let cfg = StallMitigationConfig {
            initial_backoff: INITIAL,
            max_backoff: INITIAL * 8,
        };
        let guard = WriteStallGuard::default();
        fill(&guard, &cfg);
        std::thread::sleep(INITIAL * 2);
        assert!(guard.admit(key(100), LIMIT, &cfg), "first probe");

        guard.progress();
        fill(&guard, &cfg);
        std::thread::sleep(INITIAL * 2);

        assert!(
            guard.admit(key(101), LIMIT, &cfg),
            "after progress the backoff is back at its initial period, not the doubled one"
        );
    }
}

/// Per-channel observation snapshot used by the proactive funding estimate and
/// by the closure-cooldown reconciliation.
#[derive(Clone)]
struct ChannelObservation {
    balance: HoprBalance,
    ticket_index: u64,
    at: Instant,
    /// Whether the channel was `Closed` when last observed. Lets the snapshot pass
    /// start the reopen cooldown on the first tick a closure is seen, covering a
    /// lost or delayed `Closed` event.
    closed: bool,
}

/// Cached `peer_id → (offchain key, chain address)` map plus the timestamp at
/// which it was last refreshed.  Lets the snapshot pass skip the full account
/// stream on most ticks.
struct PeerAddrCache {
    refreshed_at: Instant,
    map: HashMap<PeerId, (OffchainPublicKey, Address)>,
}

/// The running strategy instance.  Generic over the node type `N` so that
/// callers can provide any node implementation satisfying the required traits.
///
/// Constructed via [`ChannelLifecycleStrategy::build`]; the builder erases `N`
/// behind `Box<dyn Strategy + Send>`.
struct ChannelLifecycleStrategyInner<N> {
    cfg: ChannelLifecycleConfig,
    node: Arc<N>,
    /// Pluggable selection policy.  Decides which peers to open channels with
    /// and which open channels to retire.  Pipeline invariants (population
    /// floor, concurrent-action caps, safe-balance budget) are enforced by the
    /// pipeline regardless of the selector's choices.
    selector: Arc<dyn Selector>,
    /// Destination addresses for channels currently being opened.
    open_in_flight: Arc<ActionLeases<Address>>,
    /// Channel IDs with an in-flight funding transaction.
    fund_in_flight: Arc<ActionLeases<ChannelId>>,
    /// Channel IDs with an in-flight closure transaction.
    close_in_flight: Arc<ActionLeases<ChannelId>>,
    /// Channel IDs with an in-flight finalization transaction.
    finalize_in_flight: Arc<ActionLeases<ChannelId>>,
    /// Peer addresses mapped to the `Instant` when their cooldown expires.
    cooldown: Arc<DashMap<Address, Instant>>,
    /// When this strategy instance started; used by the restart guard.
    start_epoch: Instant,
    /// Most-recently recorded balance/ticket_index snapshot per channel.
    last_observed: Arc<DashMap<ChannelId, ChannelObservation>>,
    /// Cumulative ticket count increments from `TicketRedeemed` events.
    peer_ticket_activity: Arc<DashMap<Address, u64>>,
    /// TTL-cached peer-id → (offchain key, chain address) map.  Avoids
    /// streaming the full on-chain account list on every tick.
    peer_addr_cache: Arc<Mutex<Option<PeerAddrCache>>>,
    /// Economics resolved by the most-recent pipeline tick, shared with the
    /// event-driven funding handler so it reuses per-tick values instead of
    /// issuing fresh chain RPC calls on every balance-decrease event.
    last_resolved_funding: Arc<Mutex<Option<ResolvedFunding>>>,
    /// This strategy's externally observable state, recomputed fresh every tick.
    /// `AtomicStrategyState` (the shared `hopr-api` atomic wrapper) is a lock-free wrapper — no mutex
    /// needed for a value with no invariant tying it to any other field.
    state: Arc<crate::strategy::AtomicStrategyState>,
    /// Monotonically increasing tick number, one per `run_pipeline` call. Carried as a
    /// `tracing` span field so every log line one tick emits can be correlated, even
    /// though ticks never overlap (`run_pipeline` is only ever awaited sequentially).
    tick_counter: AtomicU64,
    /// Consecutive ticks each channel's destination peer has been observed
    /// disconnected.  Debounces the connectivity close trigger against a single
    /// missed observation (see [`ClosureConfig::close_after_disconnected_ticks`]);
    /// reset to zero on any tick the peer is connected, and pruned to live
    /// channels each tick so it cannot grow without bound.
    disconnect_streak: Arc<DashMap<Address, usize>>,
    /// Holds back opens and top-ups while no chain write resolves; see [`WriteStallGuard`].
    write_stall: Arc<WriteStallGuard>,
}

impl<N> ChannelLifecycleStrategyInner<N> {
    /// Records this tick's observed state. Logs only on a genuine transition — a
    /// persistently degraded node must not re-log every `tick_interval`.
    fn set_state(&self, next: crate::strategy::StrategyState) {
        let prev = self.state.swap(next, Ordering::Relaxed);
        if prev != next {
            tracing::info!(from = %prev, to = %next, "channel-lifecycle: strategy state changed");
        }
    }
}
