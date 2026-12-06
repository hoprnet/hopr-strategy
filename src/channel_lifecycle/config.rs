use std::{collections::HashSet, time::Duration};

use bytesize::ByteSize;
use hopr_api::{
    node::PacketTransport,
    types::{
        internal::routing::RoutingOptions,
        primitive::prelude::{Address, HoprBalance, U256, UnitaryFloatOps},
    },
};
use serde::{Deserialize, Serialize};
use serde_with::{DisplayFromStr, serde_as};
use validator::Validate;

/// Paid downstream relay hops every channel stake is sized for.
///
/// Sourced from hopr-lib's published maximum intermediate hop count
/// ([`RoutingOptions::MAX_INTERMEDIATE_HOPS`]) — the longest path the protocol can encode,
/// not a tuning parameter, and currently `3`. hopr-lib publishes it as this routing constant
/// rather than as a per-node chain value (the chain exposes ticket price and win probability,
/// but no path-length), so it is read from there rather than the chain interface, and the
/// value falls back to the protocol maximum whichever way it is obtained.
///
/// A ticket's face value is `ticket_price × hops / win_prob`, and the issuing node cannot know
/// how long a path a given packet will take, so sizing below the maximum under-funds the
/// tickets a relayer must issue and the channel stalls mid-relay on any path that exceeds the
/// guess. Sizing at the maximum over-funds shorter paths instead, which only leaves balance
/// idle until the channel closes.
pub(crate) const ASSUMED_HOPS: u32 = RoutingOptions::MAX_INTERMEDIATE_HOPS as u32;

/// Population thresholds: how many open channels to maintain.
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PopulationConfig {
    /// Minimum number of open outgoing channels.  Closures are suppressed
    /// when the open count would drop below this.  Default: 5.
    #[default = 5]
    pub min_open_channels: usize,

    /// Target number of open outgoing channels.  New channels are opened until
    /// this target is reached.  Default: 8.
    #[default = 8]
    pub target_open_channels: usize,

    /// How long a peer is ineligible for a new channel after its previous
    /// channel was closed.  Counted from `ChannelClosed` — after closure is
    /// already fully confirmed on-chain, so this never races the closure
    /// itself.  Sized at roughly one on-chain closure cycle so a reopen never
    /// looks premature relative to how long retiring the old channel took,
    /// without padding on top of that.  Default: 15 minutes.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(15 * 60))]
    pub peer_reopen_cooldown: Duration,
}

/// Peer eligibility filters for channel opening and for determining staleness.
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EligibilityConfig {
    /// Only open channels to peers that are currently connected.  Default: true.
    #[default = true]
    pub require_currently_connected: bool,

    /// Peer quality score threshold `[0.0, 1.0]` for opening new channels.
    /// Default: 0.5.
    ///
    /// A peer this node has no `Open`/`PendingToClose` channel with is scored on its
    /// direct probe stream when the loopback verdict would otherwise zero it, so the
    /// default gate cannot deadlock a fresh node that has no channel to route a
    /// loopback over.
    #[default = 0.5]
    pub min_peer_quality_score: f64,

    /// Weight applied to the graph edge score in the composite peer score.
    /// Default: 0.6.
    #[default = 0.6]
    pub peer_quality_weight: f64,

    /// Weight applied to the normalised ticket-activity signal in the
    /// composite peer score.  Default: 0.4.
    #[default = 0.4]
    pub ticket_activity_weight: f64,

    /// Only close a channel when the peer has been observed since the strategy
    /// started running (i.e. `edge.last_update()` is more recent than
    /// `start_epoch.elapsed()`).  Protects against retiring channels for which
    /// the local view is still warming up after a restart.  Default: true.
    #[default = true]
    pub require_observed_since_start: bool,

    /// If set, only open channels to addresses in this list, and close every
    /// open channel to an address outside it.  Those closes ignore
    /// `min_open_channels` and the startup shielding, but obey
    /// `close_max_concurrent`, and such channels are not topped up.  An empty
    /// list therefore closes every channel; `None` means all peers are
    /// eligible.  Default: None.
    #[default(None)]
    pub allowlist: Option<HashSet<Address>>,

    /// Never open channels to addresses in this list.  Default: empty.
    #[default(HashSet::new())]
    pub blocklist: HashSet<Address>,

    /// Prefer peers that fund their own outgoing channels.  When `true`, a
    /// candidate with fewer than [`minimum_peer_outgoing_channels`] funded
    /// outgoing channels is a *ticket sink*: it can only ever be a path's last
    /// hop, never an intermediate relay, so it cannot carry the 2- and 3-hop
    /// paths this node builds.  Every active selector ranks such peers strictly
    /// below every forwarding-capable candidate and opens to them only as a last
    /// resort when no capable peer can fill an open slot — never barred.
    /// Default: true.
    ///
    /// [`minimum_peer_outgoing_channels`]: Self::minimum_peer_outgoing_channels
    #[default = true]
    pub demote_non_forwarding_peers: bool,

    /// Funded outgoing channels a peer must source for it to count as
    /// forwarding-capable rather than a ticket sink.  Only consulted when
    /// [`demote_non_forwarding_peers`] is set.  Values below 1 are treated as 1
    /// (a peer with zero outgoing channels is always a sink).  Default: 1.
    ///
    /// [`demote_non_forwarding_peers`]: Self::demote_non_forwarding_peers
    #[default = 1]
    pub minimum_peer_outgoing_channels: usize,
}

impl EligibilityConfig {
    /// Composite peer-quality score combining the edge score with the
    /// normalised ticket-activity signal (hopr-strategy#84).  When
    /// `ticket_score` is `None` — no redemption observed yet for this peer —
    /// the score is the edge score alone, so a peer isn't held below
    /// `peer_quality_weight` purely for lacking ticket history.  Once a
    /// redemption is observed the full two-signal composite applies and can
    /// score *below* the edge-only value — a borderline peer can fall under
    /// `close_below_quality_score` right after its first redemption.
    pub(crate) fn composite_quality_score(&self, edge_score: f64, ticket_score: Option<f64>) -> f64 {
        match ticket_score {
            Some(ticket_score) => self.peer_quality_weight * edge_score + self.ticket_activity_weight * ticket_score,
            None => edge_score,
        }
    }
}

/// How the strategy converts a data-capacity [`ByteSize`] to a wxHOPR channel
/// stake at runtime.
///
/// # Ticket economics
///
/// A packet relayed over an `h`-hop path is paid for with probabilistic
/// tickets.  On-chain (`HoprTicketFactory`), a single winning ticket's face
/// value is
///
/// ```text
/// face_value = ticket_price × hops / win_prob
/// ```
///
/// i.e. per packet the sender issues **one** aggregated multi-hop ticket of face
/// value `ticket_price × hops / win_prob` against this channel (not `h`
/// independent tickets) — a large, indivisible amount redeemed with probability
/// `win_prob`.  The winning tickets over `N` packets are therefore a single
/// `Binomial(N, win_prob)`, and the total channel drain `D` is that count scaled
/// by one face value:
///
/// ```text
/// D    = (ticket_price × hops / win_prob) × Binomial(N, win_prob)
/// E[D] = N × hops × ticket_price                              (win-prob independent)
/// σ[D] = hops × ticket_price × √(N × (1 − win_prob) / win_prob)
/// ```
///
/// Note `E[D]` does **not** depend on `win_prob`: lower win-prob means rarer but
/// proportionally larger payouts, so the mean drain is unchanged while the
/// variance grows as `1 / win_prob`.
///
/// # The one-winning-ticket floor (applies to every mode)
///
/// A channel is useless to the path selector unless its balance clears the
/// first-edge requirement `remaining_hops × ticket_price / win_prob`
/// (`hopr_api::graph::function::balance_suffices`); below it the edge is pruned
/// and the channel cannot be a first hop.  This coincides with the floor below
/// which a channel cannot even *issue* its next ticket (face value exceeds
/// balance), so a single full-path winning ticket is the floor every resolved
/// stake is floored at:
///
/// ```text
/// stake = max( ticket_price × hops / win_prob ,  <mode term> )
/// ```
///
/// Without this floor, at HOPR's production win-probs (1e-4 … 1e-6) a stake
/// sized to the *mean* drain can be smaller than one winning ticket, so a
/// channel cannot relay a single packet.  The floor guarantees every field
/// (initial, top-up, and lower threshold) covers at least one full-path winning
/// ticket for the deepest path the node routes.
///
/// # Modes
///
/// Both modes are floored as above; they differ only in the buffer added above
/// the mean drain.  At `win_prob = 1.0` the variance vanishes (`σ = 0`) and both
/// collapse to `N × hops × ticket_price`.
///
/// # Configuration (YAML)
///
/// ```yaml
/// # Mean-drain stake (default); floored at one winning ticket.
/// sizing_mode: deterministic
///
/// # Statistical guarantee; adds k·σ above the mean drain.
/// sizing_mode:
///   probabilistic:
///     success_probability: 0.999
///
/// # `success_probability` defaults to 0.999, but the empty map is required.
/// sizing_mode:
///   probabilistic: {}
/// ```
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CapacitySizingMode {
    /// `stake = max( ticket_price × hops / win_prob ,  N × hops × ticket_price )`
    ///
    /// Sizes the stake to the **expected** drain `N × hops × ticket_price`,
    /// floored at one winning ticket.  The main term is independent of
    /// `win_prob`, so the stake is insensitive to win-prob fluctuations; the
    /// floor is the only win-prob-dependent part.
    ///
    /// This is the **default**.  Because payouts are lumpy, roughly half of all
    /// fund cycles see the channel drain slightly faster than the mean — this
    /// triggers a top-up sooner (handled by proactive funding), never message
    /// loss, as long as the balance stays above the one-winning-ticket floor.
    ///
    /// ```yaml
    /// sizing_mode: deterministic
    /// ```
    #[default]
    Deterministic,

    /// `stake = max( ticket_price × hops / win_prob ,  E[D] + k·σ[D] )`
    /// where `k = Φ⁻¹(success_probability)`,
    /// `E[D] = N × hops × ticket_price` and
    /// `σ[D] = hops × ticket_price × √(N × (1 − win_prob) / win_prob)`.
    ///
    /// Adds `k` standard deviations on top of the mean drain so the channel
    /// carries its full configured capacity between top-ups with probability
    /// `success_probability`.  Costs more capital than `Deterministic` and, at
    /// low win-prob, the `1 / win_prob` variance makes the buffer large — use
    /// when premature top-ups must be minimised on high-value paths.
    ///
    /// # Worked example — default confidence (k ≈ 3.09)
    ///
    /// Parameters: N = 100 000 packets, win_prob = 0.01, hops = 3,
    /// ticket_price = 0.01 wxHOPR.
    ///
    /// ```text
    /// E[D]  = N × h × tp                       = 3,000 wxHOPR
    /// σ[D]  = h × tp × √(N × (1−p)/p)           ≈ 94.39 wxHOPR
    /// stake ≈ 3,000 + 3.09 × 94.39             ≈ 3,292 wxHOPR
    /// ```
    ///
    /// At `win_prob = 1.0` the variance term vanishes and the formula collapses
    /// to `N × hops × ticket_price` — identical to `Deterministic`.
    ///
    /// ```yaml
    /// sizing_mode:
    ///   probabilistic:
    ///     success_probability: 0.999
    /// ```
    Probabilistic {
        /// Probability that the channel does **not** drain prematurely in any
        /// given fund cycle.  Must be in the range `(0.5, 1.0)`.
        ///
        /// | value  | k (z-score) | notes |
        /// |--------|-------------|-------|
        /// | 0.841  | 1.0  | one-sigma; adequate for large N |
        /// | 0.977  | 2.0  | two-sigma |
        /// | 0.999  | 3.09 | recommended for most deployments |
        /// | 0.9999 | 3.72 | four-nines; use for very small N or mission-critical paths |
        #[serde(default = "default_success_probability")]
        #[default = 0.999]
        success_probability: f64,
    },
}

#[inline]
fn default_success_probability() -> f64 {
    0.999
}

/// Rejects a zero duration where zero disables the protection rather than
/// meaning "no limit": a zero lease expires on the spot, so every pass would
/// re-submit a transaction already in flight, and a zero read budget makes every
/// read unavailable.
fn validate_non_zero(duration: &Duration) -> Result<(), validator::ValidationError> {
    match duration.is_zero() {
        true => Err(validator::ValidationError::new("duration must be greater than zero")),
        false => Ok(()),
    }
}

/// Rejects an observation window longer than the grace window.
///
/// The observation window is the opening phase of the grace window, so
/// exceeding it would leave the connectivity-aware middle phase unreachable and
/// silently reduce the guard to blanket suppression. Rejected rather than
/// clamped, so the misconfiguration surfaces instead of being absorbed.
fn validate_restart_windows(cfg: &RestartGuardConfig) -> Result<(), validator::ValidationError> {
    match cfg.startup_observation_period > cfg.startup_close_grace_period {
        true => Err(validator::ValidationError::new(
            "startup_observation_period must not exceed startup_close_grace_period",
        )),
        false => Ok(()),
    }
}

/// Rejects a backoff ceiling below the first backoff, which would make the doubling meaningless.
fn validate_stall_backoff(cfg: &StallMitigationConfig) -> Result<(), validator::ValidationError> {
    match cfg.max_backoff < cfg.initial_backoff {
        true => Err(validator::ValidationError::new(
            "max_backoff must not be below initial_backoff",
        )),
        false => Ok(()),
    }
}

fn validate_sizing_mode(mode: &CapacitySizingMode) -> Result<(), validator::ValidationError> {
    if let CapacitySizingMode::Probabilistic { success_probability } = mode
        && !(*success_probability >= 0.5001 && *success_probability <= 0.99999)
    {
        return Err(validator::ValidationError::new(
            "success_probability must be in (0.5001, 0.99999)",
        ));
    }
    Ok(())
}

/// Initial and top-up capacities for channel funding expressed as human-readable
/// data volumes, plus the [`CapacitySizingMode`] that controls how those volumes
/// are converted to wxHOPR stakes at runtime.
///
/// All three capacity fields share the same sizing mode.  [`FundingConfig::resolve`]
/// converts them to [`ResolvedFunding`] balances once per tick using the live
/// ticket price (and, for `Expected`/`Probabilistic` modes, the live winning
/// probability).
///
/// # Quick-start defaults
///
/// ```yaml
/// initial_capacity: 1 GiB
/// topup_capacity: 1 GiB
/// lower_capacity_threshold: 256 MiB
/// sizing_mode: deterministic
/// ```
///
/// Hop count is not configurable: every stake is sized for
/// `ASSUMED_HOPS`, the protocol's maximum path length.
///
/// With `ticket_price = 0.001 wxHOPR` and `win_prob = 0.001` the default
/// `Deterministic` mode resolves `initial_capacity` to:
///
/// ```text
/// N_initial = ceil(1 GiB / 1036 B)          = 1 036 431 packets
/// E[D]      = N × hops × tp = 1 036 431 × 3 × 0.001 ≈ 3 109 wxHOPR
/// floor     = tp × hops / p = 0.001 × 3 / 0.001     = 3 wxHOPR
/// stake     = max(floor, E[D])              ≈ 3 109 wxHOPR   (mean drain; floor inert)
/// ```
///
/// The floor only binds for tiny capacities (`N < 1 / win_prob`), where it lifts
/// the stake up to the selector first-edge floor so the channel can still relay.
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FundingConfig {
    /// Data volume a newly opened channel's stake should be able to carry.
    /// Default: 1 GiB.
    #[default(ByteSize::gib(1))]
    pub initial_capacity: ByteSize,

    /// Data volume added to a channel's stake when it is topped up.
    /// Default: 1 GiB.
    #[default(ByteSize::gib(1))]
    pub topup_capacity: ByteSize,

    /// The channel balance (expressed as data capacity) below which a top-up is
    /// triggered.  Default: 256 MiB.
    #[default(ByteSize::mib(256))]
    pub lower_capacity_threshold: ByteSize,

    /// How each capacity field is converted to a wxHOPR stake.
    /// Default: `Deterministic` (mean drain, floored at the selector first-edge requirement).
    ///
    /// See [`CapacitySizingMode`] for the full tradeoff analysis.
    #[default(CapacitySizingMode::default())]
    #[validate(custom(function = "validate_sizing_mode"))]
    pub sizing_mode: CapacitySizingMode,
}

// ─────────────────────────────────────────────────────────────────────────────
// Capacity → wxHOPR conversion
// ─────────────────────────────────────────────────────────────────────────────

/// wxHOPR amounts resolved from [`FundingConfig`] at the current ticket
/// economics.  Computed once per pipeline tick and threaded through the fund,
/// open, and close-decision paths.
///
/// Returned by [`FundingConfig::resolve`], which callers outside this crate can use to
/// report what the strategy will lock — such a figure cannot drift from the strategy,
/// because it *is* the strategy's own calculation.
///
/// Each field resolves its own capacity independently; no ordering is implied. Under
/// [`FundingConfig::default`] the top-up and initial capacities are both 1 GiB and
/// resolve equal, with only the lower threshold (256 MiB) below them.
///
/// There is no resolved minimum safe balance: what a safe must hold is a property of
/// live channel state, not of config — see [`Self::required_safe_balance`].
///
/// ```no_run
/// # use hopr_strategy::channel_lifecycle::FundingConfig;
/// # use hopr_api::{node::PacketTransport, types::primitive::prelude::HoprBalance};
/// # fn example<C: PacketTransport>(funding: &FundingConfig, price: HoprBalance, win_prob: f64) {
/// let resolved = funding.resolve::<C>(price, win_prob);
/// # let _ = resolved;
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ResolvedFunding {
    /// Initial balance when opening a new channel.
    pub initial_balance: HoprBalance,
    /// Amount added when topping up an underfunded channel.
    pub topup_balance: HoprBalance,
    /// Channel balance below which a top-up is triggered.
    pub lower_balance_threshold: HoprBalance,
    /// Face value of one winning ticket (`price × hops / win_prob`): the least a
    /// channel must hold to issue its next ticket, and the quantum every stake is a
    /// whole multiple of.  When the safe cannot afford a full [`Self::topup_balance`],
    /// the fund pass tops up the largest whole number of these the safe can still
    /// supply — anything below one funds no issuable ticket and is left unspent.
    pub face_value: HoprBalance,
}

impl ResolvedFunding {
    /// wxHOPR the safe must hold for the demand this tick observed to be met in full.
    ///
    /// ```text
    /// required = topup_balance × channels_needing_topup + initial_balance × open_deficit
    /// ```
    ///
    /// `channels_needing_topup` is the count of open channels that need a top-up right
    /// now (or would before a funding transaction could confirm) and have no
    /// funding/closing transaction already in flight for them.
    ///
    /// `open_deficit` is measured against [`PopulationConfig::min_open_channels`] — the
    /// floor below which the node stops being a useful relay — **not**
    /// `PopulationConfig::target_open_channels`, which is an ambition funded from
    /// surplus rather than a requirement. A safe sized to the target would report a
    /// figure the node does not need.
    ///
    /// Zero when nothing is outstanding: every term here is something the strategy
    /// would spend this tick if it could afford to. There is no standing minimum — a
    /// node at its population floor whose channels are all healthy needs nothing.
    ///
    /// Saturating throughout ([`HoprBalance`]'s arithmetic saturates at `U256::MAX`
    /// rather than wrapping), so an absurd count reads as "unaffordable" rather than
    /// wrapping to something small.
    ///
    /// ```
    /// # use hopr_strategy::channel_lifecycle::ResolvedFunding;
    /// # use hopr_api::types::primitive::prelude::HoprBalance;
    /// let resolved = ResolvedFunding {
    ///     initial_balance: HoprBalance::new_base(100),
    ///     topup_balance: HoprBalance::new_base(10),
    ///     lower_balance_threshold: HoprBalance::new_base(5),
    ///     face_value: HoprBalance::new_base(1),
    /// };
    ///
    /// // Nothing outstanding: no standing minimum.
    /// assert_eq!(resolved.required_safe_balance(0, 0), HoprBalance::zero());
    ///
    /// // Two channels need a top-up, and the node is one channel short of its floor.
    /// let required = resolved.required_safe_balance(2, 1);
    /// assert_eq!(required, HoprBalance::new_base(10) * 2 + HoprBalance::new_base(100));
    /// ```
    pub fn required_safe_balance(&self, channels_needing_topup: usize, open_deficit: usize) -> HoprBalance {
        self.topup_balance * channels_needing_topup + self.initial_balance * open_deficit
    }
}

/// Convert a data `capacity` to a wxHOPR channel stake using the live ticket
/// economics and the configured [`CapacitySizingMode`].
///
/// # Formula
///
/// ```text
/// N     = ceil(capacity_bytes / packet_payload_size())
/// p     = win_prob  (clamped to [ε, 1])
/// h     = hops
/// tp    = ticket_price
///
/// F     = tp × h / p                         one full-path winning ticket
/// E[D]  = N × h × tp                          mean drain (win-prob independent)
/// σ[D]  = tp × h × √(N × (1 − p) / p)         (tp·h/p) × Binomial(N, p) std-dev
///
/// Deterministic:    stake = ⌈F⌉ max(F, E[D])
/// Probabilistic(α): stake = ⌈F⌉ max(F, E[D] + k·σ[D])   k = Φ⁻¹(α)
///
/// where ⌈F⌉x = ceil(x / F) × F                whole winning tickets
/// ```
///
/// The `max(F, …)` guarantees the stake always covers at least one winning
/// ticket, so the channel can always issue the next ticket regardless of how
/// small the capacity is or how low `win_prob` is.  Returns
/// [`HoprBalance::zero`] only for zero capacity.
///
/// Payouts leave the channel in whole tickets of `F`, so any remainder below one
/// is unusable and funds nothing.  Both modes therefore round the stake up to a
/// whole number of tickets — otherwise a target of `10.9 × F` would fund only 10
/// payable tickets and deliver less than the confidence it was sized for.  The
/// cost is up to one extra face value per stake, which for small `N × p` (few
/// winning tickets per channel) can be a sizeable fraction of it.
///
/// # Examples
///
/// ```text
/// tp = 0.01 wxHOPR,  h = 3
///
/// N = 100 000, p = 0.01:  F = 3 wxHOPR
///     Deterministic  = max(3, 3,000)                 = 3,000 wxHOPR  (1,000 × F)
///     Probabilistic  = max(3, 3,000 + 3.09 × 94.39)  ≈ 3,292 → 3,294 (1,098 × F)
///
/// N = 10, p = 1e-4:  F = tp·h/p = 300 wxHOPR  (dominates)
///     Deterministic  = max(300, 0.3)                 = 300 wxHOPR   (1 × F)
/// ```
/// Whole winning tickets a target of `tickets` face values has to be rounded up to.
///
/// Rounds up, but snaps to the nearest whole ticket when the ratio sits within a few ULPs
/// of one.  `target / face_value` is exact in principle and can still land an ULP above a
/// whole number — at `win_prob = 1`, where the ratio is exactly `N`, a bare `ceil` would
/// then charge a full extra face value on every stake.
///
/// The bound is deliberately ULP-scale rather than a fixed relative epsilon: it must absorb
/// float noise and nothing else, so that a genuinely fractional ticket count — however
/// small its fraction — still rounds up rather than being quietly under-funded.
fn whole_tickets(tickets: f64) -> f64 {
    /// Rounding slack, in ULPs of `tickets`.  `target` and `face_value` each cost a couple
    /// of roundings before the division, so a few ULPs covers the accumulated error.
    const SNAP_ULPS: f64 = 4.0;

    let nearest = tickets.round();
    if (tickets - nearest).abs() <= SNAP_ULPS * f64::EPSILON * tickets.abs() {
        nearest
    } else {
        tickets.ceil()
    }
}

/// `win_prob` clamped into `(0, 1]`, the exact domain [`UnitaryFloatOps::div_f64`]
/// accepts (it errors on `rhs <= 0 || rhs > 1`). `NaN` maps to `f64::EPSILON`.
fn clamped_win_prob(win_prob: f64) -> f64 {
    if win_prob.is_nan() {
        f64::EPSILON
    } else {
        win_prob.clamp(f64::EPSILON, 1.0_f64)
    }
}

/// f64 estimate of the face value, used only for the ticket-*count* ratio in
/// [`capacity_to_balance`], where it must stay consistent with the f64 capacity
/// target so the count snaps cleanly. The stake itself is sized from the exact
/// [`winning_ticket_face_value`], never from this.
fn winning_ticket_face_value_wei(price_wei: f64, win_prob: f64, hops: u32) -> f64 {
    price_wei * hops as f64 / clamped_win_prob(win_prob)
}

/// Face value of one winning ticket as a [`HoprBalance`]: the least a channel must
/// hold to issue its next ticket (and, for a peer's onward channel, to relay a hop),
/// and the quantum every stake is a whole multiple of. Divided exactly in U256 by
/// [`UnitaryFloatOps::div_f64`], the same truncating division the planner uses, so
/// the value is bit-identical to the selector's. Pass [`ASSUMED_HOPS`] for the
/// default path.
pub(crate) fn winning_ticket_face_value(price: HoprBalance, win_prob: f64, hops: u32) -> HoprBalance {
    // One winning ticket, divided exactly in U256 (hopr-strategy#87): bit-identical
    // to what the planner stores in `push_ticket_face_value` (`price.div_f64(win_prob)`),
    // so the strategy's floor and the selector's floor agree to the wei.
    //
    // Divide once, then integer-multiply by the hop count, the planner's operation
    // order. Folding `hops` into the numerator before dividing would truncate at a
    // different step and disagree again.
    let p = clamped_win_prob(win_prob);
    // `p` is in `(0, 1]`, the domain `div_f64` accepts, so this cannot error; fall
    // back to `price` only to stay panic-free if that invariant ever changes.
    let single = price.div_f64(p).unwrap_or(price);
    HoprBalance::from(single.amount().saturating_mul(U256::from(hops)))
}

pub(crate) fn capacity_to_balance<C: PacketTransport>(
    capacity: ByteSize,
    price: HoprBalance,
    win_prob: f64,
    hops: u32,
    mode: &CapacitySizingMode,
) -> HoprBalance {
    let bytes = capacity.as_u64();
    if bytes == 0 {
        return HoprBalance::zero();
    }

    let payload = C::packet_payload_size() as u64;
    let n = bytes.div_ceil(payload) as f64;
    // Clamp win_prob into [f64::EPSILON, 1.0].  Zero, negative, or NaN inputs
    // would otherwise make the one-ticket floor `tp × h / p` diverge to
    // `f64::INFINITY` and saturate the stake to `u128::MAX`.  `f64::MIN_POSITIVE`
    // is too small a lower bound — `tp × h / p` overflows f64 — so `f64::EPSILON`
    // is used as the effective floor on the win probability.
    let p = if win_prob.is_nan() {
        f64::EPSILON
    } else {
        win_prob.clamp(f64::EPSILON, 1.0_f64)
    };
    let h = hops as f64;
    let price_f64 = price.amount().low_u128() as f64;

    // Mean drain E[D] = N × h × tp — the same for every mode, independent of p.
    let mean_drain = n * h * price_f64;

    // Mode-specific term above the mean.
    let target: f64 = match mode {
        CapacitySizingMode::Deterministic => mean_drain,
        CapacitySizingMode::Probabilistic { success_probability } => {
            use statrs::distribution::{ContinuousCDF, Normal};
            let alpha = success_probability.clamp(0.5001, 0.99999);
            let k = Normal::standard().inverse_cdf(alpha);
            // σ[D] = tp·h × √(N·(1−p)/p).  Each packet issues ONE aggregated
            // multi-hop ticket of face value tp·h/p (not h independent tickets),
            // so the number of winning tickets is Binomial(N, p) and the drain is
            // (tp·h/p)·Binomial(N, p).  Var = (tp·h/p)²·N·p(1−p) ⇒ σ = tp·h·√(N(1−p)/p).
            let sigma = price_f64 * h * (n * (1.0 - p) / p).sqrt();
            mean_drain + k * sigma
        }
    };

    // A channel pays out in whole tickets of this face value, and it must always
    // be able to issue at least one or it cannot relay at all — so it is both the
    // floor and the quantum. Computed exactly in U256 (hopr-strategy#87) so the
    // stake is a whole multiple of the planner's face value, not an f64 estimate
    // of it; only the ticket *count* below stays f64, since it is a count.
    let face_value = winning_ticket_face_value(price, win_prob, hops);
    let face_wei = face_value.amount();
    if face_wei.is_zero() {
        // Zero only when the price or hop count is zero, and then the target is too.
        return HoprBalance::zero();
    }

    // The ticket *count* is computed against the f64 face estimate, kept consistent
    // with the f64 `target` so `whole_tickets` snaps cleanly (target / face is a
    // near-integer); using the exact face here would round the count up by a whole
    // ticket whenever the ratio drifts off an integer.
    let face_f64 = winning_ticket_face_value_wei(price_f64, win_prob, hops);

    // Floor at one full-path winning ticket, the planner's first-edge funding
    // requirement: `hopr_api::graph::function::balance_suffices` prunes a first
    // edge below `remaining_hops × single_ticket`. `face_f64` is already that
    // `remaining_hops × single_ticket` term for `hops` hops, so it is the floor
    // directly. Sizing for `hops = ASSUMED_HOPS` (the deepest path) clears the
    // floor for every shorter path too. Without this, a fully funded channel can
    // sit on or below the planner floor and go silently unselectable.
    let selector_floor = face_f64;

    // Quantise up to a whole number of tickets.  A remainder below one face value
    // can never leave the channel, so it funds no further ticket and buys none of
    // the confidence the mode was asked for: at `target = 10.9 × face_value` only
    // 10 tickets are payable, which is a lower confidence than requested.  Rounding
    // up makes the stake deliver the mode's stated guarantee instead of just under it.
    let target = target.max(selector_floor).max(0.0);
    let tickets = if face_f64 > 0.0 {
        whole_tickets(target / face_f64)
    } else {
        1.0
    };

    // The stake is exactly `tickets × face_value` in U256 (hopr-strategy#87), so a
    // floor-binding channel is funded to the planner's exact face value, and every
    // stake is a whole multiple of it rather than an f64 estimate a few wei off.
    HoprBalance::from(face_wei.saturating_mul(U256::from(tickets as u128)))
}

impl FundingConfig {
    /// Resolve all data-capacity fields to wxHOPR amounts at the given ticket
    /// economics.  Called once per pipeline tick.
    ///
    /// `win_prob` must be in `(0, 1]`.  Every mode uses it to compute the
    /// selector first-edge floor, so it is always required.
    ///
    /// # Reporting what the strategy will lock
    ///
    /// The only supported way to learn the wxHOPR a capacity resolves to, and it honours
    /// this config's [`CapacitySizingMode`] rather than assuming one.
    ///
    /// Build funding recommendations from here, not from a reimplementation: a copy
    /// compiles fine after the formula changes here, then reports figures the strategy
    /// disagrees with. For "how much must the safe hold", there is no configured answer
    /// to read — combine these balances with live channel state through
    /// [`ResolvedFunding::required_safe_balance`].
    ///
    /// ```no_run
    /// # use hopr_strategy::channel_lifecycle::FundingConfig;
    /// # use hopr_api::{node::PacketTransport, types::primitive::prelude::HoprBalance};
    /// # fn example<C: PacketTransport>(funding: &FundingConfig, price: HoprBalance, win_prob: f64) {
    /// let resolved = funding.resolve::<C>(price, win_prob);
    /// // Fund the safe to at least this: one top-up for each of two needy channels,
    /// // and one opening stake to climb back to the population floor.
    /// let required = resolved.required_safe_balance(2, 1);
    /// # let _ = required;
    /// # }
    /// ```
    pub fn resolve<C: PacketTransport>(&self, price: HoprBalance, win_prob: f64) -> ResolvedFunding {
        let hops = ASSUMED_HOPS;
        let mode = &self.sizing_mode;
        ResolvedFunding {
            initial_balance: capacity_to_balance::<C>(self.initial_capacity, price, win_prob, hops, mode),
            topup_balance: capacity_to_balance::<C>(self.topup_capacity, price, win_prob, hops, mode),
            lower_balance_threshold: capacity_to_balance::<C>(
                self.lower_capacity_threshold,
                price,
                win_prob,
                hops,
                mode,
            ),
            face_value: winning_ticket_face_value(price, win_prob, hops),
        }
    }
}

/// Configuration for proactive (predictive) channel funding.
///
/// When enabled the strategy estimates how much the channel balance will drain
/// during the time a funding transaction takes to confirm, and pre-funds if
/// the projected balance after confirmation would fall below the threshold.
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProactiveFundingConfig {
    /// Enable proactive funding.  Default: true.
    #[default = true]
    pub enabled: bool,

    /// Fallback tx-confirmation duration used when
    /// `ChainValues::typical_resolution_time()` fails.  Default: 60 s.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(60))]
    pub fallback_chain_op_duration: Duration,

    /// How far back to look when computing the drain rate.  Default: 10 min.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(10 * 60))]
    pub depletion_lookback: Duration,

    /// Multiplicative safety margin applied to the projected drain.
    /// `1.5` means fund if projected drain is 1.5× the threshold.  Default: 1.5.
    #[default = 1.5]
    pub safety_margin: f64,

    /// Weight of the balance-decrease signal in the drain rate estimate.
    /// Default: 1.0.
    #[default = 1.0]
    pub balance_drain_weight: f64,

    /// Weight of the ticket-index-increase signal (scaled by min ticket price)
    /// in the drain rate estimate.  Default: 1.0.
    #[default = 1.0]
    pub ticket_index_drain_weight: f64,
}

/// Thresholds that trigger channel closure.
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClosureConfig {
    /// Close a channel after the peer has been absent for this long.  Default: 24 h.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(24 * 60 * 60))]
    pub close_when_peer_unseen_for: Duration,

    /// Close channels to peers whose quality score has dropped below this.
    /// Default: 0.3.
    #[default = 0.3]
    pub close_below_quality_score: f64,

    /// Close channels whose balance has dropped below this amount.  Default: 0.
    #[serde_as(as = "DisplayFromStr")]
    #[default(HoprBalance::zero())]
    pub close_when_drained_below: HoprBalance,

    /// Maximum simultaneous closure transactions initiated per pass.
    /// Default: 2.
    #[default = 2]
    pub close_max_concurrent: usize,

    /// Consecutive ticks a peer must be observed disconnected before its channel is
    /// closed for connectivity alone.  [`NetworkView::is_connected`] is a
    /// point-in-time snapshot with no hysteresis, so a single missed observation
    /// would otherwise retire an otherwise-healthy channel on a transient blip; a
    /// reconnection on any tick resets the count.  `1` disables the debounce
    /// (close on the first disconnected tick).  Default: 3.
    ///
    /// [`NetworkView::is_connected`]: hopr_api::network::NetworkView::is_connected
    #[default = 3]
    pub close_after_disconnected_ticks: usize,
}

/// Controls the finalizer phase (second `close_channel` call for `PendingToClose`
/// channels once the notice period has elapsed).
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FinalizerConfig {
    /// Enable the finalizer phase.  When `false`, `PendingToClose` channels
    /// are left to be finalized externally.  Default: true.
    #[default = true]
    pub enabled: bool,

    /// Extra time to wait beyond the on-chain notice period before finalizing.
    /// Provides a buffer for slow-block periods, stacked on top of the notice
    /// period itself.  Sized at roughly one on-chain closure cycle, matching
    /// `PopulationConfig::peer_reopen_cooldown`.  Default: 15 min.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(15 * 60))]
    pub max_closure_overdue: Duration,

    /// Maximum simultaneous finalization transactions initiated per pass.
    /// Default: 4.
    #[default = 4]
    pub finalize_max_concurrent: usize,
}

/// Guards against mass-closing channels on restart (the graph is rebuilt from
/// scratch and peers appear unseen until heartbeats arrive).
///
/// Startup is staged, so a node sheds dead weight quickly without churning
/// channels whose quality data is merely still warming up:
///
/// | phase | channels eligible to close |
/// | --- | --- |
/// | before `startup_observation_period` | none — the strategy only observes |
/// | before `startup_close_grace_period` | only those to peers that are not connected |
/// | after `startup_close_grace_period`  | all, by the usual closure rules |
///
/// Channels outside [`EligibilityConfig::allowlist`] may close in the second
/// phase too, connected or not.
///
/// A channel to a peer whose connectivity cannot be resolved counts as
/// connected, i.e. shielded: a failed account read must not read as "nothing is
/// connected" and trigger the mass closure this guard exists to prevent.
///
/// ```yaml
/// restart:
///   startup_observation_period: 1m
///   startup_close_grace_period: 5m
/// ```
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[validate(schema(function = "validate_restart_windows"))]
pub struct RestartGuardConfig {
    /// No channel is closed at all for this long after startup, whatever its
    /// peer's connectivity.
    ///
    /// At startup no peer is connected yet, so without this window "close the
    /// unconnected ones" would retire every channel at once. It must therefore
    /// cover network bootstrap; only once it elapses does absent connectivity
    /// become evidence of a dead peer rather than of a cold view.
    /// Default: 1 min.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(60))]
    pub startup_observation_period: Duration,

    /// Channels to *connected* peers are shielded from closure for this long
    /// after startup, giving their quality data time to accumulate.
    /// Should exceed network bootstrap time + first heartbeat round.
    /// Default: 5 min.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(5 * 60))]
    pub startup_close_grace_period: Duration,
}

/// Which startup stage the close pass is in; see [`RestartGuardConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupPhase {
    /// The strategy only observes — no channel may close.
    Observing,
    /// Only channels to peers that are not connected may close.
    ShieldingConnected,
    /// The guard has expired; the usual closure rules apply.
    Expired,
}

impl RestartGuardConfig {
    /// Startup stage reached `elapsed` after this strategy instance started.
    ///
    /// Both windows at zero yields [`StartupPhase::Expired`] immediately, which
    /// is how a test opts out of the guard entirely.
    pub(crate) fn phase_at(&self, elapsed: Duration) -> StartupPhase {
        if elapsed < self.startup_observation_period {
            StartupPhase::Observing
        } else if elapsed < self.startup_close_grace_period {
            StartupPhase::ShieldingConnected
        } else {
            StartupPhase::Expired
        }
    }
}

/// Concurrency knobs for the per-channel evaluation loops, and the time bounds
/// that keep a misbehaving chain from stalling them.
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConcurrencyConfig {
    /// Maximum simultaneous in-flight chain-write operations (open + fund +
    /// close + finalize combined).  Additional operations are deferred to the
    /// next tick.  Default: 4.
    #[default = 4]
    pub max_concurrent_actions: usize,

    /// How long an in-flight chain-write operation holds its per-channel slot
    /// before the slot is reclaimed.
    ///
    /// A slot is normally released by whichever comes first: the operation's
    /// confirmation resolving, or its chain event (`ChannelOpened`,
    /// `ChannelBalanceIncreased`, `ChannelClosureInitiated`, `ChannelClosed`).
    /// Neither is guaranteed — the event stream is lossy under load, and a task
    /// can be starved or its node stopped mid-flight.  This bounds how long one
    /// lost signal suppresses further action on a channel, so it must exceed the
    /// worst-case confirmation plus indexer lag.  Default: 5 min.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(5 * 60))]
    #[validate(custom(function = "validate_non_zero"))]
    pub action_lease_timeout: Duration,

    /// Time budget shared by every chain read of a tick — safe info and balance,
    /// ticket economics, the channel and account streams.
    ///
    /// The pipeline shares a task with chain-event handling, so an unbounded
    /// read stalls ticks *and* event processing, indefinitely if it never
    /// answers.  Reads that overrun the budget count as unavailable for that
    /// tick and are retried on the next.  Default: 30 s.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(30))]
    #[validate(custom(function = "validate_non_zero"))]
    pub chain_read_timeout: Duration,
}

/// How the strategy behaves while the chain does not answer its writes.
///
/// A lease expiring frees its slot, but says nothing about whether the chain accepted the write. So
/// while no open or top-up has resolved (no confirmation, no chain event for an own channel, no change
/// in the own channels), at most [`ConcurrencyConfig::max_concurrent_actions`] of them are submitted in
/// total across all channels, and none twice for the same channel. Beyond that, one probe write for
/// another channel is admitted per backoff period, so a node whose every answer was lost still notices
/// when the chain answers again. The period starts at `initial_backoff` and doubles with every probe up
/// to `max_backoff`. Any progress restarts it. Closes and finalizations are never limited.
///
/// ```yaml
/// stall_mitigation:
///   initial_backoff: 5m
///   max_backoff: 30m
/// ```
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[validate(schema(function = "validate_stall_backoff"))]
pub struct StallMitigationConfig {
    /// Wait before the first probe write once the budget of unresolved writes is used up. Should
    /// exceed [`ConcurrencyConfig::action_lease_timeout`]. Default: 5 min.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(5 * 60))]
    #[validate(custom(function = "validate_non_zero"))]
    pub initial_backoff: Duration,

    /// Longest wait between probe writes. Default: 30 min.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(30 * 60))]
    #[validate(custom(function = "validate_non_zero"))]
    pub max_backoff: Duration,
}

/// Per-axis weights for the multi-objective channel selector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SelectorWeights {
    /// Weight of the latency axis.
    pub latency: f64,
    /// Weight of the combined trust axis (probe success + ACK rate + ticket activity).
    pub trust: f64,
    /// Weight of the on-chain stake axis.
    pub stake: f64,
    /// Weight of the anonymity (bucket diversity) axis.
    pub anonymity: f64,
    /// Inner weight for probe success rate within the trust axis.  Default: 0.50.
    pub trust_probe: f64,
    /// Inner weight for ACK rate within the trust axis.  Default: 0.35.
    pub trust_ack: f64,
    /// Inner weight for ticket activity within the trust axis.  Default: 0.15.
    pub trust_ticket: f64,
}

impl Default for SelectorWeights {
    fn default() -> Self {
        Self::BALANCED
    }
}

impl SelectorWeights {
    /// Axis weights of the [`balanced`](MultiObjectiveSelectorConfig::balanced)
    /// profile, and the [`Default`] for this type.
    ///
    /// ```
    /// # use hopr_strategy::channel_lifecycle::{MultiObjectiveSelectorConfig as M, SelectorWeights as W};
    /// assert_eq!(W::BALANCED, W::default());
    /// assert_eq!(W::BALANCED, M::balanced().weights);
    /// ```
    pub const BALANCED: Self = Self::new(0.35, 0.30, 0.15, 0.20);

    pub const fn new(latency: f64, trust: f64, stake: f64, anonymity: f64) -> Self {
        Self {
            latency,
            trust,
            stake,
            anonymity,
            trust_probe: 0.50,
            trust_ack: 0.35,
            trust_ticket: 0.15,
        }
    }
}

/// Configuration for the multi-objective channel selector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MultiObjectiveSelectorConfig {
    pub weights: SelectorWeights,
    /// Maximum number of opens initiated per strategy tick.  Selector returns at most this many
    /// candidates; the pipeline may dispatch fewer due to safe-balance or concurrency limits.
    pub open_per_tick: usize,
    /// Maximum number of closes initiated per strategy tick.
    pub close_per_tick: usize,
    /// Minimum number of distinct `(latency, subnet)` cells that must be populated among open
    /// channels.  The open pass fills underrepresented cells first; the close pass vetoes closing
    /// the sole occupant of any cell.  `Unknown` subnet peers are excluded from the floor.
    pub k_floor: usize,
    /// Hysteresis gap between the open quality threshold
    /// (`eligibility.min_peer_quality_score`) and the effective close quality
    /// threshold.  The close threshold used by this selector is
    /// `max(0, min_peer_quality_score − hysteresis_gap)`, which is
    /// typically lower than `closure.close_below_quality_score`.  A wider gap
    /// suppresses churn — once open, a channel stays open until quality is
    /// substantially worse than the open bar.
    pub hysteresis_gap: f64,
}

impl Default for MultiObjectiveSelectorConfig {
    /// The [`balanced`](MultiObjectiveSelectorConfig::balanced) profile.
    fn default() -> Self {
        Self::balanced()
    }
}

impl MultiObjectiveSelectorConfig {
    pub fn low_latency() -> Self {
        Self {
            weights: SelectorWeights::new(0.70, 0.20, 0.05, 0.05),
            open_per_tick: 4,
            close_per_tick: 4,
            k_floor: 2,
            hysteresis_gap: 0.10,
        }
    }

    pub fn balanced() -> Self {
        Self {
            weights: SelectorWeights::BALANCED,
            open_per_tick: 2,
            close_per_tick: 2,
            k_floor: 3,
            hysteresis_gap: 0.20,
        }
    }

    pub fn dispersed() -> Self {
        Self {
            weights: SelectorWeights::new(0.20, 0.20, 0.10, 0.50),
            open_per_tick: 2,
            close_per_tick: 2,
            k_floor: 4,
            hysteresis_gap: 0.20,
        }
    }

    pub fn economical() -> Self {
        Self {
            weights: SelectorWeights::new(0.30, 0.30, 0.30, 0.10),
            open_per_tick: 1,
            close_per_tick: 1,
            k_floor: 2,
            hysteresis_gap: 0.40,
        }
    }

    /// Returns an error message if the inner trust weights do not approximately sum to 1.0.
    /// Intended for use by `Custom` profile validation.
    pub fn validate_trust_weights(&self) -> Result<(), String> {
        let sum = self.weights.trust_probe + self.weights.trust_ack + self.weights.trust_ticket;
        if (sum - 1.0).abs() > 0.01 {
            Err(format!(
                "trust inner weights must sum to ~1.0 (got {:.4}): probe={}, ack={}, ticket={}",
                sum, self.weights.trust_probe, self.weights.trust_ack, self.weights.trust_ticket
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod config_tests {
    use anyhow::Context as _;
    use rstest::rstest;

    use super::*;

    struct TestTransport;
    impl PacketTransport for TestTransport {
        fn packet_payload_size() -> usize {
            1036
        }
    }

    // ── capacity_to_balance: helpers ─────────────────────────────────────────

    const PAYLOAD: u64 = 1036;
    /// 0.01 wxHOPR in wei (10^16).
    const PRICE_WEI: u128 = 10_000_000_000_000_000;

    fn balance_from_wei(wei: u128) -> HoprBalance {
        HoprBalance::from(U256::from(wei))
    }

    fn packets(bytes: u64) -> u128 {
        bytes.div_ceil(PAYLOAD) as u128
    }

    /// One full-path winning ticket face value in wei, computed exactly as
    /// production does (U256 `div_f64`, then integer-multiply by hops), so the
    /// floor assertions track the exact arithmetic rather than an f64 estimate.
    fn floor_wei(tp_wei: u128, hops: u32, p: f64) -> u128 {
        let p = if p.is_nan() {
            f64::EPSILON
        } else {
            p.clamp(f64::EPSILON, 1.0_f64)
        };
        (balance_from_wei(tp_wei)
            .div_f64(p)
            .expect("win prob in (0, 1]")
            .amount()
            * U256::from(hops))
        .low_u128()
    }

    /// Mean drain in wei: `N × hops × tp`.
    fn mean_wei(n: u128, hops: u32, tp_wei: u128) -> u128 {
        n * hops as u128 * tp_wei
    }

    /// The path selector's first-edge floor in wei: one full-path winning ticket,
    /// `remaining_hops × ticket_price / win_prob`. This is the minimum stake the
    /// strategy funds a channel to, and the planner's first-edge funding requirement.
    fn selector_floor_wei(tp_wei: u128, hops: u32, p: f64) -> u128 {
        floor_wei(tp_wei, hops, p)
    }

    /// Φ⁻¹(alpha) — the z-score used by `Probabilistic`.
    fn z_score(alpha: f64) -> f64 {
        use statrs::distribution::{ContinuousCDF, Normal};
        Normal::standard().inverse_cdf(alpha)
    }

    fn stake_wei(cap: ByteSize, tp_wei: u128, p: f64, hops: u32, mode: &CapacitySizingMode) -> u128 {
        capacity_to_balance::<TestTransport>(cap, balance_from_wei(tp_wei), p, hops, mode)
            .amount()
            .low_u128()
    }

    /// Assert `got ≈ want` with a 1e-9 relative + 4 wei absolute tolerance
    /// (accounts for the f64 round-trip inside `capacity_to_balance`).
    fn assert_close(got: u128, want: u128, ctx: &str) {
        let hi = got.max(want);
        let lo = got.min(want);
        let tol = (hi / 1_000_000_000).max(4);
        assert!(
            hi - lo <= tol,
            "{ctx}: got {got} want {want} (diff {}, tol {tol})",
            hi - lo
        );
    }

    const DET: CapacitySizingMode = CapacitySizingMode::Deterministic;
    fn prob(alpha: f64) -> CapacitySizingMode {
        CapacitySizingMode::Probabilistic {
            success_probability: alpha,
        }
    }

    // Live-network parameters used across regression tests.
    const JURA_TP: u128 = 10_000_000_000_000; // 1e13 wei = 1e-5 wxHOPR
    const JURA_P: f64 = 4.0e-6; // 288230376143 / (2^56 - 1)
    const ROTSEE_TP: u128 = 100; // 1e-16 wxHOPR
    const ROTSEE_P: f64 = 1.25e-4; // 9007199254735 / (2^56 - 1)

    // ── hopr-strategy#86: funding clears the selector's first-edge floor ──────

    /// The path selector prunes a first edge whose balance is below
    /// `remaining_hops × single_ticket_face_value`
    /// (`hopr_api::graph::function::balance_suffices`). The strategy must fund
    /// every usable first edge at or above that floor, in integer wei, for every hop
    /// count the node routes at, or a fully funded channel is silently unselectable.
    #[rstest]
    #[case(PRICE_WEI, 0.5)]
    #[case(PRICE_WEI, 0.999)]
    #[case(JURA_TP, JURA_P)]
    #[case(ROTSEE_TP, ROTSEE_P)]
    fn funding_clears_the_selector_first_edge_floor(#[case] tp_wei: u128, #[case] p: f64) {
        // Tiny capacities so the selector floor, not the capacity target, is what
        // the thresholds must clear.
        let cfg = FundingConfig {
            initial_capacity: ByteSize::b(1),
            topup_capacity: ByteSize::b(1),
            lower_capacity_threshold: ByteSize::b(1),
            ..FundingConfig::default()
        };
        let price = balance_from_wei(tp_wei);
        let resolved = cfg.resolve::<TestTransport>(price, p);
        let single = price
            .div_f64(if p.is_nan() {
                f64::EPSILON
            } else {
                p.clamp(f64::EPSILON, 1.0)
            })
            .expect("win prob in (0, 1]")
            .amount();

        for hops in 1..=ASSUMED_HOPS {
            let planner_floor = single * U256::from(hops);
            assert!(
                resolved.topup_balance.amount() >= planner_floor,
                "tp={tp_wei} p={p} hops={hops}: topup {} below planner floor {planner_floor}",
                resolved.topup_balance.amount()
            );
            assert!(
                resolved.lower_balance_threshold.amount() >= planner_floor,
                "tp={tp_wei} p={p} hops={hops}: lower threshold {} below planner floor {planner_floor}",
                resolved.lower_balance_threshold.amount()
            );
        }
    }

    // ── hopr-strategy#87: exact face value (U256 div_f64, not f64) ────────────

    /// The strategy's single-ticket face value must equal the planner's exact
    /// U256 division (`price.div_f64(win_prob)`, as `push_ticket_face_value`
    /// stores it) to the wei, for every network's economics. One hop is the
    /// planner's single ticket.
    #[rstest]
    #[case(PRICE_WEI, 0.5)]
    #[case(PRICE_WEI, 0.999)]
    #[case(JURA_TP, JURA_P)]
    #[case(ROTSEE_TP, ROTSEE_P)]
    #[case(1, 1.0)]
    fn face_value_matches_the_planner_exact_division(#[case] tp_wei: u128, #[case] p: f64) {
        let price = balance_from_wei(tp_wei);
        let planner = price.div_f64(p).expect("win prob is in (0, 1]");
        assert_eq!(
            winning_ticket_face_value(price, p, 1).amount(),
            planner.amount(),
            "tp={tp_wei} p={p}: strategy face value must equal the planner's to the wei"
        );
    }

    /// Multi-hop face value is the single ticket times the hop count, computed by
    /// integer multiply after the one exact division, matching the planner's
    /// operation order (divide once, then multiply).
    #[rstest]
    #[case(1)]
    #[case(2)]
    #[case(3)]
    fn face_value_is_single_ticket_times_hops(#[case] hops: u32) {
        let price = balance_from_wei(JURA_TP);
        let single = price.div_f64(JURA_P).expect("valid");
        assert_eq!(
            winning_ticket_face_value(price, JURA_P, hops).amount(),
            single.amount() * U256::from(hops),
            "hops={hops}"
        );
    }

    /// Regression: above 2^53 the old `price.low_u128() as f64` cast dropped low
    /// bits; the exact path keeps every wei.
    #[test]
    fn face_value_is_exact_for_prices_above_the_f64_mantissa() {
        let price = balance_from_wei(1u128 << 60); // far above 2^53
        let p = 0.25;
        let planner = price.div_f64(p).expect("valid");
        assert_eq!(winning_ticket_face_value(price, p, 1).amount(), planner.amount());
    }

    // ── Deterministic: stake = max(floor, N × hops × tp) ─────────────────────

    /// Above the floor, Deterministic equals the mean drain and grows linearly
    /// with packet count.  (p = 0.5 keeps the floor small.)
    #[rstest]
    #[case(10)]
    #[case(100)]
    #[case(1_000)]
    #[case(100_000)]
    fn deterministic_equals_mean_drain_above_floor(#[case] n_pkts: u64) {
        let cap = ByteSize::b(PAYLOAD * n_pkts);
        let got = stake_wei(cap, PRICE_WEI, 0.5, 3, &DET);
        assert_close(got, mean_wei(n_pkts as u128, 3, PRICE_WEI), &format!("n={n_pkts}"));
    }

    /// Above the floor, Deterministic scales linearly with hops.
    #[rstest]
    #[case(1)]
    #[case(2)]
    #[case(3)]
    fn deterministic_scales_with_hops(#[case] hops: u32) {
        let cap = ByteSize::b(PAYLOAD * 100_000);
        let got = stake_wei(cap, PRICE_WEI, 0.5, hops, &DET);
        assert_close(got, mean_wei(100_000, hops, PRICE_WEI), &format!("hops={hops}"));
    }

    /// The mean-drain term is win-prob independent: as long as it stays above the
    /// floor (N > 1/p), varying win_prob leaves the stake unchanged.
    #[rstest]
    #[case(0.01)]
    #[case(0.1)]
    #[case(0.5)]
    #[case(1.0)]
    fn deterministic_mean_invariant_to_win_prob_above_floor(#[case] p: f64) {
        // N = 1e6 ≫ 1/p for every p above, so the floor never binds.
        let cap = ByteSize::b(PAYLOAD * 1_000_000);
        let got = stake_wei(cap, PRICE_WEI, p, 3, &DET);
        assert_close(got, mean_wei(1_000_000, 3, PRICE_WEI), &format!("p={p}"));
    }

    /// Sub-packet capacity rounds up to the selector floor (one winning ticket),
    /// the smallest selectable stake.
    #[rstest]
    #[case(1)]
    #[case(500)]
    #[case(1035)]
    fn sub_packet_rounds_up_to_the_selector_floor(#[case] bytes: u64) {
        // p = 1.0, h = 1 → face = tp; the selector floor is one winning ticket,
        // so a sub-packet capacity rounds up to it.
        let got = stake_wei(ByteSize::b(bytes), PRICE_WEI, 1.0, 1, &DET);
        assert_eq!(got, PRICE_WEI, "bytes={bytes}");
    }

    // ── The one-winning-ticket floor (the core fix) ──────────────────────────

    /// When the capacity is worth less than one winning ticket (`N < 1/p`), the
    /// floor binds and the stake equals exactly one full-path ticket face value.
    #[rstest]
    // (n_pkts, p) chosen so N·h·tp < tp·h/p  ⟺  N < 1/p
    #[case(1, 1.0e-4)]
    #[case(10, 1.0e-4)]
    #[case(1_000, 4.0e-6)] // jura-like: 1/p = 250 000 ≫ 1 000
    #[case(1, 1.0e-9)]
    fn floor_binds_below_one_ticket(#[case] n_pkts: u64, #[case] p: f64) {
        let cap = ByteSize::b(PAYLOAD * n_pkts);
        let want_floor = selector_floor_wei(PRICE_WEI, 3, p);
        let got = stake_wei(cap, PRICE_WEI, p, 3, &DET);
        assert_close(got, want_floor, &format!("n={n_pkts} p={p}"));
        // And it must be at least the selector floor by construction.
        assert!(
            got >= want_floor - 4,
            "n={n_pkts} p={p}: {got} below the selector floor {want_floor}"
        );
    }

    /// Both modes always fund at least one winning ticket, for any capacity,
    /// win_prob and ticket price — the invariant the floor guarantees.
    #[test]
    fn never_below_one_winning_ticket() {
        let ps = [1.0, 0.5, 0.1, 1e-2, 1e-3, ROTSEE_P, JURA_P, 1e-8];
        let tps = [1u128, 100, PRICE_WEI, JURA_TP, 1_000_000_000_000_000_000];
        let caps = [
            ByteSize::b(1),
            ByteSize::b(PAYLOAD),
            ByteSize::mib(256),
            ByteSize::gib(1),
        ];
        for &p in &ps {
            for &tp in &tps {
                for &cap in &caps {
                    let floor = floor_wei(tp, 3, p);
                    for mode in [DET, prob(0.999)] {
                        let got = stake_wei(cap, tp, p, 3, &mode);
                        assert!(
                            got + 4 >= floor,
                            "{mode:?} p={p} tp={tp} cap={cap:?}: stake {got} < one ticket {floor}"
                        );
                    }
                }
            }
        }
    }

    /// The floor is applied independently to every FundingConfig field, so even
    /// with 1-byte capacities every resolved balance covers one winning ticket.
    #[test]
    fn floor_applies_to_all_three_fields() {
        let cfg = FundingConfig {
            initial_capacity: ByteSize::b(1),
            topup_capacity: ByteSize::b(1),
            lower_capacity_threshold: ByteSize::b(1),
            ..FundingConfig::default()
        };
        let floor = selector_floor_wei(JURA_TP, 3, JURA_P);
        let r = cfg.resolve::<TestTransport>(balance_from_wei(JURA_TP), JURA_P);
        for (name, bal) in [
            ("initial", r.initial_balance),
            ("topup", r.topup_balance),
            ("lower_threshold", r.lower_balance_threshold),
        ] {
            assert_close(bal.amount().low_u128(), floor, name);
        }
    }

    /// Regression: the snap that absorbs float noise must not swallow a real fraction.
    ///
    /// A fixed relative epsilon here (this started at `1e-12`) is orders of magnitude
    /// wider than the rounding error it exists to absorb, so a ticket count genuinely
    /// above a whole number — by less than that epsilon — was rounded *down*, under-funding
    /// the target by part of a ticket.  The bound is ULP-scale for exactly this reason.
    #[rstest]
    // (ratio, expected) — noise below the bound snaps; anything above it rounds up.
    #[case(5.0, 5.0)]
    #[case(5.0 + 1e-13, 6.0)] // 2e-14 relative: far above ULP noise, below a 1e-12 epsilon
    #[case(1.0 + 1e-15, 2.0)]
    #[case(1e6 + 1e-7, 1e6 + 1.0)] // 1e-13 relative at a large count
    #[case(0.25, 1.0)]
    fn whole_tickets_snaps_only_float_noise(#[case] ratio: f64, #[case] expected: f64) {
        assert_eq!(whole_tickets(ratio), expected, "ratio={ratio:.17e}");
    }

    /// The other side of the bound: a ratio one ULP off a whole number is noise from the
    /// division, not demand, and must not cost an extra face value.
    #[rstest]
    #[case(5.0)]
    #[case(1.0)]
    #[case(1e6)]
    fn whole_tickets_absorbs_a_one_ulp_overshoot(#[case] whole: f64) {
        let overshoot = f64::from_bits(whole.to_bits() + 1);
        assert!(overshoot > whole, "test setup: {overshoot} must exceed {whole}");
        assert_eq!(
            whole_tickets(overshoot),
            whole,
            "one ULP above {whole} must not add a ticket"
        );
    }

    /// Regression: a stake is always a whole number of winning tickets.  A channel
    /// pays out only in whole tickets of `tp·h/p`, so a fractional remainder funds
    /// nothing — before this was enforced, a `Probabilistic(α)` stake of `k.9`
    /// tickets could pay for only `k` and so delivered less than `α`.
    #[test]
    fn stake_is_a_whole_number_of_winning_tickets() {
        let ps = [1.0, 0.5, 0.1, 1e-2, 1e-3, ROTSEE_P, JURA_P];
        let tps = [1u128, 100, PRICE_WEI, JURA_TP];
        let caps = [
            ByteSize::b(1),
            ByteSize::b(PAYLOAD),
            ByteSize::mib(256),
            ByteSize::gib(1),
        ];
        for &p in &ps {
            for &tp in &tps {
                for &cap in &caps {
                    for mode in [DET, prob(0.99), prob(0.999)] {
                        let got = stake_wei(cap, tp, p, 3, &mode);
                        // Exact: the stake is a whole multiple of the exact face value
                        // (hopr-strategy#87), so the modulo is zero to the wei rather
                        // than only close to it as an f64 round-trip would be.
                        let face = floor_wei(tp, 3, p);
                        assert_eq!(
                            got % face,
                            0,
                            "{mode:?} p={p} tp={tp} cap={cap:?}: stake {got} must be a whole multiple of face {face}"
                        );
                    }
                }
            }
        }
    }

    // ── Probabilistic: stake = max(floor, mean + k·σ) ────────────────────────

    /// At win_prob = 1.0 the variance vanishes → Probabilistic == Deterministic.
    #[rstest]
    #[case(0.841)]
    #[case(0.977)]
    #[case(0.999)]
    #[case(0.9999)]
    fn probabilistic_equals_deterministic_at_full_prob(#[case] alpha: f64) {
        let cap = ByteSize::b(PAYLOAD * 100_000);
        let p = stake_wei(cap, PRICE_WEI, 1.0, 3, &prob(alpha));
        let d = stake_wei(cap, PRICE_WEI, 1.0, 3, &DET);
        assert_close(p, d, &format!("alpha={alpha}"));
    }

    /// Probabilistic ≥ Deterministic for every win_prob (same floor, non-negative
    /// buffer).  This is the corrected ordering: the buffer sits *above* the mean.
    #[rstest]
    #[case(1e-3)]
    #[case(1e-2)]
    #[case(0.1)]
    #[case(0.5)]
    #[case(1.0)]
    fn probabilistic_at_least_deterministic(#[case] p: f64) {
        let cap = ByteSize::b(PAYLOAD * 1_000_000);
        let pr = stake_wei(cap, PRICE_WEI, p, 3, &prob(0.999));
        let d = stake_wei(cap, PRICE_WEI, p, 3, &DET);
        assert!(pr + 4 >= d, "p={p}: Probabilistic {pr} must be ≥ Deterministic {d}");
    }

    /// Above the floor, Probabilistic matches mean + k·σ with the corrected σ
    /// (`σ = tp·h·√(N·(1−p)/p)`), verified against an independent computation —
    /// then rounded up to the next whole winning ticket.
    #[rstest]
    #[case(0.5, 0.999)]
    #[case(0.1, 0.999)]
    #[case(0.01, 0.999)]
    #[case(0.01, 0.9999)]
    fn probabilistic_matches_mean_plus_k_sigma(#[case] p: f64, #[case] alpha: f64) {
        let n = 10_000_000u128; // large N so the buffer keeps us above the floor
        let cap = ByteSize::b(PAYLOAD * n as u64);
        let mean = mean_wei(n, 3, PRICE_WEI) as f64;
        let sigma = PRICE_WEI as f64 * 3.0 * (n as f64 * (1.0 - p) / p).sqrt();
        let raw = mean + z_score(alpha) * sigma;
        let face = PRICE_WEI as f64 * 3.0 / p;
        let want = ((raw / face).ceil() * face) as u128;
        let got = stake_wei(cap, PRICE_WEI, p, 3, &prob(alpha));
        assert_close(got, want, &format!("p={p} alpha={alpha}"));
        // The unrounded target is what the rounding starts from: the stake must
        // sit in [raw, raw + F).
        assert!(
            got as f64 >= raw && (got as f64) < raw + face,
            "p={p} alpha={alpha}: {got} not within one ticket above {raw}"
        );
    }

    /// Higher confidence → larger stake (monotone in alpha), above the floor.
    #[rstest]
    #[case(0.6, 0.9)]
    #[case(0.9, 0.99)]
    #[case(0.99, 0.999)]
    #[case(0.999, 0.9999)]
    fn probabilistic_monotone_in_confidence(#[case] lo: f64, #[case] hi: f64) {
        let cap = ByteSize::b(PAYLOAD * 10_000_000);
        let s_lo = stake_wei(cap, PRICE_WEI, 0.1, 3, &prob(lo));
        let s_hi = stake_wei(cap, PRICE_WEI, 0.1, 3, &prob(hi));
        assert!(s_hi > s_lo, "alpha {hi} must exceed {lo}: {s_hi} vs {s_lo}");
    }

    /// Regression: the variance buffer scales **linearly** with hops.  Each
    /// packet issues one aggregated ticket of face value `tp·h/p`, so both the
    /// mean drain and `σ = tp·h·√(N·(1−p)/p)` scale with `h` — the buffer at
    /// `h = 3` must be ≈ 3× the buffer at `h = 1`.  The prior `σ = tp·√(N·h·…)`
    /// scaled the buffer by only `√3 ≈ 1.73` and would fail this assertion.
    #[test]
    fn probabilistic_buffer_scales_linearly_with_hops() {
        let n = 10_000_000u128;
        let cap = ByteSize::b(PAYLOAD * n as u64);
        let p = 0.01;
        let buffer = |h: u32| {
            let mean = mean_wei(n, h, PRICE_WEI);
            stake_wei(cap, PRICE_WEI, p, h, &prob(0.999)).saturating_sub(mean) as f64
        };
        let ratio = buffer(3) / buffer(1);
        assert!(
            (ratio - 3.0).abs() < 0.02,
            "buffer(3)/buffer(1) = {ratio:.4}, expected ≈ 3.0 (√h would give ≈ 1.73)"
        );
    }

    /// The variance buffer grows as win_prob falls (rarer, larger payouts).
    #[test]
    fn probabilistic_buffer_grows_as_win_prob_falls() {
        let cap = ByteSize::b(PAYLOAD * 10_000_000);
        let mean = mean_wei(10_000_000, 3, PRICE_WEI);
        let buffer = |p: f64| stake_wei(cap, PRICE_WEI, p, 3, &prob(0.999)).saturating_sub(mean);
        assert!(buffer(0.001) > buffer(0.01), "buffer must grow as p falls");
        assert!(buffer(0.01) > buffer(0.1));
    }

    // ── Sanity sweep across all probabilities and ticket prices ──────────────

    /// Cross-product sanity check: for every (win_prob, ticket_price, mode) the
    /// resolved default config is well-formed — finite, ≥ one winning ticket on
    /// every field, initial ≥ lower threshold, and Probabilistic ≥ Deterministic.
    #[test]
    fn sanity_grid_all_probs_and_prices() {
        let ps = [1.0, 0.5, 0.1, 1e-2, 1e-3, ROTSEE_P, JURA_P, 1e-7];
        let tps = [1u128, 100, PRICE_WEI, JURA_TP, 1_000_000_000_000_000_000];
        for &p in &ps {
            for &tp in &tps {
                let floor = floor_wei(tp, 3, p);
                let cfg = FundingConfig::default();
                let det = cfg.resolve::<TestTransport>(balance_from_wei(tp), p);
                let pr_cfg = FundingConfig {
                    sizing_mode: prob(0.999),
                    ..FundingConfig::default()
                };
                let pr = pr_cfg.resolve::<TestTransport>(balance_from_wei(tp), p);

                for (name, d, q) in [
                    ("initial", det.initial_balance, pr.initial_balance),
                    ("topup", det.topup_balance, pr.topup_balance),
                    ("lower", det.lower_balance_threshold, pr.lower_balance_threshold),
                ] {
                    let dw = d.amount().low_u128();
                    let qw = q.amount().low_u128();
                    assert!(dw + 4 >= floor, "det {name} p={p} tp={tp}: {dw} < ticket {floor}");
                    assert!(qw + 4 >= floor, "prob {name} p={p} tp={tp}: {qw} < ticket {floor}");
                    assert!(qw + 4 >= dw, "prob<det {name} p={p} tp={tp}: {qw} < {dw}");
                }
                // initial (1 GiB) must dominate the lower threshold (256 MiB).
                assert!(
                    det.initial_balance >= det.lower_balance_threshold,
                    "initial < lower p={p} tp={tp}"
                );
            }
        }
    }

    /// Win_prob = 1.0 edge: floor = tp·hops, mean = N·hops·tp, and for N ≥ 1 the
    /// mean dominates, so every field equals its mean drain.
    #[test]
    fn edge_win_prob_one() {
        let n = packets(ByteSize::gib(1).as_u64());
        let got = stake_wei(ByteSize::gib(1), PRICE_WEI, 1.0, 3, &DET);
        assert_close(got, mean_wei(n, 3, PRICE_WEI), "p=1.0");
    }

    /// Extreme-low win_prob edge: floor = tp·hops/p is enormous but computed
    /// without overflowing to zero, and the stake equals it.
    #[test]
    fn edge_extreme_low_win_prob_uses_floor() {
        let p = 1e-9;
        let got = stake_wei(ByteSize::gib(1), PRICE_WEI, p, 3, &DET);
        let floor = selector_floor_wei(PRICE_WEI, 3, p);
        assert!(got > 0, "must not underflow to zero");
        assert_close(got, floor, "p=1e-9");
    }

    /// Regression: a degenerate win_prob (zero, negative, NaN, -∞) must not blow
    /// the one-ticket floor `tp·hops/p` up to `f64::INFINITY` and saturate the
    /// stake to `u128::MAX`.  win_prob is clamped into `[f64::EPSILON, 1.0]`, so
    /// such inputs resolve to the large-but-finite floor at `p = f64::EPSILON`.
    #[test]
    fn degenerate_win_prob_is_clamped_not_saturated() {
        let floor_at_eps = selector_floor_wei(PRICE_WEI, 3, f64::EPSILON);
        for p in [0.0_f64, -1.0, f64::NAN, f64::NEG_INFINITY] {
            let got = stake_wei(ByteSize::gib(1), PRICE_WEI, p, 3, &DET);
            assert!(got < u128::MAX, "p={p}: must not saturate to u128::MAX");
            assert_close(got, floor_at_eps, &format!("p={p} clamped to ε"));
        }
    }

    // ── Live-network regression: jura & rotsee (default Deterministic) ───────

    /// jura (staging): tp = 1e13 wei, win_prob = 4e-6.  Documents the exact
    /// default-Deterministic stakes and confirms each covers ≥ 1 winning ticket
    /// (face value = 7.5 wxHOPR = 7.5e18 wei).
    ///
    /// jura shows the rounding at its most expensive: 1/p = 250 000 packets per
    /// winning ticket against ~1.04 M packets per GiB is only ~4.15 tickets, so
    /// rounding to 5 adds 21%.  The unrounded 31.09 wxHOPR would have paid for 4.
    #[test]
    fn jura_default_deterministic_stakes() {
        let cfg = FundingConfig::default();
        let r = cfg.resolve::<TestTransport>(balance_from_wei(JURA_TP), JURA_P);
        let floor = floor_wei(JURA_TP, 3, JURA_P); // 7.5e18
        assert_close(floor, 7_500_000_000_000_000_000, "jura 1-ticket floor");

        // initial / topup = 1 GiB → mean drain ≈ 31.09 wxHOPR = 4.15
        // tickets, rounded up to 5 × 7.5 = 37.5 wxHOPR.
        let n_gib = packets(ByteSize::gib(1).as_u64()); // 1_036_431
        assert_close(mean_wei(n_gib, 3, JURA_TP), 31_092_930_000_000_000_000, "jura mean");
        assert_close(
            r.initial_balance.amount().low_u128(),
            37_500_000_000_000_000_000,
            "jura initial = 5 × 7.5 wxHOPR",
        );
        // lower threshold = 256 MiB → ≈ 7.77 wxHOPR = 1.04 tickets, rounded to 2.
        let n_256 = packets(ByteSize::mib(256).as_u64()); // 259_108
        assert_close(
            mean_wei(n_256, 3, JURA_TP),
            7_773_240_000_000_000_000,
            "jura lower mean",
        );
        assert_close(
            r.lower_balance_threshold.amount().low_u128(),
            15_000_000_000_000_000_000,
            "jura lower = 2 × 7.5 wxHOPR",
        );
        assert!(
            r.lower_balance_threshold.amount().low_u128() >= floor,
            "jura lower must cover ≥ 1 winning ticket"
        );
    }

    /// rotsee (development): tp = 100 wei, win_prob = 1.25e-4.  Face value =
    /// 2.4e6 wei; every default field sits far above it.
    #[test]
    fn rotsee_default_deterministic_stakes() {
        let cfg = FundingConfig::default();
        let r = cfg.resolve::<TestTransport>(balance_from_wei(ROTSEE_TP), ROTSEE_P);
        let floor = floor_wei(ROTSEE_TP, 3, ROTSEE_P); // 2_400_000 wei
        assert_close(floor, 2_400_000, "rotsee 1-ticket floor");

        // 1 GiB → mean 310_929_300 wei = 129.55 tickets, rounded up to 130.
        let n_gib = packets(ByteSize::gib(1).as_u64());
        assert_close(mean_wei(n_gib, 3, ROTSEE_TP), 310_929_300, "rotsee mean");
        assert_close(
            r.initial_balance.amount().low_u128(),
            130 * 2_400_000,
            "rotsee initial = 130 tickets",
        );
        // 256 MiB → mean 77_732_400 wei = 32.39 tickets, rounded up to 33.
        let n_256 = packets(ByteSize::mib(256).as_u64());
        assert_close(mean_wei(n_256, 3, ROTSEE_TP), 77_732_400, "rotsee lower mean");
        assert_close(
            r.lower_balance_threshold.amount().low_u128(),
            33 * 2_400_000,
            "rotsee lower = 33 tickets",
        );
        assert!(r.lower_balance_threshold.amount().low_u128() >= floor);
    }

    // ── FundingConfig::resolve, defaults, validation, serde ──────────────────

    #[test]
    fn resolve_maps_all_three_fields() {
        let cfg = FundingConfig::default();
        let price = balance_from_wei(PRICE_WEI);
        let p = 0.5_f64;
        let r = cfg.resolve::<TestTransport>(price, p);
        let cap = |c| capacity_to_balance::<TestTransport>(c, price, p, ASSUMED_HOPS, &cfg.sizing_mode);
        assert_eq!(r.initial_balance, cap(cfg.initial_capacity));
        assert_eq!(r.topup_balance, cap(cfg.topup_capacity));
        assert_eq!(r.lower_balance_threshold, cap(cfg.lower_capacity_threshold));
    }

    // ── winning ticket face value ─────────────────────────────────────────────

    /// The face value is `price × hops / win_prob`, in whole wei.
    #[test]
    fn winning_ticket_face_value_is_price_times_hops_over_win_prob() {
        // 0.01 wxHOPR × 3 hops / 0.5 = 0.06 wxHOPR.
        let f = winning_ticket_face_value(balance_from_wei(PRICE_WEI), 0.5, 3);
        assert_eq!(f, balance_from_wei(PRICE_WEI * 3 * 2));
    }

    /// A non-positive or NaN win probability is clamped rather than diverging, and
    /// yields a larger face value than a certain-win ticket — never zero, never a panic.
    #[test]
    fn winning_ticket_face_value_clamps_nonpositive_win_prob() {
        let clamped = winning_ticket_face_value(balance_from_wei(PRICE_WEI), 0.0, 3);
        let certain = winning_ticket_face_value(balance_from_wei(PRICE_WEI), 1.0, 3);
        assert!(!certain.is_zero());
        assert!(clamped > certain, "p→0 must inflate the face value, not collapse it");
    }

    /// `resolve` exposes exactly the standalone face value, so the fund pass and any
    /// recommendation agree on the top-up quantum.
    #[test]
    fn resolve_exposes_the_winning_ticket_face_value() {
        let r = FundingConfig::default().resolve::<TestTransport>(balance_from_wei(PRICE_WEI), 0.5);
        assert_eq!(
            r.face_value,
            winning_ticket_face_value(balance_from_wei(PRICE_WEI), 0.5, ASSUMED_HOPS)
        );
        assert!(!r.face_value.is_zero());
    }

    // ── ResolvedFunding::required_safe_balance ────────────────────────────────

    /// No standing minimum: a node with nothing to do must be told it needs nothing.
    #[test]
    fn required_safe_balance_is_zero_when_the_node_wants_nothing() {
        let r = FundingConfig::default().resolve::<TestTransport>(balance_from_wei(PRICE_WEI), 0.5);
        assert_eq!(r.required_safe_balance(0, 0), HoprBalance::zero());
    }

    /// Each term is scaled by the balance it would actually spend: top-ups by
    /// `topup_balance`, opens by `initial_balance`. Uses distinct capacities so a term
    /// scaled by the wrong balance would be visible.
    #[rstest]
    #[case(1, 0)]
    #[case(0, 1)]
    #[case(3, 2)]
    #[case(7, 5)]
    fn required_safe_balance_sums_one_topup_per_needy_channel_and_one_stake_per_missing_channel(
        #[case] topups: usize,
        #[case] opens: usize,
    ) {
        let cfg = FundingConfig {
            initial_capacity: ByteSize::gib(2),
            topup_capacity: ByteSize::gib(1),
            ..FundingConfig::default()
        };
        let r = cfg.resolve::<TestTransport>(balance_from_wei(PRICE_WEI), 0.5);
        assert_ne!(
            r.initial_balance, r.topup_balance,
            "test setup: the two terms must differ"
        );

        // Repeated addition rather than the multiplication under test, so this isn't
        // just a restatement of `required_safe_balance`'s own formula.
        let expected: HoprBalance = std::iter::repeat_n(r.topup_balance, topups)
            .chain(std::iter::repeat_n(r.initial_balance, opens))
            .fold(HoprBalance::zero(), |acc, b| acc + b);
        assert_eq!(r.required_safe_balance(topups, opens), expected);
    }

    /// Monotone in both arguments: more demand is never less money.
    #[test]
    fn required_safe_balance_grows_with_demand() {
        let r = FundingConfig::default().resolve::<TestTransport>(balance_from_wei(PRICE_WEI), 0.5);
        assert!(r.required_safe_balance(1, 0) > r.required_safe_balance(0, 0));
        assert!(r.required_safe_balance(1, 1) > r.required_safe_balance(1, 0));
    }

    #[test]
    fn default_sizing_mode_is_deterministic() {
        assert_eq!(FundingConfig::default().sizing_mode, CapacitySizingMode::Deterministic);
    }

    #[test]
    fn default_config_passes_validation() {
        use validator::Validate as _;
        assert!(FundingConfig::default().validate().is_ok());
    }

    /// Zero disables the protection rather than lifting a limit: a zero lease expires on the spot, so a channel with a
    /// transaction already in flight gets another every pass, and a zero read budget makes every read unavailable.
    ///
    /// Checked through the top-level config so this also pins that `#[validate(nested)]` still reaches
    /// `ConcurrencyConfig` — a rule that is never reached is the same as no rule.
    #[rstest]
    #[case::zero_lease(Duration::ZERO, Duration::from_secs(30))]
    #[case::zero_read_budget(Duration::from_secs(300), Duration::ZERO)]
    fn concurrency_config_should_reject_a_zero_timeout(
        #[case] action_lease_timeout: Duration,
        #[case] chain_read_timeout: Duration,
    ) {
        use validator::Validate as _;

        let concurrency = ConcurrencyConfig {
            action_lease_timeout,
            chain_read_timeout,
            ..Default::default()
        };

        assert!(concurrency.validate().is_err(), "a zero duration must be rejected");
        assert!(
            ChannelLifecycleConfig {
                concurrency,
                ..Default::default()
            }
            .validate()
            .is_err(),
            "and must be rejected through the top-level config too"
        );
    }

    /// A zero backoff would admit a probe write on every tick, which is the unbounded resubmission the
    /// stall guard exists to stop, and a ceiling below the first backoff contradicts the doubling.
    #[rstest]
    #[case::zero_initial(Duration::ZERO, Duration::from_secs(60))]
    #[case::zero_max(Duration::from_secs(60), Duration::ZERO)]
    #[case::max_below_initial(Duration::from_secs(60), Duration::from_secs(30))]
    fn stall_mitigation_config_should_reject_unusable_backoffs(
        #[case] initial_backoff: Duration,
        #[case] max_backoff: Duration,
    ) {
        use validator::Validate as _;

        let stall_mitigation = StallMitigationConfig {
            initial_backoff,
            max_backoff,
        };

        assert!(stall_mitigation.validate().is_err(), "the backoffs must be rejected");
        assert!(
            ChannelLifecycleConfig {
                stall_mitigation,
                ..Default::default()
            }
            .validate()
            .is_err(),
            "and must be rejected through the top-level config too"
        );
    }

    #[test]
    fn stall_mitigation_config_should_accept_its_defaults() {
        use validator::Validate as _;

        assert!(StallMitigationConfig::default().validate().is_ok());
    }

    #[test]
    fn concurrency_config_should_accept_its_defaults() {
        use validator::Validate as _;

        assert!(ConcurrencyConfig::default().validate().is_ok());
    }

    /// Both bounds are exclusive, so each window covers `[start, bound)` and the
    /// instant a window ends already belongs to the next phase.
    #[rstest]
    #[case::start_of_observation(Duration::ZERO, StartupPhase::Observing)]
    #[case::within_observation(Duration::from_secs(59), StartupPhase::Observing)]
    #[case::observation_boundary(Duration::from_secs(60), StartupPhase::ShieldingConnected)]
    #[case::within_grace(Duration::from_secs(299), StartupPhase::ShieldingConnected)]
    #[case::grace_boundary(Duration::from_secs(300), StartupPhase::Expired)]
    #[case::long_after_grace(Duration::from_secs(3600), StartupPhase::Expired)]
    fn restart_guard_should_stage_startup_by_elapsed_time(#[case] elapsed: Duration, #[case] expected: StartupPhase) {
        assert_eq!(RestartGuardConfig::default().phase_at(elapsed), expected);
    }

    /// Zeroing both windows is how a test opts out of the guard, so it must land
    /// in `Expired` from the very first tick rather than in `Observing`.
    #[test]
    fn restart_guard_should_expire_immediately_when_both_windows_are_zero() {
        let restart = RestartGuardConfig {
            startup_observation_period: Duration::ZERO,
            startup_close_grace_period: Duration::ZERO,
        };

        assert_eq!(restart.phase_at(Duration::ZERO), StartupPhase::Expired);
    }

    /// An observation window longer than the grace window would leave the
    /// connectivity-aware phase unreachable, quietly degrading the guard to
    /// blanket suppression — so it is rejected rather than clamped.
    ///
    /// Checked through the top-level config too, so this also pins that
    /// `#[validate(nested)]` still reaches `RestartGuardConfig`.
    #[test]
    fn restart_guard_should_reject_an_observation_window_exceeding_grace() {
        use validator::Validate as _;

        let restart = RestartGuardConfig {
            startup_observation_period: Duration::from_secs(600),
            startup_close_grace_period: Duration::from_secs(300),
        };

        assert!(
            restart.validate().is_err(),
            "an observation window past the grace window must be rejected"
        );
        assert!(
            ChannelLifecycleConfig {
                restart: restart.clone(),
                ..Default::default()
            }
            .validate()
            .is_err(),
            "and must be rejected through the top-level config too"
        );

        let equal = RestartGuardConfig {
            startup_observation_period: Duration::from_secs(300),
            ..restart
        };
        assert!(
            equal.validate().is_ok(),
            "equal windows are valid: they collapse the shielding phase without hiding a rule"
        );
    }

    /// Startup latency is on the critical path of recovering a usable channel
    /// set, so these two defaults are pinned against silent inflation.
    #[test]
    fn restart_guard_defaults_should_stay_within_five_minutes() {
        let restart = RestartGuardConfig::default();

        assert_eq!(restart.startup_observation_period, Duration::from_secs(60));
        assert_eq!(restart.startup_close_grace_period, Duration::from_secs(5 * 60));
    }

    /// Pins the hop count a stake is sized for, so a `hopr-types` bump that changes the
    /// protocol's maximum path length cannot silently rescale every stake in the strategy.
    /// A ticket's face value is linear in this count, so a move from 3 to 4 would raise
    /// every resolved balance by a third.
    #[test]
    fn assumed_hops_should_stay_at_the_protocol_maximum_of_three() {
        assert_eq!(ASSUMED_HOPS, 3);
        assert_eq!(ASSUMED_HOPS as usize, RoutingOptions::MAX_INTERMEDIATE_HOPS);
    }

    /// The hop count is no longer configurable, so a config naming it must be rejected
    /// rather than silently ignored — `deny_unknown_fields` is what enforces that.
    #[test]
    fn assumed_hops_is_no_longer_accepted_in_config() {
        let err = serde_json::from_str::<FundingConfig>(r#"{"assumed_hops":1}"#)
            .expect_err("assumed_hops must be rejected, not ignored");
        assert!(
            err.to_string().contains("assumed_hops"),
            "error should name the offending key, got: {err}"
        );
    }

    /// The safe floor is no longer configured: it is computed from live channel state by
    /// [`ResolvedFunding::required_safe_balance`]. A config naming it must be rejected
    /// rather than silently ignored — a quietly dropped key would leave an operator
    /// believing a floor they set is still in force.
    #[test]
    fn min_safe_capacity_required_is_no_longer_accepted_in_config() {
        let err = serde_json::from_str::<FundingConfig>(r#"{"min_safe_capacity_required":1}"#)
            .expect_err("min_safe_capacity_required must be rejected, not ignored");
        assert!(
            err.to_string().contains("min_safe_capacity_required"),
            "error should name the offending key, got: {err}"
        );
    }

    /// The fund and open passes now gate on exactly what each spends, so there is no
    /// all-or-nothing switch left for this flag to control.
    #[test]
    fn stop_when_unfunded_is_no_longer_accepted_in_config() {
        let err = serde_json::from_str::<FundingConfig>(r#"{"stop_when_unfunded":false}"#)
            .expect_err("stop_when_unfunded must be rejected, not ignored");
        assert!(
            err.to_string().contains("stop_when_unfunded"),
            "error should name the offending key, got: {err}"
        );
    }

    #[test]
    fn funding_config_serde_roundtrip_probabilistic() -> anyhow::Result<()> {
        let cfg = FundingConfig {
            initial_capacity: ByteSize::gib(5),
            topup_capacity: ByteSize::mib(512),
            lower_capacity_threshold: ByteSize::mib(128),
            sizing_mode: prob(0.9999),
        };
        let json = serde_json::to_string(&cfg).context("serialize")?;
        let back: FundingConfig = serde_json::from_str(&json).context("deserialize")?;
        assert_eq!(cfg, back);
        Ok(())
    }

    #[test]
    fn funding_config_serde_roundtrip_deterministic() -> anyhow::Result<()> {
        let cfg = FundingConfig {
            sizing_mode: CapacitySizingMode::Deterministic,
            ..FundingConfig::default()
        };
        let json = serde_json::to_string(&cfg).context("serialize")?;
        let back: FundingConfig = serde_json::from_str(&json).context("deserialize")?;
        assert_eq!(cfg, back);
        Ok(())
    }

    #[test]
    fn sizing_mode_serde_external_tag() -> anyhow::Result<()> {
        let det: CapacitySizingMode = serde_json::from_str(r#""deterministic""#)?;
        assert_eq!(det, CapacitySizingMode::Deterministic);
        let prob: CapacitySizingMode = serde_json::from_str(r#"{"probabilistic":{"success_probability":0.99}}"#)?;
        assert_eq!(
            prob,
            CapacitySizingMode::Probabilistic {
                success_probability: 0.99
            }
        );
        Ok(())
    }

    // ── MultiObjectiveSelectorConfig tests ───────────────────────────────────

    #[test]
    fn all_named_profiles_have_valid_trust_weights() {
        for cfg in [
            MultiObjectiveSelectorConfig::low_latency(),
            MultiObjectiveSelectorConfig::balanced(),
            MultiObjectiveSelectorConfig::dispersed(),
            MultiObjectiveSelectorConfig::economical(),
        ] {
            assert!(
                cfg.validate_trust_weights().is_ok(),
                "profile has invalid trust weights: {:?}",
                cfg.validate_trust_weights()
            );
        }
    }

    #[test]
    fn invalid_trust_weights_are_caught() {
        let mut cfg = MultiObjectiveSelectorConfig::low_latency();
        cfg.weights.trust_probe = 0.9;
        cfg.weights.trust_ack = 0.9;
        cfg.weights.trust_ticket = 0.9; // sum = 2.7
        assert!(cfg.validate_trust_weights().is_err());
    }

    #[test]
    fn selector_weights_default_matches_balanced() {
        assert_eq!(
            SelectorWeights::default(),
            MultiObjectiveSelectorConfig::balanced().weights
        );
        assert_eq!(
            MultiObjectiveSelectorConfig::default(),
            MultiObjectiveSelectorConfig::balanced()
        );
        // The inner trust weights documented on the fields.
        let w = SelectorWeights::default();
        assert_eq!((w.trust_probe, w.trust_ack, w.trust_ticket), (0.50, 0.35, 0.15));
    }

    // ── Partial configuration: every field is optional ───────────────────────

    #[test]
    fn empty_config_deserializes_to_default() -> anyhow::Result<()> {
        let cfg: ChannelLifecycleConfig = serde_json::from_str("{}").context("empty object")?;
        assert_eq!(cfg, ChannelLifecycleConfig::default());
        Ok(())
    }

    #[test]
    fn partial_config_defaults_the_rest() -> anyhow::Result<()> {
        // A single leaf field inside a single section — everything else must default.
        let cfg: ChannelLifecycleConfig =
            serde_json::from_str(r#"{"population":{"min_open_channels":3}}"#).context("partial")?;

        assert_eq!(cfg.population.min_open_channels, 3, "the overridden field");
        assert_eq!(cfg.population.target_open_channels, 8, "sibling in the same section");
        assert_eq!(
            cfg.population.peer_reopen_cooldown,
            Duration::from_secs(15 * 60),
            "sibling of a different type"
        );
        assert_eq!(cfg.funding, FundingConfig::default(), "untouched section");
        assert_eq!(cfg.tick_interval, Duration::from_secs(60), "untouched top-level field");
        Ok(())
    }

    /// Walk every object node reachable from a serialized default config and, at
    /// each one, assert the two properties the container-level
    /// `#[serde(default, deny_unknown_fields)]` is there to provide: the node may
    /// be reduced to `{}` and still yield the default, and an unknown key inside
    /// it is an error.
    ///
    /// Deliberately data-driven rather than a hand-written case list: a section
    /// added to [`ChannelLifecycleConfig`] later is covered automatically, which
    /// is exactly the recurrence this test exists to prevent. Non-object nodes
    /// (`sizing_mode: "deterministic"`, durations, byte sizes) are skipped —
    /// container-level `default` does not apply to them.
    #[test]
    fn every_nested_object_is_partial_and_rejects_unknown_keys() -> anyhow::Result<()> {
        use serde_json::{Map, Value};

        /// Rebuilds `root` with the object at `path` replaced by `replacement`.
        fn substitute(root: &Value, path: &[String], replacement: Value) -> Value {
            match path.split_first() {
                None => replacement,
                Some((key, rest)) => {
                    let mut obj = root.as_object().cloned().unwrap_or_default();
                    let child = obj.get(key).cloned().unwrap_or(Value::Null);
                    obj.insert(key.clone(), substitute(&child, rest, replacement));
                    Value::Object(obj)
                }
            }
        }

        fn object_paths(node: &Value, path: Vec<String>, out: &mut Vec<Vec<String>>) {
            if let Value::Object(map) = node {
                out.push(path.clone());
                for (key, child) in map {
                    let mut child_path = path.clone();
                    child_path.push(key.clone());
                    object_paths(child, child_path, out);
                }
            }
        }

        let default = ChannelLifecycleConfig::default();
        let root = serde_json::to_value(&default).context("serialize default")?;
        let mut paths = Vec::new();
        object_paths(&root, Vec::new(), &mut paths);
        assert!(
            paths.len() > 8,
            "expected the root plus every nested section, found {} object nodes",
            paths.len()
        );

        for path in paths {
            let at = if path.is_empty() {
                "<root>".into()
            } else {
                path.join(".")
            };

            let emptied = substitute(&root, &path, Value::Object(Map::new()));
            let parsed: ChannelLifecycleConfig =
                serde_json::from_value(emptied).with_context(|| format!("`{at}` reduced to {{}}"))?;
            assert_eq!(parsed, default, "`{at}` reduced to {{}} must yield the default");

            let mut with_unknown = Map::new();
            with_unknown.insert("__unknown__".into(), Value::Bool(true));
            let polluted = substitute(&root, &path, Value::Object(with_unknown));
            assert!(
                serde_json::from_value::<ChannelLifecycleConfig>(polluted).is_err(),
                "unknown key in `{at}` must be an error, not a silent default"
            );
        }
        Ok(())
    }

    #[test]
    fn partial_nested_selector_custom_defaults_inner_weights() -> anyhow::Result<()> {
        let cfg: ChannelLifecycleConfig =
            serde_json::from_str(r#"{"selector":{"custom":{"open_per_tick":5}}}"#).context("custom selector")?;
        let mo = cfg
            .selector
            .multi_objective_config()
            .expect("custom profile must yield a config");
        assert_eq!(mo.open_per_tick, 5, "the overridden field");
        assert_eq!(mo.weights, SelectorWeights::default(), "weights default wholesale");
        // `selector` is outside the `Validate` tree, so `build()` checks this separately.
        mo.validate_trust_weights().map_err(anyhow::Error::msg)?;
        Ok(())
    }

    #[test]
    fn eligibility_defaults_forwarding_demotion_on() -> anyhow::Result<()> {
        // A partial config still defaults the shared forwarding-demotion knobs on,
        // so every selector inherits them.
        let cfg: ChannelLifecycleConfig =
            serde_json::from_str(r#"{"population":{"min_open_channels":3}}"#).context("partial config")?;
        assert!(
            cfg.eligibility.demote_non_forwarding_peers,
            "sink demotion defaults to enabled"
        );
        assert_eq!(
            cfg.eligibility.minimum_peer_outgoing_channels, 1,
            "capability threshold defaults to 1"
        );
        Ok(())
    }

    #[test]
    fn eligibility_accepts_forwarding_overrides() -> anyhow::Result<()> {
        let cfg: ChannelLifecycleConfig = serde_json::from_str(
            r#"{"eligibility":{"demote_non_forwarding_peers":false,"minimum_peer_outgoing_channels":3}}"#,
        )
        .context("eligibility with forwarding overrides")?;
        assert!(!cfg.eligibility.demote_non_forwarding_peers);
        assert_eq!(cfg.eligibility.minimum_peer_outgoing_channels, 3);
        Ok(())
    }

    #[test]
    fn probabilistic_sizing_mode_defaults_success_probability() -> anyhow::Result<()> {
        let cfg: ChannelLifecycleConfig =
            serde_json::from_str(r#"{"funding":{"sizing_mode":{"probabilistic":{}}}}"#).context("probabilistic")?;
        assert_eq!(
            cfg.funding.sizing_mode,
            CapacitySizingMode::Probabilistic {
                success_probability: 0.999
            }
        );
        Ok(())
    }

    // ── Unknown keys are rejected, not silently defaulted ────────────────────

    /// The generic walk above covers unknown keys in every *struct* node; these
    /// are the cases it cannot reach — a misspelling of the section key itself,
    /// and a key inside an enum struct variant.
    #[rstest]
    #[case(r#"{"populatio":{}}"#)] // misspelled section
    #[case(r#"{"funding":{"sizing_mode":{"probabilistic":{"sucess_probability":0.9}}}}"#)] // in a variant
    fn unknown_field_is_rejected(#[case] json: &str) {
        assert!(
            serde_json::from_str::<ChannelLifecycleConfig>(json).is_err(),
            "unknown key must be an error, not a silent default: {json}"
        );
    }

    // ── Nested validation actually runs ──────────────────────────────────────

    #[test]
    fn default_lifecycle_config_passes_validation() -> anyhow::Result<()> {
        // A caller that validates a defaulted config must never see an error.
        ChannelLifecycleConfig::default().validate().context("default config")?;
        Ok(())
    }

    /// Constraints declared on a nested section must surface from a single
    /// `validate()` on the top-level config — this is what `#[validate(nested)]`
    /// buys, and without it these validators are dead code.
    #[rstest]
    #[case(r#"{"funding":{"sizing_mode":{"probabilistic":{"success_probability":0.2}}}}"#)]
    fn nested_validation_rejects_out_of_range_values(#[case] json: &str) -> anyhow::Result<()> {
        let cfg: ChannelLifecycleConfig = serde_json::from_str(json).with_context(|| json.to_string())?;
        assert!(cfg.validate().is_err(), "must fail top-level validation: {json}");
        Ok(())
    }
}

/// Selector profile selection for [`ChannelLifecycleConfig`].
///
/// Defaults to `Default` (existing `DefaultSelector` behavior, zero behavior change).
/// Operators opt in to multi-objective selection by choosing a named profile or `Custom`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectorProfile {
    /// Original weighted-sum selector.  Zero behavior change from pre-redesign deployments.
    #[default]
    Default,
    LowLatency,
    Balanced,
    Dispersed,
    Economical,
    Custom(MultiObjectiveSelectorConfig),
}

impl SelectorProfile {
    /// Returns the `MultiObjectiveSelectorConfig` for this profile, or `None` for `Default`.
    pub fn multi_objective_config(&self) -> Option<MultiObjectiveSelectorConfig> {
        match self {
            Self::Default => None,
            Self::LowLatency => Some(MultiObjectiveSelectorConfig::low_latency()),
            Self::Balanced => Some(MultiObjectiveSelectorConfig::balanced()),
            Self::Dispersed => Some(MultiObjectiveSelectorConfig::dispersed()),
            Self::Economical => Some(MultiObjectiveSelectorConfig::economical()),
            Self::Custom(cfg) => Some(cfg.clone()),
        }
    }
}

/// Top-level configuration for [`ChannelLifecycleStrategy`](crate::channel_lifecycle::ChannelLifecycleStrategy).
///
/// Every field, at every nesting level, has a default, so any subset
/// deserializes and `{}` equals [`ChannelLifecycleConfig::default`]. Unknown keys
/// are rejected rather than silently ignored.
///
/// ```yaml
/// population:
///   target_open_channels: 12      # min_open_channels stays 5
/// ```
///
/// Defaulting is not validation: supplied values must still satisfy the declared
/// constraints (`sizing_mode` bounds, selector weights).
/// [`ChannelLifecycleStrategy::build`] enforces them, returning
/// [`StrategyError::InvalidConfiguration`](crate::errors::StrategyError::InvalidConfiguration).
/// A loader can check earlier with one `validate()`, which `#[validate(nested)]`
/// extends to all eight sections — but not [`selector`](Self::selector), whose
/// `Custom` trust weights only
/// [`MultiObjectiveSelectorConfig::validate_trust_weights`] checks.
///
/// ```
/// # use hopr_strategy::channel_lifecycle::ChannelLifecycleConfig;
/// use validator::Validate as _;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let cfg: ChannelLifecycleConfig = serde_json::from_str(r#"{"population":{"min_open_channels":3}}"#)?;
/// cfg.validate()?;
/// # Ok(())
/// # }
/// ```
///
/// [`ChannelLifecycleStrategy::build`]: crate::channel_lifecycle::ChannelLifecycleStrategy::build
#[serde_as]
#[derive(Debug, Clone, PartialEq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChannelLifecycleConfig {
    /// Base period between full evaluation passes.  Default: 60 s.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(60))]
    pub tick_interval: Duration,

    /// Maximum random offset added to the tick interval to spread out
    /// concurrent node restarts.  Implemented as a deterministic offset based
    /// on the current system time nanoseconds.  Default: 5 s.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(5))]
    pub jitter: Duration,

    #[validate(nested)]
    pub population: PopulationConfig,
    #[validate(nested)]
    pub eligibility: EligibilityConfig,
    #[validate(nested)]
    pub funding: FundingConfig,
    #[validate(nested)]
    pub proactive_funding: ProactiveFundingConfig,
    #[validate(nested)]
    pub closure: ClosureConfig,
    #[validate(nested)]
    pub finalizer: FinalizerConfig,
    #[validate(nested)]
    pub restart: RestartGuardConfig,
    #[validate(nested)]
    pub concurrency: ConcurrencyConfig,
    #[validate(nested)]
    pub stall_mitigation: StallMitigationConfig,
    /// Open/close selection policy.  Defaults to the original weighted-sum selector.
    #[default(SelectorProfile::Default)]
    pub selector: SelectorProfile,
}
