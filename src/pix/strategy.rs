//! ## PIX Strategy
//!
//! Generic over [`DepositPool`] implementations.  Manages the PIX lifecycle:
//! Entry-side deposits, Exit-side tracking and recovery, and crash recovery
//! via the [`PixRecoveryStore`].
//!
//! # Type parameters
//!
//! * `D` — The deposit pool implementation.
//! * `N` — The node type that emits PIX events via [`ActionableEventSource`].
//!
//! One builder per bundled pool, each taking that pool's own config: `build_non_anonymous` for
//! `plain::NonAnonymousDepositPool` and `build_curvy` for `curvy::CurvyDepositPool`. Each
//! exists whenever its own `strategy-pix-*` feature does, and both may exist at once, so the pool
//! is named at the call site rather than inferred from the feature graph. A Curvy pool built
//! elsewhere goes through `build_curvy_with_pool`; any other custom pool is constructed first and
//! passed to [`PixStrategy::build_with_pool`].
// The two builders above are code spans, not intra-doc links: each exists only when its own
// `strategy-pix-*` feature is on, so linking them warns on every single-pool build.

use std::{
    collections::HashMap,
    fmt::{Debug, Display, Formatter},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

// The query surface a [`BlokliSweepGasPrice`] needs. Both paths reach the same `blokli-client`
// crate; only which of the two dependencies re-exports it differs, and a curvy build has the crate
// itself while a plain one has it through the connector.
#[cfg(feature = "strategy-pix-curvy")]
use blokli_client::BlokliQueryClient as GasPriceQueryClient;
use futures::{SinkExt, StreamExt};
// Only the builders behind these two features bound `N: HasChainApi` (to wrap with `ChainAware`);
// `build_with_pool`, the one builder bare `strategy-pix` alone still exposes, does not.
#[cfg(any(feature = "strategy-pix-test", feature = "strategy-pix-curvy"))]
use hopr_api::node::HasChainApi;
use hopr_api::{
    chain::{DepositPool, PixDepositAddress, PixDepositSecret},
    node::{
        ActionableEventDiscriminant, ActionableEventSource, PixAddressId, PixDepositDataRequest, PixEvent, PixPoolId,
    },
    types::{
        crypto::prelude::Keypair,
        internal::prelude::HoprPseudonym,
        primitive::prelude::{Address, GeneralError, HoprBalance},
    },
};
#[cfg(all(feature = "strategy-pix-test", not(feature = "strategy-pix-curvy")))]
use hopr_chain_connector::blokli_client::BlokliQueryClient as GasPriceQueryClient;
use moka::sync::Cache;
use serde::{Deserialize, Serialize};
use serde_with::{DisplayFromStr, serde_as};
use validator::Validate;

#[cfg(any(feature = "strategy-pix-test", feature = "strategy-pix-curvy"))]
use crate::chain_aware::wrap_boxed;
use crate::{
    errors::{Result, StrategyError},
    pix::recovery_store::PixRecoveryStore,
    strategy::Strategy as StrategyTrait,
};

// ---------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------

#[cfg(all(feature = "telemetry", not(test)))]
lazy_static::lazy_static! {
    static ref METRIC_PIX_DEPOSITS: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_deposits_total",
            "Count of SSA deposits successfully sent by the Entry",
            &["pool"],
        ).unwrap();
    static ref METRIC_PIX_DEPOSITS_REJECTED: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_deposits_rejected_total",
            "Count of SSA deposits refused because they exceed max_ssa_allocation",
            &["pool"],
        ).unwrap();
    static ref METRIC_PIX_DEPOSITS_OVER_BUDGET: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_deposits_over_budget_total",
            "Count of SSA deposits refused because they would cross max_spend_per_window",
            &["pool"],
        ).unwrap();
    static ref METRIC_PIX_DEPOSITS_FAILED: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_deposits_failed_total",
            "Count of SSA deposits that failed after exhausting retries",
            &["pool"],
        ).unwrap();
    static ref METRIC_PIX_DEPOSITS_PENDING: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_deposits_pending_total",
            "Count of SSA deposits deferred until an earlier Curvy operation is reconciled",
            &["pool"],
        ).unwrap();
    static ref METRIC_PIX_DEPOSIT_DATA: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_deposit_data_total",
            "Outcomes of the Exit asking its pool to generate PIX deposit data, per allocation",
            &["pool", "outcome"],
        ).unwrap();
    static ref METRIC_PIX_DEPOSIT_TRACKING: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_deposit_tracking_total",
            "Outcomes of the Exit waiting for an SSA deposit to land",
            &["pool", "outcome"],
        ).unwrap();
    static ref METRIC_PIX_KEYS_RECOVERED: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_keys_recovered_total",
            "Count of SSA stealth address private keys reconstructed by the Exit",
            &["pool"],
        ).unwrap();
    static ref METRIC_PIX_SWEEPS: hopr_api::types::telemetry::MultiCounter =
        hopr_api::types::telemetry::MultiCounter::new(
            "hopr_strategy_pix_sweeps_total",
            "Count of recovered SSA deposits swept into the Exit's Safe",
            &["pool"],
        ).unwrap();
    static ref METRIC_PIX_SWEEPS_DEFERRED: hopr_api::types::telemetry::MultiGauge =
        hopr_api::types::telemetry::MultiGauge::new(
            "hopr_strategy_pix_sweeps_deferred",
            "Recovered SSA deposits held back from sweeping while the gas price is above the configured maximum",
            &["pool"],
        ).unwrap();
    // `pub(crate)`: the strategy discards the pool's receipt, so the swept amount is only known
    // to a pool that reads it back from its own settlement — the curvy pool sets this itself.
    pub(crate) static ref METRIC_PIX_LAST_SWEEP: hopr_api::types::telemetry::MultiGauge =
        hopr_api::types::telemetry::MultiGauge::new(
            "hopr_strategy_pix_last_sweep_hopr",
            "wxHOPR moved by the most recent SSA sweep, in base units",
            &["pool"],
        ).unwrap();
}

/// The `pool` label of the PIX metrics: the pool's registry id.
#[cfg(all(feature = "telemetry", not(test)))]
pub(crate) fn pool_label(pool: PixPoolId) -> String {
    pool.to_string()
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

fn default_price_per_byte() -> HoprBalance {
    HoprBalance::new_base(1)
}

fn default_max_ssa_allocation() -> HoprBalance {
    HoprBalance::new_base(100)
}

fn default_max_spend_per_window() -> HoprBalance {
    HoprBalance::new_base(10_000)
}

fn default_spend_window() -> Duration {
    Duration::from_secs(3600)
}

// `Result` in this module is the crate alias, which fixes the error type.

fn validate_funding_policy(policy: &PixFundingPolicy) -> std::result::Result<(), validator::ValidationError> {
    if policy.min_available >= policy.top_up {
        return Err(
            validator::ValidationError::new("min_available_not_below_top_up").with_message(
                "`min_available` must be below `top_up`: a top-up nets `top_up` less the pool's fee, so a threshold \
                 at or above `top_up` can never be cleared and every flush would shield again. Keep it at or below \
                 half of `top_up` for one top-up to clear it"
                    .into(),
            ),
        );
    }
    Ok(())
}

fn validate_min_1sec(duration: &Duration) -> std::result::Result<(), validator::ValidationError> {
    if duration.as_secs() < 1 {
        return Err(validator::ValidationError::new("must be at least 1 second"));
    }
    Ok(())
}

/// The longest a deferral duration may be: a year.
///
/// The upper bound is not cosmetic. Every deadline is an instant plus one of these durations, and
/// an instant has no room for `Duration::from_secs(u64::MAX)`; the addition panics, and it is done
/// on the event loop the first time a key is held.
const MAX_DEFERRAL_DURATION: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Bounds one [`SweepGasDeferral`] duration: at least a second, at most a year.
fn validate_deferral_duration(duration: &Duration) -> std::result::Result<(), validator::ValidationError> {
    validate_min_1sec(duration)?;
    if *duration > MAX_DEFERRAL_DURATION {
        return Err(
            validator::ValidationError::new("must be at most 365 days").with_message(
                "must be at most 365 days: a longer deferral holds a sweep indefinitely, and one near the clock's \
                 limit overflows the deadline arithmetic"
                    .into(),
            ),
        );
    }
    Ok(())
}

fn default_deposit_buffer_period() -> Duration {
    Duration::from_millis(500)
}

fn default_withdrawal_buffer_period() -> Duration {
    Duration::from_millis(500)
}

fn default_deposit_requeue_window() -> Duration {
    Duration::from_secs(180)
}

fn default_max_deferral() -> Duration {
    Duration::from_secs(1800)
}

fn default_max_batch() -> usize {
    // Ten keys held back is already ten sweeps to pay for; more is not worth waiting on.
    10
}

fn default_deferral_recheck_period() -> Duration {
    Duration::from_secs(60)
}

/// A recheck that outlives the deferral it serves would hold a sweep past its deadline.
fn validate_sweep_gas_deferral(deferral: &SweepGasDeferral) -> std::result::Result<(), validator::ValidationError> {
    if deferral.recheck_period > deferral.max_deferral {
        return Err(
            validator::ValidationError::new("recheck_period_above_max_deferral").with_message(
                "`recheck_period` must not exceed `max_deferral`: a sweep whose deadline passes waits for the next \
                 recheck, so a longer one would hold it past the limit this setting exists to enforce"
                    .into(),
            ),
        );
    }
    Ok(())
}

/// Where the strategy reads the gas price it defers sweeps on.
///
/// Object-safe and small so that a deployment can supply its own — an RPC node, a fee oracle, a
/// test. The bundled builders wire one up from the Blokli client they already have; anything else
/// goes in through [`PixStrategy::with_sweep_gas_price_source`], which is also how a pool built by
/// [`PixStrategy::build_with_pool`] gets one, since that builder never sees a client.
///
/// A read that fails is not an error to the strategy: the deferral treats an unknown price as
/// "sweep now", so an endpoint outage delays no funds.
#[async_trait::async_trait]
pub trait SweepGasPriceSource: Send + Sync {
    /// The current gas price in wei.
    async fn gas_price_wei(&self) -> anyhow::Result<u128>;
}

/// A [`SweepGasPriceSource`] over Blokli's `chain_info.gas_price`.
///
/// The same figure the Curvy SDK prices a locally-submitted transaction from, so a deferral and
/// the transaction it eventually sends agree on what "expensive" means.
#[cfg(any(feature = "strategy-pix-test", feature = "strategy-pix-curvy"))]
pub struct BlokliSweepGasPrice<C> {
    client: Arc<C>,
}

#[cfg(any(feature = "strategy-pix-test", feature = "strategy-pix-curvy"))]
impl<C> BlokliSweepGasPrice<C> {
    /// Reads the price from `client`, which keeps its own endpoint and DNS override.
    pub fn new(client: Arc<C>) -> Self {
        Self { client }
    }
}

#[cfg(any(feature = "strategy-pix-test", feature = "strategy-pix-curvy"))]
#[async_trait::async_trait]
impl<C> SweepGasPriceSource for BlokliSweepGasPrice<C>
where
    C: GasPriceQueryClient + Send + Sync,
{
    async fn gas_price_wei(&self) -> anyhow::Result<u128> {
        let info = self.client.query_chain_info().await?;
        gas_price_wei_from(info.gas_price.as_deref())
    }
}

/// Reads a `chain_info.gas_price` as wei.
///
/// The figure is a decimal wei string. Unstated and unparseable are both an error: the decision
/// treats either as an unknown price and sweeps, which is the safe direction when the endpoint
/// cannot say what gas costs.
#[cfg(any(feature = "strategy-pix-test", feature = "strategy-pix-curvy"))]
fn gas_price_wei_from(raw: Option<&str>) -> anyhow::Result<u128> {
    let raw = raw.ok_or_else(|| anyhow::anyhow!("Blokli reports no gas price for this chain"))?;
    raw.trim()
        .parse::<u128>()
        .map_err(|error| anyhow::anyhow!("Blokli's gas price `{raw}` is not a wei amount: {error}"))
}

const DEPOSIT_REQUEUE_FIRST_BACKOFF: Duration = Duration::from_secs(5);
const DEPOSIT_REQUEUE_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Configuration for [`PixStrategy`].
///
/// Deliberately pool-agnostic: a pool's own configuration is passed to the builder that names it
/// (`build_non_anonymous`, `build_curvy`) rather than nested here. The two pool configs share
/// **no** fields by contract, so a single `pool` field would have to be typed by whichever
/// `strategy-pix-*` feature was on — which is exactly what made the two features mutually
/// exclusive. Keeping settlement config out of strategy config is what lets both pools be
/// compiled together.
///
/// # Examples
///
/// The two spend controls are independent: [`Self::max_ssa_allocation`] caps a single deposit,
/// while [`Self::max_spend_per_window`] caps the total committed across a rolling
/// [`Self::spend_window`] — so a stream of individually-acceptable deposits is bounded too.
///
/// ```
/// use std::time::Duration;
///
/// use hopr_api::types::primitive::prelude::HoprBalance;
/// use hopr_strategy::pix::strategy::PixStrategyConfig;
///
/// // At most 100 wxHOPR to any one deposit address, and at most 1 000 wxHOPR in total
/// // over any 10-minute stretch.
/// let cfg = PixStrategyConfig {
///     max_ssa_allocation: HoprBalance::new_base(100),
///     max_spend_per_window: HoprBalance::new_base(1_000),
///     spend_window: Duration::from_secs(600),
///     ..Default::default()
/// };
///
/// assert_eq!(cfg.max_spend_per_window, HoprBalance::new_base(1_000));
/// assert_eq!(cfg.spend_window, Duration::from_secs(600));
/// ```
///
/// The window limit is opt-out rather than opt-in: it is armed by default, and only a zero
/// budget disables it. The defaults are 10 000 wxHOPR per hour.
///
/// ```
/// use std::time::Duration;
///
/// use hopr_api::types::primitive::prelude::HoprBalance;
/// use hopr_strategy::pix::strategy::PixStrategyConfig;
///
/// let armed = PixStrategyConfig::default();
/// assert_eq!(armed.max_spend_per_window, HoprBalance::new_base(10_000));
/// assert_eq!(armed.spend_window, Duration::from_secs(3600));
///
/// let unlimited = PixStrategyConfig {
///     max_spend_per_window: HoprBalance::zero(),
///     ..Default::default()
/// };
/// assert!(unlimited.max_spend_per_window.is_zero());
/// ```
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Validate, smart_default::SmartDefault)]
#[serde(deny_unknown_fields)]
pub struct PixStrategyConfig {
    /// wxHOPR paid per byte of SSA quota.
    #[default(default_price_per_byte())]
    #[serde_as(as = "DisplayFromStr")]
    #[serde(default = "default_price_per_byte")]
    pub price_per_byte: HoprBalance,
    /// Maximum wxHOPR the strategy will send to a single deposit address.
    ///
    /// A per-address ceiling only. It says nothing about how *many* addresses get funded — that
    /// is [`Self::max_spend_per_window`]'s job.
    #[default(default_max_ssa_allocation())]
    #[serde_as(as = "DisplayFromStr")]
    #[serde(default = "default_max_ssa_allocation")]
    pub max_ssa_allocation: HoprBalance,

    /// Maximum wxHOPR the strategy will commit to deposits within any [`Self::spend_window`].
    /// Default: 10 000 wxHOPR.  Zero disables the limit.
    ///
    /// The circuit breaker for a runaway or hostile event stream: distinct PIX ids to distinct
    /// addresses each pass the dedupe, the in-flight guard and [`Self::max_ssa_allocation`], so
    /// without an aggregate ceiling they are all funded until the node's wxHOPR is gone.
    ///
    /// Sized as a runaway detector rather than a throttle — the default is 100 deposits at the
    /// default `max_ssa_allocation` — so reaching it means something is wrong, not that the node
    /// is busy. A deposit that would cross it is refused with
    /// [`StrategyError::CriteriaNotSatisfied`] and the event is dropped; it is not re-tried when
    /// the window rolls forward.
    ///
    /// A deposit whose flush fails for an error that provably moved no funds — a malformed
    /// payload, the plain pool's affordability gate, or a drained Curvy pool — hands its amount
    /// back, so a streak of failures does not lock the node out until the window rolls. An
    /// ambiguous failure keeps it, because a transfer reported as failed may still have landed.
    /// See [`StrategyError::moved_no_funds`].
    ///
    /// The flip side is that those failures no longer use up the cap, so it no longer bounds how
    /// often they recur: a peer that keeps sending deposits which fail that way costs pool and SDK
    /// work on every attempt, however many arrive within one window.
    ///
    /// The ledger behind it is in memory, so a restart forgives the window. It bounds a burst,
    /// not lifetime spend; `plain::NonAnonymousDepositPoolConfig::min_safe_hopr_reserve`
    /// is the balance floor that survives restarts.
    #[default(default_max_spend_per_window())]
    #[serde_as(as = "DisplayFromStr")]
    #[serde(default = "default_max_spend_per_window")]
    pub max_spend_per_window: HoprBalance,

    /// Length of the rolling window for [`Self::max_spend_per_window`].  Default: 1 hour.
    ///
    /// Rolling rather than fixed: there is no reset instant for a burst to line up with.
    #[default(default_spend_window())]
    #[serde(with = "humantime_serde", default = "default_spend_window")]
    #[validate(custom(function = "validate_min_1sec"))]
    pub spend_window: Duration,
    /// If set, recovered private keys are persisted to redb at this path.
    ///
    /// Strongly recommended in production. A `PrivateKeyRecovered` event can arrive before
    /// its deposit has been confirmed on-chain, in which case the sweep is retried and then
    /// abandoned. Without a recovery store there is nothing to replay on the next start, and
    /// the recovered key — the only means of moving those funds — is lost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pix_recovery_db_path: Option<std::path::PathBuf>,
    /// The password the PIX secrets on disk are sealed under: the recovery store, and the Curvy
    /// pool's state file (its spender identity and scan secrets). Required when
    /// [`Self::pix_recovery_db_path`] is set, and always by the Curvy pool. The same password on
    /// every start: both files refuse any other.
    ///
    /// Never serialized back out, and printed redacted, so the configuration can be dumped and
    /// logged without exposing it. [`Self::pix_recovery_password_env`] is the alternative for a
    /// deployment that would rather not write it into the configuration file.
    #[serde(default, skip_serializing)]
    pub pix_recovery_password: Option<PixRecoveryPassword>,
    /// Name of an environment variable to read the password from when
    /// [`Self::pix_recovery_password`] is unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pix_recovery_password_env: Option<String>,
    /// How long to wait for additional deposit events before flushing the batch.
    /// Default: 500ms (debounced — resets on each new event).
    #[default(default_deposit_buffer_period())]
    #[serde(with = "humantime_serde", default = "default_deposit_buffer_period")]
    pub deposit_buffer_period: Duration,
    /// How long to wait for additional withdrawal events before flushing the batch.
    /// Default: 500ms (debounced — resets on each new event).
    #[default(default_withdrawal_buffer_period())]
    #[serde(with = "humantime_serde", default = "default_withdrawal_buffer_period")]
    pub withdrawal_buffer_period: Duration,
    /// How long a failed deposit is retried, counted from when it was buffered. Keep it within the
    /// Exit's `max_deposit_wait`, after which the Session is closed. Default: 3 min; zero disables it.
    #[default(default_deposit_requeue_window())]
    #[serde(with = "humantime_serde", default = "default_deposit_requeue_window")]
    pub deposit_requeue_window: Duration,
    /// When set, the strategy keeps the pool funded: see [`PixFundingPolicy`]. Default: unset,
    /// and the pool is funded only by whoever calls [`DepositPool::fund`] from outside.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[validate(nested)]
    pub funding: Option<PixFundingPolicy>,
    /// When set, a recovered sweep waits while gas is expensive: see [`SweepGasDeferral`].
    /// Default: unset, and every sweep is flushed as soon as its buffer period is over.
    ///
    /// Needs [`Self::pix_recovery_db_path`]: a held-back key lives only in memory, so a restart
    /// while the buffer waits would lose the only means of moving those funds.
    ///
    /// Startup replay is the exception: the replay of the recovery store at startup sweeps every
    /// persisted key immediately, whatever gas costs, so a restart never adds a wait to keys that
    /// have already waited — including the ones an earlier run failed to sweep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[validate(nested)]
    pub sweep_gas_deferral: Option<SweepGasDeferral>,
}

/// How long recovered sweeps may be held back while gas is expensive.
///
/// A PIX Exit sweeps recovered deposits into its Safe on its own schedule, so a sweep can wait
/// for cheaper gas — up to a point. It waits while the current gas price is **strictly above**
/// [`Self::max_gas_price_gwei`], but never while it is holding a batch worth paying any price for
/// ([`Self::max_batch`]) and never longer than [`Self::max_deferral`] for the oldest key. An
/// unknown gas price flushes: a strategy that cannot read the price must not stop sweeping.
///
/// The price is re-read every [`Self::recheck_period`] by a task of its own, so the event loop
/// never waits on the chain for it, and a reading at or below the threshold ends the wait at once
/// rather than at the next recheck. A read that does not answer within one recheck counts as
/// unknown, so a hung endpoint flushes rather than holding funds.
///
/// Shutdown always flushes everything. So does the startup replay of the recovery store: persisted
/// keys, including the ones an earlier run failed to sweep, go out at once whatever the price. The
/// deferral is for sweeps that arrive while the node runs, not for a restart's backlog.
///
/// ```yaml
/// sweep_gas_deferral:
///   max_gas_price_gwei: 30
///   max_deferral: 30m
///   max_batch: 10
///   recheck_period: 60s
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
#[validate(schema(function = "validate_sweep_gas_deferral"))]
pub struct SweepGasDeferral {
    /// Defer a sweep while the current gas price is above this many gwei. Required.
    ///
    /// The comparison is strict and in wei: a price of exactly
    /// `max_gas_price_gwei × 1_000_000_000` sweeps.
    #[validate(range(min = 1))]
    pub max_gas_price_gwei: u64,
    /// How long the oldest buffered key may wait before its sweep goes out whatever gas costs.
    /// Default: 30 min; at most 365 days.
    #[serde(with = "humantime_serde", default = "default_max_deferral")]
    #[validate(custom(function = "validate_deferral_duration"))]
    pub max_deferral: Duration,
    /// How many keys may be held back at once. Default: 10.
    ///
    /// This caps the deferral, not a transaction: a sweep sends one transaction per key, so the
    /// limit is how many sweeps are worth waiting for, and the key that reaches it is swept at
    /// whatever gas costs rather than held with the rest.
    #[serde(default = "default_max_batch")]
    #[validate(range(min = 1, max = 1000))]
    pub max_batch: usize,
    /// How often the gas price is re-read while a sweep waits. Default: 60 s; at most 365 days.
    #[serde(with = "humantime_serde", default = "default_deferral_recheck_period")]
    #[validate(custom(function = "validate_deferral_duration"))]
    pub recheck_period: Duration,
}

/// How the strategy keeps the deposit pool funded.
///
/// A pool never funds itself. With this policy the strategy does, by configuration: at the head and
/// at the tail of every deposit flush except the final one at shutdown, which funds nothing, it
/// reads [`DepositPool::available_balance`]
/// and, when that is below `min_available`, asks the pool to [`fund`](DepositPool::fund) `top_up`
/// from the Safe — and, with [`PixFundingPolicy::fund_at_startup`], also once when `run` starts.
/// The tail check usually pays the shield wait before the next deposit arrives; a deposit that comes in
/// mid-refill still waits on it. No flush starts a tail refill once shutdown has begun. The head check
/// covers a lazy start and a failed refill. A failed refill is also retried every minute until one succeeds.
/// Both run off the event loop, in the task that flushes, so a funding that takes
/// a shield and a commitment round never holds up PIX events; and one flush at a time, from its
/// funding decision through its batch and its refill, so that concurrent flushes cannot each top up and
/// each decides on the balance the one before it left. Without the policy, deposits fail once the pool is
/// empty until an operator funds it — with which error is the pool's own answer, wrapped in
/// [`StrategyError::Other`]: the plain pool its affordability refusal, the Curvy pool a typed
/// error that [`is_out_of_funding`](crate::pix::pools::curvy::is_out_of_funding) recognises as
/// exhaustion.
///
/// `min_available` must be below `top_up`, and is refused otherwise. A shield nets `top_up` less
/// the pool's own fee, and [`available_balance`](DepositPool::available_balance) is what a single
/// deposit can draw on, not everything the pool holds — for the Curvy pool, at most the two
/// largest notes. After k top-ups from empty it is `min(k, 2) × (top_up − fee)`. A threshold at or
/// above `top_up` can therefore never be cleared, and every flush and restart would shield another
/// `top_up` without bound.
///
/// Below `top_up`, one top-up clears the threshold only when `min_available ≤ top_up − fee`;
/// keeping `min_available` at or below half of `top_up` makes that hold for any fee under half of
/// `top_up`. That is a recommendation, not a rule: above it a cycle can take a second top-up, and
/// no more than two, for any fee under half of `top_up`. A privacy pool also counts a funding note
/// before it is spendable.
///
/// # Example
///
/// A policy in the strategy's configuration, validated with it. Left out of the configuration,
/// `fund_at_startup` is `false`: the policy is lazy, and a node that never sees a deposit never
/// debits its Safe.
///
/// ```
/// use hopr_api::types::primitive::prelude::HoprBalance;
/// use hopr_strategy::pix::strategy::{PixFundingPolicy, PixStrategyConfig};
/// use validator::Validate;
///
/// let policy: PixFundingPolicy = serde_json::from_str(r#"{"min_available":"50 wxHOPR","top_up":"100 wxHOPR"}"#)?;
/// assert!(!policy.fund_at_startup, "lazy unless asked otherwise");
///
/// let cfg = PixStrategyConfig {
///     funding: Some(policy.clone()),
///     ..Default::default()
/// };
/// cfg.validate()?;
///
/// // A floor one top-up can never clear is refused, with the configuration that holds it.
/// let unreachable = PixStrategyConfig {
///     funding: Some(PixFundingPolicy {
///         min_available: policy.top_up,
///         ..policy
///     }),
///     ..Default::default()
/// };
/// assert!(unreachable.validate().is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
#[validate(schema(function = "validate_funding_policy"))]
pub struct PixFundingPolicy {
    /// Fund when the pool can pay less than this. Zero would never fund; leave the policy out
    /// instead. Below `top_up`, so that the top-up can satisfy it.
    #[serde_as(as = "DisplayFromStr")]
    #[validate(custom(function = "crate::validation::validate_positive_balance"))]
    pub min_available: HoprBalance,
    /// How much to move from the Safe each time, gross of the pool's own fees.
    #[serde_as(as = "DisplayFromStr")]
    #[validate(custom(function = "crate::validation::validate_positive_balance"))]
    pub top_up: HoprBalance,
    /// Fund once when `run` starts, before the first deposit arrives, rather than only at the
    /// head of a deposit flush. Default: `false`.
    ///
    /// Eager funding hides the shield and commitment round behind the startup of the node, so the
    /// first deposit is not slowed by it; a node that never sees PIX still debits its Safe once per
    /// start. Lazy funding — the default — leaves the pool untouched until a deposit needs it, and
    /// then funds at that flush. Threshold and renewal behaviour are the same either way.
    #[serde(default)]
    pub fund_at_startup: bool,
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const PROCESSED_DEPOSITS_CAPACITY: u64 = 8192;
const PROCESSED_DEPOSITS_TTL: Duration = Duration::from_secs(24 * 3600);
const IN_FLIGHT_GUARD_CAPACITY: u64 = 1024;
const IN_FLIGHT_GUARD_TTL: Duration = Duration::from_secs(600);
/// Added to the longest a deposit waits in the strategy: covers time queued behind the funding gate.
const CANCELLED_SESSION_MARGIN: Duration = Duration::from_secs(24 * 3600);

/// Cancels a closed Session's deposits, which would otherwise hold the flush queue and pay an SSA the Exit retired.
///
/// Taken from the builder before it is consumed, and called when a Session closes for good:
///
/// ```
/// use hopr_api::types::{crypto_random::Randomizable, internal::prelude::HoprPseudonym};
/// use hopr_strategy::pix::strategy::{PixStrategy, PixStrategyConfig};
///
/// let builder = PixStrategy::new(PixStrategyConfig::default());
/// let cancel = builder.deposit_cancel();
/// // ...build the strategy from `builder`; later, once the Session is closed:
/// cancel.cancel_session(HoprPseudonym::random());
/// ```
#[derive(Clone)]
pub struct PixDepositCancel {
    /// When each was cancelled; kept for `ttl` so a late event or a buffered deposit still sees it.
    sessions: Arc<parking_lot::Mutex<HashMap<HoprPseudonym, std::time::Instant>>>,
    ttl: Duration,
    changed: Arc<tokio::sync::watch::Sender<()>>,
}

impl Default for PixDepositCancel {
    fn default() -> Self {
        Self::new(CANCELLED_SESSION_MARGIN)
    }
}

impl PixDepositCancel {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            sessions: Default::default(),
            ttl,
            changed: Arc::new(tokio::sync::watch::channel(()).0),
        }
    }

    /// Abandons `session`'s deposits, so never for a pseudonym that will be resumed.
    ///
    /// See [`PixDepositCancel`] for an example.
    pub fn cancel_session(&self, session: HoprPseudonym) {
        let now = std::time::Instant::now();
        {
            let mut sessions = self.sessions.lock();
            sessions.retain(|_, cancelled_at| now < *cancelled_at + self.ttl);
            sessions.insert(session, now);
        }
        self.changed.send_replace(());
        tracing::info!(%session, "pix deposits of the closed session cancelled");
    }

    pub(crate) fn is_session_cancelled(&self, session: &HoprPseudonym) -> bool {
        self.sessions
            .lock()
            .get(session)
            .is_some_and(|cancelled_at| cancelled_at.elapsed() < self.ttl)
    }

    fn is_cancelled(&self, id: &PixAddressId) -> bool {
        self.is_session_cancelled(&id.session_id())
    }

    /// Resolves once any one of `ids` is cancelled.
    async fn any_cancelled(&self, ids: &[PixAddressId]) {
        let mut changes = self.changed.subscribe();
        // The sender lives in `self`, so this never errors.
        let _ = changes.wait_for(|_| ids.iter().any(|id| self.is_cancelled(id))).await;
    }
}

/// Entries the spend ledger keeps before coalescing the oldest two.
///
/// The window cap already bounds the ledger for any sane configuration — entries stop being
/// added once it trips — but `price_per_byte` is free to be tiny, which would let a large cap
/// admit an unbounded number of minute deposits. Coalescing keeps that bounded without ever
/// under-counting.
const SPEND_LEDGER_CAPACITY: usize = 4096;

/// Retry period for a failed refill: nothing announces a Safe top-up, so the strategy polls.
const REFILL_RETRY_PERIOD: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Builder for a generic PIX strategy.
pub struct PixStrategy {
    cfg: PixStrategyConfig,
    deposit_cancel: PixDepositCancel,
    /// Where a configured [`SweepGasDeferral`] reads the price from.
    ///
    /// Taken by [`Self::with_sweep_gas_price_source`], or supplied by the bundled builders from
    /// the client they already have. `build_with_pool` cannot supply one — it never sees a client
    /// — so a deferral configured there needs an explicit source.
    sweep_gas_price: Option<Arc<dyn SweepGasPriceSource>>,
}

impl PixStrategy {
    pub fn new(cfg: PixStrategyConfig) -> Self {
        let longest_wait = cfg.deposit_buffer_period + cfg.deposit_requeue_window.min(cfg.spend_window);
        Self {
            deposit_cancel: PixDepositCancel::new(longest_wait + CANCELLED_SESSION_MARGIN),
            cfg,
            sweep_gas_price: None,
        }
    }

    /// Reads the gas price a [`SweepGasDeferral`] defers on from `source`.
    ///
    /// [`build_curvy`](Self::build_curvy) and
    /// [`build_non_anonymous_with_client`](Self::build_non_anonymous_with_client) supply one from
    /// their own client when a deferral is configured and none was given, so this is for a pool
    /// passed to [`build_with_pool`](Self::build_with_pool), or for a deployment that would rather
    /// read the price somewhere else.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    ///
    /// use hopr_strategy::pix::strategy::{PixStrategy, PixStrategyConfig, SweepGasPriceSource};
    ///
    /// struct Fixed(u128);
    ///
    /// #[async_trait::async_trait]
    /// impl SweepGasPriceSource for Fixed {
    ///     async fn gas_price_wei(&self) -> anyhow::Result<u128> {
    ///         Ok(self.0)
    ///     }
    /// }
    ///
    /// let _builder =
    ///     PixStrategy::new(PixStrategyConfig::default()).with_sweep_gas_price_source(Arc::new(Fixed(1_000_000_000)));
    /// ```
    pub fn with_sweep_gas_price_source(mut self, source: Arc<dyn SweepGasPriceSource>) -> Self {
        self.sweep_gas_price = Some(source);
        self
    }

    /// The handle that cancels a closed Session's deposits in the strategy this builder makes; see
    /// [`PixDepositCancel`] for an example.
    pub fn deposit_cancel(&self) -> PixDepositCancel {
        self.deposit_cancel.clone()
    }

    /// Build with the
    /// [`NonAnonymousDepositPool`](crate::pix::pools::plain::NonAnonymousDepositPool), settling
    /// to secp256k1 (`Address`) deposit addresses.
    ///
    /// `A` is the deposit-address type the node's PIX spec produces, and the `PoolKeypair:
    /// Keypair<Public = A>` bound makes naming it the whole compatibility check. Pass
    /// `<HoprPixSpec as PixSpec>::DepositAddress` and a build that paired this pool with the wrong
    /// `hopr-lib/pix-*` feature stops here, at the call site:
    ///
    /// ```text
    /// error[E0271]: type mismatch resolving `<EthDepositKey as Keypair>::Public == BjjPublicKey`
    /// ```
    ///
    /// The check has to live in the caller because it cannot live here: `PixDepositAddress` is a
    /// runtime enum over *every* scheme, so the strategy's narrowing to `K::Public` is a
    /// `TryFrom` that this crate can only fail at runtime — once per event, having deposited
    /// nothing. `A` is what converts that into a compile error. It appears only in the bound, so
    /// it must be named explicitly; that is deliberate, not an oversight.
    ///
    /// The sweep destination is `node.identity().safe_address`. All operations are fully visible
    /// on-chain — **not for production use.**
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    ///
    /// use hopr_api::{
    ///     ChainKeypair,
    ///     node::{ActionableEventSource, HasChainApi},
    ///     types::primitive::prelude::Address,
    /// };
    /// use hopr_strategy::pix::strategy::{PixStrategy, PixStrategyConfig};
    ///
    /// # fn main() -> anyhow::Result<()> {
    /// # fn build<N: HasChainApi + ActionableEventSource + Send + Sync + 'static>(node: Arc<N>, node_key: ChainKeypair)
    /// #     -> hopr_strategy::errors::Result<()> {
    /// // In `hoprd` this is `<HoprPixSpec as PixSpec>::DepositAddress`, not a literal `Address`.
    /// // `node_key` signs the sweep-gas top-ups, which cannot go through the node's Safe.
    /// let _strategy = PixStrategy::new(PixStrategyConfig::default())
    ///     .build_non_anonymous::<_, Address>(node, node_key, Default::default())?;
    /// # Ok(()) }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Pairing this pool with Baby JubJub deposit addresses does not compile:
    ///
    /// ```compile_fail
    /// use std::sync::Arc;
    ///
    /// use hopr_api::{
    ///     ChainKeypair,
    ///     node::{ActionableEventSource, HasChainApi},
    ///     types::crypto::prelude::BjjPublicKey,
    /// };
    /// use hopr_strategy::pix::strategy::{PixStrategy, PixStrategyConfig};
    ///
    /// fn build<N: HasChainApi + ActionableEventSource + Send + Sync + 'static>(node: Arc<N>, node_key: ChainKeypair) {
    ///     // `NonAnonymousDepositPool` settles to `Address`, so this pairing is rejected here
    ///     // rather than failing on every event at runtime.
    ///     let _ = PixStrategy::new(PixStrategyConfig::default())
    ///         .build_non_anonymous::<_, BjjPublicKey>(node, node_key, Default::default());
    /// }
    /// ```
    #[cfg(feature = "strategy-pix-test")]
    pub fn build_non_anonymous<N, A>(
        self,
        node: Arc<N>,
        node_key: hopr_api::ChainKeypair,
        pool_cfg: crate::pix::pools::plain::PoolConfig,
    ) -> Result<Box<dyn StrategyTrait + Send>>
    where
        N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
        A: crate::pix::DepositAddressOf<crate::pix::pools::plain::PoolKeypair>,
    {
        // Each builder validates the config it owns: the pool's here, the strategy's inside
        // `build_with_pool`. Checked before anything is constructed, so a build that is going to
        // fail does not first open a recovery store on disk.
        StrategyError::validate_config(&pool_cfg)?;

        let client = hopr_chain_connector::create_blokli_client(hopr_chain_connector::HoprBlokliClientConfig::new(
            pool_cfg.blokli_url.clone(),
        ));
        self.build_non_anonymous_with_client::<N, A, _>(node, node_key, pool_cfg, client)
    }

    /// [`build_non_anonymous`](Self::build_non_anonymous) against an already-built blokli client.
    ///
    /// The pool builds EOA-signing connectors of its own for the gas top-up and the sweep, and
    /// those connect to [`PoolConfig::blokli_url`](crate::pix::pools::plain::PoolConfig). An
    /// in-process test chain has no URL, so this hands the client over directly. Everything after
    /// that point is the code the real builder runs, which is why
    /// [`build_non_anonymous`](Self::build_non_anonymous) delegates here rather than duplicating
    /// it. Also useful to a consumer that already holds a client and would rather not have a
    /// second one opened on its behalf.
    ///
    /// `node_key` must be the node's own chain key — the same requirement as
    /// [`build_non_anonymous`](Self::build_non_anonymous), and rejected here rather than at the
    /// first sweep.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    ///
    /// use hopr_api::{
    ///     ChainKeypair,
    ///     node::{ActionableEventSource, HasChainApi},
    ///     types::primitive::prelude::Address,
    /// };
    /// use hopr_chain_connector::blokli_client::{BlokliQueryClient, BlokliSubscriptionClient, BlokliTransactionClient};
    /// use hopr_strategy::pix::strategy::{PixStrategy, PixStrategyConfig};
    ///
    /// fn build<N, C>(node: Arc<N>, node_key: ChainKeypair, client: C) -> anyhow::Result<()>
    /// where
    ///     N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
    ///     C: BlokliSubscriptionClient + BlokliQueryClient + BlokliTransactionClient + Clone + Send + Sync + 'static,
    /// {
    ///     // The client stands in for the one `build_non_anonymous` would open from
    ///     // `PoolConfig::blokli_url`; everything after this point is identical.
    ///     let _strategy = PixStrategy::new(PixStrategyConfig::default())
    ///         .build_non_anonymous_with_client::<_, Address, _>(node, node_key, Default::default(), client)?;
    ///     Ok(())
    /// }
    /// ```
    #[cfg(feature = "strategy-pix-test")]
    pub fn build_non_anonymous_with_client<N, A, C>(
        self,
        node: Arc<N>,
        node_key: hopr_api::ChainKeypair,
        pool_cfg: crate::pix::pools::plain::PoolConfig,
        client: C,
    ) -> Result<Box<dyn StrategyTrait + Send>>
    where
        N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
        A: crate::pix::DepositAddressOf<crate::pix::pools::plain::PoolKeypair>,
        C: hopr_chain_connector::blokli_client::BlokliSubscriptionClient
            + hopr_chain_connector::blokli_client::BlokliQueryClient
            + hopr_chain_connector::blokli_client::BlokliTransactionClient
            + Clone
            + Send
            + Sync
            + 'static,
    {
        StrategyError::validate_config(&pool_cfg)?;

        // The pool signs sweep-gas top-ups with `node_key` directly, and its reserve gate reads
        // that key's own balance. A key that is not the node's would therefore spend and gate an
        // account unrelated to the one `node.chain_api()` settles deposits from — a wiring mistake
        // worth catching at build time rather than at the first recovered deposit.
        let key_address = node_key.public().to_address();
        let node_address = node.identity().node_address;
        if key_address != node_address {
            return Err(StrategyError::InvalidConfiguration(format!(
                "the given node key belongs to {key_address}, but the node's on-chain identity is {node_address}"
            )));
        }

        // Built before the client moves into the pool: it is the client the pool settles
        // through, so the price and the transaction it prices come from the same endpoint.
        let mut builder = self;
        if builder.cfg.sweep_gas_deferral.is_some() && builder.sweep_gas_price.is_none() {
            builder.sweep_gas_price = Some(Arc::new(BlokliSweepGasPrice::new(Arc::new(client.clone()))));
        }

        // `Arc` rather than the bare pool: `build_with_pool` needs a cloneable `D`, and
        // `DepositPool` is auto-implemented for `Arc<D>`.
        let pool = Arc::new(crate::pix::pools::plain::NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            node_key,
            pool_cfg,
            client,
        ));
        let safe_address = node.identity().safe_address;

        // The key is named rather than inferred: it is the choice this builder exists to make.
        let strategy =
            builder.build_with_pool::<_, _, crate::pix::pools::plain::PoolKeypair>(pool, node.clone(), safe_address)?;
        Ok(wrap_boxed(strategy, node))
    }

    /// Build with the [`CurvyDepositPool`](crate::pix::pools::curvy::CurvyDepositPool), settling to
    /// Baby JubJub (`BjjPublicKey`) deposit addresses.
    ///
    /// `A` is the deposit-address type the node's PIX spec produces; see
    /// `build_non_anonymous` for why naming it is the compatibility
    /// check and why it cannot be checked inside this crate. Pass
    /// `<HoprPixSpec as PixSpec>::DepositAddress`; `hopr-lib/pix-bjj` is the default, so a consumer
    /// enabling only this feature already agrees.
    ///
    /// Unlike `build_non_anonymous`, no chain key is taken: under the default `shielding: direct`
    /// the pool spends the float by having the node's Safe ERC-777-`send` it to the Curvy shield
    /// router, and that transaction goes through the node's own chain API, which signs it.
    /// That chain API must implement `ChainWriteAccountOperations::submission_failure` (the connector
    /// does; a wrapper must forward it): the trait's default classifies every failure as unknown,
    /// which would hold the float through the whole settle grace for a transaction that was never
    /// sent.
    ///
    /// The pool needs one more thing the config cannot carry: a Blokli endpoint that exposes the
    /// Curvy deployment (`pool_cfg.blokli_url`). Under `submission: operator`, or with
    /// `withdrawal_submission: operator`, it additionally needs the Curvy operator key, read from
    /// the environment variable named by `pool_cfg.operator_key_env` and checked here, so a build
    /// that would fail at the first deposit fails at startup instead. A node that relays both
    /// needs no such key. See [`crate::pix::pools::curvy`] for the rest of the runtime
    /// requirements.
    ///
    /// # Examples
    ///
    /// Pairing this pool with secp256k1 deposit addresses does not compile:
    ///
    /// ```compile_fail
    /// use std::sync::Arc;
    ///
    /// use hopr_api::{
    ///     node::{ActionableEventSource, HasChainApi},
    ///     types::primitive::prelude::Address,
    /// };
    /// use hopr_strategy::pix::strategy::{PixStrategy, PixStrategyConfig};
    ///
    /// fn build<N: HasChainApi + ActionableEventSource + Send + Sync + 'static>(node: Arc<N>) {
    ///     // `CurvyDepositPool` settles to `BjjPublicKey`, so this pairing is rejected here
    ///     // rather than failing on every event at runtime.
    ///     let _ = PixStrategy::new(PixStrategyConfig::default())
    ///         .build_curvy::<_, Address>(node, Default::default());
    /// }
    /// ```
    #[cfg(feature = "strategy-pix-curvy")]
    pub fn build_curvy<N, A>(
        self,
        node: Arc<N>,
        pool_cfg: crate::pix::pools::curvy::PoolConfig,
    ) -> Result<Box<dyn StrategyTrait + Send>>
    where
        N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
        A: crate::pix::DepositAddressOf<crate::pix::pools::curvy::PoolKeypair>,
    {
        // Unlike `build_non_anonymous`, validation is *not* done here: `CurvyDepositPool::new`
        // applies the `HOPRD_CURVY_*` environment overrides first and validates the result. A
        // config file that omits `relayer_url` because the deployment overrides `submission` to
        // `operator` is legal, and validating the file as written would reject it.

        // `Arc` for the same reason as in `build_non_anonymous`; the pool itself is deliberately
        // not `Clone`, since dropping a clone would abort the discovery task the other one uses.
        // Pairs with the leftover `initial_funding` warnings in `CurvyDepositPool::new`: a
        // deployment that relied on the old default funds nothing now and fails every deposit.
        self.warn_if_curvy_unfunded();
        let state_password = self
            .cfg
            .pix_recovery_password("the Curvy pool's state file is sealed under it")?;
        let pool = Arc::new(
            crate::pix::pools::curvy::CurvyDepositPool::new(Arc::clone(&node), pool_cfg, &state_password)?
                .with_deposit_cancel(self.deposit_cancel.clone()),
        );
        let safe_address = node.identity().safe_address;

        let mut builder = self;
        if builder.cfg.sweep_gas_deferral.is_some() && builder.sweep_gas_price.is_none() {
            // The pool's own client, so the price is read over the same endpoint and DNS override
            // as everything else the pool does.
            builder.sweep_gas_price = Some(pool.sweep_gas_price_source());
        }
        let strategy =
            builder.build_with_pool::<_, _, crate::pix::pools::curvy::PoolKeypair>(pool, node.clone(), safe_address)?;
        Ok(wrap_boxed(strategy, node))
    }

    /// Warns when a Curvy pool is built with no `funding` policy: the previous automatic initial
    /// funding no longer exists, so a deployment that relied on it fails every deposit.
    #[cfg(feature = "strategy-pix-curvy")]
    fn warn_if_curvy_unfunded(&self) {
        if self.cfg.funding.is_none() {
            tracing::warn!(
                "the Curvy pool has no `funding` policy: the previous automatic initial funding no longer exists, and \
                 deposits fail with `NoFunding` until the pool is funded through a `funding` policy or the node API"
            );
        }
    }

    /// Build with a Curvy pool the consumer constructed itself, settling to Baby JubJub
    /// (`BjjPublicKey`) deposit addresses.
    ///
    /// The bundled [`CurvyDepositPool`](crate::pix::pools::curvy::CurvyDepositPool) goes through
    /// `build_curvy`, which also constructs it. This is the entry point for a pool supplied from
    /// outside the crate — upstream `hopr-strategy` has its Curvy pool provided by the chain
    /// connector, and `hoprd` reaches it by this name — so the address-scheme check in `A` is the
    /// same one `build_curvy` applies, just without the construction. It is
    /// [`build_with_pool`](Self::build_with_pool) with the keypair fixed.
    ///
    /// Give `pool` [`Self::deposit_cancel`] via `CurvyDepositPool::with_deposit_cancel`, or a closed Session's call
    /// runs to its end.
    #[cfg(feature = "strategy-pix-curvy")]
    pub fn build_curvy_with_pool<D, N, A>(self, pool: D, node: Arc<N>) -> Result<Box<dyn StrategyTrait + Send>>
    where
        D: DepositPool<crate::pix::pools::curvy::PoolKeypair> + Clone + Send + Sync + 'static,
        D::Error: Into<StrategyError>,
        N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
        A: crate::pix::DepositAddressOf<crate::pix::pools::curvy::PoolKeypair>,
    {
        self.warn_if_curvy_unfunded();
        let safe_address = node.identity().safe_address;

        let strategy =
            self.build_with_pool::<_, _, crate::pix::pools::curvy::PoolKeypair>(pool, node.clone(), safe_address)?;
        Ok(wrap_boxed(strategy, node))
    }

    /// Build with an arbitrary [`DepositPool`] implementation.
    ///
    /// A `funding` policy in the configuration is applied through the pool's
    /// [`fund`](DepositPool::fund). A pool whose [`accepts_funding`](DepositPool::accepts_funding)
    /// is `false` — one whose funding is the Safe itself, like the plain pool — would refuse it on
    /// every flush, so it is refused here, up front, with [`StrategyError::InvalidConfiguration`].
    ///
    /// `D` must be [`Clone`] so the startup recovery replay can run in its own task. A pool
    /// that is not cloneable is used by wrapping it in an [`Arc`], which [`DepositPool`]
    /// implements for.
    pub fn build_with_pool<D, N, K>(
        self,
        pool: D,
        node: Arc<N>,
        safe_address: Address,
    ) -> Result<Box<dyn StrategyTrait + Send>>
    where
        D: DepositPool<K> + Clone + Send + Sync + 'static,
        K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
        K::Public: Into<PixDepositAddress>
            + TryFrom<PixDepositAddress>
            + Eq
            + std::hash::Hash
            + Clone
            + std::fmt::Debug
            + Send
            + Sync
            + 'static,
        D::Error: Into<StrategyError>,
        N: ActionableEventSource + Send + Sync + 'static,
    {
        // Every other strategy validates in its builder; this one derived `Validate` without ever
        // calling it, so `spend_window`'s constraint would have been decorative.
        StrategyError::validate_config(&self.cfg)?;

        if self.cfg.funding.is_some() && !pool.accepts_funding() {
            return Err(StrategyError::InvalidConfiguration(
                "the deposit pool does not take funding (`accepts_funding` is false): drop the `funding` stanza, or \
                 fund it another way (the plain pool's funding is the Safe itself)"
                    .to_owned(),
            ));
        }

        // A held-back key lives in the buffer, which is memory only. Without the store a restart
        // while a sweep waits would drop the one thing that can move those funds.
        if self.cfg.sweep_gas_deferral.is_some() && self.cfg.pix_recovery_db_path.is_none() {
            return Err(StrategyError::InvalidConfiguration(
                "`sweep_gas_deferral` needs `pix_recovery_db_path`: a deferred key is held in memory until gas falls, \
                 and only the recovery store brings it back after a restart"
                    .to_owned(),
            ));
        }
        // The bundled builders wire one up from their own client; a pool handed in here carries no
        // client for the strategy to read the price through.
        if self.cfg.sweep_gas_deferral.is_some() && self.sweep_gas_price.is_none() {
            return Err(StrategyError::InvalidConfiguration(
                "`sweep_gas_deferral` needs a gas price source: build through `build_curvy` or \
                 `build_non_anonymous_with_client`, which supply one from their client, or pass one with \
                 `with_sweep_gas_price_source`"
                    .to_owned(),
            ));
        }

        let recovery_store = open_recovery_store(&self.cfg)?;

        Ok(Box::new(PixStrategyInner {
            pool,
            node,
            cfg: self.cfg,
            safe_address,
            recovery_store,
            processed_deposits: Cache::builder()
                .max_capacity(PROCESSED_DEPOSITS_CAPACITY)
                .time_to_live(PROCESSED_DEPOSITS_TTL)
                .build(),
            in_flight_sweeps: Cache::builder()
                .max_capacity(IN_FLIGHT_GUARD_CAPACITY)
                .time_to_live(IN_FLIGHT_GUARD_TTL)
                .build(),
            in_flight_destinations: Cache::builder()
                .max_capacity(IN_FLIGHT_GUARD_CAPACITY)
                .time_to_live(IN_FLIGHT_GUARD_TTL)
                .build(),
            deposit_buffer: Vec::new(),
            withdrawal_buffer: Vec::new(),
            withdrawal_buffer_since: None,
            withdrawal_deferred: false,
            sweep_gas_price: self.sweep_gas_price,
            spend_ledger: Arc::new(parking_lot::Mutex::new(SpendLedger::default())),
            detach_flushes: false,
            funding_gate: Arc::new(futures::lock::Mutex::new(())),
            funding_stop: tokio::sync::watch::channel(false).0,
            refill_owed: Arc::new(AtomicBool::new(false)),
            deposit_cancel: self.deposit_cancel,
        }))
    }
}

/// A password held in [`PixStrategyConfig`]: deserialized from the plain string, never serialized,
/// and shown redacted by `Debug` so a logged or dumped configuration does not leak it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct PixRecoveryPassword(String);

impl Debug for PixRecoveryPassword {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl From<String> for PixRecoveryPassword {
    fn from(password: String) -> Self {
        Self(password)
    }
}

impl PixStrategyConfig {
    /// The password the PIX secrets on disk are sealed under: [`Self::pix_recovery_password`], or
    /// failing that the environment variable [`Self::pix_recovery_password_env`] names. `purpose`
    /// says which store asked, for the error when neither is set. An empty password is refused
    /// wherever it came from: a key derived from it would seal nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use hopr_strategy::pix::strategy::PixStrategyConfig;
    ///
    /// let cfg = PixStrategyConfig {
    ///     pix_recovery_password: Some("correct horse battery staple".to_owned().into()),
    ///     ..Default::default()
    /// };
    /// assert_eq!(
    ///     cfg.pix_recovery_password("the recovery store is sealed under it")
    ///         .unwrap(),
    ///     "correct horse battery staple"
    /// );
    ///
    /// // Neither the password nor a variable to read it from: a configuration error naming both.
    /// let error = PixStrategyConfig::default()
    ///     .pix_recovery_password("the recovery store is sealed under it")
    ///     .unwrap_err();
    /// assert!(error.to_string().contains("pix_recovery_password_env"));
    /// ```
    pub fn pix_recovery_password(&self, purpose: &str) -> Result<String> {
        self.pix_recovery_password_with(purpose, |name| std::env::var(name).ok())
    }

    /// [`Self::pix_recovery_password`] with the environment behind `lookup`, so it is testable
    /// without mutating the process environment.
    fn pix_recovery_password_with(&self, purpose: &str, lookup: impl Fn(&str) -> Option<String>) -> Result<String> {
        let (password, source) = match (&self.pix_recovery_password, &self.pix_recovery_password_env) {
            (Some(PixRecoveryPassword(password)), _) => (password.clone(), "pix_recovery_password".to_owned()),
            (None, Some(env)) => {
                let password = lookup(env).ok_or_else(|| {
                    StrategyError::InvalidConfiguration(format!("environment variable {env} must be set: {purpose}"))
                })?;
                (password, format!("environment variable {env}"))
            }
            (None, None) => {
                return Err(StrategyError::InvalidConfiguration(format!(
                    "pix_recovery_password or pix_recovery_password_env must be set: {purpose}"
                )));
            }
        };
        if password.is_empty() {
            return Err(StrategyError::InvalidConfiguration(format!(
                "{source} must not be empty: {purpose}"
            )));
        }
        Ok(password)
    }
}

fn open_recovery_store(cfg: &PixStrategyConfig) -> Result<Option<PixRecoveryStore>> {
    match &cfg.pix_recovery_db_path {
        Some(path) => {
            let password = cfg.pix_recovery_password("PIX recovery persistence is enabled")?;
            PixRecoveryStore::open(path, &password)
                .map(Some)
                .map_err(StrategyError::other)
        }
        // A password alone is not a mistake: the Curvy pool's state file is sealed under it too.
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Inner strategy
// ---------------------------------------------------------------------------

/// One buffered deposit, which is exactly
/// [`DepositPool::deposit_funds_to_multiple`]'s slice element plus the ledger entry that reserves
/// its amount against the rolling spend window.
///
/// Named so that the buffer and the batch argument cannot drift apart: a flush passes the buffer
/// to the pool directly, with no projection in between for a field to go missing from.
///
/// The ledger entry is carried alongside so a provably fund-free failure can refund it.
type BufferedDeposit<D, K> = (
    PixAddressId,
    <K as Keypair>::Public,
    HoprBalance,
    <D as DepositPool<K>>::PoolDepositData,
    SpendEntry,
);

/// A deposit whose flush failed, and whether every attempt at it provably moved no funds.
type FailedDeposit<D, K> = (BufferedDeposit<D, K>, bool);

/// One reservation against [`PixStrategyConfig::max_spend_per_window`].
///
/// `at` is when it was committed (and expires), `amount` is what it reserved, and
/// `seqs` is the inclusive range of reservations folded into this entry. A refund names a single
/// `seq` and is applied only when some live entry's range contains it, so it can never touch
/// another deposit's amount.
#[derive(Clone, Copy, Debug)]
struct SpendEntry {
    at: std::time::Instant,
    amount: HoprBalance,
    /// Inclusive range of the reservations this entry accounts for; a single one until folded.
    seqs: (u64, u64),
}

impl SpendEntry {
    fn contains(&self, seq: u64) -> bool {
        (self.seqs.0..=self.seqs.1).contains(&seq)
    }
}

/// The rolling ledger behind [`PixStrategyConfig::max_spend_per_window`].
///
/// Oldest first; entries expire by age and coalesce once there are more than
/// [`SPEND_LEDGER_CAPACITY`] of them.
#[derive(Debug, Default)]
struct SpendLedger {
    entries: std::collections::VecDeque<SpendEntry>,
    /// Source of [`SpendEntry::seq`]. Only ever incremented while creating entries.
    seq: u64,
    /// Reservations already refunded.
    ///
    /// A folded entry answers for several reservations, so a count on the entry cannot tell a
    /// repeated refund of one from a refund of a different one. This set can, which keeps a
    /// second release from subtracting the same amount twice. Pruned whenever entries expire.
    refunded: std::collections::HashSet<u64>,
}

impl SpendLedger {
    /// Drops entries that have aged out of `window` and returns what is still committed.
    fn spent(&mut self, window: Duration, now: std::time::Instant) -> HoprBalance {
        while let Some(entry) = self.entries.front() {
            if now.duration_since(entry.at) < window {
                break;
            }
            self.entries.pop_front();
        }

        // Entries are appended in `seq` order, so the live reservations are one contiguous range:
        // anything below its start has expired. Pruning by that bound is linear; testing each
        // refunded seq against every entry would be quadratic while holding the lock.
        if !self.refunded.is_empty() {
            match self.entries.front() {
                Some(oldest) => self.refunded.retain(|seq| *seq >= oldest.seqs.0),
                None => self.refunded.clear(),
            }
        }

        self.entries
            .iter()
            .fold(HoprBalance::zero(), |total, entry| total + entry.amount)
    }

    /// Records `amount` against the window and returns the reservation.
    ///
    /// Committed before settlement, because a transfer reported as failed may still have landed;
    /// a confirmed-only ledger could under-count real spend. The reservation is therefore
    /// released only on a provably fund-free failure — see [`Self::release`].
    fn commit(&mut self, amount: HoprBalance, now: std::time::Instant) -> SpendEntry {
        let entry = SpendEntry {
            at: now,
            amount,
            seqs: (self.seq, self.seq),
        };
        self.seq = self.seq.wrapping_add(1);
        self.entries.push_back(entry);

        // Fold the oldest entry into its successor. The merged amount then expires with the
        // *newer* timestamp, so it is counted for longer than it strictly should be — the
        // conservative direction for a cap.
        //
        // A folded entry's `seq` is absorbed by its successor, which then answers refunds for
        // every reservation it covers. See [`Self::release`].
        if self.entries.len() > SPEND_LEDGER_CAPACITY
            && let Some(oldest) = self.entries.pop_front()
            && let Some(next) = self.entries.front_mut()
        {
            next.amount += oldest.amount;
            next.seqs = (oldest.seqs.0.min(next.seqs.0), oldest.seqs.1.max(next.seqs.1));
        }
        entry
    }

    /// Hands `entry`'s reserved amount back to the window.
    ///
    /// Only sound for a provably fund-free failure. Subtraction rather than zeroing: an entry may
    /// hold older reservations folded into it, and zeroing would refund those too.
    ///
    /// The refund is applied only when a live entry's `seq` range contains this reservation. An
    /// expired entry, or one whose range was folded away, is left alone — and crucially, an
    /// expired reservation can no longer be matched to an unrelated live entry, so a slow deposit
    /// failing after the window rolled does not refund someone else's spend.
    fn release(&mut self, entry: SpendEntry) {
        if !self.refunded.insert(entry.seqs.0) {
            return; // already refunded once
        }
        if let Some(stored) = self.entries.iter_mut().find(|stored| stored.contains(entry.seqs.0)) {
            stored.amount -= entry.amount;
        }
    }
}

/// The generic PIX strategy runner.
struct PixStrategyInner<D, N, K>
where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
{
    pool: D,
    node: Arc<N>,
    cfg: PixStrategyConfig,
    safe_address: Address,
    recovery_store: Option<PixRecoveryStore>,
    processed_deposits: Cache<PixAddressId, ()>,
    in_flight_sweeps: Cache<PixAddressId, ()>,
    in_flight_destinations: Cache<K::Public, ()>,
    /// Debounced deposit buffer. See [`BufferedDeposit`].
    deposit_buffer: Vec<BufferedDeposit<D, K>>,
    /// Debounced withdrawal buffer.
    withdrawal_buffer: Vec<(PixAddressId, PixDepositSecret)>,
    /// When the oldest currently-buffered withdrawal entered [`Self::withdrawal_buffer`].
    ///
    /// The buffer is always drained whole, so the first entry is the oldest and the buffer's own
    /// age is its age. `None` while the buffer is empty. Measured on the tokio clock, which is what
    /// the loop's deadlines and a paused test use.
    withdrawal_buffer_since: Option<tokio::time::Instant>,
    /// Whether the buffered sweep is currently held back for cheap gas.
    ///
    /// Set by [`Self::hold_sweep`] and cleared by the flush that drains the buffer. It tells the
    /// loop whether an arriving key may re-arm the deadline at all: while the buffer is deferred
    /// the deadline belongs to the deferral, and only a batch worth sweeping at any price brings
    /// it forward.
    withdrawal_deferred: bool,
    /// Where a configured [`SweepGasDeferral`] reads the price from; `None` when it is off.
    ///
    /// The loop polls it off the event path — a gas read must never be awaited on the loop, whose
    /// `DepositDataRequest` arm has three seconds — and decides on the last published value.
    sweep_gas_price: Option<Arc<dyn SweepGasPriceSource>>,
    /// Rolling record of deposits committed within [`PixStrategyConfig::spend_window`], oldest
    /// first. `Arc<Mutex<_>>` because a detached flush learns the outcome in a spawned task and
    /// has to refund the same ledger the event loop reads.
    spend_ledger: Arc<parking_lot::Mutex<SpendLedger>>,
    /// Whether a zero buffer period flushes on a task instead of awaiting inline.
    ///
    /// Set by [`StrategyTrait::run`] and false otherwise, because it is a statement about who is
    /// driving this instance rather than about how it is configured. Under `run` there is an event
    /// loop to keep responsive and awaiting a flush inside a handler stalls it exactly as awaiting
    /// one in the loop does — a zero period must not be a way back into the bug
    /// [`Self::detach_flush_withdrawals`] exists to fix. Driven directly, as the tests do, there is
    /// no loop to protect and "no debounce" is most useful meaning the work is done when
    /// [`Self::on_pix_event`] returns.
    detach_flushes: bool,
    /// Held across one application of the funding policy — the balance read and the funding it
    /// decides on — so that concurrent flush tasks fund once between them, not once each; and by a
    /// flush, on through the batch it funded for and its refill, so that the next flush's balance
    /// read already sees this batch's spend and refill and does not skip a top-up the next batch needs.
    funding_gate: Arc<futures::lock::Mutex<()>>,
    /// Set to `true` when `run` is ending. It decides only whether a startup or retry funding or a flush's
    /// tail refill may *start*: one that has not started by then does not. A funding that holds the gate
    /// always runs to the end and is journalled by the pool, whether or not `run` is still
    /// running — a Safe transaction cannot be un-sent, and dropping its future would only lose the
    /// record of it. The fundings at a flush's head do not obey it: their batches depend on them. The
    /// final flush at shutdown funds nothing.
    /// Dropping the strategy reads as the same.
    funding_stop: tokio::sync::watch::Sender<bool>,
    /// Set by a failed refill, cleared by a funded one or a pool above the floor; `run` retries while set.
    refill_owed: Arc<AtomicBool>,
    deposit_cancel: PixDepositCancel,
}

#[cfg(test)]
impl<D, N, K> PixStrategyInner<D, N, K>
where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
{
    fn new(
        pool: D,
        node: Arc<N>,
        cfg: PixStrategyConfig,
        safe_address: Address,
        recovery_store: Option<PixRecoveryStore>,
    ) -> Self {
        Self {
            pool,
            node,
            cfg,
            safe_address,
            recovery_store,
            processed_deposits: Cache::builder()
                .max_capacity(PROCESSED_DEPOSITS_CAPACITY)
                .time_to_live(PROCESSED_DEPOSITS_TTL)
                .build(),
            in_flight_sweeps: Cache::builder()
                .max_capacity(IN_FLIGHT_GUARD_CAPACITY)
                .time_to_live(IN_FLIGHT_GUARD_TTL)
                .build(),
            in_flight_destinations: Cache::builder()
                .max_capacity(IN_FLIGHT_GUARD_CAPACITY)
                .time_to_live(IN_FLIGHT_GUARD_TTL)
                .build(),
            deposit_buffer: Vec::new(),
            withdrawal_buffer: Vec::new(),
            withdrawal_buffer_since: None,
            withdrawal_deferred: false,
            sweep_gas_price: None,
            spend_ledger: Arc::new(parking_lot::Mutex::new(SpendLedger::default())),
            detach_flushes: false,
            funding_gate: Arc::new(futures::lock::Mutex::new(())),
            funding_stop: tokio::sync::watch::channel(false).0,
            refill_owed: Arc::new(AtomicBool::new(false)),
            deposit_cancel: PixDepositCancel::default(),
        }
    }
}

impl<D, N, K> PixStrategyInner<D, N, K>
where
    // `Clone + Send + 'static` on top of what the rest of this block needs, because
    // the `DepositDataRequest` arm hands the pool to a spawned task. The
    // `StrategyTrait` impl below already required exactly this, so no caller
    // gains a bound.
    D: DepositPool<K> + Clone + Send + Sync + 'static,
    N: ActionableEventSource + Send + Sync + 'static,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    D::Error: Into<StrategyError>,
{
    /// What deposits committed in the current window add up to, refunds and expiries included.
    fn spent_in_window(&mut self) -> HoprBalance {
        self.spend_ledger
            .lock()
            .spent(self.cfg.spend_window, std::time::Instant::now())
    }

    /// Records `amount` against the window and returns the reservation. See [`SpendLedger::commit`].
    fn commit_spend(&mut self, amount: HoprBalance) -> SpendEntry {
        self.spend_ledger.lock().commit(amount, std::time::Instant::now())
    }

    /// Validate and buffer a PIX event for batched execution.
    ///
    /// [`NewDepositAddress`] and [`PrivateKeyRecovered`] events are pushed into
    /// debounced buffers and flushed later by [`flush_deposits`] / [`flush_withdrawals`].
    /// [`DepositAddressReceived`] and [`DepositDataRequest`] are handled immediately, each in a
    /// task of its own.
    async fn on_pix_event(&mut self, event: PixEvent) -> Result<()> {
        #[cfg(all(feature = "telemetry", not(test)))]
        let pool_id = self.pool.pool_id();

        match event {
            PixEvent::NewDepositAddress(new_deposit_address) => {
                tracing::info!(?new_deposit_address, "new deposit address");

                if self.processed_deposits.contains_key(&new_deposit_address.id) {
                    tracing::warn!(id = ?new_deposit_address.id, "duplicate NewDepositAddress event, skipping");
                    return Ok(());
                }
                if self.deposit_cancel.is_cancelled(&new_deposit_address.id) {
                    tracing::info!(id = ?new_deposit_address.id, "NewDepositAddress of a closed session, skipping");
                    return Ok(());
                }

                let target_deposit = self.cfg.price_per_byte * new_deposit_address.quota;
                if target_deposit > self.cfg.max_ssa_allocation {
                    tracing::warn!(
                        %target_deposit,
                        max_deposit = %self.cfg.max_ssa_allocation,
                        "target deposit too high"
                    );
                    #[cfg(all(feature = "telemetry", not(test)))]
                    METRIC_PIX_DEPOSITS_REJECTED.increment(&[&pool_label(pool_id)]);
                    return Err(StrategyError::CriteriaNotSatisfied);
                }

                // Checked here, next to the per-address ceiling, but committed only once the
                // event has cleared every other gate below — a deposit rejected for some other
                // reason spends nothing and must not consume the window.
                if !self.cfg.max_spend_per_window.is_zero() {
                    let spent = self.spent_in_window();
                    if spent + target_deposit > self.cfg.max_spend_per_window {
                        tracing::warn!(
                            %target_deposit,
                            %spent,
                            budget = %self.cfg.max_spend_per_window,
                            window = ?self.cfg.spend_window,
                            "deposit refused: it would cross the rolling spend limit"
                        );
                        #[cfg(all(feature = "telemetry", not(test)))]
                        METRIC_PIX_DEPOSITS_OVER_BUDGET.increment(&[&pool_label(pool_id)]);
                        return Err(StrategyError::CriteriaNotSatisfied);
                    }
                }

                // The single narrowing from the wire form to the one this pool settles. It cannot
                // fail once the node's PIX spec and the pool agree on a scheme, which is what the
                // `A` witness on the builder makes a compile error — but the event type is a sum
                // over every scheme, so the conversion still has to be written.
                //
                // Logged with the same detail as the Exit-side narrowing below: a mismatch here
                // fires on every event and deposits nothing, and `run` only reports the returned
                // error, so a bare `InvalidInput` would leave an operator with no way to tell a
                // curve mismatch from any other rejected event.
                let address_type = new_deposit_address.address.address_type();
                let dest_addr: K::Public = new_deposit_address.address.try_into().map_err(|_| {
                    tracing::error!(
                        pix_id = ?new_deposit_address.id,
                        ?address_type,
                        "deposit address is not the form this pool settles - the node's PIX spec and the selected \
                         deposit pool disagree on the address scheme; pair `strategy-pix-*` with the matching \
                         `hopr-lib/pix-*` feature"
                    );
                    StrategyError::GeneralError(GeneralError::InvalidInput)
                })?;
                if self.in_flight_destinations.contains_key(&dest_addr) {
                    tracing::warn!(?dest_addr, "withdrawal already in flight to this destination, skipping");
                    return Ok(());
                }

                // The payload now carries its own allocation id, so there are two in this event and
                // they have to agree. A disagreement means the Entry was handed deposit data filed
                // under a different allocation than the one it is being asked to fund — the pool
                // would settle against `id` while the payload described another SSA — so it is
                // refused before any funds move, rather than passed on for the pool to reconcile.
                if new_deposit_address.deposit_data.id != new_deposit_address.id {
                    tracing::error!(
                        pix_id = ?new_deposit_address.id,
                        deposit_data_id = ?new_deposit_address.deposit_data.id,
                        "deposit data belongs to a different allocation than the deposit address it arrived with"
                    );
                    return Err(StrategyError::GeneralError(GeneralError::InvalidInput));
                }

                // Converted before the in-flight guard is claimed: a payload this pool cannot read
                // means the two ends disagree about which pool is running, and marking the
                // destination in flight for a deposit that is about to be rejected would block
                // the retry that a corrected peer would send.
                let deposit_data = D::PoolDepositData::try_from(new_deposit_address.deposit_data).map_err(|error| {
                    let error: StrategyError = error.into();
                    tracing::error!(
                        %error,
                        pix_id = ?new_deposit_address.id,
                        "additional deposit data is not the form this pool reads - the Entry and this node's \
                         deposit pool disagree on the payload format"
                    );
                    error
                })?;

                self.in_flight_destinations.insert(dest_addr.clone(), ());

                let spend = self.commit_spend(target_deposit);
                self.deposit_buffer
                    .push((new_deposit_address.id, dest_addr, target_deposit, deposit_data, spend));

                tracing::info!(%target_deposit, "deposit buffered, pending flush");

                if self.cfg.deposit_buffer_period.is_zero() {
                    if self.detach_flushes {
                        self.detach_flush_deposits();
                    } else {
                        self.flush_deposits().await;
                    }
                }
            }
            PixEvent::DepositDataRequest(request) => {
                tracing::info!(count = request.deposit_ids.len(), "deposit data requested");

                // Not debounced, unlike the deposit and withdrawal arms: the Exit is blocked on
                // this channel before it can send its PIX request at all, so delaying the answer
                // delays the deposit that the answer is a precondition for.
                //
                // Spawned rather than awaited inline for the same reason `DepositAddressReceived`
                // is: what generation costs is the pool's business and is not bounded by anything
                // this strategy knows, and the event loop it would otherwise block is what feeds
                // every other event — including the flush deadlines.
                let pool = self.pool.clone();
                hopr_utils::runtime::prelude::spawn(async move {
                    // The request's `pool` field is not read here: another pool's request never
                    // reaches this handler, so every request it sees is this pool's own.
                    let PixDepositDataRequest {
                        deposit_ids,
                        mut deposit_data_created,
                        ..
                    } = request;

                    // Sequentially, in the order asked. The Exit matches payloads by their own
                    // `id`, so nothing depends on the order — but a batch is unbounded and
                    // fanning it all at the pool at once is not obviously kinder than pacing it.
                    //
                    // Unbounded is not the same as unpaced, which is why there is no cap on
                    // `deposit_ids` here. `DepositDataCreated` is a *bounded* sender, and the loop
                    // strictly alternates generate-then-send, so it advances only as fast as the
                    // Exit consumes and parks on backpressure otherwise. A cap would also have to
                    // drop ids to be worth anything, and the Exit rejects the Session when a
                    // payload is missing — so capping trades work the Exit asked for against
                    // sessions that cannot start. The request comes from this node's own PIX layer
                    // for one Session's SSAs, not from a peer, so its size is upstream's to bound.
                    for id in deposit_ids {
                        let generated = pool
                            .generate_deposit_data(&id)
                            .await
                            .map_err(Into::<StrategyError>::into)
                            .and_then(|data| data.try_into().map_err(Into::<StrategyError>::into));

                        match generated {
                            Ok(deposit_data) => {
                                if deposit_data_created.send(deposit_data).await.is_err() {
                                    // The Exit dropped the receiver: it is no longer waiting, so
                                    // the rest of the batch has nowhere to go.
                                    tracing::warn!(?id, "deposit data receiver is gone, abandoning the rest");
                                    break;
                                }
                                #[cfg(all(feature = "telemetry", not(test)))]
                                METRIC_PIX_DEPOSIT_DATA.increment_by(&[&pool_label(pool_id), "generated"], 1);
                            }
                            // Skipped rather than fatal to the batch: every other id in the
                            // request can still be answered. The Exit sees a payload missing when
                            // the channel closes below and rejects the Session, which is where
                            // that decision belongs.
                            Err(error) => {
                                tracing::error!(%error, ?id, "failed to generate deposit data");
                                #[cfg(all(feature = "telemetry", not(test)))]
                                METRIC_PIX_DEPOSIT_DATA.increment_by(&[&pool_label(pool_id), "failed"], 1);
                            }
                        }
                    }

                    // `deposit_data_created` drops here, closing the channel. That is the only
                    // signal the Exit gets that the set is complete — or, after an error above,
                    // that it never will be.
                });
            }
            PixEvent::DepositAddressReceived(deposit_address_recv) => {
                tracing::info!(?deposit_address_recv, "deposit address received");

                let pix_id = deposit_address_recv.id;
                let deposit_updated = deposit_address_recv.deposit_updated;
                let target_deposit = self.cfg.price_per_byte * deposit_address_recv.quota;

                let address_type = deposit_address_recv.address.address_type();
                let track_addr: K::Public = match deposit_address_recv.address.try_into() {
                    Ok(a) => a,
                    Err(_) => {
                        tracing::error!(
                            ?pix_id,
                            ?address_type,
                            "deposit address is not the form this pool settles - the node's PIX spec and the selected \
                             deposit pool disagree on the address scheme; pair `strategy-pix-*` with the matching \
                             `hopr-lib/pix-*` feature"
                        );
                        return Err(StrategyError::GeneralError(GeneralError::InvalidInput));
                    }
                };

                let notify_fut = match self.pool.notify_deposit(pix_id, track_addr, target_deposit) {
                    Ok(fut) => fut,
                    Err(error) => {
                        tracing::error!(%error, ?pix_id, "cannot track this deposit");
                        return Err(StrategyError::CriteriaNotSatisfied);
                    }
                };

                // The tracking deadline now lives in the pool, which is what the failure channel
                // on `notify_deposit`'s future bought: this used to reach into `cfg.pool` for a
                // bound the implementation already knew.
                hopr_utils::runtime::prelude::spawn(async move {
                    let result = notify_fut.await;

                    match result {
                        // The allocation id comes back from the pool rather than being captured
                        // from the event, so what is reported cannot drift from what was tracked.
                        Ok((id, _addr, balance)) => {
                            // The notifier is not optional: the Exit always wants to hear that the
                            // deposit landed. A send failure only means it stopped listening, which
                            // is its business, so it is dropped rather than reported.
                            let mut notifier = deposit_updated;
                            let _ = notifier.send((id, balance)).await;
                            #[cfg(all(feature = "telemetry", not(test)))]
                            METRIC_PIX_DEPOSIT_TRACKING.increment_by(&[&pool_label(pool_id), "confirmed"], 1);
                            tracing::info!("deposit tracking completed");
                        }
                        Err(ref _elapsed) => {
                            #[cfg(all(feature = "telemetry", not(test)))]
                            METRIC_PIX_DEPOSIT_TRACKING.increment_by(&[&pool_label(pool_id), "timeout"], 1);
                            tracing::error!("deposit tracking timed out");
                        }
                    }
                });
            }
            PixEvent::PrivateKeyRecovered(private_key_recovered) => {
                tracing::info!(?private_key_recovered, "private key recovered");

                if let Some(ref store) = self.recovery_store
                    && let Err(error) = store.insert(&private_key_recovered.id, &private_key_recovered.secret)
                {
                    tracing::error!(%error, ?private_key_recovered.id, "failed to persist recovered key");
                    return Err(StrategyError::other(error));
                }

                // Buffered as well as in flight: the guard is a bounded cache, so a long deferral
                // can outlive the claim and let a repeated event through; the buffer is the
                // authority on what is waiting.
                if self.in_flight_sweeps.contains_key(&private_key_recovered.id)
                    || self
                        .withdrawal_buffer
                        .iter()
                        .any(|(buffered, _)| *buffered == private_key_recovered.id)
                {
                    tracing::warn!(
                        ?private_key_recovered.id,
                        "sweep already in flight or buffered, skipping"
                    );
                    return Ok(());
                }
                self.in_flight_sweeps.insert(private_key_recovered.id, ());

                // Counted past the duplicate guard so a repeated event for the same SSA does
                // not inflate the total.
                #[cfg(all(feature = "telemetry", not(test)))]
                METRIC_PIX_KEYS_RECOVERED.increment(&[&pool_label(pool_id)]);

                self.withdrawal_buffer
                    .push((private_key_recovered.id, private_key_recovered.secret));
                if self.withdrawal_buffer.len() == 1 {
                    // The oldest key's clock starts here; see `withdrawal_buffer_since`.
                    self.withdrawal_buffer_since = Some(tokio::time::Instant::now());
                }

                tracing::info!("withdrawal buffered, pending flush");

                // With a deferral configured the loop decides, because it is the only place with a
                // gas price; flushing here would ignore it. Its next deadline is already armed by
                // the caller, since the buffer is not empty.
                if self.cfg.withdrawal_buffer_period.is_zero() && self.cfg.sweep_gas_deferral.is_none() {
                    if self.detach_flushes {
                        self.detach_flush_withdrawals();
                    } else {
                        self.flush_withdrawals().await;
                    }
                }
            }
        }

        Ok(())
    }

    /// Hand an application of the funding policy outside a flush to a task and return immediately.
    ///
    /// Called at startup for a policy with [`PixFundingPolicy::fund_at_startup`]: an eager pool that
    /// starts empty is funded before the first deposit arrives rather than at its
    /// flush, which is the moment the deposit is already waiting. Detached for the same reason
    /// every flush is: a funding can take a shield and a commitment round, and the event stream
    /// must be read meanwhile. The first flush's own application waits behind the gate and sees
    /// the funded balance, so the two do not fund twice.
    ///
    /// Also called by `run` every [`REFILL_RETRY_PERIOD`] while `refill_owed` is set.
    ///
    /// It obeys `funding_stop` (see [`Self::shut_down`]) while it waits for the gate: an event
    /// stream that closes at once does not leave it to start a funding for a strategy that has
    /// already stopped. Once it holds the gate it runs to its end and is journalled by the pool,
    /// `run` having returned or not.
    fn detach_funding(&self) {
        let policy = self.cfg.funding.clone();
        let pool = self.pool.clone();
        let gate = Arc::clone(&self.funding_gate);
        let refill_owed = Arc::clone(&self.refill_owed);
        let stop = self.funding_stop.subscribe();
        hopr_utils::runtime::prelude::spawn(async move {
            apply_funding_policy::<D, K>(&pool, policy.as_ref(), &gate, &refill_owed, Some(stop)).await;
        });
    }

    /// The end of `run`.
    ///
    /// A funding that has acquired the gate always runs to completion and is journalled, whether
    /// or not `run` is still running; shutdown abandons only a startup or retry funding or a flush's tail
    /// refill that has not started (`funding_stop`). Each detached flush's head funding is left to
    /// finish too, since its batch depends on it.
    ///
    /// The final flush does not fund. Shutdown allocates what is already funded and never starts a
    /// Safe shield: a shield takes a chain round, and a node that is stopping should not begin
    /// one. A buffered deposit that cannot be made — an unfunded pool, or any other failure,
    /// already logged for its own reason — is lost with the memory-only buffer, and shutdown says
    /// how many.
    async fn shut_down(&mut self) {
        self.funding_stop.send_replace(true);

        // Awaited, not detached: the loop is over, so there is nothing left to keep responsive,
        // and a task spawned here would race `run` returning.
        let failed = self.flush_buffered_deposits().await;
        if failed > 0 {
            tracing::warn!(
                failed,
                "{failed} buffered deposits were not made before shutdown; the buffer is not persisted"
            );
        }
        self.flush_withdrawals().await;
    }

    /// Flush the buffered deposits, waiting for the pool to finish, with the funding policy
    /// applied ahead of the batch as in the detached flush: the deposits are what it funds for.
    /// Returns how many deposits were not made.
    ///
    /// Retries are the pool's responsibility, so an error here means the pool already
    /// exhausted its own budget and the deposit is abandoned for this flush.
    ///
    /// What a caller gets when it drives the strategy without its loop, with detaching off. The
    /// shutdown path uses [`Self::flush_buffered_deposits`], which funds nothing; everywhere else the loop uses
    /// [`Self::detach_flush_deposits`] — see there for why.
    async fn flush_deposits(&mut self) -> usize {
        if self.deposit_buffer.is_empty() {
            return 0;
        }
        // Held through the batch and its refill, as in the detached flush.
        let gate = Arc::clone(&self.funding_gate);
        let mut batch = std::mem::take(&mut self.deposit_buffer);
        let _funded_for_this_batch = match self.cfg.funding.as_ref() {
            Some(policy) => Some(
                fund_batch_releasing_closed::<D, K>(
                    &self.pool,
                    policy,
                    &gate,
                    &self.refill_owed,
                    &self.deposit_cancel,
                    &mut batch,
                    &self.in_flight_destinations,
                    &self.spend_ledger,
                )
                .await,
            ),
            None => None,
        };
        let batch_ids: Vec<PixAddressId> = batch.iter().map(|(id, ..)| *id).collect();
        let (failed, given_up) = flush_deposit_batch::<D, K>(
            self.pool.clone(),
            self.processed_deposits.clone(),
            self.in_flight_destinations.clone(),
            &self.spend_ledger,
            &self.deposit_cancel,
            batch,
        )
        .await;
        let refill_needed = tail_refill_needed::<D, K>(
            &batch_ids,
            &self.processed_deposits,
            &failed,
            &given_up,
            &self.deposit_cancel,
        );
        let not_made = failed.len() + given_up.len();
        abandon_deposits::<D, K>(failed, &self.in_flight_destinations, &self.spend_ledger);
        abandon_deposits::<D, K>(given_up, &self.in_flight_destinations, &self.spend_ledger);
        if let Some(policy) = self.cfg.funding.as_ref()
            && !*self.funding_stop.borrow()
            && refill_needed
        {
            fund_below_floor::<D, K>(&self.pool, policy, &self.refill_owed, || true).await;
        }
        not_made
    }

    /// Drain the buffer through the pool against what it already holds, applying no funding
    /// policy, and wait for it: the flush at shutdown, where starting a shield on the way out is
    /// not something to do. Returns how many deposits were not made.
    async fn flush_buffered_deposits(&mut self) -> usize {
        let batch = std::mem::take(&mut self.deposit_buffer);
        let (failed, given_up) = flush_deposit_batch::<D, K>(
            self.pool.clone(),
            self.processed_deposits.clone(),
            self.in_flight_destinations.clone(),
            &self.spend_ledger,
            &self.deposit_cancel,
            batch,
        )
        .await;
        let not_made = failed.len() + given_up.len();
        abandon_deposits::<D, K>(failed, &self.in_flight_destinations, &self.spend_ledger);
        abandon_deposits::<D, K>(given_up, &self.in_flight_destinations, &self.spend_ledger);
        not_made
    }

    /// Hand the buffered deposits to a task and return immediately.
    ///
    /// The buffer is drained *here*, on the event loop, so a flush and the events that arrive
    /// during it cannot see the same entry twice. What is spawned is only the pool call.
    ///
    /// Concurrent flushes are safe because the guards outlive them: `in_flight_destinations` is
    /// populated in [`Self::on_pix_event`] before an entry is ever buffered and released by the
    /// flush that owns it, and its [`Cache`] clones share state — so a second event for the same
    /// destination is still refused while the first is in flight. Under a funding policy they run
    /// one after the other, each holding `funding_gate` from its funding decision through its
    /// batch and its refill, so that each decides on the balance the one before it left; the Curvy pool
    /// makes one allocation at a time anyway, so this costs the batches nothing.
    fn detach_flush_deposits(&mut self) {
        if self.deposit_buffer.is_empty() {
            return;
        }

        let batch = std::mem::take(&mut self.deposit_buffer);
        let pool = self.pool.clone();
        let processed_deposits = self.processed_deposits.clone();
        let in_flight_destinations = self.in_flight_destinations.clone();
        let policy = self.cfg.funding.clone();
        let gate = Arc::clone(&self.funding_gate);
        let refill_owed = Arc::clone(&self.refill_owed);
        let spend_ledger = Arc::clone(&self.spend_ledger);
        let stop = self.funding_stop.subscribe();
        let requeue_window = self.cfg.deposit_requeue_window.min(self.cfg.spend_window);
        let cancel = self.deposit_cancel.clone();

        // The policy runs at the head of the flush, in the task: the deposits in this batch are
        // what it is funding for, and the loop must not wait on the funding any more than on them.
        // The gate stays held through the batch and its refill, so the next flush decides on the
        // refilled balance: see `apply_funding_policy`.
        hopr_utils::runtime::prelude::spawn(async move {
            let mut batch = batch;
            let funded_for_this_batch = match policy.as_ref() {
                Some(policy) => Some(
                    fund_batch_releasing_closed::<D, K>(
                        &pool,
                        policy,
                        &gate,
                        &refill_owed,
                        &cancel,
                        &mut batch,
                        &in_flight_destinations,
                        &spend_ledger,
                    )
                    .await,
                ),
                None => None,
            };
            let batch_ids: Vec<PixAddressId> = batch.iter().map(|(id, ..)| *id).collect();
            let (failed, given_up) = flush_deposit_batch::<D, K>(
                pool.clone(),
                processed_deposits.clone(),
                in_flight_destinations.clone(),
                &spend_ledger,
                &cancel,
                batch,
            )
            .await;
            let refill_needed =
                tail_refill_needed::<D, K>(&batch_ids, &processed_deposits, &failed, &given_up, &cancel);
            abandon_deposits::<D, K>(given_up, &in_flight_destinations, &spend_ledger);
            // Released before the refill, which can take minutes: a guard or reservation held
            // through it would refuse a new deposit for nothing.
            let now = std::time::Instant::now();
            let (mut failed, expired): (Vec<_>, Vec<_>) = failed
                .into_iter()
                .partition(|((.., spend), _)| now < spend.at + requeue_window);
            abandon_deposits::<D, K>(expired, &in_flight_destinations, &spend_ledger);
            // A closed signal is a dropped strategy or an ended run, which is stopping as well.
            let stopped = *stop.borrow() || stop.has_changed().is_err();
            // Refill now, not at the next deposit's flush, which would wait out the shield and the commitment.
            if let Some(policy) = policy.as_ref()
                && !stopped
                && refill_needed
            {
                refill_releasing_expired::<D, K>(
                    &pool,
                    policy,
                    &refill_owed,
                    &cancel,
                    &mut failed,
                    requeue_window,
                    &in_flight_destinations,
                    &spend_ledger,
                )
                .await;
            }
            drop(funded_for_this_batch);
            requeue_failed_deposits::<D, K>(
                pool,
                processed_deposits,
                in_flight_destinations,
                spend_ledger,
                policy,
                gate,
                refill_owed,
                requeue_window,
                stop,
                cancel,
                failed,
            )
            .await;
        });
    }

    /// Flush the buffered withdrawals, waiting for the pool to finish.
    ///
    /// Retries are the pool's responsibility. An entry that still fails keeps its persisted
    /// key so a later start can try again — see [`replay_pending_recoveries`].
    ///
    /// Used on the shutdown path; the loop uses [`Self::detach_flush_withdrawals`]. Shutdown never
    /// defers: a sweep that waits for cheap gas is urgent once the node is going down.
    async fn flush_withdrawals(&mut self) {
        let batch = std::mem::take(&mut self.withdrawal_buffer);
        self.withdrawal_buffer_since = None;
        self.withdrawal_deferred = false;
        #[cfg(all(feature = "telemetry", not(test)))]
        METRIC_PIX_SWEEPS_DEFERRED.set(&[&pool_label(self.pool.pool_id())], 0.0);
        flush_withdrawal_batch::<D, K>(
            self.pool.clone(),
            self.safe_address,
            self.in_flight_sweeps.clone(),
            self.recovery_store.clone(),
            batch,
        )
        .await;
    }

    /// How long the oldest buffered withdrawal has waited, as of `now`.
    fn oldest_buffered_age(&self, now: tokio::time::Instant) -> Duration {
        self.withdrawal_buffer_since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }

    /// Whether a due sweep waits for cheaper gas; see [`sweep_defers`].
    fn sweep_waits(&self, price: Option<u128>, now: tokio::time::Instant) -> bool {
        match self.cfg.sweep_gas_deferral.as_ref() {
            Some(deferral) => sweep_defers(
                price,
                deferral,
                self.withdrawal_buffer.len(),
                self.oldest_buffered_age(now),
            ),
            None => false,
        }
    }

    /// Holds a due sweep back and returns when to look again.
    ///
    /// Only called once [`Self::sweep_waits`] said so. Re-claims every buffered id in
    /// [`Self::in_flight_sweeps`], whose TTL is shorter than a long deferral, so a waiting key
    /// stays claimed and a repeated `PrivateKeyRecovered` for it is still ignored.
    fn hold_sweep(&mut self, price: Option<u128>, now: tokio::time::Instant) -> tokio::time::Instant {
        let deferral = self
            .cfg
            .sweep_gas_deferral
            .as_ref()
            .expect("only called while a sweep waits");
        let since = self
            .withdrawal_buffer_since
            .expect("a waiting buffer has a start instant");
        self.withdrawal_deferred = true;
        for (id, _) in &self.withdrawal_buffer {
            self.in_flight_sweeps.insert(*id, ());
        }
        // Look again at the next recheck, but never past the oldest key's own deadline — a
        // deferral that ends there must not wait for a recheck to notice — and never later than
        // half the in-flight guard's life, which the re-claim above depends on outliving.
        let next = (now + deferral.recheck_period)
            .min(since + deferral.max_deferral)
            .min(now + IN_FLIGHT_GUARD_TTL / 2);
        let buffered = self.withdrawal_buffer.len();
        tracing::info!(
            price_wei = price.unwrap_or_default(),
            threshold_wei = u128::from(deferral.max_gas_price_gwei) * 1_000_000_000,
            buffered,
            oldest = ?now.saturating_duration_since(since),
            recheck_in = ?next.saturating_duration_since(now),
            "holding recovered sweeps back until gas is cheaper"
        );
        #[cfg(all(feature = "telemetry", not(test)))]
        METRIC_PIX_SWEEPS_DEFERRED.set(&[&pool_label(self.pool.pool_id())], buffered as f64);
        next
    }

    /// Re-arms the withdrawal flush deadline after an event that grew the buffer.
    ///
    /// Only a growth re-arms it. An unrelated PIX event must not restart the debounce: a busy
    /// stream would then keep pushing the deadline — and with it every batch-limit and max-age
    /// check — forward for as long as the stream lasts, collapse the recheck cadence to the buffer
    /// period, and carry the oldest key past `max_deferral`.
    fn arm_withdrawal_flush(
        &self,
        flush_at: &mut Option<tokio::time::Instant>,
        now: tokio::time::Instant,
        price: Option<u128>,
    ) {
        let Some(deferral) = self.cfg.sweep_gas_deferral.as_ref() else {
            *flush_at = Some(now + self.cfg.withdrawal_buffer_period);
            return;
        };
        // A batch worth sweeping at any price goes now, deferred or not: with a long buffer period
        // a burst of keys would otherwise keep pushing the debounce forward, past `max_batch` and
        // up to `max_deferral`.
        if self.withdrawal_buffer.len() >= deferral.max_batch {
            *flush_at = Some(now);
            return;
        }
        if self.withdrawal_deferred {
            // A key that joins a held buffer is deferred from its first moment, and the gauge
            // reports what the last hold saw: count it here too.
            #[cfg(all(feature = "telemetry", not(test)))]
            METRIC_PIX_SWEEPS_DEFERRED.set(&[&pool_label(self.pool.pool_id())], self.withdrawal_buffer.len() as f64);
            // Held back, and not yet worth a batch: the deadline `hold_sweep` armed stands, so the
            // deferral keeps its cadence and its own deadline. A reading that ends the spike, or
            // an age that reaches the deadline, brings it forward.
            if !self.sweep_waits(price, now) {
                *flush_at = Some(now);
            }
            return;
        }
        // Debounced, but never past the oldest key's deadline.
        let next = now + self.cfg.withdrawal_buffer_period;
        *flush_at = Some(match self.withdrawal_buffer_since {
            Some(since) => next.min(since + deferral.max_deferral),
            None => next,
        });
    }

    /// Applies a gas price the poller has published since the loop last looked, without waiting.
    ///
    /// The `select!` is `biased`, so a ready event stream wins over the price arm as well as over
    /// the sleep arm. Handled events are the only point a busy loop can notice a price change
    /// then, and this reads the channel without blocking: [`watch::Receiver::has_changed`] only
    /// inspects its state. A reading at or below the threshold brings a deferred sweep forward
    /// here, so a drop in gas does not wait for the stream to go quiet.
    ///
    /// A closed channel means the poller is gone: the receiver is dropped so nothing waits on it,
    /// and the stale price is forgotten — an unknown price fails open, so a deferred sweep goes.
    fn sync_gas_price(
        &mut self,
        gas_price: &mut Option<tokio::sync::watch::Receiver<Option<u128>>>,
        latest_price: &mut Option<u128>,
        flush_at: &mut Option<tokio::time::Instant>,
        now: tokio::time::Instant,
    ) {
        enum Sync {
            Unchanged,
            Price(Option<u128>),
            Ended,
        }
        let sync = match gas_price.as_mut() {
            None => Sync::Unchanged,
            Some(receiver) => match receiver.has_changed() {
                Ok(false) => Sync::Unchanged,
                Ok(true) => Sync::Price(*receiver.borrow_and_update()),
                Err(_) => Sync::Ended,
            },
        };
        match sync {
            Sync::Unchanged => {}
            Sync::Price(price) => *latest_price = price,
            Sync::Ended => {
                *gas_price = None;
                *latest_price = None;
            }
        }
        if self.withdrawal_deferred && !self.sweep_waits(*latest_price, now) {
            *flush_at = Some(now);
        }
    }

    /// Services a withdrawal deadline that has come due: hold the sweep back, or hand the buffer
    /// to a task.
    ///
    /// Called from every place the loop can notice a due deadline — the sleep arm, and after
    /// every handled event. The event arm needs it because the `select!` is `biased`: a stream
    /// that is always ready is taken before the sleep arm every time, so a deadline that is
    /// already due would otherwise wait for a gap in the stream that a busy node never has. With
    /// no deadline due this does nothing, so calling it after every event is free.
    fn service_withdrawal_deadline(
        &mut self,
        flush_at: &mut Option<tokio::time::Instant>,
        now: tokio::time::Instant,
        price: Option<u128>,
    ) {
        if !flush_at.is_some_and(|deadline| deadline <= now) {
            return;
        }
        *flush_at = if self.sweep_waits(price, now) {
            // A due sweep may still wait for cheaper gas, which keeps the buffer and re-arms the
            // deadline; see `sweep_defers`.
            Some(self.hold_sweep(price, now))
        } else {
            self.detach_flush_withdrawals();
            None
        };
    }

    /// Hand the buffered withdrawals to a task and return immediately.
    ///
    /// This is the one that matters. A sweep carries the pool's whole retry budget — five
    /// attempts with exponential backoff, on the order of a minute — and awaiting it here stops
    /// the loop dispatching *any* PIX event for that long. `DepositDataRequest` is the event that
    /// cannot survive it: the Exit blocks on the answer and gives up after three seconds, closing
    /// the Session with `MissingDepositData`. That arm is already spawned for exactly this
    /// reason, which is worth nothing while the arm before it holds the loop.
    ///
    /// Safe for the same reason [`Self::detach_flush_deposits`] is: `in_flight_sweeps` is claimed
    /// on the loop before the entry is buffered and released by the flush that owns it, and
    /// [`Cache`] clones share state.
    fn detach_flush_withdrawals(&mut self) {
        if self.withdrawal_buffer.is_empty() {
            return;
        }

        let batch = std::mem::take(&mut self.withdrawal_buffer);
        self.withdrawal_buffer_since = None;
        self.withdrawal_deferred = false;
        #[cfg(all(feature = "telemetry", not(test)))]
        METRIC_PIX_SWEEPS_DEFERRED.set(&[&pool_label(self.pool.pool_id())], 0.0);
        let pool = self.pool.clone();
        let safe_address = self.safe_address;
        let in_flight_sweeps = self.in_flight_sweeps.clone();
        let recovery_store = self.recovery_store.clone();

        hopr_utils::runtime::prelude::spawn(async move {
            flush_withdrawal_batch::<D, K>(pool, safe_address, in_flight_sweeps, recovery_store, batch).await;
        });
    }
}

/// Applies the [`PixFundingPolicy`] once, if there is one: reads the pool's available balance and
/// funds `top_up` when it is below `min_available`.
///
/// A free function so that the startup and retry task, the flush tasks and shutdown share one body. `gate`
/// is held for the whole of it, so that two tasks applying the policy at once read the balance one
/// after the other and the second sees the first's funding; a `fund` that fails is logged and left
/// to the next application, and the deposits it was for then fail on their own, through the pool,
/// rather than here.
///
/// Returns the gate, still held, whenever there is a policy, funded or not: a flush keeps it
/// through the batch it funded for and its refill, so that the next flush reads the balance only once this batch
/// has spent from it. The pool counts a spend only once its attempt is journalled, after the
/// proof, so a balance read while that proof is made still holds what the batch is about to spend:
/// with 60 available, a floor of 50 and two flushes of 40, both would read 60, neither would fund,
/// and the second would find 20. `None` when there is no policy, so a pool that is never funded
/// does not serialize its flushes.
///
/// `stop`, when given, ends it only while it is waiting for the gate: once the gate is held the
/// funding runs to its end, never cancelled, because a Safe transaction cannot be un-sent and
/// cancelling the wait would only lose the record of it. See `funding_stop` on [`PixStrategyInner`].
async fn apply_funding_policy<'gate, D, K>(
    pool: &D,
    policy: Option<&PixFundingPolicy>,
    gate: &'gate futures::lock::Mutex<()>,
    refill_owed: &AtomicBool,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
) -> Option<futures::lock::MutexGuard<'gate, ()>>
where
    D: DepositPool<K> + Send + Sync,
    D::Error: Into<StrategyError>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Send + Sync + 'static,
{
    let policy = policy?;
    let one_at_a_time = lock_funding_gate(gate, stop).await?;
    fund_below_floor::<D, K>(pool, policy, refill_owed, || true).await;
    Some(one_at_a_time)
}

/// Takes the funding gate and funds for `batch`; a slow gate or top-up must not keep a closed Session's destination and
/// spend.
#[allow(clippy::too_many_arguments)]
async fn fund_batch_releasing_closed<'gate, D, K>(
    pool: &D,
    policy: &PixFundingPolicy,
    gate: &'gate futures::lock::Mutex<()>,
    refill_owed: &AtomicBool,
    cancel: &PixDepositCancel,
    batch: &mut Vec<BufferedDeposit<D, K>>,
    in_flight_destinations: &Cache<K::Public, ()>,
    spend_ledger: &parking_lot::Mutex<SpendLedger>,
) -> futures::lock::MutexGuard<'gate, ()>
where
    D: DepositPool<K> + Send + Sync,
    D::Error: Into<StrategyError>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
    let one_at_a_time =
        await_releasing_closed::<_, D, K>(gate.lock(), cancel, batch, in_flight_destinations, spend_ledger).await;
    let ids: Vec<PixAddressId> = batch.iter().map(|(id, ..)| *id).collect();
    let has_open_session = || ids.iter().any(|id| !cancel.is_cancelled(id));
    if !has_open_session() {
        return one_at_a_time;
    }
    let funding = fund_below_floor::<D, K>(pool, policy, refill_owed, has_open_session);
    await_releasing_closed::<_, D, K>(funding, cancel, batch, in_flight_destinations, spend_ledger).await;
    one_at_a_time
}

/// Awaits `work`, releasing each deposit in `batch` the moment its Session closes.
async fn await_releasing_closed<F, D, K>(
    work: F,
    cancel: &PixDepositCancel,
    batch: &mut Vec<BufferedDeposit<D, K>>,
    in_flight_destinations: &Cache<K::Public, ()>,
    spend_ledger: &parking_lot::Mutex<SpendLedger>,
) -> F::Output
where
    F: std::future::Future,
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
    let mut work = std::pin::pin!(work);
    loop {
        let ids: Vec<PixAddressId> = batch.iter().map(|(id, ..)| *id).collect();
        tokio::select! {
            output = &mut work => return output,
            _ = cancel.any_cancelled(&ids), if !ids.is_empty() => {
                release_closed::<D, K>(cancel, batch, in_flight_destinations, spend_ledger);
            }
        }
    }
}

/// Gives up the closed Sessions' deposits in `batch`, none of which was attempted, so nothing moved.
fn release_closed<D, K>(
    cancel: &PixDepositCancel,
    batch: &mut Vec<BufferedDeposit<D, K>>,
    in_flight_destinations: &Cache<K::Public, ()>,
    spend_ledger: &parking_lot::Mutex<SpendLedger>,
) where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
    let (closed, live): (Vec<_>, Vec<_>) = std::mem::take(batch)
        .into_iter()
        .partition(|(id, ..)| cancel.is_cancelled(id));
    *batch = live;
    if closed.is_empty() {
        return;
    }
    tracing::info!(
        count = closed.len(),
        "deposits of closed sessions released before their first attempt"
    );
    let closed = closed.into_iter().map(|deposit| (deposit, true)).collect();
    abandon_deposits::<D, K>(closed, in_flight_destinations, spend_ledger);
}

/// Takes the funding gate, or `None` once `stop` is raised while waiting for it.
async fn lock_funding_gate(
    gate: &futures::lock::Mutex<()>,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
) -> Option<futures::lock::MutexGuard<'_, ()>> {
    let Some(mut stop) = stop else {
        return Some(gate.lock().await);
    };
    tokio::select! {
        biased;
        // An error is the strategy being dropped, which is stopping as well.
        _ = stop.wait_for(|stopping| *stopping) => {
            tracing::debug!("not funding the deposit pool: the strategy is stopping");
            None
        }
        guard = gate.lock() => Some(guard),
    }
}

/// Funds `top_up` when the pool can pay less than `min_available`. The caller holds the funding gate.
async fn fund_below_floor<D, K>(
    pool: &D,
    policy: &PixFundingPolicy,
    refill_owed: &AtomicBool,
    still_needed: impl Fn() -> bool,
) where
    D: DepositPool<K> + Send + Sync,
    D::Error: Into<StrategyError>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Send + Sync + 'static,
{
    let available = match pool.available_balance().await.map_err(Into::<StrategyError>::into) {
        Ok(available) => available,
        Err(error) => {
            refill_owed.store(true, Ordering::Relaxed);
            tracing::warn!(%error, "could not read the deposit pool's available balance");
            return;
        }
    };
    if available >= policy.min_available {
        refill_owed.store(false, Ordering::Relaxed);
        return;
    }
    // The read can take long enough for the batch it was for to close.
    if !still_needed() {
        tracing::info!("not funding the deposit pool: the sessions it was for closed");
        return;
    }
    tracing::info!(
        %available,
        min_available = %policy.min_available,
        top_up = %policy.top_up,
        "funding the deposit pool from the Safe"
    );
    match pool.fund(policy.top_up).await.map_err(Into::<StrategyError>::into) {
        Ok(()) => refill_owed.store(false, Ordering::Relaxed),
        Err(error) if error.is_safe_balance_too_low() => {
            // Nothing was sent. The refill stays owed and is retried on the timer.
            refill_owed.store(true, Ordering::Relaxed);
            tracing::warn!(
                %error,
                top_up = %policy.top_up,
                retry_in = ?REFILL_RETRY_PERIOD,
                "skipping the deposit pool refill: the Safe cannot cover it"
            );
        }
        Err(error) => {
            refill_owed.store(true, Ordering::Relaxed);
            tracing::error!(
                %error,
                retry_in = ?REFILL_RETRY_PERIOD,
                "funding the deposit pool failed; it is retried on a timer and at the next flush"
            );
        }
    }
}

/// Log a failed deposit flush and count it: a wait for reconciliation is pending, not failed.
///
/// The pool answers [`StrategyError::is_reconciliation_pending`] when it refused to start another
/// aggregation until an earlier operation's outcome is known; nothing about this deposit failed.
fn report_deposit_flush_failure(pool: PixPoolId, error: &StrategyError, id: Option<&PixAddressId>, count: u64) {
    log_deposit_flush_failure(pool, error, id, count);
    #[cfg(all(feature = "telemetry", not(test)))]
    {
        let label = pool_label(pool);
        if error.is_reconciliation_pending() {
            METRIC_PIX_DEPOSITS_PENDING.increment_by(&[&label], count);
        } else {
            METRIC_PIX_DEPOSITS_FAILED.increment_by(&[&label], count);
        }
    }
}

/// The log line of [`report_deposit_flush_failure`], for a caller that counts the outcome itself.
fn log_deposit_flush_failure(pool: PixPoolId, error: &StrategyError, id: Option<&PixAddressId>, count: u64) {
    if error.is_reconciliation_pending() {
        tracing::warn!(
            %error,
            %pool,
            ?id,
            count,
            "deposit flush deferred until an earlier Curvy operation is reconciled"
        );
    } else {
        tracing::error!(%error, %pool, ?id, count, "deposit flush failed");
    }
}

/// Judged after the deposit call: a deposit may have spent from the pool, or a live one awaits a retry.
fn tail_refill_needed<D, K>(
    batch_ids: &[PixAddressId],
    processed_deposits: &Cache<PixAddressId, ()>,
    failed: &[FailedDeposit<D, K>],
    given_up: &[FailedDeposit<D, K>],
    cancel: &PixDepositCancel,
) -> bool
where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Send + Sync + 'static,
{
    let paid = batch_ids.iter().any(|id| processed_deposits.contains_key(id));
    let maybe_paid = given_up.iter().any(|(_, moved_no_funds)| !moved_no_funds);
    let retry_waits = failed.iter().any(|((id, ..), _)| !cancel.is_cancelled(id));
    paid || maybe_paid || retry_waits
}

/// Deposit one drained buffer through the pool, returning the deposits that were not made: those
/// a retry cannot pay twice, then the rest. They still hold their destination and spend
/// reservation: the caller requeues or abandons them.
///
/// A free function so that both the awaiting and the detached caller share one body: the loop
/// must not block on the pool (see [`PixStrategyInner::detach_flush_deposits`]), while shutdown
/// and the tests must. Splitting the drain from the work is what makes the same code serve both —
/// the buffer is emptied by the caller, on the event loop, and only this is spawned.
async fn flush_deposit_batch<D, K>(
    pool: D,
    processed_deposits: Cache<PixAddressId, ()>,
    in_flight_destinations: Cache<K::Public, ()>,
    spend_ledger: &parking_lot::Mutex<SpendLedger>,
    cancel: &PixDepositCancel,
    mut batch: Vec<BufferedDeposit<D, K>>,
) -> (Vec<FailedDeposit<D, K>>, Vec<FailedDeposit<D, K>>)
where
    // `Send + Sync + 'static` beyond what the work itself needs, so the future is spawnable. The
    // `StrategyTrait` impl already requires exactly this of `D`, so no caller gains a bound.
    D: DepositPool<K> + Send + Sync + 'static,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    D::Error: Into<StrategyError>,
{
    let mut failed = Vec::new();
    let mut given_up = Vec::new();
    // Released now, not after the pool call, which can hold the batch's live deposits for minutes.
    release_closed::<D, K>(cancel, &mut batch, &in_flight_destinations, spend_ledger);
    let count = batch.len();
    if count == 0 {
        return (failed, given_up);
    }

    if count == 1 {
        let (id, dest_addr, amount, deposit_data, spend) = batch.into_iter().next().unwrap();
        let result = pool
            .deposit_funds_to(&id, &dest_addr, amount, deposit_data.clone())
            .await
            .map_err(Into::<StrategyError>::into);

        match result {
            Ok(_) => {
                processed_deposits.insert(id, ());
                in_flight_destinations.invalidate(&dest_addr);
                tracing::info!(?id, %amount, "single deposit flushed successfully");
                #[cfg(all(feature = "telemetry", not(test)))]
                METRIC_PIX_DEPOSITS.increment(&[&pool_label(pool.pool_id())]);
            }
            Err(error) => {
                report_deposit_flush_failure(pool.pool_id(), &error, Some(&id), 1);
                let deposit = ((id, dest_addr, amount, deposit_data, spend), error.moved_no_funds());
                if is_worth_a_retry(&error) {
                    failed.push(deposit);
                } else {
                    given_up.push(deposit);
                }
            }
        }
    } else {
        // The pool's slice element is the buffer's first four fields. The buffer is split rather
        // than projected into a new `Vec`, so a batch flush does not clone every destination and
        // payload; the ledger entries travel in their own parallel `Vec`.
        let (deposits, spends): (Vec<_>, Vec<_>) = batch
            .into_iter()
            .map(|(id, dest_addr, amount, deposit_data, spend)| ((id, dest_addr, amount, deposit_data), spend))
            .unzip();
        let result = pool
            .deposit_funds_to_multiple(&deposits)
            .await
            .map_err(Into::<StrategyError>::into);

        match result {
            Ok(outcomes) => {
                // Only the allocations that actually settled are recorded as processed and
                // release their destination. `BatchOutcomes` carries the id in each outcome, so a
                // partially failed batch does not mark its failures done.
                //
                // `BatchOutcomes` identifies an item only on success — the `Err` arm carries no
                // id — and the trait does not promise the outcomes keep the input order, so a
                // failed item is never located by position. It is identified by elimination: a
                // deposit with no success echo, once exactly one failure can be paired with it.
                let outcomes_len = outcomes.len();
                let batch_ids: std::collections::HashSet<PixAddressId> = deposits.iter().map(|(id, ..)| *id).collect();
                let mut everything_failed_fund_free = true;
                let mut everything_refused_for_good = true;
                let mut everything_unpaid_for_sure = true;
                let mut failures = 0usize;
                let mut pending = 0usize;
                // Only ids that are in the batch and appear once: a repeated or foreign id would
                // otherwise inflate the success count and let an unaccounted deposit pass below.
                let mut settled: std::collections::HashSet<PixAddressId> = std::collections::HashSet::new();
                for outcome in outcomes {
                    match outcome {
                        Ok((id, _receipt)) => {
                            processed_deposits.insert(id, ());
                            if batch_ids.contains(&id) {
                                // A second echo of the same id fails to insert, so it is excluded.
                                settled.insert(id);
                            }
                        }
                        Err(error) => {
                            let error: StrategyError = error.into();
                            failures += 1;
                            everything_failed_fund_free &= error.moved_no_funds();
                            everything_refused_for_good &= is_permanent_refusal(&error);
                            everything_unpaid_for_sure &= retry_cannot_pay_twice(&error);
                            pending += usize::from(error.is_reconciliation_pending());
                            // Logged only: the totals below count every item of the batch once.
                            log_deposit_flush_failure(pool.pool_id(), &error, None, 1);
                        }
                    }
                }
                let deposited = settled.len() as u64;
                let unaccounted = count - settled.len();

                // Fund-free only when every failure is provably so (one ambiguous failure
                // means the window cannot tell which reservation moved money), every unaccounted
                // deposit is paired with exactly one failure outcome, and every success is a
                // distinct id from this batch — the last check rules out a repeated or foreign
                // id, either of which would otherwise make an unaccounted deposit look failed.
                let failures_paired = outcomes_len == settled.len() + failures && failures == unaccounted;
                let moved_no_funds = everything_failed_fund_free && failures_paired;
                let unpaid = if failures_paired && everything_unpaid_for_sure && !everything_refused_for_good {
                    &mut failed
                } else {
                    &mut given_up
                };
                for ((id, dest_addr, amount, deposit_data), spend) in deposits.into_iter().zip(spends) {
                    if settled.contains(&id) {
                        in_flight_destinations.invalidate(&dest_addr);
                    } else {
                        unpaid.push(((id, dest_addr, amount, deposit_data, spend), moved_no_funds));
                    }
                }

                tracing::info!(count, deposited, pending, "batch deposit flushed");
                #[cfg(all(feature = "telemetry", not(test)))]
                {
                    let label = pool_label(pool.pool_id());
                    METRIC_PIX_DEPOSITS.increment_by(&[&label], deposited);
                    // A deferred item did not fail; everything else that did not settle did.
                    let deferred = pending as u64;
                    METRIC_PIX_DEPOSITS_FAILED.increment_by(
                        &[&label],
                        (count as u64).saturating_sub(deposited).saturating_sub(deferred),
                    );
                    METRIC_PIX_DEPOSITS_PENDING.increment_by(&[&label], deferred);
                }
            }
            // The batch itself could not be attempted, as distinct from its items failing
            // individually above.
            Err(error) => {
                report_deposit_flush_failure(pool.pool_id(), &error, None, count as u64);
                // A pool-wide failure is one error for every item.
                let moved_no_funds = error.moved_no_funds();
                let unpaid = if is_worth_a_retry(&error) {
                    &mut failed
                } else {
                    &mut given_up
                };
                unpaid.extend(deposits.into_iter().zip(spends).map(
                    |((id, dest_addr, amount, deposit_data), spend)| {
                        ((id, dest_addr, amount, deposit_data, spend), moved_no_funds)
                    },
                ));
            }
        }
    }
    (failed, given_up)
}

/// Deposit data the pool cannot read: no retry of the same payload can land.
fn is_permanent_refusal(error: &StrategyError) -> bool {
    matches!(error, StrategyError::GeneralError(GeneralError::InvalidInput))
}

/// The pool proves this attempt paid nothing. [`DepositPool`] promises no idempotency, so retrying
/// any other failure could pay the same allocation twice.
fn retry_cannot_pay_twice(error: &StrategyError) -> bool {
    error.moved_no_funds() || error.is_reconciliation_pending()
}

fn is_worth_a_retry(error: &StrategyError) -> bool {
    !is_permanent_refusal(error) && retry_cannot_pay_twice(error)
}

/// Gives up on failed deposits: frees their destinations and, when no attempt can have moved
/// funds, hands their spend back so a streak of failures cannot lock the node out of PIX.
fn abandon_deposits<D, K>(
    failed: Vec<FailedDeposit<D, K>>,
    in_flight_destinations: &Cache<K::Public, ()>,
    spend_ledger: &parking_lot::Mutex<SpendLedger>,
) where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
    for ((id, dest_addr, amount, _, spend), moved_no_funds) in failed {
        in_flight_destinations.invalidate(&dest_addr);
        if moved_no_funds {
            refund(spend_ledger, spend, &id, amount);
        } else {
            tracing::warn!(?id, %amount, "deposit abandoned; it may have moved funds, so its spend stays reserved");
        }
    }
}

/// Gives up the deposits of closed Sessions and returns the rest.
fn abandon_cancelled<D, K>(
    failed: Vec<FailedDeposit<D, K>>,
    cancel: &PixDepositCancel,
    in_flight_destinations: &Cache<K::Public, ()>,
    spend_ledger: &parking_lot::Mutex<SpendLedger>,
) -> Vec<FailedDeposit<D, K>>
where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
    let (cancelled, live): (Vec<_>, Vec<_>) = failed.into_iter().partition(|((id, ..), _)| cancel.is_cancelled(id));
    abandon_deposits::<D, K>(cancelled, in_flight_destinations, spend_ledger);
    live
}

/// Runs the refill to completion, abandoning each deposit in `live` as its window runs out, so a
/// slow refill cannot hold an expired deposit's destination and spend. Spawned because an
/// operator-mode refill blocks its task in `block_in_place`, which would stall a timer beside it.
#[allow(clippy::too_many_arguments)]
async fn refill_releasing_expired<D, K>(
    pool: &D,
    policy: &PixFundingPolicy,
    refill_owed: &Arc<AtomicBool>,
    cancel: &PixDepositCancel,
    live: &mut Vec<FailedDeposit<D, K>>,
    window: Duration,
    in_flight_destinations: &Cache<K::Public, ()>,
    spend_ledger: &parking_lot::Mutex<SpendLedger>,
) where
    D: DepositPool<K> + Clone + Send + Sync + 'static,
    D::Error: Into<StrategyError>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress> + Eq + std::hash::Hash + Clone + Send + Sync + 'static,
{
    let mut refill = hopr_utils::runtime::prelude::spawn({
        let (pool, policy, refill_owed) = (pool.clone(), policy.clone(), Arc::clone(refill_owed));
        async move { fund_below_floor::<D, K>(&pool, &policy, &refill_owed, || true).await }
    });
    let finished = loop {
        let Some(next_expiry) = live.iter().map(|((.., spend), _)| spend.at + window).min() else {
            break refill.await;
        };
        let live_ids: Vec<PixAddressId> = live.iter().map(|((id, ..), _)| *id).collect();
        tokio::select! {
            finished = &mut refill => break finished,
            _ = cancel.any_cancelled(&live_ids) => {
                *live = abandon_cancelled::<D, K>(std::mem::take(live), cancel, in_flight_destinations, spend_ledger);
            }
            _ = tokio::time::sleep(next_expiry.saturating_duration_since(std::time::Instant::now())) => {
                let now = std::time::Instant::now();
                let (unexpired, expired): (Vec<_>, Vec<_>) =
                    std::mem::take(live).into_iter().partition(|((.., spend), _)| now < spend.at + window);
                abandon_deposits::<D, K>(expired, in_flight_destinations, spend_ledger);
                *live = unexpired;
            }
        }
    };
    if let Err(error) = finished {
        tracing::error!(%error, "the deposit pool refill task failed");
    }
}

/// Retries failed deposits with backoff until each lands or its requeue window, counted from when
/// it was buffered, runs out. Neither the pool nor the Exit asks again for a deposit the pool gave
/// up on, so without this a transient outage leaves the Session unpaid until the Exit closes it.
#[allow(clippy::too_many_arguments)]
async fn requeue_failed_deposits<D, K>(
    pool: D,
    processed_deposits: Cache<PixAddressId, ()>,
    in_flight_destinations: Cache<K::Public, ()>,
    spend_ledger: Arc<parking_lot::Mutex<SpendLedger>>,
    policy: Option<PixFundingPolicy>,
    gate: Arc<futures::lock::Mutex<()>>,
    refill_owed: Arc<AtomicBool>,
    window: Duration,
    mut stop: tokio::sync::watch::Receiver<bool>,
    cancel: PixDepositCancel,
    mut failed: Vec<FailedDeposit<D, K>>,
) where
    D: DepositPool<K> + Clone + Send + Sync + 'static,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    D::Error: Into<StrategyError>,
{
    let mut backoff = DEPOSIT_REQUEUE_FIRST_BACKOFF;
    let mut next_retry_at = tokio::time::Instant::now() + backoff;
    loop {
        let now = std::time::Instant::now();
        let (live, expired): (Vec<_>, Vec<_>) =
            failed.into_iter().partition(|((.., spend), _)| now < spend.at + window);
        abandon_deposits::<D, K>(expired, &in_flight_destinations, &spend_ledger);
        let Some(earliest_deadline) = live.iter().map(|((.., spend), _)| spend.at + window).min() else {
            return;
        };

        let wait = next_retry_at
            .saturating_duration_since(tokio::time::Instant::now())
            .min(earliest_deadline.saturating_duration_since(now));
        tracing::info!(count = live.len(), ?wait, "requeueing failed deposits");
        let live_ids: Vec<PixAddressId> = live.iter().map(|((id, ..), _)| *id).collect();
        tokio::select! {
            biased;
            _ = stop.wait_for(|stopping| *stopping) => {
                abandon_deposits::<D, K>(live, &in_flight_destinations, &spend_ledger);
                return;
            }
            _ = cancel.any_cancelled(&live_ids) => {}
            _ = tokio::time::sleep(wait) => {}
        }
        let live = abandon_cancelled::<D, K>(live, &cancel, &in_flight_destinations, &spend_ledger);

        // An expiry or cancel wake only drops those deposits: the retries keep their own schedule.
        if tokio::time::Instant::now() < next_retry_at {
            failed = live;
            continue;
        }
        // The gate is held through the retries, so a new batch never funds on a balance they spend.
        // A slow holder must not keep an expired deposit's destination and spend past its window.
        let mut live = live;
        let funding_gate_held = match policy {
            Some(_) => loop {
                let Some(next_expiry) = live.iter().map(|((.., spend), _)| spend.at + window).min() else {
                    return;
                };
                let live_ids: Vec<PixAddressId> = live.iter().map(|((id, ..), _)| *id).collect();
                tokio::select! {
                    held = lock_funding_gate(&gate, Some(stop.clone())) => break held,
                    _ = cancel.any_cancelled(&live_ids) => {
                        live = abandon_cancelled::<D, K>(live, &cancel, &in_flight_destinations, &spend_ledger);
                    }
                    _ = tokio::time::sleep(next_expiry.saturating_duration_since(std::time::Instant::now())) => {
                        let now = std::time::Instant::now();
                        let (unexpired, expired): (Vec<_>, Vec<_>) =
                            live.into_iter().partition(|((.., spend), _)| now < spend.at + window);
                        abandon_deposits::<D, K>(expired, &in_flight_destinations, &spend_ledger);
                        live = unexpired;
                    }
                }
            },
            None => None,
        };
        // The gate can take long enough to come that a deposit expires behind it, and a top-up
        // for deposits that can no longer be paid would be wasted.
        let now = std::time::Instant::now();
        let (mut live, expired): (Vec<_>, Vec<_>) =
            live.into_iter().partition(|((.., spend), _)| now < spend.at + window);
        abandon_deposits::<D, K>(expired, &in_flight_destinations, &spend_ledger);
        if live.is_empty() {
            return;
        }
        if let Some(policy) = policy.as_ref()
            && funding_gate_held.is_some()
        {
            refill_releasing_expired::<D, K>(
                &pool,
                policy,
                &refill_owed,
                &cancel,
                &mut live,
                window,
                &in_flight_destinations,
                &spend_ledger,
            )
            .await;
        }

        failed = Vec::new();
        let mut spent = false;
        for ((id, dest_addr, amount, deposit_data, spend), moved_no_funds) in live {
            let stopping = *stop.borrow() || stop.has_changed().is_err();
            let expired = std::time::Instant::now() >= spend.at + window;
            if stopping || expired || cancel.is_cancelled(&id) {
                let deposit = ((id, dest_addr, amount, deposit_data, spend), moved_no_funds);
                abandon_deposits::<D, K>(vec![deposit], &in_flight_destinations, &spend_ledger);
                continue;
            }
            let result = pool
                .deposit_funds_to(&id, &dest_addr, amount, deposit_data.clone())
                .await
                .map_err(Into::<StrategyError>::into);
            match result {
                Ok(_) => {
                    spent = true;
                    processed_deposits.insert(id, ());
                    in_flight_destinations.invalidate(&dest_addr);
                    tracing::info!(?id, %amount, "requeued deposit flushed successfully");
                    #[cfg(all(feature = "telemetry", not(test)))]
                    METRIC_PIX_DEPOSITS.increment(&[&pool_label(pool.pool_id())]);
                }
                Err(error) => {
                    tracing::warn!(%error, ?id, "requeued deposit failed again");
                    let deposit = (
                        (id, dest_addr, amount, deposit_data, spend),
                        moved_no_funds && error.moved_no_funds(),
                    );
                    if is_worth_a_retry(&error) {
                        failed.push(deposit);
                    } else {
                        abandon_deposits::<D, K>(vec![deposit], &in_flight_destinations, &spend_ledger);
                    }
                }
            }
        }
        let stopping = *stop.borrow() || stop.has_changed().is_err();
        if let Some(policy) = policy.as_ref()
            && funding_gate_held.is_some()
            && spent
            && !stopping
        {
            refill_releasing_expired::<D, K>(
                &pool,
                policy,
                &refill_owed,
                &cancel,
                &mut failed,
                window,
                &in_flight_destinations,
                &spend_ledger,
            )
            .await;
        }
        drop(funding_gate_held);
        backoff = (backoff * 2).min(DEPOSIT_REQUEUE_MAX_BACKOFF);
        next_retry_at = tokio::time::Instant::now() + backoff;
    }
}

/// Hands a failed deposit's spend reservation back to the window.
///
/// A free function so the flush paths can call it from inside a spawned task without borrowing
/// the strategy. `id` and `amount` are only logged: the reservation is identified by
/// [`SpendEntry::seq`], so a stale copy cannot refund an unrelated deposit.
fn refund(ledger: &parking_lot::Mutex<SpendLedger>, spend: SpendEntry, id: &PixAddressId, amount: HoprBalance) {
    ledger.lock().release(spend);
    tracing::info!(
        ?id,
        %amount,
        "deposit moved no funds; its spend reservation is released"
    );
}

/// Whether a sweep that is due waits for cheaper gas.
///
/// Pure, and the whole rule: the loop, the tests and the documentation all read it here.
///
/// * `price` is the last gas price the poller read in wei, `None` when it is unknown — an unreachable endpoint must not
///   hold funds, so unknown fails open.
/// * The comparison is strict: a price of exactly `max_gas_price_gwei` gwei sweeps.
/// * `buffered` is how many keys are waiting. An empty buffer never waits, and at `max_batch` the batch is worth paying
///   any price for: `max_batch` caps how many keys are held back, so the next key is swept at whatever gas costs.
/// * `oldest` is how long the oldest of them has waited; at `max_deferral` it goes whatever the price is.
fn sweep_defers(price: Option<u128>, deferral: &SweepGasDeferral, buffered: usize, oldest: Duration) -> bool {
    let Some(price) = price else {
        return false;
    };
    buffered > 0
        && price > u128::from(deferral.max_gas_price_gwei) * 1_000_000_000
        && buffered < deferral.max_batch
        && oldest < deferral.max_deferral
}

/// A spawned task that stops with this value.
///
/// A bare [`tokio::task::JoinHandle`] detaches its task when dropped, and [`PixStrategy::run`] is
/// cancelled by dropping its future — MultiStrategy does that — so the gas poller would outlive the
/// loop and poll for the life of the runtime. [`Self::abort`] stops it explicitly before `run`
/// returns; dropping it covers the cancellation that never reaches that line.
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    fn abort(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort();
    }
}

/// What the gas poller published, or that it has stopped publishing.
enum GasPricePublication {
    /// A new reading; `None` when the read failed, which the decision treats as unknown.
    Read(Option<u128>),
    /// The poller is gone: its sender was dropped, so nothing more will arrive.
    Ended,
}

/// Resolves on the gas poller's next publication.
///
/// Never resolves when no poller runs, which is what makes it usable as a `select!` arm: the loop
/// then wakes on the recheck schedule alone.
///
/// [`GasPricePublication::Ended`] is what keeps a finished poller from spinning the loop: a closed
/// channel answers immediately on every poll, so the caller drops the receiver and this becomes
/// pending instead of ready.
async fn next_gas_publication(price: &mut Option<tokio::sync::watch::Receiver<Option<u128>>>) -> GasPricePublication {
    match price {
        Some(receiver) => match receiver.changed().await {
            // Only a new publication resolves this; the current value was already acted on.
            Ok(()) => GasPricePublication::Read(*receiver.borrow()),
            Err(_) => GasPricePublication::Ended,
        },
        None => std::future::pending().await,
    }
}

/// Sweep one drained buffer through the pool. The withdrawal counterpart of
/// [`flush_deposit_batch`]; see [`PixStrategyInner::detach_flush_withdrawals`] for why the loop
/// must not await it.
async fn flush_withdrawal_batch<D, K>(
    pool: D,
    safe_address: Address,
    in_flight_sweeps: Cache<PixAddressId, ()>,
    recovery_store: Option<PixRecoveryStore>,
    batch: Vec<(PixAddressId, PixDepositSecret)>,
) where
    // See [`flush_deposit_batch`].
    D: DepositPool<K> + Send + Sync + 'static,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    D::Error: Into<StrategyError>,
{
    let count = batch.len();
    if count == 0 {
        return;
    }

    if count == 1 {
        let (id, secret) = batch.into_iter().next().unwrap();
        let Ok(key) = key_from_secret::<K>(&secret) else {
            in_flight_sweeps.invalidate(&id);
            tracing::error!(?id, "stored recovery secret is not valid for this pool's scheme");
            return;
        };
        let result = pool
            .withdraw_deposit(&id, &key, safe_address, None)
            .await
            .map_err(Into::<StrategyError>::into);

        match result {
            Ok(_) => {
                in_flight_sweeps.invalidate(&id);
                if let Some(ref store) = recovery_store
                    && let Err(error) = store.remove(&id)
                {
                    tracing::error!(%error, ?id, "failed to remove the swept entry from the recovery store");
                }
                tracing::info!(?id, "single withdrawal flushed successfully");
                #[cfg(all(feature = "telemetry", not(test)))]
                METRIC_PIX_SWEEPS.increment(&[&pool_label(pool.pool_id())]);
            }
            Err(error) => {
                in_flight_sweeps.invalidate(&id);
                tracing::error!(%error, ?id, "single withdrawal flush failed");
            }
        }
    } else {
        // Each key travels with the id it belongs to, which is what `withdraw_multiple_deposits`
        // now takes. It used to take a bare `&[K]` alongside a separately built `Vec` of ids,
        // and results were matched back to ids by position — so a single unparseable secret
        // shortened the key list, shifted every later result, and attributed sweep outcomes to
        // the wrong allocations. That correlation is no longer expressible.
        let keys: Vec<(PixAddressId, K)> = batch
            .iter()
            .filter_map(|(id, secret)| match key_from_secret::<K>(secret) {
                Ok(key) => Some((*id, key)),
                Err(_) => {
                    tracing::error!(?id, "stored recovery secret is not valid for this pool's scheme");
                    in_flight_sweeps.invalidate(id);
                    None
                }
            })
            .collect();

        let attempted = keys.len();
        if attempted == 0 {
            tracing::error!(count, "no buffered withdrawal had a usable key, nothing to flush");
            return;
        }

        let result = pool
            .withdraw_multiple_deposits(&keys, safe_address)
            .await
            .map_err(Into::<StrategyError>::into);

        match result {
            Ok(outcomes) => {
                // Every attempted id is released whatever happened, so a later start can retry
                // one that did not move.
                for (id, _) in &keys {
                    in_flight_sweeps.invalidate(id);
                }

                // Keyed by the id in each outcome, not by position. `BatchOutcomes` carries the
                // allocation it belongs to, so nothing here has to assume the pool returned one
                // result per key in the order given — an assumption that, when this took a bare
                // `&[K]`, silently attributed sweep outcomes to the wrong allocations.
                let mut swept = 0u64;
                for outcome in outcomes {
                    match outcome {
                        Ok((id, _receipt)) => {
                            swept += 1;
                            if let Some(ref store) = recovery_store
                                && let Err(error) = store.remove(&id)
                            {
                                tracing::error!(%error, ?id, "failed to remove the swept entry from the recovery store");
                            }
                        }
                        // Keeps its persisted key, so the next start replays it.
                        Err(error) => {
                            let error: StrategyError = error.into();
                            tracing::error!(%error, "withdrawal within the batch failed");
                        }
                    }
                }
                // Only the items that actually moved funds are counted; the rest keep their
                // persisted key for a later retry. `attempted` is reported separately from
                // `count` so keys dropped above are visible rather than looking like failures.
                tracing::info!(count, attempted, swept, "batch withdrawal flushed");
                #[cfg(all(feature = "telemetry", not(test)))]
                METRIC_PIX_SWEEPS.increment_by(&[&pool_label(pool.pool_id())], swept);
            }
            Err(error) => {
                for (id, _) in &keys {
                    in_flight_sweeps.invalidate(id);
                }
                tracing::error!(%error, count, attempted, "batch withdrawal flush failed");
            }
        }
    }
}

/// Rebuild the pool's keypair from the 32 bytes the recovery store persists.
///
/// The store predates the typed pool and holds a bare [`PixDepositSecret`], which is the same
/// representation for every scheme — so this is where a secret belonging to a different curve
/// would surface, as a scalar that does not parse. Keeping the store untyped is deliberate: it
/// is a durable on-disk format, and 32 bytes is what it has always held.
fn key_from_secret<K>(secret: &PixDepositSecret) -> Result<K>
where
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32>,
{
    K::from_secret(secret.0.as_ref()).map_err(StrategyError::other)
}

/// Re-attempt the sweep for every persisted recovery entry.
///
/// Entries are swept sequentially. An entry whose deposit address is still empty fails
/// with [`StrategyError::CriteriaNotSatisfied`] and is deliberately left in the store, so
/// a deposit that lands later is picked up by a subsequent start rather than lost.
///
/// This is a free function rather than a method so that [`StrategyTrait::run`] can spawn it:
/// each sweep carries the pool's own retry budget, and running the whole store inline would
/// stop the strategy consuming PIX events for as long as that takes. `in_flight_sweeps` is a
/// [`Cache`], whose clones share state, so the guard still excludes a concurrent sweep of the
/// same id from the event loop.
async fn replay_pending_recoveries<D, K>(
    pool: D,
    store: PixRecoveryStore,
    in_flight_sweeps: Cache<PixAddressId, ()>,
    safe_address: Address,
) where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    D::Error: Into<StrategyError>,
{
    let entries = match store.iter() {
        Ok(entries) => entries,
        Err(error) => {
            tracing::error!(%error, "failed to iterate recovery store on startup");
            return;
        }
    };

    if entries.is_empty() {
        return;
    }

    tracing::info!(count = entries.len(), "replaying pending private key recoveries");

    for (id, secret) in entries {
        if in_flight_sweeps.contains_key(&id) {
            tracing::warn!(?id, "sweep already in flight for recovery replay entry, skipping");
            continue;
        }
        in_flight_sweeps.insert(id, ());

        let Ok(key) = key_from_secret::<K>(&secret) else {
            tracing::error!(?id, "stored recovery secret is not valid for this pool's scheme");
            continue;
        };
        let sweep_result = pool
            .withdraw_deposit(&id, &key, safe_address, None)
            .await
            .map_err(Into::<StrategyError>::into);

        match sweep_result {
            Ok(_) => {
                in_flight_sweeps.invalidate(&id);
                if let Err(error) = store.remove(&id) {
                    tracing::warn!(%error, ?id, "failed to remove swept entry from store");
                }
                tracing::info!(?id, "recovery replay completed");
            }
            Err(error) => {
                tracing::error!(%error, ?id, "recovery replay failed after max retries, giving up");
                in_flight_sweeps.invalidate(&id);
                // Leave the entry in the store for manual recovery.
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Display / Debug
// ---------------------------------------------------------------------------

impl<D, N, K> Display for PixStrategyInner<D, N, K>
where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        // The original pool keeps the name it had before a node could run several.
        match self.pool.pool_id() {
            PixPoolId::ORIGINAL => write!(f, "pix"),
            pool => write!(f, "pix-pool-{pool}"),
        }
    }
}

impl<D, N, K> Debug for PixStrategyInner<D, N, K>
where
    D: DepositPool<K>,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "PixStrategy({:?})", self.cfg)
    }
}

// ---------------------------------------------------------------------------
// Strategy trait impl
// ---------------------------------------------------------------------------

#[async_trait::async_trait]
impl<D, N, K> StrategyTrait for PixStrategyInner<D, N, K>
where
    D: DepositPool<K> + Clone + Send + Sync + 'static,
    K: Keypair<SecretLen = hopr_api::types::primitive::typenum::U32> + Send + Sync + 'static,
    K::Public: Into<PixDepositAddress>
        + TryFrom<PixDepositAddress>
        + Eq
        + std::hash::Hash
        + Clone
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    D::Error: Into<StrategyError>,
    N: ActionableEventSource + Send + Sync + 'static,
{
    /// Consume PIX events until the stream ends.
    ///
    /// Any persisted recovery entries are replayed in a task of their own rather than before
    /// the loop: a store holding many stranded entries would otherwise take the pool's full
    /// retry budget per entry with no PIX events consumed. The task is aborted once the loop
    /// exits — an interrupted replay loses nothing, because an entry is removed from the store
    /// only after its funds have moved.
    ///
    /// Ends as [`Self::shut_down`] describes: a funding that has begun always finishes, and one
    /// that has not begun when the stream closes is abandoned. May be called again on the same
    /// strategy; the next run funds again.
    async fn run(&mut self) -> Result<()> {
        // From here on there is an event loop to keep responsive, so no flush may be awaited on
        // it — including the one a zero buffer period triggers from inside a handler. See
        // `detach_flushes`.
        self.detach_flushes = true;
        // A fresh signal, not a reset: dropping the old sender stops what the previous run left in flight.
        self.funding_stop = tokio::sync::watch::channel(false).0;

        // Every strategy of a node sees every PIX event. Another pool's event is dropped here, with this
        // strategy's copy of its reply channel, so it reaches neither the handler nor the flush deadlines.
        let pool_id = self.pool.pool_id();
        let mut event_stream = self
            .node
            .subscribe_to_actionable_events(Some(&[ActionableEventDiscriminant::Pix]))
            .map_err(|e| StrategyError::Other(anyhow::anyhow!(e)))?
            .filter_map(move |event| {
                futures::future::ready(event.try_as_pix().filter(|event| {
                    let is_own = event.pool() == pool_id;
                    if !is_own {
                        tracing::trace!(pool = %pool_id, event_pool = %event.pool(), "pix event of another deposit pool, skipping");
                    }
                    is_own
                }))
            });

        // Only now that there is a strategy to fund for: a failed subscription returns above, and
        // a task spawned before it would still have debited the Safe. A lazy policy — the default —
        // funds at the first deposit's flush instead, so an idle node never touches the Safe.
        if self.cfg.funding.as_ref().is_some_and(|policy| policy.fund_at_startup) {
            self.detach_funding();
        }

        let replay = self.recovery_store.clone().map(|store| {
            hopr_utils::runtime::prelude::spawn(replay_pending_recoveries(
                self.pool.clone(),
                store,
                self.in_flight_sweeps.clone(),
                self.safe_address,
            ))
        });

        // The gas price a sweep deferral decides on, read off the loop: a chain call on the loop
        // would stall every PIX event for as long as it takes, and `DepositDataRequest` has three
        // seconds. Aborted with the replay below, so it never outlives the loop.
        let (gas_poller, mut gas_price) = match self.cfg.sweep_gas_deferral.as_ref().zip(self.sweep_gas_price.clone()) {
            Some((deferral, source)) => {
                let period = deferral.recheck_period;
                let (publisher, subscriber) = tokio::sync::watch::channel(None);
                let poller = hopr_utils::runtime::prelude::spawn(async move {
                    let mut ticks = tokio::time::interval(period);
                    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        ticks.tick().await;
                        // Bounded by one recheck: a read that hangs would otherwise keep the last
                        // price — and with it a hold — alive for as long as it hangs, and a read
                        // that is slower than the recheck has nothing current to say anyway.
                        let price = match tokio::time::timeout(period, source.gas_price_wei()).await {
                            Ok(Ok(price)) => Some(price),
                            Ok(Err(error)) => {
                                // Published as unknown, which fails open: an endpoint outage must
                                // not hold funds, and the reason belongs in the log.
                                tracing::warn!(%error, "could not read the gas price; sweeps are not deferred");
                                None
                            }
                            Err(_) => {
                                tracing::warn!(
                                    ?period,
                                    "the gas price read did not answer in time; sweeps are not deferred"
                                );
                                None
                            }
                        };
                        if publisher.send(price).is_err() {
                            break;
                        }
                    }
                });
                (Some(AbortOnDrop::new(poller)), Some(subscriber))
            }
            None => (None, None),
        };
        // Mirrors the last published price. A plain copy, so no `select!` arm holds a borrow of
        // the channel across the handler.
        let mut latest_price: Option<u128> = None;

        // Debounce deadlines. `None` = not armed (no items buffered).
        let mut deposit_flush_at: Option<tokio::time::Instant> = None;
        let mut withdrawal_flush_at: Option<tokio::time::Instant> = None;
        // Ticks only with a policy; a tick retries only while a refill is owed.
        let mut refill_retry_at = self
            .cfg
            .funding
            .as_ref()
            .map(|_| tokio::time::Instant::now() + REFILL_RETRY_PERIOD);

        loop {
            let sleep_deadline = [deposit_flush_at, withdrawal_flush_at, refill_retry_at]
                .iter()
                .filter_map(|&d| d)
                .min()
                .map(|d| d.max(tokio::time::Instant::now()));

            if let Some(deadline) = sleep_deadline {
                let sleep = tokio::time::sleep_until(deadline);
                tokio::pin!(let sleep = sleep;);

                tokio::select! {
                    biased;
                    maybe = event_stream.next() => {
                        if let Some(event) = maybe {
                            let buffered = self.withdrawal_buffer.len();
                            if let Err(error) = self.on_pix_event(event).await {
                                tracing::error!(%error, "pix event failed");
                            }
                            // Debounce: reset deadline when a new event arrives.
                            if !self.deposit_buffer.is_empty() {
                                deposit_flush_at = Some(tokio::time::Instant::now() + self.cfg.deposit_buffer_period);
                            }
                            // A ready stream wins this `biased` select every time — over the price
                            // arm as well as over the sleep arm — so a published price and a
                            // deadline that is already due are both handled here, on the event
                            // that let the loop run at all; see `sync_gas_price` and
                            // `service_withdrawal_deadline`.
                            let now = tokio::time::Instant::now();
                            self.sync_gas_price(&mut gas_price, &mut latest_price, &mut withdrawal_flush_at, now);
                            // Only a key that was actually buffered re-arms the withdrawal
                            // deadline; see `arm_withdrawal_flush`.
                            if self.withdrawal_buffer.len() > buffered {
                                self.arm_withdrawal_flush(&mut withdrawal_flush_at, now, latest_price);
                            }
                            self.service_withdrawal_deadline(&mut withdrawal_flush_at, now, latest_price);
                        } else {
                            break;
                        }
                    }
                    publication = next_gas_publication(&mut gas_price) => match publication {
                        GasPricePublication::Read(price) => {
                            latest_price = price;
                            // Only a deferred buffer acts on a reading: while the buffer is still
                            // debouncing, `withdrawal_buffer_period` decides, and a reading must
                            // not cut it short. A deferred one sweeps as soon as gas is cheap
                            // rather than at the next recheck, which may be a whole period away.
                            let now = tokio::time::Instant::now();
                            if self.withdrawal_deferred && !self.sweep_waits(price, now) {
                                withdrawal_flush_at = Some(now);
                            }
                        }
                        GasPricePublication::Ended => {
                            // The poller is gone. Drop the receiver so this arm is inert instead
                            // of ready on every poll, and forget the stale price: the decision
                            // fails open on an unknown one, so a deferred sweep goes now.
                            gas_price = None;
                            latest_price = None;
                            if self.withdrawal_deferred {
                                withdrawal_flush_at = Some(tokio::time::Instant::now());
                            }
                        }
                    },
                    _ = &mut sleep => {
                        // At least one deadline elapsed — hand off the ready buffers. Detached
                        // rather than awaited: the pool call carries its own retry budget, and
                        // waiting for it here is waiting with the event stream unread. The
                        // buffers are still drained synchronously, so the next iteration sees
                        // them empty and nothing is flushed twice.
                        let now = tokio::time::Instant::now();
                        if deposit_flush_at.is_some_and(|d| d <= now) {
                            self.detach_flush_deposits();
                            deposit_flush_at = None;
                        }
                        self.service_withdrawal_deadline(&mut withdrawal_flush_at, now, latest_price);
                        if refill_retry_at.is_some_and(|d| d <= now) {
                            let is_owed = self.refill_owed.load(Ordering::Relaxed);
                            // A held gate is a funding or flush in progress; it updates `refill_owed` itself.
                            let is_idle = self.funding_gate.try_lock().is_some();
                            if is_owed && is_idle {
                                self.detach_funding();
                            }
                            refill_retry_at = Some(now + REFILL_RETRY_PERIOD);
                        }
                    }
                }
            } else {
                match event_stream.next().await {
                    Some(event) => {
                        let buffered = self.withdrawal_buffer.len();
                        if let Err(error) = self.on_pix_event(event).await {
                            tracing::error!(%error, "pix event failed");
                        }
                        if !self.deposit_buffer.is_empty() {
                            deposit_flush_at = Some(tokio::time::Instant::now() + self.cfg.deposit_buffer_period);
                        }
                        // As in the `select!` arm: only a growth re-arms the withdrawal deadline.
                        // This branch has no price or sleep arm to run first, so it reads what the
                        // poller published before deciding; without that, the first event after a
                        // start — or after a quiet spell — would decide on a price it never read.
                        let now = tokio::time::Instant::now();
                        self.sync_gas_price(&mut gas_price, &mut latest_price, &mut withdrawal_flush_at, now);
                        if self.withdrawal_buffer.len() > buffered {
                            self.arm_withdrawal_flush(&mut withdrawal_flush_at, now, latest_price);
                        }
                        // Arming can make the deadline due at once — a batch limit reached, or a
                        // zero buffer period — and the next iteration's `select!` would still take
                        // a ready event stream before its sleep arm, so service it here.
                        self.service_withdrawal_deadline(&mut withdrawal_flush_at, now, latest_price);
                    }
                    None => break,
                }
            }
        }

        self.shut_down().await;

        if let Some(replay) = replay {
            replay.abort();
        }
        if let Some(mut poller) = gas_poller {
            poller.abort();
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// Gated on the secp pairing rather than plain `test`: every case here drives a real
// `NonAnonymousDepositPool` against a stub chain, so they exercise the pool as much as the
// strategy. The bjj pairing has no equivalent here because `CurvyDepositPool` settles in a Curvy
// deployment the stub chain does not model; it is tested in its own module over a scripted note
// index. The engine-level cases here are the ones worth generalising over `PoolKeypair` if that
// ever changes, rather than duplicating.
#[cfg(all(test, feature = "strategy-pix-test"))]
mod tests {
    use std::{num::NonZeroU32, sync::Arc, time::Duration as StdDuration};

    use anyhow::Context;
    use futures::{StreamExt, channel::mpsc};
    use hex_literal::hex;
    use hopr_api::{
        chain::{
            AccountSelector, ChainEvents, ChainReadAccountOperations, ChainReadChannelOperations, ChainValues,
            ChainWriteAccountOperations, DepositPool, HoprChainApi, PoolTransferSource,
        },
        node::{
            ActionableEvent, ActionableEventDiscriminant, ActionableEventSource, ComponentStatus,
            ComponentStatusReporter, EventWaitResult, HasChainApi, NodeOnchainIdentity, PixAddressId,
            PixDepositAddressReceived, PixDepositData, PixDepositDataRequest, PixEvent, PixPoolId,
        },
        types::{
            crypto::{
                keypairs::Keypair,
                prelude::{ChainKeypair, OffchainKeypair},
            },
            crypto_random::Randomizable,
            internal::prelude::{AccountEntry, AccountType, HoprPseudonym},
            primitive::prelude::{Address, HoprBalance, XDaiBalance},
        },
    };
    use tokio::time::timeout;

    use super::{
        PixStrategy, PixStrategyConfig, PixStrategyInner, SPEND_LEDGER_CAPACITY, SpendLedger, SweepGasDeferral,
        flush_deposit_batch, report_deposit_flush_failure, sweep_defers,
    };
    use crate::{
        errors::StrategyError,
        pix::{
            ByteDepositData,
            pools::plain::{DEPOSIT_MARKER_PAYLOAD, EthDepositKey, NonAnonymousDepositPool},
            recovery_store::PixRecoveryStore,
        },
        testing::{BlokliTestClient, BlokliTestStateBuilder, FullStateEmulator, TestChainConnector},
    };

    lazy_static::lazy_static! {
        static ref BOB_KP: ChainKeypair = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        )).expect("lazy static keypair");

        static ref ALICE: Address = hex!("18f8ae833c85c51fbeba29cef9fbfb53b3bad950").into();
        static ref BOB: Address = BOB_KP.public().to_address();
        static ref CHRIS: Address = hex!("b6021e0860dd9d96c9ff0a73e2e5ba3a466ba234").into();
    }

    const MODULE_ADDRESS: [u8; 20] = [1u8; 20];

    /// A fresh allocation id at `ssa_index`, with a random session behind it.
    ///
    /// Random per call, so two ids only collide if they are meant to: tests that need the same
    /// allocation twice reuse one value rather than rebuilding it.
    fn pix_id(ssa_index: u32) -> PixAddressId {
        PixAddressId::new(
            &HoprPseudonym::random(),
            NonZeroU32::new(ssa_index).expect("ssa index must be non-zero"),
        )
    }

    /// The wire payload `NonAnonymousDepositPool` generates and accepts, filed under `id`.
    ///
    /// Every test here drives that pool, so this is what an event has to carry for the deposit to
    /// be settled rather than refused — see `plain::DEPOSIT_MARKER_PAYLOAD`.
    ///
    /// `id` has to be the same value the event carries, so callers bind it to a local first rather
    /// than calling `pix_id` twice — [`pix_id`] is random per call.
    fn pool_deposit_data(id: PixAddressId) -> PixDepositData {
        PixDepositData::new(PixPoolId::ORIGINAL, id, DEPOSIT_MARKER_PAYLOAD)
    }

    /// Registers the node account with **itself** as its Safe, and credits that account.
    ///
    /// [`ChainNode::identity`] reports `safe_address == node_address`, while
    /// `with_generated_accounts` derives a *distinct* Safe per account. Left to disagree, a deposit
    /// would be gated on one account's balance and settled out of another's — which is exactly the
    /// class of defect this module's payer handling exists to prevent, so the two are made to
    /// agree rather than papered over in the assertions.
    ///
    /// Tests that genuinely need the node and its Safe to be different accounts live in
    /// `pix::pools::plain`, whose fixture keeps them apart on purpose.
    fn with_self_safed_node(
        builder: BlokliTestStateBuilder,
        node: Address,
        key_id: u32,
        balance: HoprBalance,
    ) -> BlokliTestStateBuilder {
        // Derived from the address rather than random: these fixtures feed snapshot assertions,
        // and a fresh packet key each run would never match twice.
        let packet_key =
            OffchainKeypair::from_secret(hopr_api::types::crypto::types::Hash::create(&[node.as_ref()]).as_ref())
                .expect("offchain keypair creation cannot fail");

        builder
            .with_accounts([(
                AccountEntry {
                    public_key: *packet_key.public(),
                    chain_addr: node,
                    entry_type: AccountType::NotAnnounced,
                    safe_address: Some(node),
                    key_id: key_id.into(),
                },
                balance,
                XDaiBalance::new_base(1),
            )])
            // `with_accounts` credits the Safe and zeroes the node's own token balance, then
            // zeroes the Safe's xDai. Both writes land on this one account, so the float and the
            // gas have to be put back afterwards.
            .with_balances([(node, balance)])
            .with_balances([(node, XDaiBalance::new_base(1))])
    }

    struct ChainNode<C>(C);

    impl<C> HasChainApi for ChainNode<C>
    where
        C: HoprChainApi + ChainReadChannelOperations + ComponentStatusReporter + Clone + Send + Sync + 'static,
    {
        type ChainApi = C;
        type ChainError = <C as HoprChainApi>::ChainError;

        fn identity(&self) -> &NodeOnchainIdentity {
            static IDENTITY: std::sync::OnceLock<NodeOnchainIdentity> = std::sync::OnceLock::new();
            IDENTITY.get_or_init(|| {
                let me = *self.0.me();
                NodeOnchainIdentity {
                    node_address: me,
                    safe_address: me,
                    module_address: MODULE_ADDRESS.into(),
                }
            })
        }

        fn chain_api(&self) -> &C {
            &self.0
        }

        fn status(&self) -> ComponentStatus {
            self.0.component_status()
        }

        fn wait_for_on_chain_event<F>(
            &self,
            _: F,
            _: String,
            _: std::time::Duration,
        ) -> EventWaitResult<<C as HoprChainApi>::ChainError, <C as HoprChainApi>::ChainError>
        where
            F: Fn(&hopr_api::chain::ChainEvent) -> bool + Send + Sync + 'static,
        {
            unimplemented!()
        }
    }

    impl<C> ActionableEventSource for ChainNode<C>
    where
        C: ChainEvents + Send + Sync + 'static,
    {
        fn subscribe_to_actionable_events(
            &self,
            _: Option<&[ActionableEventDiscriminant]>,
        ) -> std::result::Result<futures::stream::BoxStream<'static, ActionableEvent>, String> {
            Ok(self
                .0
                .subscribe()
                .map_err(|e| e.to_string())?
                .map(ActionableEvent::Chain)
                .boxed())
        }
    }

    async fn register_test_safe<C>(cc: &C, addr: Address) -> anyhow::Result<()>
    where
        C: HoprChainApi + ChainReadAccountOperations + ChainWriteAccountOperations,
    {
        let account = cc
            .stream_accounts(AccountSelector::default().with_chain_key(addr))?
            .next()
            .await
            .context("no account")?;
        let safe = account.safe_address.context("no safe")?;
        cc.register_safe(&safe).await?.await?;
        Ok(())
    }

    /// Pool config with the retry budgets zeroed.
    ///
    /// Every test using this helper asserts on the outcome of a single attempt, so retrying
    /// would only add real backoff sleeps to the suite. Tests that are *about* retrying use
    /// [`pool_cfg_with_retries`].
    fn pool_cfg(t: StdDuration, g: XDaiBalance) -> crate::pix::pools::plain::NonAnonymousDepositPoolConfig {
        pool_cfg_with_retries(t, g, 0, 0)
    }

    fn pool_cfg_with_retries(
        t: StdDuration,
        g: XDaiBalance,
        max_deposit_retries: usize,
        max_sweep_retries: usize,
    ) -> crate::pix::pools::plain::NonAnonymousDepositPoolConfig {
        crate::pix::pools::plain::NonAnonymousDepositPoolConfig {
            max_deposit_tracking_time: t,
            gas_xdai_per_sweep: g,
            max_deposit_retries,
            max_sweep_retries,
            ..Default::default()
        }
    }

    /// Helper to query a HOPR balance from the chain connector through ChainValues.
    async fn hopr_balance(cc: &impl ChainValues, addr: Address) -> anyhow::Result<HoprBalance> {
        ChainValues::balance(cc, addr).await.map_err(Into::into)
    }

    // ── Tests ──────────────────────────────────────────────────────

    #[test_log::test(tokio::test)]
    async fn test_deposit_address_received_notifies_on_balance_arrival() -> anyhow::Result<()> {
        let target = HoprBalance::new_base(100);
        let addr: Address = [0x99u8; 20].into();
        let (tx, mut rx) = mpsc::channel::<(hopr_api::node::PixAddressId, HoprBalance)>(1);

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_balances([(addr, target)])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let id = pix_id(1);
        s.on_pix_event(PixEvent::DepositAddressReceived(PixDepositAddressReceived::new(
            id,
            addr.into(),
            100,
            pool_deposit_data(id),
            tx,
        )))
        .await?;
        let n = timeout(StdDuration::from_secs(10), rx.next())
            .await?
            .context("no notification")?;
        assert_eq!(n.1, target);
        Ok(())
    }

    /// The Safe funds the plain pool, so it takes no top-up and reports the Safe's wxHOPR.
    #[test_log::test(tokio::test)]
    async fn test_plain_pool_funding_is_the_safe() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        );

        assert!(
            !pool.accepts_funding(),
            "a pool whose funding is the Safe has nothing to move value into"
        );
        assert!(
            pool.fund(HoprBalance::new_base(10)).await.is_err(),
            "funding the plain pool must be refused rather than reported as done"
        );
        assert_eq!(
            pool.available_balance().await?,
            hopr_balance(&*cc, *BOB).await?,
            "the funding this pool reports is the Safe's wxHOPR"
        );
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_new_deposit_address_withdraws_to_deposit_address() -> anyhow::Result<()> {
        let da: Address = [0x42u8; 20].into();
        let sim = BlokliTestStateBuilder::default().with_generated_accounts(
            &[&*ALICE, &*CHRIS],
            false,
            XDaiBalance::new_base(1),
            HoprBalance::new_base(1000),
        );
        let sim = with_self_safed_node(sim, *BOB, 9, HoprBalance::new_base(1000))
            // `deposit_funds_to` reads the destination balance before transferring, and the
            // stub chain has no entry for an address that was never funded.
            .with_balances([(da, HoprBalance::zero())])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let snap = sim.snapshot();
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let bb: HoprBalance = hopr_balance(&*cc, *BOB).await?;
        let id = pix_id(1);
        s.on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            da.into(),
            20,
            pool_deposit_data(id),
        )))
        .await?;
        s.flush_deposits().await;
        assert_eq!(hopr_balance(&*cc, *BOB).await?, bb - HoprBalance::new_base(20));
        assert_eq!(hopr_balance(&*cc, da).await?, HoprBalance::new_base(20));
        insta::assert_yaml_snapshot!(*snap.refresh(), { ".chain_info.contract_addresses" => "[contract_addresses]" });
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_new_deposit_address_rejects_when_exceeds_max_ssa_allocation() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(10),
            max_ssa_allocation: HoprBalance::new_base(50),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let id = pix_id(1);
        let r = s
            .on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
                id,
                Address::from([0x42u8; 20]).into(),
                10,
                pool_deposit_data(id),
            )))
            .await;
        assert!(matches!(r, Err(StrategyError::CriteriaNotSatisfied)));
        Ok(())
    }

    /// Deposit data this pool cannot read must stop the deposit, not be dropped on the way past.
    ///
    /// `NonAnonymousDepositPool` accepts exactly `DEPOSIT_MARKER_PAYLOAD`; anything else means the
    /// Entry and this node's pool disagree on the payload format — the same class of mismatch as a
    /// wrong curve. Settling anyway would be the silent failure the check exists to prevent, so the
    /// assertion that matters is that the destination is *not* funded.
    ///
    /// The rejection happens inside the pool rather than at the `PixDepositData` conversion, which
    /// is shared by every pool and so cannot know what any one of them reads. That puts it after
    /// the event is buffered, which is why `on_pix_event` itself returns `Ok`: `flush_deposits`
    /// reports the pool's error through the log and the failure metric rather than through its
    /// return value.
    ///
    /// The in-flight destination guard must not survive the rejection: a corrected peer retrying
    /// the same address has to get through, which the second half of the test exercises directly.
    #[rstest::rstest]
    #[case::awaited(false)]
    #[case::detached(true)]
    #[test_log::test(tokio::test)]
    async fn test_new_deposit_address_does_not_settle_unreadable_deposit_data(
        #[case] detached: bool,
    ) -> anyhow::Result<()> {
        let dest_addr = Address::from([0x42u8; 20]);
        let sim = BlokliTestStateBuilder::default().with_generated_accounts(
            &[&*ALICE, &*CHRIS],
            false,
            XDaiBalance::new_base(1),
            HoprBalance::new_base(1000),
        );
        let sim = with_self_safed_node(sim, *BOB, 9, HoprBalance::new_base(1000))
            // `deposit_funds_to` reads the destination balance before transferring, and the
            // stub chain has no entry for an address that was never funded.
            .with_balances([(dest_addr, HoprBalance::zero())])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(1000),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        s.detach_flushes = detached;

        let id = pix_id(1);
        s.on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            dest_addr.into(),
            10,
            PixDepositData::new(PixPoolId::ORIGINAL, id, vec![0xde, 0xad, 0xbe, 0xef]),
        )))
        .await?;
        tokio::time::timeout(StdDuration::from_secs(10), async {
            while s.in_flight_destinations.contains_key(&dest_addr) {
                tokio::time::sleep(StdDuration::from_millis(20)).await;
            }
        })
        .await?;

        assert_eq!(
            hopr_balance(&*cc, dest_addr).await?,
            HoprBalance::zero(),
            "a payload this pool cannot read must not be settled"
        );
        assert!(
            !s.processed_deposits.contains_key(&id),
            "a refused deposit must not be recorded as processed"
        );
        assert!(s.deposit_buffer.is_empty(), "a refused deposit must not stay buffered");
        assert!(
            !s.in_flight_destinations.contains_key(&dest_addr),
            "the destination must be freed so a corrected retry can get through"
        );

        // The payload is the only thing that differed, so the same allocation and the same
        // destination now settle — which is what makes the assertions above about the payload
        // rather than about the deposit path being broken in some unrelated way.
        s.on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            dest_addr.into(),
            10,
            pool_deposit_data(id),
        )))
        .await?;
        tokio::time::timeout(StdDuration::from_secs(10), async {
            while !s.processed_deposits.contains_key(&id) {
                tokio::time::sleep(StdDuration::from_millis(20)).await;
            }
        })
        .await?;

        assert_eq!(
            hopr_balance(&*cc, dest_addr).await?,
            HoprBalance::new_base(10),
            "the corrected retry must settle"
        );
        Ok(())
    }

    /// Deposit data filed under a different allocation than the address it arrived with is refused.
    ///
    /// `PixDepositData` carries its own id, so this event has two — and if they disagree, the pool
    /// would be told to settle against one allocation using a payload describing another. Refused
    /// before any funds move, and, as with an unreadable payload, without leaving the destination
    /// marked in flight.
    #[test_log::test(tokio::test)]
    async fn test_new_deposit_address_rejects_deposit_data_for_another_allocation() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let node = Arc::new(ChainNode(Arc::new(cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(1000),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        let dest_addr = Address::from([0x43u8; 20]);
        let r = s
            .on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
                pix_id(1),
                dest_addr.into(),
                10,
                // A well-formed, readable, *empty* payload — it is only the id that is wrong, so
                // this cannot be mistaken for the payload-format rejection above.
                pool_deposit_data(pix_id(2)),
            )))
            .await;

        assert!(
            matches!(r, Err(StrategyError::GeneralError(_))),
            "deposit data for another allocation must be rejected, got {r:?}"
        );
        assert!(
            s.deposit_buffer.is_empty(),
            "a rejected event must not leave a deposit buffered"
        );
        assert!(
            !s.in_flight_destinations.contains_key(&dest_addr),
            "the destination must stay free so a corrected retry can get through"
        );
        Ok(())
    }

    /// The Exit asks for deposit data and gets exactly one payload per requested allocation.
    ///
    /// Both bundled pools carry nothing, so every payload is empty but for its id — what is under
    /// test is the routing: one payload per id, each filed under the id that was asked for, and the
    /// channel closed afterwards so the Exit can tell the set is complete. The handler is spawned,
    /// hence the timeout on the read rather than a bare `next()`.
    #[test_log::test(tokio::test)]
    async fn test_deposit_data_request_answers_every_requested_allocation() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let node = Arc::new(ChainNode(Arc::new(cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(1000),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        let requested = vec![pix_id(1), pix_id(2), pix_id(3)];
        // Unbuffered, so a handler that sent everything before yielding would deadlock against a
        // receiver that is only read after `on_pix_event` returns — which is exactly the shape a
        // spawned handler must survive.
        let (tx, rx) = mpsc::channel(0);

        s.on_pix_event(PixEvent::DepositDataRequest(PixDepositDataRequest::new(
            PixPoolId::ORIGINAL,
            requested.clone(),
            tx,
        )))
        .await?;

        let delivered: Vec<_> = timeout(StdDuration::from_secs(10), rx.collect()).await?;

        assert_eq!(
            delivered.iter().map(|d| d.id).collect::<Vec<_>>(),
            requested,
            "one payload per requested allocation, in the order asked"
        );
        assert!(
            delivered.iter().all(|d| *d.data == DEPOSIT_MARKER_PAYLOAD),
            "every payload must be the marker the receiving pool checks for"
        );
        Ok(())
    }

    /// A request the Exit has abandoned does not keep the strategy generating.
    ///
    /// Dropping the receiver is the only signal that the Exit gave up, and the send failure it
    /// causes has to end the batch rather than be logged once per remaining id.
    #[test_log::test(tokio::test)]
    async fn test_deposit_data_request_stops_when_the_receiver_is_gone() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let node = Arc::new(ChainNode(Arc::new(cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(1000),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        let (tx, rx) = mpsc::channel(0);
        drop(rx);

        // The event itself still succeeds: the handler is spawned, so the failure is the task's and
        // is reported through the log. What must not happen is a hang or a panic.
        s.on_pix_event(PixEvent::DepositDataRequest(PixDepositDataRequest::new(
            PixPoolId::ORIGINAL,
            vec![pix_id(1), pix_id(2)],
            tx,
        )))
        .await?;

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_unusable_secret_releases_the_in_flight_sweep_guard() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let id = pix_id(1);
        // Buffer a sweep with an invalid secret — on_pix_event succeeds.
        s.on_pix_event(PixEvent::PrivateKeyRecovered(
            hopr_api::node::PixPrivateKeyRecovered::new(
                PixPoolId::ORIGINAL,
                id,
                hopr_api::chain::PixDepositSecret(
                    hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").into(),
                ),
            ),
        ))
        .await?;
        // Flush should fail with the invalid secret and release the guard.
        s.flush_withdrawals().await;
        assert!(!s.in_flight_sweeps.contains_key(&id));
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_private_key_recovered_withdraws_to_safe() -> anyhow::Result<()> {
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let rkp = ChainKeypair::from_secret(&rk)?;
        let ra = rkp.public().to_address();
        let rib = HoprBalance::new_base(50);

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_balances([(ra, rib)])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let snap = sim.snapshot();
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        register_test_safe(&connector, *BOB).await?;
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        s.on_pix_event(PixEvent::PrivateKeyRecovered(
            hopr_api::node::PixPrivateKeyRecovered::new(
                PixPoolId::ORIGINAL,
                pix_id(1),
                hopr_api::chain::PixDepositSecret(rk.into()),
            ),
        ))
        .await?;
        s.flush_withdrawals().await;
        assert!(hopr_balance(&*cc, ra).await?.is_zero());
        assert!(hopr_balance(&*cc, *BOB).await? >= rib);
        insta::assert_yaml_snapshot!(*snap.refresh(), { ".chain_info.contract_addresses" => "[contract_addresses]" });
        Ok(())
    }

    /// The Blokli figure is a decimal wei string; unstated and unparseable are both "unknown",
    /// which the decision treats as a reason to sweep rather than to wait.
    #[test]
    fn a_gas_price_is_read_as_a_decimal_wei_amount() {
        assert_eq!(super::gas_price_wei_from(Some("1000000000")).unwrap(), 1_000_000_000);
        assert_eq!(super::gas_price_wei_from(Some(" 42 ")).unwrap(), 42);

        assert!(super::gas_price_wei_from(None).is_err(), "unstated is unknown");
        for unusable in ["", "1.5 gwei", "30gwei", "-1", "0x10", "n/a"] {
            assert!(
                super::gas_price_wei_from(Some(unusable)).is_err(),
                "{unusable:?} is not a wei amount"
            );
        }
    }

    /// The source reads that figure out of the same Blokli client the pool uses.
    #[test_log::test(tokio::test)]
    async fn the_blokli_gas_price_source_reads_the_chain_info() -> anyhow::Result<()> {
        use super::SweepGasPriceSource as _;

        let client = BlokliTestStateBuilder::default().build_dynamic_client(MODULE_ADDRESS.into());
        let source = super::BlokliSweepGasPrice::new(Arc::new(client));
        assert_eq!(
            source.gas_price_wei().await?,
            1_000_000_000,
            "the emulator's chain info prices gas at one gwei"
        );
        Ok(())
    }

    /// The rule, as one table: only a known price above the threshold, with room left in the batch
    /// and time left before the deadline, holds a sweep back.
    #[test]
    fn sweep_defers_only_while_it_is_expensive_and_still_worth_waiting() {
        let deferral = SweepGasDeferral {
            max_gas_price_gwei: 30,
            max_deferral: StdDuration::from_secs(600),
            max_batch: 3,
            recheck_period: StdDuration::from_secs(10),
        };
        let threshold = 30_000_000_000_u128;

        assert!(sweep_defers(Some(threshold + 1), &deferral, 1, StdDuration::ZERO));
        assert!(
            !sweep_defers(Some(threshold), &deferral, 1, StdDuration::ZERO),
            "the comparison is strict: exactly the maximum sweeps"
        );
        assert!(!sweep_defers(Some(threshold - 1), &deferral, 1, StdDuration::ZERO));
        assert!(
            !sweep_defers(None, &deferral, 1, StdDuration::ZERO),
            "an unknown price fails open"
        );
        assert!(
            !sweep_defers(Some(threshold + 1), &deferral, 3, StdDuration::ZERO),
            "a full batch is worth sweeping at any price"
        );
        assert!(sweep_defers(
            Some(threshold + 1),
            &deferral,
            2,
            StdDuration::from_secs(599)
        ));
        assert!(
            !sweep_defers(Some(threshold + 1), &deferral, 2, StdDuration::from_secs(600)),
            "at the deadline the oldest key goes whatever gas costs"
        );
        assert!(
            !sweep_defers(Some(threshold + 1), &deferral, 0, StdDuration::ZERO),
            "nothing buffered is nothing to defer, and no oldest key to measure"
        );
    }

    /// The stanza's own limits: a recheck longer than the deferral it serves would hold a sweep
    /// past its deadline, and a batch of zero could never be reached.
    #[test]
    fn a_deferral_stanza_is_validated_against_itself() -> anyhow::Result<()> {
        let cfg =
            |json: &str| -> anyhow::Result<PixStrategyConfig> { Ok(serde_json::from_str::<PixStrategyConfig>(json)?) };

        // The minimum stanza: only the threshold is required, and the rest defaults.
        let minimal = cfg(r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30}}"#)?;
        let deferral = minimal.sweep_gas_deferral.expect("the stanza is set");
        assert_eq!(deferral.max_deferral, StdDuration::from_secs(1800));
        assert_eq!(deferral.max_batch, 10);
        assert_eq!(deferral.recheck_period, StdDuration::from_secs(60));
        StrategyError::validate_config(&minimal)?;

        // Off by default, and off means the current behaviour exactly.
        assert_eq!(PixStrategyConfig::default().sweep_gas_deferral, None);
        assert_eq!(cfg(r#"{"price_per_byte":"1 wxHOPR"}"#)?.sweep_gas_deferral, None);

        for (json, why) in [
            (r#"{"sweep_gas_deferral":{}}"#, "a threshold is required"),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":0}}"#,
                "zero gwei defers nothing and says nothing",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_batch":0}}"#,
                "a batch of zero is never reached",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_deferral":"0s"}}"#,
                "a deferral of nothing is not a deferral",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"recheck_period":"0s"}}"#,
                "a recheck of nothing is a busy loop",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_deferral":"10s","recheck_period":"30s"}}"#,
                "a recheck longer than the deferral holds a sweep past its deadline",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_batch":1001}}"#,
                "the batch limit is bounded",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_deferral":"366d"}}"#,
                "a deferral longer than a year is refused",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_deferral":"18446744073709551615s"}}"#,
                "the largest duration a `u64` can name is refused: its deadline would overflow the clock",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_deferral":"366d","recheck_period":"366d"}}"#,
                "a recheck longer than a year is refused",
            ),
            (
                r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_deferral_seconds":10}}"#,
                "an unknown key is refused rather than ignored",
            ),
        ] {
            let parsed = cfg(json);
            let refused = match parsed {
                Err(_) => true,
                Ok(cfg) => StrategyError::validate_config(&cfg).is_err(),
            };
            assert!(refused, "{why}: {json}");
        }

        // A recheck equal to the deferral is allowed: both are at least a second, and the deadline
        // is reached on the last one.
        StrategyError::validate_config(&cfg(
            r#"{"sweep_gas_deferral":{"max_gas_price_gwei":30,"max_deferral":"1s","recheck_period":"1s"}}"#,
        )?)?;
        Ok(())
    }

    /// A gas price the test sets by hand; `None` is an unreadable endpoint.
    struct ScriptedGasPrice(Arc<parking_lot::Mutex<Option<u128>>>);

    #[async_trait::async_trait]
    impl super::SweepGasPriceSource for ScriptedGasPrice {
        async fn gas_price_wei(&self) -> anyhow::Result<u128> {
            self.0.lock().ok_or_else(|| anyhow::anyhow!("the script has no price"))
        }
    }

    /// A pool that records the sweeps it is asked for, and succeeds at them.
    ///
    /// The sweep path is all this test cares about, so every deposit-side call is a wiring mistake
    /// and panics rather than returning something plausible.
    struct SweepProbePool {
        swept: Arc<parking_lot::Mutex<Vec<PixAddressId>>>,
    }

    #[async_trait::async_trait]
    impl DepositPool<EthDepositKey> for SweepProbePool {
        type Error = StrategyError;
        type PoolDepositData = crate::pix::ByteDepositData;
        type Receipt = ();

        fn pool_id(&self) -> PixPoolId {
            PixPoolId::ORIGINAL
        }

        async fn generate_deposit_data(
            &self,
            _id: &PixAddressId,
        ) -> std::result::Result<Self::PoolDepositData, StrategyError> {
            unreachable!("a sweep generates no deposit data")
        }

        async fn fund(&self, _amount: HoprBalance) -> std::result::Result<(), StrategyError> {
            unreachable!("a sweep funds nothing")
        }

        async fn available_balance(&self) -> std::result::Result<HoprBalance, StrategyError> {
            Ok(HoprBalance::zero())
        }

        async fn deposit_funds_to(
            &self,
            _id: &PixAddressId,
            _dst: &Address,
            _amount: HoprBalance,
            _additional_data: Self::PoolDepositData,
        ) -> std::result::Result<(), StrategyError> {
            unreachable!("a sweep deposits nothing")
        }

        fn notify_deposit(
            &self,
            _id: PixAddressId,
            _dst: Address,
            _min_amount: HoprBalance,
        ) -> std::result::Result<hopr_api::chain::DepositNotification<'static, Address, StrategyError>, StrategyError>
        {
            unreachable!("a sweep watches nothing")
        }

        async fn withdraw_deposit(
            &self,
            id: &PixAddressId,
            _key: &EthDepositKey,
            _dst: Address,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            self.swept.lock().push(*id);
            Ok(())
        }

        async fn pool_transfer(
            &self,
            _src: hopr_api::chain::PoolTransferSource<'_, EthDepositKey>,
            _dst_id: &PixAddressId,
            _dst: Address,
            _additional_dst_data: Self::PoolDepositData,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            unreachable!("a sweep transfers nothing")
        }
    }

    fn recovered(id: PixAddressId) -> PixEvent {
        PixEvent::PrivateKeyRecovered(hopr_api::node::PixPrivateKeyRecovered::new(
            PixPoolId::ORIGINAL,
            id,
            hopr_api::chain::PixDepositSecret(
                hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80").into(),
            ),
        ))
    }

    /// A recovered key waits while gas is expensive and goes as soon as it is cheap — without
    /// waiting for the next recheck, which is a whole period away here.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_recovered_key_waits_for_cheaper_gas_and_goes_when_it_is_cheap() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            // One second, so the first deadline is well before the first recheck.
            withdrawal_buffer_period: StdDuration::from_secs(1),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                // A minute: the loop's own deadline after the first deferral is a minute and a
                // second away, so a sweep just after the next poller tick proves the publication
                // woke it.
                recheck_period: StdDuration::from_secs(60),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = tokio::spawn(async move { strategy.run().await });

        // One id, used for both the event and the assertion: `pix_id` randomizes its pseudonym.
        let id = pix_id(1);
        node.inject_pix(recovered(id));
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        assert!(swept.lock().is_empty(), "100 gwei is above the 30 gwei maximum");

        // Cheap from here, but the poller only reads at its next tick — a minute in. The loop's
        // own recheck is a minute after its first deferral, one second later than that tick.
        *price.lock() = Some(1_000_000_000);
        tokio::time::sleep(StdDuration::from_secs(58)).await;
        tokio::time::sleep(StdDuration::from_millis(500)).await;
        assert_eq!(
            swept.lock().as_slice(),
            [id],
            "the published price swept the buffer without waiting for the loop's own deadline"
        );

        running.abort();
        Ok(())
    }

    /// A spike that does not end still sweeps: once the buffer is worth a batch at any price, and
    /// once the oldest key reaches its deadline.
    ///
    /// The recheck does not divide the deadline, so the second half only passes if the re-arm is
    /// clamped to `oldest + max_deferral` rather than left at the next recheck.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_sustained_spike_sweeps_at_the_batch_limit_and_at_the_max_age() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::from_secs(1),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(100),
                max_batch: 2,
                // 7 s: the deferrals land on 8, 15, ..., 99, and then on 100 rather than on 106.
                recheck_period: StdDuration::from_secs(7),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = tokio::spawn(async move { strategy.run().await });

        // One id per key, used for both the event and the assertion: `pix_id` randomizes its
        // pseudonym, so a second call for the same index names another SSA.
        let (first, second, third) = (pix_id(1), pix_id(2), pix_id(3));

        // One key on its own waits out a whole deferral.
        node.inject_pix(recovered(first));
        tokio::time::sleep(StdDuration::from_secs(12)).await;
        assert!(swept.lock().is_empty(), "one key is not worth 100 gwei");

        // The second makes the batch worth sweeping at any price.
        node.inject_pix(recovered(second));
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        assert_eq!(swept.lock().len(), 2, "the batch limit flushes at any price");

        // A third waits again, and goes at its own deadline — which the last recheck would
        // otherwise overshoot by six seconds. It arrives at 14 s, so its deadline is 114 s, and
        // the deferrals re-arm on 15, 22, ..., 113, where only the clamp brings the next one to
        // 114 rather than to 120.
        node.inject_pix(recovered(third));
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        assert_eq!(swept.lock().len(), 2, "the spike is still on");
        tokio::time::sleep(StdDuration::from_millis(97_500)).await;
        assert_eq!(swept.lock().len(), 2, "not before the oldest key's deadline");
        tokio::time::sleep(StdDuration::from_secs(1)).await;
        assert_eq!(
            swept.lock().as_slice(),
            [first, second, third],
            "the oldest key goes at its deadline whatever gas costs, not at the next recheck"
        );

        running.abort();
        Ok(())
    }

    /// An event that buffers nothing must not restart a deferred sweep.
    ///
    /// The deadline a deferral arms is the deferral's own. Re-arming it from the event path — at
    /// `now + withdrawal_buffer_period` — collapses the recheck cadence to the buffer period, and
    /// any event arriving within one buffer period of the deadline carries the oldest key past
    /// `max_deferral`. Here the period is 30 s and the deadline 60 s, so the repeats from 35 s on
    /// are exactly that.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn an_event_that_buffers_nothing_does_not_restart_a_deferred_sweep() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::from_secs(30),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(60),
                max_batch: 10,
                // 45 s: its readings fall before the deadline, where a cheap one cannot bring it
                // forward and mask what the event path did.
                recheck_period: StdDuration::from_secs(45),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = tokio::spawn(async move { strategy.run().await });

        // Buffered at 0 s, deferred at 30 s, and armed for the oldest key's deadline: 60 s.
        let id = pix_id(1);
        node.inject_pix(recovered(id));

        // The same key again from 35 s on, each inside one buffer period of the deadline: the
        // in-flight guard drops it, so the buffer does not grow and nothing may re-arm the
        // deadline. This is where the old re-arm overshot `max_deferral`.
        tokio::time::sleep(StdDuration::from_secs(35)).await;
        node.inject_pix(recovered(id));
        for _ in 0..2 {
            tokio::time::sleep(StdDuration::from_secs(10)).await;
            node.inject_pix(recovered(id));
        }
        assert!(swept.lock().is_empty(), "the spike is still on at 55 s");

        // The deadline the deferral armed, not 30 s after the last repeat.
        tokio::time::sleep(StdDuration::from_secs(6)).await;
        assert_eq!(
            swept.lock().as_slice(),
            [id],
            "the deferral kept its own deadline through the repeated events"
        );

        running.abort();
        Ok(())
    }

    /// A cheap reading must not cut the debounce short: while the buffer is still gathering keys,
    /// `withdrawal_buffer_period` decides, and the poller publishes on every recheck.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_cheap_reading_does_not_cut_the_buffer_period_short() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(1_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::from_secs(5),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(1),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = tokio::spawn(async move { strategy.run().await });

        let id = pix_id(1);
        node.inject_pix(recovered(id));
        // Two rechecks have published by now; neither may sweep before the five-second period.
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        assert!(
            swept.lock().is_empty(),
            "a cheap reading is not a reason to skip the debounce"
        );
        tokio::time::sleep(StdDuration::from_secs(4)).await;
        assert_eq!(swept.lock().as_slice(), [id], "the period ends the debounce");

        running.abort();
        Ok(())
    }

    /// A held sweep wakes to re-claim the in-flight guard well before its TTL lapses, however
    /// long the deferral and its recheck are.
    ///
    /// The guard lasts 600 s; a deferral that wakes less often than that lets a held key's claim
    /// expire, and a repeated `PrivateKeyRecovered` for it is then buffered twice and swept twice.
    #[test_log::test(tokio::test)]
    async fn a_held_sweep_wakes_before_the_in_flight_guard_lapses() -> anyhow::Result<()> {
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                // Both longer than the guard, so only the clamp can bring the wake-up forward.
                max_deferral: StdDuration::from_secs(3600),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(1800),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::new(parking_lot::Mutex::new(Vec::new())),
            }),
            node,
            cfg,
            *BOB,
            None,
        );
        strategy.on_pix_event(recovered(pix_id(1))).await?;

        let now = tokio::time::Instant::now();
        let next = strategy.hold_sweep(Some(100_000_000_000), now);
        assert!(
            next <= now + super::IN_FLIGHT_GUARD_TTL / 2,
            "the re-claim is due before the guard lapses: {next:?}"
        );
        Ok(())
    }

    /// A burst of keys must reach `max_batch` without waiting out the debounce.
    ///
    /// The batch limit is checked where the buffer grows, not only on the deferral's deadline: a
    /// buffer period longer than the gap between keys would otherwise keep pushing the debounce
    /// forward and hold a batch that is worth sweeping at any price.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_burst_of_keys_reaches_the_batch_limit_before_the_first_deferral() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            // Thirty seconds: longer than the gaps between the keys below, so only the batch limit
            // can bring the flush forward.
            withdrawal_buffer_period: StdDuration::from_secs(30),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(120),
                max_batch: 3,
                recheck_period: StdDuration::from_secs(60),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = tokio::spawn(async move { strategy.run().await });

        let keys = [pix_id(1), pix_id(2), pix_id(3)];
        node.inject_pix(recovered(keys[0]));
        tokio::time::sleep(StdDuration::from_secs(10)).await;
        node.inject_pix(recovered(keys[1]));
        tokio::time::sleep(StdDuration::from_secs(10)).await;
        assert!(swept.lock().is_empty(), "two keys are still worth waiting with");
        node.inject_pix(recovered(keys[2]));
        tokio::time::sleep(StdDuration::from_secs(1)).await;
        assert_eq!(
            swept.lock().as_slice(),
            keys,
            "the third key completed the batch, which goes at any price"
        );

        running.abort();
        Ok(())
    }

    /// A repeated event for a key that is still buffered must not buffer it twice, even when the
    /// in-flight guard has dropped its claim: the guard is a bounded cache, and a long deferral can
    /// outlive its TTL.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_repeated_event_does_not_buffer_a_held_key_twice() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::from_secs(1),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(10),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        // The guard the event is checked against, shared with the loop.
        let guard = strategy.in_flight_sweeps.clone();
        let running = tokio::spawn(async move { strategy.run().await });

        let id = pix_id(1);
        node.inject_pix(recovered(id));
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        assert!(swept.lock().is_empty(), "the key is held while gas is high");

        // The claim is gone — its TTL, or an eviction — and the event arrives again.
        guard.invalidate(&id);
        node.inject_pix(recovered(id));
        tokio::time::sleep(StdDuration::from_secs(1)).await;

        // Gas falls; the next recheck publishes it and the held key goes as one sweep.
        *price.lock() = Some(1_000_000_000);
        tokio::time::sleep(StdDuration::from_secs(10)).await;
        running.abort();
        assert_eq!(
            swept.lock().as_slice(),
            [id],
            "the held key was buffered and swept once"
        );
        Ok(())
    }

    /// A zero buffer period must still respect the deferral.
    ///
    /// The deadline is due as soon as the key is buffered, and that first event is handled in the
    /// branch with no sleep arm and no price arm, so the decision is made on whatever price the
    /// loop last saw. Deciding on a price it never read would sweep at any cost.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_zero_buffer_period_still_defers_a_sweep_while_gas_is_high() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::ZERO,
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(60),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = tokio::spawn(async move { strategy.run().await });

        // The poller's first reading is published before the event arrives.
        tokio::time::sleep(StdDuration::from_secs(1)).await;
        let id = pix_id(1);
        node.inject_pix(recovered(id));
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        assert!(
            swept.lock().is_empty(),
            "100 gwei is above the maximum, so even a zero buffer period defers"
        );

        // Gas falls, and the next recheck publishes it.
        *price.lock() = Some(1_000_000_000);
        tokio::time::sleep(StdDuration::from_secs(60)).await;
        running.abort();
        assert_eq!(swept.lock().as_slice(), [id]);
        Ok(())
    }

    /// An always-ready event stream must not starve a due sweep.
    ///
    /// The loop's `select!` is `biased`, so a ready stream wins over the sleep arm every time: a
    /// deadline that is already due has to be serviced where the event is handled. The strategy
    /// runs on a runtime of its own, because a stream that never yields would starve the test's
    /// own tasks on a shared one.
    #[test]
    fn an_always_ready_event_stream_still_sweeps_a_due_buffer() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let keys = [pix_id(1), pix_id(2), pix_id(3)];
        // Three keys, then the last one again until the test says stop: the buffer is complete
        // before the stream stops being ready, and the repeats keep it ready.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_stream = Arc::clone(&stop);
        let events = futures::stream::iter(keys.map(|id| ActionableEvent::Pix(recovered(id)))).chain(
            futures::stream::repeat(ActionableEvent::Pix(recovered(keys[2])))
                .take_while(move |_| std::future::ready(!stop_stream.load(std::sync::atomic::Ordering::SeqCst))),
        );
        let cfg = PixStrategyConfig {
            // Short enough that the deadline is due well inside the wait below.
            withdrawal_buffer_period: StdDuration::from_millis(250),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::new(ScriptedNode::new(StreamExt::boxed(events))),
            cfg,
            *BOB,
            None,
        );
        let running = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("the strategy runtime");
            runtime.block_on(async move { strategy.run().await })
        });

        let deadline = std::time::Instant::now() + StdDuration::from_secs(5);
        let mut swept_in_time = false;
        while std::time::Instant::now() < deadline {
            if swept.lock().len() >= keys.len() {
                swept_in_time = true;
                break;
            }
            std::thread::sleep(StdDuration::from_millis(20));
        }
        // Stopped before the assertion: a failure must not leave the helper thread spinning.
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = running.join();
        assert!(swept_in_time, "a ready event stream starved the due sweep");
        assert_eq!(swept.lock()[..keys.len()], keys);
        Ok(())
    }

    /// A price drop must be noticed while the event stream never stops.
    ///
    /// The `select!` is `biased`, so a ready stream starves the price arm exactly as it starves
    /// the sleep arm: without a non-blocking read where the event is handled, a drop in gas would
    /// not be seen until the stream went quiet, and the key would wait out `max_deferral`.
    #[test]
    fn a_price_drop_during_an_always_ready_stream_sweeps_before_the_deferral_ends() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let id = pix_id(1);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_stream = Arc::clone(&stop);
        let events = futures::stream::repeat(ActionableEvent::Pix(recovered(id)))
            .take_while(move |_| std::future::ready(!stop_stream.load(std::sync::atomic::Ordering::SeqCst)));
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::from_millis(250),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                // A minute: the sweep below has to come from the price, not from this.
                max_deferral: StdDuration::from_secs(60),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(1),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::new(ScriptedNode::new(StreamExt::boxed(events))),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("the strategy runtime");
            runtime.block_on(async move { strategy.run().await })
        });

        // Held back once its buffer period ends, while the price is high.
        std::thread::sleep(StdDuration::from_secs(2));
        assert!(swept.lock().is_empty(), "the key is held while gas is high");

        // Cheap from here; the poller publishes it at its next recheck a second later.
        *price.lock() = Some(1_000_000_000);
        let deadline = std::time::Instant::now() + StdDuration::from_secs(10);
        let mut swept_in_time = false;
        while std::time::Instant::now() < deadline {
            if !swept.lock().is_empty() {
                swept_in_time = true;
                break;
            }
            std::thread::sleep(StdDuration::from_millis(20));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = running.join();
        assert!(
            swept_in_time,
            "a drop in gas did not reach the loop while the event stream stayed busy"
        );
        assert_eq!(swept.lock()[0], id);
        Ok(())
    }

    /// A gas price source that answers once and then panics, as a task that dies does.
    struct DyingGasPrice {
        reads: std::sync::atomic::AtomicUsize,
        price: u128,
    }

    #[async_trait::async_trait]
    impl super::SweepGasPriceSource for DyingGasPrice {
        async fn gas_price_wei(&self) -> anyhow::Result<u128> {
            if self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                panic!("the gas price endpoint died");
            }
            Ok(self.price)
        }
    }

    /// A poller that dies must not spin the loop, and must not leave its stale price holding a
    /// sweep: a closed watch channel answers every poll, and the answer is not a price.
    #[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
    async fn a_dead_gas_poller_fails_open_without_spinning_the_loop() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            // Half a second: the first deadline is well inside the first recheck, so the sweep is
            // deferred before the poller dies.
            withdrawal_buffer_period: StdDuration::from_millis(500),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                // Two seconds: the poller's second read — the one that dies — lands after the
                // deferral, and the deadline it armed is half a second later still.
                recheck_period: StdDuration::from_secs(2),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        // The first read is expensive, so the sweep is held; the second panics, which drops the
        // poller's sender.
        strategy.sweep_gas_price = Some(Arc::new(DyingGasPrice {
            reads: std::sync::atomic::AtomicUsize::new(0),
            price: 100_000_000_000,
        }));
        let running = tokio::spawn(async move { strategy.run().await });

        let start = tokio::time::Instant::now();
        let id = pix_id(1);
        node.inject_pix(recovered(id));

        // Deferred at 0.5 s: the sweep is held, so the poller's death is what ends the wait.
        tokio::time::sleep_until(start + StdDuration::from_millis(700)).await;
        assert!(swept.lock().is_empty(), "the sweep is deferred while gas is high");

        // The poller dies at 2 s; the deadline it armed is 2.5 s, so a sweep by 2.3 s can only
        // come from the end of the poller rather than from the deferral running out.
        let failed_open = tokio::time::timeout_at(start + StdDuration::from_millis(2_300), async {
            while swept.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await;
        running.abort();

        failed_open.context("the loop did not fail open after the poller died")?;
        assert_eq!(swept.lock().as_slice(), [id]);
        Ok(())
    }

    /// A gas price source whose first answer is expensive and whose next never comes.
    struct HangingGasPrice {
        reads: std::sync::atomic::AtomicUsize,
        price: u128,
    }

    #[async_trait::async_trait]
    impl super::SweepGasPriceSource for HangingGasPrice {
        async fn gas_price_wei(&self) -> anyhow::Result<u128> {
            if self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Ok(self.price);
            }
            std::future::pending().await
        }
    }

    /// A read that hangs must not keep the last high price — and the hold — alive: each read is
    /// bounded by one recheck, and an unanswered one publishes an unknown price, which sweeps.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_hung_gas_price_read_sweeps_after_one_recheck() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::from_secs(1),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(2),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            Arc::clone(&node),
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(HangingGasPrice {
            reads: std::sync::atomic::AtomicUsize::new(0),
            price: 100_000_000_000,
        }));
        let running = tokio::spawn(async move { strategy.run().await });

        let id = pix_id(1);
        node.inject_pix(recovered(id));
        // Held at 1 s. The second read starts at 2 s and is given up at 4 s, before the deadline
        // the second deferral armed at 5 s.
        tokio::time::sleep(StdDuration::from_secs(3)).await;
        assert!(swept.lock().is_empty(), "the second read is still outstanding");
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        running.abort();
        assert_eq!(swept.lock().as_slice(), [id], "an unanswered price sweeps");
        Ok(())
    }

    /// A gas price source that counts its reads.
    struct CountingGasPrice {
        reads: Arc<std::sync::atomic::AtomicUsize>,
        price: u128,
    }

    #[async_trait::async_trait]
    impl super::SweepGasPriceSource for CountingGasPrice {
        async fn gas_price_wei(&self) -> anyhow::Result<u128> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.price)
        }
    }

    /// Dropping `run`'s future — how MultiStrategy cancels it — must stop the gas poller with it;
    /// a bare `JoinHandle` would leave it polling for the life of the runtime.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn dropping_the_run_future_stops_the_gas_poller() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let node = pix_node().await?;
        let cfg = PixStrategyConfig {
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(1),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::new(parking_lot::Mutex::new(Vec::new())),
            }),
            node,
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(CountingGasPrice {
            reads: Arc::clone(&reads),
            price: 1_000_000_000,
        }));
        let running = tokio::spawn(async move { strategy.run().await });

        // A few rechecks, so the poller is certainly running.
        tokio::time::sleep(StdDuration::from_secs(3)).await;
        assert!(
            reads.load(std::sync::atomic::Ordering::SeqCst) >= 3,
            "the poller is running"
        );

        running.abort();
        // Let the abort land, then give a detached poller every chance to keep reading.
        tokio::time::sleep(StdDuration::from_millis(100)).await;
        let after_abort = reads.load(std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(StdDuration::from_secs(5)).await;
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            after_abort,
            "the poller outlived the loop"
        );
        Ok(())
    }

    /// A node whose PIX event stream the test scripts: one that ends, so `run` takes its shutdown
    /// path without a chain behind it, or one that never ends, so the loop's `biased` select is
    /// exercised against a stream that is always ready.
    struct ScriptedNode {
        events: parking_lot::Mutex<Option<futures::stream::BoxStream<'static, ActionableEvent>>>,
    }

    impl ScriptedNode {
        fn new(events: futures::stream::BoxStream<'static, ActionableEvent>) -> Self {
            Self {
                events: parking_lot::Mutex::new(Some(events)),
            }
        }
    }

    impl ActionableEventSource for ScriptedNode {
        fn subscribe_to_actionable_events(
            &self,
            _filter: Option<&[ActionableEventDiscriminant]>,
        ) -> std::result::Result<futures::stream::BoxStream<'static, ActionableEvent>, String> {
            self.events.lock().take().ok_or_else(|| "already subscribed".to_owned())
        }
    }

    /// Closing the event stream is shutdown, and shutdown sweeps everything: a key held back for
    /// cheap gas is urgent once the node is going down.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn closing_the_event_stream_flushes_a_deferred_sweep() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let (events, stream) = mpsc::unbounded();
        let node = Arc::new(ScriptedNode::new(StreamExt::boxed(stream)));
        let price = Arc::new(parking_lot::Mutex::new(Some(100_000_000_000_u128)));
        let swept = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let cfg = PixStrategyConfig {
            withdrawal_buffer_period: StdDuration::from_secs(1),
            sweep_gas_deferral: Some(SweepGasDeferral {
                max_gas_price_gwei: 30,
                max_deferral: StdDuration::from_secs(600),
                max_batch: 10,
                recheck_period: StdDuration::from_secs(60),
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(
            Arc::new(SweepProbePool {
                swept: Arc::clone(&swept),
            }),
            node,
            cfg,
            *BOB,
            None,
        );
        strategy.sweep_gas_price = Some(Arc::new(ScriptedGasPrice(Arc::clone(&price))));
        let running = tokio::spawn(async move { strategy.run().await });

        let id = pix_id(1);
        events
            .unbounded_send(ActionableEvent::Pix(recovered(id)))
            .map_err(|_| anyhow::anyhow!("the strategy is not listening"))?;
        tokio::time::sleep(StdDuration::from_secs(2)).await;
        assert!(swept.lock().is_empty(), "the sweep is deferred while gas is high");

        drop(events);
        timeout(StdDuration::from_secs(5), running)
            .await
            .context("run did not return when the stream ended")???;
        assert_eq!(
            swept.lock().as_slice(),
            [id],
            "shutdown sweeps what the deferral was holding"
        );
        Ok(())
    }

    /// A deferral needs the recovery store and a price source, and `build_with_pool` can supply
    /// neither: it never sees a client, and a held-back key would otherwise be memory only.
    #[test_log::test(tokio::test)]
    async fn test_build_rejects_a_deferral_without_a_store_or_a_price_source() -> anyhow::Result<()> {
        let (_cc, node, pool) = entry_side(&[]).await?;
        let deferral = SweepGasDeferral {
            max_gas_price_gwei: 30,
            max_deferral: StdDuration::from_secs(600),
            max_batch: 10,
            recheck_period: StdDuration::from_secs(10),
        };

        let error = PixStrategy::new(PixStrategyConfig {
            sweep_gas_deferral: Some(deferral),
            ..Default::default()
        })
        .build_with_pool::<_, _, EthDepositKey>(Arc::clone(&pool), Arc::clone(&node), *BOB)
        .err()
        .expect("a deferral without a recovery store is refused");
        assert!(error.to_string().contains("pix_recovery_db_path"), "{error}");

        let dir = tempfile::tempdir()?;
        let error = PixStrategy::new(PixStrategyConfig {
            sweep_gas_deferral: Some(deferral),
            pix_recovery_db_path: Some(dir.path().join("pix.redb")),
            pix_recovery_password: Some("test password".to_owned().into()),
            ..Default::default()
        })
        .build_with_pool::<_, _, EthDepositKey>(pool, node, *BOB)
        .err()
        .expect("a deferral without a price source is refused");
        assert!(error.to_string().contains("gas price source"), "{error}");
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_config_default_passes_validation() -> anyhow::Result<()> {
        validator::Validate::validate(&PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        })?;
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_build_returns_strategy_trait_object() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let s = PixStrategy::new(PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        })
        .build_non_anonymous::<_, Address>(
            Arc::new(ChainNode(Arc::new(cc))),
            BOB_KP.clone(),
            Default::default(),
        )?;
        assert_eq!(s.to_string(), "pix");
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&s);
        Ok(())
    }

    /// The strategy depends on the chain through its node, so it follows the chain's status: while
    /// the chain reports anything but ready it reports degraded, and the wrapper pauses it.
    #[test_log::test(tokio::test)]
    async fn test_build_non_anonymous_reports_degraded_while_the_chain_is_not_ready() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let node = Arc::new(crate::testing::PixNode::new(
            Arc::new(cc),
            NodeOnchainIdentity {
                node_address: *BOB,
                safe_address: *BOB,
                module_address: MODULE_ADDRESS.into(),
            },
        ));
        let build = |node: &Arc<_>| {
            PixStrategy::new(PixStrategyConfig {
                price_per_byte: HoprBalance::new_base(1),
                max_ssa_allocation: HoprBalance::new_base(100),
                pix_recovery_db_path: None,
                pix_recovery_password_env: None,
                deposit_buffer_period: StdDuration::ZERO,
                withdrawal_buffer_period: StdDuration::ZERO,
                ..Default::default()
            })
            .build_non_anonymous::<_, Address>(Arc::clone(node), BOB_KP.clone(), Default::default())
        };

        let ready = build(&node)?;
        assert_eq!(ready.state(), crate::strategy::StrategyState::Running);

        node.chain_status()
            .set(hopr_api::node::ComponentStatus::Degraded("writes stalled".into()));
        let degraded = build(&node)?;
        assert_eq!(degraded.state(), crate::strategy::StrategyState::Degraded);
        Ok(())
    }

    // ── Rolling spend limit ────────────────────────────────────────

    type SpendTestConnector = Arc<TestChainConnector<BlokliTestClient<crate::testing::FullStateEmulator>>>;
    type SpendTestNode = ChainNode<SpendTestConnector>;

    /// A connected Entry-side node with each of `destinations` pre-created empty.
    ///
    /// `deposit_funds_to` reads the destination balance before transferring, and the stub chain
    /// has no entry for an address that was never funded.
    async fn entry_side(
        destinations: &[Address],
    ) -> anyhow::Result<(
        SpendTestConnector,
        Arc<SpendTestNode>,
        Arc<NonAnonymousDepositPool<SpendTestNode, BlokliTestClient<FullStateEmulator>>>,
    )> {
        let mut builder = with_self_safed_node(
            BlokliTestStateBuilder::default().with_generated_accounts(
                &[&*ALICE, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            ),
            *BOB,
            9,
            HoprBalance::new_base(1000),
        );
        for destination in destinations {
            builder = builder.with_balances([(*destination, HoprBalance::zero())]);
        }

        let mut cc = TestChainConnector::new(
            builder.build_dynamic_client(MODULE_ADDRESS.into()),
            *BOB,
            BOB_KP.clone(),
            MODULE_ADDRESS.into(),
        );
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        Ok((cc, node, pool))
    }

    /// A `PixStrategyConfig` that flushes immediately, so a deposit's effect is observable as
    /// soon as the event has been handled.
    fn spend_cfg(max_spend_per_window: HoprBalance, spend_window: StdDuration) -> PixStrategyConfig {
        PixStrategyConfig {
            max_spend_per_window,
            spend_window,
            // Stated rather than inherited: these tests price a quota and then assert on the
            // resulting deposit, so the arithmetic depends on both.
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        }
    }

    fn new_deposit(address: Address, quota: u64) -> PixEvent {
        // `pix_id` is random per call, so every event carries a distinct allocation — which is
        // what these tests need: distinct ids to distinct addresses clear the dedupe cache and the
        // in-flight guard, leaving the spend limit as the only thing that can refuse them.
        let id = pix_id(1);
        PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            address.into(),
            quota,
            pool_deposit_data(id),
        ))
    }

    /// The aggregate ceiling the per-address one never provided.
    ///
    /// Distinct ids to distinct addresses clear the dedupe, the in-flight guard and
    /// `max_ssa_allocation` alike, so before this limit existed a stream of them drained the
    /// node's whole float one legitimate-looking deposit at a time.
    #[test_log::test(tokio::test)]
    async fn test_deposits_are_refused_once_the_rolling_spend_limit_is_crossed() -> anyhow::Result<()> {
        let (first, second): (Address, Address) = ([0x42u8; 20].into(), [0x43u8; 20].into());
        let (cc, node, pool) = entry_side(&[first, second]).await?;

        let mut s = PixStrategyInner::new(
            pool,
            node,
            spend_cfg(HoprBalance::new_base(50), StdDuration::from_secs(3600)),
            *BOB,
            None,
        );

        s.on_pix_event(new_deposit(first, 30)).await?;
        assert_eq!(hopr_balance(&*cc, first).await?, HoprBalance::new_base(30));

        // 30 already committed + 30 more would be 60, past the 50 ceiling.
        let result = s.on_pix_event(new_deposit(second, 30)).await;

        assert!(matches!(result, Err(StrategyError::CriteriaNotSatisfied)));
        assert!(
            hopr_balance(&*cc, second).await?.is_zero(),
            "the refused deposit must not be funded"
        );
        Ok(())
    }

    /// The window rolls rather than resetting on a fixed boundary, so the budget frees up as the
    /// oldest deposits age out and a node that tripped the limit recovers by itself.
    #[test_log::test(tokio::test)]
    async fn test_rolling_spend_limit_frees_up_as_the_window_advances() -> anyhow::Result<()> {
        let (first, second): (Address, Address) = ([0x42u8; 20].into(), [0x43u8; 20].into());
        let (cc, node, pool) = entry_side(&[first, second]).await?;

        // Buffered rather than flushed per event: a confirmation takes about a second on the stub
        // chain, which would age the first deposit out of a window this short before the second
        // one is even offered.
        let mut cfg = spend_cfg(HoprBalance::new_base(30), StdDuration::from_secs(1));
        cfg.deposit_buffer_period = StdDuration::from_secs(60);
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        s.on_pix_event(new_deposit(first, 30)).await?;
        assert!(
            matches!(
                s.on_pix_event(new_deposit(second, 30)).await,
                Err(StrategyError::CriteriaNotSatisfied)
            ),
            "the budget must be exhausted immediately after the first deposit"
        );

        tokio::time::sleep(StdDuration::from_millis(1300)).await;

        s.on_pix_event(new_deposit(second, 30)).await?;
        s.flush_deposits().await;
        assert_eq!(
            hopr_balance(&*cc, second).await?,
            HoprBalance::new_base(30),
            "the same deposit must succeed once the first has aged out of the window"
        );
        Ok(())
    }

    /// Zero opts out, matching how a zero `gas_xdai_per_sweep` disables the gas top-up.
    #[test_log::test(tokio::test)]
    async fn test_zero_spend_limit_disables_the_check() -> anyhow::Result<()> {
        let addresses: [Address; 3] = [[0x42u8; 20].into(), [0x43u8; 20].into(), [0x44u8; 20].into()];
        let (cc, node, pool) = entry_side(&addresses).await?;

        let mut s = PixStrategyInner::new(
            pool,
            node,
            spend_cfg(HoprBalance::zero(), StdDuration::from_secs(3600)),
            *BOB,
            None,
        );

        // Well past any of the defaults, and past the node's own float were it not for the pool's
        // own affordability check.
        for address in addresses {
            s.on_pix_event(new_deposit(address, 100)).await?;
            assert_eq!(hopr_balance(&*cc, address).await?, HoprBalance::new_base(100));
        }
        Ok(())
    }

    /// The window counts committed deposits, not attempted ones.
    ///
    /// The limit is checked alongside `max_ssa_allocation` but committed only after every other
    /// gate has passed, so an event refused for an unrelated reason — which spends nothing — must
    /// leave the budget where it was.
    #[test_log::test(tokio::test)]
    async fn test_deposit_rejected_for_another_reason_does_not_consume_the_window() -> anyhow::Result<()> {
        let (oversized, ordinary): (Address, Address) = ([0x42u8; 20].into(), [0x43u8; 20].into());
        let (cc, node, pool) = entry_side(&[oversized, ordinary]).await?;

        let mut cfg = spend_cfg(HoprBalance::new_base(50), StdDuration::from_secs(3600));
        cfg.max_ssa_allocation = HoprBalance::new_base(50);
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        // Refused by the per-address ceiling, which is checked first.
        assert!(matches!(
            s.on_pix_event(new_deposit(oversized, 100)).await,
            Err(StrategyError::CriteriaNotSatisfied)
        ));

        // Would fail if the rejected event above had eaten the window's whole budget.
        s.on_pix_event(new_deposit(ordinary, 50)).await?;
        assert_eq!(hopr_balance(&*cc, ordinary).await?, HoprBalance::new_base(50));
        Ok(())
    }

    /// The same invariant, for a gate that runs *after* the spend check rather than before it.
    ///
    /// `max_ssa_allocation` above is checked first, so that case never reaches the spend limit at
    /// all. The deposit-data gates are the harder half: the limit has already been consulted and
    /// passed by the time the payload is rejected, so only the fact that `commit_spend` runs last
    /// keeps the budget intact. Moving the commit up beside its check would leave the test above
    /// green and silently start charging the window for events that deposit nothing.
    #[test_log::test(tokio::test)]
    async fn test_deposit_rejected_after_the_spend_check_does_not_consume_the_window() -> anyhow::Result<()> {
        let (mismatched, ordinary): (Address, Address) = ([0x44u8; 20].into(), [0x45u8; 20].into());
        let (cc, node, pool) = entry_side(&[mismatched, ordinary]).await?;

        // Budget is exactly one 50 wxHOPR deposit, and the per-address ceiling is high enough that
        // it cannot be what refuses either event.
        let mut cfg = spend_cfg(HoprBalance::new_base(50), StdDuration::from_secs(3600));
        cfg.max_ssa_allocation = HoprBalance::new_base(100);
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        // Clears dedupe, the per-address ceiling and the spend limit; refused only because the
        // payload names a different allocation than the address it arrived with.
        let id = pix_id(1);
        let refused = s
            .on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
                id,
                mismatched.into(),
                50,
                pool_deposit_data(pix_id(2)),
            )))
            .await;
        assert!(
            matches!(refused, Err(StrategyError::GeneralError(_))),
            "expected the id-mismatch rejection, got {refused:?}"
        );
        assert!(
            hopr_balance(&*cc, mismatched).await?.is_zero(),
            "a refused event must not deposit"
        );

        // Would fail if the refusal above had charged the window.
        s.on_pix_event(new_deposit(ordinary, 50)).await?;
        assert_eq!(hopr_balance(&*cc, ordinary).await?, HoprBalance::new_base(50));
        Ok(())
    }

    /// A deposit that fails for a reason that provably moved no funds hands its budget back, so a
    /// streak of such failures cannot exhaust the window.
    ///
    /// This is the `max_spend_per_window` half of gnosis/gnosis_vpn#713: nine failed 0.66 wxHOPR
    /// deposits drove `spent` to 5.94 of a 6 wxHOPR budget and the tenth was refused for the rest
    /// of the 24 h window, even though the funds never left. The failing deposits here are refused
    /// by `min_safe_hopr_reserve`, which `deposit_once` checks before it submits a transfer and
    /// reports as `PlainDepositError::Unaffordable`; `moved_no_funds` treats that as fund-free.
    #[test_log::test(tokio::test)]
    async fn test_failed_deposits_release_their_spend_reservation() -> anyhow::Result<()> {
        let (first, second): (Address, Address) = ([0x42u8; 20].into(), [0x43u8; 20].into());
        let (cc, node, _pool) = entry_side(&[first, second]).await?;

        // A Safe that cannot cover even a 20 wxHOPR deposit plus its reserve, so every flush
        // fails at the pool's pre-check without sending anything.
        let pool_cfg = crate::pix::pools::plain::NonAnonymousDepositPoolConfig {
            min_safe_hopr_reserve: HoprBalance::new_base(1000),
            max_deposit_retries: 0,
            ..pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero())
        };
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg,
            Arc::clone(&cc).client(),
        ));
        let mut s = PixStrategyInner::new(
            pool,
            node,
            spend_cfg(HoprBalance::new_base(50), StdDuration::from_secs(3600)),
            *BOB,
            None,
        );

        // Two failures of 30 each would be 60 against a 50 budget if neither reservation were
        // released; the second is only accepted because the first refunded.
        for address in [first, second] {
            s.on_pix_event(new_deposit(address, 30)).await?;
            assert!(
                hopr_balance(&*cc, address).await?.is_zero(),
                "the pool refuses every deposit, so nothing may have been funded"
            );
        }

        assert_eq!(
            s.spent_in_window(),
            HoprBalance::zero(),
            "both failed deposits must have released their reservations"
        );
        Ok(())
    }

    /// The reported symptom, end to end: a failure streak must not lock the node out of PIX.
    ///
    /// Nine refusals of 7 each would fill a 60 wxHOPR budget on their own; the deposit after them
    /// is only accepted because each refusal released its reservation.
    #[test_log::test(tokio::test)]
    async fn test_a_failure_streak_does_not_exhaust_the_spend_budget() -> anyhow::Result<()> {
        let addresses: Vec<Address> = (0..10u8).map(|i| [0x60 + i; 20].into()).collect();
        let (cc, node, _pool) = entry_side(&addresses).await?;

        let pool_cfg = crate::pix::pools::plain::NonAnonymousDepositPoolConfig {
            min_safe_hopr_reserve: HoprBalance::new_base(1000),
            max_deposit_retries: 0,
            ..pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero())
        };
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg,
            Arc::clone(&cc).client(),
        ));
        let mut s = PixStrategyInner::new(
            pool,
            node,
            spend_cfg(HoprBalance::new_base(60), StdDuration::from_secs(24 * 3600)),
            *BOB,
            None,
        );

        // Nine failures of 7 = 63, past the budget if any were left counted.
        for address in &addresses[..9] {
            s.on_pix_event(new_deposit(*address, 7)).await?;
        }
        assert_eq!(s.spent_in_window(), HoprBalance::zero());

        // The tenth is accepted: a refusal would have returned `Err` above.
        s.on_pix_event(new_deposit(addresses[9], 7)).await?;
        Ok(())
    }

    /// The same, for a batch flush: a pool-wide fund-free failure refunds every item in it.
    #[test_log::test(tokio::test)]
    async fn test_failed_batch_releases_every_spend_reservation() -> anyhow::Result<()> {
        let (first, second): (Address, Address) = ([0x42u8; 20].into(), [0x43u8; 20].into());
        let (cc, node, _pool) = entry_side(&[first, second]).await?;

        let pool_cfg = crate::pix::pools::plain::NonAnonymousDepositPoolConfig {
            min_safe_hopr_reserve: HoprBalance::new_base(1000),
            max_deposit_retries: 0,
            ..pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero())
        };
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg,
            Arc::clone(&cc).client(),
        ));
        // The budget covers both deposits, so neither is refused before a flush can fail.
        let mut cfg = spend_cfg(HoprBalance::new_base(60), StdDuration::from_secs(3600));
        // Buffered, so both events land in one flush and take the batch path.
        cfg.deposit_buffer_period = StdDuration::from_secs(60);
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        s.on_pix_event(new_deposit(first, 30)).await?;
        s.on_pix_event(new_deposit(second, 30)).await?;
        assert_eq!(s.deposit_buffer.len(), 2, "both events must wait for the same flush");
        s.flush_deposits().await;

        assert!(
            hopr_balance(&*cc, first).await?.is_zero() && hopr_balance(&*cc, second).await?.is_zero(),
            "the pool refuses every deposit, so nothing may have been funded"
        );
        assert_eq!(
            s.spent_in_window(),
            HoprBalance::zero(),
            "a fund-free batch failure must release every reservation in it"
        );
        Ok(())
    }

    /// An ambiguous failure keeps its reservation: a transfer reported as failed may still have
    /// landed, so the window stays counted. This is the case the conservative default exists for.
    #[test_log::test(tokio::test)]
    async fn test_ambiguous_failure_keeps_its_spend_reservation() -> anyhow::Result<()> {
        // A pool whose error is opaque: a transfer reported as failed may still have landed.
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let mut batch = Vec::new();
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(30));
        let spend = ledger.lock().commit(amount, std::time::Instant::now());
        batch.push((id, address, amount, data, spend));

        // A one-item batch takes the single-deposit path, which follows `script`; `raw_outcomes`
        // only drives `deposit_funds_to_multiple`, so an empty script here would just succeed.
        let pool = Arc::new(ScriptedBatchPool {
            script: parking_lot::Mutex::new(vec![(false, true)]),
            whole_call_fails: false,
            whole_batch_fails: false,
            raw_outcomes: None,
        });
        flush_then_abandon(pool, &ledger, batch).await;

        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            amount,
            "an ambiguous failure must stay counted"
        );
        Ok(())
    }

    /// Only a refusal that provably precedes settlement is refundable.
    ///
    /// `CriteriaNotSatisfied` is ambiguous — the plain pool's gate is pre-transfer, but Curvy
    /// could raise it after `allocate_all` submitted an earlier chunk — so it stays counted. Each
    /// pool states its own fund-free failures through a typed error instead.
    #[test]
    fn test_only_provably_fund_free_errors_refund() {
        use hopr_api::types::primitive::prelude::GeneralError;

        assert!(!StrategyError::CriteriaNotSatisfied.moved_no_funds(), "ambiguous");

        // `GeneralError` is fund-free only for `InvalidInput`; the other variants say nothing
        // about funds.
        assert!(StrategyError::GeneralError(GeneralError::InvalidInput).moved_no_funds());
        assert!(!StrategyError::GeneralError(GeneralError::ParseError("x".into())).moved_no_funds());
        assert!(!StrategyError::GeneralError(GeneralError::NonSpecificError("x".into())).moved_no_funds());

        // An opaque failure may have moved funds.
        assert!(!StrategyError::other(anyhow::anyhow!("lost confirmation")).moved_no_funds());

        // A pool that classifies its own error is believed.
        assert!(
            StrategyError::other(crate::pix::pools::plain::PlainDepositError::Unaffordable { after_attempt: false })
                .moved_no_funds()
        );
    }

    /// The ledger's own contract: a release zeroes only the entry it names, and an expired entry
    /// is dropped rather than refunded.
    #[test]
    fn test_spend_ledger_releases_only_the_named_entry() {
        let window = StdDuration::from_secs(3600);
        let now = std::time::Instant::now();
        let mut ledger = SpendLedger::default();

        let first = ledger.commit(HoprBalance::new_base(10), now);
        ledger.commit(HoprBalance::new_base(20), now);
        assert_eq!(ledger.spent(window, now), HoprBalance::new_base(30));

        ledger.release(first);
        assert_eq!(ledger.spent(window, now), HoprBalance::new_base(20));

        // Releasing the same entry twice is harmless, and leaves the other one counted.
        ledger.release(first);
        assert_eq!(ledger.spent(window, now), HoprBalance::new_base(20));

        // Once the window passes, an expired entry contributes nothing even unreleased.
        let later = now + StdDuration::from_secs(3601);
        assert_eq!(ledger.spent(window, later), HoprBalance::zero());
    }

    /// A release subtracts the reservation, so a folded successor keeps its other amounts.
    #[test]
    fn test_release_after_a_fold_keeps_the_other_reservations() {
        let window = StdDuration::from_secs(3600);
        let now = std::time::Instant::now();
        let mut ledger = SpendLedger::default();

        // Fill to capacity, then one more so the oldest folds into its successor.
        let mut entries = Vec::new();
        for _ in 0..=SPEND_LEDGER_CAPACITY {
            entries.push(ledger.commit(HoprBalance::new_base(7), now));
        }
        let folded = entries[0];
        let committed = 7 * (SPEND_LEDGER_CAPACITY as u64 + 1);
        assert_eq!(
            ledger.spent(window, now),
            HoprBalance::new_base(committed),
            "folding preserves the total"
        );

        // The folded entry's range was absorbed by its successor, so this subtracts its amount
        // rather than zeroing the survivor — zeroing would refund the survivor's own 7 as well.
        ledger.release(folded);
        assert_eq!(ledger.spent(window, now), HoprBalance::new_base(committed - 7));
        // And releasing it again must not subtract a second time.
        ledger.release(folded);
        assert_eq!(ledger.spent(window, now), HoprBalance::new_base(committed - 7));
    }

    /// Releasing an expired reservation must not touch a live one.
    ///
    /// A slow deposit that outlives the window and then fails fund-free must refund nothing: its
    /// entry is gone, and a by-amount fallback would subtract from whatever live reservation
    /// happened to be there.
    #[test]
    fn test_release_of_an_expired_reservation_leaves_live_ones_alone() {
        let window = StdDuration::from_secs(10);
        let start = std::time::Instant::now();

        let mut ledger = SpendLedger::default();
        let slow = ledger.commit(HoprBalance::new_base(30), start);

        // The slow deposit ages out, and a live one is committed afterwards.
        let later = start + StdDuration::from_secs(50);
        assert_eq!(ledger.spent(window, later), HoprBalance::zero());
        let live = HoprBalance::new_base(10);
        ledger.commit(live, later);

        // Releasing the expired reservation must leave the live one counted.
        ledger.release(slow);
        assert_eq!(ledger.spent(window, later), live);
    }

    /// A retry that lands and is then refused by the gate must not refund: an earlier attempt
    /// already moved funds.
    ///
    /// `backon` reports only the last attempt's error, so the pool records that it reached the
    /// transfer (`after_attempt`) and the strategy treats a refusal carrying that as ambiguous.
    #[test]
    fn test_gate_refusal_after_an_attempt_is_not_fund_free() {
        let before = crate::pix::pools::plain::PlainDepositError::Unaffordable { after_attempt: false };
        let after = crate::pix::pools::plain::PlainDepositError::Unaffordable { after_attempt: true };
        assert!(StrategyError::other(before).moved_no_funds());
        assert!(
            !StrategyError::other(after).moved_no_funds(),
            "an earlier attempt may have landed"
        );
    }

    /// A pool scripted per item, so each failure's class is attributed exactly.
    ///
    /// `whole_batch_fails` reproduces the Curvy contract: one allocation call for the chunk, so
    /// every item gets the same error. Otherwise each item is independent, as for the plain pool's
    /// default `join_all` fan-out.
    struct ScriptedBatchPool {
        /// Per item: `(fund_free, fails)`. A short vector returns fewer outcomes than deposits.
        script: parking_lot::Mutex<Vec<(bool, bool)>>,
        /// Return one error for the whole batch, shaped like the Curvy chunk failure.
        whole_batch_fails: bool,
        /// Return a single `Err` for the whole call, so the pool-wide failure arm runs.
        whole_call_fails: bool,
        /// When set, return exactly this instead of running the script, so a test can shape
        /// outcomes a well-behaved pool would not produce (a repeated id, say). Each entry is
        /// either a success id or a failure class.
        raw_outcomes: Option<Vec<RawOutcome>>,
    }

    /// The awaiting flush path: whatever failed is given up on at once, as on shutdown.
    async fn flush_then_abandon(
        pool: Arc<ScriptedBatchPool>,
        ledger: &parking_lot::Mutex<SpendLedger>,
        batch: Vec<super::BufferedDeposit<Arc<ScriptedBatchPool>, EthDepositKey>>,
    ) {
        let in_flight = moka::sync::Cache::builder().max_capacity(1).build();
        let (failed, refused) = flush_deposit_batch::<_, EthDepositKey>(
            pool,
            moka::sync::Cache::builder().max_capacity(1).build(),
            in_flight.clone(),
            ledger,
            &super::PixDepositCancel::default(),
            batch,
        )
        .await;
        super::abandon_deposits::<Arc<ScriptedBatchPool>, EthDepositKey>(failed, &in_flight, ledger);
        super::abandon_deposits::<Arc<ScriptedBatchPool>, EthDepositKey>(refused, &in_flight, ledger);
    }

    #[derive(Debug, thiserror::Error)]
    #[error("scripted failure")]
    struct ScriptedFailure;

    /// One outcome a [`ScriptedBatchPool`] returns verbatim.
    #[derive(Clone, Copy, Debug)]
    enum RawOutcome {
        Success(PixAddressId),
        FundFreeFailure,
    }

    #[async_trait::async_trait]
    impl hopr_api::chain::DepositPool<EthDepositKey> for ScriptedBatchPool {
        type Error = StrategyError;
        type PoolDepositData = ByteDepositData;
        type Receipt = ();

        fn pool_id(&self) -> PixPoolId {
            PixPoolId::ORIGINAL
        }

        async fn generate_deposit_data(
            &self,
            id: &PixAddressId,
        ) -> std::result::Result<Self::PoolDepositData, StrategyError> {
            Ok(ByteDepositData::new(PixPoolId::ORIGINAL, *id, DEPOSIT_MARKER_PAYLOAD))
        }

        async fn deposit_funds_to(
            &self,
            _: &PixAddressId,
            _: &Address,
            _: HoprBalance,
            _: Self::PoolDepositData,
        ) -> std::result::Result<Self::Receipt, StrategyError> {
            // Follow the script, so a single-item flush exercises a real failure rather than
            // always succeeding.
            let script = self.script.lock().first().copied().unwrap_or((true, false));
            match script {
                (_, false) => Ok(()),
                (true, true) => Err(StrategyError::GeneralError(
                    hopr_api::types::primitive::prelude::GeneralError::InvalidInput,
                )),
                (false, true) => Err(StrategyError::other(ScriptedFailure)),
            }
        }

        async fn deposit_funds_to_multiple(
            &self,
            deposits: &[(PixAddressId, Address, HoprBalance, Self::PoolDepositData)],
        ) -> Result<Vec<std::result::Result<(PixAddressId, Self::Receipt), Self::Error>>, Self::Error> {
            if self.whole_call_fails {
                return Err(StrategyError::other(ScriptedFailure));
            }
            if let Some(raw) = self.raw_outcomes.clone() {
                return Ok(raw
                    .into_iter()
                    .map(|outcome| match outcome {
                        RawOutcome::Success(id) => Ok((id, ())),
                        RawOutcome::FundFreeFailure => Err(StrategyError::GeneralError(
                            hopr_api::types::primitive::prelude::GeneralError::InvalidInput,
                        )),
                    })
                    .collect());
            }
            let script = self.script.lock().clone();
            if self.whole_batch_fails {
                // The first item's class applies to all, as one chunk failure does.
                let fund_free = script.first().map(|(fund_free, _)| *fund_free).unwrap_or(true);
                return Ok(deposits
                    .iter()
                    .map(|(id, ..)| {
                        Err(if fund_free {
                            StrategyError::GeneralError(hopr_api::types::primitive::prelude::GeneralError::InvalidInput)
                        } else {
                            StrategyError::other(ScriptedFailure)
                        })
                        .map(|_: ()| (*id, ()))
                    })
                    .collect());
            }
            let mut outcomes = Vec::new();
            for ((id, ..), (fund_free, fails)) in deposits.iter().zip(script) {
                if fails {
                    outcomes.push(if fund_free {
                        Err(StrategyError::GeneralError(
                            hopr_api::types::primitive::prelude::GeneralError::InvalidInput,
                        ))
                    } else {
                        Err(StrategyError::other(ScriptedFailure))
                    });
                } else {
                    outcomes.push(Ok((*id, ())));
                }
            }
            Ok(outcomes)
        }

        fn notify_deposit(
            &self,
            _: PixAddressId,
            _: Address,
            _: HoprBalance,
        ) -> std::result::Result<hopr_api::chain::DepositNotification<'static, Address, Self::Error>, Self::Error>
        {
            Err(StrategyError::CriteriaNotSatisfied)
        }

        async fn withdraw_deposit(
            &self,
            _: &PixAddressId,
            _: &EthDepositKey,
            _: Address,
            _: Option<HoprBalance>,
        ) -> std::result::Result<Self::Receipt, StrategyError> {
            Ok(())
        }

        async fn pool_transfer(
            &self,
            _: PoolTransferSource<'_, EthDepositKey>,
            _: &PixAddressId,
            _: Address,
            _: Self::PoolDepositData,
            _: Option<HoprBalance>,
        ) -> std::result::Result<Self::Receipt, StrategyError> {
            Ok(())
        }

        /// Not funded by this mock: the funding policy is never exercised against it.
        async fn fund(&self, _amount: HoprBalance) -> std::result::Result<(), StrategyError> {
            Err(StrategyError::CriteriaNotSatisfied)
        }

        /// Zero available: the funding policy is never exercised against this mock, and a
        /// zero balance would refuse a top-up it cannot pay for.
        async fn available_balance(&self) -> std::result::Result<HoprBalance, StrategyError> {
            Ok(HoprBalance::zero())
        }
    }

    /// Projects one event's flush input without a live pool.
    fn buffered(address: Address, amount: HoprBalance) -> (PixAddressId, Address, HoprBalance, ByteDepositData) {
        let id = pix_id(1);
        (
            id,
            address,
            amount,
            ByteDepositData::new(PixPoolId::ORIGINAL, id, DEPOSIT_MARKER_PAYLOAD),
        )
    }

    fn scripted_pool(script: (bool, bool)) -> Arc<ScriptedBatchPool> {
        Arc::new(ScriptedBatchPool {
            script: parking_lot::Mutex::new(vec![script]),
            whole_call_fails: false,
            whole_batch_fails: false,
            raw_outcomes: None,
        })
    }

    /// gnosis/gnosis_vpn#843: a deposit that failed during an outage lands once the pool recovers,
    /// and keeps its destination and spend until then.
    #[test_log::test(tokio::test)]
    async fn a_failed_deposit_is_requeued_until_the_pool_recovers() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(30));
        let spend = ledger.lock().commit(amount, std::time::Instant::now());
        let pool = scripted_pool((false, true));
        let processed: moka::sync::Cache<PixAddressId, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        in_flight.insert(address, ());
        let (stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            pool.clone(),
            processed.clone(),
            in_flight.clone(),
            Arc::clone(&ledger),
            None,
            Default::default(),
            Default::default(),
            StdDuration::from_secs(60),
            stop,
            super::PixDepositCancel::default(),
            vec![((id, address, amount, data, spend), true)],
        ));
        tokio::time::sleep(StdDuration::from_millis(200)).await;
        assert!(!processed.contains_key(&id) && in_flight.contains_key(&address));

        *pool.script.lock() = vec![(true, false)];
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;
        drop(stop_tx);

        assert!(processed.contains_key(&id), "the requeued deposit must land");
        assert!(
            !in_flight.contains_key(&address),
            "a landed deposit frees its destination"
        );
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            amount,
            "a landed deposit keeps its spend"
        );
        Ok(())
    }

    /// Past the window the deposit is abandoned like before the requeue existed: destination
    /// freed, fund-free spend refunded. The pool would accept it, so it must not even be tried.
    #[test_log::test(tokio::test)]
    async fn a_requeued_deposit_is_abandoned_once_its_window_runs_out() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(30));
        let spend = ledger.lock().commit(amount, std::time::Instant::now());
        let processed: moka::sync::Cache<PixAddressId, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        in_flight.insert(address, ());
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        tokio::time::timeout(
            StdDuration::from_secs(10),
            super::requeue_failed_deposits::<_, EthDepositKey>(
                scripted_pool((true, false)),
                processed.clone(),
                in_flight.clone(),
                Arc::clone(&ledger),
                None,
                Default::default(),
                Default::default(),
                StdDuration::from_millis(300),
                stop,
                super::PixDepositCancel::default(),
                vec![((id, address, amount, data, spend), true)],
            ),
        )
        .await?;

        assert!(!processed.contains_key(&id), "an expired deposit is not retried");
        assert!(!in_flight.contains_key(&address));
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::zero()
        );
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn shutdown_abandons_requeued_deposits_at_once() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(30));
        let spend = ledger.lock().commit(amount, std::time::Instant::now());
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        in_flight.insert(address, ());
        let (stop_tx, stop) = tokio::sync::watch::channel(false);
        stop_tx.send_replace(true);

        tokio::time::timeout(
            StdDuration::from_secs(1),
            super::requeue_failed_deposits::<_, EthDepositKey>(
                scripted_pool((false, true)),
                moka::sync::Cache::builder().max_capacity(8).build(),
                in_flight.clone(),
                Arc::clone(&ledger),
                None,
                Default::default(),
                Default::default(),
                StdDuration::from_secs(3600),
                stop,
                super::PixDepositCancel::default(),
                vec![((id, address, amount, data, spend), true)],
            ),
        )
        .await?;
        assert!(!in_flight.contains_key(&address));
        Ok(())
    }

    /// Deposit data the pool cannot read is not requeued: a corrected event for the same
    /// destination must find it free.
    #[test_log::test(tokio::test)]
    async fn a_permanently_refused_deposit_is_not_requeued() {
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(30));
        let spend = SpendLedger::default().commit(amount, std::time::Instant::now());
        let (failed, refused) = flush_deposit_batch::<_, EthDepositKey>(
            scripted_pool((true, true)),
            moka::sync::Cache::builder().max_capacity(8).build(),
            moka::sync::Cache::builder().max_capacity(8).build(),
            &parking_lot::Mutex::new(SpendLedger::default()),
            &super::PixDepositCancel::default(),
            vec![(id, address, amount, data, spend)],
        )
        .await;
        assert!(failed.is_empty());
        assert_eq!(refused.len(), 1);
    }

    /// [`DepositPool`] promises no idempotency, so a failure that may have paid is not requeued.
    #[test_log::test(tokio::test)]
    async fn a_failure_that_may_have_paid_is_not_requeued() {
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(30));
        let spend = SpendLedger::default().commit(amount, std::time::Instant::now());
        let (failed, given_up) = flush_deposit_batch::<_, EthDepositKey>(
            scripted_pool((false, true)),
            moka::sync::Cache::builder().max_capacity(8).build(),
            moka::sync::Cache::builder().max_capacity(8).build(),
            &parking_lot::Mutex::new(SpendLedger::default()),
            &super::PixDepositCancel::default(),
            vec![(id, address, amount, data, spend)],
        )
        .await;
        assert!(failed.is_empty());
        assert_eq!(given_up.len(), 1);
    }

    /// A flush blocked on an earlier operation is reported as pending, not as a failed deposit.
    #[cfg(feature = "strategy-pix-curvy")]
    #[test]
    fn a_pending_flush_failure_is_reported_as_pending() {
        use crate::pix::pools::curvy::CurvyDepositPoolError;

        let pending: StrategyError = CurvyDepositPoolError::ReconciliationPending.into();
        assert!(pending.is_reconciliation_pending());
        report_deposit_flush_failure(PixPoolId::ORIGINAL, &pending, Some(&pix_id(1)), 1);

        let failed = StrategyError::other(ScriptedFailure);
        assert!(!failed.is_reconciliation_pending());
        report_deposit_flush_failure(PixPoolId::ORIGINAL, &failed, None, 2);
    }

    /// Batch refunds are attributed per item: a fund-free item among successful ones still
    /// refunds, and one ambiguous failure stops every refund in the batch.
    #[test_log::test(tokio::test)]
    async fn test_batch_refunds_only_when_every_failure_is_fund_free() -> anyhow::Result<()> {
        let first: Address = [0x42u8; 20].into();
        let second: Address = [0x43u8; 20].into();

        // Attempt 1: one settles, one fails fund-free. Only the failure's amount comes back.
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let mut batch = Vec::new();
        for address in [first, second] {
            let amount = HoprBalance::new_base(10);
            let (id, address, amount, data) = buffered(address, amount);
            let spend = ledger.lock().commit(amount, std::time::Instant::now());
            batch.push((id, address, amount, data, spend));
        }
        let pool = Arc::new(ScriptedBatchPool {
            script: parking_lot::Mutex::new(vec![(true, false), (true, true)]),
            whole_call_fails: false,
            whole_batch_fails: false,
            raw_outcomes: None,
        });
        flush_then_abandon(pool.clone(), &ledger, batch).await;
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::new_base(10),
            "the settled item stays counted and the fund-free failure is refunded"
        );
        Ok(())
    }

    /// The Curvy batch shape: one error for the whole chunk, fanned out to every item.
    ///
    /// A fund-free chunk failure refunds all items; an ambiguous one refunds none.
    #[test_log::test(tokio::test)]
    async fn test_a_whole_batch_failure_refunds_every_item_or_none() -> anyhow::Result<()> {
        for (fund_free, expected_spent) in [(true, HoprBalance::zero()), (false, HoprBalance::new_base(20))] {
            let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
            let mut batch = Vec::new();
            for address in [[0x42u8; 20].into(), [0x43u8; 20].into()] {
                let (id, address, amount, data) = buffered(address, HoprBalance::new_base(10));
                let spend = ledger.lock().commit(amount, std::time::Instant::now());
                batch.push((id, address, amount, data, spend));
            }
            let pool = Arc::new(ScriptedBatchPool {
                script: parking_lot::Mutex::new(vec![(fund_free, true)]),
                whole_call_fails: false,
                whole_batch_fails: true,
                raw_outcomes: None,
            });
            flush_then_abandon(pool, &ledger, batch).await;
            assert_eq!(
                ledger
                    .lock()
                    .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
                expected_spent,
                "fund_free={fund_free}"
            );
        }
        Ok(())
    }

    /// A pool-wide failure is one error for the whole call, not one per item; an opaque one
    /// refunds nothing.
    #[test_log::test(tokio::test)]
    async fn test_a_whole_call_failure_keeps_every_reservation() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let mut batch = Vec::new();
        for address in [[0x42u8; 20].into(), [0x43u8; 20].into()] {
            let (id, address, amount, data) = buffered(address, HoprBalance::new_base(10));
            let spend = ledger.lock().commit(amount, std::time::Instant::now());
            batch.push((id, address, amount, data, spend));
        }
        let pool = Arc::new(ScriptedBatchPool {
            script: parking_lot::Mutex::new(Vec::new()),
            whole_call_fails: true,
            whole_batch_fails: false,
            raw_outcomes: None,
        });
        flush_then_abandon(pool, &ledger, batch).await;

        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::new_base(20),
            "an opaque pool-wide failure refunds nothing"
        );
        Ok(())
    }

    /// A pool that repeats a success id must not have an unaccounted deposit refunded.
    ///
    /// The batch is `[A, B]` and the pool answers `[Ok(A), Ok(A), Err(fund-free)]`. Only A is
    /// accounted for and B's fate is unknown, so B must stay counted — even though pairing one
    /// failure with the one unaccounted deposit would otherwise look consistent.
    #[test_log::test(tokio::test)]
    async fn test_duplicate_success_ids_refund_nothing() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let mut batch = Vec::new();
        for address in [[0x42u8; 20].into(), [0x43u8; 20].into()] {
            let (id, address, amount, data) = buffered(address, HoprBalance::new_base(10));
            let spend = ledger.lock().commit(amount, std::time::Instant::now());
            batch.push((id, address, amount, data, spend));
        }
        let ids: Vec<PixAddressId> = batch.iter().map(|(id, ..)| *id).collect();
        let pool = Arc::new(ScriptedBatchPool {
            script: parking_lot::Mutex::new(Vec::new()),
            whole_call_fails: false,
            whole_batch_fails: false,
            raw_outcomes: Some(vec![
                RawOutcome::Success(ids[0]),
                RawOutcome::Success(ids[0]),
                RawOutcome::FundFreeFailure,
            ]),
        });
        flush_then_abandon(pool, &ledger, batch).await;
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::new_base(20),
            "a repeated success id must not refund an unaccounted deposit"
        );
        Ok(())
    }

    /// A success id from outside the batch must not count as an accounted-for deposit.
    ///
    /// The batch is `[A, B]` and the pool answers `[Ok(X), Err(fund-free)]`. `X` settles nothing
    /// in this batch, so neither A nor B has been accounted for and both must stay counted.
    #[test_log::test(tokio::test)]
    async fn test_foreign_success_id_refunds_nothing() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let mut batch = Vec::new();
        for address in [[0x42u8; 20].into(), [0x43u8; 20].into()] {
            let (id, address, amount, data) = buffered(address, HoprBalance::new_base(10));
            let spend = ledger.lock().commit(amount, std::time::Instant::now());
            batch.push((id, address, amount, data, spend));
        }
        let foreign = pix_id(1);
        let pool = Arc::new(ScriptedBatchPool {
            script: parking_lot::Mutex::new(Vec::new()),
            whole_call_fails: false,
            whole_batch_fails: false,
            raw_outcomes: Some(vec![RawOutcome::Success(foreign), RawOutcome::FundFreeFailure]),
        });
        flush_then_abandon(pool, &ledger, batch).await;
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::new_base(20),
            "a foreign success id must not refund a batch item whose fate is unknown"
        );
        Ok(())
    }

    /// A short `BatchOutcomes` leaves items unaccounted for, so nothing is refunded.
    #[test_log::test(tokio::test)]
    async fn test_short_batch_outcomes_refund_nothing() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let mut batch = Vec::new();
        for address in [[0x42u8; 20].into(), [0x43u8; 20].into()] {
            let (id, address, amount, data) = buffered(address, HoprBalance::new_base(10));
            let spend = ledger.lock().commit(amount, std::time::Instant::now());
            batch.push((id, address, amount, data, spend));
        }
        // Two deposits, one outcome: the other item's fate is unknown.
        let pool = Arc::new(ScriptedBatchPool {
            script: parking_lot::Mutex::new(vec![(true, true)]),
            whole_call_fails: false,
            whole_batch_fails: false,
            raw_outcomes: None,
        });
        flush_then_abandon(pool.clone(), &ledger, batch).await;
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::new_base(20)
        );
        Ok(())
    }

    /// A zero window would evict every entry the instant it was written, silently disabling a
    /// limit the operator believes is armed. The builder is where that is caught — and it did not
    /// validate its config at all before this.
    #[test_log::test(tokio::test)]
    async fn test_build_rejects_a_zero_spend_window() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;

        let result = PixStrategy::new(spend_cfg(HoprBalance::new_base(50), StdDuration::ZERO))
            .build_non_anonymous::<_, Address>(node, BOB_KP.clone(), Default::default());

        assert!(matches!(result, Err(StrategyError::InvalidConfiguration(_))));
        Ok(())
    }

    // ── Builder config validation ──────────────────────────────────

    /// The *pool* config is validated too, not just the strategy's.
    ///
    /// `NonAnonymousDepositPoolConfig` has carried validators since it was written and derived
    /// `Validate` for them, but no builder ever ran them — a tracking time the pool's own
    /// constraint forbids was accepted and turned into a polling interval of zero.
    #[test_log::test(tokio::test)]
    async fn test_build_non_anonymous_rejects_an_invalid_pool_config() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;

        let result = PixStrategy::new(PixStrategyConfig::default()).build_non_anonymous::<_, Address>(
            node,
            BOB_KP.clone(),
            crate::pix::pools::plain::PoolConfig {
                max_deposit_tracking_time: StdDuration::ZERO,
                ..Default::default()
            },
        );

        assert!(matches!(result, Err(StrategyError::InvalidConfiguration(_))));
        Ok(())
    }

    /// The pool signs sweep-gas top-ups with the key it is handed, and gates them on that same
    /// key's balance. A key that is not the node's would therefore top up gas out of an account
    /// unrelated to the one deposits settle from — silently, and only on the sweep path, which is
    /// the hardest place to notice it. The builder is the one place that can see both.
    #[test_log::test(tokio::test)]
    async fn test_build_non_anonymous_rejects_a_key_that_is_not_the_nodes() -> anyhow::Result<()> {
        let (cc, node, _pool) = entry_side(&[]).await?;

        let stranger = ChainKeypair::from_secret(&[7u8; 32])?;
        assert_ne!(stranger.public().to_address(), node.identity().node_address);

        // Discarded rather than inspected: `Strategy` is `Display + Send`, not `Debug`.
        let result = PixStrategy::new(PixStrategyConfig::default())
            .build_non_anonymous_with_client::<_, Address, _>(node, stranger, Default::default(), cc.client())
            .map(|_| ());

        assert!(
            matches!(result, Err(StrategyError::InvalidConfiguration(_))),
            "a foreign node key must be refused, got {result:?}"
        );
        Ok(())
    }

    /// The plain pool pays from the Safe: a funding policy would read the Safe and fund nothing
    /// on every flush, so the builder refuses it rather than letting it run as a no-op.
    #[test_log::test(tokio::test)]
    async fn test_build_non_anonymous_rejects_a_funding_policy() -> anyhow::Result<()> {
        let (cc, node, _pool) = entry_side(&[]).await?;
        let cfg = PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(1),
                top_up: HoprBalance::new_base(2),
                fund_at_startup: false,
            }),
            ..Default::default()
        };

        let result = PixStrategy::new(cfg)
            .build_non_anonymous_with_client::<_, Address, _>(node, BOB_KP.clone(), Default::default(), cc.client())
            .map(|_| ());

        assert!(
            matches!(result, Err(StrategyError::InvalidConfiguration(_))),
            "a funding policy on the plain pool must be refused, got {result:?}"
        );
        Ok(())
    }

    /// Zero retries means "one attempt, no backoff" — the documented meaning of a budget counted
    /// *in addition to* the first attempt, and what most of the tests in this file rely on.
    ///
    /// It was declared `range(min = 1)`, contradicting that. Harmless while nothing validated;
    /// turning validation on would have made a legitimate config unbuildable.
    #[test_log::test(tokio::test)]
    async fn test_build_non_anonymous_accepts_zero_retry_budgets() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;

        PixStrategy::new(PixStrategyConfig::default()).build_non_anonymous::<_, Address>(
            node,
            BOB_KP.clone(),
            crate::pix::pools::plain::PoolConfig {
                max_deposit_retries: 0,
                max_sweep_retries: 0,
                ..Default::default()
            },
        )?;

        Ok(())
    }

    /// The curvy pool validates its config before it looks for the operator key or opens the
    /// state file, which is why this needs neither. It does need the state password, which the
    /// builder resolves before it constructs the pool.
    ///
    /// Validation happens inside `CurvyDepositPool::new` rather than in the builder — the
    /// environment overrides have to be applied first — so this also pins that the builder still
    /// surfaces it.
    #[cfg(feature = "strategy-pix-curvy")]
    #[test_log::test(tokio::test)]
    async fn test_build_curvy_rejects_an_invalid_pool_config() -> anyhow::Result<()> {
        use hopr_api::types::crypto::prelude::BjjPublicKey;

        let (_cc, node, _pool) = entry_side(&[]).await?;

        let result = PixStrategy::new(PixStrategyConfig {
            pix_recovery_password: Some("test_password".to_owned().into()),
            ..Default::default()
        })
        .build_curvy::<_, BjjPublicKey>(
            node,
            crate::pix::pools::curvy::PoolConfig {
                max_deposit_tracking_time: StdDuration::ZERO,
                ..Default::default()
            },
        );

        match result {
            Err(StrategyError::InvalidConfiguration(message)) => {
                assert!(message.contains("max_deposit_tracking_time"), "{message}")
            }
            other => panic!("expected a rejected pool config, got {:?}", other.err()),
        }
        Ok(())
    }

    #[test]
    fn test_pix_recovery_password_prefers_the_configured_value_over_the_environment() {
        const ENV: &str = "HOPRD_TEST_PIX_RECOVERY_PASSWORD_PRECEDENCE";
        let environment = |value: &'static str| move |name: &str| (name == ENV).then(|| value.to_owned());
        let empty_environment = |_: &str| None;

        let neither = PixStrategyConfig::default();
        match neither.pix_recovery_password_with("test", environment("from the environment")) {
            Err(StrategyError::InvalidConfiguration(message)) => {
                assert!(message.contains("pix_recovery_password"), "{message}")
            }
            other => panic!("expected a missing password, got {:?}", other.err()),
        }

        let from_env = PixStrategyConfig {
            pix_recovery_password_env: Some(ENV.to_owned()),
            ..Default::default()
        };
        assert_eq!(
            from_env
                .pix_recovery_password_with("test", environment("from the environment"))
                .unwrap(),
            "from the environment"
        );
        match from_env.pix_recovery_password_with("test", empty_environment) {
            Err(StrategyError::InvalidConfiguration(message)) => assert!(message.contains(ENV), "{message}"),
            other => panic!("expected a missing variable, got {:?}", other.err()),
        }

        let configured = PixStrategyConfig {
            pix_recovery_password: Some("from the configuration".to_owned().into()),
            ..from_env
        };
        assert_eq!(
            configured
                .pix_recovery_password_with("test", environment("from the environment"))
                .unwrap(),
            "from the configuration"
        );

        // The configured password is neither printed nor written back out.
        assert!(!format!("{configured:?}").contains("from the configuration"));
        let dumped = serde_json::to_string(&configured).unwrap();
        assert!(!dumped.contains("\"pix_recovery_password\""), "{dumped}");
        assert!(dumped.contains("\"pix_recovery_password_env\""), "{dumped}");
    }

    /// A key derived from an empty password seals nothing, so it is refused from either source,
    /// and the error says which one supplied it.
    #[test]
    fn test_pix_recovery_password_rejects_an_empty_password() {
        const ENV: &str = "HOPRD_TEST_PIX_RECOVERY_PASSWORD_EMPTY";
        let empty_variable = |name: &str| (name == ENV).then(String::new);

        let configured = PixStrategyConfig {
            pix_recovery_password: Some(String::new().into()),
            ..Default::default()
        };
        match configured.pix_recovery_password_with("test", empty_variable) {
            Err(StrategyError::InvalidConfiguration(message)) => {
                assert!(message.contains("pix_recovery_password must not be empty"), "{message}")
            }
            other => panic!("expected an empty password, got {:?}", other.err()),
        }

        let from_env = PixStrategyConfig {
            pix_recovery_password_env: Some(ENV.to_owned()),
            ..Default::default()
        };
        match from_env.pix_recovery_password_with("test", empty_variable) {
            Err(StrategyError::InvalidConfiguration(message)) => {
                assert!(message.contains(&format!("{ENV} must not be empty")), "{message}")
            }
            other => panic!("expected an empty password, got {:?}", other.err()),
        }
    }

    /// The Curvy state file is sealed under the PIX recovery password, so a build without one —
    /// neither the field nor the environment variable it names — is refused at startup rather
    /// than opening an unsealed state file.
    #[cfg(feature = "strategy-pix-curvy")]
    #[test_log::test(tokio::test)]
    async fn test_build_curvy_requires_the_pix_recovery_password() -> anyhow::Result<()> {
        use hopr_api::types::crypto::prelude::BjjPublicKey;

        // Never set by anything, so the builder finds it missing; the process environment is
        // only ever read here, never written.
        const UNSET_PASSWORD_ENV: &str = "HOPRD_TEST_CURVY_STATE_PASSWORD_NEVER_SET";

        let (_cc, node, _pool) = entry_side(&[]).await?;
        let state = tempfile::tempdir()?;
        let cfg = || crate::pix::pools::curvy::PoolConfig {
            relayer_url: Some("http://127.0.0.1:1/".parse().unwrap()),
            state_path: Some(state.path().join("curvy.redb")),
            ..Default::default()
        };
        let strategy_cfg = || PixStrategyConfig {
            pix_recovery_password: Some("test_password".to_owned().into()),
            ..Default::default()
        };

        // The state file is sealed under the PIX recovery password, so the field is required...
        let result =
            PixStrategy::new(PixStrategyConfig::default()).build_curvy::<_, BjjPublicKey>(Arc::clone(&node), cfg());
        match result {
            Err(StrategyError::InvalidConfiguration(message)) => {
                assert!(message.contains("pix_recovery_password_env"), "{message}")
            }
            other => panic!("expected a missing recovery password, got {:?}", other.err()),
        }
        // ...and so is the variable it names.
        let result = PixStrategy::new(PixStrategyConfig {
            pix_recovery_password_env: Some(UNSET_PASSWORD_ENV.to_owned()),
            ..Default::default()
        })
        .build_curvy::<_, BjjPublicKey>(Arc::clone(&node), cfg());
        match result {
            Err(StrategyError::InvalidConfiguration(message)) => {
                assert!(message.contains(UNSET_PASSWORD_ENV), "{message}")
            }
            other => panic!("expected a missing recovery password, got {:?}", other.err()),
        }

        PixStrategy::new(strategy_cfg()).build_curvy::<_, BjjPublicKey>(node, cfg())?;
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_new_deposit_address_dedup_skips_duplicate() -> anyhow::Result<()> {
        let da: Address = [0x42u8; 20].into();
        let sim = BlokliTestStateBuilder::default().with_generated_accounts(
            &[&*ALICE, &*CHRIS],
            false,
            XDaiBalance::new_base(1),
            HoprBalance::new_base(1000),
        );
        let sim = with_self_safed_node(sim, *BOB, 9, HoprBalance::new_base(1000))
            // `deposit_funds_to` reads the destination balance before transferring, and the
            // stub chain has no entry for an address that was never funded.
            .with_balances([(da, HoprBalance::zero())])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let id = pix_id(1);
        let mk = |id| {
            PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
                id,
                da.into(),
                20,
                pool_deposit_data(id),
            ))
        };
        let bb: HoprBalance = hopr_balance(&*cc, *BOB).await?;
        s.on_pix_event(mk(id)).await?;
        s.flush_deposits().await;
        assert_eq!(hopr_balance(&*cc, *BOB).await?, bb - HoprBalance::new_base(20));
        s.on_pix_event(mk(id)).await?;
        s.flush_deposits().await;
        assert_eq!(hopr_balance(&*cc, *BOB).await?, bb - HoprBalance::new_base(20));
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_build_with_recovery_path_opens_store() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("pix.redb");
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        PixStrategy::new(PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: Some(db.clone()),
            pix_recovery_password: Some("test_password".to_owned().into()),
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        })
        .build_non_anonymous::<_, Address>(
            Arc::new(ChainNode(Arc::new(cc))),
            BOB_KP.clone(),
            Default::default(),
        )?;
        assert!(db.exists());
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_private_key_recovered_with_recovery_store() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        // No environment variable here: the store is opened directly and the config leaves
        // `pix_recovery_password_env` unset.
        let store = PixRecoveryStore::open(dir.path().join("pix.redb"), "test_password")?;
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let rkp = ChainKeypair::from_secret(&rk)?;
        let ra = rkp.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            .with_balances([(ra, HoprBalance::new_base(50))])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        register_test_safe(&connector, *BOB).await?;
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, Some(store));
        let id = pix_id(1);
        s.recovery_store
            .as_ref()
            .unwrap()
            .insert(&id, &hopr_api::chain::PixDepositSecret(rk.into()))?;
        s.on_pix_event(PixEvent::PrivateKeyRecovered(
            hopr_api::node::PixPrivateKeyRecovered::new(
                PixPoolId::ORIGINAL,
                id,
                hopr_api::chain::PixDepositSecret(rk.into()),
            ),
        ))
        .await?;
        s.flush_withdrawals().await;
        assert!(!s.recovery_store.as_ref().unwrap().contains(&id)?);
        assert!(hopr_balance(&*cc, ra).await?.is_zero());
        Ok(())
    }

    /// The pool must refuse to sweep an address that holds nothing instead of reporting a
    /// zero-value success, so the caller cannot mistake "the deposit has not landed" for
    /// "the deposit has been withdrawn".
    #[test_log::test(tokio::test)]
    async fn test_sweep_of_empty_deposit_address_is_rejected() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            // The deposit address exists on-chain but is still empty.
            .with_balances([(ra, HoprBalance::zero())])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let node = Arc::new(ChainNode(Arc::new(cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        );

        let started = std::time::Instant::now();
        let result = pool
            .withdraw_deposit(
                &pix_id(1),
                &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
                *BOB,
                None,
            )
            .await;

        assert!(matches!(result, Err(StrategyError::CriteriaNotSatisfied)));
        assert!(
            started.elapsed() < StdDuration::from_secs(1),
            "a zero retry budget must fail on the first attempt, without any backoff"
        );
        Ok(())
    }

    /// A sweep whose deposit has not landed yet must keep trying: the pool owns the retry, so
    /// a deposit that arrives during the backoff is swept without the caller doing anything.
    #[test_log::test(tokio::test)]
    async fn test_sweep_retries_until_the_deposit_lands() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let deposit = HoprBalance::new_base(5);
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            // Funds the transfer that makes the deposit land mid-retry.
            .with_balances([(*BOB, HoprBalance::new_base(1000))])
            // The deposit address has gas but no wxHOPR yet.
            .with_balances([(ra, HoprBalance::zero())])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg_with_retries(StdDuration::from_secs(60), XDaiBalance::zero(), 0, 3),
            client,
        );

        // The deposit lands after the first attempt has already failed.
        let funder = Arc::clone(&cc);
        let landing = tokio::spawn(async move {
            tokio::time::sleep(StdDuration::from_millis(300)).await;
            funder.withdraw(deposit, &ra).await?.await?;
            Ok::<_, anyhow::Error>(())
        });

        let result = pool
            .withdraw_deposit(
                &pix_id(1),
                &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
                *CHRIS,
                None,
            )
            .await;
        landing.await??;

        assert!(
            result.is_ok(),
            "the sweep must succeed once the deposit lands: {result:?}"
        );
        assert_eq!(
            hopr_balance(&*cc, ra).await?,
            HoprBalance::zero(),
            "the deposit address must be emptied by the sweep"
        );
        Ok(())
    }

    /// `pool_transfer` must move the deposit to the destination it is *given*.
    ///
    /// It delegates to `withdraw_deposit`, whose every other caller passes the Safe — so the
    /// one thing that can go wrong in the delegation is the destination being dropped and the
    /// funds landing in the Safe anyway. That would look like success from the return value.
    /// `CHRIS` is deliberately neither the Safe (`BOB`) nor the deposit address.
    #[test_log::test(tokio::test)]
    async fn test_pool_transfer_moves_the_deposit_to_the_given_destination() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let deposit = HoprBalance::new_base(7);
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            // A funded deposit address with gas of its own to pay for the transfer.
            .with_balances([(ra, deposit)])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        );

        let safe_before = hopr_balance(&*cc, *BOB).await?;
        let dst_before = hopr_balance(&*cc, *CHRIS).await?;

        let dst_id = pix_id(2);
        pool.pool_transfer(
            PoolTransferSource::Deposit {
                id: &pix_id(1),
                key: &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
            },
            &dst_id,
            *CHRIS,
            ByteDepositData::new(PixPoolId::ORIGINAL, dst_id, DEPOSIT_MARKER_PAYLOAD),
            None,
        )
        .await?;

        assert_eq!(
            hopr_balance(&*cc, ra).await?,
            HoprBalance::zero(),
            "the deposit address must be emptied by the transfer"
        );
        assert_eq!(
            hopr_balance(&*cc, *CHRIS).await?,
            dst_before + deposit,
            "the destination passed to pool_transfer must receive the deposit"
        );
        assert_eq!(
            hopr_balance(&*cc, *BOB).await?,
            safe_before,
            "the Safe must not receive anything: this is a transfer, not a withdrawal"
        );
        Ok(())
    }

    /// An empty address is refused rather than reported as a no-op transfer.
    ///
    /// Same contract as the sweep, and for the same reason: a `pool_transfer` that "succeeded"
    /// while moving nothing is indistinguishable from one that moved the funds, so a caller
    /// tracking the deposit would drop it.
    #[test_log::test(tokio::test)]
    async fn test_pool_transfer_of_empty_address_is_rejected() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_balances([(ra, HoprBalance::zero())])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let node = Arc::new(ChainNode(Arc::new(cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        );

        let dst_id = pix_id(2);
        let result = pool
            .pool_transfer(
                PoolTransferSource::Deposit {
                    id: &pix_id(1),
                    key: &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
                },
                &dst_id,
                *CHRIS,
                ByteDepositData::new(PixPoolId::ORIGINAL, dst_id, DEPOSIT_MARKER_PAYLOAD),
                None,
            )
            .await;

        assert!(
            matches!(result, Err(StrategyError::CriteriaNotSatisfied)),
            "an empty address must be refused, got {result:?}"
        );
        Ok(())
    }

    /// Both entry points that are handed a payload refuse one this pool cannot read.
    ///
    /// Asserted at the pool rather than through the strategy because that is where the check lives:
    /// the `PixDepositData` conversion is shared by every pool and cannot know what any one of them
    /// reads, so `DEPOSIT_MARKER_PAYLOAD` is enforced here.
    ///
    /// Everything else is set up to succeed — the Safe is funded, the deposit address holds a
    /// balance and its own gas — so the payload is the only thing that can be refusing these calls.
    /// The balance assertions are the substance: a rejection that still moved the funds would be
    /// the failure the check exists to prevent, and the error alone would not catch it.
    #[test_log::test(tokio::test)]
    async fn test_pool_refuses_a_payload_it_cannot_read() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let dest_addr = Address::from([0x42u8; 20]);
        let deposit = HoprBalance::new_base(7);
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default().with_generated_accounts(
            &[&*ALICE, &*CHRIS],
            false,
            XDaiBalance::new_base(1),
            HoprBalance::new_base(1000),
        );
        let sim = with_self_safed_node(sim, *BOB, 9, HoprBalance::new_base(1000))
            // `deposit_funds_to` reads the destination balance before transferring, and the
            // stub chain has no entry for an address that was never funded.
            .with_balances([(dest_addr, HoprBalance::zero())])
            // A funded deposit address with gas of its own to pay for the transfer.
            .with_balances([(ra, deposit)])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        );

        let dst_before = hopr_balance(&*cc, *CHRIS).await?;

        let id = pix_id(1);
        let unreadable = ByteDepositData::new(PixPoolId::ORIGINAL, id, [0xde, 0xad, 0xbe, 0xef]);

        let deposited = pool
            .deposit_funds_to(&id, &dest_addr, HoprBalance::new_base(10), unreadable.clone())
            .await;
        assert!(
            matches!(deposited, Err(StrategyError::GeneralError(_))),
            "deposit_funds_to must refuse an unreadable payload, got {deposited:?}"
        );
        assert_eq!(
            hopr_balance(&*cc, dest_addr).await?,
            HoprBalance::zero(),
            "a refused deposit must move nothing"
        );

        let dst_id = pix_id(2);
        let transferred = pool
            .pool_transfer(
                PoolTransferSource::Deposit {
                    id: &id,
                    key: &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
                },
                &dst_id,
                *CHRIS,
                ByteDepositData::new(PixPoolId::ORIGINAL, dst_id, [0xde, 0xad, 0xbe, 0xef]),
                None,
            )
            .await;
        assert!(
            matches!(transferred, Err(StrategyError::GeneralError(_))),
            "pool_transfer must refuse an unreadable payload, got {transferred:?}"
        );
        assert_eq!(
            hopr_balance(&*cc, ra).await?,
            deposit,
            "a refused transfer must leave the deposit where it was"
        );
        assert_eq!(
            hopr_balance(&*cc, *CHRIS).await?,
            dst_before,
            "a refused transfer must move nothing"
        );

        // An empty payload is refused for the same reason a wrong one is: this pool reads exactly
        // one shape, and "nothing" is not it. Pinned separately because empty bytes are what the
        // type's own `for_id` produces, so this is the mistake most easily made.
        let empty = pool
            .deposit_funds_to(
                &id,
                &dest_addr,
                HoprBalance::new_base(10),
                ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            )
            .await;
        assert!(
            matches!(empty, Err(StrategyError::GeneralError(_))),
            "an empty payload must be refused too, got {empty:?}"
        );
        Ok(())
    }

    /// Deposit data filed under a different allocation than the deposit it arrived with is refused
    /// by the pool, even when the payload itself is the marker.
    ///
    /// The pool-level sibling of
    /// [`test_new_deposit_address_rejects_deposit_data_for_another_allocation`], and not redundant
    /// with it: that one covers the strategy's `NewDepositAddress` arm, which compares the ids on
    /// the wire form. `pool_transfer` has no such arm — the strategy never calls it — so a
    /// misfiled `dst_id` reaches the pool unchecked by anything else, and a caller that does not go
    /// through the strategy at all bypasses that comparison for deposits too.
    ///
    /// Nothing in this pool is filed per allocation, so a mismatch corrupts no state of its own.
    /// What it means is that the two ends disagree, and the id travels inside the payload precisely
    /// so that can be noticed rather than assumed. Settling regardless would make carrying it
    /// pointless.
    #[test_log::test(tokio::test)]
    async fn test_pool_refuses_deposit_data_for_another_allocation() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let dest_addr = Address::from([0x42u8; 20]);
        let deposit = HoprBalance::new_base(7);
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default().with_generated_accounts(
            &[&*ALICE, &*CHRIS],
            false,
            XDaiBalance::new_base(1),
            HoprBalance::new_base(1000),
        );
        let sim = with_self_safed_node(sim, *BOB, 9, HoprBalance::new_base(1000))
            .with_balances([(dest_addr, HoprBalance::zero())])
            // A funded deposit address with gas of its own to pay for the transfer.
            .with_balances([(ra, deposit)])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        );

        let dst_before = hopr_balance(&*cc, *CHRIS).await?;

        // The payload is exactly what the pool generates — only the allocation it is filed under
        // differs, so the id comparison is the only thing that can refuse these calls.
        let id = pix_id(1);
        let other_id = pix_id(2);
        let misfiled = ByteDepositData::new(PixPoolId::ORIGINAL, other_id, DEPOSIT_MARKER_PAYLOAD);

        let deposited = pool
            .deposit_funds_to(&id, &dest_addr, HoprBalance::new_base(10), misfiled.clone())
            .await;
        assert!(
            matches!(deposited, Err(StrategyError::GeneralError(_))),
            "deposit_funds_to must refuse deposit data filed under another allocation, got {deposited:?}"
        );
        assert_eq!(
            hopr_balance(&*cc, dest_addr).await?,
            HoprBalance::zero(),
            "a refused deposit must move nothing"
        );

        let dst_id = pix_id(3);
        let transferred = pool
            .pool_transfer(
                PoolTransferSource::Deposit {
                    id: &id,
                    key: &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
                },
                &dst_id,
                *CHRIS,
                misfiled,
                None,
            )
            .await;
        assert!(
            matches!(transferred, Err(StrategyError::GeneralError(_))),
            "pool_transfer must refuse deposit data filed under another allocation, got {transferred:?}"
        );
        assert_eq!(
            hopr_balance(&*cc, ra).await?,
            deposit,
            "a refused transfer must leave the deposit where it was"
        );
        assert_eq!(
            hopr_balance(&*cc, *CHRIS).await?,
            dst_before,
            "a refused transfer must move nothing"
        );
        Ok(())
    }

    /// `pool_transfer` inherits the sweep's retry budget, because it is the same operation.
    ///
    /// Worth pinning: the delegation is what makes this true, and someone giving
    /// `pool_transfer` its own body later would silently lose it — leaving a transfer that
    /// gives up on the first attempt while the identical withdrawal keeps trying.
    #[test_log::test(tokio::test)]
    async fn test_pool_transfer_retries_until_the_deposit_lands() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let deposit = HoprBalance::new_base(5);
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            .with_balances([(*BOB, HoprBalance::new_base(1000))])
            .with_balances([(ra, HoprBalance::zero())])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg_with_retries(StdDuration::from_secs(60), XDaiBalance::zero(), 0, 3),
            client,
        );

        let funder = Arc::clone(&cc);
        let landing = tokio::spawn(async move {
            tokio::time::sleep(StdDuration::from_millis(300)).await;
            funder.withdraw(deposit, &ra).await?.await?;
            Ok::<_, anyhow::Error>(())
        });

        let dst_id = pix_id(2);
        let result = pool
            .pool_transfer(
                PoolTransferSource::Deposit {
                    id: &pix_id(1),
                    key: &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
                },
                &dst_id,
                *CHRIS,
                ByteDepositData::new(PixPoolId::ORIGINAL, dst_id, DEPOSIT_MARKER_PAYLOAD),
                None,
            )
            .await;
        landing.await??;

        assert!(
            result.is_ok(),
            "the transfer must succeed once the deposit lands: {result:?}"
        );
        assert_eq!(
            hopr_balance(&*cc, ra).await?,
            HoprBalance::zero(),
            "the deposit address must be emptied by the transfer"
        );
        Ok(())
    }

    /// Regression: the batch sweep must retry each item.
    ///
    /// `withdraw_multiple_deposits` defaults to a `join_all` over `withdraw_deposit` and returns
    /// `Ok(Vec<Result<..>>)` — it never reports an outer error, so a retry wrapped around the
    /// *batch* can never fire. Only a retry inside `withdraw_deposit` covers these.
    #[test_log::test(tokio::test)]
    async fn test_batch_sweep_retries_each_item_independently() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let deposit = HoprBalance::new_base(5);
        let rks = [
            hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"),
            hex!("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"),
        ];
        let ras = rks
            .iter()
            .map(|rk| Ok(ChainKeypair::from_secret(rk)?.public().to_address()))
            .collect::<anyhow::Result<Vec<_>>>()?;

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            // Funds the transfers that make the deposits land mid-retry.
            .with_balances([(*BOB, HoprBalance::new_base(1000))])
            // Both deposit addresses have gas but no wxHOPR yet.
            .with_balances(ras.iter().map(|ra| (*ra, HoprBalance::zero())))
            .with_balances(ras.iter().map(|ra| (*ra, XDaiBalance::new_base(1))))
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg_with_retries(StdDuration::from_secs(60), XDaiBalance::zero(), 0, 3),
            client,
        );

        let funder = Arc::clone(&cc);
        let funded = ras.clone();
        let landing = tokio::spawn(async move {
            tokio::time::sleep(StdDuration::from_millis(300)).await;
            for ra in funded {
                funder.withdraw(deposit, &ra).await?.await?;
            }
            Ok::<_, anyhow::Error>(())
        });

        // Each key carries the allocation it belongs to, so a result can be attributed back to
        // the right id by position without a second, separately built list to keep in step.
        let keys: Vec<_> = rks
            .iter()
            .enumerate()
            .map(|(i, rk)| {
                (
                    pix_id(i as u32 + 1),
                    crate::pix::pools::plain::EthDepositKey::from_secret(rk).expect("valid test secret"),
                )
            })
            .collect();
        let results = pool.withdraw_multiple_deposits(&keys, *CHRIS).await?;
        landing.await??;

        assert_eq!(results.len(), 2);
        for (i, result) in results.iter().enumerate() {
            assert!(
                result.is_ok(),
                "batch item {i} must be retried until it succeeds: {result:?}"
            );
            assert_eq!(
                hopr_balance(&*cc, ras[i]).await?,
                HoprBalance::zero(),
                "batch item {i} must have been swept"
            );
        }
        Ok(())
    }

    /// Regression: the startup replay must not stall event consumption.
    ///
    /// The store holds one entry whose deposit address is empty, so its sweep burns the pool's
    /// whole retry budget — tens of seconds. A `NewDepositAddress` injected while that is in
    /// flight must still be served promptly. Replaying inline, as `run` used to, would make
    /// this deposit wait for the replay to give up first.
    #[test_log::test(tokio::test)]
    async fn test_startup_replay_does_not_block_event_consumption() -> anyhow::Result<()> {
        use crate::{strategy::Strategy as _, testing::PixNode};

        let da: Address = [0x43u8; 20].into();
        let quota = 20u64;
        let expected = HoprBalance::new_base(quota);

        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let dir = tempfile::tempdir()?;
        let store = PixRecoveryStore::open(dir.path().join("pix.redb"), "test_password")?;
        let stranded = pix_id(1);
        store.insert(&stranded, &hopr_api::chain::PixDepositSecret(rk.into()))?;

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            .with_balances([(*BOB, HoprBalance::new_base(1000))])
            .with_balances([(da, HoprBalance::zero())])
            // The stranded entry's address stays empty for the whole test.
            .with_balances([(ra, HoprBalance::zero())])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(PixNode::new(
            Arc::clone(&cc),
            NodeOnchainIdentity {
                node_address: *BOB,
                safe_address: *BOB,
                module_address: MODULE_ADDRESS.into(),
            },
        ));
        // The default sweep budget, so the replay stays busy far longer than the assertion
        // below is willing to wait.
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg_with_retries(StdDuration::from_secs(60), XDaiBalance::zero(), 0, 5),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, Arc::clone(&node), cfg, *BOB, Some(store));

        let running = tokio::spawn(async move { s.run().await });
        let id = pix_id(1);
        node.inject_pix(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            da.into(),
            quota,
            pool_deposit_data(id),
        )));

        let landed = timeout(StdDuration::from_secs(10), async {
            loop {
                if hopr_balance(&*cc, da).await.is_ok_and(|b| b == expected) {
                    return;
                }
                tokio::time::sleep(StdDuration::from_millis(50)).await;
            }
        })
        .await;

        running.abort();
        landed.context("the deposit was not served while the recovery replay was still running")?;
        Ok(())
    }

    /// Regression: a sweep in progress must not stall event consumption.
    ///
    /// The sibling of `test_startup_replay_does_not_block_event_consumption`, for the flush path
    /// rather than the replay one. `run` used to await `flush_withdrawals` directly on its
    /// `select!`, so a sweep held the loop for its whole retry budget and no PIX event was
    /// dispatched meanwhile. Downstream that is fatal rather than slow: hoprnet's Exit gives a
    /// deposit pool three seconds to answer `DepositDataRequest` and closes the Session with
    /// `MissingDepositData` when it does not. Spawning the `DepositDataRequest` arm — which this
    /// module already does — buys nothing if the loop never reaches it.
    ///
    /// The recovered key's address stays empty, so its sweep burns the full five-attempt budget:
    /// tens of seconds, against the ten this is willing to wait.
    #[test_log::test(tokio::test)]
    async fn test_sweep_does_not_block_event_consumption() -> anyhow::Result<()> {
        use crate::{strategy::Strategy as _, testing::PixNode};

        let da: Address = [0x44u8; 20].into();
        let quota = 20u64;
        let expected = HoprBalance::new_base(quota);

        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            .with_balances([(*BOB, HoprBalance::new_base(1000))])
            .with_balances([(da, HoprBalance::zero())])
            // Never funded, so every sweep attempt fails and the budget is spent in full.
            .with_balances([(ra, HoprBalance::zero())])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(PixNode::new(
            Arc::clone(&cc),
            NodeOnchainIdentity {
                node_address: *BOB,
                safe_address: *BOB,
                module_address: MODULE_ADDRESS.into(),
            },
        ));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg_with_retries(StdDuration::from_secs(60), XDaiBalance::zero(), 0, 5),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, Arc::clone(&node), cfg, *BOB, None);

        let running = tokio::spawn(async move { s.run().await });

        // Start the doomed sweep first, then ask for a deposit while it is still retrying.
        node.inject_pix(PixEvent::PrivateKeyRecovered(
            hopr_api::node::PixPrivateKeyRecovered::new(
                PixPoolId::ORIGINAL,
                pix_id(1),
                hopr_api::chain::PixDepositSecret(rk.into()),
            ),
        ));
        tokio::time::sleep(StdDuration::from_millis(200)).await;

        let id = pix_id(2);
        node.inject_pix(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            da.into(),
            quota,
            pool_deposit_data(id),
        )));

        let landed = timeout(StdDuration::from_secs(10), async {
            loop {
                if hopr_balance(&*cc, da).await.is_ok_and(|b| b == expected) {
                    return;
                }
                tokio::time::sleep(StdDuration::from_millis(50)).await;
            }
        })
        .await;

        running.abort();
        landed.context("the deposit was not served while a sweep was still retrying")?;
        Ok(())
    }

    /// Regression: a `PrivateKeyRecovered` that arrives before its deposit has landed must
    /// leave the persisted key in place. Dropping it would strand the deposit permanently —
    /// the recovered key is the only means of ever moving those funds.
    ///
    /// The pool's sweep budget is zeroed so the abandonment happens on the first attempt;
    /// what the budget is set to does not change the outcome being asserted here.
    #[test_log::test(tokio::test)]
    async fn test_recovery_entry_survives_sweep_of_empty_deposit_address() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = PixRecoveryStore::open(dir.path().join("pix.redb"), "test_password")?;
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            // The deposit address exists on-chain but is still empty.
            .with_balances([(ra, HoprBalance::zero())])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        register_test_safe(&connector, *BOB).await?;
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            // Flush immediately: this test asserts on the outcome of the sweep itself.
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, Some(store));
        let id = pix_id(1);

        // `flush_withdrawals` logs the failure rather than propagating it, so the event
        // itself reports success — what matters is that the key was not discarded.
        s.on_pix_event(PixEvent::PrivateKeyRecovered(
            hopr_api::node::PixPrivateKeyRecovered::new(
                PixPoolId::ORIGINAL,
                id,
                hopr_api::chain::PixDepositSecret(rk.into()),
            ),
        ))
        .await?;

        assert!(
            s.recovery_store.as_ref().unwrap().contains(&id)?,
            "the recovered key must stay persisted so a later start can retry the sweep"
        );
        assert!(
            !s.in_flight_sweeps.contains_key(&id),
            "the in-flight guard must be released after the sweep is abandoned"
        );
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_build_fails_when_only_one_recovery_config_set() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let r = PixStrategy::new(PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: Some("/tmp/nonexistent/pix.redb".into()),
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        })
        .build_non_anonymous::<_, Address>(
            Arc::new(ChainNode(Arc::new(cc))),
            BOB_KP.clone(),
            Default::default(),
        );
        // The message must name the field that is missing, not just report a failed criterion.
        let error = r
            .err()
            .context("build should reject a half-configured recovery store")?;
        assert!(
            error.to_string().contains("pix_recovery_password_env"),
            "unhelpful error: {error}"
        );
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_build_fails_when_password_env_var_missing() -> anyhow::Result<()> {
        // Never set by anything; the process environment is only ever read, never written.
        let ev = "HOPRD_TEST_ENV_THAT_DOES_NOT_EXIST_HOPEFULLY";
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let r = PixStrategy::new(PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: Some("/tmp/nonexistent/pix.redb".into()),
            pix_recovery_password_env: Some(ev.to_string()),
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        })
        .build_non_anonymous::<_, Address>(
            Arc::new(ChainNode(Arc::new(cc))),
            BOB_KP.clone(),
            Default::default(),
        );
        assert!(r.is_err());
        Ok(())
    }

    /// Two events inside one buffer window must reach the pool as a *batch*.
    ///
    /// The buffer period is non-zero on purpose. With a zero period `on_pix_event` flushes each
    /// event as it arrives, so the explicit `flush_deposits` below finds an empty buffer and the
    /// batch branch never runs — the assertions still pass, because two single deposits move the
    /// same funds, which is exactly why this went unnoticed.
    #[test_log::test(tokio::test)]
    async fn test_multiple_deposits_batched_within_buffer_period() -> anyhow::Result<()> {
        let da1: Address = [0x42u8; 20].into();
        let da2: Address = [0x43u8; 20].into();
        let start_balance = HoprBalance::new_base(1000);
        let sim = BlokliTestStateBuilder::default().with_generated_accounts(
            &[&*ALICE, &*CHRIS],
            false,
            XDaiBalance::new_base(1),
            start_balance,
        );
        let sim = with_self_safed_node(sim, *BOB, 9, start_balance)
            // `deposit_funds_to` reads the destination balance before transferring, and the
            // stub chain has no entry for an address that was never funded.
            .with_balances([(da1, HoprBalance::zero()), (da2, HoprBalance::zero())])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut cc = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        cc.connect().await?;
        let client = cc.client();
        let cc = Arc::new(cc);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::from_secs(60),
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let bb = hopr_balance(&*cc, *BOB).await?;
        let amount1 = HoprBalance::new_base(20);
        let amount2 = HoprBalance::new_base(30);
        let id1 = pix_id(1);
        let id2 = pix_id(2);
        s.on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id1,
            da1.into(),
            20,
            pool_deposit_data(id1),
        )))
        .await?;
        s.on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id2,
            da2.into(),
            30,
            pool_deposit_data(id2),
        )))
        .await?;
        // Nothing has moved yet: the window is still open.
        assert_eq!(s.deposit_buffer.len(), 2, "both events must still be buffered");
        assert_eq!(hopr_balance(&*cc, da1).await?, HoprBalance::zero());

        s.flush_deposits().await;
        assert_eq!(hopr_balance(&*cc, *BOB).await?, bb - amount1 - amount2);
        assert_eq!(hopr_balance(&*cc, da1).await?, amount1);
        assert_eq!(hopr_balance(&*cc, da2).await?, amount2);
        Ok(())
    }

    /// Same reasoning as the deposit batch test: the window has to stay open for the batch branch
    /// to be the one under test.
    #[test_log::test(tokio::test)]
    async fn test_multiple_withdrawals_batched_within_buffer_period() -> anyhow::Result<()> {
        let rk1 = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let rk2 = hex!("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
        let kp1 = ChainKeypair::from_secret(&rk1)?;
        let kp2 = ChainKeypair::from_secret(&rk2)?;
        let ra1 = kp1.public().to_address();
        let ra2 = kp2.public().to_address();
        let b1 = HoprBalance::new_base(50);
        let b2 = HoprBalance::new_base(70);

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_balances([(ra1, b1), (ra2, b2)])
            .with_balances([(ra1, XDaiBalance::new_base(1)), (ra2, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        register_test_safe(&connector, *BOB).await?;
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::from_secs(60),
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        s.on_pix_event(PixEvent::PrivateKeyRecovered(
            hopr_api::node::PixPrivateKeyRecovered::new(
                PixPoolId::ORIGINAL,
                pix_id(1),
                hopr_api::chain::PixDepositSecret(rk1.into()),
            ),
        ))
        .await?;
        s.on_pix_event(PixEvent::PrivateKeyRecovered(
            hopr_api::node::PixPrivateKeyRecovered::new(
                PixPoolId::ORIGINAL,
                pix_id(2),
                hopr_api::chain::PixDepositSecret(rk2.into()),
            ),
        ))
        .await?;
        assert_eq!(s.withdrawal_buffer.len(), 2, "both events must still be buffered");

        s.flush_withdrawals().await;
        assert!(hopr_balance(&*cc, ra1).await?.is_zero());
        assert!(hopr_balance(&*cc, ra2).await?.is_zero());
        assert!(hopr_balance(&*cc, *BOB).await? >= b1 + b2);
        Ok(())
    }

    /// Regression test for the batch sweep's result-to-id correlation.
    ///
    /// The middle entry of a three-item batch carries a secret this pool's scheme cannot parse.
    /// The two usable entries must still be swept *and* have their recovery-store rows removed;
    /// the unusable one must be released from the in-flight guard and keep its row for a later
    /// attempt.
    ///
    /// The old code built the key list with `filter_map` next to an id list built with `map`, then
    /// matched sweep results back to ids by index. The dropped middle key shortened the key list,
    /// so result 1 — the second *surviving* key's outcome — was credited to id 2, the entry that
    /// was never attempted. That removed a live recovery row while leaving a swept one behind.
    #[test_log::test(tokio::test)]
    async fn test_batch_sweep_attributes_results_past_an_unusable_secret() -> anyhow::Result<()> {
        let rk1 = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let rk3 = hex!("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
        let ra1 = ChainKeypair::from_secret(&rk1)?.public().to_address();
        let ra3 = ChainKeypair::from_secret(&rk3)?.public().to_address();
        let (b1, b3) = (HoprBalance::new_base(50), HoprBalance::new_base(70));

        // All-zero is not a valid secp256k1 scalar, so `key_from_secret` rejects it.
        let bad_secret = hopr_api::chain::PixDepositSecret([0u8; 32].into());

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_balances([(ra1, b1), (ra3, b3)])
            .with_balances([(ra1, XDaiBalance::new_base(1)), (ra3, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        register_test_safe(&connector, *BOB).await?;
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        ));

        let dir = tempfile::tempdir()?;
        let store = PixRecoveryStore::open(dir.path().join("pix.db"), "batch-attribution-test")?;
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::from_secs(60),
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, Some(store.clone()));

        let (id1, id2, id3) = (pix_id(1), pix_id(2), pix_id(3));
        for (id, secret) in [
            (id1, hopr_api::chain::PixDepositSecret(rk1.into())),
            (id2, bad_secret),
            (id3, hopr_api::chain::PixDepositSecret(rk3.into())),
        ] {
            s.on_pix_event(PixEvent::PrivateKeyRecovered(
                hopr_api::node::PixPrivateKeyRecovered::new(PixPoolId::ORIGINAL, id, secret),
            ))
            .await?;
        }
        assert_eq!(s.withdrawal_buffer.len(), 3, "all three must be buffered");

        s.flush_withdrawals().await;

        assert!(hopr_balance(&*cc, ra1).await?.is_zero(), "the first key must be swept");
        assert!(hopr_balance(&*cc, ra3).await?.is_zero(), "the third key must be swept");
        assert!(hopr_balance(&*cc, *BOB).await? >= b1 + b3);

        assert!(!store.contains(&id1)?, "a swept entry must be removed from the store");
        assert!(!store.contains(&id3)?, "a swept entry must be removed from the store");
        assert!(
            store.contains(&id2)?,
            "the unusable entry was never attempted, so it must keep its row for manual recovery"
        );
        Ok(())
    }

    /// The deposit retry has to be visible, and it has to actually retry.
    ///
    /// `deposit_funds_to` reads the destination balance before transferring, and the stub chain
    /// has no entry for an address that was never funded — so a destination that does not exist
    /// yet fails the first attempt. A tiny transfer during the backoff brings it into existence
    /// and a later attempt succeeds.
    ///
    /// This is the deposit-side counterpart of `test_sweep_retries_until_the_deposit_lands`, and
    /// the only thing that exercises `deposit_funds_to`'s retry-notification path.
    #[test_log::test(tokio::test)]
    async fn test_deposit_retries_until_the_destination_is_reachable() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let dst: Address = [0x42u8; 20].into();
        let amount = HoprBalance::new_base(40);
        let seed = HoprBalance::new_base(1);

        let sim = BlokliTestStateBuilder::default().with_generated_accounts(
            &[&*ALICE, &*CHRIS],
            false,
            XDaiBalance::new_base(1),
            HoprBalance::new_base(1000),
        );
        let sim = with_self_safed_node(sim, *BOB, 9, HoprBalance::new_base(1000))
            // Deliberately no entry for `dst`: the first read fails.
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = NonAnonymousDepositPool::with_client(
            node,
            BOB_KP.clone(),
            pool_cfg_with_retries(StdDuration::from_secs(60), XDaiBalance::zero(), 5, 0),
            client,
        );

        let funder = Arc::clone(&cc);
        let appearing = tokio::spawn(async move {
            tokio::time::sleep(StdDuration::from_millis(300)).await;
            funder.withdraw(seed, &dst).await?.await?;
            Ok::<_, anyhow::Error>(())
        });

        let id = pix_id(1);
        let result = pool
            .deposit_funds_to(
                &id,
                &dst,
                amount,
                ByteDepositData::new(PixPoolId::ORIGINAL, id, DEPOSIT_MARKER_PAYLOAD),
            )
            .await;
        appearing.await??;

        assert!(
            result.is_ok(),
            "the deposit must succeed once the destination exists: {result:?}"
        );
        assert_eq!(hopr_balance(&*cc, dst).await?, seed + amount);
        Ok(())
    }

    /// A deposit that never lands must fail the tracking future rather than hang.
    ///
    /// The deadline belongs to the pool, so this is the only place it is observable: the future
    /// resolves to an error of its own accord once `max_deposit_tracking_time` elapses.
    #[test_log::test(tokio::test)]
    async fn test_notify_deposit_times_out_when_nothing_arrives() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let dst: Address = [0x44u8; 20].into();
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_balances([(dst, HoprBalance::zero())])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let node = Arc::new(ChainNode(Arc::new(connector)));
        let pool = NonAnonymousDepositPool::with_client(
            Arc::new(node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(1), XDaiBalance::zero()),
            client,
        );

        let fut = pool.notify_deposit(pix_id(1), dst, HoprBalance::new_base(10))?;
        let result = fut.await;

        assert!(
            result.is_err(),
            "tracking must give up on its own deadline, got {:?}",
            result.map(|(_, a, b)| (a, b))
        );
        Ok(())
    }

    /// A deposit this pool already swept to the Safe still counts as received: the sweep can empty
    /// the address within one poll interval of the deposit landing.
    #[test_log::test(tokio::test)]
    async fn test_notify_deposit_counts_a_deposit_already_swept() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let deposit = HoprBalance::new_base(40);
        let rk = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        let ra = ChainKeypair::from_secret(&rk)?.public().to_address();
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(2),
                HoprBalance::new_base(1000),
            )
            .with_balances([(ra, deposit)])
            .with_balances([(ra, XDaiBalance::new_base(1))])
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let pool = NonAnonymousDepositPool::with_client(
            Arc::new(ChainNode(Arc::clone(&cc))),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(2), XDaiBalance::zero()),
            client,
        );

        pool.withdraw_deposit(
            &pix_id(1),
            &crate::pix::pools::plain::EthDepositKey::from_secret(&rk)?,
            *CHRIS,
            None,
        )
        .await?;
        assert_eq!(hopr_balance(&*cc, ra).await?, HoprBalance::zero());

        let (_, _, received) = pool.notify_deposit(pix_id(1), ra, deposit)?.await?;
        assert_eq!(received, deposit);
        Ok(())
    }

    /// The non-anonymous pool generates its marker payload, filed under the allocation asked about.
    ///
    /// Asserted through the round trip to `PixDepositData` rather than on `ByteDepositData`
    /// directly, because the wire form is what the Exit actually puts on the request — and the
    /// conversion is the pool's own, so it is part of what is under test. What comes out has to be
    /// byte-for-byte what the peer's copy of this pool will accept; the payload check on the
    /// receiving side is what makes that a contract rather than a detail.
    #[test_log::test(tokio::test)]
    async fn test_generate_deposit_data_carries_the_marker_and_the_id() -> anyhow::Result<()> {
        use hopr_api::chain::DepositPool;

        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let node = Arc::new(ChainNode(Arc::new(connector)));
        let pool = NonAnonymousDepositPool::with_client(
            Arc::new(node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(5), XDaiBalance::zero()),
            client,
        );

        let id = pix_id(1);
        let wire: PixDepositData = pool.generate_deposit_data(&id).await?.try_into()?;

        assert_eq!(wire.id, id, "the payload must be filed under the requested allocation");
        assert_eq!(
            &*wire.data, &DEPOSIT_MARKER_PAYLOAD,
            "the payload must be the marker the receiving side checks for"
        );
        Ok(())
    }

    /// A batch in which nothing is usable must not reach the pool at all.
    ///
    /// Handing an empty slice to `withdraw_multiple_deposits` would be a pointless round trip, and
    /// the guards still have to be released so a later start can retry.
    #[test_log::test(tokio::test)]
    async fn test_batch_sweep_with_no_usable_keys_skips_the_pool() -> anyhow::Result<()> {
        let sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .build_dynamic_client(MODULE_ADDRESS.into());
        let mut connector = TestChainConnector::new(sim, *BOB, BOB_KP.clone(), MODULE_ADDRESS.into());
        connector.connect().await?;
        let client = connector.client();
        let cc = Arc::new(connector);
        let node = Arc::new(ChainNode(Arc::clone(&cc)));
        let pool = Arc::new(NonAnonymousDepositPool::with_client(
            Arc::clone(&node),
            BOB_KP.clone(),
            pool_cfg(StdDuration::from_secs(60), XDaiBalance::zero()),
            client,
        ));
        let cfg = PixStrategyConfig {
            price_per_byte: HoprBalance::new_base(1),
            max_ssa_allocation: HoprBalance::new_base(100),
            pix_recovery_db_path: None,
            pix_recovery_password_env: None,
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::from_secs(60),
            ..Default::default()
        };
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);

        let (id1, id2) = (pix_id(1), pix_id(2));
        for id in [id1, id2] {
            s.on_pix_event(PixEvent::PrivateKeyRecovered(
                hopr_api::node::PixPrivateKeyRecovered::new(
                    PixPoolId::ORIGINAL,
                    id,
                    hopr_api::chain::PixDepositSecret([0u8; 32].into()),
                ),
            ))
            .await?;
        }

        s.flush_withdrawals().await;

        assert!(s.withdrawal_buffer.is_empty(), "the buffer must be drained either way");
        for id in [id1, id2] {
            assert!(
                !s.in_flight_sweeps.contains_key(&id),
                "every id must be released from the in-flight guard"
            );
        }
        Ok(())
    }

    /// A pool that records what the funding policy asks of it and answers with a scripted
    /// available balance. Everything else is unreachable from the policy.
    struct FundingProbePool {
        /// Before any `fund`; each recorded funding adds to it, as on a real pool.
        available: HoprBalance,
        funded: Arc<parking_lot::Mutex<Vec<HoprBalance>>>,
        /// When set, `fund` waits on it before it records anything: a funding that is still on the
        /// chain.
        hold: Option<Arc<tokio::sync::Notify>>,
        /// For each deposit, how many fundings had been recorded when it arrived.
        deposits: Arc<parking_lot::Mutex<Vec<usize>>>,
        /// When set, every deposit fails with what it builds.
        deposit_failure: parking_lot::Mutex<Option<fn() -> StrategyError>>,
        /// While set, `fund` fails without recording anything, as on a Safe short of the top-up.
        refuse_funding: Arc<std::sync::atomic::AtomicBool>,
        /// Every `fund` call, refused or not.
        fund_attempts: Arc<std::sync::atomic::AtomicUsize>,
        /// What the pool answers to `accepts_funding`.
        accepts_funding: bool,
        /// When set, a refused `fund` fails as a Curvy pool whose Safe cannot cover the top-up.
        safe_balance_low: bool,
        /// When set, every deposit waits on it after it is recorded: a call still in flight.
        hold_deposit: Option<Arc<tokio::sync::Notify>>,
    }

    #[async_trait::async_trait]
    impl hopr_api::chain::DepositPool<crate::pix::pools::plain::EthDepositKey> for FundingProbePool {
        type Error = StrategyError;
        type PoolDepositData = crate::pix::ByteDepositData;
        type Receipt = ();

        fn pool_id(&self) -> PixPoolId {
            PixPoolId::ORIGINAL
        }

        async fn generate_deposit_data(
            &self,
            _id: &PixAddressId,
        ) -> std::result::Result<Self::PoolDepositData, StrategyError> {
            unreachable!("the funding policy generates nothing")
        }

        fn accepts_funding(&self) -> bool {
            self.accepts_funding
        }

        async fn fund(&self, amount: HoprBalance) -> std::result::Result<(), StrategyError> {
            self.fund_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.refuse_funding.load(std::sync::atomic::Ordering::SeqCst) {
                #[cfg(feature = "strategy-pix-curvy")]
                if self.safe_balance_low {
                    return Err(StrategyError::other(
                        crate::pix::pools::curvy::CurvyDepositPoolError::SafeBalanceTooLow {
                            safe_balance: HoprBalance::zero(),
                            requested: amount,
                        },
                    ));
                }
                return Err(StrategyError::CriteriaNotSatisfied);
            }
            if let Some(hold) = &self.hold {
                // Held as a Curvy commitment is on a multi-thread runtime: blocking its task.
                let handle = tokio::runtime::Handle::current();
                if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                    tokio::task::block_in_place(|| handle.block_on(hold.notified()));
                } else {
                    hold.notified().await;
                }
            }
            self.funded.lock().push(amount);
            Ok(())
        }

        async fn available_balance(&self) -> std::result::Result<HoprBalance, StrategyError> {
            let funded = self
                .funded
                .lock()
                .iter()
                .fold(HoprBalance::zero(), |sum, amount| sum + *amount);
            Ok(self.available + funded)
        }

        async fn deposit_funds_to(
            &self,
            _id: &PixAddressId,
            _dst: &Address,
            _amount: HoprBalance,
            _additional_data: Self::PoolDepositData,
        ) -> std::result::Result<(), StrategyError> {
            self.deposits.lock().push(self.funded.lock().len());
            if let Some(hold) = &self.hold_deposit {
                hold.notified().await;
            }
            let failure = *self.deposit_failure.lock();
            failure.map_or(Ok(()), |failure| Err(failure()))
        }

        fn notify_deposit(
            &self,
            _id: PixAddressId,
            _dst: Address,
            _min_amount: HoprBalance,
        ) -> std::result::Result<hopr_api::chain::DepositNotification<'static, Address, Self::Error>, StrategyError>
        {
            unreachable!("the funding policy watches nothing")
        }

        async fn withdraw_deposit(
            &self,
            _id: &PixAddressId,
            _key: &crate::pix::pools::plain::EthDepositKey,
            _dst: Address,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            unreachable!("the funding policy withdraws nothing")
        }

        async fn pool_transfer(
            &self,
            _src: hopr_api::chain::PoolTransferSource<'_, crate::pix::pools::plain::EthDepositKey>,
            _dst_id: &PixAddressId,
            _dst: Address,
            _additional_dst_data: Self::PoolDepositData,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            unreachable!("the funding policy transfers nothing")
        }
    }

    async fn funding_policy_run(
        available: HoprBalance,
        funding: Option<crate::pix::strategy::PixFundingPolicy>,
    ) -> anyhow::Result<Vec<HoprBalance>> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available,
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let cfg = PixStrategyConfig {
            funding,
            ..Default::default()
        };
        let strategy = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        super::apply_funding_policy::<_, _>(
            &strategy.pool,
            strategy.cfg.funding.as_ref(),
            &strategy.funding_gate,
            &strategy.refill_owed,
            None,
        )
        .await;
        let calls = funded.lock().clone();
        Ok(calls)
    }

    fn probe_pool(
        hold: Option<Arc<tokio::sync::Notify>>,
        hold_deposit: Option<Arc<tokio::sync::Notify>>,
    ) -> Arc<FundingProbePool> {
        Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Default::default(),
            hold,
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit,
        })
    }

    /// An empty pool whose first top-up failed is topped up again before the retry, so the
    /// deposit lands once the Safe can pay, with no new traffic to trigger a flush.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_requeued_deposit_is_funded_before_its_retry() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(1));
        let spend = ledger.lock().commit(amount, std::time::Instant::now());
        let pool = probe_pool(None, None);
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            moka::sync::Cache::builder().max_capacity(8).build(),
            ledger,
            funding_cfg().funding,
            Default::default(),
            Default::default(),
            StdDuration::from_secs(60),
            stop,
            super::PixDepositCancel::default(),
            vec![((id, address, amount, data, spend), true)],
        )
        .await;

        assert_eq!(*pool.funded.lock(), vec![HoprBalance::new_base(2)]);
        assert_eq!(*pool.deposits.lock(), vec![1], "the retry comes after the top-up");
        Ok(())
    }

    /// Shutdown, or a dropped strategy, while the first retry of a round is in flight: it finishes
    /// and records its outcome, and the second never starts.
    #[rstest::rstest]
    #[case::shutdown(true)]
    #[case::dropped(false)]
    #[test_log::test(tokio::test(start_paused = true))]
    async fn shutdown_during_a_retry_call_starts_no_further_deposit(#[case] shutdown: bool) -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let hold = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(None, Some(Arc::clone(&hold)));
        let processed: moka::sync::Cache<PixAddressId, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let (failed, ids): (Vec<_>, Vec<_>) = [(0x42u8, 1u32), (0x43, 2)]
            .into_iter()
            .map(|(byte, n)| {
                let id = pix_id(n);
                let (_, address, amount, data) = buffered([byte; 20].into(), HoprBalance::new_base(1));
                in_flight.insert(address, ());
                let spend = ledger.lock().commit(amount, std::time::Instant::now());
                (((id, address, amount, data, spend), true), id)
            })
            .unzip();
        let (stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            processed.clone(),
            in_flight.clone(),
            Arc::clone(&ledger),
            None,
            Default::default(),
            Default::default(),
            StdDuration::from_secs(60),
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first retry never reached the pool");
        if shutdown {
            stop_tx.send_replace(true);
        } else {
            drop(stop_tx);
        }
        hold.notify_one();
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;

        assert_eq!(pool.deposits.lock().len(), 1, "the second retry must not start");
        assert!(
            processed.contains_key(&ids[0]),
            "the call in flight records its outcome"
        );
        assert!(!processed.contains_key(&ids[1]));
        in_flight.run_pending_tasks();
        assert_eq!(in_flight.entry_count(), 0, "both destinations are freed");
        Ok(())
    }

    /// One buffered deposit, its destination claimed and its spend reserved, as `on_pix_event` leaves it.
    fn claimed_deposit(
        ledger: &parking_lot::Mutex<SpendLedger>,
        in_flight: &moka::sync::Cache<Address, ()>,
    ) -> super::BufferedDeposit<Arc<FundingProbePool>, EthDepositKey> {
        let (id, address, amount, data) = buffered([0x42u8; 20].into(), HoprBalance::new_base(1));
        in_flight.insert(address, ());
        let spend = ledger.lock().commit(amount, std::time::Instant::now());
        (id, address, amount, data, spend)
    }

    #[test_log::test(tokio::test)]
    async fn a_closed_sessions_deposit_is_never_attempted() -> anyhow::Result<()> {
        let ledger = parking_lot::Mutex::new(SpendLedger::default());
        let pool = probe_pool(None, None);
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let deposit = claimed_deposit(&ledger, &in_flight);
        let cancel = super::PixDepositCancel::default();
        cancel.cancel_session(deposit.0.session_id());

        let (failed, given_up) = flush_deposit_batch::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            &ledger,
            &cancel,
            vec![deposit],
        )
        .await;
        assert!(failed.is_empty(), "a closed session's deposit is not requeued");
        assert!(given_up.is_empty(), "it is released inside the flush");

        assert!(pool.deposits.lock().is_empty(), "no pool call is made");
        let spent = ledger
            .lock()
            .spent(StdDuration::from_secs(3600), std::time::Instant::now());
        assert_eq!(spent, HoprBalance::zero(), "its spend is handed back");
        in_flight.run_pending_tasks();
        assert_eq!(in_flight.entry_count(), 0, "its destination is freed");
        Ok(())
    }

    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_closed_sessions_requeued_deposit_is_not_retried() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let deposit = claimed_deposit(&ledger, &in_flight);
        let cancel = super::PixDepositCancel::default();
        cancel.cancel_session(deposit.0.session_id());
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        timeout(
            StdDuration::from_secs(60),
            super::requeue_failed_deposits::<_, EthDepositKey>(
                Arc::clone(&pool),
                moka::sync::Cache::builder().max_capacity(8).build(),
                in_flight.clone(),
                Arc::clone(&ledger),
                None,
                Default::default(),
                Default::default(),
                StdDuration::from_secs(600),
                stop,
                cancel,
                vec![(deposit, true)],
            ),
        )
        .await
        .context("the requeue kept a closed session's deposit")?;

        assert!(pool.deposits.lock().is_empty(), "no retry is made");
        let spent = ledger
            .lock()
            .spent(StdDuration::from_secs(3600), std::time::Instant::now());
        assert_eq!(spent, HoprBalance::zero());
        Ok(())
    }

    /// A cancel during the backoff releases the deposit at once, not at the next retry.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_requeued_deposit_is_released_as_its_session_closes() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let deposit = claimed_deposit(&ledger, &in_flight);
        let session = deposit.0.session_id();
        let cancel = super::PixDepositCancel::default();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let started = tokio::time::Instant::now();

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            Arc::clone(&ledger),
            None,
            Default::default(),
            Default::default(),
            StdDuration::from_secs(600),
            stop,
            cancel.clone(),
            vec![(deposit, true)],
        ));
        tokio::task::yield_now().await;
        cancel.cancel_session(session);
        timeout(StdDuration::from_secs(60), requeue).await??;

        assert!(
            started.elapsed() < super::DEPOSIT_REQUEUE_FIRST_BACKOFF,
            "released at the cancel"
        );
        assert!(pool.deposits.lock().is_empty(), "no retry is made");
        let spent = ledger
            .lock()
            .spent(StdDuration::from_secs(3600), std::time::Instant::now());
        assert_eq!(spent, HoprBalance::zero(), "its spend is handed back");
        Ok(())
    }

    /// A batch for two Sessions, one of them closed, pays only the open one.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_requeued_batch_pays_only_its_open_session() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let closed = claimed_deposit(&ledger, &in_flight);
        let open = {
            let (id, address, amount, data) = buffered([0x43u8; 20].into(), HoprBalance::new_base(1));
            in_flight.insert(address, ());
            let spend = ledger.lock().commit(amount, std::time::Instant::now());
            (id, address, amount, data, spend)
        };
        let cancel = super::PixDepositCancel::default();
        cancel.cancel_session(closed.0.session_id());
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        timeout(
            StdDuration::from_secs(60),
            super::requeue_failed_deposits::<_, EthDepositKey>(
                Arc::clone(&pool),
                moka::sync::Cache::builder().max_capacity(8).build(),
                in_flight.clone(),
                Arc::clone(&ledger),
                None,
                Default::default(),
                Default::default(),
                StdDuration::from_secs(600),
                stop,
                cancel,
                vec![(closed, true), (open, true)],
            ),
        )
        .await?;

        assert_eq!(pool.deposits.lock().len(), 1, "only the open session's deposit is made");
        let spent = ledger
            .lock()
            .spent(StdDuration::from_secs(3600), std::time::Instant::now());
        assert_eq!(
            spent,
            HoprBalance::new_base(1),
            "only the closed session's spend is handed back"
        );
        Ok(())
    }

    /// A late event from a closed Session must not take budget a live Session's deposit needs.
    #[test_log::test(tokio::test)]
    async fn a_late_event_from_a_closed_session_reserves_nothing() -> anyhow::Result<()> {
        let (first, second): (Address, Address) = ([0x42u8; 20].into(), [0x43u8; 20].into());
        let (_cc, node, pool) = entry_side(&[first, second]).await?;
        let mut cfg = spend_cfg(HoprBalance::new_base(30), StdDuration::from_secs(3600));
        cfg.deposit_buffer_period = StdDuration::from_secs(60);
        let mut s = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let id = pix_id(1);
        s.deposit_cancel.cancel_session(id.session_id());

        s.on_pix_event(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            first.into(),
            30,
            pool_deposit_data(id),
        )))
        .await?;
        assert!(s.deposit_buffer.is_empty(), "nothing is buffered for a closed session");
        assert_eq!(s.spent_in_window(), HoprBalance::zero());

        s.on_pix_event(new_deposit(second, 30)).await?;
        assert_eq!(s.deposit_buffer.len(), 1, "the live session's deposit is admitted");
        Ok(())
    }

    /// A batch whose Sessions all closed is given up without moving Safe funds.
    #[rstest::rstest]
    #[case::awaited(false)]
    #[case::detached(true)]
    #[test_log::test(tokio::test)]
    async fn a_closed_batch_is_not_funded(#[case] detached: bool) -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let pool = probe_pool(None, None);
        let mut cfg = funding_cfg();
        cfg.funding.as_mut().unwrap().fund_at_startup = false;
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, cfg, *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));
        strategy.deposit_cancel.cancel_session(id.session_id());

        if detached {
            strategy.detach_flush_deposits();
            timeout(StdDuration::from_secs(30), async {
                while !strategy.spent_in_window().is_zero() {
                    tokio::time::sleep(StdDuration::from_millis(10)).await;
                }
            })
            .await
            .context("the closed session's spend was never handed back")?;
            // Lets a wrongly started refill reach the pool before the check.
            tokio::time::sleep(StdDuration::from_millis(200)).await;
        } else {
            strategy.flush_deposits().await;
        }

        assert_eq!(
            pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no Safe funding for a closed batch"
        );
        assert!(pool.deposits.lock().is_empty());
        assert_eq!(strategy.spent_in_window(), HoprBalance::zero());
        Ok(())
    }

    /// A closed Session's deposit queued behind the funding gate is released without waiting for it.
    #[test_log::test(tokio::test)]
    async fn a_closed_deposit_waiting_for_the_funding_gate_is_released() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let pool = probe_pool(None, None);
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, lazy_funding_cfg(), *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));
        let gate = Arc::clone(&strategy.funding_gate);
        let held = gate.lock().await;

        strategy.detach_flush_deposits();
        strategy.deposit_cancel.cancel_session(id.session_id());
        timeout(StdDuration::from_secs(30), async {
            while !strategy.spent_in_window().is_zero() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .context("the closed session's spend stayed reserved behind the gate")?;
        drop(held);
        // Lets a wrongly started funding or deposit reach the pool before the check.
        tokio::time::sleep(StdDuration::from_millis(200)).await;

        assert_eq!(pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(pool.deposits.lock().is_empty());
        Ok(())
    }

    /// The batch can close while the balance is read; the top-up is decided after the read.
    #[test_log::test(tokio::test)]
    async fn a_top_up_is_skipped_when_its_batch_closed_during_the_balance_read() {
        let pool = probe_pool(None, None);
        let policy = lazy_funding_cfg().funding.unwrap();

        super::fund_below_floor::<_, EthDepositKey>(&pool, &policy, &std::sync::atomic::AtomicBool::new(false), || {
            false
        })
        .await;

        assert_eq!(pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A deposit whose Session closes during the head top-up is released before the top-up ends.
    #[test_log::test(tokio::test)]
    async fn a_deposit_closed_during_the_top_up_is_released_before_it_ends() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let hold = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(Some(Arc::clone(&hold)), None);
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, lazy_funding_cfg(), *BOB, None);
        let amount = HoprBalance::new_base(1);
        let (closed, live) = (pix_id(1), pix_id(2));
        for id in [closed, live] {
            let spend = strategy.commit_spend(amount);
            strategy.deposit_buffer.push((
                id,
                *BOB,
                amount,
                crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
                spend,
            ));
        }

        strategy.detach_flush_deposits();
        timeout(StdDuration::from_secs(30), async {
            while pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .context("the top-up never started")?;
        strategy.deposit_cancel.cancel_session(closed.session_id());
        timeout(StdDuration::from_secs(30), async {
            while strategy.spent_in_window() != amount {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .context("the closed session's spend stayed reserved through the top-up")?;
        assert!(pool.funded.lock().is_empty(), "the top-up is still in flight");

        hold.notify_one();
        timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .context("the live deposit never reached the pool")?;
        assert_eq!(pool.deposits.lock().len(), 1, "only the live deposit is attempted");
        Ok(())
    }

    /// A closed batch member is refunded before the pool call for the live ones, which can take minutes.
    #[test_log::test(tokio::test)]
    async fn a_closed_batch_member_is_released_before_the_live_deposit_call() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let hold = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(None, Some(Arc::clone(&hold)));
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, PixStrategyConfig::default(), *BOB, None);
        let amount = HoprBalance::new_base(1);
        let (closed, live) = (pix_id(1), pix_id(2));
        for id in [closed, live] {
            let spend = strategy.commit_spend(amount);
            strategy.deposit_buffer.push((
                id,
                *BOB,
                amount,
                crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
                spend,
            ));
        }
        strategy.deposit_cancel.cancel_session(closed.session_id());

        strategy.detach_flush_deposits();
        timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .context("the live deposit never reached the pool")?;

        assert_eq!(
            strategy.spent_in_window(),
            amount,
            "only the live deposit stays reserved"
        );
        hold.notify_one();
        Ok(())
    }

    /// A batch whose Session closed during its fund-free deposit call starts no tail refill.
    #[test_log::test(tokio::test)]
    async fn a_batch_closed_during_its_deposit_call_is_not_refilled() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let release = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(None, Some(Arc::clone(&release)));
        pool.refuse_funding.store(true, std::sync::atomic::Ordering::SeqCst);
        *pool.deposit_failure.lock() = Some(|| {
            StrategyError::other(crate::pix::pools::plain::PlainDepositError::Unaffordable { after_attempt: false })
        });
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, lazy_funding_cfg(), *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));

        strategy.detach_flush_deposits();
        timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .context("the deposit never reached the pool")?;
        let head_fundings = pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst);
        pool.refuse_funding.store(false, std::sync::atomic::Ordering::SeqCst);
        strategy.deposit_cancel.cancel_session(id.session_id());
        release.notify_one();
        timeout(StdDuration::from_secs(30), async {
            while !strategy.spent_in_window().is_zero() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .context("the closed session's spend was never handed back")?;

        assert_eq!(
            pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst),
            head_fundings,
            "no tail refill for a batch nothing paid and nothing retries"
        );
        Ok(())
    }

    /// A deposit whose window runs out while an earlier retry of its round is in flight is
    /// abandoned, not retried.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_deposit_expiring_behind_a_retry_call_is_not_retried() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let hold = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(None, Some(Arc::clone(&hold)));
        let window = StdDuration::from_secs(60);
        let now = std::time::Instant::now();
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        // The second was buffered long enough ago that its window ends a second from now.
        let failed = [(0x42u8, 1u32, now), (0x43, 2, now - window + StdDuration::from_secs(1))]
            .into_iter()
            .map(|(byte, n, at)| {
                let id = pix_id(n);
                let (_, address, amount, data) = buffered([byte; 20].into(), HoprBalance::new_base(1));
                in_flight.insert(address, ());
                let spend = ledger.lock().commit(amount, at);
                ((id, address, amount, data, spend), true)
            })
            .collect();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            Arc::clone(&ledger),
            None,
            Default::default(),
            Default::default(),
            window,
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await?;
        assert!(
            now.elapsed() < StdDuration::from_secs(1),
            "the second deposit must still be live when the first call starts"
        );
        // Deadlines are wall-clock, so the hold has to outlast the second one for real.
        std::thread::sleep(StdDuration::from_millis(1200));
        hold.notify_one();
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;

        assert_eq!(pool.deposits.lock().len(), 1, "the expired deposit must not be retried");
        in_flight.run_pending_tasks();
        assert_eq!(in_flight.entry_count(), 0, "both destinations are freed");
        Ok(())
    }

    /// Waking for one deposit's expiry does not pull the retry of the others ahead of their backoff.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn an_expiry_wake_does_not_retry_early() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        let window = StdDuration::from_secs(60);
        let now = std::time::Instant::now();
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        // The second one's window ends a second from now, well before the first retry is due.
        let failed = [(0x42u8, 1u32, now), (0x43, 2, now - window + StdDuration::from_secs(1))]
            .into_iter()
            .map(|(byte, n, at)| {
                let id = pix_id(n);
                let (_, address, amount, data) = buffered([byte; 20].into(), HoprBalance::new_base(1));
                in_flight.insert(address, ());
                let spend = ledger.lock().commit(amount, at);
                ((id, address, amount, data, spend), true)
            })
            .collect();
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            Arc::clone(&ledger),
            None,
            Default::default(),
            Default::default(),
            window,
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::sleep(super::DEPOSIT_REQUEUE_FIRST_BACKOFF - StdDuration::from_millis(100)).await;
        assert!(pool.deposits.lock().is_empty(), "no retry before the first backoff");
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;
        assert!(!pool.deposits.lock().is_empty(), "the retry runs on its own schedule");
        Ok(())
    }

    /// Shutdown while a retry round is funding: the funding finishes, no deposit starts after it.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn shutdown_during_a_retry_round_starts_no_further_deposit() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let hold = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(Some(Arc::clone(&hold)), None);
        let in_flight: moka::sync::Cache<Address, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let failed = [0x42u8, 0x43]
            .into_iter()
            .map(|byte| {
                let (id, address, amount, data) = buffered([byte; 20].into(), HoprBalance::new_base(1));
                in_flight.insert(address, ());
                let spend = ledger.lock().commit(amount, std::time::Instant::now());
                ((id, address, amount, data, spend), true)
            })
            .collect();
        let (stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            Arc::clone(&ledger),
            funding_cfg().funding,
            Default::default(),
            Default::default(),
            StdDuration::from_secs(60),
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::sleep(StdDuration::from_secs(10)).await;
        stop_tx.send_replace(true);
        hold.notify_one();
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;

        assert_eq!(pool.funded.lock().len(), 1, "a funding that began runs to its end");
        assert!(pool.deposits.lock().is_empty(), "no deposit starts after shutdown");
        in_flight.run_pending_tasks();
        assert_eq!(in_flight.entry_count(), 0, "both destinations are freed");
        Ok(())
    }

    /// One requeued deposit per byte, each reserving 1 from `ledger` as of `at`.
    fn requeued(
        ledger: &parking_lot::Mutex<SpendLedger>,
        in_flight: &moka::sync::Cache<Address, ()>,
        bytes: &[u8],
        at: std::time::Instant,
    ) -> Vec<super::FailedDeposit<Arc<FundingProbePool>, EthDepositKey>> {
        bytes
            .iter()
            .zip(1u32..)
            .map(|(byte, n)| {
                let id = pix_id(n);
                let (_, address, amount, data) = buffered([*byte; 20].into(), HoprBalance::new_base(1));
                in_flight.insert(address, ());
                let spend = ledger.lock().commit(amount, at);
                ((id, address, amount, data, spend), true)
            })
            .collect()
    }

    /// A retry that fails without moving funds is retried again, until it lands.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_fund_free_retry_failure_is_retried_until_it_lands() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        *pool.deposit_failure.lock() = Some(|| {
            StrategyError::other(crate::pix::pools::plain::PlainDepositError::Unaffordable { after_attempt: false })
        });
        let processed: moka::sync::Cache<PixAddressId, ()> = moka::sync::Cache::builder().max_capacity(8).build();
        let in_flight = moka::sync::Cache::builder().max_capacity(8).build();
        let failed = requeued(&ledger, &in_flight, &[0x42], std::time::Instant::now());
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            processed.clone(),
            in_flight,
            ledger,
            None,
            Default::default(),
            Default::default(),
            StdDuration::from_secs(3600),
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first retry never reached the pool");
        *pool.deposit_failure.lock() = None;
        tokio::time::timeout(StdDuration::from_secs(600), requeue).await??;

        assert_eq!(pool.deposits.lock().len(), 2);
        processed.run_pending_tasks();
        assert_eq!(processed.entry_count(), 1, "the second call lands");
        Ok(())
    }

    /// A retry that may have paid is given up after that one call: a pool that does not reconcile
    /// it could pay the allocation twice. Its spend stays reserved.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_retry_that_may_have_paid_is_not_retried_again() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        *pool.deposit_failure.lock() = Some(|| StrategyError::CriteriaNotSatisfied);
        let in_flight = moka::sync::Cache::builder().max_capacity(8).build();
        let failed = requeued(&ledger, &in_flight, &[0x42], std::time::Instant::now());
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        tokio::time::timeout(
            StdDuration::from_secs(600),
            super::requeue_failed_deposits::<_, EthDepositKey>(
                Arc::clone(&pool),
                moka::sync::Cache::builder().max_capacity(8).build(),
                in_flight.clone(),
                Arc::clone(&ledger),
                None,
                Default::default(),
                Default::default(),
                StdDuration::from_secs(3600),
                stop,
                super::PixDepositCancel::default(),
                failed,
            ),
        )
        .await?;

        assert_eq!(pool.deposits.lock().len(), 1);
        in_flight.run_pending_tasks();
        assert_eq!(in_flight.entry_count(), 0, "the destination is freed");
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::new_base(1)
        );
        Ok(())
    }

    /// A deposit whose window ran out while its retry waited for the funding gate pays for no
    /// top-up: with Curvy that would be a shielding fee for a Session that cannot be paid.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_deposit_expiring_behind_the_funding_gate_funds_nothing() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        let window = StdDuration::from_secs(60);
        let in_flight = moka::sync::Cache::builder().max_capacity(8).build();
        let at = std::time::Instant::now() - window + StdDuration::from_secs(1);
        let failed = requeued(&ledger, &in_flight, &[0x42], at);
        let gate: Arc<futures::lock::Mutex<()>> = Default::default();
        let held_elsewhere = gate.lock().await;
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            ledger,
            funding_cfg().funding,
            Arc::clone(&gate),
            Default::default(),
            window,
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::sleep(super::DEPOSIT_REQUEUE_FIRST_BACKOFF * 2).await;
        // Deadlines are wall-clock, so the gate has to be held past this one for real.
        std::thread::sleep(StdDuration::from_millis(1200));
        drop(held_elsewhere);
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;

        assert_eq!(pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(pool.deposits.lock().is_empty());
        in_flight.run_pending_tasks();
        assert_eq!(in_flight.entry_count(), 0, "the destination is freed");
        Ok(())
    }

    /// A deposit expiring while its retry waits for a gate held elsewhere frees its destination
    /// and its spend at its deadline, not when the holder lets go.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_deposit_expiring_behind_a_held_gate_is_released_at_its_deadline() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        let window = StdDuration::from_secs(60);
        let in_flight = moka::sync::Cache::builder().max_capacity(8).build();
        let at = std::time::Instant::now() - window + StdDuration::from_secs(1);
        let failed = requeued(&ledger, &in_flight, &[0x42], at);
        let gate: Arc<futures::lock::Mutex<()>> = Default::default();
        let _held_elsewhere = gate.lock().await;
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            Arc::clone(&ledger),
            funding_cfg().funding,
            Arc::clone(&gate),
            Default::default(),
            window,
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::sleep(super::DEPOSIT_REQUEUE_FIRST_BACKOFF * 2).await;
        // Deadlines are wall-clock, so the deadline has to pass for real.
        std::thread::sleep(StdDuration::from_millis(1200));
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;

        assert!(pool.deposits.lock().is_empty());
        in_flight.run_pending_tasks();
        assert_eq!(in_flight.entry_count(), 0, "the destination is freed");
        assert!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now())
                .is_zero(),
            "the spend is handed back"
        );
        Ok(())
    }

    /// A retry round that spent from the pool refills it before letting go of the gate, as a
    /// flush does, so the next Session does not wait out the shield.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_retry_round_that_spent_refills_the_pool() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let pool = probe_pool(None, None);
        pool.refuse_funding.store(true, std::sync::atomic::Ordering::SeqCst);
        let in_flight = moka::sync::Cache::builder().max_capacity(8).build();
        let failed = requeued(&ledger, &in_flight, &[0x42], std::time::Instant::now());
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        tokio::time::timeout(
            StdDuration::from_secs(600),
            super::requeue_failed_deposits::<_, EthDepositKey>(
                Arc::clone(&pool),
                moka::sync::Cache::builder().max_capacity(8).build(),
                in_flight,
                ledger,
                funding_cfg().funding,
                Default::default(),
                Default::default(),
                StdDuration::from_secs(3600),
                stop,
                super::PixDepositCancel::default(),
                failed,
            ),
        )
        .await?;

        assert_eq!(pool.deposits.lock().len(), 1);
        assert_eq!(
            pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "one top-up before the retry, one after it spent"
        );
        Ok(())
    }

    /// A retry the pool refuses for good frees its destination and spend before the next call of
    /// the round, so a corrected event for that destination is not turned away meanwhile.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_refused_retry_is_released_before_the_next_call() -> anyhow::Result<()> {
        let ledger = Arc::new(parking_lot::Mutex::new(SpendLedger::default()));
        let hold = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(None, Some(Arc::clone(&hold)));
        *pool.deposit_failure.lock() =
            Some(|| StrategyError::GeneralError(hopr_api::types::primitive::prelude::GeneralError::InvalidInput));
        let in_flight = moka::sync::Cache::builder().max_capacity(8).build();
        let failed = requeued(&ledger, &in_flight, &[0x42, 0x43], std::time::Instant::now());
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);

        let requeue = tokio::spawn(super::requeue_failed_deposits::<_, EthDepositKey>(
            Arc::clone(&pool),
            moka::sync::Cache::builder().max_capacity(8).build(),
            in_flight.clone(),
            Arc::clone(&ledger),
            None,
            Default::default(),
            Default::default(),
            StdDuration::from_secs(3600),
            stop,
            super::PixDepositCancel::default(),
            failed,
        ));
        tokio::time::timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().is_empty() {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first retry never reached the pool");
        hold.notify_one();
        tokio::time::timeout(StdDuration::from_secs(30), async {
            while pool.deposits.lock().len() < 2 {
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .expect("the second retry never reached the pool");

        in_flight.run_pending_tasks();
        assert!(!in_flight.contains_key(&Address::from([0x42u8; 20])));
        assert!(in_flight.contains_key(&Address::from([0x43u8; 20])));
        assert_eq!(
            ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now()),
            HoprBalance::new_base(1),
            "only the call still in flight keeps its spend"
        );

        hold.notify_one();
        tokio::time::timeout(StdDuration::from_secs(30), requeue).await??;
        Ok(())
    }

    /// A strategy that never starts consuming events funds nothing: the startup top-up is
    /// spawned only once the event subscription succeeded, so a failed `run` leaves the Safe
    /// untouched.
    #[test_log::test(tokio::test)]
    async fn a_failed_subscription_funds_nothing() -> anyhow::Result<()> {
        struct NoEvents;

        impl ActionableEventSource for NoEvents {
            fn subscribe_to_actionable_events(
                &self,
                _: Option<&[ActionableEventDiscriminant]>,
            ) -> std::result::Result<futures::stream::BoxStream<'static, ActionableEvent>, String> {
                Err("no event stream".to_owned())
            }
        }

        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let cfg = PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(50),
                top_up: HoprBalance::new_base(200),
                fund_at_startup: true,
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(pool, Arc::new(NoEvents), cfg, *BOB, None);
        assert!(
            crate::strategy::Strategy::run(&mut strategy).await.is_err(),
            "no subscription, no strategy"
        );

        // Room for a task spawned before the subscription to have run, had there been one.
        tokio::time::sleep(StdDuration::from_millis(50)).await;
        assert!(
            funded.lock().is_empty(),
            "nothing was funded for a strategy that never ran"
        );
        Ok(())
    }

    /// The threshold must be below one top-up, or every flush could shield again.
    #[test]
    fn a_funding_policy_with_a_floor_not_below_its_top_up_is_invalid() {
        let policy = |min: u64, top: u64| crate::pix::strategy::PixFundingPolicy {
            min_available: HoprBalance::new_base(min),
            top_up: HoprBalance::new_base(top),
            fund_at_startup: false,
        };
        assert!(validator::Validate::validate(&policy(250, 100)).is_err());
        assert!(validator::Validate::validate(&policy(101, 100)).is_err());
        assert!(validator::Validate::validate(&policy(100, 100)).is_err());
        assert!(validator::Validate::validate(&policy(99, 100)).is_ok());
        assert!(validator::Validate::validate(&policy(50, 100)).is_ok());
        // Reached through the strategy config's nested validation too.
        let cfg = PixStrategyConfig {
            funding: Some(policy(250, 100)),
            ..Default::default()
        };
        assert!(validator::Validate::validate(&cfg).is_err());
    }

    /// Shutdown allocates what the pool already holds and starts no shield: the deposit is
    /// flushed, the funding policy is not applied.
    #[test_log::test(tokio::test)]
    async fn shutdown_flushes_without_funding() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let deposits = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Arc::clone(&deposits),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let cfg = PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(1),
                top_up: HoprBalance::new_base(2),
                fund_at_startup: true,
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(pool, node, cfg, *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));

        strategy.shut_down().await;

        assert!(funded.lock().is_empty(), "nothing is funded on the way out");
        assert_eq!(
            *deposits.lock(),
            vec![0],
            "the deposit was flushed against what was there"
        );
        assert!(*strategy.funding_stop.borrow(), "and nothing funds after it");
        Ok(())
    }

    /// A buffered deposit that cannot be made at shutdown is lost with the memory-only buffer,
    /// whatever the reason, and counted; shutdown still completes.
    #[test_log::test(tokio::test)]
    async fn buffered_deposits_that_fail_at_shutdown_are_counted() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let deposits = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Arc::clone(&deposits),
            deposit_failure: parking_lot::Mutex::new(Some(|| StrategyError::CriteriaNotSatisfied)),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let mut strategy = PixStrategyInner::new(pool, node, funding_cfg(), *BOB, None);
        let amount = HoprBalance::new_base(1);
        for n in [1, 2] {
            let id = pix_id(n);
            let spend = strategy.commit_spend(amount);
            strategy.deposit_buffer.push((
                id,
                *BOB,
                amount,
                crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
                spend,
            ));
        }
        assert_eq!(
            strategy.flush_buffered_deposits().await,
            2,
            "both are counted as not made"
        );

        let id = pix_id(3);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));
        strategy.shut_down().await;

        assert!(strategy.deposit_buffer.is_empty(), "shutdown flushed the buffer");
        assert!(funded.lock().is_empty(), "and funded nothing");
        Ok(())
    }

    /// With requeueing off, a fund-free failure frees its destination and spend before the tail
    /// refill, which can take minutes, not after it.
    #[test_log::test(tokio::test)]
    async fn a_failure_with_requeueing_off_is_released_before_the_tail_refill() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let refill = Arc::new(tokio::sync::Notify::new());
        let deposit = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(Some(Arc::clone(&refill)), Some(Arc::clone(&deposit)));
        *pool.deposit_failure.lock() = Some(|| {
            StrategyError::other(crate::pix::pools::plain::PlainDepositError::Unaffordable { after_attempt: false })
        });
        // The head funding is refused, so only the tail refill reaches `fund` and waits on `refill`.
        pool.refuse_funding.store(true, std::sync::atomic::Ordering::SeqCst);
        let cfg = PixStrategyConfig {
            deposit_requeue_window: StdDuration::ZERO,
            ..funding_cfg()
        };
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, cfg, *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        strategy.in_flight_destinations.insert(*BOB, ());
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));

        strategy.detach_flush_deposits();
        settle(|| !pool.deposits.lock().is_empty()).await;
        pool.refuse_funding.store(false, std::sync::atomic::Ordering::SeqCst);
        deposit.notify_one();
        settle(|| pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst) == 2).await;

        strategy.in_flight_destinations.run_pending_tasks();
        assert!(
            !strategy.in_flight_destinations.contains_key(&*BOB),
            "the destination is freed while the refill is on the chain"
        );
        assert!(
            strategy
                .spend_ledger
                .lock()
                .spent(StdDuration::from_secs(3600), std::time::Instant::now())
                .is_zero(),
            "and so is the spend"
        );
        refill.notify_one();
        Ok(())
    }

    /// A fund-free failure whose window runs out while the tail refill is still on the chain is
    /// released then, not when the refill returns, even while the refill blocks its thread.
    #[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
    async fn a_failure_expiring_during_the_tail_refill_is_released_on_time() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let refill = Arc::new(tokio::sync::Notify::new());
        let deposit = Arc::new(tokio::sync::Notify::new());
        let pool = probe_pool(Some(Arc::clone(&refill)), Some(Arc::clone(&deposit)));
        *pool.deposit_failure.lock() = Some(|| {
            StrategyError::other(crate::pix::pools::plain::PlainDepositError::Unaffordable { after_attempt: false })
        });
        pool.refuse_funding.store(true, std::sync::atomic::Ordering::SeqCst);
        let window = StdDuration::from_secs(1);
        let cfg = PixStrategyConfig {
            deposit_requeue_window: window,
            ..funding_cfg()
        };
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, cfg, *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        strategy.in_flight_destinations.insert(*BOB, ());
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));

        strategy.detach_flush_deposits();
        settle(|| !pool.deposits.lock().is_empty()).await;
        pool.refuse_funding.store(false, std::sync::atomic::Ordering::SeqCst);
        deposit.notify_one();
        settle(|| pool.fund_attempts.load(std::sync::atomic::Ordering::SeqCst) == 2).await;
        tokio::time::sleep(window + StdDuration::from_millis(300)).await;

        strategy.in_flight_destinations.run_pending_tasks();
        let destination_held = strategy.in_flight_destinations.contains_key(&*BOB);
        let spend = strategy
            .spend_ledger
            .lock()
            .spent(StdDuration::from_secs(3600), std::time::Instant::now());
        // Released before asserting: a refill still blocking its thread would hang the runtime's shutdown.
        refill.notify_one();
        assert!(
            !destination_held,
            "the destination is freed once the window runs out, with the refill still on the chain"
        );
        assert!(spend.is_zero(), "and so is the spend");
        Ok(())
    }

    /// A pool that says its funding is the Safe cannot take a funding policy: `build_with_pool`
    /// refuses it up front, naming the stanza, and accepts the same policy for a pool that can.
    #[test_log::test(tokio::test)]
    async fn build_with_pool_refuses_a_funding_policy_only_for_a_pool_that_cannot_be_funded() -> anyhow::Result<()> {
        for accepts_funding in [false, true] {
            let (_cc, node, _pool) = entry_side(&[]).await?;
            let pool = Arc::new(FundingProbePool {
                available: HoprBalance::zero(),
                funded: Default::default(),
                hold: None,
                deposits: Default::default(),
                deposit_failure: Default::default(),
                refuse_funding: Default::default(),
                fund_attempts: Default::default(),
                accepts_funding,
                safe_balance_low: false,
                hold_deposit: None,
            });

            let result = PixStrategy::new(funding_cfg())
                .build_with_pool::<_, _, crate::pix::pools::plain::PoolKeypair>(pool, node, *BOB)
                .map(|_| ());

            match (accepts_funding, result) {
                (true, Ok(())) => {}
                (false, Err(StrategyError::InvalidConfiguration(message))) => {
                    assert!(message.contains("`funding`"), "{message}");
                    assert!(message.contains("does not take funding"), "{message}");
                }
                (accepts, result) => panic!("accepts_funding {accepts} gave {result:?}"),
            }
        }
        Ok(())
    }

    /// A strategy that ran and stopped funds again when it runs again.
    #[test_log::test(tokio::test)]
    async fn a_second_run_funds_again() -> anyhow::Result<()> {
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let cfg = PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(1),
                top_up: HoprBalance::new_base(2),
                fund_at_startup: true,
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(pool, Arc::new(ClosingEvents), cfg, *BOB, None);

        crate::strategy::Strategy::run(&mut strategy).await?;
        // The first run's startup funding is detached: let it finish before clearing.
        settle(|| !funded.lock().is_empty()).await;
        funded.lock().clear();
        crate::strategy::Strategy::run(&mut strategy).await?;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        assert_eq!(
            funded.lock().len(),
            1,
            "the second run's startup funding was not stopped"
        );
        Ok(())
    }

    /// An event source whose stream gives the loop one turn, then closes.
    struct ClosingEvents;

    impl ActionableEventSource for ClosingEvents {
        fn subscribe_to_actionable_events(
            &self,
            _: Option<&[ActionableEventDiscriminant]>,
        ) -> std::result::Result<futures::stream::BoxStream<'static, ActionableEvent>, String> {
            // One yield first, so that the startup funding gets to run as far as it can.
            Ok(futures::stream::once(tokio::task::yield_now())
                .filter_map(|()| futures::future::ready(None::<ActionableEvent>))
                .boxed())
        }
    }

    /// A policy that also funds at startup, so the tests that assert on the startup application
    /// exercise it. [`lazy_funding_cfg`] is the default shape.
    fn funding_cfg() -> PixStrategyConfig {
        PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(1),
                top_up: HoprBalance::new_base(2),
                fund_at_startup: true,
            }),
            ..Default::default()
        }
    }

    /// The default policy: funding only at the head of a deposit flush.
    fn lazy_funding_cfg() -> PixStrategyConfig {
        PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(1),
                top_up: HoprBalance::new_base(2),
                fund_at_startup: false,
            }),
            ..Default::default()
        }
    }

    /// Lets spawned tasks run until `done` or a second has passed.
    async fn settle(done: impl Fn() -> bool) {
        for _ in 0..100 {
            if done() {
                return;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
    }

    /// An event source whose stream never yields and never closes: the loop runs on its timers alone.
    struct SilentEvents;

    impl ActionableEventSource for SilentEvents {
        fn subscribe_to_actionable_events(
            &self,
            _: Option<&[ActionableEventDiscriminant]>,
        ) -> std::result::Result<futures::stream::BoxStream<'static, ActionableEvent>, String> {
            Ok(futures::stream::pending().boxed())
        }
    }

    struct RefillProbe {
        refuse_funding: Arc<std::sync::atomic::AtomicBool>,
        fund_attempts: Arc<std::sync::atomic::AtomicUsize>,
        funded: Arc<parking_lot::Mutex<Vec<HoprBalance>>>,
        run: tokio::task::JoinHandle<()>,
    }

    impl RefillProbe {
        fn attempts(&self) -> usize {
            self.fund_attempts.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Runs the strategy's loop with no events over an empty pool that refuses funding while `refused`.
    fn run_refill_probe(cfg: PixStrategyConfig, refused: bool) -> RefillProbe {
        let refuse_funding = Arc::new(std::sync::atomic::AtomicBool::new(refused));
        let fund_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Arc::clone(&refuse_funding),
            fund_attempts: Arc::clone(&fund_attempts),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let mut strategy = PixStrategyInner::new(pool, Arc::new(SilentEvents), cfg, *BOB, None);
        let run = tokio::spawn(async move {
            let _ = crate::strategy::Strategy::run(&mut strategy).await;
        });
        RefillProbe {
            refuse_funding,
            fund_attempts,
            funded,
            run,
        }
    }

    /// Once a short Safe can pay, a refused refill succeeds within one period, with no deposit.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_refused_refill_is_retried_without_a_deposit() -> anyhow::Result<()> {
        let probe = run_refill_probe(funding_cfg(), true);
        settle(|| probe.attempts() == 1).await;
        assert!(probe.funded.lock().is_empty(), "the startup refill was refused");

        probe.refuse_funding.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(super::REFILL_RETRY_PERIOD).await;
        settle(|| !probe.funded.lock().is_empty()).await;

        assert_eq!(*probe.funded.lock(), vec![HoprBalance::new_base(2)], "one top-up");
        assert_eq!(probe.attempts(), 2, "the startup attempt and one retry");

        tokio::time::sleep(3 * super::REFILL_RETRY_PERIOD).await;
        assert_eq!(probe.attempts(), 2, "nothing is retried once the refill succeeded");
        probe.run.abort();
        Ok(())
    }

    /// A Safe too low to cover the top-up is not a failed funding: the refill stays owed, nothing
    /// is recorded and the timer retries it.
    #[cfg(feature = "strategy-pix-curvy")]
    #[test_log::test(tokio::test)]
    async fn a_safe_too_low_for_the_refill_keeps_it_owed() -> anyhow::Result<()> {
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pool = FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            fund_attempts: Arc::clone(&attempts),
            accepts_funding: true,
            safe_balance_low: true,
            hold_deposit: None,
        };
        let policy = funding_cfg().funding.expect("funding policy");
        let owed = std::sync::atomic::AtomicBool::new(false);

        super::fund_below_floor::<_, _>(&pool, &policy, &owed, || true).await;

        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(owed.load(std::sync::atomic::Ordering::SeqCst), "the refill stays owed");
        assert!(funded.lock().is_empty(), "nothing was funded");
        Ok(())
    }

    /// While the Safe stays short, every period tries once more.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn a_refill_refused_for_good_is_retried_every_period() -> anyhow::Result<()> {
        let probe = run_refill_probe(funding_cfg(), true);
        settle(|| probe.attempts() == 1).await;

        tokio::time::sleep(3 * super::REFILL_RETRY_PERIOD).await;
        settle(|| probe.attempts() == 4).await;

        assert_eq!(probe.attempts(), 4, "the startup attempt and one per period");
        assert!(probe.funded.lock().is_empty());
        probe.run.abort();
        Ok(())
    }

    /// A lazy policy on a node that never sees a deposit never touches the Safe, timer or not.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn an_idle_lazy_node_is_never_retried() -> anyhow::Result<()> {
        let probe = run_refill_probe(lazy_funding_cfg(), false);

        tokio::time::sleep(3 * super::REFILL_RETRY_PERIOD).await;
        settle(|| false).await;

        assert_eq!(probe.attempts(), 0, "nothing failed, so nothing is retried");
        probe.run.abort();
        Ok(())
    }

    /// The awaited flush — what a caller driving the strategy without its loop gets — funds ahead
    /// of its batch like a detached one. Only the flush at shutdown does not.
    #[test_log::test(tokio::test)]
    async fn an_awaited_flush_funds_ahead_of_its_batch() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let deposits = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Arc::clone(&deposits),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let mut strategy = PixStrategyInner::new(pool, node, funding_cfg(), *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));

        strategy.flush_deposits().await;
        strategy.flush_deposits().await;

        assert_eq!(
            *funded.lock(),
            vec![HoprBalance::new_base(2)],
            "funded once, for the one batch"
        );
        assert_eq!(*deposits.lock(), vec![1]);
        Ok(())
    }

    /// The default policy is lazy: a strategy that starts and sees no deposit leaves the Safe
    /// untouched, and the funding happens at the flush of the first deposit instead.
    #[test_log::test(tokio::test)]
    async fn a_lazy_policy_funds_nothing_at_startup_and_funds_at_the_first_flush() -> anyhow::Result<()> {
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let deposits = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Arc::clone(&deposits),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let mut strategy = PixStrategyInner::new(pool, Arc::new(ClosingEvents), lazy_funding_cfg(), *BOB, None);

        crate::strategy::Strategy::run(&mut strategy).await?;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(
            funded.lock().is_empty(),
            "an idle node must not debit its Safe, whatever the funding policy"
        );

        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));
        strategy.flush_deposits().await;

        assert_eq!(
            *funded.lock(),
            vec![HoprBalance::new_base(2)],
            "the first deposit's flush funds the pool"
        );
        assert_eq!(
            *deposits.lock(),
            vec![1],
            "the deposit was made from the funding the same flush put there"
        );
        Ok(())
    }

    /// The two modes differ only in *when* the policy is first applied: with `fund_at_startup` the
    /// pool is funded by the time `run` returns, without it not until a deposit's flush.
    #[test_log::test(tokio::test)]
    async fn a_startup_funding_is_opt_in_and_the_default_policy_leaves_the_safe_alone() -> anyhow::Result<()> {
        for fund_at_startup in [false, true] {
            let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let pool = Arc::new(FundingProbePool {
                available: HoprBalance::zero(),
                funded: Arc::clone(&funded),
                hold: None,
                deposits: Default::default(),
                deposit_failure: Default::default(),
                refuse_funding: Default::default(),
                fund_attempts: Default::default(),
                accepts_funding: true,
                safe_balance_low: false,
                hold_deposit: None,
            });
            let cfg = PixStrategyConfig {
                funding: Some(crate::pix::strategy::PixFundingPolicy {
                    min_available: HoprBalance::new_base(1),
                    top_up: HoprBalance::new_base(2),
                    fund_at_startup,
                }),
                ..Default::default()
            };
            let mut strategy = PixStrategyInner::new(pool, Arc::new(ClosingEvents), cfg, *BOB, None);

            crate::strategy::Strategy::run(&mut strategy).await?;
            // The eager grant is detached: let it finish before asserting.
            settle(|| !funded.lock().is_empty()).await;

            assert_eq!(
                funded.lock().len(),
                usize::from(fund_at_startup),
                "fund_at_startup {fund_at_startup}: the startup application must follow the flag"
            );
        }
        Ok(())
    }

    /// `fund_at_startup` is optional in the configuration and defaults to the lazy behaviour, so a
    /// written policy funds at a flush unless it spells the flag out.
    #[test]
    fn a_funding_policy_defaults_to_lazy_and_can_ask_to_fund_at_startup() -> anyhow::Result<()> {
        let lazy: crate::pix::strategy::PixFundingPolicy =
            serde_json::from_str(r#"{"min_available":"50 wxHOPR","top_up":"100 wxHOPR"}"#)?;
        assert!(!lazy.fund_at_startup, "the default is lazy");

        let eager: crate::pix::strategy::PixFundingPolicy =
            serde_json::from_str(r#"{"min_available":"50 wxHOPR","top_up":"100 wxHOPR","fund_at_startup":true}"#)?;
        assert!(eager.fund_at_startup);
        Ok(())
    }

    /// A startup funding still waiting for the gate when the stream closes never starts, and `run`
    /// does not wait for it.
    #[test_log::test(tokio::test)]
    async fn a_startup_funding_queued_at_shutdown_never_starts() -> anyhow::Result<()> {
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let mut strategy = PixStrategyInner::new(pool, Arc::new(ClosingEvents), funding_cfg(), *BOB, None);
        let gate = Arc::clone(&strategy.funding_gate);
        let held = gate.lock().await;

        tokio::time::timeout(StdDuration::from_secs(5), crate::strategy::Strategy::run(&mut strategy)).await??;
        drop(held);
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        assert!(funded.lock().is_empty(), "the queued funding never started");
        Ok(())
    }

    /// A startup funding already inside `fund` when the stream closes is not cancelled: `run`
    /// returns without waiting for it, and it completes in the background once released.
    #[test_log::test(tokio::test)]
    async fn a_startup_funding_in_flight_at_shutdown_finishes_in_the_background() -> anyhow::Result<()> {
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let hold = Arc::new(tokio::sync::Notify::new());
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: Some(Arc::clone(&hold)),
            deposits: Default::default(),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let mut strategy = PixStrategyInner::new(pool, Arc::new(ClosingEvents), funding_cfg(), *BOB, None);

        tokio::time::timeout(StdDuration::from_secs(5), crate::strategy::Strategy::run(&mut strategy)).await??;
        assert!(funded.lock().is_empty(), "still on the chain when `run` returned");

        for _ in 0..100 {
            hold.notify_one();
            if !funded.lock().is_empty() {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        assert_eq!(*funded.lock(), vec![HoprBalance::new_base(2)], "it ran to its end");
        Ok(())
    }

    /// A detached flush whose funding is still queued on the gate when the stream closes is funded
    /// before its batch: the batch depends on it.
    #[test_log::test(tokio::test)]
    async fn a_queued_flush_funding_still_runs_before_its_batch() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let funded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let deposits = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pool = Arc::new(FundingProbePool {
            available: HoprBalance::zero(),
            funded: Arc::clone(&funded),
            hold: None,
            deposits: Arc::clone(&deposits),
            deposit_failure: Default::default(),
            refuse_funding: Default::default(),
            fund_attempts: Default::default(),
            accepts_funding: true,
            safe_balance_low: false,
            hold_deposit: None,
        });
        let mut strategy = PixStrategyInner::new(pool, node, funding_cfg(), *BOB, None);
        let gate = Arc::clone(&strategy.funding_gate);
        let held = gate.lock().await;
        let id = pix_id(1);
        let amount = HoprBalance::new_base(1);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));
        strategy.detach_flush_deposits();

        // The buffer is the flush's now, so shutdown has nothing to wait for.
        strategy.shut_down().await;
        assert!(funded.lock().is_empty());
        drop(held);
        settle(|| !deposits.lock().is_empty()).await;

        assert_eq!(*funded.lock(), vec![HoprBalance::new_base(2)], "funded once");
        assert_eq!(*deposits.lock(), vec![1], "the batch came after its funding");
        Ok(())
    }

    /// A pool whose balance falls only once a deposit is made, as the Curvy pool's does: a deposit
    /// waits for a permit — its proof being made — with its funds still counted, and is refused
    /// when the balance cannot pay for it by then.
    struct ProvingPool {
        balance: parking_lot::Mutex<HoprBalance>,
        funded: parking_lot::Mutex<Vec<HoprBalance>>,
        proving: tokio::sync::Semaphore,
        /// Deposits that have started their proof.
        started: std::sync::atomic::AtomicUsize,
        /// Whether each deposit was made, in the order they finished.
        made: parking_lot::Mutex<Vec<bool>>,
    }

    #[async_trait::async_trait]
    impl hopr_api::chain::DepositPool<crate::pix::pools::plain::EthDepositKey> for ProvingPool {
        type Error = StrategyError;
        type PoolDepositData = crate::pix::ByteDepositData;
        type Receipt = ();

        fn pool_id(&self) -> PixPoolId {
            PixPoolId::ORIGINAL
        }

        async fn generate_deposit_data(
            &self,
            _id: &PixAddressId,
        ) -> std::result::Result<Self::PoolDepositData, StrategyError> {
            unreachable!("the flush generates nothing")
        }

        async fn fund(&self, amount: HoprBalance) -> std::result::Result<(), StrategyError> {
            self.funded.lock().push(amount);
            *self.balance.lock() += amount;
            Ok(())
        }

        async fn available_balance(&self) -> std::result::Result<HoprBalance, StrategyError> {
            Ok(*self.balance.lock())
        }

        async fn deposit_funds_to(
            &self,
            _id: &PixAddressId,
            _dst: &Address,
            amount: HoprBalance,
            _additional_data: Self::PoolDepositData,
        ) -> std::result::Result<(), StrategyError> {
            self.started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.proving.acquire().await.expect("never closed").forget();
            let made = {
                let mut balance = self.balance.lock();
                let made = *balance >= amount;
                if made {
                    *balance -= amount;
                }
                made
            };
            self.made.lock().push(made);
            if made {
                Ok(())
            } else {
                Err(StrategyError::other(anyhow::anyhow!(
                    "the pool cannot pay for {amount}"
                )))
            }
        }

        fn notify_deposit(
            &self,
            _id: PixAddressId,
            _dst: Address,
            _min_amount: HoprBalance,
        ) -> std::result::Result<hopr_api::chain::DepositNotification<'static, Address, Self::Error>, StrategyError>
        {
            unreachable!("the flush watches nothing")
        }

        async fn withdraw_deposit(
            &self,
            _id: &PixAddressId,
            _key: &crate::pix::pools::plain::EthDepositKey,
            _dst: Address,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            unreachable!("the flush withdraws nothing")
        }

        async fn pool_transfer(
            &self,
            _src: hopr_api::chain::PoolTransferSource<'_, crate::pix::pools::plain::EthDepositKey>,
            _dst_id: &PixAddressId,
            _dst: Address,
            _additional_dst_data: Self::PoolDepositData,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            unreachable!("the flush transfers nothing")
        }
    }

    /// Two flushes at once each decide on the balance the other leaves. With 60 available, a floor
    /// of 50 and two deposits of 40, the first needs no top-up at its head and refills at its tail,
    /// since it leaves 20; a second flush reading the balance while the first is still proving would
    /// see 60 too, skip the top-up, and fail.
    #[test_log::test(tokio::test)]
    async fn concurrent_flushes_each_fund_for_what_the_one_before_left() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let pool = Arc::new(ProvingPool {
            balance: parking_lot::Mutex::new(HoprBalance::new_base(60)),
            funded: Default::default(),
            proving: tokio::sync::Semaphore::new(0),
            started: Default::default(),
            made: Default::default(),
        });
        let cfg = PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(50),
                top_up: HoprBalance::new_base(100),
                fund_at_startup: false,
            }),
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, cfg, *BOB, None);
        let amount = HoprBalance::new_base(40);
        for id in [pix_id(1), pix_id(2)] {
            let spend = strategy.commit_spend(amount);
            strategy.deposit_buffer.push((
                id,
                *BOB,
                amount,
                crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
                spend,
            ));
            strategy.detach_flush_deposits();
        }

        // The first is proving; the second has had every chance to read the balance meanwhile.
        settle(|| pool.started.load(std::sync::atomic::Ordering::SeqCst) > 0).await;
        tokio::time::sleep(StdDuration::from_millis(50)).await;
        pool.proving.add_permits(2);
        settle(|| pool.made.lock().len() == 2).await;

        assert_eq!(*pool.made.lock(), vec![true, true], "both deposits were made");
        assert_eq!(
            *pool.funded.lock(),
            vec![HoprBalance::new_base(100)],
            "topped up once, on the 20 the first left"
        );
        Ok(())
    }

    fn proving_pool(balance: u64, permits: usize) -> Arc<ProvingPool> {
        Arc::new(ProvingPool {
            balance: parking_lot::Mutex::new(HoprBalance::new_base(balance)),
            funded: Default::default(),
            proving: tokio::sync::Semaphore::new(permits),
            started: Default::default(),
            made: Default::default(),
        })
    }

    fn floor_50_top_up_100() -> PixStrategyConfig {
        PixStrategyConfig {
            funding: Some(crate::pix::strategy::PixFundingPolicy {
                min_available: HoprBalance::new_base(50),
                top_up: HoprBalance::new_base(100),
                fund_at_startup: false,
            }),
            ..Default::default()
        }
    }

    /// A batch refills the pool at its tail only when it spent it below the floor.
    #[test_log::test(tokio::test)]
    async fn a_flush_refills_at_its_tail_only_below_the_floor() -> anyhow::Result<()> {
        for detached in [false, true] {
            for (balance, expected) in [(60, vec![HoprBalance::new_base(100)]), (90, vec![])] {
                let (_cc, node, _pool) = entry_side(&[]).await?;
                let pool = proving_pool(balance, 1);
                let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, floor_50_top_up_100(), *BOB, None);
                let id = pix_id(1);
                let amount = HoprBalance::new_base(40);
                let spend = strategy.commit_spend(amount);
                strategy.deposit_buffer.push((
                    id,
                    *BOB,
                    amount,
                    crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
                    spend,
                ));

                if detached {
                    strategy.detach_flush_deposits();
                    settle(|| !pool.made.lock().is_empty()).await;
                    // The flush holds the gate through its tail refill.
                    tokio::time::timeout(StdDuration::from_secs(5), strategy.funding_gate.lock()).await?;
                } else {
                    strategy.flush_deposits().await;
                }

                assert_eq!(*pool.made.lock(), vec![true]);
                assert_eq!(
                    *pool.funded.lock(),
                    expected,
                    "detached {detached}: {balance} less 40 against a floor of 50"
                );
            }
        }
        Ok(())
    }

    /// A stopping node makes its in-flight batch but starts no refill shield after it.
    #[test_log::test(tokio::test)]
    async fn a_flush_finishing_after_shutdown_does_not_refill() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let pool = proving_pool(60, 0);
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, floor_50_top_up_100(), *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(40);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));
        strategy.detach_flush_deposits();
        settle(|| pool.started.load(std::sync::atomic::Ordering::SeqCst) > 0).await;

        strategy.shut_down().await;
        pool.proving.add_permits(1);
        settle(|| !pool.made.lock().is_empty()).await;
        tokio::time::timeout(StdDuration::from_secs(5), strategy.funding_gate.lock()).await?;

        assert_eq!(*pool.made.lock(), vec![true], "the batch was made");
        assert!(pool.funded.lock().is_empty(), "and nothing refilled after it");
        Ok(())
    }

    /// A dropped strategy, like an ended run, starts no refill shield after its in-flight batch.
    #[test_log::test(tokio::test)]
    async fn a_flush_finishing_after_the_strategy_is_dropped_does_not_refill() -> anyhow::Result<()> {
        let (_cc, node, _pool) = entry_side(&[]).await?;
        let pool = proving_pool(60, 0);
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), node, floor_50_top_up_100(), *BOB, None);
        let id = pix_id(1);
        let amount = HoprBalance::new_base(40);
        let spend = strategy.commit_spend(amount);
        strategy.deposit_buffer.push((
            id,
            *BOB,
            amount,
            crate::pix::ByteDepositData::for_id(PixPoolId::ORIGINAL, id),
            spend,
        ));
        strategy.detach_flush_deposits();
        settle(|| pool.started.load(std::sync::atomic::Ordering::SeqCst) > 0).await;

        let gate = Arc::clone(&strategy.funding_gate);
        drop(strategy);
        pool.proving.add_permits(1);
        settle(|| !pool.made.lock().is_empty()).await;
        tokio::time::timeout(StdDuration::from_secs(5), gate.lock()).await?;

        assert_eq!(*pool.made.lock(), vec![true], "the batch was made");
        assert!(pool.funded.lock().is_empty(), "and nothing refilled after it");
        Ok(())
    }

    /// The policy is the only thing in the strategy that funds, and only when the pool reports
    /// less than `min_available`.
    #[test_log::test(tokio::test)]
    async fn the_funding_policy_tops_up_only_below_its_floor() -> anyhow::Result<()> {
        let policy = crate::pix::strategy::PixFundingPolicy {
            min_available: HoprBalance::new_base(50),
            top_up: HoprBalance::new_base(200),
            fund_at_startup: false,
        };

        let low = funding_policy_run(HoprBalance::new_base(49), Some(policy.clone())).await?;
        assert_eq!(low, vec![HoprBalance::new_base(200)], "below the floor: fund top_up");

        let at_floor = funding_policy_run(HoprBalance::new_base(50), Some(policy.clone())).await?;
        assert!(at_floor.is_empty(), "at the floor: nothing to do");

        let unconfigured = funding_policy_run(HoprBalance::zero(), None).await?;
        assert!(
            unconfigured.is_empty(),
            "no policy: the strategy never funds, whatever the pool holds"
        );
        Ok(())
    }

    /// A pool under a registry id of its own that records what the strategy asks of it.
    #[derive(Default)]
    struct RecordingPool {
        id: PixPoolId,
        generated: parking_lot::Mutex<Vec<PixAddressId>>,
        deposited: parking_lot::Mutex<Vec<PixAddressId>>,
        tracked: parking_lot::Mutex<Vec<PixAddressId>>,
        withdrawn: parking_lot::Mutex<Vec<PixAddressId>>,
    }

    impl RecordingPool {
        fn calls(&self) -> usize {
            self.generated.lock().len()
                + self.deposited.lock().len()
                + self.tracked.lock().len()
                + self.withdrawn.lock().len()
        }
    }

    #[async_trait::async_trait]
    impl hopr_api::chain::DepositPool<crate::pix::pools::plain::EthDepositKey> for RecordingPool {
        type Error = StrategyError;
        type PoolDepositData = crate::pix::ByteDepositData;
        type Receipt = ();

        fn pool_id(&self) -> PixPoolId {
            self.id
        }

        async fn generate_deposit_data(
            &self,
            id: &PixAddressId,
        ) -> std::result::Result<Self::PoolDepositData, StrategyError> {
            self.generated.lock().push(*id);
            Ok(crate::pix::ByteDepositData::for_id(self.id, *id))
        }

        async fn fund(&self, _amount: HoprBalance) -> std::result::Result<(), StrategyError> {
            Ok(())
        }

        async fn available_balance(&self) -> std::result::Result<HoprBalance, StrategyError> {
            Ok(HoprBalance::new_base(1_000_000))
        }

        async fn deposit_funds_to(
            &self,
            id: &PixAddressId,
            _dst: &Address,
            _amount: HoprBalance,
            _additional_data: Self::PoolDepositData,
        ) -> std::result::Result<(), StrategyError> {
            self.deposited.lock().push(*id);
            Ok(())
        }

        fn notify_deposit(
            &self,
            id: PixAddressId,
            dst: Address,
            min_amount: HoprBalance,
        ) -> std::result::Result<hopr_api::chain::DepositNotification<'static, Address, Self::Error>, StrategyError>
        {
            self.tracked.lock().push(id);
            Ok(Box::pin(async move { Ok((id, dst, min_amount)) }))
        }

        async fn withdraw_deposit(
            &self,
            id: &PixAddressId,
            _key: &crate::pix::pools::plain::EthDepositKey,
            _dst: Address,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            self.withdrawn.lock().push(*id);
            Ok(())
        }

        async fn pool_transfer(
            &self,
            _src: hopr_api::chain::PoolTransferSource<'_, crate::pix::pools::plain::EthDepositKey>,
            _dst_id: &PixAddressId,
            _dst: Address,
            _additional_dst_data: Self::PoolDepositData,
            _amount: Option<HoprBalance>,
        ) -> std::result::Result<(), StrategyError> {
            unreachable!("deposits go through `deposit_funds_to`")
        }
    }

    /// One event of each kind for the Session allocation `id` in `pool`, with the receiving ends of
    /// the two channels an Exit waits on.
    fn events_of_pool(
        pool: PixPoolId,
        id: PixAddressId,
    ) -> (
        Vec<PixEvent>,
        mpsc::Receiver<PixDepositData>,
        mpsc::Receiver<(PixAddressId, HoprBalance)>,
    ) {
        let address: Address = [0x42u8; 20].into();
        let deposit_data = || PixDepositData::new(pool, id, Vec::new());
        let (data_tx, data_rx) = mpsc::channel(1);
        let (deposit_tx, deposit_rx) = mpsc::channel(1);
        let events = vec![
            PixEvent::DepositDataRequest(PixDepositDataRequest::new(pool, vec![id], data_tx)),
            PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
                id,
                address.into(),
                20,
                deposit_data(),
            )),
            PixEvent::DepositAddressReceived(PixDepositAddressReceived::new(
                id,
                address.into(),
                20,
                deposit_data(),
                deposit_tx,
            )),
            PixEvent::PrivateKeyRecovered(hopr_api::node::PixPrivateKeyRecovered::new(
                pool,
                id,
                hopr_api::chain::PixDepositSecret([0x11u8; 32].into()),
            )),
        ];
        (events, data_rx, deposit_rx)
    }

    /// A node that fans injected PIX events out to every strategy subscribed to it, as a real node does.
    async fn pix_node() -> anyhow::Result<Arc<crate::testing::PixNode<SpendTestConnector>>> {
        let (cc, ..) = entry_side(&[]).await?;
        Ok(Arc::new(crate::testing::PixNode::new(
            cc,
            NodeOnchainIdentity {
                node_address: *BOB,
                safe_address: *BOB,
                module_address: MODULE_ADDRESS.into(),
            },
        )))
    }

    /// Every strategy of a node sees every PIX event. One that serves another pool must leave an
    /// event alone, its reply channels included, and the pool's own strategy must act on it.
    #[test_log::test(tokio::test)]
    async fn a_strategy_acts_only_on_the_events_of_its_own_pool() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let node = pix_node().await?;
        let second = PixPoolId::new(7);
        let cfg = PixStrategyConfig {
            deposit_buffer_period: StdDuration::ZERO,
            withdrawal_buffer_period: StdDuration::ZERO,
            ..Default::default()
        };
        let pool_of_original = Arc::new(RecordingPool::default());
        let pool_of_second = Arc::new(RecordingPool {
            id: second,
            ..Default::default()
        });
        let mut of_original = PixStrategyInner::new(
            Arc::clone(&pool_of_original),
            Arc::clone(&node),
            cfg.clone(),
            *BOB,
            None,
        );
        let mut of_second = PixStrategyInner::new(Arc::clone(&pool_of_second), Arc::clone(&node), cfg, *BOB, None);
        assert_eq!(of_original.to_string(), "pix");
        assert_eq!(
            of_second.to_string(),
            "pix-pool-7",
            "strategies of two pools must be told apart"
        );

        let running = [
            tokio::spawn(async move { of_original.run().await }),
            tokio::spawn(async move { of_second.run().await }),
        ];
        settle(|| node.subscriber_count() == 2).await;
        assert_eq!(node.subscriber_count(), 2, "both strategies must be listening");

        let id = pix_id(1);
        let (events, data_rx, deposit_rx) = events_of_pool(second, id);
        for event in events {
            node.inject_pix(event);
        }
        // Both channels close once each strategy has dropped its copy: the other pool's unused.
        let answered: Vec<_> = timeout(StdDuration::from_secs(5), data_rx.collect()).await?;
        let confirmed: Vec<_> = timeout(StdDuration::from_secs(5), deposit_rx.collect()).await?;
        assert_eq!(answered.len(), 1, "only the pool's own strategy answers the request");
        assert_eq!(answered[0].pool, second, "the answer names the pool that generated it");
        assert_eq!(answered[0].id, id);
        assert_eq!(confirmed.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![id]);
        settle(|| pool_of_second.calls() == 4).await;
        assert_eq!(*pool_of_second.generated.lock(), vec![id]);
        assert_eq!(*pool_of_second.deposited.lock(), vec![id]);
        assert_eq!(*pool_of_second.tracked.lock(), vec![id]);
        assert_eq!(*pool_of_second.withdrawn.lock(), vec![id]);
        assert_eq!(pool_of_original.calls(), 0, "the original pool was asked nothing");

        for task in running {
            task.abort();
        }
        Ok(())
    }

    /// Regression: every event the loop handles postpones the buffered flushes. Another pool's events
    /// must not, or a busy pool keeps a quiet one's deposits waiting for as long as it stays busy.
    #[test_log::test(tokio::test(start_paused = true))]
    async fn the_events_of_another_pool_do_not_postpone_a_flush() -> anyhow::Result<()> {
        use crate::strategy::Strategy as _;

        let node = pix_node().await?;
        let period = StdDuration::from_millis(500);
        let pool = Arc::new(RecordingPool::default());
        let cfg = PixStrategyConfig {
            deposit_buffer_period: period,
            ..Default::default()
        };
        let mut strategy = PixStrategyInner::new(Arc::clone(&pool), Arc::clone(&node), cfg, *BOB, None);
        let running = tokio::spawn(async move { strategy.run().await });
        settle(|| node.subscriber_count() == 1).await;

        let id = pix_id(1);
        let address: Address = [0x42u8; 20].into();
        node.inject_pix(PixEvent::NewDepositAddress(hopr_api::node::PixNewDepositAddress::new(
            id,
            address.into(),
            20,
            PixDepositData::new(PixPoolId::ORIGINAL, id, Vec::new()),
        )));
        // The other pool stays busy for four buffer periods, with an event every half period.
        for n in 0..8 {
            tokio::time::sleep(period / 2).await;
            node.inject_pix(PixEvent::PrivateKeyRecovered(
                hopr_api::node::PixPrivateKeyRecovered::new(
                    PixPoolId::new(7),
                    pix_id(100 + n),
                    hopr_api::chain::PixDepositSecret([0x11u8; 32].into()),
                ),
            ));
        }
        assert_eq!(
            *pool.deposited.lock(),
            vec![id],
            "the deposit must be flushed while the other pool is still busy"
        );

        running.abort();
        Ok(())
    }
}
