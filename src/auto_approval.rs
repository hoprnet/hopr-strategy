//! ## Auto Approval Strategy
//! Keeps the wxHOPR allowance that the node's Safe grants to the `HoprChannels` contract
//! from running out.
//!
//! Every channel opening or funding from the Safe spends this allowance. Once it is lower than
//! the amount being moved, the transaction reverts (`ERC777: transfer amount exceeds allowance`)
//! even when the Safe holds enough tokens, so channels can no longer be opened or topped up.
//!
//! The strategy watches the allowance and, when it falls strictly below
//! `min_allowance_threshold`, calls `approve(HoprChannels, allowance_amount)` on the wxHOPR token
//! through the Safe module. This **sets** the allowance to `allowance_amount`, it does not add to it.
//!
//! By default both values follow the ticket economics: on every check the strategy reads the
//! minimum ticket price and winning probability and sets `allowance_amount` to
//! 3 hops × `max(50, target_open_channels)` channels × 5 tickets single-hop ticket face values
//! (`ticket_price / win_prob`), at least 750, and `min_allowance_threshold` to a tenth of that.
//! A zero ticket price needs no allowance. A zero winning probability has no face value, so the
//! strategy stays `Degraded` until the chain reports a usable one.
//!
//! ### Triggers
//! - every [`ChainEvent::SafeAllowanceChanged`] of the node's Safe that is below the threshold (the allowance also goes
//!   down when channel funding spends it),
//! - at startup,
//! - periodically, to recover from missed events and failed transactions.
//!
//! Before every approval the current allowance is read again, so stale or repeated updates do not
//! cause extra transactions. At most one approval is in flight at any time.
//!
//! ### Metrics
//! - `hopr_strategy_auto_approval_approval_count` — incremented on successful enqueue
//! - `hopr_strategy_auto_approval_failure_count` — incremented on enqueue/confirm failure
use std::{
    fmt::{Debug, Display, Formatter},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use async_trait::async_trait;
use futures::{
    FutureExt, StreamExt,
    future::{BoxFuture, Fuse, FusedFuture},
};
use hopr_api::{
    chain::{
        ChainEvent, ChainReadChannelOperations, ChainReadSafeOperations, ChainValues,
        ChainWriteSafeAllowanceOperations, SafeSelector,
    },
    node::{ActionableEvent, ActionableEventDiscriminant, ActionableEventSource, HasChainApi},
    types::{
        internal::routing::RoutingOptions,
        primitive::prelude::{Address, HoprBalance, U256, UnitaryFloatOps},
    },
};
use serde::{Deserialize, Serialize};
use serde_with::{DisplayFromStr, serde_as};
use tracing::{debug, info, trace, warn};
use validator::{Validate, ValidationError};

use crate::{
    errors::StrategyError,
    strategy::{AtomicStrategyState, Strategy as StrategyTrait, StrategyState},
};

#[cfg(all(feature = "telemetry", not(test)))]
lazy_static::lazy_static! {
    static ref METRIC_COUNT_AUTO_APPROVALS: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new("hopr_strategy_auto_approval_approval_count", "Count of initiated automatic Safe approvals").unwrap();
    static ref METRIC_COUNT_AUTO_APPROVAL_FAILURES: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new("hopr_strategy_auto_approval_failure_count", "Count of failed automatic Safe approval attempts").unwrap();
}

/// The default allowance covers paths of this many hops,
const HOPS: u64 = RoutingOptions::MAX_INTERMEDIATE_HOPS as u64;
/// over at least this many channels (more if `target_open_channels` is larger),
const MIN_CHANNELS: u64 = 50;
/// with this many tickets each.
const TICKETS_PER_CHANNEL: u64 = 5;
/// The default threshold is this fraction of the allowance.
const DEFAULT_THRESHOLD_DIVISOR: u32 = 10;

fn validate_allowances(cfg: &AutoApprovalStrategyConfig) -> Result<(), ValidationError> {
    match (cfg.min_allowance_threshold, cfg.allowance_amount) {
        (None, None) => Ok(()),
        (Some(_), Some(_)) if cfg.target_open_channels.is_some() => Err(ValidationError::new(
            "target_open_channels only applies to the default allowance; remove it or the fixed values",
        )),
        (Some(threshold), Some(amount)) => check_limits(Limits { threshold, amount }),
        _ => Err(ValidationError::new(
            "set both min_allowance_threshold and allowance_amount, or neither",
        )),
    }
}

fn check_limits(limits: Limits) -> Result<(), ValidationError> {
    if limits.threshold.is_zero() {
        return Err(ValidationError::new(
            "min_allowance_threshold must be greater than zero",
        ));
    }
    if limits.amount <= limits.threshold {
        return Err(ValidationError::new(
            "allowance_amount must be greater than min_allowance_threshold",
        ));
    }
    Ok(())
}

/// The threshold and amount the strategy works with, from the config or from the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    threshold: HoprBalance,
    amount: HoprBalance,
}

impl Limits {
    /// The default limits for the current ticket price and winning probability.
    fn from_economics(
        price: HoprBalance,
        win_prob: f64,
        target_open_channels: Option<usize>,
    ) -> crate::errors::Result<Self> {
        if win_prob.is_nan() || win_prob <= 0.0 {
            return Err(StrategyError::Other(anyhow::anyhow!(
                "winning probability {win_prob} has no ticket face value to size the allowance by"
            )));
        }
        let face_value = price.div_f64(win_prob).map_err(StrategyError::other)?;
        Self::from_face_value(face_value, target_open_channels)
    }

    /// The default limits for a single-hop ticket face value (`ticket_price / win_prob`).
    fn from_face_value(face_value: HoprBalance, target_open_channels: Option<usize>) -> crate::errors::Result<Self> {
        let channels = target_open_channels.map_or(0, |n| n as u64).max(MIN_CHANNELS);
        let amount = face_value
            .amount()
            .checked_mul(U256::from(HOPS * TICKETS_PER_CHANNEL))
            .and_then(|a| a.checked_mul(U256::from(channels)))
            .ok_or_else(|| {
                StrategyError::Other(anyhow::anyhow!(
                    "default allowance for {channels} channels of {face_value} overflows"
                ))
            })?;
        let threshold = HoprBalance::from(amount / U256::from(DEFAULT_THRESHOLD_DIVISOR));
        Ok(Self {
            threshold,
            amount: HoprBalance::from(amount),
        })
    }
}

/// Configuration for `AutoApprovalStrategy`.
///
/// Every field is optional; unknown keys are rejected.
///
/// The threshold should be at least as large as the biggest amount moved into a channel at once
/// (for example the `funding_amount` of the auto funding strategy), so that the allowance is
/// restored before a funding transaction can revert.
///
/// ```
/// # use hopr_strategy::auto_approval::AutoApprovalStrategyConfig as C;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// assert_eq!(serde_json::from_str::<C>("{}")?, C::default());
/// let cfg: C = serde_json::from_str(r#"{"min_allowance_threshold":"500 wxHOPR","allowance_amount":"5000 wxHOPR"}"#)?;
/// assert_eq!(cfg.allowance_amount, Some("5000 wxHOPR".parse()?));
/// assert!(serde_json::from_str::<C>(r#"{"allowance_amout":"5000 wxHOPR"}"#).is_err());
/// # Ok(())
/// # }
/// ```
#[serde_as]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[validate(schema(function = "validate_allowances"))]
pub struct AutoApprovalStrategyConfig {
    /// The allowance is restored when it is strictly below this value. Must be greater than zero.
    ///
    /// Default (`None`): a tenth of the computed `allowance_amount`. Set it together with
    /// `allowance_amount` or not at all.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub min_allowance_threshold: Option<HoprBalance>,

    /// The allowance is set to this value (not increased by it).
    /// Must be greater than `min_allowance_threshold`.
    ///
    /// Default (`None`): 3 hops × `max(50, target_open_channels)` channels × 5 tickets single-hop
    /// ticket face values (`ticket_price / win_prob`), read from the chain on every check.
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub allowance_amount: Option<HoprBalance>,

    /// The number of channels the node keeps open (the channel lifecycle's
    /// `target_open_channels`). Raises the default allowance when it is above 50 channels.
    /// Only allowed without fixed values.
    pub target_open_channels: Option<usize>,
}

/// Builder for [`AutoApprovalStrategy`].
///
/// Call [`new`](AutoApprovalStrategy::new) with the strategy configuration,
/// then [`build`](AutoApprovalStrategy::build) to wire in a node and obtain a
/// runnable `Box<dyn Strategy + Send>`.
pub struct AutoApprovalStrategy {
    cfg: AutoApprovalStrategyConfig,
    interval: Duration,
}

impl AutoApprovalStrategy {
    /// Create a new builder with the given configuration.
    ///
    /// `interval` is the period of the allowance check that runs in addition to the allowance updates.
    pub fn new(cfg: AutoApprovalStrategyConfig, interval: Duration) -> Self {
        Self { cfg, interval }
    }

    /// Wire in a node and return a running-ready strategy.
    ///
    /// # Errors
    ///
    /// [`StrategyError::InvalidConfiguration`] if only one of `min_allowance_threshold` and
    /// `allowance_amount` is set, if `min_allowance_threshold` is zero, if `allowance_amount` is not
    /// greater than `min_allowance_threshold`, or if `interval` is zero.
    /// Never panics.
    ///
    /// ```text
    /// let strategy = AutoApprovalStrategy::new(cfg, interval).build(node)?;
    /// ```
    ///
    /// `text` because `N`'s bounds need a live node, constructible only under the
    /// `testing` feature; see `tests::build_should_reject_invalid_configuration`.
    pub fn build<N>(self, node: Arc<N>) -> crate::errors::Result<Box<dyn StrategyTrait + Send>>
    where
        N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
        N::ChainApi: ChainWriteSafeAllowanceOperations,
    {
        StrategyError::validate_config(&self.cfg)?;
        if self.interval.is_zero() {
            return Err(StrategyError::InvalidConfiguration(
                "interval must be greater than zero".into(),
            ));
        }

        Ok(Box::new(AutoApprovalStrategyInner::new(self.cfg, self.interval, node)))
    }
}

type PendingApproval = Fuse<BoxFuture<'static, ()>>;

/// Private generic runner — constructed by [`AutoApprovalStrategy::build`].
struct AutoApprovalStrategyInner<N> {
    node: Arc<N>,
    cfg: AutoApprovalStrategyConfig,
    /// The fixed limits from the config. Without them the limits follow the chain on every check.
    fixed: Option<Limits>,
    interval: Duration,
    /// `Degraded` while a Safe lookup, allowance read, or approval has failed.
    state: Arc<AtomicStrategyState>,
}

impl<N> AutoApprovalStrategyInner<N>
where
    N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
    N::ChainApi: ChainWriteSafeAllowanceOperations,
{
    fn new(cfg: AutoApprovalStrategyConfig, interval: Duration, node: Arc<N>) -> Self {
        let fixed = match (cfg.min_allowance_threshold, cfg.allowance_amount) {
            (Some(threshold), Some(amount)) => Some(Limits { threshold, amount }),
            _ => None,
        };
        Self {
            node,
            cfg,
            fixed,
            interval,
            state: Arc::new(AtomicStrategyState::new(StrategyState::Running)),
        }
    }

    /// The fixed limits, or the default ones for the current ticket economics.
    ///
    /// The default is read again on every check, so a ticket price or winning probability
    /// change after startup resizes the next approval.
    async fn limits(&self) -> crate::errors::Result<Limits> {
        if let Some(limits) = self.fixed {
            return Ok(limits);
        }

        let chain = self.node.chain_api();
        let price = chain.minimum_ticket_price().await.map_err(StrategyError::other)?;
        // Free tickets need no allowance, whatever the winning probability: a zero threshold is always met.
        if price.is_zero() {
            return Ok(Limits {
                threshold: HoprBalance::zero(),
                amount: HoprBalance::zero(),
            });
        }
        let win_prob = chain
            .minimum_incoming_ticket_win_prob()
            .await
            .map_err(StrategyError::other)?
            .as_f64();
        let limits = Limits::from_economics(price, win_prob, self.cfg.target_open_channels)?;
        debug!(
            %price, win_prob, target_open_channels = ?self.cfg.target_open_channels,
            threshold = %limits.threshold, amount = %limits.amount,
            "default safe allowance from the ticket face value"
        );
        Ok(limits)
    }

    /// Returns the address of the Safe the node is registered with, which funds its channels.
    async fn resolve_safe(&self) -> crate::errors::Result<Option<Address>> {
        let me = *self.node.chain_api().me();
        Ok(self
            .node
            .chain_api()
            .safe_info(SafeSelector::NodeAddress(me))
            .await
            .map_err(StrategyError::other)?
            .map(|safe| safe.address))
    }

    /// Reads the current allowance and starts an approval if it is below the threshold.
    ///
    /// Returns `Ok(true)` if an approval was started. The run loop owns and polls the approval
    /// alongside incoming events, so cancelling the loop also drops any pending approval.
    async fn check_allowance(&self, safe: Address, pending: &mut PendingApproval) -> crate::errors::Result<bool> {
        if !pending.is_terminated() {
            debug!(%safe, "skipping allowance check while an approval is in flight");
            return Ok(false);
        }

        // Always read the current allowance: a streamed update may already be outdated.
        let allowance: HoprBalance = self
            .node
            .chain_api()
            .safe_allowance(safe)
            .await
            .map_err(StrategyError::other)?;

        let limits = self.limits().await?;
        if allowance >= limits.threshold {
            self.state.store(StrategyState::Running, Ordering::Relaxed);
            trace!(%safe, %allowance, threshold = %limits.threshold, "safe allowance is sufficient");
            return Ok(false);
        }

        *pending = self.approve(safe, allowance, limits).fuse();
        Ok(true)
    }

    /// Creates the one approval future owned by the run loop.
    fn approve(&self, safe: Address, current: HoprBalance, limits: Limits) -> BoxFuture<'static, ()> {
        info!(
            %safe,
            allowance = %current,
            threshold = %limits.threshold,
            new_allowance = %limits.amount,
            "safe allowance for channels is below threshold"
        );

        let chain = self.node.chain_api().clone();
        let amount = limits.amount;
        let state = Arc::clone(&self.state);

        async move {
            let result = match chain.set_safe_allowance(amount).await {
                Ok(confirmation) => {
                    #[cfg(all(feature = "telemetry", not(test)))]
                    METRIC_COUNT_AUTO_APPROVALS.increment();

                    info!(%safe, %amount, "issued safe approval for channels");
                    confirmation.await.map(|receipt| {
                        info!(%safe, %amount, %receipt, "safe approval for channels confirmed");
                    })
                }
                Err(error) => Err(error),
            };

            if let Err(error) = &result {
                // The transaction may still land after a confirmation timeout. A repeated approval is
                // harmless: it sets the same absolute allowance again.
                warn!(%safe, %amount, %error, "safe approval failed, will retry on the next check");

                #[cfg(all(feature = "telemetry", not(test)))]
                METRIC_COUNT_AUTO_APPROVAL_FAILURES.increment();
            }

            state.store(
                if result.is_ok() {
                    StrategyState::Running
                } else {
                    StrategyState::Degraded
                },
                Ordering::Relaxed,
            );
        }
        .boxed()
    }

    /// Resolves the node's Safe, then checks its allowance. Does nothing while the node has no Safe.
    async fn on_trigger(&self, safe: &mut Option<Address>, pending: &mut PendingApproval, trigger: &str) {
        if safe.is_none() {
            match self.resolve_safe().await {
                Ok(Some(resolved)) => {
                    *safe = Some(resolved);
                    self.state.store(StrategyState::Running, Ordering::Relaxed);
                }
                Ok(None) => {
                    warn!(trigger, "auto-approval skipped: the node is not registered with a safe");
                    self.state.store(StrategyState::Degraded, Ordering::Relaxed);
                    return;
                }
                Err(error) => {
                    self.state.store(StrategyState::Degraded, Ordering::Relaxed);
                    warn!(%error, trigger, "auto-approval skipped: cannot look up the node's safe");
                    return;
                }
            }
        }

        if let Some(safe) = *safe
            && let Err(error) = self.check_allowance(safe, pending).await
        {
            self.state.store(StrategyState::Degraded, Ordering::Relaxed);
            warn!(%safe, %error, trigger, "auto-approval allowance check failed");
        }
    }
}

impl<N> Debug for AutoApprovalStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "AutoApprovalStrategy({:?})", self.cfg)
    }
}

impl<N> Display for AutoApprovalStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "auto_approval")
    }
}

#[async_trait]
impl<N> StrategyTrait for AutoApprovalStrategyInner<N>
where
    N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
    N::ChainApi: ChainWriteSafeAllowanceOperations,
{
    async fn run(&mut self) -> crate::errors::Result<()> {
        enum Event {
            Tick,
            Actionable(Box<ActionableEvent>),
        }

        // Subscribe before the first check, so no change in between is missed.
        let event_stream = self
            .node
            .subscribe_to_actionable_events(Some(&[ActionableEventDiscriminant::Chain]))
            .map_err(|e| StrategyError::Other(anyhow::anyhow!(e)))?
            .map(|e| Event::Actionable(Box::new(e)));

        let mut safe = None;
        let mut pending = PendingApproval::terminated();
        self.on_trigger(&mut safe, &mut pending, "startup").await;

        let tick_stream = futures_time::stream::interval(self.interval.into()).map(|_| Event::Tick);
        let mut combined = futures_concurrency::stream::Merge::merge((tick_stream, event_stream));

        loop {
            let event = futures::select_biased! {
                () = pending => continue,
                event = combined.next().fuse() => event,
            };
            let Some(event) = event else {
                break;
            };
            match event {
                Event::Tick => self.on_trigger(&mut safe, &mut pending, "tick").await,
                Event::Actionable(event) => {
                    if let ActionableEvent::Chain(ChainEvent::SafeAllowanceChanged(owner, allowance)) = *event
                        && safe.is_none_or(|safe| safe == owner)
                        && self.fixed.is_none_or(|limits| allowance < limits.threshold)
                    {
                        debug!(%owner, %allowance, "safe allowance changed below threshold");
                        self.on_trigger(&mut safe, &mut pending, "allowance changed").await;
                    }
                }
            }
        }

        Ok(())
    }

    fn state(&self) -> StrategyState {
        self.state.load(Ordering::Relaxed)
    }

    fn state_handle(&self) -> Arc<AtomicStrategyState> {
        self.state.clone()
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use hex_literal::hex;
    use hopr_api::{
        chain::ChainWriteChannelOperations,
        types::{
            crypto::{keypairs::Keypair, prelude::ChainKeypair},
            internal::prelude::{ChannelEntry, ChannelStatus, WinningProbability},
            primitive::prelude::{BytesRepresentable, XDaiBalance},
        },
    };

    use super::{
        Address, Arc, AtomicStrategyState, AutoApprovalStrategy, AutoApprovalStrategyConfig, AutoApprovalStrategyInner,
        ChainReadSafeOperations, Duration, HoprBalance, Limits, Ordering, PendingApproval, SafeSelector, StrategyError,
        StrategyState, StrategyTrait, U256,
    };
    use crate::testing::{
        BlokliTestClient, BlokliTestStateBuilder, ChainNode, ChainOp, EventKind, Fault, FullStateEmulator,
        TestChainConnector, create_test_blokli_connector, register_test_safe,
    };

    lazy_static::lazy_static! {
        static ref BOB_KP: ChainKeypair = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))
        .expect("lazy static keypair should be valid");

        static ref BOB: Address = BOB_KP.public().to_address();
        static ref CHRIS: Address = hex!("b6021e0860dd9d96c9ff0a73e2e5ba3a466ba234").into();
    }

    const MODULE: [u8; Address::SIZE] = [1; Address::SIZE];
    const INTERVAL: Duration = Duration::from_millis(100);
    const TIMEOUT: Duration = Duration::from_secs(5);

    type Connector = Arc<TestChainConnector<BlokliTestClient<FullStateEmulator>>>;

    fn config() -> AutoApprovalStrategyConfig {
        AutoApprovalStrategyConfig {
            min_allowance_threshold: Some(HoprBalance::new_base(10)),
            allowance_amount: Some(HoprBalance::new_base(100)),
            target_open_channels: None,
        }
    }

    /// A connected node BOB, registered with its Safe, holding an open channel to CHRIS.
    async fn setup(allowance: HoprBalance) -> anyhow::Result<(Connector, Address, ChannelEntry)> {
        setup_on(allowance, |chain| chain).await
    }

    /// [`setup`] on a chain adjusted by `chain`, e.g. with another ticket price.
    async fn setup_on(
        allowance: HoprBalance,
        chain: impl FnOnce(BlokliTestStateBuilder) -> BlokliTestStateBuilder,
    ) -> anyhow::Result<(Connector, Address, ChannelEntry)> {
        let channel = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(1)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let client = chain(BlokliTestStateBuilder::default())
            .with_generated_accounts(
                &[&*BOB, &*CHRIS],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([channel])
            .build_dynamic_client(MODULE.into())
            .with_tx_simulation_delay(Duration::ZERO);

        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, client, MODULE.into()).await?);
        register_test_safe(&connector, *BOB).await?;
        let safe = connector
            .safe_info(SafeSelector::NodeAddress(*BOB))
            .await?
            .context("missing safe of the test node")?
            .address;
        connector.client().update_safe_allowance(
            &safe.into(),
            blokli_client::api::types::TokenValueString(allowance.to_string()),
        );

        Ok((connector, safe, channel))
    }

    fn start(connector: &Connector) -> anyhow::Result<(tokio::task::JoinHandle<()>, Arc<AtomicStrategyState>)> {
        let mut strategy =
            AutoApprovalStrategy::new(config(), INTERVAL).build(Arc::new(ChainNode(connector.clone())))?;
        let state = strategy.state_handle();
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });
        Ok((handle, state))
    }

    async fn allowance(connector: &Connector, safe: Address) -> anyhow::Result<HoprBalance> {
        Ok(connector.safe_allowance(safe).await?)
    }

    /// Polls `condition` until it holds, failing after [`TIMEOUT`].
    async fn eventually<F, Fut>(mut condition: F) -> anyhow::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        tokio::time::timeout(TIMEOUT, async {
            while !condition().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("condition not met in time")
    }

    #[test_log::test(tokio::test)]
    async fn should_set_allowance_at_startup_when_below_threshold() -> anyhow::Result<()> {
        let (connector, safe, _) = setup(HoprBalance::new_base(5)).await?;
        let (handle, state) = start(&connector)?;

        eventually(|| async { allowance(&connector, safe).await.ok() == Some(HoprBalance::new_base(100)) }).await?;
        // Let a few more ticks pass: nothing else must be sent.
        tokio::time::sleep(INTERVAL * 3).await;
        handle.abort();

        assert_eq!(
            allowance(&connector, safe).await?,
            HoprBalance::new_base(100),
            "the allowance must be set to the amount, not increased by it"
        );
        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 1);
        assert_eq!(state.load(Ordering::Relaxed), StrategyState::Running);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_not_set_allowance_at_or_above_threshold() -> anyhow::Result<()> {
        for initial in [10, 11, 5000] {
            let (connector, safe, _) = setup(HoprBalance::new_base(initial)).await?;
            let (handle, _) = start(&connector)?;

            tokio::time::sleep(INTERVAL * 3).await;
            handle.abort();

            assert_eq!(
                connector.faults().calls(ChainOp::SetSafeAllowance),
                0,
                "allowance {initial} must not be approved"
            );
            assert_eq!(allowance(&connector, safe).await?, HoprBalance::new_base(initial));
        }
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_restore_allowance_spent_by_channel_funding() -> anyhow::Result<()> {
        let (connector, safe, channel) = setup(HoprBalance::new_base(50)).await?;
        // A long interval, so only the allowance update can trigger the approval in time.
        let mut strategy = AutoApprovalStrategy::new(config(), Duration::from_secs(3600))
            .build(Arc::new(ChainNode(connector.clone())))?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });
        tokio::time::sleep(INTERVAL).await;
        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 0);

        // Funding spends 45 of the allowance, leaving 5, which is below the threshold.
        connector
            .fund_channel(channel.get_id(), HoprBalance::new_base(45))
            .await?
            .await?;

        eventually(|| async { allowance(&connector, safe).await.ok() == Some(HoprBalance::new_base(100)) }).await?;
        handle.abort();

        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 1);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_not_send_another_approval_while_one_is_pending() -> anyhow::Result<()> {
        let (connector, safe, _) = setup(HoprBalance::new_base(5)).await?;
        // The approval is submitted, but its confirmation never arrives.
        connector
            .faults()
            .set_confirmation(ChainOp::SetSafeAllowance, Fault::Hang);
        let (handle, _) = start(&connector)?;

        eventually(|| async { connector.faults().calls(ChainOp::SetSafeAllowance) == 1 }).await?;

        // More low-allowance updates and ticks arrive while the approval is pending.
        for _ in 0..3 {
            connector.client().update_safe_allowance(
                &safe.into(),
                blokli_client::api::types::TokenValueString(HoprBalance::new_base(1).to_string()),
            );
            tokio::time::sleep(INTERVAL).await;
        }
        handle.abort();

        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 1);
        assert_eq!(connector.faults().peak_in_flight(ChainOp::SetSafeAllowance), 1);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn cancellation_releases_confirmation_before_restart() -> anyhow::Result<()> {
        let (connector, safe, _) = setup(HoprBalance::new_base(5)).await?;
        connector
            .faults()
            .set_confirmation(ChainOp::SetSafeAllowance, Fault::Hang);
        let (handle, _) = start(&connector)?;
        eventually(|| async { connector.faults().peak_in_flight(ChainOp::SetSafeAllowance) == 1 }).await?;
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());

        connector.client().update_safe_allowance(
            &safe.into(),
            blokli_client::api::types::TokenValueString(HoprBalance::new_base(5).to_string()),
        );
        let (restarted, _) = start(&connector)?;
        eventually(|| async { connector.faults().calls(ChainOp::SetSafeAllowance) == 2 }).await?;
        eventually(|| async { allowance(&connector, safe).await.ok() == Some(HoprBalance::new_base(100)) }).await?;
        restarted.abort();
        assert!(restarted.await.unwrap_err().is_cancelled());
        assert_eq!(
            connector.faults().peak_in_flight(ChainOp::SetSafeAllowance),
            1,
            "the cancelled confirmation must release its local in-flight guard",
        );
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_retry_failed_approval_on_next_tick() -> anyhow::Result<()> {
        let (connector, safe, _) = setup(HoprBalance::new_base(5)).await?;
        connector.faults().set(ChainOp::SetSafeAllowance, Fault::Fail);
        let (handle, state) = start(&connector)?;

        eventually(|| async { connector.faults().calls(ChainOp::SetSafeAllowance) >= 1 }).await?;
        eventually(|| async { state.load(Ordering::Relaxed) == StrategyState::Degraded }).await?;
        assert_eq!(allowance(&connector, safe).await?, HoprBalance::new_base(5));

        connector.faults().clear(ChainOp::SetSafeAllowance);
        eventually(|| async { allowance(&connector, safe).await.ok() == Some(HoprBalance::new_base(100)) }).await?;
        eventually(|| async { state.load(Ordering::Relaxed) == StrategyState::Running }).await?;
        handle.abort();

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_degrade_on_safe_lookup_failure_and_recover() -> anyhow::Result<()> {
        let (connector, expected_safe, _) = setup(HoprBalance::new_base(50)).await?;
        connector.faults().set(ChainOp::SafeInfo, Fault::Fail);
        let strategy = AutoApprovalStrategyInner::new(config(), INTERVAL, Arc::new(ChainNode(connector.clone())));
        let mut safe = None;
        let mut pending = PendingApproval::terminated();
        strategy.on_trigger(&mut safe, &mut pending, "startup").await;
        assert_eq!(strategy.state(), StrategyState::Degraded);
        assert_eq!(safe, None);

        connector.faults().clear(ChainOp::SafeInfo);
        strategy.on_trigger(&mut safe, &mut pending, "tick").await;
        assert_eq!(safe, Some(expected_safe));
        assert_eq!(strategy.state(), StrategyState::Running);
        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 0);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_degrade_while_the_node_has_no_safe() -> anyhow::Result<()> {
        let client = BlokliTestStateBuilder::default()
            .with_generated_accounts(&[&*BOB], false, XDaiBalance::new_base(1), HoprBalance::new_base(1))
            .build_dynamic_client(MODULE.into());
        let connector = Arc::new(create_test_blokli_connector(&BOB_KP, client, MODULE.into()).await?);
        let strategy = AutoApprovalStrategyInner::new(config(), INTERVAL, Arc::new(ChainNode(connector.clone())));
        let (mut safe, mut pending) = (None, PendingApproval::terminated());

        strategy.on_trigger(&mut safe, &mut pending, "startup").await;
        assert_eq!(strategy.state(), StrategyState::Degraded);
        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 0);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_keep_checking_periodically_without_allowance_events() -> anyhow::Result<()> {
        let (connector, safe, _) = setup(HoprBalance::new_base(50)).await?;
        connector.faults().withhold_event(EventKind::SafeAllowanceChanged);
        let (handle, _) = start(&connector)?;
        tokio::time::sleep(INTERVAL).await;

        // Without events, the drop below the threshold is found by the periodic check.
        connector.client().update_safe_allowance(
            &safe.into(),
            blokli_client::api::types::TokenValueString(HoprBalance::new_base(3).to_string()),
        );
        eventually(|| async { allowance(&connector, safe).await.ok() == Some(HoprBalance::new_base(100)) }).await?;
        handle.abort();

        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 1);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_ignore_allowance_updates_above_threshold_and_of_other_safes() -> anyhow::Result<()> {
        let (connector, safe, _) = setup(HoprBalance::new_base(50)).await?;
        let mut strategy = AutoApprovalStrategy::new(config(), Duration::from_secs(3600))
            .build(Arc::new(ChainNode(connector.clone())))?;
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });
        tokio::time::sleep(INTERVAL).await;

        connector.client().update_safe_allowance(
            &[9u8; Address::SIZE],
            blokli_client::api::types::TokenValueString(HoprBalance::zero().to_string()),
        );
        connector.client().update_safe_allowance(
            &safe.into(),
            blokli_client::api::types::TokenValueString(HoprBalance::new_base(20).to_string()),
        );
        tokio::time::sleep(INTERVAL * 2).await;
        handle.abort();

        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 0);
        Ok(())
    }

    #[test]
    fn default_limits_are_750_face_values_and_a_tenth_of_that() -> anyhow::Result<()> {
        // piz-palu-prod in December 2026: 0.00000216 wxHOPR / 8.64e-7 = 2.5 wxHOPR per hop.
        let limits = Limits::from_face_value("2.5 wxHOPR".parse()?, None)?;
        assert_eq!(limits.amount, "1875 wxHOPR".parse()?);
        assert_eq!(limits.threshold, "187.5 wxHOPR".parse()?);
        // 50 channels is the floor; more channels raise the allowance.
        assert_eq!(Limits::from_face_value("2.5 wxHOPR".parse()?, Some(8))?, limits);
        assert_eq!(
            Limits::from_face_value("2.5 wxHOPR".parse()?, Some(100))?.amount,
            "3750 wxHOPR".parse()?
        );
        Ok(())
    }

    #[test]
    fn default_limits_reject_overflow_and_handle_degenerate_economics() -> anyhow::Result<()> {
        // A huge channel count is multiplied in U256, so it does not wrap.
        let face_value: HoprBalance = "2.5 wxHOPR".parse()?;
        assert_eq!(
            Limits::from_face_value(face_value, Some(usize::MAX))?.amount.amount(),
            face_value.amount() * U256::from(15) * U256::from(usize::MAX as u64)
        );
        // An allowance beyond U256 is an error, not a saturated maximum approval.
        assert!(Limits::from_face_value(HoprBalance::from(U256::MAX), None).is_err());

        // No ticket ever wins: there is no face value to size the allowance by.
        for win_prob in [0.0, f64::NAN] {
            assert!(Limits::from_economics("1 wxHOPR".parse()?, win_prob, None).is_err());
        }
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_compute_the_default_allowance_from_the_ticket_face_value() -> anyhow::Result<()> {
        let (connector, safe, _) = setup_on(HoprBalance::zero(), |chain| {
            chain
                .with_ticket_price("0.01 wxHOPR".parse().expect("valid balance"))
                .with_minimum_win_prob(WinningProbability::try_from_f64(0.5).expect("valid probability"))
        })
        .await?;
        // 0.01 / 0.5 = 0.02 wxHOPR face value × 3 hops × 60 channels × 5 tickets.
        let expected: HoprBalance = "18 wxHOPR".parse()?;
        // The ticket price is unavailable at first; a later tick recovers.
        connector.faults().set(ChainOp::TicketPrice, Fault::Fail);

        let cfg = AutoApprovalStrategyConfig {
            target_open_channels: Some(60),
            ..Default::default()
        };
        let mut strategy = AutoApprovalStrategy::new(cfg, INTERVAL).build(Arc::new(ChainNode(connector.clone())))?;
        let state = strategy.state_handle();
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });
        eventually(|| async { state.load(Ordering::Relaxed) == StrategyState::Degraded }).await?;
        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 0);

        connector.faults().clear(ChainOp::TicketPrice);
        eventually(|| async { allowance(&connector, safe).await.ok() == Some(expected) }).await?;
        handle.abort();
        Ok(())
    }

    /// Runs the default strategy for a few ticks on a chain with the given economics.
    async fn run_default_on(
        chain: impl FnOnce(BlokliTestStateBuilder) -> BlokliTestStateBuilder,
    ) -> anyhow::Result<(Connector, StrategyState)> {
        let (connector, ..) = setup_on(HoprBalance::zero(), chain).await?;
        let mut strategy = AutoApprovalStrategy::new(AutoApprovalStrategyConfig::default(), INTERVAL)
            .build(Arc::new(ChainNode(connector.clone())))?;
        let state = strategy.state_handle();
        let handle = tokio::spawn(async move {
            let _ = strategy.run().await;
        });
        tokio::time::sleep(INTERVAL * 3).await;
        handle.abort();
        Ok((connector, state.load(Ordering::Relaxed)))
    }

    #[test_log::test(tokio::test)]
    async fn should_not_approve_when_tickets_are_free() -> anyhow::Result<()> {
        let (connector, state) = run_default_on(|chain| chain.with_ticket_price(HoprBalance::zero())).await?;
        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 0);
        assert_eq!(state, StrategyState::Running);
        // The winning probability is not needed then, so failing to read it is harmless.
        assert_eq!(connector.faults().calls(ChainOp::WinProb), 0);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn should_degrade_when_no_ticket_can_win() -> anyhow::Result<()> {
        let (connector, state) = run_default_on(|chain| chain.with_minimum_win_prob(WinningProbability::NEVER)).await?;
        assert_eq!(connector.faults().calls(ChainOp::SetSafeAllowance), 0);
        assert_eq!(state, StrategyState::Degraded);
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn build_should_reject_invalid_configuration() -> anyhow::Result<()> {
        let (connector, ..) = setup(HoprBalance::new_base(50)).await?;
        let node = Arc::new(ChainNode(connector));

        for (threshold, amount) in [
            (Some(0), Some(100)),
            (Some(10), Some(0)),
            (Some(10), Some(9)),
            (Some(10), Some(10)),
            (Some(10), None),
            (None, Some(100)),
        ] {
            let cfg = AutoApprovalStrategyConfig {
                min_allowance_threshold: threshold.map(HoprBalance::new_base),
                allowance_amount: amount.map(HoprBalance::new_base),
                target_open_channels: None,
            };
            assert!(
                matches!(
                    AutoApprovalStrategy::new(cfg, INTERVAL).build(node.clone()),
                    Err(StrategyError::InvalidConfiguration(_))
                ),
                "threshold {threshold:?} and amount {amount:?} must be rejected"
            );
        }

        let fixed_and_target = AutoApprovalStrategyConfig {
            target_open_channels: Some(8),
            ..config()
        };
        assert!(matches!(
            AutoApprovalStrategy::new(fixed_and_target, INTERVAL).build(node.clone()),
            Err(StrategyError::InvalidConfiguration(_))
        ));

        assert!(matches!(
            AutoApprovalStrategy::new(config(), Duration::ZERO).build(node.clone()),
            Err(StrategyError::InvalidConfiguration(_))
        ));

        let strategy = AutoApprovalStrategy::new(AutoApprovalStrategyConfig::default(), INTERVAL).build(node)?;
        assert_eq!(strategy.to_string(), "auto_approval");
        Ok(())
    }
}
