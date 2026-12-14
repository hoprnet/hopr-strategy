//! ## Auto Funding Strategy
//!
//! Legacy strategy, superseded by `ChannelLifecycleStrategy` (feature
//! `strategy-channel-lifecycle`), which manages opening, funding, closing and
//! finalization together. Retained for existing consumers and configurations;
//! new integrations should use the channel lifecycle strategy.
//!
//! Watches for balance-decrease events and periodically scans outgoing channels
//! to re-stake any that have dropped below `min_stake_threshold` HOPR.
//!
//! ### In-flight tracking
//! Prevents duplicate funding when multiple balance-decrease events arrive in
//! quick succession. See [`AutoFundingStrategy`] for details.
//!
//! ### Metrics
//! - `hopr_strategy_auto_funding_funding_count` — incremented on successful enqueue
//! - `hopr_strategy_auto_funding_failure_count` — incremented on enqueue/confirm failure
use std::{
    fmt::{Debug, Display, Formatter},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use dashmap::{DashMap, DashSet};
use futures::StreamExt;
use hopr_api::{
    chain::{
        ChainReadChannelOperations, ChainReadSafeOperations, ChainValues, ChainWriteChannelOperations, ChannelSelector,
        SafeSelector,
    },
    node::{ActionableEventDiscriminant, ActionableEventSource, HasChainApi},
    types::{
        internal::prelude::{ChannelDirection, ChannelEntry, ChannelId, ChannelStatus, ChannelStatusDiscriminants},
        primitive::prelude::{HoprBalance, WxHOPR},
    },
};
use serde::{Deserialize, Serialize};
use serde_with::{DisplayFromStr, serde_as};
use tracing::{Instrument, debug, info, trace, warn};
use validator::Validate;

use crate::{chain_aware::ChainAware, errors::StrategyError, strategy::Strategy as StrategyTrait};

#[cfg(all(feature = "telemetry", not(test)))]
lazy_static::lazy_static! {
    static ref METRIC_COUNT_AUTO_FUNDINGS: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new("hopr_strategy_auto_funding_funding_count", "Count of initiated automatic fundings").unwrap();
    static ref METRIC_COUNT_AUTO_FUNDING_FAILURES: hopr_api::types::telemetry::SimpleCounter =
        hopr_api::types::telemetry::SimpleCounter::new("hopr_strategy_auto_funding_failure_count", "Count of failed automatic funding attempts").unwrap();
}

/// Configuration for `AutoFundingStrategy`.
///
/// Every field is optional; unknown keys are rejected.
///
/// ```
/// # use hopr_strategy::auto_funding::AutoFundingStrategyConfig as C;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// assert_eq!(serde_json::from_str::<C>("{}")?, C::default());
/// let cfg: C = serde_json::from_str(r#"{"funding_amount":"20 wxHOPR"}"#)?;
/// assert_eq!(cfg.min_stake_threshold, C::default().min_stake_threshold);
/// assert!(serde_json::from_str::<C>(r#"{"funding_amont":"20 wxHOPR"}"#).is_err());
/// # Ok(())
/// # }
/// ```
#[serde_as]
#[derive(Debug, Clone, Copy, PartialEq, Eq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AutoFundingStrategyConfig {
    /// Minimum stake that a channel's balance must not go below.
    ///
    /// Default is 1 wxHOPR.
    #[serde_as(as = "DisplayFromStr")]
    #[default(HoprBalance::new_base(1))]
    pub min_stake_threshold: HoprBalance,

    /// Funding amount. Must be greater than zero.
    ///
    /// Default is 10 wxHOPR.
    #[serde_as(as = "DisplayFromStr")]
    #[default(HoprBalance::new_base(10))]
    #[validate(custom(function = "crate::validation::validate_positive_balance"))]
    pub funding_amount: HoprBalance,
}

/// Builder for [`AutoFundingStrategy`].
///
/// Call [`new`](AutoFundingStrategy::new) with the strategy configuration,
/// then [`build`](AutoFundingStrategy::build) to wire in a node and obtain a
/// runnable `Box<dyn Strategy + Send>`.
pub struct AutoFundingStrategy {
    cfg: AutoFundingStrategyConfig,
    interval: Duration,
}

impl AutoFundingStrategy {
    /// Create a new builder with the given configuration.
    #[deprecated(
        since = "5.5.1",
        note = "Use ChannelLifecycleStrategy (feature `strategy-channel-lifecycle`) instead."
    )]
    pub fn new(cfg: AutoFundingStrategyConfig, interval: Duration) -> Self {
        if cfg.funding_amount.le(&cfg.min_stake_threshold) {
            warn!(
                funding_amount = %cfg.funding_amount,
                min_stake_threshold = %cfg.min_stake_threshold,
                "funding_amount is not greater than min_stake_threshold; \
                 successful funding may re-trigger the threshold check"
            );
        }
        Self { cfg, interval }
    }

    /// Wire in a node and return a running-ready strategy.
    ///
    /// The generic `N` is erased at construction time; the returned
    /// `Box<dyn Strategy + Send>` can be held and spawned without knowledge
    /// of the concrete node type.
    ///
    /// # Errors
    ///
    /// [`StrategyError::InvalidConfiguration`] if `funding_amount` is zero — the
    /// only constraint this config declares. Never panics.
    ///
    /// ```text
    /// let strategy = AutoFundingStrategy::new(cfg, interval).build(node)?;
    /// ```
    ///
    /// `text` because `N`'s bounds need a live node, constructible only under the
    /// `testing` feature; see `tests::build_should_reject_zero_funding_amount`.
    pub fn build<N>(self, node: Arc<N>) -> crate::errors::Result<Box<dyn StrategyTrait + Send>>
    where
        N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
        N::ChainApi: ChainReadChannelOperations
            + ChainReadSafeOperations
            + ChainValues
            + ChainWriteChannelOperations
            + Clone
            + Send
            + Sync
            + 'static,
    {
        StrategyError::validate_config(&self.cfg)?;

        Ok(Box::new(ChainAware::new(
            AutoFundingStrategyInner {
                cfg: self.cfg,
                interval: self.interval,
                node: node.clone(),
                in_flight: Arc::new(DashSet::new()),
                dispatch_balance: Arc::new(DashMap::new()),
            },
            node,
        )))
    }
}

/// What one auto-funding tick found and did, logged as one line per tick (#7918).
///
/// Every channel counted in `below_threshold` is counted in exactly one of the four outcomes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TickSummary {
    /// Open outgoing channels looked at.
    scanned: usize,
    /// Of those, the ones with a stake at or below the threshold.
    below_threshold: usize,
    /// Funding transactions started in this tick.
    funding_started: usize,
    /// Below the threshold, but an earlier funding transaction is still in flight.
    in_flight: usize,
    /// Below the threshold, but the Safe cannot cover another funding.
    unaffordable: usize,
    /// Funding could not be started.
    failed: usize,
}

impl TickSummary {
    /// Whether the tick did something or was stopped from doing something. A quiet tick is only
    /// logged at debug.
    fn is_notable(&self) -> bool {
        self.funding_started > 0 || self.unaffordable > 0 || self.failed > 0
    }

    fn log(&self, safe_balance: HoprBalance, funding_amount: HoprBalance, threshold: HoprBalance) {
        if self.is_notable() {
            info!(
                scanned = self.scanned,
                below_threshold = self.below_threshold,
                funding_started = self.funding_started,
                in_flight = self.in_flight,
                unaffordable = self.unaffordable,
                failed = self.failed,
                %safe_balance,
                %funding_amount,
                %threshold,
                "auto-funding tick"
            );
        } else {
            debug!(
                scanned = self.scanned,
                below_threshold = self.below_threshold,
                in_flight = self.in_flight,
                %safe_balance,
                "auto-funding tick"
            );
        }
    }
}

/// Private generic runner — constructed by [`AutoFundingStrategy::build`].
struct AutoFundingStrategyInner<N: HasChainApi> {
    node: Arc<N>,
    cfg: AutoFundingStrategyConfig,
    interval: Duration,
    /// Channels with in-flight funding transactions.
    in_flight: Arc<DashSet<ChannelId>>,
    /// The balance observed at the moment a fund was dispatched for each channel in `in_flight`.
    ///
    /// Lets a later `ChannelBalanceIncreased` event tell "this specific attempt landed" (the
    /// current balance has risen by at least `funding_amount` since dispatch) apart from "the
    /// configured threshold still isn't met", which a single top-up round may legitimately not
    /// clear — clearing on the latter alone would trap the channel in `in_flight` forever.
    dispatch_balance: Arc<DashMap<ChannelId, HoprBalance>>,
}

impl<N> AutoFundingStrategyInner<N>
where
    N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
    <N as HasChainApi>::ChainApi: ChainReadChannelOperations
        + ChainReadSafeOperations
        + ChainValues
        + ChainWriteChannelOperations
        + Clone
        + Send
        + Sync
        + 'static,
{
    /// Attempt to fund a channel if not already in-flight.
    ///
    /// Returns `Ok(true)` if a funding task was spawned, `Ok(false)` if skipped.
    /// This function is synchronous: the actual chain call is dispatched to a background task.
    fn try_fund_channel(&self, channel: &ChannelEntry) -> crate::errors::Result<bool> {
        let channel_id = *channel.get_id();

        if !self.in_flight.insert(channel_id) {
            // When called from `on_tick`, counted in the tick summary; one line per tick per
            // channel would repeat until it confirms.
            trace!(%channel, "skipping channel with in-flight funding");
            return Ok(false);
        }
        self.dispatch_balance.insert(channel_id, channel.balance);

        debug!(
            %channel,
            balance = %channel.balance,
            threshold = %self.cfg.min_stake_threshold,
            "stake on channel at or below threshold"
        );

        let chain = self.node.chain_api().clone();
        let funding_amount = self.cfg.funding_amount;
        let in_flight = Arc::clone(&self.in_flight);
        let dispatch_balance = Arc::clone(&self.dispatch_balance);
        let destination = channel.destination;

        let funding = async move {
            match chain.fund_channel(&channel_id, funding_amount).await {
                Ok(confirmation) => {
                    #[cfg(all(feature = "telemetry", not(test)))]
                    METRIC_COUNT_AUTO_FUNDINGS.increment();

                    info!(%channel_id, %destination, %funding_amount, "issued re-staking of channel");

                    if let Err(e) = confirmation.await {
                        warn!(%channel_id, error = %e, "funding transaction failed");
                        in_flight.remove(&channel_id);
                        dispatch_balance.remove(&channel_id);

                        #[cfg(all(feature = "telemetry", not(test)))]
                        METRIC_COUNT_AUTO_FUNDING_FAILURES.increment();
                    }
                    // On success: ChannelBalanceIncreased event clears the in-flight entry.
                }
                Err(e) => {
                    warn!(%channel_id, error = %e, "failed to enqueue funding transaction");
                    in_flight.remove(&channel_id);
                    dispatch_balance.remove(&channel_id);

                    #[cfg(all(feature = "telemetry", not(test)))]
                    METRIC_COUNT_AUTO_FUNDING_FAILURES.increment();
                }
            }
        };
        // The transaction outlives the tick, but its lines still belong to the tick that started it.
        hopr_utils::runtime::prelude::spawn(funding.instrument(tracing::Span::current()));

        Ok(true)
    }

    /// Funds `channel_id` if its *current* on-chain balance is still at or below the threshold.
    ///
    /// Called from a `ChannelBalanceDecreased` event, whose bundled channel snapshot may be
    /// stale: a pause (the chain not `Ready`) leaves this strategy's event stream undrained, so a
    /// later refill can queue behind the decrease and land first once the strategy resumes. Acting
    /// on the event's own balance would then fund a channel that no longer needs it.
    async fn fund_if_still_below_threshold(&self, channel_id: &ChannelId) -> crate::errors::Result<()> {
        // Re-read fresh each time it's called: a stale snapshot is exactly what this function
        // exists to avoid acting on, below and after the budget check's own await.
        let read_if_still_eligible = || -> crate::errors::Result<Option<ChannelEntry>> {
            let Some(current) = self
                .node
                .chain_api()
                .channel_by_id(channel_id)
                .map_err(|e| StrategyError::Other(e.into()))?
            else {
                return Ok(None);
            };
            Ok(
                (current.status == ChannelStatus::Open && current.balance.le(&self.cfg.min_stake_threshold))
                    .then_some(current),
            )
        };

        let Some(current) = read_if_still_eligible()? else {
            debug!(%channel_id, "event-driven funding skipped: channel moved on since the event was queued");
            return Ok(());
        };

        // Guard against over-commitment: skip if the safe cannot
        // cover even a single funding round.
        match self.safe_balance_budget().await {
            Ok(budget) if budget < self.cfg.funding_amount => {
                debug!(%current, %budget, "event-driven funding skipped: safe balance below funding amount");
            }
            Ok(_) => {
                // Re-read again, now that the budget check's own await has given a pause
                // another chance to land a buffered event ahead of this one: the balance this
                // dispatch actually acts on must be no older than the decision to dispatch it.
                let Some(current) = read_if_still_eligible()? else {
                    debug!(%channel_id, "event-driven funding skipped: channel moved on while awaiting the safe budget");
                    return Ok(());
                };
                if let Err(e) = self.try_fund_channel(&current) {
                    warn!(%current, %e, "failed to fund channel on balance decrease event");
                }
            }
            Err(e) => {
                warn!(%current, %e, "event-driven funding skipped: could not fetch safe balance");
            }
        }
        Ok(())
    }

    /// Clears the in-flight marker for `channel_id` once the funding attempt it was set for has
    /// actually completed: the channel no longer exists, or its *current* on-chain balance has
    /// risen by at least `funding_amount` since the fund was dispatched.
    ///
    /// Called from a `ChannelBalanceIncreased` event, whose bundled channel snapshot may be stale
    /// the same way a `ChannelBalanceDecreased` event's can: a pause lets events queue out of
    /// order, so an older buffered increase — reporting a bump that happened before this attempt
    /// was even dispatched — can arrive after a newer funding attempt has already started.
    /// Clearing on the event alone would drop that newer attempt's marker and let a later,
    /// still-queued decrease event start a duplicate fund.
    ///
    /// Checking "is the channel still below the configured threshold" instead, as the decrease
    /// side does, is not equivalent here: a single top-up round can legitimately leave the balance
    /// still below threshold (more top-ups are needed), and that check would then never clear a
    /// completed attempt's marker, trapping the channel in `in_flight` forever.
    fn clear_in_flight_if_no_longer_needed(&self, channel_id: &ChannelId) {
        let Some(dispatch_balance) = self.dispatch_balance.get(channel_id).map(|entry| *entry.value()) else {
            // Nothing recorded as in flight for this channel: no attempt for this event to confirm.
            return;
        };
        let completed = self
            .node
            .chain_api()
            .channel_by_id(channel_id)
            .ok()
            .flatten()
            .is_none_or(|c| c.balance.ge(&(dispatch_balance + self.cfg.funding_amount)));
        if !completed {
            debug!(%channel_id, "balance-increase event is stale: this funding attempt has not landed yet");
            return;
        }
        self.dispatch_balance.remove(channel_id);
        if self.in_flight.remove(channel_id).is_some() {
            debug!(%channel_id, "cleared in-flight funding state after balance increase");
        }
    }

    /// Returns the available safe budget, or zero if the safe is not registered.
    ///
    /// The budget is the lesser of the safe's wxHOPR balance and its wxHOPR
    /// allowance to the HoprChannels contract — a fund tx that clears a
    /// balance-only check but exceeds the allowance still reverts on-chain.
    async fn safe_balance_budget(&self) -> crate::errors::Result<HoprBalance> {
        let me = *self.node.chain_api().me();
        let chain = self.node.chain_api().clone();

        let safe = chain
            .safe_info(SafeSelector::NodeAddress(me))
            .await
            .map_err(|e| StrategyError::Other(e.into()))?;

        let Some(safe) = safe else {
            warn!(%me, "auto-funding on_tick skipped: safe is not registered. Should never happen.");
            return Ok(HoprBalance::zero());
        };

        let balance = chain
            .balance(safe.address)
            .await
            .map_err(|e| StrategyError::Other(e.into()))?;
        let allowance = chain
            .safe_allowance::<WxHOPR, _>(safe.address)
            .await
            .map_err(|e| StrategyError::Other(e.into()))?;

        // Only warn once the allowance actually falls short of what a funding pass
        // wants to spend; an allowance that merely trails ticket-redemption income
        // (balance) but still covers `funding_amount` is not yet a problem.
        if allowance < balance && allowance < self.cfg.funding_amount {
            warn!(
                %allowance, %balance, funding_amount = %self.cfg.funding_amount, safe = %safe.address,
                "auto-funding: safe wxHOPR allowance to HoprChannels is too small to fund a channel; \
                 increase the Safe's allowance to resume funding"
            );
        }

        Ok(balance.min(allowance))
    }

    /// Periodic scan: fund any outgoing open channels below the threshold.
    ///
    /// Logs one summary line for the tick and returns it. The channels are scanned even when the Safe
    /// cannot afford a funding, so the summary says how many channels are waiting for it.
    #[tracing::instrument(name = "auto_funding::tick", level = "debug", skip_all)]
    async fn on_tick(&self) -> crate::errors::Result<TickSummary> {
        let safe_balance = self.safe_balance_budget().await?;
        let mut safe_balance_budget = safe_balance;
        let mut summary = TickSummary::default();

        let me = *self.node.chain_api().me();
        let mut channels = self
            .node
            .chain_api()
            .stream_channels(
                ChannelSelector::default()
                    .with_source(me)
                    .with_allowed_states(&[ChannelStatusDiscriminants::Open]),
            )
            .map_err(|e| StrategyError::Other(e.into()))?;

        while let Some(channel) = channels.next().await {
            summary.scanned += 1;
            if channel.balance.le(&self.cfg.min_stake_threshold) {
                summary.below_threshold += 1;
                if self.in_flight.contains(channel.get_id()) {
                    trace!(%channel, "skipping channel with in-flight funding");
                    summary.in_flight += 1;
                    continue;
                }
                if safe_balance_budget < self.cfg.funding_amount {
                    summary.unaffordable += 1;
                    continue;
                }

                match self.try_fund_channel(&channel) {
                    Ok(true) => {
                        safe_balance_budget -= self.cfg.funding_amount;
                        summary.funding_started += 1;
                    }
                    // Only when it went in flight between the check above and now.
                    Ok(false) => summary.in_flight += 1,
                    Err(e) => {
                        warn!(%channel, error = %e, "on_tick: failed to fund channel");
                        summary.failed += 1;
                    }
                }
            } else {
                // Channel above threshold; clear any stale in-flight entry.
                self.in_flight.remove(channel.get_id());
            }
        }

        summary.log(safe_balance, self.cfg.funding_amount, self.cfg.min_stake_threshold);
        Ok(summary)
    }
}

impl<N: HasChainApi> Debug for AutoFundingStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "AutoFundingStrategy({:?})", self.cfg)
    }
}

impl<N: HasChainApi> Display for AutoFundingStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "auto_funding")
    }
}

#[async_trait]
impl<N> StrategyTrait for AutoFundingStrategyInner<N>
where
    N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
    <N as HasChainApi>::ChainApi: ChainReadChannelOperations
        + ChainReadSafeOperations
        + ChainValues
        + ChainWriteChannelOperations
        + Clone
        + Send
        + Sync
        + 'static,
{
    async fn run(&mut self) -> crate::errors::Result<()> {
        use hopr_api::{chain::ChainEvent, node::ActionableEvent};

        enum Event {
            Tick,
            Actionable(Box<ActionableEvent>),
        }

        // Run the first scan immediately at startup without waiting for the initial interval.
        if let Err(e) = self.on_tick().await {
            tracing::error!(%e, "auto-funding tick failed");
        }

        let tick_stream = futures_time::stream::interval(self.interval.into()).map(|_| Event::Tick);
        let event_stream = self
            .node
            .subscribe_to_actionable_events(Some(&[ActionableEventDiscriminant::Chain]))
            .map_err(|e| StrategyError::Other(anyhow::anyhow!(e)))?
            .map(|e| Event::Actionable(Box::new(e)));

        let mut combined = futures_concurrency::stream::Merge::merge((tick_stream, event_stream));
        let me = *self.node.chain_api().me();

        while let Some(event) = combined.next().await {
            match event {
                Event::Tick => {
                    if let Err(e) = self.on_tick().await {
                        tracing::error!(%e, "auto-funding tick failed");
                    }
                }
                Event::Actionable(ev) => match *ev {
                    ActionableEvent::Chain(ChainEvent::ChannelBalanceDecreased(ch, _))
                        if ch.direction(&me) == Some(ChannelDirection::Outgoing) =>
                    {
                        if let Err(e) = self.fund_if_still_below_threshold(ch.get_id()).await {
                            warn!(%e, "failed to handle balance-decrease event");
                        }
                    }
                    ActionableEvent::Chain(ChainEvent::ChannelBalanceIncreased(ch, _)) => {
                        self.clear_in_flight_if_no_longer_needed(ch.get_id());
                    }
                    _ => {}
                },
            }
        }

        Ok(())
    }
}

/// Test-only helpers for driving `AutoFundingStrategyInner` from unit tests
/// without going through the event stream.
#[cfg(test)]
impl<N> AutoFundingStrategyInner<N>
where
    N: HasChainApi + ActionableEventSource + Send + Sync + 'static,
    <N as HasChainApi>::ChainApi: ChainReadChannelOperations
        + ChainReadSafeOperations
        + ChainValues
        + ChainWriteChannelOperations
        + Clone
        + Send
        + Sync
        + 'static,
{
    /// Handle a balance change event on an outgoing channel.
    async fn on_own_channel_changed_balance(
        &self,
        channel: &ChannelEntry,
        direction: ChannelDirection,
        old: HoprBalance,
        new: HoprBalance,
    ) -> crate::errors::Result<()> {
        if direction != ChannelDirection::Outgoing {
            return Ok(());
        }

        // If balance increased, clear in-flight state for this channel
        if new > old && self.in_flight.remove(channel.get_id()).is_some() {
            debug!(%channel, "cleared in-flight funding state after balance increase");
        }

        if new.le(&self.cfg.min_stake_threshold) && channel.status == ChannelStatus::Open {
            self.try_fund_channel(channel)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use anyhow::Context;
    use futures::StreamExt;
    use futures_time::future::FutureExt;
    use hex_literal::hex;
    use hopr_api::{
        chain::{
            AccountSelector, ChainEvent, ChainEvents, ChainReadAccountOperations, ChainWriteAccountOperations,
            HoprChainApi,
        },
        types::{
            crypto::{keypairs::Keypair, prelude::ChainKeypair},
            internal::prelude::{ChannelDirection, ChannelEntry, ChannelStatus},
            primitive::prelude::{Address, BytesRepresentable, HoprBalance, XDaiBalance},
        },
    };

    use super::*;
    use crate::testing::{BlokliTestStateBuilder, ChainNode, create_test_blokli_connector};

    lazy_static::lazy_static! {
        static ref BOB_KP: ChainKeypair = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))
        .expect("lazy static keypair should be valid");

        static ref ALICE: Address = hex!("18f8ae833c85c51fbeba29cef9fbfb53b3bad950").into();
        static ref BOB: Address = BOB_KP.public().to_address();
        static ref CHRIS: Address = hex!("b6021e0860dd9d96c9ff0a73e2e5ba3a466ba234").into();
        static ref DAVE: Address = hex!("68499f50ff68d523385dc60686069935d17d762a").into();
    }

    async fn register_test_safe<C>(chain_connector: &C, node_address: Address) -> anyhow::Result<()>
    where
        C: HoprChainApi + ChainReadAccountOperations + ChainWriteAccountOperations,
    {
        let account = chain_connector
            .stream_accounts(AccountSelector::default().with_chain_key(node_address))?
            .next()
            .await
            .context("missing test account for node")?;
        let safe_address = account.safe_address.context("missing test safe address for node")?;

        chain_connector.register_safe(&safe_address).await?.await?;

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_auto_funding_strategy() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*ALICE, *BOB)
            .amount(10_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let c2 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(5_u32)
            .ticket_index(0_u32.into())
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let c3 = ChannelEntry::builder()
            .between(*CHRIS, *DAVE)
            .amount(5)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                chrono::DateTime::<chrono::Utc>::from_str("2025-11-10T00:00:00+00:00")?.into(),
            ))
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1, c2, c3])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let snapshot = blokli_sim.snapshot();

        let chain_connector =
            Arc::new(create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        let events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        afs.on_own_channel_changed_balance(&c1, ChannelDirection::Outgoing, HoprBalance::zero(), c1.balance)
            .await?;

        afs.on_own_channel_changed_balance(&c2, ChannelDirection::Outgoing, HoprBalance::zero(), c2.balance)
            .await?;

        afs.on_own_channel_changed_balance(&c3, ChannelDirection::Outgoing, HoprBalance::zero(), c3.balance)
            .await?;

        events
            .filter(|event| futures::future::ready(matches!(event, ChainEvent::ChannelBalanceIncreased(c, amount) if c.get_id() == c2.get_id() && amount == &fund_amount)))
            .next()
            .timeout(futures_time::time::Duration::from_secs(2))
            .await?;

        insta::assert_yaml_snapshot!(*snapshot.refresh());

        Ok(())
    }

    #[test]
    fn test_config_validation_rejects_zero_funding_amount() {
        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: HoprBalance::new_base(1),
            funding_amount: HoprBalance::zero(),
        };
        assert!(
            cfg.validate().is_err(),
            "config with zero funding_amount should fail validation"
        );
    }

    #[test]
    fn test_config_validation_accepts_valid_config() {
        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: HoprBalance::new_base(1),
            funding_amount: HoprBalance::new_base(10),
        };
        assert!(
            cfg.validate().is_ok(),
            "config with valid funding_amount should pass validation"
        );
    }

    #[test]
    fn test_default_config_passes_validation() {
        let cfg = AutoFundingStrategyConfig::default();
        assert!(cfg.validate().is_ok(), "default config should pass validation");
    }

    #[test]
    fn empty_config_deserializes_to_default() -> anyhow::Result<()> {
        let cfg: AutoFundingStrategyConfig = serde_json::from_str("{}")?;
        assert_eq!(cfg, AutoFundingStrategyConfig::default());
        Ok(())
    }

    #[test]
    fn partial_config_defaults_the_rest() -> anyhow::Result<()> {
        let cfg: AutoFundingStrategyConfig = serde_json::from_str(r#"{"funding_amount":"20 wxHOPR"}"#)?;
        assert_eq!(cfg.funding_amount, HoprBalance::new_base(20));
        assert_eq!(
            cfg.min_stake_threshold,
            AutoFundingStrategyConfig::default().min_stake_threshold
        );
        Ok(())
    }

    #[test]
    fn unknown_field_is_rejected() {
        assert!(serde_json::from_str::<AutoFundingStrategyConfig>(r#"{"funding_amont":"20 wxHOPR"}"#).is_err());
    }

    #[test_log::test(tokio::test)]
    async fn test_on_tick_funds_underfunded_channels() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let c2 = ChannelEntry::builder()
            .between(*BOB, *DAVE)
            .amount(10)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1, c2])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        let summary = afs.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                scanned: 2,
                below_threshold: 1,
                funding_started: 1,
                ..Default::default()
            }
        );

        events
            .filter(|event| {
                futures::future::ready(
                    matches!(event, ChainEvent::ChannelBalanceIncreased(c, amount) if c.get_id() == c1.get_id() && amount == &fund_amount),
                )
            })
            .next()
            .timeout(futures_time::time::Duration::from_secs(2))
            .await?;

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_on_tick_skips_when_safe_balance_below_funding_amount() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::from(1_u32),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        let summary = afs.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                scanned: 1,
                below_threshold: 1,
                unaffordable: 1,
                ..Default::default()
            },
            "the channel waiting for the Safe must show in the summary"
        );

        let no_funding_event = events
            .filter(|event| {
                futures::future::ready(
                    matches!(event, ChainEvent::ChannelBalanceIncreased(c, amount) if c.get_id() == c1.get_id() && amount == &fund_amount),
                )
            })
            .next()
            .timeout(futures_time::time::Duration::from_secs(1))
            .await;

        assert!(
            no_funding_event.is_err(),
            "on_tick should skip funding when safe balance is below funding_amount"
        );

        Ok(())
    }

    /// Regression for hoprnet#8475: a safe can hold plenty of wxHOPR balance yet have
    /// too small an allowance granted to the HoprChannels contract. A balance-only
    /// affordability check would pass and dispatch a fund tx that then reverts
    /// on-chain, spamming "failed to enqueue"/"funding transaction failed" warnings
    /// every tick. The budget must be capped at the allowance so `on_tick` skips,
    /// exactly as it already does for an insufficient balance.
    #[test_log::test(tokio::test)]
    async fn test_on_tick_skips_when_safe_allowance_below_funding_amount() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3)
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
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                // Balance alone is ample for the 5 wxHOPR funding_amount...
                HoprBalance::new_base(1000),
            )
            // ...but the allowance to HoprChannels is below it.
            .with_safe_allowances([(bob_safe_address, HoprBalance::from(1_u32))])
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;

        // Guards against the derivation above drifting from a future hopr-utilities
        // release: if it ever stops matching, the allowance override silently lands
        // on the wrong address and this test would otherwise pass for the wrong reason.
        let registered_safe = chain_connector
            .safe_info(SafeSelector::NodeAddress(*BOB))
            .await?
            .context("BOB's safe must be registered")?;
        assert_eq!(
            registered_safe.address, bob_safe_address,
            "derived safe address must match the one `with_generated_accounts` actually assigned to BOB"
        );

        let chain_connector = Arc::new(chain_connector);
        let events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        // Pins down the actual fix directly: without it, this budget would be the
        // 1000 wxHOPR balance, not the 1 wxHOPR allowance — and `on_tick` below
        // would still show "no funding event" either way, because the dispatched
        // tx reverts on-chain rather than succeeding, which is the exact spam this
        // regression is about.
        assert_eq!(
            afs.safe_balance_budget().await?,
            HoprBalance::from(1_u32),
            "budget must be capped at the allowance, not the much larger balance"
        );

        afs.on_tick().await?;

        assert!(
            afs.in_flight.is_empty(),
            "on_tick must not even attempt a doomed funding tx when the allowance is too small"
        );

        let no_funding_event = events
            .filter(|event| {
                futures::future::ready(
                    matches!(event, ChainEvent::ChannelBalanceIncreased(c, amount) if c.get_id() == c1.get_id() && amount == &fund_amount),
                )
            })
            .next()
            .timeout(futures_time::time::Duration::from_secs(1))
            .await;

        assert!(
            no_funding_event.is_err(),
            "on_tick should skip funding when safe allowance is below funding_amount"
        );

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_on_tick_funds_only_channels_affordable_by_safe_balance() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;
        let c2 = ChannelEntry::builder()
            .between(*BOB, *DAVE)
            .amount(2)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;
        let c3 = ChannelEntry::builder()
            .between(*BOB, *ALICE)
            .amount(1)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;
        let tracked_channels = [*c1.get_id(), *c2.get_id(), *c3.get_id()];

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::from(11_u32),
            )
            .with_channels([c1, c2, c3])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        let summary = afs.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                scanned: 3,
                below_threshold: 3,
                funding_started: 2,
                unaffordable: 1,
                ..Default::default()
            }
        );

        let mut funding_events = events.filter(|event| {
            futures::future::ready(matches!(
                event,
                ChainEvent::ChannelBalanceIncreased(c, amount)
                    if tracked_channels.contains(c.get_id()) && amount == &fund_amount
            ))
        });

        let first_two = funding_events
            .by_ref()
            .take(2)
            .collect::<Vec<_>>()
            .timeout(futures_time::time::Duration::from_secs(2))
            .await?;
        assert_eq!(first_two.len(), 2, "on_tick should fund exactly two channels");

        let third = funding_events
            .next()
            .timeout(futures_time::time::Duration::from_secs(1))
            .await;
        assert!(third.is_err(), "on_tick should not fund a third channel");

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_in_flight_prevents_duplicate_funding() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let _events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        afs.on_own_channel_changed_balance(&c1, ChannelDirection::Outgoing, HoprBalance::from(10_u32), c1.balance)
            .await?;

        assert!(
            afs.in_flight.contains(c1.get_id()),
            "channel should be in-flight after funding"
        );

        afs.on_own_channel_changed_balance(&c1, ChannelDirection::Outgoing, HoprBalance::from(10_u32), c1.balance)
            .await?;

        assert_eq!(
            afs.in_flight.len(),
            1,
            "in-flight set should still have exactly one entry"
        );
        assert!(afs.in_flight.contains(c1.get_id()), "channel should still be in-flight");

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_balance_increase_clears_in_flight() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let _events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        afs.on_own_channel_changed_balance(&c1, ChannelDirection::Outgoing, HoprBalance::from(10_u32), c1.balance)
            .await?;

        assert!(afs.in_flight.contains(c1.get_id()));

        afs.on_own_channel_changed_balance(
            &c1,
            ChannelDirection::Outgoing,
            HoprBalance::from(3),
            HoprBalance::from(8),
        )
        .await?;

        assert!(
            !afs.in_flight.contains(c1.get_id()),
            "channel should be cleared from in-flight after balance increase"
        );

        Ok(())
    }

    /// A `ChannelBalanceDecreased` event carries a snapshot taken when it was queued. If a pause
    /// (the chain not `Ready`) leaves it buffered behind a later refill, that snapshot is stale by
    /// the time it is handled — the handler must re-read the channel's current balance rather than
    /// trust the event's own, or it funds a channel that no longer needs it.
    #[test_log::test(tokio::test)]
    async fn test_balance_decrease_event_skips_funding_once_current_balance_is_above_threshold() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        // The channel's current on-chain balance is already above the threshold (as if an
        // external refill landed after the decrease event that reported it below).
        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(10_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        // Handling the (stale) decrease event re-reads the channel and finds it already funded.
        afs.fund_if_still_below_threshold(c1.get_id()).await?;

        assert!(
            !afs.in_flight.contains(c1.get_id()),
            "a channel already above the threshold must not be funded again"
        );
        let unexpected = events
            .filter(|event| {
                futures::future::ready(
                    matches!(event, ChainEvent::ChannelBalanceIncreased(c, _) if c.get_id() == c1.get_id()),
                )
            })
            .next()
            .timeout(futures_time::time::Duration::from_millis(200))
            .await;
        assert!(unexpected.is_err(), "no funding transaction should have been submitted");

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_balance_decrease_event_funds_when_current_balance_is_still_below_threshold() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        afs.fund_if_still_below_threshold(c1.get_id()).await?;

        assert!(
            afs.in_flight.contains(c1.get_id()),
            "a channel still below the threshold must be funded"
        );
        events
            .filter(|event| {
                futures::future::ready(
                    matches!(event, ChainEvent::ChannelBalanceIncreased(c, amount) if c.get_id() == c1.get_id() && amount == &fund_amount),
                )
            })
            .next()
            .timeout(futures_time::time::Duration::from_secs(2))
            .await?;

        Ok(())
    }

    /// Regression (review, @NumberFour8): a `ChannelBalanceIncreased` event carries a snapshot
    /// taken when it was queued, same as the decrease side above. If a pause leaves it buffered
    /// behind a later funding attempt, clearing `in_flight` on the event alone — rather than on
    /// whether the dispatched attempt has actually landed — would drop that newer attempt's marker
    /// and let a still-queued decrease event start a duplicate fund.
    #[test_log::test(tokio::test)]
    async fn test_balance_increase_event_does_not_clear_in_flight_before_the_dispatched_attempt_lands()
    -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        // Current on-chain balance is unchanged from the dispatch baseline: the dispatched fund
        // has not landed, so this increase event can only be a stale, buffered one reporting some
        // earlier bump.
        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };
        afs.in_flight.insert(*c1.get_id());
        afs.dispatch_balance.insert(*c1.get_id(), c1.balance);

        afs.clear_in_flight_if_no_longer_needed(c1.get_id());

        assert!(
            afs.in_flight.contains(c1.get_id()),
            "a stale increase event must not clear the marker before the dispatched attempt lands"
        );

        Ok(())
    }

    /// Regression (review, CodeRabbit): a completed funding round that still leaves the balance at
    /// or below the configured threshold must still clear `in_flight` — checking "is the channel
    /// still below threshold" instead of "has this dispatched attempt landed" would otherwise trap
    /// the channel in `in_flight` forever once a single top-up isn't enough on its own.
    #[test_log::test(tokio::test)]
    async fn test_balance_increase_event_clears_in_flight_once_the_dispatched_attempt_lands() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        // Dispatched at balance 1, landed at 1 + 5 = 6 — still at or below the threshold of 7.
        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(6_u32)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };
        afs.in_flight.insert(*c1.get_id());
        afs.dispatch_balance.insert(*c1.get_id(), HoprBalance::from(1_u32));

        afs.clear_in_flight_if_no_longer_needed(c1.get_id());

        assert!(
            !afs.in_flight.contains(c1.get_id()),
            "a completed attempt must clear the marker even if the balance is still at or below threshold"
        );

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_on_tick_skips_in_flight_channels() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(3)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        register_test_safe(&chain_connector, *BOB).await?;
        let chain_connector = Arc::new(chain_connector);
        let _events = chain_connector.subscribe()?;

        let cfg = AutoFundingStrategyConfig {
            min_stake_threshold: stake_limit,
            funding_amount: fund_amount,
        };

        let afs = AutoFundingStrategyInner {
            cfg,
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        afs.on_own_channel_changed_balance(&c1, ChannelDirection::Outgoing, HoprBalance::from(10_u32), c1.balance)
            .await?;

        assert!(afs.in_flight.contains(c1.get_id()), "channel should be in-flight");

        let summary = afs.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                scanned: 1,
                below_threshold: 1,
                in_flight: 1,
                ..Default::default()
            }
        );

        assert_eq!(afs.in_flight.len(), 1, "in-flight set should still have one entry");
        assert!(afs.in_flight.contains(c1.get_id()), "channel should still be in-flight");

        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_on_own_channel_changed_balance_skips_incoming_direction() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*CHRIS, *BOB) // CHRIS → BOB: from BOB's perspective this is Incoming
            .amount(3)
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;

        let afs = AutoFundingStrategyInner {
            cfg: AutoFundingStrategyConfig {
                min_stake_threshold: stake_limit,
                funding_amount: fund_amount,
            },
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::new(chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        // Incoming direction: should be a no-op regardless of balance.
        afs.on_own_channel_changed_balance(&c1, ChannelDirection::Incoming, HoprBalance::zero(), c1.balance)
            .await?;
        assert!(afs.in_flight.is_empty(), "incoming channel should never be funded");
        Ok(())
    }

    #[test_log::test(tokio::test)]
    async fn test_on_own_channel_changed_balance_skips_when_above_threshold() -> anyhow::Result<()> {
        let stake_limit = HoprBalance::from(7_u32);
        let fund_amount = HoprBalance::from(5_u32);

        let c1 = ChannelEntry::builder()
            .between(*BOB, *CHRIS)
            .amount(10) // balance 10 > stake_limit 7, so no funding
            .ticket_index(0)
            .status(ChannelStatus::Open)
            .epoch(0_u32)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHRIS, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([c1])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector = create_test_blokli_connector(&BOB_KP, blokli_sim, [1; Address::SIZE].into()).await?;

        let afs = AutoFundingStrategyInner {
            cfg: AutoFundingStrategyConfig {
                min_stake_threshold: stake_limit,
                funding_amount: fund_amount,
            },
            interval: std::time::Duration::from_secs(60),
            node: Arc::new(ChainNode(Arc::new(chain_connector))),
            in_flight: Arc::new(DashSet::new()),
            dispatch_balance: Arc::new(DashMap::new()),
        };

        // Balance (10) > min_stake_threshold (7): no funding should be triggered.
        afs.on_own_channel_changed_balance(&c1, ChannelDirection::Outgoing, HoprBalance::zero(), c1.balance)
            .await?;
        assert!(afs.in_flight.is_empty(), "channel above threshold should not be funded");
        Ok(())
    }

    /// Tests the public builder API: `AutoFundingStrategy::new(...).build(node)` must
    /// return a `Box<dyn Strategy + Send>` with the expected Display string.
    #[tokio::test]
    #[allow(deprecated)] // Intentionally tests the legacy constructor until its removal.
    async fn test_build_returns_strategy_trait_object() -> anyhow::Result<()> {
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
        let node = Arc::new(ChainNode(Arc::new(chain_connector)));

        let strategy: Box<dyn crate::strategy::Strategy + Send> =
            super::AutoFundingStrategy::new(AutoFundingStrategyConfig::default(), std::time::Duration::from_secs(60))
                .build(node)?;

        assert_eq!(strategy.to_string(), "auto_funding");
        // Verify the box is Send (compile-time check via trait object)
        fn assert_send<T: Send>(_: T) {}
        assert_send(strategy);

        Ok(())
    }

    /// `funding_amount` carries a `#[validate(custom(...))]` that nothing used to
    /// invoke, so a zero-amount config built a strategy that could never fund.
    /// `build` now enforces it and returns `InvalidConfiguration`, never panics.
    #[tokio::test]
    #[allow(deprecated)] // Intentionally tests the legacy constructor until its removal.
    async fn build_should_reject_zero_funding_amount() -> anyhow::Result<()> {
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
        let node = Arc::new(ChainNode(Arc::new(chain_connector)));

        let cfg = AutoFundingStrategyConfig {
            funding_amount: HoprBalance::zero(),
            ..Default::default()
        };
        let Err(err) = super::AutoFundingStrategy::new(cfg, std::time::Duration::from_secs(60)).build(node) else {
            anyhow::bail!("build must reject a zero funding_amount");
        };
        assert!(
            matches!(err, StrategyError::InvalidConfiguration(_)),
            "expected InvalidConfiguration, got {err:?}"
        );

        Ok(())
    }
}
