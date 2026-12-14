//! ## Closure Finalizer Strategy
//!
//! Legacy strategy, superseded by `ChannelLifecycleStrategy` (feature
//! `strategy-channel-lifecycle`), which manages opening, funding, closing and
//! finalization together. Retained for existing consumers and configurations;
//! new integrations should use the channel lifecycle strategy.

use std::{
    fmt::{Debug, Display, Formatter},
    ops::Sub,
    sync::Arc,
    time::{Duration, Instant},
};

use futures::StreamExt;
use hopr_api::{
    chain::{ChainReadChannelOperations, ChainWriteChannelOperations, ChannelSelector},
    node::HasChainApi,
    types::{internal::prelude::ChannelStatusDiscriminants, primitive::prelude::Utc},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use validator::Validate;

use crate::{chain_aware::ChainAware, errors, errors::StrategyError, strategy::Strategy as StrategyTrait};

#[cfg(all(feature = "telemetry", not(test)))]
lazy_static::lazy_static! {
    static ref METRIC_COUNT_CLOSURE_FINALIZATIONS: hopr_api::types::telemetry::SimpleCounter = hopr_api::types::telemetry::SimpleCounter::new(
        "hopr_strategy_closure_auto_finalization_count",
        "Count of channels where closure finalizing was initiated automatically"
    )
    .unwrap();
}

/// Contains configuration of the [`ClosureFinalizerStrategy`].
///
/// The field is optional and humantime-encoded; unknown keys are rejected.
///
/// ```
/// # use std::time::Duration;
/// # use hopr_strategy::channel_finalizer::ClosureFinalizerStrategyConfig as C;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// assert_eq!(
///     serde_json::from_str::<C>("{}")?.max_closure_overdue,
///     Duration::from_secs(300)
/// );
/// let cfg: C = serde_json::from_str(r#"{"max_closure_overdue":"10m"}"#)?;
/// assert_eq!(cfg.max_closure_overdue, Duration::from_secs(600));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, smart_default::SmartDefault, Validate, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClosureFinalizerStrategyConfig {
    /// Do not attempt to finalize closure of channels that have
    /// been overdue for closure for more than this period.
    ///
    /// Default is 300 seconds.
    #[serde(with = "humantime_serde")]
    #[default(Duration::from_secs(300))]
    pub max_closure_overdue: Duration,
}

/// Builder for [`ClosureFinalizerStrategy`].
///
/// Call [`new`](ClosureFinalizerStrategy::new) with the strategy configuration,
/// then [`build`](ClosureFinalizerStrategy::build) to wire in a node and obtain a
/// runnable `Box<dyn Strategy + Send>`.
pub struct ClosureFinalizerStrategy {
    cfg: ClosureFinalizerStrategyConfig,
    interval: Duration,
}

impl ClosureFinalizerStrategy {
    /// Create a new builder with the given configuration.
    #[deprecated(
        since = "5.5.1",
        note = "Use ChannelLifecycleStrategy (feature `strategy-channel-lifecycle`) instead."
    )]
    pub fn new(cfg: ClosureFinalizerStrategyConfig, interval: Duration) -> Self {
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
    /// [`StrategyError::InvalidConfiguration`] if the configuration violates any
    /// of its declared constraints. Never panics.
    ///
    /// ```text
    /// let strategy = ClosureFinalizerStrategy::new(cfg, interval).build(node)?;
    /// ```
    ///
    /// `text` because `N`'s bounds need a live node, constructible only under the
    /// `testing` feature.
    pub fn build<N>(self, node: Arc<N>) -> crate::errors::Result<Box<dyn StrategyTrait + Send>>
    where
        N: HasChainApi + Send + Sync + 'static,
        N::ChainApi: ChainReadChannelOperations + ChainWriteChannelOperations + Clone + Send + Sync + 'static,
    {
        StrategyError::validate_config(&self.cfg)?;

        Ok(Box::new(ChainAware::new(
            ClosureFinalizerStrategyInner {
                node: node.clone(),
                cfg: self.cfg,
                interval: self.interval,
                // One `max_closure_overdue` before now, not now: a channel already overdue for
                // closure before this strategy was even constructed must still be reachable by
                // the first scan's window, the same reach a steady-state scan already has via the
                // plain (non-widened) term below. `last_scan` is a floor on the widened window
                // (it can never look earlier than its own value), so starting it at "now" would
                // make that floor exclude anything already overdue at construction.
                last_scan: Mutex::new(
                    Instant::now()
                        .checked_sub(self.cfg.max_closure_overdue)
                        .unwrap_or_else(Instant::now),
                ),
            },
            node,
        )))
    }
}

/// What one closure finalizer tick did, logged as one line per tick (#7918).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TickSummary {
    /// Outgoing channels whose closure grace period has ended, within `max_closure_overdue`.
    due: usize,
    /// Close transactions submitted.
    submitted: usize,
    /// Close transactions that could not be submitted; they are tried again on the next tick.
    failed: usize,
}

impl TickSummary {
    fn log(&self, max_closure_overdue: Duration) {
        if self.due > 0 {
            info!(
                due = self.due,
                submitted = self.submitted,
                failed = self.failed,
                max_closure_overdue = ?max_closure_overdue,
                "closure finalizer tick"
            );
        } else {
            debug!(due = 0, "closure finalizer tick");
        }
    }
}

/// Private generic runner — constructed by [`ClosureFinalizerStrategy::build`].
struct ClosureFinalizerStrategyInner<N: HasChainApi> {
    node: Arc<N>,
    cfg: ClosureFinalizerStrategyConfig,
    interval: Duration,
    /// When a scan last actually ran. The window's lower bound never sits earlier than `now`
    /// minus this elapsed time: a gap since (for example `ChainAware` pausing every tick while
    /// the chain is not `Ready`) must not let a channel that became due for finalization during
    /// it age out of every later scan before this strategy gets a chance to act on it.
    last_scan: Mutex<Instant>,
}

impl<N> ClosureFinalizerStrategyInner<N>
where
    N: HasChainApi + Send + Sync + 'static,
    <N as HasChainApi>::ChainApi:
        ChainReadChannelOperations + ChainWriteChannelOperations + Clone + Send + Sync + 'static,
{
    /// Submits the final close transaction for every outgoing channel whose grace period has
    /// ended and that has not been overdue for closure for more than `max_closure_overdue`.
    ///
    /// Logs one summary line for the tick and returns it.
    #[tracing::instrument(name = "closure_finalizer::tick", level = "debug", skip_all)]
    async fn on_tick(&self) -> errors::Result<TickSummary> {
        // Captured once, here: the scan can await a close for a while (and `ChainAware` can
        // pause it mid-scan), so the watermark this tick records must be when its query started,
        // not whenever it happens to finish — recording the later time would retire a channel
        // that became due during that gap before the next scan's widened window could catch it.
        let scan_started_at = Instant::now();
        let now = Utc::now();
        let since_last_scan = self.last_scan.lock().elapsed();
        // Widened by however long it has been since the last scan actually ran, so a gap (a
        // pause, a missed tick) cannot retire a channel's eligibility window before this
        // strategy gets to look at it. Never narrower than the configured
        // `max_closure_overdue`, so a channel the configured window alone would still catch
        // isn't affected.
        let window_start = now.sub(self.cfg.max_closure_overdue).min(now.sub(since_last_scan));

        let chain = self.node.chain_api();
        let mut outgoing_channels = chain
            .stream_channels(
                ChannelSelector::default()
                    .with_source(*chain.me())
                    .with_allowed_states(&[ChannelStatusDiscriminants::PendingToClose])
                    .with_closure_time_range(window_start..=now),
            )
            .map_err(|e| errors::StrategyError::Other(e.into()))?;

        let mut summary = TickSummary::default();
        while let Some(channel) = outgoing_channels.next().await {
            summary.due += 1;
            // `close_channel` reports submission and confirmation separately: a submission that
            // succeeds can still fail to confirm. Awaiting only the former would count a close
            // that never actually lands as `submitted`, letting `last_scan` advance past it below.
            let result = match self.node.chain_api().close_channel(channel.get_id()).await {
                Ok(confirmation) => confirmation.await,
                Err(e) => Err(e),
            };
            match result {
                Ok(_) => {
                    summary.submitted += 1;
                    info!(%channel, "channel closure finalizer: submitted close transaction");
                    #[cfg(all(feature = "telemetry", not(test)))]
                    METRIC_COUNT_CLOSURE_FINALIZATIONS.increment();
                }
                Err(e) => {
                    // Retried on the next tick until the channel is `max_closure_overdue` late.
                    summary.failed += 1;
                    warn!(%channel, error = %e, "channel closure finalizer: failed to finalize closure");
                }
            }
        }

        // Only on a fully clean scan: `last_scan` is a floor under the widened window (it can
        // never look earlier than its own value), so advancing it past a channel this scan found
        // but failed to close would put that channel beyond every later scan's reach, even though
        // it is supposed to be retried until `max_closure_overdue`. Also skipped on a read failure
        // above, which returns before this, for the same reason. The stored value is when the
        // scan started, not now — see `scan_started_at` above.
        if summary.failed == 0 {
            *self.last_scan.lock() = scan_started_at;
        }
        summary.log(self.cfg.max_closure_overdue);
        Ok(summary)
    }
}

impl<N: HasChainApi> Debug for ClosureFinalizerStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClosureFinalizerStrategy({:?})", self.cfg)
    }
}

impl<N: HasChainApi> Display for ClosureFinalizerStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "closure_finalizer")
    }
}

#[async_trait::async_trait]
impl<N> StrategyTrait for ClosureFinalizerStrategyInner<N>
where
    N: HasChainApi + Send + Sync + 'static,
    <N as HasChainApi>::ChainApi:
        ChainReadChannelOperations + ChainWriteChannelOperations + Clone + Send + Sync + 'static,
{
    async fn run(&mut self) -> errors::Result<()> {
        // Run the first scan immediately at startup without waiting for the initial interval.
        if let Err(e) = self.on_tick().await {
            tracing::error!(%e, "closure finalizer tick failed");
        }

        let tick_stream = futures_time::stream::interval(self.interval.into()).map(|_| ());

        futures::pin_mut!(tick_stream);
        while tick_stream.next().await.is_some() {
            if let Err(e) = self.on_tick().await {
                tracing::error!(%e, "closure finalizer tick failed");
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{ops::Add, sync::Arc, time::SystemTime};

    use futures::StreamExt;
    use futures_time::future::FutureExt;
    use hex_literal::hex;
    use hopr_api::{
        chain::{ChainEvent, ChainEvents},
        types::{
            crypto::{keypairs::Keypair, prelude::ChainKeypair},
            internal::prelude::{ChannelEntry, ChannelStatus},
            primitive::prelude::{Address, BytesRepresentable, HoprBalance, XDaiBalance},
        },
    };
    use lazy_static::lazy_static;

    use super::*;
    use crate::testing::{BlokliTestStateBuilder, ChainNode, ChainOp, Fault, create_test_blokli_connector};

    lazy_static! {
        static ref ALICE_KP: ChainKeypair = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))
        .expect("lazy static keypair should be valid");
        static ref ALICE: Address = ALICE_KP.public().to_address();
        static ref BOB: Address = hex!("3798fa65d6326d3813a0d33489ac35377f4496ef").into();
        static ref CHARLIE: Address = hex!("250eefb2586ab0873befe90b905126810960ee7c").into();
        static ref DAVE: Address = hex!("68499f50ff68d523385dc60686069935d17d762a").into();
        static ref EUGENE: Address = hex!("0c1da65d269f89b05e3775bf8fcd21a138e8cbeb").into();
    }

    #[tokio::test]
    async fn test_should_close_only_non_overdue_pending_to_close_channels_with_elapsed_closure() -> anyhow::Result<()> {
        let max_closure_overdue = Duration::from_secs(600);

        let channel_to_be_closed = ChannelEntry::builder()
            .between(*ALICE, *DAVE)
            .amount(10)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                SystemTime::now().sub(Duration::from_secs(60)),
            ))
            .epoch(1)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*BOB, &*CHARLIE, &*DAVE, &*EUGENE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([
                ChannelEntry::builder()
                    .between(*ALICE, *BOB)
                    .amount(10)
                    .ticket_index(0)
                    .status(ChannelStatus::Open)
                    .epoch(0)
                    .build()?,
                ChannelEntry::builder()
                    .between(*ALICE, *CHARLIE)
                    .amount(10)
                    .ticket_index(0)
                    .status(ChannelStatus::PendingToClose(
                        SystemTime::now().add(Duration::from_secs(60)),
                    ))
                    .epoch(1)
                    .build()?,
                channel_to_be_closed,
                ChannelEntry::builder()
                    .between(*ALICE, *EUGENE)
                    .amount(10)
                    .ticket_index(0)
                    .status(ChannelStatus::PendingToClose(
                        SystemTime::now().sub(max_closure_overdue * 2),
                    ))
                    .epoch(1)
                    .build()?,
            ])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector =
            Arc::new(create_test_blokli_connector(&ALICE_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        let events = chain_connector.subscribe()?;

        let cfg = ClosureFinalizerStrategyConfig { max_closure_overdue };

        let strat = ClosureFinalizerStrategyInner {
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            cfg,
            interval: Duration::from_secs(60),
            last_scan: Mutex::new(Instant::now()),
        };
        let summary = strat.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                due: 1,
                submitted: 1,
                failed: 0
            },
            "only the channel with an ended grace period, not yet overdue, is due"
        );

        events
            .filter(|event| {
                futures::future::ready(
                    matches!(event, ChainEvent::ChannelClosed(c) if channel_to_be_closed.get_id() == c.get_id()),
                )
            })
            .next()
            .timeout(futures_time::time::Duration::from_secs(2))
            .await?;

        Ok(())
    }

    /// Regression (review, @NumberFour8): a closure that became due while the strategy
    /// wasn't scanning (a pause, a missed tick) must not fall out of the window before the
    /// next scan gets to see it. A channel whose closure time is already older than
    /// `max_closure_overdue` by the time of the catch-up scan must still be finalized, as
    /// long as it became due after the last scan that actually ran.
    #[tokio::test]
    async fn test_closure_due_since_the_last_scan_is_finalized_even_if_now_older_than_max_closure_overdue()
    -> anyhow::Result<()> {
        let max_closure_overdue = Duration::from_millis(50);

        // Older than `max_closure_overdue`, so the unwidened window alone would exclude it.
        let channel_to_be_closed = ChannelEntry::builder()
            .between(*ALICE, *DAVE)
            .amount(10)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                SystemTime::now().sub(Duration::from_millis(200)),
            ))
            .epoch(1)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([channel_to_be_closed])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector =
            Arc::new(create_test_blokli_connector(&ALICE_KP, blokli_sim, [1; Address::SIZE].into()).await?);

        let cfg = ClosureFinalizerStrategyConfig { max_closure_overdue };

        let strat = ClosureFinalizerStrategyInner {
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            cfg,
            interval: Duration::from_secs(60),
            // Predates the channel's closure time: nothing has been scanned since before it
            // became due, as if a pause spanned the whole gap.
            last_scan: Mutex::new(Instant::now().sub(Duration::from_millis(500))),
        };

        let summary = strat.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                due: 1,
                submitted: 1,
                failed: 0
            },
            "a channel due since the last scan must be finalized even once older than max_closure_overdue"
        );

        Ok(())
    }

    /// Regression (review, @NumberFour8): a channel already overdue for closure *before* the
    /// strategy was even constructed must still be reachable by the first scan that runs once the
    /// chain is ready, even if construction was followed by a degraded spell at least as long as
    /// `max_closure_overdue`. `last_scan` starting at the construction instant would otherwise act
    /// as a floor the widened window can never look earlier than.
    #[tokio::test]
    async fn test_a_channel_overdue_before_construction_is_still_finalized_after_a_degraded_start() -> anyhow::Result<()>
    {
        let max_closure_overdue = Duration::from_millis(200);

        // Overdue, but by less than max_closure_overdue, at the moment of construction: on its
        // own this channel is not yet too old to finalize, and only the degraded spell below
        // pushes its total age past max_closure_overdue by the time the first scan runs.
        let channel = ChannelEntry::builder()
            .between(*ALICE, *DAVE)
            .amount(10)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                SystemTime::now().sub(Duration::from_millis(50)),
            ))
            .epoch(1)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector =
            Arc::new(create_test_blokli_connector(&ALICE_KP, blokli_sim, [1; Address::SIZE].into()).await?);

        let cfg = ClosureFinalizerStrategyConfig { max_closure_overdue };
        let strat = ClosureFinalizerStrategyInner {
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            cfg,
            interval: Duration::from_secs(60),
            last_scan: Mutex::new(
                Instant::now()
                    .checked_sub(max_closure_overdue)
                    .unwrap_or_else(Instant::now),
            ),
        };

        // A degraded spell at least as long as max_closure_overdue, as `ChainAware` holding the
        // strategy paused before its first tick ever runs would produce.
        tokio::time::sleep(max_closure_overdue).await;

        let summary = strat.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                due: 1,
                submitted: 1,
                failed: 0
            },
            "a channel already overdue at construction must still be finalized once the first scan runs"
        );

        Ok(())
    }

    /// Regression (review, @NumberFour8): a scan that finds a channel but fails to close it must
    /// not advance the watermark past that channel's own due time. `last_scan` is a floor under
    /// the widened window, so advancing it past an unclosed channel would put that channel beyond
    /// every later scan's reach, even though it is supposed to be retried until `max_closure_overdue`.
    #[tokio::test]
    async fn test_last_scan_does_not_advance_past_a_channel_that_failed_to_close() -> anyhow::Result<()> {
        let max_closure_overdue = Duration::from_millis(50);

        // Already older than max_closure_overdue, so only a `last_scan` predating it keeps it
        // reachable — same setup as the pause regression above.
        let channel = ChannelEntry::builder()
            .between(*ALICE, *DAVE)
            .amount(10)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                SystemTime::now().sub(Duration::from_millis(200)),
            ))
            .epoch(1)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector =
            Arc::new(create_test_blokli_connector(&ALICE_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        let faults = chain_connector.faults();

        let cfg = ClosureFinalizerStrategyConfig { max_closure_overdue };
        let strat = ClosureFinalizerStrategyInner {
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            cfg,
            interval: Duration::from_secs(60),
            last_scan: Mutex::new(Instant::now().sub(Duration::from_millis(500))),
        };

        faults.set(ChainOp::CloseChannel, Fault::Fail);
        let before_first_scan = *strat.last_scan.lock();
        let summary = strat.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                due: 1,
                submitted: 0,
                failed: 1
            },
            "the close attempt must fail as injected"
        );
        assert_eq!(
            *strat.last_scan.lock(),
            before_first_scan,
            "last_scan must not advance past a channel this scan failed to close"
        );

        faults.set(ChainOp::CloseChannel, Fault::None);
        let summary = strat.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                due: 1,
                submitted: 1,
                failed: 0
            },
            "the channel must still be reachable on the next scan and now close successfully"
        );

        Ok(())
    }

    /// Regression (review, CodeRabbit): a close whose *submission* succeeds but whose
    /// *confirmation* fails must count as failed, not submitted — `close_channel` reports the two
    /// separately, and treating submission alone as success would advance `last_scan` past a
    /// channel that never actually closed.
    #[tokio::test]
    async fn test_a_close_whose_confirmation_fails_counts_as_failed_not_submitted() -> anyhow::Result<()> {
        let max_closure_overdue = Duration::from_millis(50);

        let channel = ChannelEntry::builder()
            .between(*ALICE, *DAVE)
            .amount(10)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                SystemTime::now().sub(Duration::from_millis(200)),
            ))
            .epoch(1)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([channel])
            .build_dynamic_client([1; Address::SIZE].into())
            .with_tx_simulation_delay(std::time::Duration::ZERO);

        let chain_connector =
            Arc::new(create_test_blokli_connector(&ALICE_KP, blokli_sim, [1; Address::SIZE].into()).await?);
        let faults = chain_connector.faults();
        faults.set_confirmation(ChainOp::CloseChannel, Fault::Fail);

        let cfg = ClosureFinalizerStrategyConfig { max_closure_overdue };
        let strat = ClosureFinalizerStrategyInner {
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            cfg,
            interval: Duration::from_secs(60),
            last_scan: Mutex::new(Instant::now().sub(Duration::from_millis(500))),
        };

        let before_first_scan = *strat.last_scan.lock();
        let summary = strat.on_tick().await?;
        assert_eq!(
            summary,
            TickSummary {
                due: 1,
                submitted: 0,
                failed: 1
            },
            "a submission whose confirmation fails must count as failed"
        );
        assert_eq!(
            *strat.last_scan.lock(),
            before_first_scan,
            "last_scan must not advance past a channel whose close never confirmed"
        );

        Ok(())
    }

    /// Regression (review, CodeRabbit): the watermark a scan records must be when its own query
    /// started, not whenever the scan happens to finish — a scan can await a close for a while,
    /// and recording the later time would let a channel that became due during that wait fall
    /// outside every later scan's widened window before this strategy ever got a chance at it.
    #[tokio::test]
    async fn test_last_scan_records_when_the_scan_started_not_when_it_finished() -> anyhow::Result<()> {
        let channel = ChannelEntry::builder()
            .between(*ALICE, *DAVE)
            .amount(10)
            .ticket_index(0)
            .status(ChannelStatus::PendingToClose(
                SystemTime::now().sub(Duration::from_millis(50)),
            ))
            .epoch(1)
            .build()?;

        let blokli_sim = BlokliTestStateBuilder::default()
            .with_generated_accounts(
                &[&*ALICE, &*DAVE],
                false,
                XDaiBalance::new_base(1),
                HoprBalance::new_base(1000),
            )
            .with_channels([channel])
            .build_dynamic_client([1; Address::SIZE].into())
            // The close this scan submits takes a while to confirm, simulating a scan that awaits
            // for a measurable stretch of real time before it finishes.
            .with_tx_simulation_delay(Duration::from_millis(300));

        let chain_connector =
            Arc::new(create_test_blokli_connector(&ALICE_KP, blokli_sim, [1; Address::SIZE].into()).await?);

        let strat = ClosureFinalizerStrategyInner {
            node: Arc::new(ChainNode(Arc::clone(&chain_connector))),
            cfg: ClosureFinalizerStrategyConfig::default(),
            interval: Duration::from_secs(60),
            last_scan: Mutex::new(Instant::now()),
        };

        let before = Instant::now();
        strat.on_tick().await?;
        let recorded = *strat.last_scan.lock();

        assert!(
            recorded.duration_since(before) < Duration::from_millis(150),
            "last_scan must record when the scan started ({:?} after it began), not its ~300ms-slow close finishing",
            recorded.duration_since(before)
        );

        Ok(())
    }

    /// Tests the public builder API: `ClosureFinalizerStrategy::new(...).build(node)` must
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

        let chain_connector = create_test_blokli_connector(&ALICE_KP, blokli_sim, [1; Address::SIZE].into()).await?;
        let node = Arc::new(ChainNode(Arc::new(chain_connector)));

        let strategy: Box<dyn crate::strategy::Strategy + Send> = super::ClosureFinalizerStrategy::new(
            ClosureFinalizerStrategyConfig::default(),
            std::time::Duration::from_secs(60),
        )
        .build(node)?;

        assert_eq!(strategy.to_string(), "closure_finalizer");
        // Verify the box is Send (compile-time check via trait object)
        fn assert_send<T: Send>(_: T) {}
        assert_send(strategy);

        Ok(())
    }
}
