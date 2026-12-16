//! Builder, `Display`, and `Strategy` trait implementation.

use std::{
    fmt::{Debug, Display, Formatter},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use dashmap::DashMap;
use futures::StreamExt as _;
use hopr_api::{
    chain::{
        ChainEvent, ChainReadAccountOperations, ChainReadChannelOperations, ChainReadSafeOperations, ChainValues,
        ChainWriteChannelOperations,
    },
    node::{
        ActionableEvent, ActionableEventDiscriminant, ActionableEventSource, HasChainApi, HasGraphView, HasNetworkView,
        PacketTransport,
    },
    types::internal::prelude::ChannelDirection,
};
use validator::Validate as _;

use super::{
    ChannelLifecycleConfig, ChannelLifecycleStrategyInner,
    selector::{DefaultSelector, MultiObjectiveSelector},
};
use crate::{
    errors::{Result, StrategyError},
    strategy::Strategy as StrategyTrait,
};

/// Builder for [`ChannelLifecycleStrategy`].
///
/// Cadence (`tick_interval`, `jitter`) lives in the config struct — operators
/// can tune it without touching wiring code.
///
/// Call [`new`](ChannelLifecycleStrategy::new) with the strategy configuration,
/// then [`build`](ChannelLifecycleStrategy::build) to wire in a node and obtain
/// a runnable `Box<dyn Strategy + Send>`.
pub struct ChannelLifecycleStrategy {
    cfg: ChannelLifecycleConfig,
}

impl ChannelLifecycleStrategy {
    /// Create a new builder with the given configuration.
    pub fn new(cfg: ChannelLifecycleConfig) -> Self {
        Self { cfg }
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
    /// of its declared constraints, or if a `Custom` selector profile's inner
    /// trust weights do not sum to ~1.0. Never panics.
    ///
    /// ```text
    /// let strategy = ChannelLifecycleStrategy::new(cfg).build(node)?;
    /// ```
    ///
    /// `text` because `N`'s bounds need a live node, constructible only under the
    /// `testing` feature; see
    /// `pipeline::tests::build_should_reject_invalid_config_without_panicking`.
    pub fn build<N>(self, node: Arc<N>) -> Result<Box<dyn StrategyTrait + Send>>
    where
        N: HasChainApi
            + HasNetworkView
            + HasGraphView
            + ActionableEventSource
            + PacketTransport
            + Send
            + Sync
            + 'static,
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
        self.cfg
            .validate()
            .map_err(|e| StrategyError::InvalidConfiguration(e.to_string()))?;

        let selector: Arc<dyn super::selector::Selector> = match self.cfg.selector.multi_objective_config() {
            Some(mo_cfg) => {
                mo_cfg
                    .validate_trust_weights()
                    .map_err(StrategyError::InvalidConfiguration)?;
                Arc::new(MultiObjectiveSelector::new(mo_cfg))
            }
            None => Arc::new(DefaultSelector),
        };

        let (wake, wake_rx) = tokio::sync::mpsc::channel(1);
        Ok(Box::new(ChannelLifecycleStrategyInner {
            cfg: self.cfg,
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
            last_resolved_funding: Arc::new(parking_lot::Mutex::new(None)),
            state: Arc::new(crate::strategy::AtomicStrategyState::new(
                crate::strategy::StrategyState::Running,
            )),
            tick_counter: std::sync::atomic::AtomicU64::new(0),
            disconnect_streak: Arc::new(DashMap::new()),
            wake,
            wake_rx: Some(wake_rx),
        }))
    }
}

impl<N> Debug for ChannelLifecycleStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChannelLifecycleStrategy({:?})", self.cfg)
    }
}

impl<N> Display for ChannelLifecycleStrategyInner<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "channel_lifecycle")
    }
}

#[async_trait]
impl<N> StrategyTrait for ChannelLifecycleStrategyInner<N>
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
    async fn run(&mut self) -> crate::errors::Result<()> {
        tracing::info!(
            target = self.cfg.population.target_open_channels,
            min = self.cfg.population.min_open_channels,
            tick_interval_secs = self.cfg.tick_interval.as_secs(),
            initial_capacity = %self.cfg.funding.initial_capacity,
            "channel-lifecycle: strategy started"
        );
        let me = *self.node.chain_api().me();

        // Subscribe *before* the first tick.  Transactions that tick submits can
        // confirm while it is still running, and the broadcast only reaches
        // subscribers that already exist — a slot released by an event nobody
        // was listening for would stay held until its lease expires.
        //
        // This is the one `run` exit that precedes the first `run_pipeline`, so it is
        // the only error path that would otherwise leave `state` at its initial
        // `Running`. `MultiStrategy` logs and swallows the error this returns, so the
        // shared state cell is the sole failure signal an external observer ever sees;
        // record `Failed` here before returning.
        let subscription = match self
            .node
            .subscribe_to_actionable_events(Some(&[ActionableEventDiscriminant::Chain]))
        {
            Ok(stream) => stream,
            Err(e) => {
                self.set_state(crate::strategy::StrategyState::Failed);
                return Err(StrategyError::Other(anyhow::anyhow!(e)));
            }
        };
        let event_stream = subscription.filter_map(|ev| {
            futures::future::ready(match ev {
                ActionableEvent::Chain(e) => Some(LoopEvent::Chain(Box::new(e))),
                _ => None,
            })
        });

        self.run_pipeline().await;

        // Derive a fixed per-run jitter offset from system-time nanoseconds so
        // nodes restarted simultaneously spread out their ticks.  Use the full
        // nanosecond reading (not just the sub-second component) so the jitter
        // window is not silently capped at <1 s.
        let jitter_ns = self.cfg.jitter.as_nanos();
        let jitter_offset = if jitter_ns > 0 {
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            Duration::from_nanos((now_ns % jitter_ns) as u64)
        } else {
            Duration::ZERO
        };
        let effective_interval = self.cfg.tick_interval + jitter_offset;

        let tick_stream = futures_time::stream::interval(effective_interval.into()).map(|_| LoopEvent::Tick);

        // Lets a spawned write's in-task dispatch refusal (see `spawn_leased`) bring forward an
        // unscheduled tick instead of leaving the published state stale until `tick_interval`.
        let wake_rx = self.wake_rx.take().expect("run is only ever called once");
        // Boxed and pinned: `Merge` requires each stream `Unpin`, which `stream::unfold`'s
        // returned type is not on its own.
        let wake_stream = Box::pin(futures::stream::unfold(wake_rx, |mut rx| async move {
            rx.recv().await.map(|()| (LoopEvent::Wake, rx))
        }));

        let mut driver = futures_concurrency::stream::Merge::merge((tick_stream, event_stream, wake_stream));

        while let Some(evt) = driver.next().await {
            match evt {
                LoopEvent::Tick | LoopEvent::Wake => {
                    self.run_pipeline().await;
                }
                LoopEvent::Chain(e) => {
                    let is_own_outgoing = match &*e {
                        ChainEvent::ChannelBalanceDecreased(ch, _)
                        | ChainEvent::ChannelBalanceIncreased(ch, _)
                        | ChainEvent::ChannelOpened(ch)
                        | ChainEvent::ChannelClosureInitiated(ch)
                        | ChainEvent::ChannelClosed(ch)
                        | ChainEvent::TicketRedeemed(ch, _) => ch.direction(&me) == Some(ChannelDirection::Outgoing),
                        _ => false,
                    };
                    if !is_own_outgoing {
                        continue;
                    }
                    match *e {
                        ChainEvent::ChannelBalanceDecreased(ch, _) => {
                            self.on_balance_decreased(ch, me).await;
                        }
                        ChainEvent::ChannelBalanceIncreased(ch, _) => {
                            self.on_balance_increased(ch);
                        }
                        ChainEvent::ChannelOpened(ch) => {
                            self.on_channel_opened(ch);
                        }
                        ChainEvent::ChannelClosureInitiated(ch) => {
                            self.on_channel_closure_initiated(ch);
                        }
                        ChainEvent::ChannelClosed(ch) => {
                            self.on_channel_closed(ch);
                        }
                        ChainEvent::TicketRedeemed(ch, _) => {
                            self.on_ticket_redeemed(ch);
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }

    fn state(&self) -> crate::strategy::StrategyState {
        self.state.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn state_handle(&self) -> std::sync::Arc<crate::strategy::AtomicStrategyState> {
        self.state.clone()
    }
}

enum LoopEvent {
    Tick,
    Chain(Box<ChainEvent>),
    /// A spawned write's in-task dispatch check refused after its tick already published —
    /// brings the next tick forward instead of waiting for the next scheduled one.
    Wake,
}
