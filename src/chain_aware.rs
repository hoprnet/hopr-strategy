//! Makes a strategy follow the status of the chain it depends on.
//!
//! A strategy that spends through the chain API cannot tell a quiet chain from a broken write path:
//! a lease expiring or a timeout frees its slot and it tries again, and everything it queued lands once
//! the chain recovers. The chain connector is the component that sees the trouble, and it reports it
//! through its component status. [`ChainAware`] wraps a strategy so that, while that status is not
//! `Ready`,
//!
//! - the wrapped strategy is not polled, so it starts no new work, and
//! - its reported state is at least [`StrategyState::Degraded`].
//!
//! A strategy whose events must not be missed is wrapped with [`ChainAware::reporting_only`] instead: it keeps
//! running and only reports the state. Work the strategy already spawned keeps running; only the strategy itself
//! pauses. When the chain is
//! `Ready` again the strategy continues where it stopped. Events that arrived meanwhile may have been
//! dropped by the lossy event channel, which every strategy already tolerates through its periodic scan.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};

use futures::{
    StreamExt as _,
    future::{Either, select},
    task::AtomicWaker,
};
use hopr_api::node::{ComponentStatus, HasChainApi};

use crate::strategy::{AtomicStrategyState, Strategy, StrategyState};

/// How often the chain status is read. The read is a single atomic load on a connector.
const CHAIN_STATUS_POLL: Duration = Duration::from_secs(1);

/// The strategy state a chain status implies.
fn state_for(status: &ComponentStatus) -> StrategyState {
    if status.is_ready() {
        StrategyState::Running
    } else {
        StrategyState::Degraded
    }
}

/// Polls `fut` only while the chain reports `Ready` (or `pauses` is off), reading that status
/// fresh on every poll rather than trusting a periodic sample. [`ChainAware::run`]'s mirror loop
/// only owns the 1-second-stale view a sampled flag would give `Gated`: a balance-decrease event
/// delivered between two samples would otherwise be admitted on a status already superseded by a
/// degraded one. The mirror still wakes a blocked `Gated` through `waker` once it observes
/// recovery, for the case where nothing else would.
struct Gated<'a, N> {
    fut: Pin<Box<dyn Future<Output = crate::errors::Result<()>> + Send + 'a>>,
    node: Arc<N>,
    pauses: bool,
    waker: Arc<AtomicWaker>,
}

impl<N: HasChainApi> Future for Gated<'_, N> {
    type Output = crate::errors::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Registered before the status is read, so a recovery between the two cannot be missed:
        // the mirror loop's next sample still wakes this task to retry the now-live check.
        self.waker.register(cx.waker());
        if self.pauses && !HasChainApi::status(&*self.node).is_ready() {
            return Poll::Pending;
        }
        self.fut.as_mut().poll(cx)
    }
}

/// A boxed strategy, so a builder that already returns one can be wrapped without a new bound on `Box`.
struct Boxed(Box<dyn Strategy + Send>);

impl std::fmt::Display for Boxed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[async_trait::async_trait]
impl Strategy for Boxed {
    async fn run(&mut self) -> crate::errors::Result<()> {
        self.0.run().await
    }

    fn state(&self) -> StrategyState {
        self.0.state()
    }

    fn state_handle(&self) -> Arc<AtomicStrategyState> {
        self.0.state_handle()
    }
}

/// A reporting-only [`ChainAware`] for a strategy that is already boxed.
#[cfg(any(feature = "strategy-pix-test", feature = "strategy-pix-curvy"))]
pub(crate) fn wrap_boxed<N>(inner: Box<dyn Strategy + Send>, node: Arc<N>) -> Box<dyn Strategy + Send>
where
    N: HasChainApi + Send + Sync + 'static,
{
    Box::new(ChainAware::new(Boxed(inner), node).reporting_only())
}

/// A strategy that pauses, and reports `Degraded`, while the chain status is not `Ready`.
pub(crate) struct ChainAware<S, N> {
    inner: S,
    node: Arc<N>,
    inner_state: Arc<AtomicStrategyState>,
    state: Arc<AtomicStrategyState>,
    poll_interval: Duration,
    /// Whether the strategy is also paused, not only reported degraded, while the chain is not ready.
    pauses: bool,
}

impl<S: Strategy, N: HasChainApi> ChainAware<S, N> {
    pub(crate) fn new(inner: S, node: Arc<N>) -> Self {
        let inner_state = inner.state_handle();
        let state = Arc::new(AtomicStrategyState::new(Self::combined(&inner_state, &node)));
        Self {
            inner,
            node,
            inner_state,
            state,
            poll_interval: CHAIN_STATUS_POLL,
            pauses: true,
        }
    }

    /// Only reports the state; the strategy keeps running while the chain is not ready.
    ///
    /// For a strategy that would lose work by pausing: one driven by events that the lossy event channel
    /// drops while nothing consumes them, such as a recovered private key or a ticket to redeem.
    pub(crate) fn reporting_only(mut self) -> Self {
        self.pauses = false;
        self
    }

    #[cfg(test)]
    fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// The more severe of the wrapped strategy's own state and the one the chain status implies.
    fn combined(inner_state: &AtomicStrategyState, node: &N) -> StrategyState {
        inner_state
            .load(Ordering::Relaxed)
            .max(state_for(&HasChainApi::status(node)))
    }
}

impl<S: std::fmt::Display, N> std::fmt::Display for ChainAware<S, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

#[async_trait::async_trait]
impl<S, N> Strategy for ChainAware<S, N>
where
    S: Strategy,
    N: HasChainApi + Send + Sync + 'static,
{
    async fn run(&mut self) -> crate::errors::Result<()> {
        let pauses = self.pauses;
        let waker = Arc::new(AtomicWaker::new());

        let mirror = {
            let (node, state, inner_state) = (self.node.clone(), self.state.clone(), self.inner_state.clone());
            let waker = waker.clone();
            let poll_interval = self.poll_interval;
            // Local to this loop, not shared with `Gated`: tracks only whether to log a
            // transition and wake a blocked `Gated`, never whether to admit work.
            let mut was_running = !pauses || HasChainApi::status(&*node).is_ready();
            async move {
                let mut ticks = futures_time::stream::interval(poll_interval.into());
                while ticks.next().await.is_some() {
                    let status = HasChainApi::status(&*node);
                    let ready = status.is_ready();
                    let runs = ready || !pauses;
                    state.store(
                        inner_state.load(Ordering::Relaxed).max(state_for(&status)),
                        Ordering::Relaxed,
                    );

                    if was_running != runs {
                        was_running = runs;
                        if runs {
                            tracing::info!("chain is ready again; resuming the strategy");
                            waker.wake();
                        } else {
                            tracing::warn!(%status, "chain is not ready; pausing the strategy");
                        }
                    }
                }
            }
        };

        let gated = Gated {
            fut: self.inner.run(),
            node: self.node.clone(),
            pauses,
            waker,
        };
        futures::pin_mut!(mirror);
        match select(gated, mirror).await {
            Either::Left((result, _)) => {
                // The mirror only syncs `self.state` on its own poll tick, so the inner strategy's
                // state as of exiting (e.g. `Failed`, set just before `run` returned) might not have
                // been folded in yet. One last sync here, now that `inner_state` is final. `run`
                // can also return an error without the inner strategy ever publishing `Failed`
                // itself (failing before its own first tick, e.g. a subscription that errors at
                // startup), so an `Err` result is folded in directly too, not just `inner_state`.
                let combined = Self::combined(&self.inner_state, &self.node);
                self.state.store(
                    if result.is_err() {
                        combined.max(StrategyState::Failed)
                    } else {
                        combined
                    },
                    Ordering::Relaxed,
                );
                result
            }
            // The mirror loop never ends.
            Either::Right(((), _)) => Ok(()),
        }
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
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use hex_literal::hex;
    use hopr_api::{
        node::ComponentStatus,
        types::{
            crypto::prelude::{ChainKeypair, Keypair},
            primitive::prelude::Address,
        },
    };

    use super::ChainAware;
    use crate::{
        strategy::{AtomicStrategyState, Strategy, StrategyState},
        testing::{
            BlokliTestClient, BlokliTestStateBuilder, ChainStatusControl, FullStateEmulator, LifecycleNode,
            TestChainConnector, create_test_blokli_connector,
        },
    };

    const POLL: Duration = Duration::from_millis(20);

    /// Counts how often it gets to work, and reports the state it was given.
    struct Counting {
        steps: Arc<AtomicUsize>,
        state: Arc<AtomicStrategyState>,
    }

    impl std::fmt::Display for Counting {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "Counting")
        }
    }

    #[async_trait::async_trait]
    impl Strategy for Counting {
        async fn run(&mut self) -> crate::errors::Result<()> {
            loop {
                self.steps.fetch_add(1, Ordering::Relaxed);
                futures_time::task::sleep(Duration::from_millis(5).into()).await;
            }
        }

        fn state_handle(&self) -> Arc<AtomicStrategyState> {
            self.state.clone()
        }
    }

    /// Does one step of work each time `tx` wakes it, independently of the mirror's own poll
    /// tick — so a test can simulate an event arriving between two status samples.
    struct EventDriven {
        rx: tokio::sync::mpsc::UnboundedReceiver<()>,
        steps: Arc<AtomicUsize>,
        state: Arc<AtomicStrategyState>,
    }

    impl std::fmt::Display for EventDriven {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "EventDriven")
        }
    }

    #[async_trait::async_trait]
    impl Strategy for EventDriven {
        async fn run(&mut self) -> crate::errors::Result<()> {
            while self.rx.recv().await.is_some() {
                self.steps.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }

        fn state_handle(&self) -> Arc<AtomicStrategyState> {
            self.state.clone()
        }
    }

    /// Fails on its very first poll, without ever touching its own state handle — models a
    /// strategy that errors out before completing a first tick (e.g. a subscription that fails at
    /// startup), leaving `inner_state` at whatever it was constructed with.
    struct FailsImmediately {
        state: Arc<AtomicStrategyState>,
    }

    impl std::fmt::Display for FailsImmediately {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "FailsImmediately")
        }
    }

    #[async_trait::async_trait]
    impl Strategy for FailsImmediately {
        async fn run(&mut self) -> crate::errors::Result<()> {
            Err(crate::errors::StrategyError::Other(anyhow::anyhow!("boom")))
        }

        fn state_handle(&self) -> Arc<AtomicStrategyState> {
            self.state.clone()
        }
    }

    type Node = LifecycleNode<Arc<TestChainConnector<BlokliTestClient<FullStateEmulator>>>>;

    struct Fixture {
        strategy: Option<ChainAware<Counting, Node>>,
        steps: Arc<AtomicUsize>,
        inner_state: Arc<AtomicStrategyState>,
        status: ChainStatusControl,
    }

    async fn fixture(initial: ComponentStatus) -> anyhow::Result<Fixture> {
        let keys = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))?;
        let module = Address::from([7u8; 20]);
        let client = BlokliTestStateBuilder::default()
            .with_hopr_network_chain_info("piz-palu-staging")
            .build_dynamic_client(module);
        let connector = Arc::new(create_test_blokli_connector(&keys, client, module).await?);
        let node = Arc::new(LifecycleNode::new(connector));
        let status = node.chain_status();
        status.set(initial);

        let steps = Arc::new(AtomicUsize::new(0));
        let inner_state = Arc::new(AtomicStrategyState::new(StrategyState::Running));
        let strategy = ChainAware::new(
            Counting {
                steps: steps.clone(),
                state: inner_state.clone(),
            },
            node,
        )
        .with_poll_interval(POLL);
        Ok(Fixture {
            strategy: Some(strategy),
            steps,
            inner_state,
            status,
        })
    }

    fn degraded() -> ComponentStatus {
        ComponentStatus::Degraded("chain writes are not being confirmed".into())
    }

    /// Lets the strategy run for a while and returns its state handle and a way to stop it.
    fn start(fixture: &mut Fixture) -> (Arc<AtomicStrategyState>, tokio::task::JoinHandle<()>) {
        let mut strategy = fixture.strategy.take().expect("not started yet");
        let state = strategy.state_handle();
        let task = tokio::spawn(async move {
            let _ = strategy.run().await;
        });
        (state, task)
    }

    #[tokio::test]
    async fn chain_aware_should_not_run_the_strategy_while_the_chain_is_not_ready() -> anyhow::Result<()> {
        let mut fx = fixture(degraded()).await?;
        let (_, task) = start(&mut fx);

        tokio::time::sleep(POLL * 10).await;
        let paused_at = fx.steps.load(Ordering::Relaxed);
        tokio::time::sleep(POLL * 10).await;

        assert_eq!(
            paused_at,
            fx.steps.load(Ordering::Relaxed),
            "a paused strategy must not do any work"
        );
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn chain_aware_should_resume_the_strategy_when_the_chain_is_ready_again() -> anyhow::Result<()> {
        let mut fx = fixture(degraded()).await?;
        let (_, task) = start(&mut fx);
        tokio::time::sleep(POLL * 5).await;
        assert_eq!(fx.steps.load(Ordering::Relaxed), 0, "nothing runs while paused");

        fx.status.reset();
        tokio::time::sleep(POLL * 10).await;

        assert!(
            fx.steps.load(Ordering::Relaxed) > 0,
            "the strategy must continue once the chain is ready"
        );
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn chain_aware_should_pause_a_running_strategy_when_the_chain_degrades() -> anyhow::Result<()> {
        let mut fx = fixture(ComponentStatus::Ready).await?;
        let (_, task) = start(&mut fx);
        tokio::time::sleep(POLL * 5).await;
        assert!(
            fx.steps.load(Ordering::Relaxed) > 0,
            "it works while the chain is ready"
        );

        fx.status.set(degraded());
        tokio::time::sleep(POLL * 4).await;
        let paused_at = fx.steps.load(Ordering::Relaxed);
        tokio::time::sleep(POLL * 10).await;

        assert_eq!(paused_at, fx.steps.load(Ordering::Relaxed));
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn chain_aware_reporting_only_should_keep_running_but_report_degraded() -> anyhow::Result<()> {
        let mut fx = fixture(degraded()).await?;
        fx.strategy = fx.strategy.take().map(ChainAware::reporting_only);
        let (state, task) = start(&mut fx);

        tokio::time::sleep(POLL * 10).await;

        assert!(
            fx.steps.load(Ordering::Relaxed) > 0,
            "a strategy that only reports must keep working"
        );
        assert_eq!(state.load(Ordering::Relaxed), StrategyState::Degraded);
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn chain_aware_should_report_degraded_while_the_chain_is_not_ready() -> anyhow::Result<()> {
        let mut fx = fixture(ComponentStatus::Ready).await?;
        let (state, task) = start(&mut fx);
        assert_eq!(state.load(Ordering::Relaxed), StrategyState::Running);

        fx.status.set(degraded());
        tokio::time::sleep(POLL * 5).await;
        assert_eq!(state.load(Ordering::Relaxed), StrategyState::Degraded);

        fx.status.reset();
        tokio::time::sleep(POLL * 5).await;
        assert_eq!(state.load(Ordering::Relaxed), StrategyState::Running);
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn chain_aware_should_keep_the_more_severe_state_of_the_strategy_itself() -> anyhow::Result<()> {
        let mut fx = fixture(ComponentStatus::Ready).await?;
        let (state, task) = start(&mut fx);

        fx.inner_state.store(StrategyState::Failed, Ordering::Relaxed);
        tokio::time::sleep(POLL * 5).await;

        assert_eq!(
            state.load(Ordering::Relaxed),
            StrategyState::Failed,
            "a ready chain must not hide the strategy's own state"
        );
        task.abort();
        Ok(())
    }

    /// Regression (review, @NumberFour8): `run()` returning an error does not, by itself, mean
    /// the inner strategy ever published `Failed` to its own state handle — a strategy that fails
    /// before completing a first tick (e.g. a subscription erroring at startup) never gets the
    /// chance. `ChainAware` must still publish `Failed` in that case, not whatever `inner_state`
    /// happened to be constructed with.
    #[tokio::test]
    async fn chain_aware_should_publish_failed_when_run_returns_an_error_directly() -> anyhow::Result<()> {
        let keys = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))?;
        let module = Address::from([7u8; 20]);
        let client = BlokliTestStateBuilder::default()
            .with_hopr_network_chain_info("piz-palu-staging")
            .build_dynamic_client(module);
        let connector = Arc::new(create_test_blokli_connector(&keys, client, module).await?);
        let node = Arc::new(LifecycleNode::new(connector));
        node.chain_status().set(ComponentStatus::Ready);

        let inner_state = Arc::new(AtomicStrategyState::new(StrategyState::Running));
        let mut strategy = ChainAware::new(FailsImmediately { state: inner_state }, node).with_poll_interval(POLL);
        let state = strategy.state_handle();

        let result = strategy.run().await;
        assert!(result.is_err(), "the inner strategy's error must propagate");
        assert_eq!(
            state.load(Ordering::Relaxed),
            StrategyState::Failed,
            "an error from run() must publish Failed even if inner_state was never updated"
        );
        Ok(())
    }

    /// A sampled `open` flag can be up to one `poll_interval` stale: new work (an event) arriving
    /// just after the chain degrades, but before the next sample, must still be refused.
    #[tokio::test]
    async fn chain_aware_should_read_live_status_before_admitting_new_work() -> anyhow::Result<()> {
        let keys = ChainKeypair::from_secret(&hex!(
            "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
        ))?;
        let module = Address::from([7u8; 20]);
        let client = BlokliTestStateBuilder::default()
            .with_hopr_network_chain_info("piz-palu-staging")
            .build_dynamic_client(module);
        let connector = Arc::new(create_test_blokli_connector(&keys, client, module).await?);
        let node = Arc::new(LifecycleNode::new(connector));
        let status = node.chain_status();
        status.set(ComponentStatus::Ready);

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let steps = Arc::new(AtomicUsize::new(0));
        let inner_state = Arc::new(AtomicStrategyState::new(StrategyState::Running));
        let mut strategy = ChainAware::new(
            EventDriven {
                rx,
                steps: steps.clone(),
                state: inner_state,
            },
            node,
        )
        .with_poll_interval(POLL);

        let task = tokio::spawn(async move {
            let _ = strategy.run().await;
        });

        // Let the strategy admit and park waiting on `rx` while the chain is still ready.
        tokio::time::sleep(POLL / 2).await;

        // The chain degrades, then (well inside the sampling window) an event arrives that
        // would have been safe to admit a moment ago.
        status.set(degraded());
        tx.send(())?;
        tokio::time::sleep(Duration::from_millis(2)).await;

        assert_eq!(
            steps.load(Ordering::Relaxed),
            0,
            "a live status read must refuse work queued right after the chain degrades, not the last sampled one"
        );

        // Recovery: the queued event is still there, and the timer wakes the runner to retry.
        status.reset();
        tokio::time::sleep(POLL * 5).await;
        assert_eq!(
            steps.load(Ordering::Relaxed),
            1,
            "the buffered work runs once the chain is ready again"
        );

        task.abort();
        Ok(())
    }
}
