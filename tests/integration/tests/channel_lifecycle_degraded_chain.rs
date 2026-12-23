//! The channel-lifecycle strategy must stop its chain actions while the chain reports itself degraded.
//!
//! When Blokli stops confirming writes, every write the strategy starts stays unresolved and no on-chain state
//! changes. A slot lease exists so that one lost answer cannot disable an operation forever, so it expires and the
//! slot is reused, and the strategy keeps submitting new opens and top-ups for as long as the silence lasts. Every
//! one of them can still land once the chain recovers.
//!
//! Observed in production (hoprnet/blokli#723): one node got no transaction confirmed for about 12 hours while the
//! strategy logged 5,470 tracking timeouts, then roughly 3,150 queued transactions landed within four hours, funding
//! 118 channels against a target of 20 and moving 56.5k wxHOPR out of the Safe.
//!
//! Detecting that is the chain connector's job: it reports `Degraded` through its component status while writes keep
//! timing out (hoprnet/hopr-impls#157). The strategy's job, asserted here, is to act on what the chain reports: no
//! open, top-up, close or finalization is submitted while the status is not `Ready`, the strategy reports itself
//! `Degraded`, and everything resumes when the chain is `Ready` again. The tests assume the chain reports its status
//! correctly; the connector's own tests cover that it does.

use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use anyhow::Result;
use bytesize::ByteSize;
use hopr_api::{
    chain::ChainReadChannelOperations,
    graph::{
        NetworkGraphWrite,
        traits::{EdgeObservableWrite, EdgeWeightType},
    },
    node::ComponentStatus,
    types::{
        internal::prelude::ChannelStatus,
        primitive::prelude::{Address, HoprBalance},
    },
};
use hopr_network_graph::ChannelGraph;
use hopr_strategy::{
    channel_lifecycle::{ChannelLifecycleConfig, ChannelLifecycleStrategy},
    strategy::{AtomicStrategyState, StrategyState},
    testing::{ChainFaults, ChainOp, ChainStatusControl, Fault, LifecycleNode, test_offchain_key},
};
use hopr_strategy_integration_tests::{
    fixtures::{IntegrationFixture, RecoveryScenario, TestAccount, integration_fixture as fixture, poll_until},
    task::StrategyTask,
};
use rstest::rstest;

const TICK: Duration = Duration::from_millis(50);

/// Short on purpose: the behaviour under test begins when leases expire, so several lease periods must fit in the
/// observation window.
const LEASE: Duration = Duration::from_millis(300);

/// Lease periods the chain stays silent for.
const LEASE_PERIODS: u32 = 6;

const BUDGET: usize = 3;

/// More healthy candidates than the budget, so the open pass always has another peer to try.
const RELAYS: usize = 12;

const READ_BUDGET: Duration = Duration::from_millis(200);

/// Healthy pings on every peer edge, so each peer clears the open-eligibility gate.
fn observe_peers(source: Address, peers: &[Address]) -> ChannelGraph {
    let me = test_offchain_key(&source);
    let graph = ChannelGraph::new(me);
    for peer in peers {
        graph.upsert_edge(&me, &test_offchain_key(peer), |obs| {
            obs.record(EdgeWeightType::Connected(true));
            for _ in 0..5 {
                obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(30))));
            }
        });
    }
    graph
}

fn degraded_chain_config() -> ChannelLifecycleConfig {
    let mut cfg = ChannelLifecycleConfig {
        tick_interval: TICK,
        jitter: Duration::ZERO,
        ..Default::default()
    };
    cfg.population.min_open_channels = 1;
    cfg.population.target_open_channels = RELAYS;
    cfg.funding.initial_capacity = ByteSize::b(1); // ~3 wxHOPR
    cfg.proactive_funding.enabled = false;
    cfg.finalizer.enabled = false;
    cfg.concurrency.max_concurrent_actions = BUDGET;
    cfg.concurrency.action_lease_timeout = LEASE;
    cfg.concurrency.chain_read_timeout = READ_BUDGET;
    cfg
}

/// A running strategy on a chain the test can make unhealthy.
struct Running {
    scenario: RecoveryScenario,
    state: Arc<AtomicStrategyState>,
    status: ChainStatusControl,
    handle: StrategyTask<()>,
}

impl Running {
    fn state(&self) -> StrategyState {
        self.state.load(Ordering::Relaxed)
    }

    fn faults(&self) -> Arc<ChainFaults> {
        self.scenario.connector.faults()
    }

    /// The writes of every kind submitted so far.
    fn writes(&self) -> usize {
        let faults = self.faults();
        [ChainOp::OpenChannel, ChainOp::FundChannel, ChainOp::CloseChannel]
            .into_iter()
            .map(|op| faults.calls(op))
            .sum()
    }
}

/// Starts the strategy on a node with `channels` already open and `peers` to open to. The chain reports `status`
/// from before the first tick, and `submit_fault` applies to every open and top-up.
///
/// `Fault::Hang` models an RPC that neither answers nor times out: the submitted task stays parked
/// forever, so only the lease sweeper ever frees its slot. This exercises lease expiry only, not the
/// production timeout: a real tracking timeout completes the future with an error and frees the slot
/// through the ordinary confirmation path instead, the moment it happens rather than only once the
/// lease sweeper next runs.
async fn start(
    fixture: &IntegrationFixture,
    source: &TestAccount,
    channels: &[(&TestAccount, HoprBalance)],
    peers: &[TestAccount],
    cfg: ChannelLifecycleConfig,
    submit_fault: Fault,
    status: ComponentStatus,
) -> Result<Running> {
    let peer_addrs: Vec<Address> = peers.iter().map(|peer| peer.address).collect();

    let scenario = fixture
        .chain_with_channels(source, channels, &peers.iter().collect::<Vec<_>>())
        .await?;
    for peer in channels
        .iter()
        .map(|(peer, _)| peer.address)
        .chain(peer_addrs.iter().copied())
    {
        scenario.network.connect(&peer);
    }
    let graph = observe_peers(source.address, &peer_addrs);

    let faults = scenario.connector.faults();
    faults.set(ChainOp::OpenChannel, submit_fault);
    faults.set(ChainOp::FundChannel, submit_fault);

    let node = Arc::new(LifecycleNode::with_views(
        scenario.connector.clone(),
        graph,
        scenario.network.clone(),
    ));
    let chain_status = node.chain_status();
    chain_status.set(status);
    let mut strategy = ChannelLifecycleStrategy::new(cfg).build(node)?;
    let state = strategy.state_handle();
    let handle = StrategyTask::spawn_logged(async move { strategy.run().await });

    Ok(Running {
        scenario,
        state,
        status: chain_status,
        handle,
    })
}

fn degraded() -> ComponentStatus {
    ComponentStatus::Degraded("chain writes are not being confirmed".into())
}

/// Polls for any channel from `source` to one of `peers` being open.
fn any_channel_open(
    scenario: &RecoveryScenario,
    source: Address,
    peers: &[TestAccount],
) -> impl FnMut() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<Address>>> + Send>> {
    let connector = scenario.connector.clone();
    let peers: Vec<Address> = peers.iter().map(|peer| peer.address).collect();
    move || {
        let connector = connector.clone();
        let peers = peers.clone();
        Box::pin(async move {
            for peer in peers {
                let channel = connector.channel_by_parties(&source, &peer)?;
                if channel.is_some_and(|c| c.status == ChannelStatus::Open) {
                    return Ok(Some(peer));
                }
            }
            Ok(None)
        })
    }
}

/// While the chain reports itself degraded, nothing is submitted: not an open, a top-up, a close or a finalization.
/// The chain here answers every write, so only the reported status holds the strategy back.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_submit_no_write_while_the_chain_reports_degraded(fixture: IntegrationFixture) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source, underfunded, weak] = fixture.claim_accounts::<3>();
    let relays = fixture.claim_accounts::<RELAYS>();

    let mut cfg = degraded_chain_config();
    // Everything the strategy can do is on offer: a top-up (the 1 wxHOPR channel is below the lower threshold), opens
    // (below the target), and a close once the weak peer drops off the network (no startup grace).
    cfg.funding.lower_capacity_threshold = ByteSize::b(1);
    cfg.funding.topup_capacity = ByteSize::b(1);
    cfg.restart.startup_observation_period = Duration::ZERO;
    cfg.restart.startup_close_grace_period = Duration::ZERO;
    cfg.closure.close_after_disconnected_ticks = 1;

    let running = start(
        &fixture,
        &source,
        &[(&underfunded, "1 wxHOPR".parse()?), (&weak, "1 wxHOPR".parse()?)],
        &relays,
        cfg,
        Fault::None,
        degraded(),
    )
    .await?;

    // The strategy reports it is not acting, and keeps doing so over many ticks.
    let state = running.state.clone();
    poll_until("strategy reports degraded", timeouts.action, TICK, || {
        let state = state.clone();
        async move { Ok((state.load(Ordering::Relaxed) == StrategyState::Degraded).then_some(())) }
    })
    .await?;
    running.scenario.network.disconnect(&weak.address);
    tokio::time::sleep(TICK * 30).await;

    assert_eq!(
        running.writes(),
        0,
        "no open, top-up or close may be submitted while the chain reports degraded"
    );
    assert_eq!(running.state(), StrategyState::Degraded);

    anyhow::ensure!(
        !running.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    running.handle.stop().await;
    Ok(())
}

/// The pause ends with the chain's report: once it is `Ready` again the strategy opens channels and reports
/// `Running`.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_resume_writing_when_the_chain_reports_ready_again(fixture: IntegrationFixture) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source] = fixture.claim_accounts::<1>();
    let relays = fixture.claim_accounts::<RELAYS>();
    // One channel is the whole target: the test Safe holds little, and a strategy that keeps opening runs
    // out of it and reports `Degraded` for that reason, which would hide the state this test looks for.
    let mut cfg = degraded_chain_config();
    cfg.population.target_open_channels = 1;
    // `degraded_chain_config` only shrinks `initial_capacity`; `lower_capacity_threshold` stays at its
    // (far larger) production default, so the channel this test opens reads as below it on the very next
    // tick. The fund pass then chases the also-default, far larger `topup_capacity`, which this Safe can
    // never afford, and reports `Degraded` again for that unrelated reason — racing this test's own
    // poll for "resumed". Zero disables the fund pass's lower-threshold check entirely (a zero capacity
    // resolves to a zero balance, which nothing can read as still needing a top-up), so this test is left
    // to observe only the recovery it names.
    cfg.funding.lower_capacity_threshold = ByteSize::b(0);
    let running = start(&fixture, &source, &[], &relays, cfg, Fault::None, degraded()).await?;

    tokio::time::sleep(TICK * 10).await;
    anyhow::ensure!(
        running.writes() == 0,
        "nothing may be written while the chain is degraded"
    );

    running.status.reset();

    let any_open = any_channel_open(&running.scenario, source.address, &relays);
    poll_until(
        "a channel opened once the chain was ready",
        timeouts.action,
        TICK,
        any_open,
    )
    .await?;
    // The state is published at the end of a tick, a moment after the first open lands.
    let state = running.state.clone();
    poll_until("strategy reports running again", timeouts.action, TICK, || {
        let state = state.clone();
        async move { Ok((state.load(Ordering::Relaxed) == StrategyState::Running).then_some(())) }
    })
    .await?;

    anyhow::ensure!(
        !running.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    running.handle.stop().await;
    Ok(())
}

/// The production scenario: the chain stops answering writes, the connector notices after a few of them and reports
/// degraded. From then on the strategy submits nothing more, however many lease periods pass, so no backlog
/// builds up to land when the chain recovers.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_stop_submitting_once_the_chain_reports_that_its_writes_stalled(
    fixture: IntegrationFixture,
) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source] = fixture.claim_accounts::<1>();
    let relays = fixture.claim_accounts::<RELAYS>();
    let running = start(
        &fixture,
        &source,
        &[],
        &relays,
        degraded_chain_config(),
        Fault::Hang,
        ComponentStatus::Ready,
    )
    .await?;
    let faults = running.faults();

    // The first writes are submitted and never answer. The connector would report after its threshold: here, once
    // the action budget of writes is out.
    let observed = faults.clone();
    poll_until("writes submitted into the silence", timeouts.action, TICK, || {
        let faults = observed.clone();
        async move { Ok((faults.calls(ChainOp::OpenChannel) >= BUDGET).then_some(())) }
    })
    .await?;
    running.status.set(degraded());
    let submitted = running.writes();

    // Several lease periods pass; every lease expires at least once.
    tokio::time::sleep(LEASE * LEASE_PERIODS).await;

    // Proof the strategy is still actively ticking at this point, not merely that its last known
    // output (no new writes) has not changed: a runner parked forever right after its first degraded
    // tick would show exactly the same "no new writes" result while already dead in all but name.
    let reads_after_lease_periods = running.status.reads();
    poll_until(
        "a tick observed after every lease period elapsed",
        timeouts.action,
        TICK,
        || {
            let status = running.status.clone();
            async move { Ok((status.reads() > reads_after_lease_periods).then_some(())) }
        },
    )
    .await?;

    assert_eq!(
        running.writes(),
        submitted,
        "{} more writes were submitted over {LEASE_PERIODS} lease periods after the chain reported degraded",
        running.writes() - submitted
    );
    assert_eq!(running.state(), StrategyState::Degraded);

    anyhow::ensure!(
        !running.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    running.handle.stop().await;
    Ok(())
}

/// Combined regression (review, @NumberFour8): the other tests above each start a fresh node and
/// exercise one pass (open/top-up here, finalize in the crate's own unit tests, which also each start
/// fresh and run a single tick), so a finalize dispatch left refused but with its lease stranded across
/// a degraded-to-ready transition could slip through. Here the same channel, on the same node, crosses
/// that transition: closed into its notice period while the chain is healthy, held through a degraded
/// spell with zero finalize calls, then actually finalized once the chain is ready again — which it
/// could not be if the earlier refusal had left its lease stranded.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_finalize_the_same_channel_across_a_degraded_to_ready_transition(
    fixture: IntegrationFixture,
) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source, destination] = fixture.claim_accounts::<2>();

    let mut cfg = degraded_chain_config();
    // Nothing to keep open and nothing to open: only close and finalize run.
    cfg.population.min_open_channels = 0;
    cfg.population.target_open_channels = 0;
    cfg.restart.startup_observation_period = Duration::ZERO;
    cfg.restart.startup_close_grace_period = Duration::ZERO;
    cfg.closure.close_when_drained_below = "2 wxHOPR".parse()?;
    // Unaffordable, so the fund pass skips this channel instead of competing with the close pass for
    // its lease.
    cfg.funding.topup_capacity = ByteSize::b(u64::MAX);
    cfg.finalizer.enabled = true;
    // Finalize as soon as the notice period's own deadline passes, with no further wait.
    cfg.finalizer.max_closure_overdue = Duration::ZERO;

    let running = start(
        &fixture,
        &source,
        &[(&destination, "1 wxHOPR".parse()?)],
        &[],
        cfg,
        Fault::None,
        ComponentStatus::Ready,
    )
    .await?;
    let connector = running.scenario.connector.clone();

    // The chain is still healthy: the close pass runs normally and the channel enters its notice
    // period.
    poll_until("channel enters its notice period", timeouts.action, TICK, || {
        let connector = connector.clone();
        async move {
            Ok(connector
                .channel_by_parties(&source.address, &destination.address)?
                .is_some_and(|c| matches!(c.status, ChannelStatus::PendingToClose(_)))
                .then_some(()))
        }
    })
    .await?;

    let faults = running.faults();
    let closes_before_degraded = faults.calls(ChainOp::CloseChannel);

    running.status.set(degraded());
    let state = running.state.clone();
    poll_until("strategy reports degraded", timeouts.action, TICK, || {
        let state = state.clone();
        async move { Ok((state.load(Ordering::Relaxed) == StrategyState::Degraded).then_some(())) }
    })
    .await?;

    tokio::time::sleep(TICK * 20).await;
    assert_eq!(
        faults.calls(ChainOp::CloseChannel),
        closes_before_degraded,
        "no finalize close may be submitted while the chain reports degraded"
    );

    running.status.reset();

    // Only possible if the finalize lease the degraded ticks refused to use was actually left free,
    // not stranded, across the transition.
    poll_until(
        "the channel is closed once the chain is ready again",
        timeouts.action,
        TICK,
        || {
            let connector = connector.clone();
            async move {
                Ok(connector
                    .channel_by_parties(&source.address, &destination.address)?
                    .is_some_and(|c| c.status == ChannelStatus::Closed)
                    .then_some(()))
            }
        },
    )
    .await?;

    anyhow::ensure!(
        !running.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    running.handle.stop().await;
    Ok(())
}
