//! A silent chain write path must not make the strategy queue ever more spending writes.
//!
//! When the chain stops answering (a transaction is accepted but its outcome never comes back, or comes back as a
//! tracking timeout), every write the strategy starts stays unresolved and no on-chain state changes. A slot lease
//! exists so that one lost answer cannot disable an operation forever, so it expires and the slot is reused. Reused
//! slots mean the strategy keeps submitting new opens and top-ups for as long as the silence lasts, and every one of
//! them can still land once the chain recovers.
//!
//! Observed in production (hoprnet/blokli#723): one node got no transaction confirmed for about 12 hours while the
//! strategy logged 5,470 tracking timeouts, then roughly 3,150 queued transactions landed within four hours, funding
//! 118 channels against a target of 20 and moving 56.5k wxHOPR out of the Safe.
//!
//! The contract asserted here: while no write has resolved, the strategy keeps at most `max_concurrent_actions`
//! spending writes (open or fund) outstanding in total, however many lease periods pass. A write that resolves, or
//! an on-chain change the strategy can observe, is what frees budget again. A write that fails to submit queued
//! nothing and does not count. Closes and finalizations are never held back.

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
    types::{
        internal::prelude::ChannelStatus,
        primitive::prelude::{Address, HoprBalance},
    },
};
use hopr_network_graph::ChannelGraph;
use hopr_strategy::{
    channel_lifecycle::{ChannelLifecycleConfig, ChannelLifecycleStrategy},
    strategy::{AtomicStrategyState, StrategyState},
    testing::{ChainOp, Fault, LifecycleNode, test_offchain_key},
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

/// Far longer than any test, so no probe write is admitted unless a test asks for one.
const NO_PROBE: Duration = Duration::from_secs(3600);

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

fn stalled_chain_config(probe_interval: Duration) -> ChannelLifecycleConfig {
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
    cfg.stall_mitigation.initial_backoff = probe_interval;
    cfg.stall_mitigation.max_backoff = probe_interval;
    cfg.concurrency.chain_read_timeout = READ_BUDGET;
    cfg
}

/// A running strategy on a chain that does not answer its opens and top-ups.
struct SilentChain {
    scenario: RecoveryScenario,
    state: Arc<AtomicStrategyState>,
    handle: StrategyTask<()>,
}

impl SilentChain {
    fn state(&self) -> StrategyState {
        self.state.load(Ordering::Relaxed)
    }
}

/// Starts the strategy on a node with `channels` already open and `peers` to open to, with `submit_fault` on every
/// open and top-up from the first tick on.
///
/// `Fault::Hang` stands in for the production silence: the real connector returns a tracking timeout after its own
/// limit, which the strategy treats the same way, as an outcome that frees the slot. `Fault::Fail` is a submission
/// that errors outright.
async fn start_on_silent_chain(
    fixture: &IntegrationFixture,
    source: &TestAccount,
    channels: &[(&TestAccount, HoprBalance)],
    peers: &[TestAccount],
    cfg: ChannelLifecycleConfig,
    submit_fault: Fault,
) -> Result<SilentChain> {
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
    let mut strategy = ChannelLifecycleStrategy::new(cfg).build(node)?;
    let state = strategy.state_handle();
    let handle = StrategyTask::spawn_logged(async move { strategy.run().await });

    Ok(SilentChain {
        scenario,
        state,
        handle,
    })
}

/// Waits until the strategy reports that it is holding back spending writes.
///
/// The hold shows once a write is actually refused, which takes a lease period: until then the budget is merely
/// full. A channel that is already open on the chain also announces itself with a `ChannelOpened` event at start,
/// which is real progress and gives the budget back once, so counting writes from the first call would be off by
/// one budget.
async fn wait_until_holding_back(silent: &SilentChain, timeout: Duration) -> Result<()> {
    let state = silent.state.clone();
    poll_until("strategy holding back spending writes", timeout, TICK, || {
        let state = state.clone();
        async move { Ok((state.load(Ordering::Relaxed) == StrategyState::Degraded).then_some(())) }
    })
    .await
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

/// With a channel-less node, healthy relays to open to and a write path that never answers, the number of spending
/// writes submitted must stop at the action budget instead of growing with every lease period, and the strategy
/// must say so.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_not_exceed_its_budget_of_spending_writes_while_no_write_resolves(
    fixture: IntegrationFixture,
) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source] = fixture.claim_accounts::<1>();
    let relays = fixture.claim_accounts::<RELAYS>();
    let silent = start_on_silent_chain(
        &fixture,
        &source,
        &[],
        &relays,
        stalled_chain_config(NO_PROBE),
        Fault::Hang,
    )
    .await?;
    let faults = silent.scenario.connector.faults();

    // The first ticks fill the budget with opens.
    let observed = faults.clone();
    poll_until("open budget filled", timeouts.action, TICK, || {
        let faults = observed.clone();
        async move { Ok((faults.calls(ChainOp::OpenChannel) >= BUDGET).then_some(())) }
    })
    .await?;

    // The chain stays silent while several lease periods pass and every lease expires at least once.
    tokio::time::sleep(LEASE * LEASE_PERIODS).await;

    let opens = faults.calls(ChainOp::OpenChannel);
    let funds = faults.calls(ChainOp::FundChannel);
    assert!(
        opens + funds <= BUDGET,
        "{opens} opens and {funds} funds were submitted over {LEASE_PERIODS} lease periods of chain silence; no write \
         resolved, so no more than the action budget of {BUDGET} may be outstanding"
    );
    assert_eq!(
        silent.state(),
        StrategyState::Degraded,
        "a strategy that is holding back opens and top-ups must report it, and must still be ticking"
    );

    anyhow::ensure!(
        !silent.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    silent.handle.stop().await;
    Ok(())
}

/// The same holds for top-ups: an underfunded channel whose funding never answers is not funded again every time
/// the lease expires. One unresolved write per channel is all the strategy submits, however long the silence.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_not_exceed_its_budget_of_top_ups_while_no_write_resolves(
    fixture: IntegrationFixture,
) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source, peer] = fixture.claim_accounts::<2>();

    let mut cfg = stalled_chain_config(NO_PROBE);
    // One channel is the whole target, so only the fund pass has anything to do.
    cfg.population.min_open_channels = 1;
    cfg.population.target_open_channels = 1;
    cfg.funding.lower_capacity_threshold = ByteSize::b(1); // 1 packet -> 3 wxHOPR, above the 1 wxHOPR stake
    cfg.funding.topup_capacity = ByteSize::b(1);

    let silent = start_on_silent_chain(
        &fixture,
        &source,
        &[(&peer, "1 wxHOPR".parse()?)],
        &[],
        cfg,
        Fault::Hang,
    )
    .await?;
    let faults = silent.scenario.connector.faults();

    // The one top-up is submitted, and the strategy starts holding back once it wants to repeat it.
    wait_until_holding_back(&silent, timeouts.action).await?;
    let submitted = faults.calls(ChainOp::FundChannel);
    anyhow::ensure!(submitted >= 1, "no top-up was ever submitted, so nothing was held back");

    // The chain stays silent while several lease periods pass; no further top-up may go out.
    tokio::time::sleep(LEASE * LEASE_PERIODS).await;

    let funds = faults.calls(ChainOp::FundChannel);
    assert_eq!(
        funds,
        submitted,
        "{} more top-ups were submitted for one channel over {LEASE_PERIODS} lease periods of chain silence; its \
         first write never resolved, so the strategy must not repeat it",
        funds - submitted
    );

    anyhow::ensure!(
        !silent.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    silent.handle.stop().await;
    Ok(())
}

/// Holding back must not be permanent: once the chain answers again, the next probe write resolves, which lifts the
/// hold, and the strategy opens channels again. Without the probe a node that lost every answer would stay idle
/// until it restarted.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_resume_opening_channels_when_the_chain_answers_again(
    fixture: IntegrationFixture,
) -> Result<()> {
    const PROBE_INTERVAL: Duration = Duration::from_millis(600);

    let timeouts = fixture.timeouts();
    let [source] = fixture.claim_accounts::<1>();
    let relays = fixture.claim_accounts::<RELAYS>();
    let silent = start_on_silent_chain(
        &fixture,
        &source,
        &[],
        &relays,
        stalled_chain_config(PROBE_INTERVAL),
        Fault::Hang,
    )
    .await?;
    let faults = silent.scenario.connector.faults();

    // The budget fills and the guard starts holding back.
    let observed = faults.clone();
    poll_until("open budget filled", timeouts.action, TICK, || {
        let faults = observed.clone();
        async move { Ok((faults.calls(ChainOp::OpenChannel) >= BUDGET).then_some(())) }
    })
    .await?;

    // The chain recovers. Only a probe can find that out: every slot the silent writes held is still taken or
    // expired, and no event or confirmation will ever arrive for them.
    faults.clear(ChainOp::OpenChannel);
    faults.clear(ChainOp::FundChannel);

    let any_open = any_channel_open(&silent.scenario, source.address, &relays);
    poll_until(
        "a channel opened after the chain recovered",
        timeouts.action,
        TICK,
        any_open,
    )
    .await?;

    anyhow::ensure!(
        !silent.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    silent.handle.stop().await;
    Ok(())
}

/// A write that fails to submit queued nothing, so it says nothing about whether the chain answers and must not
/// hold back a healthy node: a few transient submission errors at the start are followed by a normal open as soon
/// as the error clears, with no probe interval to wait for.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_not_hold_back_after_writes_that_failed_to_submit(fixture: IntegrationFixture) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source] = fixture.claim_accounts::<1>();
    let relays = fixture.claim_accounts::<RELAYS>();
    let silent = start_on_silent_chain(
        &fixture,
        &source,
        &[],
        &relays,
        stalled_chain_config(NO_PROBE),
        Fault::Fail,
    )
    .await?;
    let faults = silent.scenario.connector.faults();

    // More failed submissions than the budget, which would hold the node if they counted.
    let observed = faults.clone();
    poll_until("more failed submissions than the budget", timeouts.action, TICK, || {
        let faults = observed.clone();
        async move { Ok((faults.calls(ChainOp::OpenChannel) > BUDGET).then_some(())) }
    })
    .await?;

    faults.clear(ChainOp::OpenChannel);
    faults.clear(ChainOp::FundChannel);

    let any_open = any_channel_open(&silent.scenario, source.address, &relays);
    poll_until(
        "a channel opened once submission worked",
        timeouts.action,
        TICK,
        any_open,
    )
    .await?;

    anyhow::ensure!(
        !silent.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    silent.handle.stop().await;
    Ok(())
}

/// Closing returns funds, so it is never held back. A channel to a peer that drops off the network is closed while
/// opens and top-ups are being held back, and the close must go out.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_still_close_channels_while_holding_back_spending_writes(
    fixture: IntegrationFixture,
) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source, weak] = fixture.claim_accounts::<2>();
    let relays = fixture.claim_accounts::<RELAYS>();

    let mut cfg = stalled_chain_config(NO_PROBE);
    // Nothing to keep open, nothing selected for closing by stake, no top-up affordable, no startup grace: only
    // the connectivity trigger below can close the channel, and only the open pass can spend.
    cfg.population.min_open_channels = 0;
    cfg.restart.startup_observation_period = Duration::ZERO;
    cfg.restart.startup_close_grace_period = Duration::ZERO;
    cfg.closure.close_when_drained_below = "0 wxHOPR".parse()?;
    cfg.closure.close_after_disconnected_ticks = 1;
    cfg.funding.topup_capacity = ByteSize::b(u64::MAX);

    let silent = start_on_silent_chain(
        &fixture,
        &source,
        &[(&weak, "1 wxHOPR".parse()?)],
        &relays,
        cfg,
        Fault::Hang,
    )
    .await?;
    let faults = silent.scenario.connector.faults();

    // Opens hang and the guard starts holding back.
    let observed = faults.clone();
    poll_until("open budget filled", timeouts.action, TICK, || {
        let faults = observed.clone();
        async move { Ok((faults.calls(ChainOp::OpenChannel) >= BUDGET).then_some(())) }
    })
    .await?;
    wait_until_holding_back(&silent, timeouts.action).await?;
    anyhow::ensure!(
        faults.calls(ChainOp::CloseChannel) == 0,
        "the channel must still be open while the hold begins, or this test proves nothing"
    );

    // The peer drops off the network: the close pass now wants this channel gone.
    silent.scenario.network.disconnect(&weak.address);

    let observed = faults.clone();
    poll_until("channel close submitted during the hold", timeouts.action, TICK, || {
        let faults = observed.clone();
        async move { Ok((faults.calls(ChainOp::CloseChannel) >= 1).then_some(())) }
    })
    .await?;

    anyhow::ensure!(
        !silent.handle.is_finished(),
        "channel-lifecycle strategy exited unexpectedly"
    );
    silent.handle.stop().await;
    Ok(())
}
