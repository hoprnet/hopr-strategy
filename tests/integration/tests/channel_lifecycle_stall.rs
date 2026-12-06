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
//! an on-chain change the strategy can observe, is what frees budget again.

use std::{sync::Arc, time::Duration};

use anyhow::Result;
use bytesize::ByteSize;
use hopr_api::{
    graph::{
        NetworkGraphWrite,
        traits::{EdgeObservableWrite, EdgeWeightType},
    },
    types::primitive::prelude::Address,
};
use hopr_network_graph::ChannelGraph;
use hopr_strategy::{
    channel_lifecycle::{ChannelLifecycleConfig, ChannelLifecycleStrategy},
    testing::{ChainOp, Fault, LifecycleNode, test_offchain_key},
};
use hopr_strategy_integration_tests::{
    fixtures::{IntegrationFixture, integration_fixture as fixture, poll_until},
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

/// Healthy pings on every relay edge, so each relay clears the open-eligibility gate.
fn observe_relays(source: Address, relays: &[Address]) -> ChannelGraph {
    let me = test_offchain_key(&source);
    let graph = ChannelGraph::new(me);
    for relay in relays {
        graph.upsert_edge(&me, &test_offchain_key(relay), |obs| {
            obs.record(EdgeWeightType::Connected(true));
            for _ in 0..5 {
                obs.record(EdgeWeightType::Immediate(Ok(Duration::from_millis(30))));
            }
        });
    }
    graph
}

fn stalled_chain_config() -> ChannelLifecycleConfig {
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

/// With a channel-less node, healthy relays to open to and a write path that never answers, the number of spending
/// writes submitted must stop at the action budget instead of growing with every lease period.
///
/// `Fault::Hang` on submission stands in for the production silence: the real connector returns a tracking timeout
/// after its own limit, which the strategy treats the same way, as an outcome that frees the slot.
#[rstest]
#[test_log::test(tokio::test)]
async fn strategy_should_not_exceed_its_budget_of_spending_writes_while_no_write_resolves(
    fixture: IntegrationFixture,
) -> Result<()> {
    let timeouts = fixture.timeouts();
    let [source] = fixture.claim_accounts::<1>();
    let relays = fixture.claim_accounts::<RELAYS>();
    let relay_addrs: Vec<Address> = relays.iter().map(|relay| relay.address).collect();

    let scenario = fixture
        .chain_with_channels(&source, &[], &relays.iter().collect::<Vec<_>>())
        .await?;
    for relay in &relay_addrs {
        scenario.network.connect(relay);
    }
    let graph = observe_relays(source.address, &relay_addrs);

    // From the first tick on, nothing the strategy submits ever comes back and no on-chain state changes.
    let faults = scenario.connector.faults();
    faults.set(ChainOp::OpenChannel, Fault::Hang);
    faults.set(ChainOp::FundChannel, Fault::Hang);

    let node = Arc::new(LifecycleNode::with_views(
        scenario.connector.clone(),
        graph,
        scenario.network.clone(),
    ));
    let mut strategy = ChannelLifecycleStrategy::new(stalled_chain_config()).build(node)?;
    let handle = StrategyTask::spawn_logged(async move { strategy.run().await });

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

    anyhow::ensure!(!handle.is_finished(), "channel-lifecycle strategy exited unexpectedly");
    handle.stop().await;
    Ok(())
}
