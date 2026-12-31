# hopr-strategy

Contains implementations of different HOPR strategies

Part of the [HOPR](https://hoprnet.org/) protocol implementation.

## Strategies

Each strategy is gated behind its own Cargo feature, so a consumer compiles only what it runs.

| strategy          | module              | feature                      |
| ----------------- | ------------------- | ---------------------------- |
| Multi / passive   | `strategy`          | _(always available)_         |
| Auto approval     | `auto_approval`     | `strategy-auto-approval`     |
| Auto funding      | `auto_funding`      | `strategy-auto-funding`      |
| Auto redeeming    | `auto_redeeming`    | `strategy-auto-redeeming`    |
| Closure finalizer | `channel_finalizer` | `strategy-closure-finalizer` |
| Channel lifecycle | `channel_lifecycle` | `strategy-channel-lifecycle` |
| PIX               | `pix`               | `strategy-pix`               |

`MultiStrategy` runs any combination of them concurrently, and accepts strategies defined outside this crate.

Auto funding and Closure finalizer are legacy strategies superseded by Channel lifecycle (`strategy-channel-lifecycle`). They remain
available for existing consumers and configurations. New integrations should use Channel lifecycle, which also manages channel opening and
retirement; migration requires reviewing its funding, population and closure settings rather than renaming a strategy entry. Run one owner
for outgoing-channel funding and finalization: replace the legacy strategies when enabling Channel lifecycle.

### Diagnostic state snapshots

Before spawning a `MultiStrategy`, retain `let observer = strategy.state_observer();`. A dump handler can then serialize
`observer.snapshot()` to obtain each configured strategy's `name` and current `state` (`Running`, `Degraded`, or `Failed`), even after `run`
takes ownership of the children. Entries preserve construction order and duplicate names. Reads are independent, so the result is not atomic
across strategies. Strategies without a health implementation report `Running`; channel lifecycle exposes live health transitions through
its shared state handle.

With the `serde` feature, the observer also implements `hopr_api::StateDump`. Import `hopr_api::StateDump` and call `observer.dump().await`
to collect an owned Serde snapshot with the same `name` and `state` fields. Polling is non-consuming and does not change operational state;
returned snapshots remain usable after the observer is dropped. `StrategyState` and `AtomicStrategyState` re-export the shared `hopr-api`
component health types. Scheduling and logging remain the caller's responsibility.

### Auto approval

Every channel opening or funding from the node's Safe spends the wxHOPR allowance that the Safe grants to the `HoprChannels` contract. When
the allowance runs out, these transactions revert even if the Safe holds enough wxHOPR.

`AutoApprovalStrategy` keeps this allowance topped up. When the allowance is strictly below `min_allowance_threshold`, it calls
`approve(HoprChannels, allowance_amount)` on the wxHOPR token through the Safe module. This **sets** the allowance to `allowance_amount`; it
does not add to it.

The strategy reacts to `ChainEvent::SafeAllowanceChanged` events of the node's Safe, and also checks at startup and on every `interval` tick
to recover from missed events and failed transactions. It reads the current allowance before every approval and keeps at most one approval
in flight.

```yaml
- AutoApproval: {}
```

By default both values follow the ticket economics. On every check the strategy reads the minimum ticket price and winning probability and
sets `allowance_amount` to 3 hops × `max(50, target_open_channels)` channels × 5 tickets single-hop ticket face values (a face value is
`ticket_price / win_prob`), so at least 750 face values, and `min_allowance_threshold` to a tenth of that. Set `target_open_channels` to the
channel lifecycle's value so the allowance grows with the number of open channels:

```yaml
- AutoApproval:
    target_open_channels: 80
```

To use fixed values instead, set both (and no `target_open_channels`):

```yaml
- AutoApproval:
    min_allowance_threshold: "100 wxHOPR"
    allowance_amount: "1000 wxHOPR"
```

The threshold must be greater than zero and the amount must be greater than the threshold. Pick a threshold at least as large as the biggest
amount moved into a channel at once.

A zero ticket price needs no allowance, so nothing is approved. A zero winning probability gives no face value, so the strategy stays
`Degraded` until the chain reports a usable one; set fixed values to avoid depending on the chain values.

Migrating from 15.x: a config that sets only one of `min_allowance_threshold` and `allowance_amount` used to take the default for the other
and is now rejected. Set both, or remove both to follow the ticket economics.

Construct it with `AutoApprovalStrategy::new(config, interval).build(node)?`. The returned strategy can be passed to `MultiStrategy`.

### PIX deposit pools

The PIX strategy drives a `DepositPool`, which must settle to the same deposit-address scheme the node's PIX spec produces. Each pool ships
as its own feature and module, to be paired with the matching `hopr-lib/pix-*` feature:

| feature              | module              | deposit address | pair with                |
| -------------------- | ------------------- | --------------- | ------------------------ |
| `strategy-pix-test`  | `pix::pools::plain` | `Address`       | `hopr-lib/pix-secp256k1` |
| `strategy-pix-curvy` | `pix::pools::curvy` | `BjjPublicKey`  | `hopr-lib/pix-bjj`       |

Both may be enabled at once; the pool is chosen at the call site rather than by the feature graph. Passing the node's deposit-address type
to the builder makes a mismatched pairing a compile error instead of a per-event runtime failure.

`strategy-pix-test` settles with plain, fully visible on-chain transfers and is **not for production use**.

`strategy-pix-curvy` settles anonymously through the [Curvy](https://curvy.box) shielded pool: deposits are allocations inside the pool,
discoverable only by a per-SSA scan identity the Exit mints, and recovered deposits are withdrawn from it to the Safe.

It offers two independent choices, because the Curvy relayer never handles deposits — a shield is a self-signed transaction either way:

| setting      | default                                                                     | alternative                                                             |
| ------------ | --------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `shielding`  | `direct` — the node's Safe shields through the router, with no entry portal | `portal` — fund a deterministic entry portal, then deploy and shield it |
| `submission` | `relayer` — hand proofs to Curvy's off-chain relayer                        | `operator` — sign and submit them from this node                        |

Both defaults describe a production deployment; a cluster without Curvy's off-chain services runs `submission: operator`. A **direct shield
moves the float from the Safe straight into the vault**: through its permission module, the Safe ERC-777-`send`s it to Curvy's shield
router, whose hook calls `directShield` in the same transaction, all or nothing. The Safe only ever calls wxHOPR, so this needs no change to
the Safe or its module. The `send` is submitted by the node's own chain API, like any other Safe transaction the node makes, so the strategy
holds no chain key for it; it needs a Blokli that publishes the router (`curvy_shield_router`).

At runtime it needs a Blokli endpoint that exposes the Curvy deployment, the Curvy Groth16 proving artifacts (`CURVY_ZK_KEYS_DIR`: the five
zkeys and five witness graphs published with each [`rs-sdk` release](https://github.com/0xCurvy/rs-sdk/releases), digest-checked on load), a
state file that survives restarts, and the **PIX recovery password**: the strategy's `pix_recovery_password` (or, failing that, the
environment variable named by `pix_recovery_password_env`) must be set, because the state file's spender identity and scan secrets are
sealed under it. Use the same password on every start — the file refuses any other — and do not lose it: the sealed identity owns the pool's
shielded float, and without the password there is no way to spend it. A state file written before sealing is sealed on its next open, but
the clear copies survive in its free pages and in every earlier backup, so treat those as exposed. Under `submission: relayer` it also needs
a relayer URL, and **no EVM key of its own**; under `submission: operator` it needs the Curvy operator's key in the environment
(`HOPRD_CURVY_OPERATOR_PRIVATE_KEY` by default). See the `pix::pools::curvy` module documentation.

**A pool never funds itself.** The funding gets there through `DepositPool::fund`, called by the strategy when its stanza carries a
`funding` policy (before each deposit flush: `top_up` from the Safe when `available_balance` is below `min_available`; the final flush at
shutdown does not fund, and a buffered deposit that finds the pool empty then is abandoned and logged) or by an operator through hoprd's
API; without either, deposits fail once the pool is empty. The policy is **lazy by default**: a node that never sees PIX never debits its
Safe, and the pool is funded at the flush of the first deposit. Set `fund_at_startup: true` to fund once when the strategy starts instead,
so the first deposit does not wait for a shield and a commitment round. The plain pool's funding is the Safe itself and refuses both.
`min_available` must be below `top_up`: a top-up nets `top_up` less the pool's fee, and `available_balance` is what one deposit can draw on
(the Curvy pool's two largest notes), so a threshold one top-up cannot clear would shield again on every flush. One top-up clears the
threshold when `min_available ≤ top_up − fee`; keep it at or below half of `top_up` for that to hold for any fee under half of `top_up` (a
recommendation — above it a cycle can take a second top-up, and no more than two).

Enabling `strategy-pix` alone gives the engine without a pool, for a consumer supplying its own.

#### Several pools on one node

A PIX Session names its deposit pool by an 8-bit id from the network's pool registry (RFC-0012, Appendix 6); 0 is the network's original
pool. Every PIX event carries that id, and a strategy acts only on the events of its own pool. A node that serves several pools therefore
runs one PIX strategy per pool, each with its own price, limits and funding policy. The id is `pool_id` in the pool's configuration and
defaults to 0.

Two Curvy pools on one node are kept apart as follows:

- **State.** A pool other than the original one keeps its state in `curvy-pix-<node address>-pool-<id>.redb` by default. Give each strategy
  its own `pix_recovery_db_path` as well.
- **Environment overrides.** The settings that an environment variable overrides are `HOPRD_CURVY_SHIELDING`, `HOPRD_CURVY_SUBMISSION`,
  `HOPRD_CURVY_RELAYER_URL`, `HOPRD_CURVY_NOTE_SOURCE`, `HOPRD_CURVY_INDEXER_URL` and `HOPRD_CURVY_TOKEN`. For each of them a pool reads
  `<variable>_POOL_<id>` first and the plain variable only when its own is not set, so the plain variables apply to every Curvy pool that
  has none of its own. The operator key is not one of them: a pool reads it from the variable that its `operator_key_env` names, so a pool
  with a key of its own needs a variable name of its own there.
- **Metrics.** Every `hopr_strategy_pix_*` metric has a `pool` label.

On a network the registry lists, the Curvy pool checks the deployment it discovers through Blokli (chain id and aggregator) against the one
registered for its id, and refuses to work on any other. A network the registry does not list, such as a local one, is not checked. The
plain test pool is not checked.

## License

GPL-3.0-only
