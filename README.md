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
- AutoApproval:
    min_allowance_threshold: "100 wxHOPR"
    allowance_amount: "1000 wxHOPR"
```

These are the defaults. The threshold must be greater than zero and the amount must be greater than the threshold. Pick a threshold at least
as large as the biggest amount moved into a channel at once.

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

#### Curvy commit watchdog

Under `submission: relayer` the deployment's shared batch prover commits every pending Curvy note, and the pool leaves that work to it. If
the prover stalls, throttles, or waits to fill a larger batch during a Gnosis gas spike, notes stay PENDING past PIX's `max_deposit_wait`
and Sessions drop. `hopr-curvy-commit-watchdog` is a second, independent committer for those notes.

The watchdog acts only on notes that have stayed pending past a grace age, which reduces overlap with the primary prover but does not
prevent the primary prover from submitting later. It pages Blokli's pending index forward from `head - lookback`, ages a note as
`(head_block - note_block) * expected_block_time`, and checks statuses only for notes older than the grace age. A note whose status is
INCLUDED is dropped and never resubmitted. It proves at most 256 notes per call, checks their statuses again right before signing, and
submits an EIP-1559 transaction through Blokli without waiting for a receipt. It rechecks chain state while a transaction is pending, so a
primary commit that lands after its final pre-sign check is still handled. A transaction not mined within the bump wait is re-signed with
the same nonce and calldata, targeting a 12.5% increase for both fees. If that increase would exceed the fee cap, the replacement may use
the lower 10% replacement minimum and is clamped to the cap. A first submission whose suggested max fee exceeds the cap is not sent. When
the primary prover commits first the watchdog reports success and stops; after a revert or a root move it re-proves only the notes still
pending.

The binary needs the Curvy proving artifacts (`CURVY_ZK_KEYS_DIR`, see above) and a dedicated EVM key that holds gas money. It never signs
for the Safe and never touches the pool's funds. Build it with `--features curvy-commit-watchdog`, which enables `strategy-pix-curvy` and
the binary's `tracing` subscriber. It logs through `tracing`, so `RUST_LOG` selects the level.

| variable                                       | default                                   | meaning                                                             |
| ---------------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------- |
| `HOPRD_CURVY_COMMIT_WATCHDOG_BLOKLI_URL`       | `http://localhost:8080/`                  | Blokli endpoint for notes, fees, nonces and submissions             |
| `HOPRD_CURVY_COMMIT_WATCHDOG_SIGNER_KEY_ENV`   | `HOPRD_CURVY_COMMIT_WATCHDOG_PRIVATE_KEY` | name of the variable that holds the signer key                      |
| `HOPRD_CURVY_COMMIT_WATCHDOG_GRACE_AGE`        | `30`                                      | seconds a note must stay pending before the watchdog may commit it  |
| `HOPRD_CURVY_COMMIT_WATCHDOG_POLL_INTERVAL`    | `5`                                       | seconds between ticks                                               |
| `HOPRD_CURVY_COMMIT_WATCHDOG_LOOKBACK`         | `300`                                     | blocks before the indexed head where discovery starts               |
| `HOPRD_CURVY_COMMIT_WATCHDOG_FEE_CAP`          | `100000000000`                            | highest `maxFeePerGas`, in wei, the watchdog will sign              |
| `HOPRD_CURVY_COMMIT_WATCHDOG_BUMP_WAIT_BLOCKS` | `2`                                       | expected block times before a pending transaction's fees are bumped |

Durations are whole seconds. Run it beside the node, with the operator's secret loader filling `WATCHDOG_KEY`:

```sh
HOPRD_CURVY_COMMIT_WATCHDOG_PRIVATE_KEY="$WATCHDOG_KEY" hopr-curvy-commit-watchdog
```

## License

GPL-3.0-only
