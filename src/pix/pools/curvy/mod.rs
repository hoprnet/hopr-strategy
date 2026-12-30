//! ## Curvy [`DepositPool`] implementation — anonymous settlement through the Curvy shielded pool
//!
//! [`CurvyDepositPool`] is the counterpart to `plain::NonAnonymousDepositPool` for the Baby JubJub
//! instantiation of `HoprPixSpec`, where a deposit address is a curve point rather than an
//! Ethereum account. Deposits are Curvy *allocations* inside a shielded pool, recovered deposits
//! are withdrawn from it, and nothing on chain links the two to each other or to this node.
//!
//! ### Two keys per SSA
//!
//! The PIX deposit address stays what the SSA protocol makes it: the Baby JubJub public key whose
//! private key the Exit reconstructs from shares. That key is the note's **owner** and the only
//! spending authority. Curvy adds a separate **scan identity** `(K, V)` for discovering and
//! decrypting the allocation before the Exit has reconstructed the SSA private key. The Entry
//! explicitly assigns the note to the SSA owner, independently of these scan keys. Keeping all
//! the scan key material would still not let the Exit spend the note without the SSA private key.
//!
//! The public scan identity travels to the Entry as deposit data. The Exit persists the view
//! scalar `v` and public `K` for discovery; the unused scalar `k` is discarded as key hygiene,
//! not as a condition of the protocol's security.
//!
//! | event | who | what this pool does |
//! |---|---|---|
//! | `DepositDataRequest` | Exit | mints `(K, V)`, **persists the secret**, returns the public half as [`CurvyDepositData`] |
//! | `NewDepositAddress` | Entry | allocates the priced amount to the SSA owner from the pool's funding, discoverable by `(K, V)` |
//! | `DepositAddressReceived` | Exit | watches Blokli's note index with `v` until the allocation is committed and final |
//! | `PrivateKeyRecovered` | Exit | withdraws the committed notes with the reconstructed key, to the Safe |
//!
//! ### Two independent choices
//!
//! How the float enters the pool and how proofs reach the chain are separate settings, because
//! the Curvy relayer never handles deposits — a shield is a self-signed transaction either way.
//!
//! | | default | alternative |
//! |---|---|---|
//! | [`CurvyDepositPoolConfig::shielding`] | `direct` — the Safe shields through the shield router, no portal | `portal` — fund a deterministic entry portal, then deploy and shield it |
//! | [`CurvyDepositPoolConfig::submission`] | `relayer` — hand proofs to Curvy's off-chain relayer | `operator` — sign and submit them here |
//! | [`CurvyDepositPoolConfig::note_source`] | `blokli` — notes from Blokli's own Curvy index | `curvy_indexer` — notes from Curvy's shared indexer (`/sync`), see [`indexer`] |
//!
//! Both defaults describe a production deployment. The localcluster runs
//! `submission: operator`, since it has no off-chain Curvy infrastructure at all.
//!
//! **A direct shield moves the float from the Safe straight into the vault.** The Safe, through its
//! permission module, ERC-777-`send`s it to Curvy's shield router, whose `tokensReceived` hook
//! calls `directShield` in the same transaction; any failure reverts the `send`, leaving the float
//! in the Safe. The only call the Safe makes is on wxHOPR, which every node Safe may call from
//! deployment, so this needs **no** change to the Safe or its module: the node's chain API signs
//! the module call with the node's own key, exactly as it does for a withdrawal.
//!
//! **Under `submission: relayer` the pool commits nothing.** The relayer refuses
//! `commitPendingNotes`, and the deployment's shared batch-prover commits every pending note
//! anyway. Discovery is unaffected: it waits for *committed and final* through Blokli, and does
//! not care who committed.
//!
//! ### The shield router
//!
//! The router lives at one address on every chain (a CreateX deployment with no constructor
//! arguments, see `curvy-bindings`), and Blokli publishes it as `curvy_shield_router` only after
//! finding code there. Direct shielding refuses to run without it: an ERC-777 `send` to an address
//! with no code succeeds, and would strand the float.
//!
//! ### What it needs at runtime
//!
//! * A **Blokli endpoint** ([`CurvyDepositPoolConfig::blokli_url`]) whose `chain_info` names the Curvy deployment
//!   (`curvy_aggregator`, `curvy_vault`, `token`, `curvy_shield_router` for direct shielding, and
//!   `curvy_portal_factory` where one exists) and that indexes Curvy notes. Reads go through it, and so do submissions
//!   under `submission: operator`. It also answers which vault token id the Safe's token has, unless
//!   [`CurvyDepositPoolConfig::token`] states it.
//! * A **Curvy indexer endpoint** ([`CurvyDepositPoolConfig::curvy_indexer_url`]) under `note_source: curvy_indexer` —
//!   the same gateway host as the relayer. Only notes are read from it; Blokli still serves everything else, and need
//!   not have indexed Curvy at all.
//! * A **relayer endpoint** ([`CurvyDepositPoolConfig::relayer_url`]) under `submission: relayer` — `https://api.curvy.box`
//!   in production, `https://api.curvy.dev` for staging. No default: pointing a misconfigured node at a production
//!   relayer is worse than refusing to start.
//! * The **Curvy operator key**, from the environment variable named by [`CurvyDepositPoolConfig::operator_key_env`] —
//!   **under `submission: operator` or `shielding: portal`**: portal deployment is always self-signed. A relayed node
//!   using direct shielding needs no additional EVM key: the relayer submits, the batch-prover commits, and the shield
//!   is signed by the node's existing chain key.
//! * The Curvy **proving artifacts**: every allocation, commitment and withdrawal is a Groth16 proof made in-process,
//!   and the SDK loads each circuit's zkey and witness graph from `CURVY_ZK_KEYS_DIR` (flat, one zkey and one
//!   `*.signet.zst` graph per circuit, digest-checked; a `CURVY_*_ZKEY` / `CURVY_*_GRAPH` pair per circuit overrides
//!   the directory). All ten files ship with each SDK release. Without them the first deposit fails with "location is
//!   not configured".
//! * A **Safe with wxHOPR** (Entry): [`DepositPool::fund`] shields from it through the node's own chain API, like the
//!   plain pool's deposits. The pool never funds itself: a deposit is a [`DepositPool::pool_transfer`] from the
//!   funding, and when the funding runs out the deposit fails with a typed error that [`is_out_of_funding`] recognises
//!   until whoever decides to fund — the strategy's funding policy, or an operator — calls `fund` again.
//!   [`DepositPool::available_balance`] is what is left to allocate.
//! * A **state file** ([`CurvyDepositPoolConfig::state_path`]) that survives restarts: it holds the node's Curvy
//!   identity, the funding notes, every discovered note and the scan secrets. Losing it loses the ability to sweep what
//!   has not been swept yet.
//! * The **PIX recovery password**,
//!   [`PixStrategyConfig::pix_recovery_password`](crate::pix::strategy::PixStrategyConfig::pix_recovery_password) or,
//!   failing that, the environment variable named by
//!   [`PixStrategyConfig::pix_recovery_password_env`](crate::pix::strategy::PixStrategyConfig::pix_recovery_password_env).
//!   The identity and the scan secrets in the state file are sealed under it, so a copy of the file is not spending
//!   authority over the float. It must be the same on every start: a different one is refused, and losing it loses the
//!   identity that owns the float. See `state` for the scheme.
//!
//! ### Restarts and synchronization
//!
//! A saved cursor ahead of the index or a temporarily unknown note can mean the endpoint is
//! rebuilding its index. Reconciliation then fails without deleting any recovery state and is
//! retried on the next operation. Missing notes are never proof of a different deployment.
//! For a deliberately re-created development chain, select a fresh `state_path`; keep the old
//! database available for recovering funds on its original deployment.
//!
//! Enabled by `strategy-pix-curvy`, to be paired with `hopr-lib/pix-bjj` (the default) so that
//! `HoprPixSpec` produces the `BjjPublicKey` deposit addresses this pool settles to. Built through
//! [`PixStrategy::build_curvy`](crate::pix::strategy::PixStrategy::build_curvy).
//!
//! [`DepositPool`]: hopr_api::chain::DepositPool

mod detect;
pub mod indexer;
mod lifecycle;
mod notes_cache;
pub mod relayer;
mod sdk;
mod state;
#[cfg(test)]
mod tests;
mod token;

use std::{path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use blokli_client::{BlokliClient, BlokliClientConfig, exports::Url};
use curvy_core::{eddsa::ScalarSigningKey, field::fr_to_be_32, stealth, witness::Note};
pub use detect::RsCoreCurvyNoteDetector;
use futures::future::BoxFuture;
use hopr_api::{
    chain::{
        BatchOutcomes, ChainValues, ChainWriteAccountOperations, DepositNotification, DepositPool, PoolTransferSource,
        SubmissionFailure,
    },
    node::{HasChainApi, PixAddressId, PixDepositData, PixPoolId},
    types::{
        chain::prelude::Erc777Payload,
        crypto::prelude::{
            BjjKeypair, BjjPublicKey, Bn254Keypair, CURVY_SCAN_PUBLIC_KEY_SIZE, CurvyScanPublicKey, CurvyScanSecret,
            Keypair,
        },
        primitive::prelude::{Address, HoprBalance, IntoEndian, U256, WxHOPR},
    },
};
pub use lifecycle::{BlokliIndex, CurvyIndexSource, PendingNotesPage};
pub use sdk::{
    Confirmed, CurvyChainEndpoints, CurvySdkAdapter, DirectShielder, PortalFunder, RsSdkCurvyAdapter,
    RsSdkCurvyAdapterConfig, RsSdkCurvyAdapterError, ShieldFailure, ShieldResend,
};
use serde_with::{DisplayFromStr, serde_as};
pub use state::{
    CurvyDepositState, CurvyEventKind, CurvyStateError, DEPOSIT_COMPLETION_WINDOW, ExpectedAmount,
    RedbCurvyDepositState, SettleOutcome, SettledSweep,
};
pub use token::VaultToken;
use validator::Validate;
use zeroize::Zeroizing;

use self::lifecycle::CurvyLifecycleTracker;
use crate::errors::StrategyError;

// ---------------------------------------------------------------------------
// Module-level aliases
// ---------------------------------------------------------------------------

/// This pool's keypair — the `K` in [`DepositPool`], whose `K::Public` is the deposit address it
/// settles to.
///
/// The upstream [`BjjKeypair`] directly: unlike the plain pool, which needs a newtype because a
/// secp256k1 public key is not an Ethereum address, a Baby JubJub deposit address *is* the public
/// key. The `pix::pools::plain` module exports the same names for its own pool, so the two coexist
/// and the choice is made by which one is imported.
pub type PoolKeypair = BjjKeypair;

/// This pool's configuration type.
///
/// Passed to [`PixStrategy::build_curvy`](crate::pix::strategy::PixStrategy::build_curvy) rather
/// than carried in `PixStrategyConfig`, so that a value meant for one pool cannot silently reach
/// the other.
pub type PoolConfig = CurvyDepositPoolConfig;

/// The deposit address this pool settles to — [`BjjPublicKey`], via [`PoolKeypair`].
///
/// A projection rather than `BjjPublicKey` directly, for the reason given on
/// `plain::DepositAddress`: it derives the
/// [`DepositAddressOf`](crate::pix::DepositAddressOf) impl below from the keypair instead of
/// restating it, so the impl cannot claim an address type this pool does not settle to.
pub type DepositAddress = <PoolKeypair as hopr_api::types::crypto::prelude::Keypair>::Public;

/// Naming [`DepositAddress`] (i.e. `BjjPublicKey`) in
/// [`PixStrategy::build_curvy`](crate::pix::strategy::PixStrategy::build_curvy) is therefore
/// accepted, and naming any other address type is a compile error at that call site.
impl crate::pix::DepositAddressOf<PoolKeypair> for DepositAddress {}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Environment variable that overrides [`CurvyDepositPoolConfig::shielding`].
///
/// Accepts `direct` or `portal`. Present for the same reason as [`SUBMISSION_ENV`]: the
/// localcluster harness builds its PIX stanza from the *plain* pool's config type, so a
/// Curvy-only YAML key is unreachable from there.
pub const SHIELDING_ENV: &str = "HOPRD_CURVY_SHIELDING";
/// Removed with the pool's implicit funding; still looked at so that a leftover value is reported.
#[deprecated(
    note = "the pool never funds itself; configure the strategy's `funding` policy or call `DepositPool::fund`"
)]
pub const INITIAL_FUNDING_ENV: &str = "HOPRD_CURVY_INITIAL_FUNDING";

/// Environment variable that overrides [`CurvyDepositPoolConfig::submission`].
///
/// Accepts `relayer` or `operator`.
pub const SUBMISSION_ENV: &str = "HOPRD_CURVY_SUBMISSION";

/// Environment variable that overrides [`CurvyDepositPoolConfig::relayer_url`].
pub const RELAYER_URL_ENV: &str = "HOPRD_CURVY_RELAYER_URL";

/// Environment variable that overrides [`CurvyDepositPoolConfig::token`].
///
/// The vault token id is deployment-specific — 3 on Blokli's local chain, 2 on Gnosis — and the
/// pool resolves it through Blokli when nothing states it, so this is for pinning it. Like the
/// other overrides here, it exists because the key is unreachable from a harness that writes the
/// plain pool's config type.
pub const TOKEN_ENV: &str = "HOPRD_CURVY_TOKEN";

/// Environment variable that overrides [`CurvyDepositPoolConfig::note_source`].
///
/// Accepts `blokli` or `curvy_indexer`.
pub const NOTE_SOURCE_ENV: &str = "HOPRD_CURVY_NOTE_SOURCE";

/// Environment variable that overrides [`CurvyDepositPoolConfig::curvy_indexer_url`].
pub const INDEXER_URL_ENV: &str = "HOPRD_CURVY_INDEXER_URL";

/// Where the pool reads Curvy notes from.
///
/// Only the *notes* — pending, committed, nullifiers, and the committed-notes tree the SDK
/// proves against. Discovery, fee and status reads, nonces and submissions go through Blokli
/// whichever is chosen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurvyNoteSource {
    /// Blokli's own Curvy index, built from the aggregator's events on chain. Self-contained.
    #[default]
    Blokli,
    /// Curvy's shared indexer for the deployment (`/sync` on the gateway named by
    /// [`CurvyDepositPoolConfig::curvy_indexer_url`]). Ready as soon as that service is; useful
    /// when the node's Blokli has not indexed Curvy, or is still catching up. See
    /// [`indexer`].
    CurvyIndexer,
}

impl FromStr for CurvyNoteSource {
    type Err = StrategyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "blokli" => Ok(Self::Blokli),
            "curvy_indexer" | "indexer" | "curvy" => Ok(Self::CurvyIndexer),
            other => Err(StrategyError::InvalidConfiguration(format!(
                "Curvy note source must be `blokli` or `curvy_indexer`, got `{other}`"
            ))),
        }
    }
}

/// How the pool moves the node's float into the shielded vault.
///
/// Independent of [`CurvySubmission`]: the Curvy relayer never handles deposits, so a shield is a
/// self-signed transaction whichever way proofs are submitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CurvyShielding {
    /// `CurvyAggregatorAlphaV2.directShield`, paid straight from the Safe through the deployment's
    /// shield router. No portal is deployed, so the deployment's `portalDeployment` gas-fee leg is
    /// not charged.
    ///
    /// The default, and the only option on a portal-less deployment — where `portalFactory` is
    /// `address(0)` and `portalShield` is permanently unreachable.
    #[default]
    Direct,
    /// The deterministic entry-portal flow: fund a CREATE2 portal address from the Safe, then
    /// deploy and shield it. For deployments that still carry a portal factory.
    Portal,
}

/// How the pool gets its Groth16 proofs on chain.
///
/// Also decides who commits pending notes: under [`CurvySubmission::Relayer`] the deployment's
/// shared batch-prover does it, and this pool does not. Under [`CurvySubmission::Operator`] the
/// pool commits with its own key, which is what the localcluster needs — it runs no off-chain
/// Curvy infrastructure at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CurvySubmission {
    /// Hand the proof to the Curvy off-chain relayer, which submits and pays gas, reimbursed by
    /// an output note addressed to its operator. The node never appears as a transaction sender.
    #[default]
    Relayer,
    /// Sign and submit every proof locally with the Curvy operator key.
    Operator,
}

impl FromStr for CurvyShielding {
    type Err = StrategyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Self::Direct),
            "portal" => Ok(Self::Portal),
            other => Err(StrategyError::InvalidConfiguration(format!(
                "Curvy shielding must be `direct` or `portal`, got `{other}`"
            ))),
        }
    }
}

impl FromStr for CurvySubmission {
    type Err = StrategyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "relayer" => Ok(Self::Relayer),
            "operator" => Ok(Self::Operator),
            other => Err(StrategyError::InvalidConfiguration(format!(
                "Curvy submission must be `relayer` or `operator`, got `{other}`"
            ))),
        }
    }
}

fn default_blokli_url() -> Url {
    "http://localhost:8080/".parse().expect("valid static URL")
}

fn default_max_deposit_tracking_time() -> Duration {
    Duration::from_secs(60)
}

fn default_max_funding_time() -> Duration {
    Duration::from_secs(300)
}

fn default_direct_shield_settle_grace() -> Duration {
    sdk::DEFAULT_SHIELD_SETTLE_GRACE
}

fn default_operator_key_env() -> String {
    "HOPRD_CURVY_OPERATOR_PRIVATE_KEY".to_owned()
}

/// The canonical Gnosis Safe MultiSend: the default of the deprecated
/// [`CurvyDepositPoolConfig::safe_multisend_address`], which nothing reads any more.
const SAFE_MULTI_SEND_ADDRESS: [u8; 20] = [
    0x38, 0x86, 0x9b, 0xf6, 0x6a, 0x61, 0xcf, 0x6b, 0xdb, 0x99, 0x6a, 0x6a, 0xe4, 0x0d, 0x58, 0x53, 0xfd, 0x43, 0xb5,
    0x26,
];

fn default_safe_multisend_address() -> Address {
    Address::from(SAFE_MULTI_SEND_ADDRESS)
}

/// The name of the override `name` that applies to `pool` alone, e.g. `HOPRD_CURVY_SUBMISSION_POOL_7`.
///
/// A pool reads its own variable first and the plain `name` otherwise, so the plain variables
/// configure every Curvy pool of the process that has none of its own. The operator key is not an
/// override: it is read from the variable [`CurvyDepositPoolConfig::operator_key_env`] names.
///
/// ```
/// use hopr_api::node::PixPoolId;
/// use hopr_strategy::pix::pools::curvy::{RELAYER_URL_ENV, pool_env_name};
///
/// assert_eq!(
///     pool_env_name(RELAYER_URL_ENV, PixPoolId::new(7)),
///     "HOPRD_CURVY_RELAYER_URL_POOL_7"
/// );
/// ```
pub fn pool_env_name(name: &str, pool: PixPoolId) -> String {
    format!("{name}_POOL_{pool}")
}

/// Applies the `HOPRD_CURVY_*` overrides to `cfg`, reading the environment through `lookup`.
fn apply_env_overrides(
    cfg: &mut CurvyDepositPoolConfig,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<(), StrategyError> {
    let pool = cfg.pool_id;
    // The variable of this pool, or else the one shared by all pools, and the name it was read from.
    let read = |name: &str| {
        let own = pool_env_name(name, pool);
        lookup(&own)
            .map(|raw| (raw, own))
            .or_else(|| lookup(name).map(|raw| (raw, name.to_owned())))
    };
    if let Some((raw, _)) = read(SHIELDING_ENV) {
        cfg.shielding = raw.parse()?;
    }
    if let Some((raw, _)) = read(SUBMISSION_ENV) {
        cfg.submission = raw.parse()?;
    }
    if let Some((raw, name)) = read(RELAYER_URL_ENV) {
        cfg.relayer_url = Some(
            Url::parse(&raw)
                .map_err(|error| StrategyError::InvalidConfiguration(format!("{name} must be a URL: {error}")))?,
        );
    }
    if let Some((raw, _)) = read(NOTE_SOURCE_ENV) {
        cfg.note_source = raw.parse()?;
    }
    if let Some((raw, name)) = read(INDEXER_URL_ENV) {
        cfg.curvy_indexer_url = Some(
            Url::parse(&raw)
                .map_err(|error| StrategyError::InvalidConfiguration(format!("{name} must be a URL: {error}")))?,
        );
    }
    if let Some((raw, name)) = read(TOKEN_ENV) {
        cfg.token = Some(raw.trim().parse().map_err(|error| {
            StrategyError::InvalidConfiguration(format!("{name} must be a vault token id: {error}"))
        })?);
    }
    Ok(())
}

/// The state file of `pool` on the node at `node_address`, when the configuration names none.
fn default_state_path(node_address: &Address, pool: PixPoolId) -> PathBuf {
    if pool == PixPoolId::ORIGINAL {
        PathBuf::from(format!("curvy-pix-{node_address}.redb"))
    } else {
        PathBuf::from(format!("curvy-pix-{node_address}-pool-{pool}.redb"))
    }
}

/// Cross-field validation: relayed submission needs somewhere to submit to.
///
/// Deliberately **not** a `#[validate(schema(...))]` on the config struct, and this is load-
/// bearing rather than stylistic. `hoprd` validates its whole configuration as it parses the
/// file, which happens before [`CurvyDepositPool::new`] applies the `HOPRD_CURVY_*` overrides —
/// so a derive here rejects a file that an override was about to make valid. That is exactly the
/// localcluster's shape: it cannot write `submission` into its YAML (the harness builds the PIX
/// stanza from the *plain* pool's config type, which has no such field), so it sets
/// `HOPRD_CURVY_SUBMISSION=operator` in the environment and omits `relayer_url` because nothing
/// relayed runs there. As a derive, that configuration killed all four nodes at startup.
///
/// Called from `new` instead, once the overrides are in, so it judges the configuration the pool
/// will actually run with rather than the one on disk.
fn validate_mode_requirements(cfg: &CurvyDepositPoolConfig) -> Result<(), StrategyError> {
    if cfg.submission == CurvySubmission::Relayer && cfg.relayer_url.is_none() {
        return Err(StrategyError::InvalidConfiguration(format!(
            "`submission: relayer` needs `relayer_url`; set it, or select `submission: operator` (or \
             {SUBMISSION_ENV}=operator) to sign and submit from this node"
        )));
    }
    if cfg.note_source == CurvyNoteSource::CurvyIndexer && cfg.curvy_indexer_url.is_none() {
        return Err(StrategyError::InvalidConfiguration(format!(
            "`note_source: curvy_indexer` needs `curvy_indexer_url` (or {INDEXER_URL_ENV}); set it, or select \
             `note_source: blokli` to read notes from Blokli's own Curvy index"
        )));
    }
    Ok(())
}

/// The builder every HTTP client the pool makes itself starts from.
fn pool_http_builder(cfg: &CurvyDepositPoolConfig) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(interface) = &cfg.interface {
        return builder.interface(interface);
    }
    builder
}

fn validate_min_1sec(duration: &Duration) -> Result<(), validator::ValidationError> {
    if duration.as_secs() < 1 {
        return Err(validator::ValidationError::new("must be at least 1 second"));
    }
    Ok(())
}

/// Configuration for [`CurvyDepositPool`].
///
/// Deliberately **without** `deny_unknown_fields`: a config written for the plain pool carries
/// keys this pool has no use for (`gas_xdai_per_sweep`, ...), and a binary built with this pool
/// should read such a file rather than refuse it — the fields the two share (`blokli_url`,
/// `max_deposit_tracking_time`) mean the same thing in both.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, smart_default::SmartDefault, Validate)]
pub struct CurvyDepositPoolConfig {
    /// The id this pool runs under in the network's pool registry. Default: the original pool, 0.
    ///
    /// On a network the [registry](crate::pix::registry) lists, the pool refuses to work unless
    /// its deployment is the one registered under this id.
    #[serde(default)]
    pub pool_id: PixPoolId,

    /// Blokli endpoint the pool discovers the Curvy deployment through, reads the note index
    /// from and submits its transactions to. Default: `http://localhost:8080/`, a placeholder an
    /// operator must replace.
    #[serde_as(as = "DisplayFromStr")]
    #[serde(default = "default_blokli_url")]
    #[default(default_blokli_url())]
    pub blokli_url: Url,

    /// The address both of the pool's Blokli clients connect to for `blokli_url`'s host instead of
    /// asking system DNS, e.g. `10.0.0.1:443`, for an embedder whose system DNS is unusable while
    /// it holds the traffic. `Host` and TLS SNI keep the hostname. Port `0` means the URL's port,
    /// and a port spelled out in `blokli_url` always wins (reqwest's rule, as for the node's own
    /// override). Default: `None`.
    #[serde(default)]
    pub blokli_dns_override: Option<std::net::SocketAddr>,

    /// The network interface the HTTP clients the pool builds itself are bound to, e.g. `en0`,
    /// for an embedder whose tunnel owns the default route: both Blokli clients and the Curvy
    /// relayer and indexer. A client given to [`CurvyDepositPool::with_http_client`] keeps
    /// its own transport. Default: `None`, the routing table picks the interface.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[serde(default)]
    pub interface: Option<String>,

    /// How long [`DepositPool::notify_deposit`]'s future waits for the allocation to be committed
    /// and final before resolving to an error. Default: 60 seconds.
    ///
    /// Size it for the chain: an allocation is a proof plus an aggregation transaction plus the
    /// operator's commitment, and the first one of a run also carries the shield.
    #[default(default_max_deposit_tracking_time())]
    #[serde(with = "humantime_serde", default = "default_max_deposit_tracking_time")]
    #[validate(custom(function = "validate_min_1sec"))]
    pub max_deposit_tracking_time: Duration,

    /// How long [`DepositPool::fund`] keeps waiting out lag — a relayed aggregation still settling
    /// ahead of the shield, a chain read served from behind, a direct shield settling or confirmed
    /// but not yet indexed — before it fails. Default: 5 minutes.
    ///
    /// A budget of its own, apart from `max_deposit_tracking_time`: that one is sized for how
    /// soon a deposit should fail, this one for how long the Safe's funding is worth waiting for,
    /// and tuning the first down must not make funding give up. A funding that fails here is
    /// retried by the next flush, and the deposits it was for fail on their own.
    #[default(default_max_funding_time())]
    #[serde(with = "humantime_serde", default = "default_max_funding_time")]
    #[validate(custom(function = "validate_min_1sec"))]
    pub max_funding_time: Duration,

    /// How long a shield whose outcome is unknown, or whose confirmation has not shown, is waited
    /// for before it is sent again. Default: three minutes (`DEFAULT_SHIELD_SETTLE_GRACE`).
    ///
    /// Governs both shield modes, and keeps its name for config compatibility. A direct shield
    /// — handed to the chain, then no answer, or a crash in between — is reported as settling
    /// within the grace, and after it a note still missing is shielded again, which pays `top_up`
    /// a second time if the first transaction lands after all. A portal funding is not sent again
    /// automatically past the grace: a first copy that lands after all would leave twice the
    /// amount in the portal, which cannot be shielded, so funding reports it unresolved and the
    /// operator checks the portal.
    ///
    /// The grace bounds in-call waiting too: funding waits out a shield that has not shown only
    /// until the grace ends, whatever `max_funding_time` allows, so that sending it again is
    /// only ever decided by a later call, never inside one funding's retry loop.
    ///
    /// A finality allowance chosen by the operator, not derived: it covers Gnosis finality plus a
    /// slow block and the aggregator indexing the note. The connector gives a transaction its
    /// chain's finality times its block time times a multiplier of 2 to confirm, and tracks it for
    /// 5 minutes (Blokli's tracking timeout and the connector's nonce-gap tolerance) before giving
    /// up on a dropped one, so the grace is shorter than that window. That is the trade-off: a
    /// crash mid-shield followed by a restart between the grace and 5 minutes later sends the
    /// direct shield again while the mempool may still land the first copy, which pays `top_up`
    /// twice. Raise it to close that gap at the cost of a longer wait before a lost shield is
    /// replaced.
    #[default(default_direct_shield_settle_grace())]
    #[serde(with = "humantime_serde", default = "default_direct_shield_settle_grace")]
    #[validate(custom(function = "validate_min_1sec"))]
    pub direct_shield_settle_grace: Duration,

    /// The Curvy vault token id of wxHOPR. Default: unset, and the pool resolves it through
    /// Blokli. Overridden by [`TOKEN_ENV`].
    ///
    /// The id is deployment-specific. `CurvyVaultV2.registerToken` assigns ids in registration
    /// order, starting at 2 because id 1 is the vault's pre-seeded native currency — so wxHOPR is
    /// **2** on Gnosis, where it is the first registered ERC-20, and **3** on Blokli's local
    /// chain. No single default is right for both, which is why there is none.
    ///
    /// Unset, the pool takes the id whose registered address is the token the Safe holds
    /// (`token` in Blokli's chain info), read back through Blokli's `curvyVaultToken`. That is
    /// the same comparison a direct shield already makes before the Safe sends anything, so
    /// resolving it can only produce an id that check accepts.
    ///
    /// Set, the id is used as given and never looked up. A wrong one is refused by that check
    /// under [`CurvyShielding::Direct`]; under [`CurvyShielding::Portal`] nothing compares it
    /// first, so there the pool would prepare notes in whatever token the id names.
    #[serde(default)]
    #[validate(range(min = 1))]
    pub token: Option<u64>,

    /// Where the pool's durable state lives. Default: `curvy-pix-<node address>.redb` in the
    /// working directory — the address keeps two nodes started from one directory apart. A pool
    /// other than the original one adds its id, `curvy-pix-<node address>-pool-<id>.redb`, so that
    /// two pools of one node do not share a file.
    ///
    /// Must be the same path on every start; see the module docs for what is lost otherwise.
    #[serde(default)]
    pub state_path: Option<PathBuf>,

    /// Name of the environment variable holding the Curvy operator's EVM private key (hex).
    /// Default: `HOPRD_CURVY_OPERATOR_PRIVATE_KEY`.
    ///
    /// An indirection rather than the key itself, so that no config file ever holds it.
    #[default(default_operator_key_env())]
    #[serde(default = "default_operator_key_env")]
    pub operator_key_env: String,

    /// How the float reaches the shielded vault. Default: [`CurvyShielding::Direct`] — no entry
    /// portal. Overridden by [`SHIELDING_ENV`].
    #[serde(default)]
    pub shielding: CurvyShielding,

    /// How proofs reach the chain. Default: [`CurvySubmission::Relayer`]. Overridden by
    /// [`SUBMISSION_ENV`].
    ///
    /// [`CurvySubmission::Operator`] is what a deployment without Curvy's off-chain services
    /// uses, the localcluster included; it is also what makes [`Self::operator_key_env`]
    /// mandatory.
    #[serde(default)]
    pub submission: CurvySubmission,

    /// Base URL of the Curvy relayer — `https://api.curvy.box` in production,
    /// `https://api.curvy.dev` for staging. The service sits behind the gateway's `/relay`
    /// prefix, which the client appends; give the host only.
    ///
    /// Required when [`Self::submission`] is [`CurvySubmission::Relayer`], and deliberately
    /// without a default: silently pointing a misconfigured node at a production relayer is worse
    /// than refusing to start. Overridden by [`RELAYER_URL_ENV`].
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub relayer_url: Option<Url>,
    /// Where notes are read from. Default: [`CurvyNoteSource::Blokli`]. Overridden by
    /// [`NOTE_SOURCE_ENV`].
    #[serde(default)]
    pub note_source: CurvyNoteSource,
    /// Base URL of Curvy's shared indexer — the gateway host, `https://api.curvy.box` in
    /// production and `https://api.curvy.dev` for staging; the client appends `/sync`. Required
    /// when [`Self::note_source`] is [`CurvyNoteSource::CurvyIndexer`], and without a default for
    /// the same reason as [`Self::relayer_url`]. Overridden by [`INDEXER_URL_ENV`].
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default)]
    pub curvy_indexer_url: Option<Url>,

    /// Deprecated and ignored: a direct shield is now one call on wxHOPR through the shield router,
    /// so nothing is bundled through MultiSend any more. Kept so existing configurations still
    /// parse.
    #[serde_as(as = "DisplayFromStr")]
    #[default(default_safe_multisend_address())]
    #[serde(default = "default_safe_multisend_address")]
    pub safe_multisend_address: Address,
    /// Removed: the pool never funds itself. Kept so that a leftover setting is reported rather
    /// than ignored; see [`CurvyDepositPool::new`].
    #[deprecated(
        note = "the pool never funds itself; configure the strategy's `funding` policy or call `DepositPool::fund`"
    )]
    #[serde_as(as = "Option<DisplayFromStr>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_funding: Option<HoprBalance>,
}

// ---------------------------------------------------------------------------
// Deposit data
// ---------------------------------------------------------------------------

/// This pool's [`PoolDepositData`](DepositPool::PoolDepositData): the public scan identity `(K, V)`
/// of one allocation.
///
/// Generated by the Exit, carried to the Entry inside the SSA request, and used there to seal the
/// allocation so that only the holder of `v` can find it. Sixty-five bytes on the wire — both
/// points compressed — which is what lets a full batch of nine fit the request's payload budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurvyDepositData {
    pool: PixPoolId,
    id: PixAddressId,
    scan_key: CurvyScanPublicKey,
}

impl CurvyDepositData {
    pub fn new(pool: PixPoolId, id: PixAddressId, scan_key: CurvyScanPublicKey) -> Self {
        Self { pool, id, scan_key }
    }

    /// The deposit pool this payload belongs to.
    pub fn pool(&self) -> PixPoolId {
        self.pool
    }

    /// The allocation this payload belongs to.
    pub fn id(&self) -> &PixAddressId {
        &self.id
    }

    /// The public scan identity the allocation is sealed for.
    pub fn scan_key(&self) -> &CurvyScanPublicKey {
        &self.scan_key
    }
}

impl TryFrom<PixDepositData> for CurvyDepositData {
    type Error = StrategyError;

    fn try_from(data: PixDepositData) -> Result<Self, Self::Error> {
        // Validated once, here: a scan key that decompresses is a scan key every later step can
        // use without re-checking.
        let scan_key = CurvyScanPublicKey::try_from(&*data.data).map_err(|error| {
            StrategyError::other(anyhow::anyhow!(
                "PIX deposit data for {:?} is not a Curvy scan identity: {error}",
                data.id
            ))
        })?;
        Ok(Self {
            pool: data.pool,
            id: data.id,
            scan_key,
        })
    }
}

impl TryFrom<CurvyDepositData> for PixDepositData {
    type Error = StrategyError;

    fn try_from(value: CurvyDepositData) -> Result<Self, Self::Error> {
        let bytes: [u8; CURVY_SCAN_PUBLIC_KEY_SIZE] = value.scan_key.into();
        Ok(Self::new(value.pool, value.id, bytes))
    }
}

// ---------------------------------------------------------------------------
// Types shared by the submodules
// ---------------------------------------------------------------------------

/// Deposit metadata retained for correlation and notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedCurvyDeposit {
    /// PIX allocation to which the note belongs.
    pub id: PixAddressId,
    /// PIX deposit address (the note's owner) to which the note belongs.
    pub address: BjjPublicKey,
    /// Amount contained in the note.
    pub amount: HoprBalance,
}

/// A complete owned Curvy note validated by the detector.
#[derive(Clone)]
pub struct DetectedCurvyNote {
    /// HOPR-facing deposit metadata.
    pub deposit: OwnedCurvyDeposit,
    /// Full Curvy witness note required for a later reconstructed-key withdrawal.
    pub note: Note,
}

/// An owned note that has appeared in the committed Curvy tree.
#[derive(Clone)]
pub struct CommittedCurvyNote {
    /// HOPR-facing deposit metadata.
    pub deposit: OwnedCurvyDeposit,
    /// Full note required by Curvy withdrawal witness construction.
    pub note: Note,
    /// Leaf index reported by Blokli when the note was committed.
    pub leaf_index: u64,
}

/// Result of an SDK withdrawal.
pub struct CurvyWithdrawalOutcome {
    /// Note identifiers that must be removed from the spendable set.
    pub spent_note_ids: Vec<String>,
    /// What the withdrawal moved to the destination, before the deployment's withdrawal fees.
    pub withdrawn: HoprBalance,
}

/// Result of a multi-owner SDK withdrawal.
pub struct CurvyOwnersWithdrawalOutcome {
    /// Per allocation, the note identifiers that must be removed from its spendable set.
    pub spent_note_ids: Vec<(PixAddressId, Vec<String>)>,
    /// What the proof moved to the destination, for all owners together.
    pub withdrawn: HoprBalance,
}

// ---------------------------------------------------------------------------
// The pool
// ---------------------------------------------------------------------------

/// Errors specific to the Curvy pool, wrapped into [`StrategyError::Other`] at the trait boundary.
#[derive(Debug, thiserror::Error)]
pub enum CurvyDepositPoolError {
    #[error("Curvy SDK operation failed: {0}")]
    Adapter(anyhow::Error),
    #[error(transparent)]
    State(#[from] CurvyStateError),
    #[error("invalid reconstructed Baby JubJub PIX withdrawal key: {0}")]
    InvalidReconstructedSecret(String),
    #[error("no Curvy scan secret is stored for PIX allocation {0:?}; its deposit data was never generated here")]
    MissingScanSecret(PixAddressId),
    /// Nothing of the allocation is left to sweep, but a spent note went to another destination than
    /// `dst`, or it is not known where it went.
    #[error("the notes of PIX allocation {id:?} are spent, but not all of them are known to have been paid to {dst}")]
    PaidElsewhere { id: PixAddressId, dst: Address },
    #[error("PIX deposit data is filed under {actual:?} but the deposit is for {expected:?}")]
    MismatchedDepositData {
        expected: PixAddressId,
        actual: PixAddressId,
    },
    #[error("PIX deposit data is of deposit pool {actual}, but this pool is {expected}")]
    ForeignPoolDepositData { expected: PixPoolId, actual: PixPoolId },
    #[error("Curvy deposit watcher stopped before the deposit was committed")]
    WatcherStopped,
    #[error(
        "Curvy recovery state is not yet confirmed by the endpoint; retry after synchronization, or use a fresh \
         state_path for a new deployment"
    )]
    ReconciliationPending,
    #[error("the Safe holds {safe_balance}, less than the {requested} the pool refill asks for")]
    SafeBalanceTooLow {
        safe_balance: HoprBalance,
        requested: HoprBalance,
    },
    #[error("Curvy indexer query failed: {0}")]
    Indexer(String),
    #[error("timed out waiting for a Curvy deposit to be committed")]
    DepositTimeout,
    #[error("could not generate a Curvy scan identity: {0}")]
    ScanIdentity(String),
    #[error(
        "Curvy pool-to-pool transfer is not supported; PIX settlement withdraws reconstructed deposits to the Safe"
    )]
    UnsupportedPoolTransfer,
    /// A transfer from the funding was asked for without an amount.
    #[error("a transfer from the funding needs an amount: an allocation is paid from one funding note plus fees")]
    FundingTransferNeedsAmount,
}

impl CurvyDepositPoolError {
    /// Whether this error proves the failed deposit moved no funds.
    ///
    /// See [`StrategyError::moved_no_funds`] for the contract. The bar is deliberately high:
    /// a `false` here costs one window of budget, a wrong `true` under-counts real spend against
    /// a safety limit.
    pub fn moved_no_funds(&self) -> bool {
        match self {
            // Both are refusals made before this item's aggregation could be submitted. A
            // failure raised after an earlier chunk was submitted arrives as
            // `AfterSubmission`, so it is not mistaken for one of these.
            Self::Adapter(error) => adapter_error_class(error).is_some_and(class_moved_no_funds),
            // A batch item rejected for naming another allocation never joined `allocate`, and a
            // funding transfer with no amount is refused before the adapter is touched.
            Self::MismatchedDepositData { .. }
            | Self::ForeignPoolDepositData { .. }
            | Self::FundingTransferNeedsAmount
            | Self::SafeBalanceTooLow { .. } => true,
            // Everything else is ambiguous: `Adapter` usually wraps a submitted aggregation whose
            // outcome was lost, and the rest leave the allocation in a state a later retry can
            // still spend.
            Self::State(_)
            | Self::InvalidReconstructedSecret(_)
            | Self::MissingScanSecret(_)
            | Self::PaidElsewhere { .. }
            | Self::WatcherStopped
            | Self::ReconciliationPending
            | Self::Indexer(_)
            | Self::DepositTimeout
            | Self::ScanIdentity(_)
            | Self::UnsupportedPoolTransfer => false,
        }
    }

    /// Whether this error is the refill refused up front because the Safe cannot pay it: nothing
    /// was sent, so it is not a failed funding, and the refill stays owed until the Safe holds enough.
    pub(crate) fn is_safe_balance_too_low(&self) -> bool {
        matches!(self, Self::SafeBalanceTooLow { .. })
    }

    /// Whether this error only means an earlier Curvy operation still has to be reconciled.
    ///
    /// Nothing about this deposit failed: the pool refuses to start another aggregation until the
    /// previous one's outcome is known, and a later flush goes through once it is. A consumer
    /// counting failed deposits must not count this one, and the spend reservation stays because
    /// the earlier operation may still have moved funds.
    pub(crate) fn is_reconciliation_pending(&self) -> bool {
        match self {
            // The recovery state is not confirmed by the endpoint yet.
            Self::ReconciliationPending => true,
            Self::Adapter(error) => matches!(
                adapter_error_class(error),
                Some(
                    sdk::RsSdkCurvyAdapterError::AmbiguousAllocation
                        | sdk::RsSdkCurvyAdapterError::RelayAttemptLimit
                        | sdk::RsSdkCurvyAdapterError::RelayFinalityPending
                        | sdk::RsSdkCurvyAdapterError::RelayFinalityUnavailable(_)
                        // The relayer holds an earlier submission over the same notes; it settles first.
                        | sdk::RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(_))
                )
            ),
            _ => false,
        }
    }

    /// Whether this error means the shielded pool has no funding left to allocate from.
    ///
    /// Distinct from [`Self::moved_no_funds`], which is also true for a malformed payload or a
    /// pre-submission refusal such as a fee-collector mismatch. A consumer watching for
    /// exhaustion — the expected end of a run — should ask this rather than treat every
    /// fund-free failure as one.
    ///
    /// ```
    /// # use hopr_strategy::pix::pools::curvy::CurvyDepositPoolError;
    /// let drained = CurvyDepositPoolError::Adapter(
    ///     hopr_strategy::pix::pools::curvy::RsSdkCurvyAdapterError::NoFunding { required: 10 }.into(),
    /// );
    /// assert!(drained.is_out_of_funding());
    /// ```
    pub fn is_out_of_funding(&self) -> bool {
        let Self::Adapter(error) = self else {
            return false;
        };
        match adapter_error_class(error) {
            Some(sdk::RsSdkCurvyAdapterError::NoFunding { .. }) => true,
            // A drain that followed an earlier chunk keeps its meaning through the tag, so it is
            // still recognisable as exhaustion even though it is no longer refundable.
            Some(
                sdk::RsSdkCurvyAdapterError::AfterSubmission { out_of_funding, .. }
                | sdk::RsSdkCurvyAdapterError::BeforeSubmission { out_of_funding, .. },
            ) => *out_of_funding,
            _ => false,
        }
    }
}

/// Whether a failed allocation means the pool has no funding left, for a caller holding a
/// [`StrategyError`].
///
/// [`CurvyDepositPoolError::is_out_of_funding`] on the wrapped error; anything else is `false`.
/// ```
/// # use hopr_strategy::errors::StrategyError;
/// # use hopr_strategy::pix::pools::curvy::{CurvyDepositPoolError, RsSdkCurvyAdapterError};
/// let drained = StrategyError::other(CurvyDepositPoolError::Adapter(
///     RsSdkCurvyAdapterError::NoFunding { required: 10 }.into(),
/// ));
/// assert!(hopr_strategy::pix::pools::curvy::is_out_of_funding(&drained));
/// assert!(!hopr_strategy::pix::pools::curvy::is_out_of_funding(
///     &StrategyError::CriteriaNotSatisfied
/// ));
/// ```
pub fn is_out_of_funding(error: &StrategyError) -> bool {
    match error {
        StrategyError::Other(error) => error
            .downcast_ref::<CurvyDepositPoolError>()
            .is_some_and(CurvyDepositPoolError::is_out_of_funding),
        _ => false,
    }
}

/// Whether an adapter error of class `class` proves its call moved no funds: a refusal raised
/// before anything of the call was submitted.
fn class_moved_no_funds(class: &sdk::RsSdkCurvyAdapterError) -> bool {
    match class {
        sdk::RsSdkCurvyAdapterError::NoFunding { .. }
        | sdk::RsSdkCurvyAdapterError::AllocationCancelled
        | sdk::RsSdkCurvyAdapterError::BeforeSubmission { .. } => true,
        sdk::RsSdkCurvyAdapterError::Sdk(error) => is_pre_submission_refusal(&error.to_string()),
        _ => false,
    }
}

/// Whether `error`, as an adapter returned it, proves its call moved no funds.
fn adapter_error_moved_no_funds(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .downcast_ref::<sdk::RsSdkCurvyAdapterError>()
        .map(sdk::RsSdkCurvyAdapterError::class)
        .is_some_and(class_moved_no_funds)
}

/// The adapter error behind `error`, seen through the batch progress a later chunk's failure carries.
fn adapter_error_class(error: &anyhow::Error) -> Option<&sdk::RsSdkCurvyAdapterError> {
    error
        .downcast_ref::<sdk::RsSdkCurvyAdapterError>()
        .map(sdk::RsSdkCurvyAdapterError::class)
}

/// Reproduces a pool-level error for one batch item, keeping the class a refund keys on.
///
/// `StrategyError` is not `Clone`. `allocate` returns `Other(CurvyDepositPoolError)`, which is
/// rebuilt faithfully; anything else is stringified, which degrades to "ambiguous" — the safe
/// direction for a refund.
fn clone_error(error: &StrategyError) -> StrategyError {
    match error {
        StrategyError::CriteriaNotSatisfied => StrategyError::CriteriaNotSatisfied,
        StrategyError::Other(error) => match error.downcast_ref::<CurvyDepositPoolError>() {
            Some(curvy) => curvy_clone(curvy).into(),
            None => StrategyError::other(anyhow::anyhow!("{error}")),
        },
        other => StrategyError::other(anyhow::anyhow!("{other}")),
    }
}

/// The SDK adapter's own error inside a pool error, when that is what it holds.
fn adapter_error(error: &StrategyError) -> Option<&sdk::RsSdkCurvyAdapterError> {
    match error {
        StrategyError::Other(error) => match error.downcast_ref::<CurvyDepositPoolError>() {
            Some(CurvyDepositPoolError::Adapter(adapter)) => adapter.downcast_ref::<sdk::RsSdkCurvyAdapterError>(),
            _ => None,
        },
        _ => None,
    }
}

/// One batch item's share of a failed allocation. After a partial settlement, an item an earlier
/// chunk completed succeeded and one no aggregation carried moved nothing, so a later top-up can
/// still pay it. Every other item gets [`clone_error`], which keeps the failure's class.
///
/// The journal keys its records by id. A caller must not use this for an id that occurs more than
/// once in the batch: the journal cannot tell which entry its record belongs to.
fn batch_item_outcome(error: &StrategyError, id: PixAddressId) -> Result<(PixAddressId, ()), StrategyError> {
    if let Some(sdk::RsSdkCurvyAdapterError::WithProgress {
        error: failure,
        settled,
        unsubmitted,
    }) = adapter_error(error)
    {
        if settled.contains(&id) {
            return Ok((id, ()));
        }
        if unsubmitted.contains(&id) {
            return Err(CurvyDepositPoolError::Adapter(
                sdk::RsSdkCurvyAdapterError::BeforeSubmission {
                    source: anyhow::anyhow!("{failure}"),
                    out_of_funding: is_out_of_funding(error),
                }
                .into(),
            )
            .into());
        }
    }
    Err(clone_error(error))
}

/// The share of a failed allocation of an id that occurs more than once in the batch. If the
/// failure carries progress, the id may have been paid once: its share never counts as fund-free
/// then, whatever the class of the failure and whichever list names the id.
fn repeated_item_error(error: &StrategyError) -> StrategyError {
    match adapter_error(error) {
        Some(sdk::RsSdkCurvyAdapterError::WithProgress { error: failure, .. }) if class_moved_no_funds(failure) => {
            CurvyDepositPoolError::Adapter(
                sdk::RsSdkCurvyAdapterError::AfterSubmission {
                    source: anyhow::anyhow!("{failure}"),
                    out_of_funding: is_out_of_funding(error),
                }
                .into(),
            )
            .into()
        }
        _ => clone_error(error),
    }
}

/// Rebuilds a [`CurvyDepositPoolError`]. Only the variants that can reach a batch outcome are
/// reproduced; the rest become an opaque `Adapter` error, which is ambiguous.
fn curvy_clone(error: &CurvyDepositPoolError) -> CurvyDepositPoolError {
    match error {
        CurvyDepositPoolError::MismatchedDepositData { expected, actual } => {
            CurvyDepositPoolError::MismatchedDepositData {
                expected: *expected,
                actual: *actual,
            }
        }
        CurvyDepositPoolError::ForeignPoolDepositData { expected, actual } => {
            CurvyDepositPoolError::ForeignPoolDepositData {
                expected: *expected,
                actual: *actual,
            }
        }
        // Rebuilt from its own type, not its Display string: `moved_no_funds` and
        // `is_reconciliation_pending` downcast, so a string would erase the classification and a
        // fund-free batch would never refund, nor a pending one be counted as pending.
        CurvyDepositPoolError::Adapter(error) => match adapter_error_class(error) {
            Some(sdk::RsSdkCurvyAdapterError::NoFunding { required }) => {
                CurvyDepositPoolError::Adapter(sdk::RsSdkCurvyAdapterError::NoFunding { required: *required }.into())
            }
            Some(sdk::RsSdkCurvyAdapterError::AfterSubmission { source, out_of_funding }) => {
                CurvyDepositPoolError::Adapter(
                    sdk::RsSdkCurvyAdapterError::AfterSubmission {
                        source: anyhow::anyhow!("{source}"),
                        out_of_funding: *out_of_funding,
                    }
                    .into(),
                )
            }
            Some(sdk::RsSdkCurvyAdapterError::BeforeSubmission { source, out_of_funding }) => {
                CurvyDepositPoolError::Adapter(
                    sdk::RsSdkCurvyAdapterError::BeforeSubmission {
                        source: anyhow::anyhow!("{source}"),
                        out_of_funding: *out_of_funding,
                    }
                    .into(),
                )
            }
            Some(sdk::RsSdkCurvyAdapterError::Sdk(inner)) => {
                CurvyDepositPoolError::Adapter(sdk::RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("{inner}")).into())
            }
            Some(sdk::RsSdkCurvyAdapterError::AllocationCancelled) => {
                CurvyDepositPoolError::Adapter(sdk::RsSdkCurvyAdapterError::AllocationCancelled.into())
            }
            // The pending classes travel per item too, or a batched flush reports the wait as a
            // failed deposit.
            Some(sdk::RsSdkCurvyAdapterError::AmbiguousAllocation) => {
                CurvyDepositPoolError::Adapter(sdk::RsSdkCurvyAdapterError::AmbiguousAllocation.into())
            }
            Some(sdk::RsSdkCurvyAdapterError::RelayAttemptLimit) => {
                CurvyDepositPoolError::Adapter(sdk::RsSdkCurvyAdapterError::RelayAttemptLimit.into())
            }
            Some(sdk::RsSdkCurvyAdapterError::RelayFinalityPending) => {
                CurvyDepositPoolError::Adapter(sdk::RsSdkCurvyAdapterError::RelayFinalityPending.into())
            }
            Some(sdk::RsSdkCurvyAdapterError::RelayFinalityUnavailable(reason)) => CurvyDepositPoolError::Adapter(
                sdk::RsSdkCurvyAdapterError::RelayFinalityUnavailable(reason.clone()).into(),
            ),
            Some(sdk::RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(reason))) => {
                CurvyDepositPoolError::Adapter(
                    sdk::RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(reason.clone())).into(),
                )
            }
            _ => CurvyDepositPoolError::Adapter(anyhow::anyhow!("{error}")),
        },
        CurvyDepositPoolError::ReconciliationPending => CurvyDepositPoolError::ReconciliationPending,
        other => CurvyDepositPoolError::Adapter(anyhow::anyhow!("{other}")),
    }
}

/// Whether an SDK error is a refusal the SDK raised *before* submitting an aggregation.
///
/// Matched on text because the SDK reports these as opaque `anyhow` messages. All of them are
/// local validation in `build_pix_aggregation`: nothing is signed, no nonce is spent and no
/// attempt is journalled. Anything not listed stays ambiguous, so a submitted-but-lost outcome
/// stays counted.
pub(crate) fn is_pre_submission_refusal(message: &str) -> bool {
    message.contains("fee-collector identity does not own the aggregator's feeNotePublicKey")
        || message.contains("PIX aggregation requires")
        || message.contains("PIX allocation amounts must be non-zero")
        || message.contains("PIX allocation owner must differ from the funding account")
        || message.contains("PIX aggregation input is not owned by the funding account")
        || message.contains("PIX aggregation inputs must")
        || message.contains("PIX relayer note must carry a non-zero gas reimbursement")
        || message.contains("PIX relayer owner must differ from the funding account")
}

impl From<CurvyDepositPoolError> for StrategyError {
    fn from(error: CurvyDepositPoolError) -> Self {
        StrategyError::other(error)
    }
}

/// A [`DirectShielder`] that makes the node's **Safe** ERC-777-`send` the float to the shield
/// router, which shields it in the same transaction, through the Safe's permission module.
///
/// This is what keeps a direct deposit non-custodial: the float goes from the Safe into the vault
/// in one atomic call. Routing it through an EOA first would work equally well on chain and would
/// put the node's whole PIX budget behind a hot key.
///
/// [`ChainWriteAccountOperations::send_erc777`] settles through the Safe module like
/// [`withdraw`](ChainWriteAccountOperations::withdraw) does for [`safe_funder`], so the shield goes
/// through the node's own transaction sequencer.
///
/// The chain API must implement [`ChainWriteAccountOperations::submission_failure`] (the connector
/// does; a type that wraps it must forward it, as `&`, `Box` and `Arc` do through `auto_impl`): the
/// trait's default classifies every failure as unknown, which would hold the float through the
/// whole settle grace for a transaction that was never sent.
fn safe_direct_shielder<Api>(api: Api) -> DirectShielder
where
    Api: ChainWriteAccountOperations + Clone + Send + Sync + 'static,
{
    Arc::new(move |payload: Erc777Payload, router: Address, gross: u128| {
        let api = api.clone();
        Box::pin(async move {
            // Enqueueing only hands the transaction to the sequencer. Whether it is broadcast —
            // every refusal by Blokli or the RPC node — comes with the confirmation, so the two
            // are classified alike.
            let pending = api
                .send_erc777(HoprBalance::from(U256::from(gross)), &router, &payload)
                .await
                .map_err(|error| ShieldFailure::NotSubmitted(error.to_string()))?;
            match pending.await {
                Ok(tx) => {
                    tracing::info!(%tx, %router, gross, "the direct shield confirmed on chain");
                    Ok(Confirmed { tx: tx.to_string() })
                }
                Err(error) => Err(shield_failure(&api, &error)),
            }
        }) as BoxFuture<'static, Result<Confirmed, ShieldFailure>>
    })
}

/// What a failed shield transaction, direct or the portal's funding, leaves the float in: the chain
/// API's own answer, [`ChainWriteAccountOperations::submission_failure`], where the table of what
/// each error means now lives.
fn shield_failure<Api>(api: &Api, error: &Api::Error) -> ShieldFailure
where
    Api: ChainWriteAccountOperations,
{
    let reason = error.to_string();
    match api.submission_failure(error) {
        SubmissionFailure::NotSubmitted => ShieldFailure::NotSubmitted(reason),
        SubmissionFailure::Reverted => ShieldFailure::Reverted { reason },
        SubmissionFailure::Unknown => ShieldFailure::Unconfirmed(reason),
    }
}

/// How long a single relayer HTTP request may take.
///
/// Separate from the deadline for a submission to reach the chain: this bounds one round trip,
/// while the submission is queued and polled for much longer.
const RELAYER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A [`PortalFunder`] that pays from the node's Safe through its chain API.
///
/// [`ChainWriteAccountOperations::withdraw`] settles through the Safe module, which is exactly
/// what funding the shield from the PIX float needs. `withdraw`'s pending future borrows the API,
/// so the API is cloned into the funding future rather than referenced.
fn safe_funder<Api>(api: Api) -> PortalFunder
where
    Api: ChainWriteAccountOperations + Clone + Send + Sync + 'static,
{
    Arc::new(
        move |portal: Address, amount: HoprBalance| -> BoxFuture<'static, Result<Confirmed, ShieldFailure>> {
            let api = api.clone();
            Box::pin(async move {
                // As for the direct shield: the call itself only hands the transaction to the
                // sequencer, so an error from it is from before anything was handed over (the
                // connector's `withdraw` and `send_erc777` share one `send_tx`). Whether it is
                // broadcast — every refusal by Blokli or the RPC node — comes with the
                // confirmation, which is classified like the direct shield's.
                let pending = api
                    .withdraw(amount, &portal)
                    .await
                    .map_err(|error| ShieldFailure::NotSubmitted(error.to_string()))?;
                match pending.await {
                    Ok(tx) => {
                        tracing::info!(%tx, %portal, "the portal funding confirmed on chain");
                        Ok(Confirmed { tx: tx.to_string() })
                    }
                    Err(error) => Err(shield_failure(&api, &error)),
                }
            })
        },
    )
}

/// How long one request to Curvy's indexer may take.
pub(super) const INDEXER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How many Blokli note lookups one reconciliation check keeps in flight.
///
/// Every lookup is a round trip of a few hundred milliseconds up to over a second, and the check
/// asks about every owned, funding and pending note. Asked one at a time, a journal of a dozen
/// notes takes longer than the Exit's 3 s deposit-data deadline. Eight overlaps those waits
/// without turning one check into a burst against Blokli.
pub(super) const NOTE_CHECK_CONCURRENCY: usize = 8;

/// The first wait between two attempts of the startup reconciliation.
const RECONCILE_RETRY_MIN: Duration = Duration::from_secs(1);

/// The longest wait between two attempts of the startup reconciliation. The wait doubles from
/// [`RECONCILE_RETRY_MIN`] up to this, so an endpoint that stays down is asked about once a
/// minute rather than hammered.
const RECONCILE_RETRY_MAX: Duration = Duration::from_secs(60);

/// The production note index: whichever [`CurvyNoteSource`] the config selected.
pub enum NoteIndex {
    Blokli(BlokliIndex<BlokliClient>),
    CurvyIndexer(indexer::CurvyIndexerSource),
}

#[async_trait::async_trait]
impl CurvyIndexSource for NoteIndex {
    async fn pending_notes(
        &self,
        after: Option<blokli_client::api::types::CurvyEventCursor>,
        first: u32,
    ) -> Result<PendingNotesPage, String> {
        match self {
            Self::Blokli(index) => index.pending_notes(after, first).await,
            Self::CurvyIndexer(index) => index.pending_notes(after, first).await,
        }
    }

    async fn committed_notes(
        &self,
        after: Option<blokli_client::api::types::CurvyEventCursor>,
        first: u32,
    ) -> Result<Vec<blokli_client::api::types::CurvyCommittedNote>, String> {
        match self {
            Self::Blokli(index) => index.committed_notes(after, first).await,
            Self::CurvyIndexer(index) => index.committed_notes(after, first).await,
        }
    }

    async fn indexed_head(&self) -> Result<(u64, u64), String> {
        match self {
            Self::Blokli(index) => index.indexed_head().await,
            Self::CurvyIndexer(index) => index.indexed_head().await,
        }
    }

    async fn nullifier_spent(&self, nullifier: String) -> Result<bool, String> {
        match self {
            Self::Blokli(index) => index.nullifier_spent(nullifier).await,
            Self::CurvyIndexer(index) => index.nullifier_spent(nullifier).await,
        }
    }

    async fn note_known(&self, note_id: String) -> Result<bool, String> {
        match self {
            Self::Blokli(index) => index.note_known(note_id).await,
            Self::CurvyIndexer(index) => index.note_known(note_id).await,
        }
    }

    async fn committed_candidates(
        &self,
        after: Option<blokli_client::api::types::CurvyEventCursor>,
        first: u32,
    ) -> Result<Vec<blokli_client::api::types::CurvyPendingNote>, String> {
        match self {
            Self::Blokli(index) => index.committed_candidates(after, first).await,
            Self::CurvyIndexer(index) => index.committed_candidates(after, first).await,
        }
    }
}

/// A [`DepositPool`] settling through the Curvy shielded pool. See the module documentation.
///
/// Deliberately **not** [`Clone`]: the discovery task is aborted on drop, and a clone that goes
/// out of scope would take it down under the pool still in use. The strategy builder wraps it in
/// an [`Arc`] instead.
pub struct CurvyDepositPool<N, I = NoteIndex, A = RsSdkCurvyAdapter<BlokliClient>, S = RedbCurvyDepositState> {
    node: Arc<N>,
    index: Arc<I>,
    adapter: Arc<A>,
    tracker: Arc<CurvyLifecycleTracker<S>>,
    cfg: CurvyDepositPoolConfig,
    /// Set once the durable state has been checked against the endpoint. Shared (an [`Arc`]) with
    /// the startup task, which must not hold the pool itself; see [`Self::start_reconciliation`].
    reconciled: Arc<tokio::sync::OnceCell<()>>,
    /// The startup reconciliation task, aborted on drop like `watcher`.
    reconciler: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
    watcher: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Serializes this pool's miss path of `generate_deposit_data`, because `store_scan_secret`
    /// replaces an existing secret. It does not protect callers that write the state outside this
    /// pool.
    scan_secret_init: tokio::sync::Mutex<()>,
}

impl<N> CurvyDepositPool<N>
where
    N: HasChainApi + Send + Sync + 'static,
{
    /// Creates the production pool: a Blokli client from `cfg.blokli_url`, the state file from
    /// `cfg.state_path` sealed under `state_password` (the PIX recovery password, see
    /// [`PixStrategyConfig::pix_recovery_password`](crate::pix::strategy::PixStrategyConfig::pix_recovery_password)),
    /// the operator key from the environment, and the Safe as the shield's funding source.
    ///
    /// Fails — rather than deferring to the first deposit — when the operator key is not set, the
    /// state file cannot be opened, or an environment override does not parse.
    ///
    /// Inside a Tokio runtime it also starts reconciling the durable state with the endpoint in
    /// the background, retrying until it passes, so that the first deposit-data request does not
    /// spend the Exit's 3 s deadline on it.
    ///
    /// No chain key is taken: a direct shield is submitted by the node's chain API, which signs
    /// with the node's own key, and the portal path signs with the operator key from the
    /// environment.
    ///
    /// # Migrating from 8.x
    ///
    /// 8.x took the node's chain key as the second argument, and shielded `initial_funding` on its
    /// own when the first deposit found the pool empty. Neither is the case any more: nothing is
    /// shielded until something calls [`DepositPool::fund`], whether the strategy's `funding`
    /// policy ([`PixFundingPolicy`](crate::pix::strategy::PixFundingPolicy)) or the caller, and a
    /// pool that is never funded fails every deposit for want of funding.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    ///
    /// use hopr_api::{chain::DepositPool, node::HasChainApi, types::primitive::prelude::HoprBalance};
    /// use hopr_strategy::{
    ///     errors::StrategyError,
    ///     pix::pools::curvy::{CurvyDepositPool, CurvyDepositPoolConfig},
    /// };
    ///
    /// async fn open_funded<N>(
    ///     node: Arc<N>,
    ///     cfg: CurvyDepositPoolConfig,
    ///     password: &str,
    ///     top_up: HoprBalance,
    /// ) -> Result<CurvyDepositPool<N>, StrategyError>
    /// where
    ///     N: HasChainApi + Send + Sync + 'static,
    /// {
    ///     // 8.x: `CurvyDepositPool::new(node, node_key, cfg, password)`.
    ///     let pool = CurvyDepositPool::new(node, cfg, password)?;
    ///     // Shields `top_up` from the Safe, gross of the shield fee.
    ///     pool.fund(top_up).await?;
    ///     Ok(pool)
    /// }
    /// ```
    pub fn new(node: Arc<N>, cfg: CurvyDepositPoolConfig, state_password: &str) -> Result<Self, StrategyError> {
        Self::build(node, cfg, state_password, None)
    }

    /// Stops a closed Session's allocations before submission; without it a cancelled deposit runs to its end.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use hopr_api::node::HasChainApi;
    /// # use hopr_strategy::pix::{
    /// #     pools::curvy::{CurvyDepositPool, CurvyDepositPoolConfig},
    /// #     strategy::{PixStrategy, PixStrategyConfig},
    /// # };
    /// # fn open<N>(node: Arc<N>, cfg: CurvyDepositPoolConfig, password: &str) -> anyhow::Result<()>
    /// # where
    /// #     N: HasChainApi + Send + Sync + 'static,
    /// # {
    /// let builder = PixStrategy::new(PixStrategyConfig::default());
    /// let pool = CurvyDepositPool::new(node, cfg, password)?.with_deposit_cancel(builder.deposit_cancel());
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_deposit_cancel(self, cancel: crate::pix::strategy::PixDepositCancel) -> Self {
        self.adapter.attach_deposit_cancel(cancel);
        self
    }

    /// [`Self::new`], but the requests to the Curvy relayer and the Curvy indexer go through
    /// `http`, for example to send them from a given local address or through a proxy, outside a
    /// tunnel. Blokli traffic does not use it; see [`CurvyDepositPoolConfig::blokli_dns_override`]
    /// and [`CurvyDepositPoolConfig::interface`].
    /// Timeouts are the same as under [`Self::new`].
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use hopr_api::node::HasChainApi;
    /// # use hopr_strategy::{
    /// #     errors::StrategyError,
    /// #     pix::pools::curvy::{CurvyDepositPool, CurvyDepositPoolConfig},
    /// # };
    /// # fn open<N>(node: Arc<N>, cfg: CurvyDepositPoolConfig, password: &str) -> anyhow::Result<CurvyDepositPool<N>>
    /// # where
    /// #     N: HasChainApi + Send + Sync + 'static,
    /// # {
    /// let http = reqwest::Client::builder()
    ///     .local_address("192.0.2.10".parse::<std::net::IpAddr>()?)
    ///     .build()?;
    /// Ok(CurvyDepositPool::with_http_client(node, cfg, password, http)?)
    /// # }
    /// ```
    pub fn with_http_client(
        node: Arc<N>,
        cfg: CurvyDepositPoolConfig,
        state_password: &str,
        http: reqwest::Client,
    ) -> Result<Self, StrategyError> {
        Self::build(node, cfg, state_password, Some(http))
    }

    fn build(
        node: Arc<N>,
        mut cfg: CurvyDepositPoolConfig,
        state_password: &str,
        http: Option<reqwest::Client>,
    ) -> Result<Self, StrategyError> {
        // The pool never funds itself any more. Without `deny_unknown_fields` (see the config
        // docs) a leftover setting would be ignored without a word, and the first deposit would
        // fail for want of funding with nothing pointing at the setting.
        #[allow(deprecated)]
        let leftover_initial_funding = cfg.initial_funding.is_some();
        if leftover_initial_funding {
            tracing::warn!(
                "`initial_funding` is no longer read: the pool never funds itself; configure the strategy's `funding` \
                 policy or fund the pool through the node API"
            );
        }
        #[allow(deprecated)]
        let leftover_env = INITIAL_FUNDING_ENV;
        if std::env::var_os(leftover_env).is_some() {
            tracing::warn!(
                "{leftover_env} is no longer read: the pool never funds itself; configure the strategy's `funding` \
                 policy or fund the pool through the node API"
            );
        }
        // Environment overrides are applied before validation, so an override that contradicts
        // the file is caught here rather than at the first deposit.
        apply_env_overrides(&mut cfg, |name| std::env::var(name).ok())?;
        StrategyError::validate_config(&cfg)?;
        // After the overrides, so an env-selected mode is judged rather than the file's default.
        validate_mode_requirements(&cfg)?;

        // Portal deployment is self-signed even when proofs go through the relayer.
        let operator_key = if cfg.submission == CurvySubmission::Operator || cfg.shielding == CurvyShielding::Portal {
            std::env::var(&cfg.operator_key_env).map_err(|_| {
                StrategyError::InvalidConfiguration(format!(
                    "environment variable {} must hold a valid Curvy signing key for operator submission or portal \
                     shielding",
                    cfg.operator_key_env
                ))
            })?
        } else {
            String::new()
        };
        let state_path = cfg
            .state_path
            .clone()
            .unwrap_or_else(|| default_state_path(&node.identity().node_address, cfg.pool_id));
        let custom_http_client = http.is_some();
        // Every request sets its own timeout, so one client serves both the relayer and the indexer.
        let http = match http {
            Some(http) => http,
            None => pool_http_builder(&cfg).build().map_err(|error| {
                StrategyError::other(anyhow::anyhow!("could not build the Curvy pool's HTTP client: {error}"))
            })?,
        };
        let state = RedbCurvyDepositState::open(&state_path, state_password)
            .map_err(|error| StrategyError::other(anyhow::anyhow!("{}: {error}", state_path.display())))?;
        let blokli = BlokliClient::new(
            cfg.blokli_url.clone(),
            BlokliClientConfig {
                dns_override: cfg.blokli_dns_override.map(|addr| blokli_client::BlokliDnsOverride {
                    ip: addr.ip(),
                    port: Some(addr.port()).filter(|&port| port != 0),
                }),
                ..Default::default()
            },
        );
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let blokli = match &cfg.interface {
            Some(interface) => blokli.with_interface(interface),
            None => blokli,
        };
        let blokli = Arc::new(blokli);
        // One handle, shared by the bridge that stamps the id on notes and the tracker whose
        // detector filters on it, so an unstated id is looked up once and both use the same answer.
        let token = match cfg.token {
            Some(id) => VaultToken::configured(id),
            None => VaultToken::from_blokli(Arc::clone(&blokli)),
        };
        let adapter = RsSdkCurvyAdapter::new(
            Arc::clone(&blokli),
            cfg.blokli_url.to_string(),
            RsSdkCurvyAdapterConfig::new(operator_key, token.clone())
                .with_pool(cfg.pool_id)
                .with_modes(cfg.shielding, cfg.submission, cfg.relayer_url.clone())
                .with_note_source(cfg.note_source, cfg.curvy_indexer_url.clone())
                .with_direct_shield_settle_grace(cfg.direct_shield_settle_grace),
            safe_funder(node.chain_api().clone()),
            match cfg.shielding {
                CurvyShielding::Direct => Some(safe_direct_shielder(node.chain_api().clone())),
                CurvyShielding::Portal => None,
            },
            match cfg.submission {
                CurvySubmission::Relayer => {
                    let url = cfg
                        .relayer_url
                        .clone()
                        .expect("validated: `relayer_url` is required for relayed submission");
                    Some(Arc::new(relayer::RelayClient::with_http_client(
                        url,
                        http.clone(),
                        RELAYER_REQUEST_TIMEOUT,
                    )))
                }
                CurvySubmission::Operator => None,
            },
            &state,
        )
        .map_err(StrategyError::other)?
        .with_indexer_http_client(http.clone())
        .with_blokli_http_client(
            sdk::blokli_http_client(pool_http_builder(&cfg), &cfg.blokli_url, cfg.blokli_dns_override)
                .map_err(StrategyError::other)?,
        );
        tracing::info!(
            pool = %cfg.pool_id,
            state = %state_path.display(),
            blokli = %cfg.blokli_url,
            blokli_dns_override = ?cfg.blokli_dns_override,
            %token,
            shielding = ?cfg.shielding,
            submission = ?cfg.submission,
            relayer = cfg.relayer_url.as_ref().map(|url| url.to_string()),
            note_source = ?cfg.note_source,
            curvy_indexer = cfg.curvy_indexer_url.as_ref().map(|url| url.to_string()),
            custom_http_client,
            "Curvy PIX deposit pool ready"
        );
        let index = match cfg.note_source {
            CurvyNoteSource::Blokli => NoteIndex::Blokli(BlokliIndex(Arc::clone(&blokli))),
            CurvyNoteSource::CurvyIndexer => {
                let url = cfg
                    .curvy_indexer_url
                    .clone()
                    .expect("validated: `curvy_indexer_url` is required for the Curvy indexer");
                let api = indexer::HttpSyncApi::with_http_client(url, http.clone(), INDEXER_REQUEST_TIMEOUT);
                // The chain id comes from the same Blokli the pool discovers the deployment through.
                let chain = Arc::new(indexer::BlokliChainId::new(Arc::clone(&blokli)));
                NoteIndex::CurvyIndexer(indexer::CurvyIndexerSource(indexer::CurvyIndexerClient::new(
                    api, chain,
                )))
            }
        };
        // Nothing asks for an unstated id until the first deposit or the first watched note.
        // Asking now puts the answer, or the reason there is none, next to the line above
        // instead of minutes later in the middle of a Session. It is only a head start: a
        // lookup that fails here is made again when the id is needed.
        if token.get().is_none()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let token = token.clone();
            runtime.spawn(async move {
                if let Err(error) = token.resolve().await {
                    tracing::warn!(%error, "could not resolve the Curvy vault token id yet; it is looked up again when first needed");
                }
            });
        }
        let tracker = CurvyLifecycleTracker::for_vault_token(token, Arc::new(state));
        let pool = Self::assemble(node, cfg, index, adapter, tracker);
        pool.start_reconciliation();
        Ok(pool)
    }
}

impl<N, I, A, S> CurvyDepositPool<N, I, A, S>
where
    N: HasChainApi + Send + Sync + 'static,
    I: CurvyIndexSource,
    A: CurvySdkAdapter,
    S: CurvyDepositState,
{
    /// Assembles a pool from its parts — the note index, the SDK bridge, the detector and the
    /// state — bypassing [`Self::new`]'s environment and endpoint wiring.
    ///
    /// This is how tests drive the whole pool without a chain: a scripted index, a fake adapter
    /// and a temporary state file, with the real detector, tracker and watcher in between.
    pub fn with_parts(
        node: Arc<N>,
        cfg: CurvyDepositPoolConfig,
        index: I,
        adapter: A,
        detector: RsCoreCurvyNoteDetector,
        state: S,
    ) -> Self {
        let tracker = CurvyLifecycleTracker::new(Arc::new(detector), Arc::new(state));
        Self::assemble(node, cfg, index, adapter, tracker)
    }

    fn assemble(
        node: Arc<N>,
        cfg: CurvyDepositPoolConfig,
        index: I,
        adapter: A,
        tracker: CurvyLifecycleTracker<S>,
    ) -> Self {
        Self {
            node,
            index: Arc::new(index),
            adapter: Arc::new(adapter),
            tracker: Arc::new(tracker),
            cfg,
            reconciled: Arc::new(tokio::sync::OnceCell::new()),
            reconciler: parking_lot::Mutex::new(None),
            watcher: parking_lot::Mutex::new(None),
            scan_secret_init: tokio::sync::Mutex::new(()),
        }
    }

    /// The durable state, for inspection.
    pub fn state(&self) -> &S {
        &self.tracker.state
    }

    /// Complete reconciliation once the endpoint can account for our durable state.
    /// A failed check leaves the cell uninitialized, so the next operation retries it.
    async fn ensure_reconciled(&self) -> Result<(), CurvyDepositPoolError> {
        reconcile_once(&self.reconciled, &*self.index, &*self.tracker.state, &*self.adapter).await
    }

    /// Runs the reconciliation in the background so that the first request does not pay for it.
    ///
    /// The check is a series of Blokli round trips that took 4.7 to 6.3 s in the field, past the
    /// Exit's fixed 3 s deadline for deposit data, so an Exit whose first request ran it refused
    /// the Session. Started from [`Self::new`], it is normally finished before any request
    /// arrives. A request that does arrive earlier waits for the running attempt through the
    /// shared cell (or retries it if that attempt fails), exactly as before.
    ///
    /// The task retries with a doubling wait, from [`RECONCILE_RETRY_MIN`] up to
    /// [`RECONCILE_RETRY_MAX`], until the check passes, because Blokli may not be reachable yet
    /// when the node starts. It stops as soon as the cell is set, including when a request set it
    /// first. Only the pieces the check needs are captured, never `self`, so that dropping the
    /// pool is what ends the task (see `Drop`), as with [`Self::ensure_watcher`].
    ///
    /// Does nothing without a Tokio runtime, like the vault-token head start in [`Self::new`];
    /// the first operation then reconciles, as it always did.
    pub(crate) fn start_reconciliation(&self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // Like `ensure_watcher`: a task that is still running is not replaced, so calling this
        // twice never detaches the first task from `Drop`.
        let mut reconciler = self.reconciler.lock();
        if reconciler.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let reconciled = Arc::clone(&self.reconciled);
        let index = Arc::clone(&self.index);
        let tracker = Arc::clone(&self.tracker);
        let adapter = Arc::clone(&self.adapter);
        let started = tokio::time::Instant::now();
        *reconciler = Some(runtime.spawn(async move {
            let mut delay = RECONCILE_RETRY_MIN;
            let mut attempts = 0_u32;
            while !reconciled.initialized() {
                attempts += 1;
                match reconcile_once(&reconciled, &*index, &*tracker.state, &*adapter).await {
                    Ok(()) => {
                        tracing::info!(
                            elapsed = ?started.elapsed(),
                            attempts,
                            "Curvy state reconciled with the endpoint"
                        );
                        return;
                    }
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            retry_in = ?delay,
                            attempts,
                            "could not reconcile the Curvy state with the endpoint yet"
                        );
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(RECONCILE_RETRY_MAX);
                    }
                }
            }
        }));
    }

    /// A fresh discovery identity. The Exit keeps `v` and `K`; the Entry gets `K` and `V`.
    /// The unused scalar `k` is unrelated to the SSA private key that authorizes spending.
    fn generate_scan_secret() -> Result<CurvyScanSecret, CurvyDepositPoolError> {
        let (k, v, big_k, big_v) =
            stealth::new_meta().map_err(|error| CurvyDepositPoolError::ScanIdentity(error.to_string()))?;
        // PIX does not use this scalar. Retaining it would not authorize spending an SSA-owned note.
        drop(Zeroizing::new(k));
        let v = Zeroizing::new(v);
        let v_bytes = Zeroizing::new(
            const_hex::decode(v.as_str()).map_err(|error| CurvyDepositPoolError::ScanIdentity(error.to_string()))?,
        );
        if v_bytes.len() > 32 {
            return Err(CurvyDepositPoolError::ScanIdentity(
                "view scalar exceeds 32 bytes".to_owned(),
            ));
        }
        let mut v_be = Zeroizing::new([0u8; 32]);
        v_be[32 - v_bytes.len()..].copy_from_slice(&v_bytes);
        let view = Bn254Keypair::from_secret_be(v_be.as_ref())
            .map_err(|error| CurvyDepositPoolError::ScanIdentity(error.to_string()))?;
        let spend_meta_key = detect::public_key_from_dec(&big_k).map_err(CurvyDepositPoolError::ScanIdentity)?;
        let secret = CurvyScanSecret::new(view, spend_meta_key);
        // The two libraries must agree on `V`, or the Entry seals notes the Exit cannot find.
        let advertised = detect::view_key_dec(secret.view().public()).map_err(CurvyDepositPoolError::ScanIdentity)?;
        if advertised != big_v {
            return Err(CurvyDepositPoolError::ScanIdentity(
                "derived view key does not match Curvy's".to_owned(),
            ));
        }
        Ok(secret)
    }

    fn bjj_secret(key: &BjjKeypair) -> Result<ScalarSigningKey, CurvyDepositPoolError> {
        detect::bjj_secret(key).map_err(CurvyDepositPoolError::InvalidReconstructedSecret)
    }

    /// The committed notes the store has for the allocation `id`, told apart by whether the chain
    /// has seen their nullifiers. The store is left as it is.
    ///
    /// Notes marked by [`CurvyDepositState::mark_spent`] count as spent without asking: an index
    /// that serves finalized checkpoints reports a nullifier only some time after its withdrawal
    /// was included.
    async fn stored_notes(&self, id: &PixAddressId, key: &BjjKeypair) -> Result<StoredNotes, CurvyDepositPoolError> {
        let marked = self.tracker.state.marked_spent(id)?;
        let mut stored = StoredNotes {
            secret: Self::bjj_secret(key)?,
            expected: self.tracker.state.expected_amount(id)?,
            unspent: Vec::new(),
            spent: Vec::new(),
        };
        for note in self.tracker.state.committed_notes(id)? {
            let nullifier = U256::from_be_bytes(fr_to_be_32(&note.note.nullifier()));
            if marked.contains(&committed_note_id(&note))
                || self
                    .index
                    .nullifier_spent(format!("{nullifier:#066x}"))
                    .await
                    .map_err(CurvyDepositPoolError::Indexer)?
            {
                stored.spent.push(note);
            } else {
                stored.unspent.push(note);
            }
        }
        Ok(stored)
    }

    /// Runs the store cleanup `op`, up to three times.
    fn retry_cleanup<T>(&self, op: impl Fn(&S) -> Result<T, CurvyStateError>) -> Result<T, CurvyDepositPoolError> {
        let mut last_error = None;
        for _ in 0..3 {
            match op(&self.tracker.state) {
                Ok(done) => return Ok(done),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.expect("at least one cleanup attempt was made").into())
    }

    fn mark_spent(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyDepositPoolError> {
        self.retry_cleanup(|state| state.mark_spent(id, note_ids, dst))
    }

    fn settle_sweep(
        &self,
        id: &PixAddressId,
        spent_note_ids: &[String],
        owner: &BjjPublicKey,
        dst: &Address,
    ) -> Result<SettleOutcome, CurvyDepositPoolError> {
        self.retry_cleanup(|state| state.settle_sweep(id, spent_note_ids, owner, dst))
    }

    /// Whether the allocation `id` owns nothing besides its spent notes `spent_note_ids` and is
    /// unsettled only because its deposit was never announced. There is nothing to wait for then,
    /// and its key is kept in case another note arrives.
    fn is_swept_but_unannounced(
        &self,
        id: &PixAddressId,
        spent_note_ids: &[String],
    ) -> Result<bool, CurvyDepositPoolError> {
        let state = &self.tracker.state;
        let unannounced =
            state.expected_amount(id)? == ExpectedAmount::Unknown && !state.owns_value_besides(id, spent_note_ids)?;
        if unannounced {
            tracing::warn!(
                allocation = ?id,
                "swept an allocation whose deposit was never announced; its key is kept in case another note arrives"
            );
        }
        Ok(unannounced)
    }

    /// Runs `attempt` until it stops failing on lag: the SDK proves a sweep against the tree it
    /// syncs from the note source, and when the notes come from Curvy's indexer that tree is a
    /// *finalized* checkpoint, which trails the chain's own note index while a batch settles
    /// ("index did not reconcile"). That lag is waited out within
    /// [`CurvyDepositPoolConfig::max_deposit_tracking_time`], the budget an allocation gets.
    async fn retry_sweep_lag<T, F, Fut>(&self, ids: &[PixAddressId], mut attempt: F) -> Result<T, CurvyDepositPoolError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, A::Error>>,
    {
        let deadline = tokio::time::Instant::now() + self.cfg.max_deposit_tracking_time;
        let poll = tree_lag_poll_interval(self.cfg.max_deposit_tracking_time);
        let mut waited = 0u32;
        loop {
            match attempt().await {
                Ok(outcome) => {
                    if waited > 0 {
                        tracing::info!(
                            allocations = ?ids,
                            attempts = waited + 1,
                            "swept once the committed tree caught up with the chain"
                        );
                    }
                    return Ok(outcome);
                }
                Err(error) if is_retryable_lag(&error.to_string()) && tokio::time::Instant::now() + poll < deadline => {
                    waited += 1;
                    tracing::info!(
                        allocations = ?ids,
                        %error,
                        attempt = waited,
                        retry_in = ?poll,
                        "the committed tree or the chain read behind it is not ready for the sweep yet; waiting"
                    );
                    tokio::time::sleep(poll).await;
                }
                Err(error) => return Err(CurvyDepositPoolError::Adapter(error.into())),
            }
        }
    }

    /// Watches `id` for a history scan, until the returned watch is dropped. Fails without a scan
    /// secret: this node cannot look for notes of the allocation then.
    fn watch_history(&self, id: &PixAddressId, address: BjjPublicKey) -> Result<HistoryWatch, CurvyDepositPoolError> {
        // An amount no allocation reaches: a scan covers all of the history only while `id` is
        // watched, and a waiter that resolves ends the watch.
        self.watch_allocation(id, address, HoprBalance::from(U256::MAX))?
            .ok_or(CurvyDepositPoolError::MissingScanSecret(*id))
    }

    /// Has the discovery scan all the index holds for the allocations of `watches` and store the
    /// notes it finds. Returns whether that finished before `deadline`. The watches are to be
    /// held until the allocations are settled.
    ///
    /// The watcher sees an allocation only while somebody waits for it, so the store may lack a
    /// note that arrived meanwhile, for example during a proof or while the node was down.
    async fn scan_history(&self, watches: &[HistoryWatch], deadline: tokio::time::Instant) -> bool {
        if watches.is_empty() {
            // The watcher rests while nobody waits.
            return true;
        }
        let scan = async {
            self.tracker.scanned().await;
            // A note that commits during a pass can be missed by it: no longer pending, and
            // beyond the head the pass started from. The next pass covers that note.
            self.tracker.scanned().await;
        };
        tokio::time::timeout_at(deadline, scan).await.is_ok()
    }

    /// Runs [`scan_history`](Self::scan_history) for the allocation `id` alone and returns its
    /// watch, or fails with [`StrategyError::CriteriaNotSatisfied`] if there was no time for it.
    async fn scan_allocation(&self, id: &PixAddressId, address: BjjPublicKey) -> Result<HistoryWatch, StrategyError> {
        let watch = self.watch_history(id, address)?;
        if self
            .scan_history(std::slice::from_ref(&watch), self.tracking_deadline())
            .await
        {
            Ok(watch)
        } else {
            tracing::warn!(
                allocation = ?id,
                "could not look for other notes of a spent allocation in time; its key is kept for the next sweep"
            );
            Err(StrategyError::CriteriaNotSatisfied)
        }
    }

    /// The deadline of a wait that starts now.
    fn tracking_deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.cfg.max_deposit_tracking_time
    }

    /// Sweeps the allocation `id` to `dst`, waiting for a commitment if it has nothing committed
    /// yet. See [`withdraw_deposit`](DepositPool::withdraw_deposit).
    ///
    /// A full sweep counts as done only once a history scan that started after its last
    /// withdrawal has found no other note. A note it does find is withdrawn as well.
    async fn sweep(
        &self,
        id: &PixAddressId,
        key: &BjjKeypair,
        dst: Address,
        amount: Option<HoprBalance>,
    ) -> Result<(), StrategyError> {
        let full = amount.is_none();
        // The key is routinely recovered before the allocation is committed: the Exit collects
        // shares while the Entry is still proving and the operator still committing. The pool
        // owns its retries, so wait for the commitment here, bounded by the same deadline a
        // deposit gets.
        let mut deadline = self.tracking_deadline();
        // The watch of a scan that finished since the last withdrawal.
        let mut scan: Option<HistoryWatch> = None;
        let mut withdrawn = false;
        let mut timed_out = false;
        loop {
            let stored = self.stored_notes(id, key).await?;
            // Settled by an earlier sweep, whose caller may not have learned of it.
            if full
                && stored.is_empty()
                && let Some(settled) = self
                    .tracker
                    .state
                    .settled_sweep(id)
                    .map_err(CurvyDepositPoolError::from)?
                && settled.owner == *key.public()
            {
                if settled.dst != dst {
                    return Err(CurvyDepositPoolError::PaidElsewhere { id: *id, dst }.into());
                }
                tracing::info!(allocation = ?id, %dst, "Curvy PIX allocation was already swept");
                return Ok(());
            }
            // The deposit may come in several notes. A full sweep takes them together, or what
            // there is of them when the wait ends.
            if stored.unspent.iter().any(has_value) && (!full || timed_out || stored.is_complete()) {
                self.tracker
                    .state
                    .record_withdrawal(id, &stored.unspent_ids(), &dst)
                    .map_err(CurvyDepositPoolError::from)?;
                let outcome = self
                    .retry_sweep_lag(std::slice::from_ref(id), || {
                        self.adapter
                            .withdraw(&stored.secret, stored.unspent.clone(), dst, amount)
                    })
                    .await?;
                #[cfg(all(feature = "telemetry", not(test)))]
                crate::pix::strategy::METRIC_PIX_LAST_SWEEP.set(
                    &[&crate::pix::strategy::pool_label(self.cfg.pool_id)],
                    // Whole wxHOPR, as the gauge's name says; `amount()` is wei.
                    u128::try_from(outcome.withdrawn.amount())
                        .map(|wei| wei as f64 / 1e18)
                        .unwrap_or(f64::MAX),
                );
                tracing::info!(allocation = ?id, withdrawn = %outcome.withdrawn, %dst, "swept a Curvy PIX allocation");
                self.mark_spent(id, &outcome.spent_note_ids, &dst)?;
                // A note may have arrived during the proof, which nobody watched for.
                let scanned = self.scan_allocation(id, *key.public()).await;
                if full {
                    withdrawn = true;
                    scan = Some(scanned?);
                    deadline = self.tracking_deadline();
                    // The rest of a short deposit is not waited for twice; another note is.
                    timed_out &= !stored.is_complete();
                    continue;
                }
                if scanned.is_ok() {
                    let mut spent_note_ids = stored.spent_ids();
                    spent_note_ids.extend(outcome.spent_note_ids);
                    // What is left is withdrawn by a later call.
                    self.settle_sweep(id, &spent_note_ids, key.public(), &dst)?;
                }
                return Ok(());
            }
            // Every note with value is spent, by this sweep or by an earlier withdrawal whose
            // outcome was lost.
            if full
                && stored.is_complete()
                && stored.spent_by(key.public())
                && !self
                    .tracker
                    .state
                    .owns_value_besides(id, &stored.spent_ids())
                    .map_err(CurvyDepositPoolError::from)?
            {
                if scan.is_none() {
                    scan = Some(self.scan_allocation(id, *key.public()).await?);
                    // Read again what the scan has added.
                    continue;
                }
                match self.settle_sweep(id, &stored.spent_ids(), key.public(), &dst)? {
                    SettleOutcome::Settled => {
                        if !withdrawn {
                            tracing::info!(allocation = ?id, %dst, "Curvy PIX allocation was already swept");
                        }
                        return Ok(());
                    }
                    SettleOutcome::PaidElsewhere => {
                        return Err(CurvyDepositPoolError::PaidElsewhere { id: *id, dst }.into());
                    }
                    SettleOutcome::Open => {
                        if self.is_swept_but_unannounced(id, &stored.spent_ids())? {
                            return Err(StrategyError::CriteriaNotSatisfied);
                        }
                        // A note arrived since the store was read: wait until it is committed.
                    }
                }
            }
            if timed_out {
                if withdrawn {
                    tracing::warn!(
                        allocation = ?id,
                        expected = %stored.expected.announced(),
                        "the swept allocation owns another note or was not paid in full; its key is kept for the next sweep"
                    );
                } else {
                    tracing::debug!(allocation = ?id, "no committed Curvy notes to sweep yet");
                }
                return Err(StrategyError::CriteriaNotSatisfied);
            }
            // The store is read once more after a timeout.
            let beyond = stored.committed() + HoprBalance::from(U256::one());
            let minimum = if full {
                beyond.max(stored.expected.announced())
            } else {
                beyond
            };
            timed_out = !self.await_commitment(id, *key.public(), minimum, deadline).await?;
        }
    }

    /// Sweeps `group` to `dst` in one multi-owner proof and returns one outcome per allocation.
    ///
    /// When every attempt at the proof failed before anything was submitted, each allocation of a
    /// group of several is swept on its own by [`withdraw_deposit`](DepositPool::withdraw_deposit),
    /// so one allocation that cannot be withdrawn does not fail the others. Once an attempt may
    /// have been submitted, the group fails together.
    ///
    /// An allocation that owns another note with value once the proof has landed, or that was not
    /// paid in full, gets no outcome here: it is added to `alone`, for the caller to sweep. One
    /// whose deposit was never announced fails with [`StrategyError::CriteriaNotSatisfied`], and one
    /// with an earlier spent note that may have gone elsewhere with
    /// [`CurvyDepositPoolError::PaidElsewhere`].
    async fn withdraw_owner_group<'k>(
        &self,
        group: Vec<(PixAddressId, &'k BjjKeypair, StoredNotes)>,
        dst: Address,
        alone: &mut Vec<(PixAddressId, &'k BjjKeypair)>,
    ) -> Vec<Result<(PixAddressId, ()), StrategyError>> {
        let ids = group.iter().map(|(id, ..)| *id).collect::<Vec<_>>();
        let owners = group
            .iter()
            .map(|(id, _, stored)| (*id, &stored.secret, stored.unspent.clone()))
            .collect::<Vec<_>>();
        for (id, _, stored) in &group {
            if let Err(error) = self.tracker.state.record_withdrawal(id, &stored.unspent_ids(), &dst) {
                tracing::error!(allocation = ?id, %error, "could not record a multi-owner Curvy PIX withdrawal; not submitting it");
                let error = StrategyError::from(CurvyDepositPoolError::from(error));
                return ids.iter().map(|_| Err(clone_error(&error))).collect();
            }
        }
        let maybe_submitted = std::sync::atomic::AtomicBool::new(false);
        let attempt = || async {
            let result = self.adapter.withdraw_owners(owners.clone(), dst).await;
            if let Err(error) = &result
                && !adapter_error_moved_no_funds(error)
            {
                maybe_submitted.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            result
        };
        let outcome = match self.retry_sweep_lag(&ids, attempt).await {
            Ok(outcome) => outcome,
            Err(error)
                if group.len() > 1
                    && !maybe_submitted.load(std::sync::atomic::Ordering::Relaxed)
                    && error.moved_no_funds() =>
            {
                tracing::warn!(
                    %error,
                    allocations = ?ids,
                    "multi-owner Curvy PIX withdrawal failed before submission; sweeping its allocations one by one"
                );
                let mut outcomes = Vec::with_capacity(group.len());
                for (id, key, ..) in &group {
                    outcomes.push(
                        self.withdraw_deposit(id, key, dst, None)
                            .await
                            .map(|receipt| (*id, receipt)),
                    );
                }
                return outcomes;
            }
            Err(error) => {
                let error = StrategyError::from(error);
                tracing::error!(%error, allocations = ?ids, "multi-owner Curvy PIX withdrawal failed");
                return ids.into_iter().map(|_| Err(clone_error(&error))).collect();
            }
        };
        #[cfg(all(feature = "telemetry", not(test)))]
        crate::pix::strategy::METRIC_PIX_LAST_SWEEP.set(
            &[&crate::pix::strategy::pool_label(self.cfg.pool_id)],
            // Whole wxHOPR, as the gauge's name says; `amount()` is wei.
            u128::try_from(outcome.withdrawn.amount())
                .map(|wei| wei as f64 / 1e18)
                .unwrap_or(f64::MAX),
        );
        tracing::info!(
            allocations = ids.len(),
            withdrawn = %outcome.withdrawn,
            %dst,
            "swept Curvy PIX allocations in one withdrawal"
        );
        let mut spent = outcome.spent_note_ids;
        let mut outcomes = Vec::with_capacity(group.len());
        // Held until every allocation is settled.
        let mut watches = Vec::with_capacity(group.len());
        let mut unsettled = Vec::with_capacity(group.len());
        for (id, key, stored) in &group {
            let landed = spent
                .iter()
                .position(|(owner, _)| owner == id)
                .map(|index| spent.swap_remove(index).1)
                .unwrap_or_default();
            let watch = self
                .mark_spent(id, &landed, &dst)
                .and_then(|()| self.watch_history(id, *key.public()));
            match watch {
                Ok(watch) => {
                    watches.push(watch);
                    let mut spent_note_ids = stored.spent_ids();
                    spent_note_ids.extend(landed);
                    unsettled.push((id, key, spent_note_ids));
                }
                Err(error) => {
                    tracing::error!(allocation = ?id, %error, "could not look for other notes of a swept allocation");
                    outcomes.push(Err(error.into()));
                }
            }
        }
        if !self.scan_history(&watches, self.tracking_deadline()).await {
            tracing::warn!(
                allocations = ?ids,
                "could not look for other notes of the swept allocations in time; their keys are kept for the next sweep"
            );
            outcomes.extend(unsettled.iter().map(|_| Err(StrategyError::CriteriaNotSatisfied)));
            return outcomes;
        }
        for (id, key, spent_note_ids) in unsettled {
            match self.settle_sweep(id, &spent_note_ids, key.public(), &dst) {
                Ok(SettleOutcome::Settled) => outcomes.push(Ok((*id, ()))),
                Ok(SettleOutcome::PaidElsewhere) => {
                    outcomes.push(Err(CurvyDepositPoolError::PaidElsewhere { id: *id, dst }.into()));
                }
                Ok(SettleOutcome::Open) => match self.is_swept_but_unannounced(id, &spent_note_ids) {
                    Ok(true) => outcomes.push(Err(StrategyError::CriteriaNotSatisfied)),
                    Ok(false) => alone.push((*id, *key)),
                    Err(error) => outcomes.push(Err(error.into())),
                },
                Err(error) => outcomes.push(Err(error.into())),
            }
        }
        outcomes
    }

    /// Waits, until `deadline`, for the committed notes of `id` to be worth `minimum`, using the
    /// same discovery path as [`notify_deposit`](DepositPool::notify_deposit). Returns whether
    /// they are, at once if they already were.
    ///
    /// Only possible on the node that generated the allocation's deposit data, since that is
    /// where the scan secret lives; anywhere else there is nothing to wait with.
    async fn await_commitment(
        &self,
        id: &PixAddressId,
        address: BjjPublicKey,
        minimum: HoprBalance,
        deadline: tokio::time::Instant,
    ) -> Result<bool, CurvyDepositPoolError> {
        let Some(receiver) = self.watch_allocation(id, address, minimum)? else {
            return Ok(false);
        };
        match tokio::time::timeout_at(deadline, receiver).await {
            Ok(Ok(_)) => Ok(true),
            Ok(Err(_)) => Err(CurvyDepositPoolError::WatcherStopped),
            Err(_) => {
                tracing::debug!(allocation = ?id, "gave up waiting for the allocation to be committed");
                Ok(false)
            }
        }
    }

    /// Has the discovery look for notes of `id`, from where its history can start, until the
    /// returned receiver resolves or is dropped. It resolves once `minimum` is committed. `None`
    /// without a scan secret.
    fn watch_allocation(
        &self,
        id: &PixAddressId,
        address: BjjPublicKey,
        minimum: HoprBalance,
    ) -> Result<Option<futures::channel::oneshot::Receiver<HoprBalance>>, CurvyDepositPoolError> {
        let Some(scan_secret) = self.tracker.state.scan_secret(id)? else {
            return Ok(None);
        };
        let receiver = self.tracker.watch(*id, address, scan_secret, minimum)?;
        self.ensure_watcher();
        Ok(Some(receiver))
    }

    /// Starts the discovery task if it is not running. Needs a Tokio runtime, which every caller
    /// has: it is reached from the strategy's event loop.
    fn ensure_watcher(&self) {
        let mut watcher = self.watcher.lock();
        if watcher.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        // Only the index and the tracker are captured — never `self` — so that dropping the pool
        // is what ends the task (see `Drop`) rather than the task keeping the pool alive.
        let index = Arc::clone(&self.index);
        let tracker = Arc::clone(&self.tracker);
        *watcher = Some(tokio::spawn(lifecycle::run_watcher(
            index,
            tracker,
            self.cfg.max_deposit_tracking_time,
        )));
    }

    async fn allocate(
        &self,
        deposits: Vec<(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)>,
    ) -> Result<(), StrategyError> {
        self.ensure_reconciled().await?;
        // The funding note has to be *committed* before it can be spent, and committed by
        // whoever commits on this deployment: under `submission: relayer` that is the shared
        // batch-prover, on its own schedule, and the SDK's tree — read from a finalized
        // checkpoint when the notes come from Curvy's indexer — follows later still. A deposit
        // that arrives in that window is not a failure, it is early: wait for the tree, within
        // the same budget discovery gets, rather than fail the flush. Failing here would burn the
        // deposit's spend budget on a race.
        self.wait_out_lag(self.cfg.max_deposit_tracking_time, move || {
            self.adapter.allocate(deposits.clone())
        })
        .await
        .map_err(|error| {
            let error = CurvyDepositPoolError::Adapter(error.into());
            // Out of shielded funds is the expected end of a run, not a fault: the
            // strategy's budget usually gets there first, and either way the kill switch
            // ends the Session.
            if error.is_out_of_funding() {
                tracing::warn!(%error, "the Curvy pool has no funding left for this deposit");
            }
            // Kept typed rather than collapsed to `CriteriaNotSatisfied`, so
            // `is_out_of_funding` can tell exhaustion from any other fund-free failure
            // and the strategy can refund it.
            let error = StrategyError::other(error);
            // The settled deposits turn into `Ok`, except an id repeated in a batch.
            // If all of them settled, nothing else would show the failure.
            if let Some(sdk::RsSdkCurvyAdapterError::WithProgress {
                error: failure,
                settled,
                ..
            }) = adapter_error(&error)
                && !settled.is_empty()
            {
                tracing::warn!(
                    error = %failure,
                    settled = settled.len(),
                    "a Curvy allocation failed after some of its deposits had settled"
                );
            }
            error
        })
    }

    /// Runs `op` until it succeeds or fails with something other than lag, within `budget`.
    ///
    /// Lag — the committed tree not yet holding a note, a chain read served from behind, a
    /// pending finality, a direct shield settling — is waited out rather than reported, because
    /// the next attempt sees a different answer; see [`is_retryable_lag`] and [`is_shield_lag`].
    /// Shared by allocating and funding, which meet the same lag at the same places but on
    /// budgets of their own: [`CurvyDepositPoolConfig::max_deposit_tracking_time`] for a deposit,
    /// [`CurvyDepositPoolConfig::max_funding_time`] for a funding.
    async fn wait_out_lag<T, F, Fut>(&self, budget: Duration, mut op: F) -> Result<T, A::Error>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, A::Error>>,
    {
        let deadline = tokio::time::Instant::now() + budget;
        let poll = tree_lag_poll_interval(budget);
        let mut waited = 0u32;
        loop {
            match op().await {
                Ok(value) => {
                    if waited > 0 {
                        tracing::info!(attempts = waited + 1, "done once the chain state caught up");
                    }
                    return Ok(value);
                }
                Err(error)
                    if is_lag_worth_waiting_for(&error, poll) && tokio::time::Instant::now() + poll < deadline =>
                {
                    waited += 1;
                    tracing::info!(
                        %error,
                        attempt = waited,
                        retry_in = ?poll,
                        "the committed tree or the chain read behind it is not ready yet; waiting"
                    );
                    tokio::time::sleep(poll).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Whether an allocation error means "the input is not in the committed tree *yet*" — the SDK
/// could not find the funding note among the committed leaves, or its snapshot and the chain
/// disagreed while a commitment was still settling — rather than a fault. Matched on text because
/// the SDK reports both as opaque `anyhow` messages.
fn is_tree_lag(message: &str) -> bool {
    message.contains("not found in committed tree")
        || message.contains("index did not reconcile")
        || message.contains("waiting for the winning Curvy aggregation outputs to become finalized")
}

/// A chain read that failed on the way to the RPC rather than in the protocol: a rate limit or a
/// transport failure surfacing through Blokli. The next attempt sees a different answer, so it is
/// waited out like tree lag instead of burning the deposit's spend budget.
fn is_transient_chain_read(message: &str) -> bool {
    message.contains("RPC_ERROR")
        || message.contains("Max retries exceeded")
        || message.contains("HTTP error 429")
        || message.contains("HTTP error 5")
        || message.contains("the Curvy relayer rate limited the request:")
        // `RelayError::Transport`: a gateway 5xx, a 408, a refused connection or an unreadable
        // answer. A relayed submission is journalled before it is sent, so waiting one out and
        // retrying reconciles the earlier attempt instead of duplicating it.
        || message.contains("the Curvy relayer is unreachable:")
        // `RelayError::Conflict`: an earlier submission holds the spend and settles on its own.
        || message.contains("the Curvy relayer holds another submission over the same notes:")
        // The gate re-priced gas between the quote and the proof; the next attempt re-quotes.
        || message.contains("operator note does not cover the gas cost")
        // A truncated or reset response from the gateway or the indexer, on the way to a read.
        || message.contains("error decoding response body")
        || message.contains("transport:")
}

/// What an allocation attempt waits out within its budget: the committed tree catching up, or
/// the chain read behind it failing transiently.
fn is_retryable_lag(message: &str) -> bool {
    is_tree_lag(message) || is_transient_chain_read(message)
}

/// Whether a funding error is a shield settling, or confirmed and not yet indexed: the chain or
/// the aggregator catching up, matched by type rather than text. Carries when the shield's grace
/// ends, which is `None` for a clock that could not say.
fn shield_lag(error: &(dyn std::error::Error + 'static)) -> Option<Option<u64>> {
    match error.downcast_ref::<RsSdkCurvyAdapterError>() {
        Some(
            RsSdkCurvyAdapterError::ShieldSettling { resend_after, .. }
            | RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { resend_after, .. },
        ) => Some(*resend_after),
        _ => None,
    }
}

/// Whether waiting another `poll` for an error to clear is worth it. Shield lag is waited out
/// only while the shield's grace has not ended: past it the next `fund` call may send the shield
/// again, and that decision belongs to a later call, never to this one's retry loop, or a shield
/// that is merely slow to index would be paid for twice inside one funding. What enforces that is
/// [`ShieldResend::ObserveOnly`] on every retry; this only stops retrying once a retry could do no
/// more than look.
fn is_lag_worth_waiting_for(error: &(dyn std::error::Error + 'static), poll: Duration) -> bool {
    match shield_lag(error) {
        Some(resend_after) => resend_after
            .is_some_and(|after| sdk::unix_now().is_some_and(|now| (now as f64) + poll.as_secs_f64() < after as f64)),
        None => is_retryable_lag(&error.to_string()),
    }
}

/// Keeps an allocation watched for a history scan for as long as it is held.
type HistoryWatch = futures::channel::oneshot::Receiver<HoprBalance>;

/// The committed notes the store has for one allocation, and the key that signs for them.
///
/// Spent notes stay in the store until the allocation is empty: they tell that a withdrawal landed
/// whose outcome was lost, and count towards the expected deposit.
struct StoredNotes {
    secret: ScalarSigningKey,
    /// See [`CurvyDepositState::expected_amount`].
    expected: ExpectedAmount,
    unspent: Vec<CommittedCurvyNote>,
    spent: Vec<CommittedCurvyNote>,
}

impl StoredNotes {
    fn is_empty(&self) -> bool {
        self.unspent.is_empty() && self.spent.is_empty()
    }

    fn spent_ids(&self) -> Vec<String> {
        self.spent.iter().map(committed_note_id).collect()
    }

    /// The notes a withdrawal can take.
    fn unspent_ids(&self) -> Vec<String> {
        self.unspent
            .iter()
            .filter(|note| has_value(note))
            .map(committed_note_id)
            .collect()
    }

    /// What the notes are worth together, spent ones included.
    fn committed(&self) -> HoprBalance {
        self.unspent
            .iter()
            .chain(&self.spent)
            .fold(HoprBalance::zero(), |total, note| total + note.deposit.amount)
    }

    /// Whether the notes make up the announced deposit. Also true if none was announced: there is
    /// no amount to wait for then.
    fn is_complete(&self) -> bool {
        self.committed() >= self.expected.announced()
    }

    /// Whether there are spent notes with value, all of them spendable by `owner`.
    fn spent_by(&self, owner: &BjjPublicKey) -> bool {
        let mut spent = self.spent.iter().filter(|note| has_value(note)).peekable();
        spent.peek().is_some() && spent.all(|note| note.deposit.address == *owner)
    }
}

/// Whether `note` can be withdrawn: a zero-amount note never is.
fn has_value(note: &CommittedCurvyNote) -> bool {
    !note.deposit.amount.is_zero()
}

/// The id of `note` as the store and the adapters write it: `0x` and 64 hex digits.
fn committed_note_id(note: &CommittedCurvyNote) -> String {
    format!("{:#066x}", U256::from_be_bytes(fr_to_be_32(&note.note.id())))
}

/// How often to re-try an allocation that is waiting for the committed tree: a tenth of the
/// budget, at most every five seconds, so a short budget still gets several attempts.
fn tree_lag_poll_interval(budget: Duration) -> Duration {
    (budget / 10).min(Duration::from_secs(5)).max(Duration::from_millis(50))
}

/// Completes the reconciliation held in `reconciled` if it has not been completed yet.
///
/// A free function over the pool's shared pieces, so the startup task can run it without holding
/// the pool. `get_or_try_init` makes a caller that arrives while an attempt is running wait for
/// it, and run the check itself if that attempt fails; a failure leaves the cell empty.
async fn reconcile_once<I, A, S>(
    reconciled: &tokio::sync::OnceCell<()>,
    index: &I,
    state: &S,
    adapter: &A,
) -> Result<(), CurvyDepositPoolError>
where
    I: CurvyIndexSource,
    A: CurvySdkAdapter,
    S: CurvyDepositState,
{
    reconciled
        .get_or_try_init(|| async {
            if state_needs_sync(index, state, adapter).await? {
                return Err(CurvyDepositPoolError::ReconciliationPending);
            }
            Ok(())
        })
        .await
        .map(|_| ())
}

/// Whether the endpoint cannot account for our durable state: its indexed head is behind a
/// stored cursor, an owned note is unknown to it, or the SDK's own journal disagrees with the
/// chain. The checks run in that order and the first to fail ends the check.
///
/// The owned notes are asked about [`NOTE_CHECK_CONCURRENCY`] at a time, stopping at the first
/// unknown note or the first error: one round trip per note, in sequence, is what made the first
/// deposit-data request miss the Exit's deadline.
async fn state_needs_sync<I, A, S>(index: &I, state: &S, adapter: &A) -> Result<bool, CurvyDepositPoolError>
where
    I: CurvyIndexSource,
    A: CurvySdkAdapter,
    S: CurvyDepositState,
{
    use futures::{StreamExt, TryStreamExt};

    let (head, _) = index.indexed_head().await.map_err(CurvyDepositPoolError::Indexer)?;
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        if let Some(cursor) = state.cursor(kind)? {
            let block = cursor
                .block
                .0
                .parse::<u64>()
                .map_err(|error| CurvyStateError::Corrupt(format!("invalid Curvy cursor block: {error}")))?;
            if block > head {
                return Ok(true);
            }
        }
    }
    let any_unknown = futures::stream::iter(state.owned_note_ids()?)
        .map(|note_id| index.note_known(note_id))
        .buffer_unordered(NOTE_CHECK_CONCURRENCY)
        .map_err(CurvyDepositPoolError::Indexer)
        .try_any(|known| std::future::ready(!known))
        .await?;
    if any_unknown {
        return Ok(true);
    }
    adapter
        .chain_state_is_consistent()
        .await
        .map(|consistent| !consistent)
        .map_err(|error| CurvyDepositPoolError::Adapter(error.into()))
}

impl<N, I, A, S> Drop for CurvyDepositPool<N, I, A, S> {
    fn drop(&mut self) {
        if let Some(handle) = self.watcher.lock().take() {
            handle.abort();
        }
        if let Some(handle) = self.reconciler.lock().take() {
            handle.abort();
        }
    }
}

#[async_trait::async_trait]
impl<N, I, A, S> DepositPool<BjjKeypair> for CurvyDepositPool<N, I, A, S>
where
    N: HasChainApi + Send + Sync + 'static,
    I: CurvyIndexSource,
    A: CurvySdkAdapter,
    S: CurvyDepositState,
{
    type Error = StrategyError;
    type PoolDepositData = CurvyDepositData;
    type Receipt = ();

    fn pool_id(&self) -> PixPoolId {
        self.cfg.pool_id
    }

    /// Mints the allocation's scan identity and persists its secret **before** returning the
    /// public half. Idempotent: asking twice for one allocation returns the same identity.
    async fn generate_deposit_data(&self, id: &PixAddressId) -> Result<Self::PoolDepositData, Self::Error> {
        self.ensure_reconciled().await?;
        let secret = match self
            .tracker
            .state
            .scan_secret(id)
            .map_err(CurvyDepositPoolError::from)?
        {
            Some(existing) => existing,
            None => {
                // Only the miss path is serialized: a hit never waits. The re-check under this
                // one per-pool lock keeps this pool's callers from overwriting each other's secret;
                // `store_scan_secret` replaces an existing secret, and a caller that writes the
                // state outside this pool is not covered.
                let _initializing = self.scan_secret_init.lock().await;
                match self
                    .tracker
                    .state
                    .scan_secret(id)
                    .map_err(CurvyDepositPoolError::from)?
                {
                    Some(existing) => existing,
                    None => {
                        let generated = Self::generate_scan_secret()?;
                        self.tracker
                            .state
                            .store_scan_secret(id, &generated)
                            .map_err(CurvyDepositPoolError::from)?;
                        generated
                    }
                }
            }
        };
        Ok(CurvyDepositData::new(self.cfg.pool_id, *id, secret.public()))
    }

    /// Shields `amount` from the node's Safe into the pool, adding a funding note.
    ///
    /// Gross of the deployment's shield fee: what becomes allocatable is `amount` less the vault's
    /// deposit fee.
    ///
    /// Lag on the way — a settling aggregation, a chain read from behind, the shield itself
    /// settling — is waited out within [`CurvyDepositPoolConfig::max_funding_time`].
    async fn fund(&self, amount: HoprBalance) -> Result<(), Self::Error> {
        self.ensure_reconciled().await?;
        let safe_address = self.node.identity().safe_address;
        // A shield the Safe cannot pay reverts on chain, and the refill would repeat it on every
        // retry. Nothing is sent when the Safe is short. A channel open can still spend the Safe
        // between this read and the send, so this narrows the window rather than closing it.
        //
        // A journalled shield in flight is resumed with its own amount, and the Safe may already
        // have paid for it, so a short Safe says nothing about it: no check then.
        if !self.adapter.shield_in_flight().await {
            let safe_balance = self
                .node
                .chain_api()
                .balance::<WxHOPR, _>(safe_address)
                .await
                .map_err(|error| StrategyError::other(CurvyDepositPoolError::Adapter(error.into())))?;
            if safe_balance < amount {
                return Err(StrategyError::other(CurvyDepositPoolError::SafeBalanceTooLow {
                    safe_balance,
                    requested: amount,
                }));
            }
        }
        // Only the first attempt may send a shield again whose grace is over. A retry comes after a
        // sleep and the reads that precede the shield, and could cross the grace on the way: it
        // only looks, so that one funding never pays twice for a shield whose first copy may
        // still land. See `ShieldResend`.
        let mut resend = ShieldResend::AfterGrace;
        self.wait_out_lag(self.cfg.max_funding_time, move || {
            let this_attempt = std::mem::replace(&mut resend, ShieldResend::ObserveOnly);
            self.adapter.fund(amount, safe_address, this_attempt)
        })
        .await
        .map_err(|error| StrategyError::other(CurvyDepositPoolError::Adapter(error.into())))
    }

    /// The funding notes as the adapter journals them, which counts a note from the moment its
    /// shield is submitted: see [`CurvySdkAdapter::available_balance`].
    async fn available_balance(&self) -> Result<HoprBalance, Self::Error> {
        self.adapter
            .available_balance()
            .await
            .map_err(|error| StrategyError::other(CurvyDepositPoolError::Adapter(error.into())))
    }

    /// One proof for the whole batch (up to the aggregator's output budget per proof).
    async fn deposit_funds_to_multiple(
        &self,
        deposits: &[(PixAddressId, BjjPublicKey, HoprBalance, Self::PoolDepositData)],
    ) -> Result<BatchOutcomes<Self::Receipt, Self::Error>, Self::Error> {
        let mut valid = Vec::with_capacity(deposits.len());
        let mut outcomes: Vec<Option<Result<(PixAddressId, ()), StrategyError>>> =
            deposits.iter().map(|_| None).collect();
        for (index, (id, dst, amount, data)) in deposits.iter().enumerate() {
            if data.pool() != self.cfg.pool_id {
                outcomes[index] = Some(Err(CurvyDepositPoolError::ForeignPoolDepositData {
                    expected: self.cfg.pool_id,
                    actual: data.pool(),
                }
                .into()));
            } else if data.id() != id {
                outcomes[index] = Some(Err(CurvyDepositPoolError::MismatchedDepositData {
                    expected: *id,
                    actual: *data.id(),
                }
                .into()));
            } else {
                valid.push((index, (*id, *dst, *data.scan_key(), *amount)));
            }
        }
        let batch = valid.iter().map(|(_, deposit)| *deposit).collect::<Vec<_>>();
        let result = if batch.is_empty() {
            Ok(())
        } else {
            self.allocate(batch).await
        };
        let mut occurrences = std::collections::HashMap::<PixAddressId, usize>::new();
        for (_, (id, ..)) in &valid {
            *occurrences.entry(*id).or_default() += 1;
        }
        for (index, (id, ..)) in valid {
            outcomes[index] = Some(match &result {
                Ok(()) => Ok((id, ())),
                // One allocation call fails for the whole chunk, so every item carries the same
                // failure, except where the journal tells an item's own outcome apart. An id that
                // occurs more than once keeps the whole failure: the journal keys its record by id
                // and cannot tell the entries apart.
                Err(error) if occurrences[&id] > 1 => Err(repeated_item_error(error)),
                Err(error) => batch_item_outcome(error, id),
            });
        }
        Ok(outcomes
            .into_iter()
            .map(|outcome| outcome.expect("every batch slot is filled"))
            .collect())
    }

    /// Registers the allocation with the discovery task and resolves once its notes are committed
    /// and final, or fails after [`CurvyDepositPoolConfig::max_deposit_tracking_time`].
    ///
    /// `min_amount` is also the least [`withdraw_deposit`](DepositPool::withdraw_deposit) takes
    /// the deposit to be worth, in however many notes it comes, for
    /// [`DEPOSIT_COMPLETION_WINDOW`] from the first call with that amount. A call for another `dst`
    /// than the first one fails.
    fn notify_deposit(
        &self,
        id: PixAddressId,
        dst: BjjPublicKey,
        min_amount: HoprBalance,
    ) -> Result<DepositNotification<'static, BjjPublicKey, Self::Error>, Self::Error> {
        let scan_secret = self
            .tracker
            .state
            .scan_secret(&id)
            .map_err(CurvyDepositPoolError::from)?
            .ok_or(CurvyDepositPoolError::MissingScanSecret(id))?;
        // The expected amount is durable before the deposit is waited for: a sweep must not count
        // the allocation as empty while part of the deposit is still to come. This also refuses
        // another address than the one announced before, whether or not somebody still waits.
        let receiver = self
            .tracker
            .announce(id, dst, scan_secret, min_amount)
            .map_err(CurvyDepositPoolError::from)?
            // Settled since its secret was read.
            .ok_or(CurvyDepositPoolError::MissingScanSecret(id))?;
        let timeout = self.cfg.max_deposit_tracking_time;
        self.ensure_watcher();
        Ok(Box::pin(async move {
            match tokio::time::timeout(timeout, receiver).await {
                Ok(Ok(amount)) => Ok((id, dst, amount)),
                Ok(Err(_)) => Err(CurvyDepositPoolError::WatcherStopped.into()),
                Err(_) => Err(CurvyDepositPoolError::DepositTimeout.into()),
            }
        }))
    }

    /// Withdraws the allocation's committed notes with the reconstructed key.
    ///
    /// An allocation with nothing committed yet fails with [`StrategyError::CriteriaNotSatisfied`]
    /// — never `Ok` — because the strategy deletes the persisted recovery key on success, and a
    /// note that commits later would then be unsweepable. The same error is returned after a full
    /// sweep of notes worth less than the deposit announced to
    /// [`notify_deposit`](DepositPool::notify_deposit): the rest may still come. Such a sweep
    /// first waits for the rest, up to [`CurvyDepositPoolConfig::max_deposit_tracking_time`].
    /// Once [`DEPOSIT_COMPLETION_WINDOW`] has passed, what there is counts as the whole deposit.
    ///
    /// A full sweep of an allocation whose deposit was never announced, such as one of an earlier
    /// version, withdraws what there is and fails with [`StrategyError::CriteriaNotSatisfied`]
    /// until that time has passed since this version first opened its store.
    ///
    /// `Ok` for a full sweep means that the whole deposit went to `dst`, also if an earlier call did
    /// part or all of it. If a spent note went to another destination, or it is not known where it
    /// went, as for one an earlier version withdrew, the sweep takes what is left and fails with
    /// [`CurvyDepositPoolError::PaidElsewhere`].
    ///
    /// `Ok` for a full sweep covers every note the index shows after the last withdrawal. A payment
    /// on top of the deposit that the index shows only later cannot be swept, since the key is gone
    /// by then.
    async fn withdraw_deposit(
        &self,
        id: &PixAddressId,
        key: &BjjKeypair,
        dst: Address,
        amount: Option<HoprBalance>,
    ) -> Result<Self::Receipt, Self::Error> {
        self.ensure_reconciled().await?;
        self.sweep(id, key, dst, amount).await
    }

    /// Packs the allocations into multi-owner withdrawals of up to ten notes each, every note
    /// signed by its own allocation's key. The withdrawals of one submitted proof land or fail
    /// together; each allocation is then settled, and reported, on its own. An allocation listed
    /// more than once is swept once, with one outcome.
    ///
    /// Swept on their own by [`withdraw_deposit`](DepositPool::withdraw_deposit), after the
    /// proofs: an allocation with nothing committed yet or less than its expected deposit, with
    /// more notes than one proof takes, with only spent notes, or that still owns a note with value
    /// once its proof has landed.
    ///
    /// Proofs run one after another: each is a transaction from one operator account, and
    /// concurrent submissions would race on its nonce. The notes of a proof are read right before
    /// it, so it takes what committed while the earlier ones settled.
    async fn withdraw_multiple_deposits(
        &self,
        keys: &[(PixAddressId, BjjKeypair)],
        dst: Address,
    ) -> Result<BatchOutcomes<Self::Receipt, Self::Error>, Self::Error> {
        self.ensure_reconciled().await?;
        let mut outcomes = Vec::with_capacity(keys.len());
        let mut alone = Vec::new();
        // Each with the note count that did not fit an earlier proof, or zero before the first read.
        let mut waiting = std::collections::VecDeque::with_capacity(keys.len());
        let mut seen = std::collections::HashSet::with_capacity(keys.len());
        for (id, key) in keys {
            if seen.insert(*id) {
                waiting.push_back((*id, key, 0));
            } else {
                tracing::warn!(allocation = ?id, "allocation listed twice in one batch withdrawal; sweeping it once");
            }
        }
        while !waiting.is_empty() {
            let mut group = Vec::new();
            let mut free = sdk::MAX_WITHDRAWAL_INPUTS;
            // Too large for what is left of this proof; first in line for the next one.
            let mut next = std::collections::VecDeque::new();
            while free > 0
                && let Some((id, key, known_slots)) = waiting.pop_front()
            {
                // Reading the notes asks the index about each one: not for a proof they cannot fit.
                if known_slots > free {
                    next.push_back((id, key, known_slots));
                    continue;
                }
                match self.stored_notes(&id, key).await {
                    Ok(stored) => {
                        let slots = stored.unspent.iter().filter(|note| has_value(note)).count();
                        // One still waiting for a part of its deposit must not hold up the others.
                        if slots == 0 || slots > sdk::MAX_WITHDRAWAL_INPUTS || !stored.is_complete() {
                            alone.push((id, key));
                        } else if slots > free {
                            next.push_back((id, key, slots));
                        } else {
                            free -= slots;
                            group.push((id, key, stored));
                        }
                    }
                    Err(error) => outcomes.push(Err(error.into())),
                }
            }
            next.append(&mut waiting);
            waiting = next;
            if !group.is_empty() {
                outcomes.extend(self.withdraw_owner_group(group, dst, &mut alone).await);
            }
        }
        for (id, key) in alone {
            outcomes.push(self.sweep(&id, key, dst, None).await.map(|receipt| (id, receipt)));
        }
        Ok(outcomes)
    }

    /// From the funding: one allocation, paid out of the pool's funding notes, which needs an
    /// `amount` — an allocation is paid from one note plus fees, so "everything the funding has"
    /// is not an amount a proof can take. From a deposit: not supported — a PIX deposit is swept
    /// to an Ethereum address, never moved to another deposit.
    async fn pool_transfer(
        &self,
        src: PoolTransferSource<'_, BjjKeypair>,
        dst_id: &PixAddressId,
        dst: BjjPublicKey,
        additional_dst_data: Self::PoolDepositData,
        amount: Option<HoprBalance>,
    ) -> Result<Self::Receipt, Self::Error> {
        if matches!(src, PoolTransferSource::Deposit { .. }) {
            return Err(CurvyDepositPoolError::UnsupportedPoolTransfer.into());
        }
        if additional_dst_data.pool() != self.cfg.pool_id {
            return Err(CurvyDepositPoolError::ForeignPoolDepositData {
                expected: self.cfg.pool_id,
                actual: additional_dst_data.pool(),
            }
            .into());
        }
        if additional_dst_data.id() != dst_id {
            return Err(CurvyDepositPoolError::MismatchedDepositData {
                expected: *dst_id,
                actual: *additional_dst_data.id(),
            }
            .into());
        }
        let amount = amount.ok_or(CurvyDepositPoolError::FundingTransferNeedsAmount)?;
        let result = self
            .allocate(vec![(*dst_id, dst, *additional_dst_data.scan_key(), amount)])
            .await;
        match result {
            // The journal may place the deposit: paid although the call failed, or carried by no aggregation.
            // Only this error is rebuilt, any other keeps its typed source.
            Err(error)
                if matches!(
                    adapter_error(&error),
                    Some(sdk::RsSdkCurvyAdapterError::WithProgress { .. })
                ) =>
            {
                batch_item_outcome(&error, *dst_id).map(|_| ())
            }
            other => other,
        }
    }
}
