//! The fallback Curvy batch prover: commits pending notes the primary prover left behind.
//!
//! Under [`super::CurvySubmission::Relayer`] the deployment runs one shared batch prover, and the pool
//! deliberately leaves every pending note to it (see `recover_pending` in `sdk`). That prover is
//! a single point of failure for PIX: an Exit's allocation, and the change note of an
//! aggregation, are usable only once someone calls `commitPendingNotes`, which moves the note
//! from PENDING to INCLUDED. If the shared prover stalls, throttles, or waits to fill a larger
//! batch during a Gnosis gas spike, a Session's notes outlive PIX's `max_deposit_wait` and the
//! Session drops.
//!
//! [`CommitWatchdog`] is a second, independent committer. It never races the primary prover for
//! the same work: it acts only on notes that have stayed pending past a grace age, which the
//! primary prover had ample time to commit. `commitPendingNotes` is permissionless, so the
//! watchdog needs no role — only a dedicated EVM key for gas.
//!
//! ## What it does
//!
//! Each tick pages Blokli's pending-note index forward from a cursor, keeping candidates in
//! memory keyed by note id. On startup it begins at `head - lookback`: older notes are past any
//! PIX deadline, and committing them would only spend gas. Age is measured in chain time,
//! `(head_block - note_block) * expected_block_time`, so it survives restarts without a clock.
//! Only candidates older than the grace age are asked about with `query_curvy_note_status`, a
//! few at a time; one whose status is 2 (INCLUDED) is dropped and never resubmitted.
//!
//! A due batch is at most `curvy_witnesscalc::pending::BATCH_SIZE` notes, oldest first. The
//! watchdog proves it against a fresh `sync()`, checks the note statuses once more right before
//! signing — proving takes seconds, and the primary prover may have won meanwhile — signs an
//! EIP-1559 call and submits it through Blokli without waiting for a receipt.
//!
//! ## Fees and races
//!
//! Fees start at Blokli's `max_fee_per_gas` and `max_priority_fee_per_gas`. A transaction not
//! mined within [`CommitWatchdogConfig::bump_wait_blocks`] is re-signed with the same nonce and
//! calldata, both fees raised by at least 12.5% (EIP-1559's replacement rule asks for 10%).
//! Bumping stops at [`CommitWatchdogConfig::fee_cap`], which is never exceeded.
//!
//! A proof binds the notes tree's `currentRoot` and `currentIndex`. Once anyone commits first,
//! that transaction can only revert, and so can its replacements. The watchdog therefore treats
//! an included note as done: if the primary prover committed everything before we signed, no
//! transaction is sent; if it committed while ours was pending, bumping stops and the tick
//! reports success. After a revert, or after the root moved under a pending transaction, only
//! the notes still PENDING are re-proved, against a fresh `sync()`.
//!
//! An ambiguous submission — a transport error or timeout — never advances the nonce. The
//! watchdog re-reads the account's transaction count and the note statuses before it does
//! anything else, so a transaction that did land is not signed again with a skipped nonce.
//!
//! ## Configuration
//!
//! [`CommitWatchdogConfig::from_env`] reads the `HOPRD_CURVY_COMMIT_WATCHDOG_*` variables, which
//! the `hopr-curvy-commit-watchdog` binary documents. Durations are whole seconds and fees are
//! wei, as decimal integers.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use blokli_client::{
    api::{
        BlokliQueryClient, BlokliTransactionClient,
        types::{CurvyEventCursor, CurvyEventPosition, CurvyPendingNote, TransactionStatus},
    },
    errors::{BlokliClientError, ErrorKind},
    exports::Url,
};
use curvy_abi::{Eip1559Call, encode_commit_pending_notes, proof_from_snarkjs, sign_eip1559_call};
use curvy_chain_api::NoteIndexSource;
use curvy_chain_blokli::BlokliChain;
use curvy_core::{
    field::{Fr, fr_from_be_32_checked, fr_to_dec},
    imt::IndexedMerkleTree,
    witness::build_bound_pending_commitment,
};
use curvy_sdk::{
    CurvyClient,
    curvy_witnesscalc::{
        ArtifactCache, PIX_CIRCUIT_VERSION,
        pending::{BATCH_SIZE, prove_cached},
    },
};
use curvy_types::{CircuitFamily, CircuitRef};
use futures::{StreamExt, TryStreamExt};
use hopr_api::types::primitive::prelude::Address;
use thiserror::Error;
use zeroize::Zeroizing;

use super::{CurvyChainEndpoints, PendingNotesPage, notes_cache::CachedBlokliNotes, sdk};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Depth of the committed notes tree the SDK rebuilds.
const NOTES_TREE_DEPTH: usize = 30;
/// The most note ids one `commitPendingNotes` proof takes.
const MAX_NOTES_PER_PROOF: usize = BATCH_SIZE;
/// The largest page Blokli serves.
const PAGE_SIZE: u32 = 1000;
/// How many note-status lookups overlap. Each is a Blokli round trip, and a tick may ask about a
/// page of candidates; eight keeps a check short without turning it into a burst.
const STATUS_CHECK_CONCURRENCY: usize = 8;
/// `commitPendingNotes` gas limit, exactly as the SDK charges it.
const COMMIT_GAS_BASE: u64 = 450_000;
const COMMIT_GAS_PER_NOTE: u64 = 8_000;
/// How many times one batch is re-proved when the primary prover keeps taking notes out from
/// under it before signing. Each round is a fresh proof, so this is deliberately small.
const MAX_PREPARE_ROUNDS: usize = 3;
/// How many reverted or stale transactions one tick replaces before giving up. The next tick
/// starts a fresh proof, so this only bounds a single tick's work.
const MAX_RETRIES_PER_TICK: usize = 4;
/// The PIX circuit the aggregator released on Gnosis.
const PIX_CIRCUIT: CircuitRef = CircuitRef {
    family: CircuitFamily::Pix,
    version: PIX_CIRCUIT_VERSION,
};
/// Shortest and longest wait between two looks at a pending transaction's status.
const MIN_STATUS_POLL: Duration = Duration::from_millis(1);
const MAX_STATUS_POLL: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Blokli endpoint the watchdog reads and submits through.
pub const BLOKLI_URL_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_BLOKLI_URL";
/// Name of the environment variable that holds the watchdog's EVM private key (hex).
pub const SIGNER_KEY_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_SIGNER_KEY_ENV";
/// How long a note must stay pending before the watchdog may commit it, in seconds.
pub const GRACE_AGE_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_GRACE_AGE";
/// Wait between two ticks, in seconds.
pub const POLL_INTERVAL_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_POLL_INTERVAL";
/// How many blocks before the indexed head discovery starts, on startup.
pub const LOOKBACK_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_LOOKBACK";
/// The highest `maxFeePerGas` the watchdog will sign, in wei.
pub const FEE_CAP_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_FEE_CAP";
/// How many expected block times a transaction may stay unmined before its fees are bumped.
pub const BUMP_WAIT_BLOCKS_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_BUMP_WAIT_BLOCKS";

/// The default name of the variable that holds the signer key.
pub const DEFAULT_SIGNER_KEY_ENV: &str = "HOPRD_CURVY_COMMIT_WATCHDOG_PRIVATE_KEY";
/// The default fee cap: 100 gwei.
pub const DEFAULT_FEE_CAP: u128 = 100_000_000_000;
/// The default grace age: 30 seconds.
pub const DEFAULT_GRACE_AGE: Duration = Duration::from_secs(30);
/// The default poll interval: five seconds.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// The default lookback: 300 blocks, about 25 minutes at Gnosis's five-second block time.
pub const DEFAULT_LOOKBACK: u64 = 300;
/// The default bump wait: two expected block times.
pub const DEFAULT_BUMP_WAIT_BLOCKS: u32 = 2;

fn default_blokli_url() -> Url {
    "http://localhost:8080/".parse().expect("valid static URL")
}

/// Configuration for [`CommitWatchdog`].
///
/// The grace age is the whole point of the watchdog: below it the primary prover is still
/// within its chance, and a second committer would only race it. The fee cap is the watchdog's
/// budget discipline; a cap hit leaves the pending transaction in place and reports
/// [`CommitOutcome::FeeCapReached`] instead of sending a more expensive replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitWatchdogConfig {
    /// Blokli endpoint whose Curvy index and transaction API the watchdog uses.
    pub blokli_url: Url,
    /// Name of the environment variable that holds the signer key. Read by
    /// [`CurvyCommitSubmitter::from_env`].
    pub signer_key_env: String,
    /// How long a note must have been pending before the watchdog may commit it.
    pub grace_age: Duration,
    /// Wait between two ticks of [`CommitWatchdog::run`].
    pub poll_interval: Duration,
    /// How many blocks before the indexed head discovery begins on startup.
    pub lookback: u64,
    /// The highest `maxFeePerGas`, in wei, the watchdog will sign.
    pub fee_cap: u128,
    /// How many expected block times a transaction may stay unmined before its fees are bumped.
    pub bump_wait_blocks: u32,
}

impl Default for CommitWatchdogConfig {
    fn default() -> Self {
        Self {
            blokli_url: default_blokli_url(),
            signer_key_env: DEFAULT_SIGNER_KEY_ENV.to_owned(),
            grace_age: DEFAULT_GRACE_AGE,
            poll_interval: DEFAULT_POLL_INTERVAL,
            lookback: DEFAULT_LOOKBACK,
            fee_cap: DEFAULT_FEE_CAP,
            bump_wait_blocks: DEFAULT_BUMP_WAIT_BLOCKS,
        }
    }
}

impl CommitWatchdogConfig {
    /// Reads the configuration from the `HOPRD_CURVY_COMMIT_WATCHDOG_*` environment variables.
    ///
    /// Every variable is optional and falls back to [`Self::default`]; an unset signer-key
    /// variable name falls back to [`DEFAULT_SIGNER_KEY_ENV`]. Durations are whole seconds.
    pub fn from_env() -> Result<Self, CommitWatchdogError> {
        let mut config = Self::default();
        if let Some(value) = env_value(BLOKLI_URL_ENV) {
            config.blokli_url = Url::parse(&value).map_err(|error| {
                CommitWatchdogError::InvalidConfig(format!("{BLOKLI_URL_ENV} must be a URL: {error}"))
            })?;
        }
        if let Some(value) = env_value(SIGNER_KEY_ENV) {
            config.signer_key_env = value;
        }
        if let Some(value) = env_value(GRACE_AGE_ENV) {
            config.grace_age = Duration::from_secs(env_u64(GRACE_AGE_ENV, &value)?);
        }
        if let Some(value) = env_value(POLL_INTERVAL_ENV) {
            config.poll_interval = Duration::from_secs(env_u64(POLL_INTERVAL_ENV, &value)?);
        }
        if let Some(value) = env_value(LOOKBACK_ENV) {
            config.lookback = env_u64(LOOKBACK_ENV, &value)?;
        }
        if let Some(value) = env_value(FEE_CAP_ENV) {
            config.fee_cap = value.parse().map_err(|error| {
                CommitWatchdogError::InvalidConfig(format!("{FEE_CAP_ENV} must be wei as a decimal integer: {error}"))
            })?;
        }
        if let Some(value) = env_value(BUMP_WAIT_BLOCKS_ENV) {
            config.bump_wait_blocks = value.parse().map_err(|error| {
                CommitWatchdogError::InvalidConfig(format!(
                    "{BUMP_WAIT_BLOCKS_ENV} must be a positive block count: {error}"
                ))
            })?;
        }
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), CommitWatchdogError> {
        if self.poll_interval.is_zero() {
            return Err(CommitWatchdogError::InvalidConfig(
                "the poll interval must be greater than zero".to_owned(),
            ));
        }
        if self.bump_wait_blocks == 0 {
            return Err(CommitWatchdogError::InvalidConfig(
                "the bump wait must be at least one block".to_owned(),
            ));
        }
        if self.fee_cap == 0 {
            return Err(CommitWatchdogError::InvalidConfig(
                "the fee cap must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn env_u64(name: &str, value: &str) -> Result<u64, CommitWatchdogError> {
    value
        .parse()
        .map_err(|error| CommitWatchdogError::InvalidConfig(format!("{name} must be a non-negative integer: {error}")))
}

// ---------------------------------------------------------------------------
// The seam a test fakes
// ---------------------------------------------------------------------------

/// A pending-note page together with whether another page follows.
///
/// Reuses [`PendingNotesPage`] from `lifecycle`, so the watchdog and the pool agree on what a
/// page is.
#[async_trait]
pub trait CommitIndex: Send + Sync + 'static {
    /// Pending notes at or after `from_block`, strictly after `after`, in chain order.
    async fn pending_notes(
        &self,
        from_block: u64,
        after: Option<CurvyEventCursor>,
        first: u32,
    ) -> Result<PendingNotesPage, String>;

    /// A note's raw status: 0 unknown, 1 pending, 2 included.
    async fn note_status(&self, note_id: &str) -> Result<u8, String>;
}

/// What the watchdog needs from the chain beyond the note index.
#[async_trait]
pub trait CommitChain: Send + Sync + 'static {
    /// The indexed head, expected block time and EIP-1559 fee suggestion.
    async fn chain_info(&self) -> Result<CommitChainInfo, String>;

    /// The next nonce of `sender`, as the chain sees it.
    async fn transaction_count(&self, sender: Address) -> Result<u64, String>;
}

/// The proof and calldata step, behind its own seam so tests never run Groth16.
#[async_trait]
pub trait CommitProver: Send + Sync + 'static {
    /// Proves `note_ids` against a fresh `sync()` and returns the aggregator calldata.
    async fn prepare(&self, note_ids: &[String]) -> Result<PreparedCommit, String>;
}

/// Signing, submission and transaction tracking.
#[async_trait]
pub trait CommitSubmitter: Send + Sync + 'static {
    /// The account whose nonce orders this watchdog's transactions.
    fn sender(&self) -> Address;

    /// Signs and submits `prepared` at `nonce` and `fees`.
    async fn submit(&self, prepared: &PreparedCommit, nonce: u64, fees: Fees) -> Result<SubmittedCommit, SubmitError>;

    /// The transaction's current status, as Blokli tracks it.
    async fn status(&self, tx: &SubmittedCommit) -> Result<CommitStatus, String>;
}

/// The chain facts one tick starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitChainInfo {
    /// The highest block Blokli has indexed.
    pub block_number: u64,
    /// The chain's expected block time.
    pub expected_block_time: Duration,
    /// The current EIP-1559 max fee per gas, when the chain reports one.
    pub max_fee_per_gas: Option<u128>,
    /// The current EIP-1559 max priority fee per gas, when the chain reports one.
    pub max_priority_fee_per_gas: Option<u128>,
}

/// An EIP-1559 fee pair, in wei.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fees {
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
}

impl Fees {
    /// The pair Blokli suggests, or [`CommitWatchdogError::MissingFees`] when it reports none.
    fn from_chain(info: &CommitChainInfo) -> Result<Self, CommitWatchdogError> {
        match (info.max_fee_per_gas, info.max_priority_fee_per_gas) {
            (Some(max_fee_per_gas), Some(max_priority_fee_per_gas)) => Ok(Self {
                max_fee_per_gas,
                max_priority_fee_per_gas,
            }),
            _ => Err(CommitWatchdogError::MissingFees),
        }
    }
}

/// A proven commitment, ready to sign. Bumping re-signs the same calldata, so it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedCommit {
    /// `commitPendingNotes` calldata, bound to the notes tree the proof was made against.
    pub calldata: Vec<u8>,
    /// The transaction's gas limit.
    pub gas_limit: u64,
    /// The notes the calldata commits, in batch order.
    pub note_ids: Vec<String>,
}

/// A submitted transaction, identified the way the submitter tracks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmittedCommit {
    /// Blokli's tracking id.
    pub id: String,
}

/// How a submitted commitment is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitStatus {
    /// Broadcast, not mined yet. Includes Blokli's tracking timeout: the transaction may still
    /// land, so the watchdog keeps waiting and then bumps.
    Pending,
    /// Mined and succeeded.
    Confirmed,
    /// Mined and reverted — typically because the primary prover committed first.
    Reverted,
    /// Never mined: Blokli refused it or its validation failed. Its nonce is still free.
    Dropped,
}

/// Why [`CommitSubmitter::submit`] did not return a tracking id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitError {
    /// The transaction may or may not have been broadcast. The nonce must not advance.
    Ambiguous(String),
    /// Nothing was broadcast.
    Rejected(String),
}

impl fmt::Display for SubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ambiguous(error) => write!(f, "ambiguous submission: {error}"),
            Self::Rejected(error) => write!(f, "submission rejected: {error}"),
        }
    }
}

/// A per-tick result, so tests and operators can tell what the watchdog did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// No note was old enough, or every due note was already included.
    NothingDue,
    /// Our transaction mined and committed `notes`.
    CommittedByUs { notes: usize },
    /// The primary prover committed `notes` notes before we signed, while ours was pending, or
    /// under a stale proof. No transaction of ours is needed for them.
    CommittedByOthers { notes: usize },
    /// Bumping stopped at the configured cap. The pending transaction is left in place.
    FeeCapReached { max_fee_per_gas: u128, cap: u128 },
    /// Submission's outcome is unknown. The nonce was not advanced.
    AmbiguousSubmission { notes: usize, error: String },
}

/// A failure that stops one tick. [`CommitWatchdog::run`] logs it and tries again next tick.
#[derive(Debug, Error)]
pub enum CommitWatchdogError {
    #[error("invalid Curvy commit watchdog configuration: {0}")]
    InvalidConfig(String),
    #[error("Curvy notes index: {0}")]
    Index(String),
    #[error("Curvy chain: {0}")]
    Chain(String),
    #[error("Curvy commitment prover: {0}")]
    Prover(String),
    #[error("Curvy commitment submitter: {0}")]
    Submitter(String),
    #[error("Blokli reports no EIP-1559 fee for this chain")]
    MissingFees,
    #[error("the Curvy notes tree kept moving while the watchdog prepared a commitment")]
    UnstableRace,
}

// ---------------------------------------------------------------------------
// The production index and chain
// ---------------------------------------------------------------------------

/// [`CommitIndex`] and [`CommitChain`] over one real Blokli client.
///
/// The pool's [`BlokliIndex`](super::BlokliIndex) serves discovery, which pages by cursor and
/// not by block; the watchdog needs the lookback bound, so this adapter passes `from_block`
/// through to `query_curvy_pending_notes`. Everything else is the same query surface.
pub struct BlokliCommitSource<C>(pub Arc<C>);

impl<C> BlokliCommitSource<C> {
    pub fn new(client: Arc<C>) -> Self {
        Self(client)
    }
}

#[async_trait]
impl<C> CommitIndex for BlokliCommitSource<C>
where
    C: BlokliQueryClient + Send + Sync + 'static,
{
    async fn pending_notes(
        &self,
        from_block: u64,
        after: Option<CurvyEventCursor>,
        first: u32,
    ) -> Result<PendingNotesPage, String> {
        self.0
            .query_curvy_pending_notes(Some(from_block), after, first)
            .await
            .map(|page| PendingNotesPage::paged(page.notes, first))
            .map_err(|error| error.to_string())
    }

    async fn note_status(&self, note_id: &str) -> Result<u8, String> {
        let status = self
            .0
            .query_curvy_note_status(note_id.to_owned())
            .await
            .map_err(|error| error.to_string())?
            .status;
        u8::try_from(status).map_err(|_| format!("Blokli returned a negative Curvy note status: {status}"))
    }
}

#[async_trait]
impl<C> CommitChain for BlokliCommitSource<C>
where
    C: BlokliQueryClient + Send + Sync + 'static,
{
    async fn chain_info(&self) -> Result<CommitChainInfo, String> {
        let info = self.0.query_chain_info().await.map_err(|error| error.to_string())?;
        let block_number = u64::try_from(info.block_number)
            .map_err(|_| format!("Blokli returned a negative indexed block: {}", info.block_number))?;
        let expected_block_time = info
            .expected_block_time
            .0
            .parse::<u64>()
            .map_err(|error| format!("Blokli's expected block time is not an integer: {error}"))?;
        Ok(CommitChainInfo {
            block_number,
            expected_block_time: Duration::from_secs(expected_block_time),
            max_fee_per_gas: info.max_fee_per_gas.as_deref().map(parse_wei).transpose()?,
            max_priority_fee_per_gas: info.max_priority_fee_per_gas.as_deref().map(parse_wei).transpose()?,
        })
    }

    async fn transaction_count(&self, sender: Address) -> Result<u64, String> {
        let address: [u8; 20] = sender.into();
        self.0
            .query_transaction_count(&address)
            .await
            .map_err(|error| error.to_string())
    }
}

fn parse_wei(value: &str) -> Result<u128, String> {
    let value = value.trim();
    match value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        Some(hex) => u128::from_str_radix(hex, 16).map_err(|error| format!("invalid wei amount `{value}`: {error}")),
        None => value
            .parse::<u128>()
            .map_err(|error| format!("invalid wei amount `{value}`: {error}")),
    }
}

// ---------------------------------------------------------------------------
// The production prover and submitter
// ---------------------------------------------------------------------------

/// The real proof, signature and submission path.
///
/// [`CurvyClient::commit`] would be one call, but it signs a legacy transaction at twice the
/// suggested gas price, blocks on `sendTransactionSync`, and offers no fee control — the opposite
/// of what a watchdog bumping EIP-1559 fees needs. This rebuilds the SDK's steps from public
/// pieces: `sync()`, the indexed notes tree, the bound pending commitment, the pending circuit's
/// cached proof, and the aggregator's calldata encoder.
pub struct CurvyCommitSubmitter<C> {
    blokli: Arc<C>,
    blokli_url: String,
    signer: Zeroizing<[u8; 32]>,
    sender: Address,
    client: tokio::sync::OnceCell<(Arc<CurvyClient>, CurvyChainEndpoints)>,
    /// One per process: the pending circuit's graph and proving key stay loaded between proofs.
    cache: Arc<ArtifactCache>,
}

impl<C> CurvyCommitSubmitter<C>
where
    C: BlokliQueryClient + BlokliTransactionClient + Send + Sync + 'static,
{
    /// Builds the submitter from a signer key in hex.
    pub fn new(blokli: Arc<C>, blokli_url: impl Into<String>, signer_key: &str) -> Result<Self, CommitWatchdogError> {
        let signer_key = signer_key.trim();
        let decoded =
            const_hex::decode(signer_key.trim_start_matches("0x").trim_start_matches("0X")).map_err(|error| {
                CommitWatchdogError::InvalidConfig(format!("the watchdog signer key is not hex: {error}"))
            })?;
        let signer = Zeroizing::new(<[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| {
            CommitWatchdogError::InvalidConfig(format!(
                "the watchdog signer key is {} bytes; an EVM private key is 32",
                decoded.len()
            ))
        })?);
        let sender = curvy_abi::address_of(signer_key)
            .map_err(|error| CommitWatchdogError::InvalidConfig(format!("invalid watchdog signer key: {error}")))?;
        let sender = Address::from_str(&sender)
            .map_err(|error| CommitWatchdogError::InvalidConfig(format!("invalid watchdog signer address: {error}")))?;
        Ok(Self {
            blokli,
            blokli_url: blokli_url.into().trim_end_matches('/').to_owned(),
            signer,
            sender,
            client: tokio::sync::OnceCell::new(),
            cache: Arc::new(ArtifactCache::new()),
        })
    }

    /// [`Self::new`] with the key read from the environment variable named `signer_key_env`.
    pub fn from_env(
        blokli: Arc<C>,
        blokli_url: impl Into<String>,
        signer_key_env: &str,
    ) -> Result<Self, CommitWatchdogError> {
        let key = std::env::var(signer_key_env).map_err(|_| {
            CommitWatchdogError::InvalidConfig(format!(
                "environment variable {signer_key_env} must hold the watchdog's EVM private key"
            ))
        })?;
        Self::new(blokli, blokli_url, &key)
    }

    /// The SDK client and the deployment addresses, built on first use.
    async fn client(&self) -> Result<&(Arc<CurvyClient>, CurvyChainEndpoints), CommitWatchdogError> {
        self.client
            .get_or_try_init(|| async {
                let endpoints = CurvyChainEndpoints::discover(self.blokli.as_ref())
                    .await
                    .map_err(|error| CommitWatchdogError::Submitter(error.to_string()))?;
                let chain = Arc::new(BlokliChain::new(self.blokli_url.clone()));
                let notes: Arc<dyn NoteIndexSource> =
                    CachedBlokliNotes::new_prefetched(chain.clone(), Arc::clone(&self.blokli));
                let client = sdk::blokli_curvy_client(chain, &endpoints, notes);
                Ok((client, endpoints))
            })
            .await
    }
}

#[async_trait]
impl<C> CommitProver for CurvyCommitSubmitter<C>
where
    C: BlokliQueryClient + BlokliTransactionClient + Send + Sync + 'static,
{
    async fn prepare(&self, note_ids: &[String]) -> Result<PreparedCommit, String> {
        if note_ids.is_empty() {
            return Err("a commitment needs at least one note id".to_owned());
        }
        if note_ids.len() > MAX_NOTES_PER_PROOF {
            return Err(format!(
                "a commitment takes at most {MAX_NOTES_PER_PROOF} note ids, got {}",
                note_ids.len()
            ));
        }
        let fields = note_ids
            .iter()
            .map(|note_id| note_field(note_id))
            .collect::<Result<Vec<_>, _>>()?;
        let note_count = fields.len();
        let (client, _) = self.client().await.map_err(|error| error.to_string())?;
        // Rebuilds the whole notes tree and reconciles it against the chain root; serial hashing
        // that must not hold a runtime worker.
        let leaves = sdk::off_runtime_workers(client.sync())
            .await
            .map_err(|error| format!("sync the Curvy notes tree: {error}"))?;
        let cache = Arc::clone(&self.cache);
        // The tree rebuild and Groth16 proof are both CPU-heavy; one blocking worker keeps the
        // async runtime free while the single artifact cache stays loaded.
        let (bound, pending) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let mut tree = IndexedMerkleTree::from_leaves(NOTES_TREE_DEPTH, &leaves)
                .map_err(|error| anyhow::anyhow!("rebuild the committed notes tree: {error}"))?;
            let pending = build_bound_pending_commitment(&mut tree, MAX_NOTES_PER_PROOF, &fields)
                .map_err(|error| anyhow::anyhow!("pending-notes commitment: {error}"))?;
            let bound = prove_cached(&cache, &pending)
                .map_err(|error| anyhow::anyhow!("prove the pending-notes commitment: {error}"))?;
            Ok((bound, pending))
        })
        .await
        .map_err(|error| format!("join the pending-notes proof: {error}"))?
        .map_err(|error| error.to_string())?;

        let proof = proof_from_snarkjs(&bound.proof_json).map_err(|error| format!("decode the proof: {error}"))?;
        let committed_ids = pending.note_ids().iter().map(fr_to_dec).collect::<Vec<_>>();
        let new_notes_root = fr_to_dec(&pending.new_notes_root);
        let calldata = encode_commit_pending_notes(
            MAX_NOTES_PER_PROOF as u64,
            PIX_CIRCUIT,
            &committed_ids,
            &new_notes_root,
            &bound.commitment_dec(),
            &proof,
        )
        .map_err(|error| format!("encode commitPendingNotes: {error}"))?;
        Ok(PreparedCommit {
            calldata,
            gas_limit: COMMIT_GAS_BASE + COMMIT_GAS_PER_NOTE * note_count as u64,
            note_ids: note_ids.to_vec(),
        })
    }
}

#[async_trait]
impl<C> CommitSubmitter for CurvyCommitSubmitter<C>
where
    C: BlokliQueryClient + BlokliTransactionClient + Send + Sync + 'static,
{
    fn sender(&self) -> Address {
        self.sender
    }

    async fn submit(&self, prepared: &PreparedCommit, nonce: u64, fees: Fees) -> Result<SubmittedCommit, SubmitError> {
        let (_, endpoints) = self
            .client()
            .await
            .map_err(|error| SubmitError::Rejected(error.to_string()))?;
        let aggregator = decode_address(&endpoints.aggregator)
            .map_err(|error| SubmitError::Rejected(format!("the aggregator address: {error}")))?;
        let signed = sign_eip1559_call(Eip1559Call {
            signer_secret: self.signer.as_ref(),
            to: aggregator,
            calldata: prepared.calldata.clone(),
            value: 0,
            nonce,
            gas_limit: prepared.gas_limit,
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            chain_id: endpoints.chain_id,
        })
        .map_err(|error| SubmitError::Rejected(format!("sign commitPendingNotes: {error}")))?;
        let id = self
            .blokli
            .submit_and_track_transaction(&signed.0)
            .await
            .map_err(classify_submit_error)?;
        Ok(SubmittedCommit { id })
    }

    async fn status(&self, tx: &SubmittedCommit) -> Result<CommitStatus, String> {
        let transaction = self
            .blokli
            .query_transaction_status(tx.id.clone())
            .await
            .map_err(|error| error.to_string())?;
        Ok(match transaction.status {
            TransactionStatus::Confirmed => CommitStatus::Confirmed,
            TransactionStatus::Reverted => CommitStatus::Reverted,
            TransactionStatus::SubmissionFailed | TransactionStatus::ValidationFailed => CommitStatus::Dropped,
            // Pending, Submitted, Timeout and a newer Blokli's unknown status all mean "not mined
            // as far as we know"; a timeout may still land, so it is not treated as dropped.
            TransactionStatus::Pending
            | TransactionStatus::Submitted
            | TransactionStatus::Timeout
            | TransactionStatus::Unknown => CommitStatus::Pending,
            // A status added by a newer Blokli; not final until it changes or tracking times out.
            _ => CommitStatus::Pending,
        })
    }
}

fn classify_submit_error(error: BlokliClientError) -> SubmitError {
    match error.kind() {
        // The request may have reached Blokli, or the node, before the answer was lost.
        ErrorKind::Timeout
        | ErrorKind::Reqwest(_)
        | ErrorKind::Cynic(_)
        | ErrorKind::Subscription(_)
        | ErrorKind::NoData => SubmitError::Ambiguous(error.to_string()),
        // Blokli answered: it refused the transaction, or returned a shape we could not parse.
        _ => SubmitError::Rejected(error.to_string()),
    }
}

fn decode_address(value: &str) -> Result<[u8; 20], String> {
    let decoded = const_hex::decode(value.trim().trim_start_matches("0x").trim_start_matches("0X"))
        .map_err(|error| format!("invalid address `{value}`: {error}"))?;
    <[u8; 20]>::try_from(decoded.as_slice())
        .map_err(|_| format!("invalid address `{value}`: expected 20 bytes, got {}", decoded.len()))
}

fn note_field(note_id: &str) -> Result<Fr, String> {
    let decoded = const_hex::decode(note_id.trim().trim_start_matches("0x").trim_start_matches("0X"))
        .map_err(|error| format!("invalid note id `{note_id}`: {error}"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "invalid note id `{note_id}`: expected 32 bytes, got {}",
            decoded.len()
        ));
    }
    fr_from_be_32_checked(&decoded).ok_or_else(|| format!("note id `{note_id}` is not a canonical BN254 field element"))
}

// ---------------------------------------------------------------------------
// The watchdog
// ---------------------------------------------------------------------------

/// A note the index served as pending, with the chain position that orders it.
#[derive(Clone, Debug)]
struct Candidate {
    note_id: String,
    block: u64,
    position: (u64, u64, u64, u64),
}

impl Candidate {
    fn from_note(note: &CurvyPendingNote) -> Result<Self, CommitWatchdogError> {
        let block =
            note.position.block.0.parse::<u64>().map_err(|error| {
                CommitWatchdogError::Index(format!("Blokli returned an invalid note block: {error}"))
            })?;
        let transaction_index = note.position.transaction_index.0.parse::<u64>().map_err(|error| {
            CommitWatchdogError::Index(format!("Blokli returned an invalid transaction index: {error}"))
        })?;
        let log_index =
            note.position.log_index.0.parse::<u64>().map_err(|error| {
                CommitWatchdogError::Index(format!("Blokli returned an invalid log index: {error}"))
            })?;
        let event_item_index = note.position.event_item_index.0.parse::<u64>().map_err(|error| {
            CommitWatchdogError::Index(format!("Blokli returned an invalid event item index: {error}"))
        })?;
        Ok(Self {
            note_id: note.note_id.0.clone(),
            block,
            position: (block, transaction_index, log_index, event_item_index),
        })
    }
}

/// A commitment that has been submitted and may still be mined.
#[derive(Clone, Debug)]
struct ActiveCommit {
    prepared: PreparedCommit,
    candidates: Vec<Candidate>,
    nonce: u64,
    fees: Fees,
    tx: SubmittedCommit,
}

/// The fallback batch prover.
///
/// Build it from a real [`BlokliCommitSource`] and [`CurvyCommitSubmitter`], or from fakes
/// through the traits. [`Self::run`] ticks forever; [`Self::tick`] performs one pass and returns
/// its outcome for tests.
pub struct CommitWatchdog {
    config: CommitWatchdogConfig,
    index: Arc<dyn CommitIndex>,
    chain: Arc<dyn CommitChain>,
    prover: Arc<dyn CommitProver>,
    submitter: Arc<dyn CommitSubmitter>,
    sender: Address,
    candidates: HashMap<String, Candidate>,
    cursor: Option<CurvyEventCursor>,
    scan_from: Option<u64>,
    /// The next nonce the watchdog believes it may use, reconciled with the chain before each
    /// new transaction. A pending or ambiguous submission never advances it blindly.
    nonce: Option<u64>,
    /// The last transaction this watchdog signed, so a same-nonce replacement can meet the
    /// replacement fee rule even when Blokli's suggestion has fallen back.
    last_signed: Option<(u64, Fees)>,
    /// A transaction from an earlier tick that hit the fee cap, or that a test/next tick must
    /// keep watching instead of proving the same notes again.
    active: Option<ActiveCommit>,
}

impl CommitWatchdog {
    /// Assembles the watchdog and validates its configuration.
    pub fn new(
        config: CommitWatchdogConfig,
        index: Arc<dyn CommitIndex>,
        chain: Arc<dyn CommitChain>,
        prover: Arc<dyn CommitProver>,
        submitter: Arc<dyn CommitSubmitter>,
    ) -> Result<Self, CommitWatchdogError> {
        config.validate()?;
        let sender = submitter.sender();
        Ok(Self {
            config,
            index,
            chain,
            prover,
            submitter,
            sender,
            candidates: HashMap::new(),
            cursor: None,
            scan_from: None,
            nonce: None,
            last_signed: None,
            active: None,
        })
    }

    /// The configuration in use, for a binary's startup log.
    pub fn config(&self) -> &CommitWatchdogConfig {
        &self.config
    }

    /// Ticks forever, logging each outcome and each failure.
    pub async fn run(&mut self) {
        tracing::info!(
            blokli = %self.config.blokli_url,
            sender = %self.sender,
            grace = ?self.config.grace_age,
            poll = ?self.config.poll_interval,
            lookback = self.config.lookback,
            fee_cap = self.config.fee_cap,
            bump_wait_blocks = self.config.bump_wait_blocks,
            "Curvy commit watchdog running"
        );
        loop {
            match self.tick().await {
                Ok(outcome) => tracing::info!(?outcome, "Curvy commit watchdog tick"),
                Err(error) => tracing::warn!(%error, "Curvy commit watchdog tick failed; retrying"),
            }
            tokio::time::sleep(self.config.poll_interval).await;
        }
    }

    /// One pass: discover, drop included notes, and commit one batch per proof until nothing due
    /// remains or a batch needs a later tick.
    pub async fn tick(&mut self) -> Result<CommitOutcome, CommitWatchdogError> {
        let info = self.chain.chain_info().await.map_err(CommitWatchdogError::Chain)?;
        self.discover(&info).await?;

        // A transaction left pending by an earlier tick is watched before anything new is
        // proved: proving the same notes again would only race our own mempool entry.
        if let Some(active) = self.active.take() {
            match self.advance(active.clone(), &info).await {
                Ok(BatchOutcome::Retry) => {}
                Ok(outcome) => return Ok(outcome.into_outcome()),
                Err(error) => {
                    self.active = Some(active);
                    return Err(error);
                }
            }
        }

        let mut committed_by_us = 0_usize;
        let mut committed_by_others = 0_usize;
        let mut retries = 0_usize;
        loop {
            let due = self.due(&info);
            if due.is_empty() {
                break;
            }
            // A due note may already be included — the primary prover won while we were busy
            // with the previous batch. Drop those before spending a proof on them.
            let still_pending = self.check_statuses(&due).await?;
            committed_by_others += due.len() - still_pending.len();
            if still_pending.is_empty() {
                break;
            }
            let batch = still_pending.into_iter().take(MAX_NOTES_PER_PROOF).collect::<Vec<_>>();
            match self.commit_batch(batch, &info).await? {
                BatchOutcome::CommittedByUs(notes) => committed_by_us += notes,
                BatchOutcome::CommittedByOthers(notes) => committed_by_others += notes,
                BatchOutcome::Retry => {
                    retries += 1;
                    if retries >= MAX_RETRIES_PER_TICK {
                        return Err(CommitWatchdogError::UnstableRace);
                    }
                }
                BatchOutcome::FeeCapReached { max_fee_per_gas, cap } => {
                    return Ok(CommitOutcome::FeeCapReached { max_fee_per_gas, cap });
                }
                BatchOutcome::Ambiguous { notes, error } => {
                    return Ok(CommitOutcome::AmbiguousSubmission { notes, error });
                }
            }
        }

        if committed_by_us > 0 {
            Ok(CommitOutcome::CommittedByUs { notes: committed_by_us })
        } else if committed_by_others > 0 {
            Ok(CommitOutcome::CommittedByOthers {
                notes: committed_by_others,
            })
        } else {
            Ok(CommitOutcome::NothingDue)
        }
    }

    /// Pages the pending index forward from the cursor, adding candidates.
    async fn discover(&mut self, info: &CommitChainInfo) -> Result<(), CommitWatchdogError> {
        let from_block = match self.scan_from {
            Some(block) => block,
            None => {
                // Older notes are past any PIX deadline: committing them spends gas for nobody.
                let block = info.block_number.saturating_sub(self.config.lookback);
                self.scan_from = Some(block);
                block
            }
        };
        let mut after = self.cursor.clone();
        let mut added = 0_usize;
        loop {
            let page = self
                .index
                .pending_notes(from_block, after.clone(), PAGE_SIZE)
                .await
                .map_err(CommitWatchdogError::Index)?;
            if page.notes.is_empty() {
                break;
            }
            for note in &page.notes {
                let candidate = Candidate::from_note(note)?;
                if candidate.block < from_block {
                    continue;
                }
                if self.candidates.insert(candidate.note_id.clone(), candidate).is_none() {
                    added += 1;
                }
            }
            let next = cursor_of(&page.notes[page.notes.len() - 1].position);
            if after.as_ref() == Some(&next) {
                break;
            }
            after = Some(next);
            if !page.has_more {
                break;
            }
        }
        self.cursor = after;
        if added > 0 {
            tracing::debug!(
                added,
                candidates = self.candidates.len(),
                cursor = self.cursor.as_ref().map(|cursor| cursor.block.0.clone()),
                "discovered Curvy pending notes"
            );
        }
        Ok(())
    }

    /// Candidates older than the grace age, oldest first.
    fn due(&self, info: &CommitChainInfo) -> Vec<Candidate> {
        let grace = self.config.grace_age;
        let mut due = self
            .candidates
            .values()
            .filter(|candidate| self.age(info, candidate) >= grace)
            .cloned()
            .collect::<Vec<_>>();
        due.sort_by(|left, right| {
            left.position
                .cmp(&right.position)
                .then(left.note_id.cmp(&right.note_id))
        });
        due
    }

    fn age(&self, info: &CommitChainInfo, candidate: &Candidate) -> Duration {
        let blocks = info.block_number.saturating_sub(candidate.block);
        let blocks = u32::try_from(blocks).unwrap_or(u32::MAX);
        info.expected_block_time.saturating_mul(blocks)
    }

    /// Asks the index about `candidates`, bounded in concurrency, and drops the included ones.
    /// The returned candidates are still pending, in their original order.
    async fn check_statuses(&mut self, candidates: &[Candidate]) -> Result<Vec<Candidate>, CommitWatchdogError> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let index = Arc::clone(&self.index);
        let statuses = futures::stream::iter(candidates.iter().map(|candidate| candidate.note_id.clone()))
            .map(|note_id| {
                let index = Arc::clone(&index);
                async move { index.note_status(&note_id).await.map(|status| (note_id, status)) }
            })
            .buffer_unordered(STATUS_CHECK_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await
            .map_err(CommitWatchdogError::Index)?;
        let included = statuses
            .iter()
            .filter(|(_, status)| *status == 2)
            .map(|(note_id, _)| note_id.clone())
            .collect::<HashSet<_>>();
        if !included.is_empty() {
            for note_id in &included {
                self.candidates.remove(note_id);
            }
            tracing::debug!(notes = included.len(), "Curvy notes are already included");
        }
        Ok(candidates
            .iter()
            .filter(|candidate| !included.contains(&candidate.note_id))
            .cloned()
            .collect())
    }

    /// Proves, re-checks, signs and submits one batch, then watches it to a conclusion.
    async fn commit_batch(
        &mut self,
        batch: Vec<Candidate>,
        info: &CommitChainInfo,
    ) -> Result<BatchOutcome, CommitWatchdogError> {
        // Fees are known before proving, so a cap that the chain's suggestion already exceeds
        // costs no proof.
        let fees = Fees::from_chain(info)?;
        let nonce = self.next_nonce().await?;
        let fees = self.replacement_fees(nonce, fees);
        if fees.max_fee_per_gas > self.config.fee_cap {
            tracing::warn!(
                max_fee_per_gas = fees.max_fee_per_gas,
                cap = self.config.fee_cap,
                "the Curvy commit fee cap is below the chain's suggested fee; not sending"
            );
            return Ok(BatchOutcome::FeeCapReached {
                max_fee_per_gas: fees.max_fee_per_gas,
                cap: self.config.fee_cap,
            });
        }

        let batch_size = batch.len();
        let mut pending = batch;
        let mut prepared = None;
        for _ in 0..MAX_PREPARE_ROUNDS {
            let note_ids = pending
                .iter()
                .map(|candidate| candidate.note_id.clone())
                .collect::<Vec<_>>();
            let candidate = self
                .prover
                .prepare(&note_ids)
                .await
                .map_err(CommitWatchdogError::Prover)?;
            // Proving takes seconds; the primary prover may have committed some of these while
            // the proof was being made, which makes it stale.
            let still_pending = self.check_statuses(&pending).await?;
            if still_pending.is_empty() {
                return Ok(BatchOutcome::CommittedByOthers(batch_size));
            }
            if still_pending.len() == pending.len() {
                prepared = Some((candidate, pending));
                break;
            }
            tracing::info!(
                dropped = pending.len() - still_pending.len(),
                remaining = still_pending.len(),
                "the primary Curvy prover committed notes while the watchdog proved; re-proving the remainder"
            );
            pending = still_pending;
        }
        let Some((prepared, pending)) = prepared else {
            return Ok(BatchOutcome::Retry);
        };

        match self.submitter.submit(&prepared, nonce, fees).await {
            Ok(tx) => {
                self.nonce = Some(nonce + 1);
                self.last_signed = Some((nonce, fees));
                tracing::info!(
                    notes = pending.len(),
                    nonce,
                    max_fee_per_gas = fees.max_fee_per_gas,
                    max_priority_fee_per_gas = fees.max_priority_fee_per_gas,
                    tx = %tx.id,
                    "submitted a Curvy pending-notes commitment"
                );
                self.advance(
                    ActiveCommit {
                        prepared,
                        candidates: pending,
                        nonce,
                        fees,
                        tx,
                    },
                    info,
                )
                .await
            }
            Err(SubmitError::Ambiguous(error)) => {
                // The transaction may be in the mempool. Re-read the chain's count and the note
                // statuses instead of advancing the nonce on a guess.
                let count = self
                    .chain
                    .transaction_count(self.sender)
                    .await
                    .map_err(CommitWatchdogError::Chain)?;
                self.nonce = Some(count);
                self.last_signed = Some((nonce, fees));
                let still_pending = self.check_statuses(&pending).await?;
                tracing::warn!(
                    %error,
                    notes = still_pending.len(),
                    nonce,
                    transaction_count = count,
                    "a Curvy commitment submission was ambiguous; the nonce was not advanced"
                );
                Ok(BatchOutcome::Ambiguous {
                    notes: still_pending.len(),
                    error,
                })
            }
            Err(SubmitError::Rejected(error)) => Err(CommitWatchdogError::Submitter(error)),
        }
    }

    /// Watches a submitted commitment, bumping its fees when it is not mined in time.
    async fn advance(
        &mut self,
        mut active: ActiveCommit,
        info: &CommitChainInfo,
    ) -> Result<BatchOutcome, CommitWatchdogError> {
        let wait = self.bump_wait(info);
        let poll = status_poll(wait);
        let mut deadline = tokio::time::Instant::now() + wait;
        loop {
            loop {
                let status = self
                    .submitter
                    .status(&active.tx)
                    .await
                    .map_err(CommitWatchdogError::Submitter)?;
                match status {
                    CommitStatus::Confirmed => {
                        self.nonce = Some(active.nonce + 1);
                        self.remove_candidates(&active.candidates);
                        tracing::info!(
                            notes = active.candidates.len(),
                            nonce = active.nonce,
                            tx = %active.tx.id,
                            "committed pending Curvy notes"
                        );
                        return Ok(BatchOutcome::CommittedByUs(active.candidates.len()));
                    }
                    CommitStatus::Reverted | CommitStatus::Dropped => {
                        // A revert means the bound root or index was stale: the primary prover
                        // committed first. A dropped transaction never consumed its nonce.
                        let count = self
                            .chain
                            .transaction_count(self.sender)
                            .await
                            .map_err(CommitWatchdogError::Chain)?;
                        self.nonce = Some(count);
                        let still_pending = self.check_statuses(&active.candidates).await?;
                        if still_pending.is_empty() {
                            tracing::info!(
                                notes = active.candidates.len(),
                                "the primary Curvy prover committed our notes"
                            );
                            return Ok(BatchOutcome::CommittedByOthers(active.candidates.len()));
                        }
                        tracing::info!(
                            status = ?status,
                            notes = still_pending.len(),
                            "our Curvy commitment did not land; re-proving the notes still pending"
                        );
                        return Ok(BatchOutcome::Retry);
                    }
                    CommitStatus::Pending => {}
                }

                // The primary prover can commit our notes while our transaction sits in the
                // mempool. Once it has, our transaction is stale and its replacements are too.
                let still_pending = self.check_statuses(&active.candidates).await?;
                if still_pending.is_empty() {
                    // The primary prover won. Our own transaction may still be in the mempool;
                    // re-read the count so a later commitment can replace it instead of queuing
                    // behind a nonce that may never be consumed.
                    self.nonce = Some(
                        self.chain
                            .transaction_count(self.sender)
                            .await
                            .map_err(CommitWatchdogError::Chain)?,
                    );
                    tracing::info!(
                        notes = active.candidates.len(),
                        tx = %active.tx.id,
                        "the primary Curvy prover committed our notes while our transaction was pending"
                    );
                    return Ok(BatchOutcome::CommittedByOthers(active.candidates.len()));
                }
                if still_pending.len() < active.candidates.len() {
                    // The root moved under us: some notes are done, ours can only revert.
                    let count = self
                        .chain
                        .transaction_count(self.sender)
                        .await
                        .map_err(CommitWatchdogError::Chain)?;
                    self.nonce = Some(count);
                    tracing::info!(
                        committed = active.candidates.len() - still_pending.len(),
                        remaining = still_pending.len(),
                        "the Curvy notes tree moved while our commitment was pending; re-proving the remainder"
                    );
                    return Ok(BatchOutcome::Retry);
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(poll).await;
            }

            // Before a bump, check again: the primary prover may have won during the wait.
            let still_pending = self.check_statuses(&active.candidates).await?;
            if still_pending.is_empty() {
                self.nonce = Some(
                    self.chain
                        .transaction_count(self.sender)
                        .await
                        .map_err(CommitWatchdogError::Chain)?,
                );
                tracing::info!(
                    notes = active.candidates.len(),
                    "the primary Curvy prover committed our notes before the watchdog bumped"
                );
                return Ok(BatchOutcome::CommittedByOthers(active.candidates.len()));
            }
            if still_pending.len() < active.candidates.len() {
                let count = self
                    .chain
                    .transaction_count(self.sender)
                    .await
                    .map_err(CommitWatchdogError::Chain)?;
                self.nonce = Some(count);
                tracing::info!(
                    committed = active.candidates.len() - still_pending.len(),
                    remaining = still_pending.len(),
                    "the Curvy notes tree moved while our commitment was pending; re-proving the remainder"
                );
                return Ok(BatchOutcome::Retry);
            }

            let bumped = self.replacement_fees(active.nonce, bump_fees(active.fees));
            if bumped.max_fee_per_gas > self.config.fee_cap {
                let max_fee_per_gas = active.fees.max_fee_per_gas;
                tracing::warn!(
                    max_fee_per_gas,
                    cap = self.config.fee_cap,
                    "the Curvy commit fee cap was hit; not bumping"
                );
                self.active = Some(active);
                return Ok(BatchOutcome::FeeCapReached {
                    max_fee_per_gas,
                    cap: self.config.fee_cap,
                });
            }
            match self.submitter.submit(&active.prepared, active.nonce, bumped).await {
                Ok(tx) => {
                    self.last_signed = Some((active.nonce, bumped));
                    active.tx = tx;
                    active.fees = bumped;
                    deadline = tokio::time::Instant::now() + wait;
                    tracing::info!(
                        notes = active.candidates.len(),
                        nonce = active.nonce,
                        max_fee_per_gas = bumped.max_fee_per_gas,
                        max_priority_fee_per_gas = bumped.max_priority_fee_per_gas,
                        "bumped a pending Curvy commitment's fees"
                    );
                }
                Err(SubmitError::Ambiguous(error)) => {
                    let count = self
                        .chain
                        .transaction_count(self.sender)
                        .await
                        .map_err(CommitWatchdogError::Chain)?;
                    self.nonce = Some(count);
                    self.last_signed = Some((active.nonce, bumped));
                    let notes = active.candidates.len();
                    let nonce = active.nonce;
                    self.active = Some(active);
                    tracing::warn!(
                        %error,
                        notes,
                        nonce,
                        transaction_count = count,
                        "a Curvy fee bump was ambiguous; the nonce was not advanced"
                    );
                    return Ok(BatchOutcome::Ambiguous { notes, error });
                }
                Err(SubmitError::Rejected(error)) => {
                    self.active = Some(active);
                    return Err(CommitWatchdogError::Submitter(error));
                }
            }
        }
    }

    async fn next_nonce(&mut self) -> Result<u64, CommitWatchdogError> {
        let chain = self
            .chain
            .transaction_count(self.sender)
            .await
            .map_err(CommitWatchdogError::Chain)?;
        let nonce = self.nonce.map_or(chain, |local| local.max(chain));
        self.nonce = Some(nonce);
        Ok(nonce)
    }

    /// A same-nonce replacement must outbid the transaction it replaces; a fresh nonce does not.
    fn replacement_fees(&self, nonce: u64, fees: Fees) -> Fees {
        match self.last_signed {
            Some((last_nonce, last_fees)) if nonce <= last_nonce => max_fees(fees, bump_fees(last_fees)),
            _ => fees,
        }
    }

    fn bump_wait(&self, info: &CommitChainInfo) -> Duration {
        let wait = info
            .expected_block_time
            .saturating_mul(self.config.bump_wait_blocks.max(1));
        if wait.is_zero() { MIN_STATUS_POLL } else { wait }
    }

    fn remove_candidates(&mut self, candidates: &[Candidate]) {
        for candidate in candidates {
            self.candidates.remove(&candidate.note_id);
        }
    }
}

/// One batch's result inside a tick.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BatchOutcome {
    CommittedByUs(usize),
    CommittedByOthers(usize),
    Retry,
    FeeCapReached { max_fee_per_gas: u128, cap: u128 },
    Ambiguous { notes: usize, error: String },
}

impl BatchOutcome {
    fn into_outcome(self) -> CommitOutcome {
        match self {
            Self::CommittedByUs(notes) => CommitOutcome::CommittedByUs { notes },
            Self::CommittedByOthers(notes) => CommitOutcome::CommittedByOthers { notes },
            Self::FeeCapReached { max_fee_per_gas, cap } => CommitOutcome::FeeCapReached { max_fee_per_gas, cap },
            Self::Ambiguous { notes, error } => CommitOutcome::AmbiguousSubmission { notes, error },
            Self::Retry => CommitOutcome::NothingDue,
        }
    }
}

fn status_poll(wait: Duration) -> Duration {
    (wait / 4).max(MIN_STATUS_POLL).min(MAX_STATUS_POLL)
}

/// Raise both EIP-1559 fees by at least 12.5%, rounding the raise up.
fn bump_fees(fees: Fees) -> Fees {
    Fees {
        max_fee_per_gas: bump(fees.max_fee_per_gas),
        max_priority_fee_per_gas: bump(fees.max_priority_fee_per_gas),
    }
}

fn bump(value: u128) -> u128 {
    value.saturating_add(value.div_ceil(8).max(1))
}

fn max_fees(left: Fees, right: Fees) -> Fees {
    Fees {
        max_fee_per_gas: left.max_fee_per_gas.max(right.max_fee_per_gas),
        max_priority_fee_per_gas: left.max_priority_fee_per_gas.max(right.max_priority_fee_per_gas),
    }
}

fn cursor_of(position: &CurvyEventPosition) -> CurvyEventCursor {
    CurvyEventCursor {
        block: position.block.clone(),
        transaction_index: position.transaction_index.clone(),
        log_index: position.log_index.clone(),
        event_item_index: position.event_item_index.clone(),
        block_hash: Some(position.block_hash.clone()),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use blokli_client::api::types::{CurvyEventPosition, CurvyPendingNote, Hex32, Uint64, Uint256};
    use hopr_api::types::primitive::prelude::Address;

    use super::*;

    // -----------------------------------------------------------------------
    // Fixtures
    // -----------------------------------------------------------------------

    fn position(block: u64, item: u64) -> CurvyEventPosition {
        CurvyEventPosition {
            transaction_hash: Hex32(format!("0x{:064x}", block + 1)),
            block_hash: Hex32(format!("0x{:064x}", block + 2)),
            block: Uint64(block.to_string()),
            transaction_index: Uint64("0".to_owned()),
            log_index: Uint64("0".to_owned()),
            event_item_index: Uint64(item.to_string()),
        }
    }

    fn pending_note(id: u64, block: u64, item: u64) -> CurvyPendingNote {
        CurvyPendingNote {
            note_id: Hex32(format!("0x{:064x}", id + 1)),
            ephemeral_key: vec![Uint256("0".to_owned()), Uint256("0".to_owned())],
            view_tag: 0,
            token_id: Uint256("0".to_owned()),
            amount: Uint256("0".to_owned()),
            is_plaintext: true,
            position: position(block, item),
        }
    }

    fn note_id(note: &CurvyPendingNote) -> String {
        note.note_id.0.clone()
    }

    fn position_key(position: &CurvyEventPosition) -> (u64, u64, u64, u64) {
        (
            position.block.0.parse().expect("block"),
            position.transaction_index.0.parse().expect("transaction index"),
            position.log_index.0.parse().expect("log index"),
            position.event_item_index.0.parse().expect("event item index"),
        )
    }

    fn config(grace_age: Duration) -> CommitWatchdogConfig {
        CommitWatchdogConfig {
            blokli_url: default_blokli_url(),
            signer_key_env: DEFAULT_SIGNER_KEY_ENV.to_owned(),
            grace_age,
            poll_interval: Duration::from_millis(5),
            lookback: 1_000,
            fee_cap: 1_000_000,
            bump_wait_blocks: 1,
        }
    }

    // -----------------------------------------------------------------------
    // Fakes
    // -----------------------------------------------------------------------

    struct FakeIndex {
        notes: Vec<CurvyPendingNote>,
        statuses: Arc<Mutex<HashMap<String, u8>>>,
        queries: Arc<Mutex<Vec<String>>>,
    }

    impl FakeIndex {
        fn new(notes: Vec<CurvyPendingNote>) -> Self {
            let statuses = notes
                .iter()
                .map(|note| (note_id(note), 1_u8))
                .collect::<HashMap<_, _>>();
            Self {
                notes,
                statuses: Arc::new(Mutex::new(statuses)),
                queries: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn queried(&self) -> Vec<String> {
            self.queries.lock().expect("queries").clone()
        }
    }

    #[async_trait]
    impl CommitIndex for FakeIndex {
        async fn pending_notes(
            &self,
            from_block: u64,
            after: Option<CurvyEventCursor>,
            first: u32,
        ) -> Result<PendingNotesPage, String> {
            let after = after.map(|cursor| {
                (
                    cursor.block.0.parse::<u64>().expect("cursor block"),
                    cursor
                        .transaction_index
                        .0
                        .parse::<u64>()
                        .expect("cursor transaction index"),
                    cursor.log_index.0.parse::<u64>().expect("cursor log index"),
                    cursor
                        .event_item_index
                        .0
                        .parse::<u64>()
                        .expect("cursor event item index"),
                )
            });
            let notes = self
                .notes
                .iter()
                .filter(|note| {
                    let key = position_key(&note.position);
                    key.0 >= from_block && after.is_none_or(|after| key > after)
                })
                .take(first as usize)
                .cloned()
                .collect::<Vec<_>>();
            Ok(PendingNotesPage::paged(notes, first))
        }

        async fn note_status(&self, note_id: &str) -> Result<u8, String> {
            self.queries.lock().expect("queries").push(note_id.to_owned());
            Ok(*self.statuses.lock().expect("statuses").get(note_id).unwrap_or(&1))
        }
    }

    struct FakeChain {
        head: u64,
        block_time: Duration,
        fees: Fees,
        nonce: Arc<AtomicU64>,
    }

    impl FakeChain {
        fn new(head: u64, block_time: Duration, fees: Fees, nonce: Arc<AtomicU64>) -> Self {
            Self {
                head,
                block_time,
                fees,
                nonce,
            }
        }
    }

    #[async_trait]
    impl CommitChain for FakeChain {
        async fn chain_info(&self) -> Result<CommitChainInfo, String> {
            Ok(CommitChainInfo {
                block_number: self.head,
                expected_block_time: self.block_time,
                max_fee_per_gas: Some(self.fees.max_fee_per_gas),
                max_priority_fee_per_gas: Some(self.fees.max_priority_fee_per_gas),
            })
        }

        async fn transaction_count(&self, _sender: Address) -> Result<u64, String> {
            Ok(self.nonce.load(Ordering::SeqCst))
        }
    }

    struct FakeProver {
        batches: Arc<Mutex<Vec<Vec<String>>>>,
        on_prepare: Option<Arc<dyn Fn() + Send + Sync>>,
    }

    impl FakeProver {
        fn new() -> Self {
            Self {
                batches: Arc::new(Mutex::new(Vec::new())),
                on_prepare: None,
            }
        }

        fn with_prepare_hook(hook: Arc<dyn Fn() + Send + Sync>) -> Self {
            Self {
                batches: Arc::new(Mutex::new(Vec::new())),
                on_prepare: Some(hook),
            }
        }

        fn batches(&self) -> Vec<Vec<String>> {
            self.batches.lock().expect("batches").clone()
        }
    }

    #[async_trait]
    impl CommitProver for FakeProver {
        async fn prepare(&self, note_ids: &[String]) -> Result<PreparedCommit, String> {
            self.batches.lock().expect("batches").push(note_ids.to_vec());
            if let Some(hook) = &self.on_prepare {
                hook();
            }
            Ok(PreparedCommit {
                calldata: note_ids.join(",").into_bytes(),
                gas_limit: COMMIT_GAS_BASE + COMMIT_GAS_PER_NOTE * note_ids.len() as u64,
                note_ids: note_ids.to_vec(),
            })
        }
    }

    #[derive(Clone, Copy)]
    enum StatusScript {
        /// Every transaction confirms immediately.
        Confirm,
        /// No transaction ever mines, so the watchdog keeps bumping until the cap.
        Pending,
        /// The first transaction reverts, later ones confirm.
        FirstReverts,
    }

    #[derive(Clone, Debug)]
    struct Submission {
        nonce: u64,
        fees: Fees,
        note_ids: Vec<String>,
        ambiguous: bool,
    }

    struct FakeSubmitter {
        sender: Address,
        calls: Arc<Mutex<Vec<Submission>>>,
        nonce: Arc<AtomicU64>,
        script: StatusScript,
        ambiguous_remaining: Arc<AtomicUsize>,
        polls: Arc<Mutex<HashMap<String, usize>>>,
        on_first_pending: Option<Arc<dyn Fn() + Send + Sync>>,
        on_revert: Option<Arc<dyn Fn() + Send + Sync>>,
    }

    impl FakeSubmitter {
        fn new(sender: Address, nonce: Arc<AtomicU64>, script: StatusScript) -> Self {
            Self {
                sender,
                calls: Arc::new(Mutex::new(Vec::new())),
                nonce,
                script,
                ambiguous_remaining: Arc::new(AtomicUsize::new(0)),
                polls: Arc::new(Mutex::new(HashMap::new())),
                on_first_pending: None,
                on_revert: None,
            }
        }

        fn with_ambiguous_first(self, count: usize) -> Self {
            self.ambiguous_remaining.store(count, Ordering::SeqCst);
            self
        }

        fn with_first_pending_hook(self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
            Self {
                on_first_pending: Some(hook),
                ..self
            }
        }

        fn with_revert_hook(self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
            Self {
                on_revert: Some(hook),
                ..self
            }
        }

        fn calls(&self) -> Vec<Submission> {
            self.calls.lock().expect("calls").clone()
        }
    }

    #[async_trait]
    impl CommitSubmitter for FakeSubmitter {
        fn sender(&self) -> Address {
            self.sender
        }

        async fn submit(
            &self,
            prepared: &PreparedCommit,
            nonce: u64,
            fees: Fees,
        ) -> Result<SubmittedCommit, SubmitError> {
            let mut calls = self.calls.lock().expect("calls");
            if self.ambiguous_remaining.load(Ordering::SeqCst) > 0 {
                self.ambiguous_remaining.fetch_sub(1, Ordering::SeqCst);
                calls.push(Submission {
                    nonce,
                    fees,
                    note_ids: prepared.note_ids.clone(),
                    ambiguous: true,
                });
                return Err(SubmitError::Ambiguous("transport timeout".to_owned()));
            }
            let id = format!("tx-{}", calls.len());
            calls.push(Submission {
                nonce,
                fees,
                note_ids: prepared.note_ids.clone(),
                ambiguous: false,
            });
            Ok(SubmittedCommit { id })
        }

        async fn status(&self, tx: &SubmittedCommit) -> Result<CommitStatus, String> {
            let index = tx
                .id
                .strip_prefix("tx-")
                .and_then(|index| index.parse::<usize>().ok())
                .expect("tracking id");
            let poll = {
                let mut polls = self.polls.lock().expect("polls");
                let poll = *polls.get(&tx.id).unwrap_or(&0);
                polls.insert(tx.id.clone(), poll + 1);
                poll
            };
            let call = self
                .calls
                .lock()
                .expect("calls")
                .get(index)
                .expect("submission")
                .clone();
            let status = match self.script {
                StatusScript::Confirm => CommitStatus::Confirmed,
                StatusScript::Pending => CommitStatus::Pending,
                StatusScript::FirstReverts if index == 0 => CommitStatus::Reverted,
                StatusScript::FirstReverts => CommitStatus::Confirmed,
            };
            match status {
                CommitStatus::Confirmed | CommitStatus::Reverted => {
                    self.nonce.fetch_max(call.nonce + 1, Ordering::SeqCst);
                }
                CommitStatus::Pending => {}
                CommitStatus::Dropped => {}
            }
            if status == CommitStatus::Reverted
                && let Some(hook) = &self.on_revert
            {
                hook();
            }
            if status == CommitStatus::Pending
                && poll == 0
                && let Some(hook) = &self.on_first_pending
            {
                hook();
            }
            Ok(status)
        }
    }

    struct Harness {
        watchdog: CommitWatchdog,
        index: Arc<FakeIndex>,
        prover: Arc<FakeProver>,
        submitter: Arc<FakeSubmitter>,
        nonce: Arc<AtomicU64>,
    }

    fn harness(
        notes: Vec<CurvyPendingNote>,
        head: u64,
        block_time: Duration,
        fees: Fees,
        grace_age: Duration,
        fee_cap: u128,
        prover: FakeProver,
        submitter: impl FnOnce(Address, Arc<AtomicU64>) -> FakeSubmitter,
    ) -> Harness {
        harness_with_index(
            FakeIndex::new(notes),
            head,
            block_time,
            fees,
            grace_age,
            fee_cap,
            prover,
            submitter,
        )
    }

    fn harness_with_index(
        index: FakeIndex,
        head: u64,
        block_time: Duration,
        fees: Fees,
        grace_age: Duration,
        fee_cap: u128,
        prover: FakeProver,
        submitter: impl FnOnce(Address, Arc<AtomicU64>) -> FakeSubmitter,
    ) -> Harness {
        let index = Arc::new(index);
        let nonce = Arc::new(AtomicU64::new(0));
        let chain = Arc::new(FakeChain::new(head, block_time, fees, Arc::clone(&nonce)));
        let prover = Arc::new(prover);
        let submitter = Arc::new(submitter(Address::from([0x11; 20]), Arc::clone(&nonce)));
        let config = CommitWatchdogConfig {
            fee_cap,
            ..config(grace_age)
        };
        let watchdog = CommitWatchdog::new(config, index.clone(), chain.clone(), prover.clone(), submitter.clone())
            .expect("watchdog");
        Harness {
            watchdog,
            index,
            prover,
            submitter,
            nonce,
        }
    }

    fn default_fees() -> Fees {
        Fees {
            max_fee_per_gas: 1_000,
            max_priority_fee_per_gas: 100,
        }
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn a_note_younger_than_the_grace_age_is_never_committed() {
        let note = pending_note(1, 90, 0);
        let mut harness = harness(
            vec![note],
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
            FakeProver::new(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::NothingDue);
        assert!(harness.prover.batches().is_empty(), "no proof is made for a young note");
        assert!(harness.submitter.calls().is_empty(), "no transaction is sent");
        assert!(
            harness.index.queried().is_empty(),
            "a young note's status is not even read"
        );
    }

    #[tokio::test]
    async fn an_old_pending_note_is_committed() {
        let note = pending_note(1, 0, 0);
        let mut harness = harness(
            vec![note.clone()],
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
            FakeProver::new(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(harness.prover.batches(), vec![vec![note_id(&note)]]);
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].nonce, 0);
        assert_eq!(calls[0].fees, default_fees());
    }

    #[tokio::test]
    async fn the_primary_committing_before_signing_sends_nothing() {
        let note = pending_note(1, 0, 0);
        let note_id = note_id(&note);
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook_note = note_id.clone();
        let prover = FakeProver::with_prepare_hook(Arc::new(move || {
            statuses.lock().expect("statuses").insert(hook_note.clone(), 2);
        }));
        let mut harness = harness_with_index(
            index,
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
            prover,
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        assert_eq!(harness.prover.batches(), vec![vec![note_id]]);
        assert!(
            harness.submitter.calls().is_empty(),
            "no transaction is sent after the primary won"
        );
    }

    #[tokio::test]
    async fn the_primary_committing_while_pending_stops_bumping() {
        let note = pending_note(1, 0, 0);
        let note_id = note_id(&note);
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(note_id.clone(), 2);
        });
        let mut harness = harness_with_index(
            index,
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
            FakeProver::new(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Pending).with_first_pending_hook(hook),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 1, "the watchdog must not bump once the primary prover won");
        assert_eq!(calls[0].fees, default_fees(), "no replacement was signed");
    }

    #[tokio::test]
    async fn a_partial_overlap_after_a_revert_reproves_only_the_remainder() {
        let notes = vec![pending_note(1, 0, 0), pending_note(2, 0, 1), pending_note(3, 0, 2)];
        let ids = notes.iter().map(note_id).collect::<Vec<_>>();
        let index = FakeIndex::new(notes);
        let statuses = Arc::clone(&index.statuses);
        let first = ids[0].clone();
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(first.clone(), 2);
        });
        let mut harness = harness_with_index(
            index,
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
            FakeProver::new(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::FirstReverts).with_revert_hook(hook),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 2 });
        assert_eq!(
            harness.prover.batches(),
            vec![ids.clone(), ids[1..].to_vec()],
            "the second proof covers only the notes still pending"
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls.iter().map(|call| call.nonce).collect::<Vec<_>>(), vec![0, 1]);
        assert_eq!(calls[1].note_ids, ids[1..].to_vec());
    }

    #[tokio::test]
    async fn bumps_raise_both_fees_and_stop_at_the_cap() {
        let fees = Fees {
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
        };
        let mut harness = harness(
            vec![pending_note(1, 0, 0)],
            100,
            Duration::from_millis(10),
            fees,
            Duration::ZERO,
            200,
            FakeProver::new(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Pending),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(
            outcome,
            CommitOutcome::FeeCapReached {
                max_fee_per_gas: 183,
                cap: 200,
            }
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 6, "the initial transaction plus five bumps");
        assert!(calls.iter().all(|call| call.nonce == 0), "every bump reuses the nonce");
        for (previous, next) in calls.iter().zip(calls.iter().skip(1)) {
            assert!(
                next.fees.max_fee_per_gas >= previous.fees.max_fee_per_gas + previous.fees.max_fee_per_gas.div_ceil(8),
                "max fee rose by at least 12.5%: {previous:?} -> {next:?}"
            );
            assert!(
                next.fees.max_priority_fee_per_gas
                    >= previous.fees.max_priority_fee_per_gas + previous.fees.max_priority_fee_per_gas.div_ceil(8),
                "priority fee rose by at least 12.5%: {previous:?} -> {next:?}"
            );
            assert!(next.fees.max_fee_per_gas <= 200, "the cap is never exceeded");
        }
        assert_eq!(calls.last().expect("a bump").fees.max_fee_per_gas, 183);
    }

    #[tokio::test]
    async fn an_ambiguous_submit_does_not_advance_the_nonce() {
        let mut harness = harness(
            vec![pending_note(1, 0, 0)],
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
            FakeProver::new(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm).with_ambiguous_first(1),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(
            outcome,
            CommitOutcome::AmbiguousSubmission {
                notes: 1,
                error: "transport timeout".to_owned(),
            }
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].ambiguous);
        assert_eq!(calls[0].nonce, 0);
        assert_eq!(harness.nonce.load(Ordering::SeqCst), 0);

        let outcome = harness.watchdog.tick().await.expect("second tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls.iter().map(|call| call.nonce).collect::<Vec<_>>(),
            vec![0, 0],
            "the retry uses the same nonce"
        );
        assert_eq!(
            calls[1].fees,
            bump_fees(default_fees()),
            "a same-nonce retry outbids the ambiguous one"
        );
    }

    #[tokio::test]
    async fn more_than_256_notes_are_split_into_batches() {
        let notes = (0..300)
            .map(|index| pending_note(index as u64, 0, index as u64))
            .collect::<Vec<_>>();
        let mut harness = harness(
            notes,
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
            FakeProver::new(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 300 });
        assert_eq!(
            harness.prover.batches().iter().map(Vec::len).collect::<Vec<_>>(),
            vec![256, 44]
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls.iter().map(|call| call.nonce).collect::<Vec<_>>(), vec![0, 1]);
    }
}
