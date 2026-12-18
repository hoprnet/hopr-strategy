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
//! [`CommitWatchdog`] is a second, independent committer. It acts only on notes that have stayed
//! pending past a grace age, which reduces overlap with the primary prover but does not prevent
//! the primary prover from submitting later. `commitPendingNotes` is permissionless, so the
//! watchdog needs no role — only a dedicated EVM key for gas.
//!
//! ## Example
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use blokli_client::{BlokliClient, BlokliClientConfig};
//! use hopr_strategy::pix::pools::curvy::commit_watchdog::{
//!     BlokliCommitSource, CommitWatchdog, CommitWatchdogConfig, CurvyCommitSubmitter,
//! };
//!
//! # async fn example() -> anyhow::Result<()> {
//! let config = CommitWatchdogConfig::default();
//! let blokli = Arc::new(BlokliClient::new(
//!     config.blokli_url.clone(),
//!     BlokliClientConfig::default(),
//! ));
//! let source = Arc::new(BlokliCommitSource::new(Arc::clone(&blokli)));
//! let submitter = Arc::new(CurvyCommitSubmitter::new(
//!     Arc::clone(&blokli),
//!     config.blokli_url.to_string(),
//!     "0x0000000000000000000000000000000000000000000000000000000000000001",
//! )?);
//! let mut watchdog = CommitWatchdog::new(config, source.clone(), source, submitter.clone(), submitter)?;
//! watchdog.tick().await?;
//! // Call `watchdog.run().await` instead to tick forever.
//! # Ok(())
//! # }
//! ```
//!
//! ## What it does
//!
//! Each tick pages Blokli's pending-note index forward from a cursor, keeping candidates in
//! memory keyed by note id. On startup it begins at `head - lookback`: older notes are past any
//! PIX deadline, and committing them would only spend gas. Age is measured in chain time,
//! `(head_block - note_block) * expected_block_time`, so it survives restarts without a clock.
//! Only candidates older than the grace age are asked about with `query_curvy_note_status`, a
//! few at a time. Status 1 is the only committable one: status 2 (INCLUDED) is dropped as done,
//! and status 0 (UNKNOWN, such as a note reorged out) is dropped with a warning.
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
//! calldata, both fees normally raised by 12.5% (EIP-1559's replacement rule asks for 10%). A
//! replacement limited by the cap may instead use the lower 10% minimum, clamped to the cap.
//! Bumping stops at [`CommitWatchdogConfig::fee_cap`], which is never exceeded.
//!
//! A proof binds the notes tree's `currentRoot` and `currentIndex`. Once anyone commits first,
//! that transaction can only revert, and so can its replacements. The watchdog therefore treats
//! an included note as done: if the primary prover committed everything before we signed, no
//! transaction is sent; if it committed while ours was pending, bumping stops and the tick
//! reports success. A disjoint commit moves the root while our own notes stay pending, so the
//! watchdog compares the live aggregator state with the proof's binding and re-proves instead of
//! bumping a transaction that is certain to revert. After a revert, or after the root moved under
//! a pending transaction, only the notes still PENDING are re-proved, against a fresh `sync()`.
//! The primary prover can also submit after the watchdog's final pre-sign check, so the watchdog
//! rechecks chain state while its transaction is pending and treats notes it finds INCLUDED as
//! done.
//!
//! An ambiguous submission — a transport error or timeout — never advances the nonce. The
//! watchdog keeps the exact signed bytes, rebroadcasts them while the nonce is unspent, and
//! re-reads the account's transaction count and the note statuses before it does anything else.
//!
//! ## Configuration
//!
//! [`CommitWatchdogConfig::from_env`] reads the `HOPRD_CURVY_COMMIT_WATCHDOG_*` variables, which
//! the `hopr-curvy-commit-watchdog` binary documents. Durations are whole seconds and fees are
//! wei, as decimal integers.

use std::{
    collections::{HashMap, HashSet},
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
    errors::{BlokliClientError, ErrorKind, RefusalCode},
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
/// How many due notes one status sweep asks about before deciding whether it has a full batch.
/// Selection stops as soon as 256 pending notes are found, so a large backlog does not pay for
/// status queries on notes that belong to later batches.
const STATUS_CHECK_CHUNK: usize = 64;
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

/// A loggable endpoint without userinfo, path or query credentials.
fn endpoint_label(url: &Url) -> String {
    let host = url.host_str().unwrap_or("<unknown>");
    match url.port_or_known_default() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    }
}

/// Configuration for [`CommitWatchdog`].
///
/// The grace age is the watchdog's delay: below it the primary prover is still within its
/// chance, so a second committer would add overlap without helping. The primary prover can still
/// submit later, so the watchdog rechecks chain state while its transaction is pending. The fee
/// cap is the watchdog's budget discipline; a cap hit leaves the pending transaction in place and
/// reports [`CommitOutcome::FeeCapReached`] instead of sending a more expensive replacement.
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

    /// The aggregator's live notes tree root and note index.
    async fn aggregator_state(&self) -> Result<CommitAggregatorState, String>;

    /// The next nonce of `sender`, as the chain sees it.
    async fn transaction_count(&self, sender: Address) -> Result<u64, String>;
}

/// The proof and calldata step, behind its own seam so tests never run Groth16.
#[async_trait]
pub trait CommitProver: Send + Sync + 'static {
    /// Proves `note_ids` against a fresh `sync()` and returns the aggregator calldata.
    async fn prepare(&self, note_ids: &[String]) -> Result<PreparedCommit, PrepareError>;
}

/// Signing, submission and transaction tracking.
///
/// `submit` must distinguish a definite refusal from an uncertain transport failure. Return
/// [`SubmitError::Rejected`] only when the node refused the transaction and nothing was broadcast;
/// return [`SubmitError::Ambiguous`] when a timeout or transport error leaves that open, because
/// the watchdog keeps and retries those exact bytes.
///
/// ```no_run
/// use async_trait::async_trait;
/// use hopr_api::types::primitive::prelude::Address;
/// use hopr_strategy::pix::pools::curvy::commit_watchdog::{
///     CommitStatus, CommitSubmitter, Fees, PreparedCommit, SubmitError, SubmittedCommit,
/// };
///
/// struct ToySubmitter {
///     sender: Address,
///     refuse: bool,
/// }
///
/// enum ToyError {
///     Refused(String),
///     Timeout(String),
/// }
///
/// async fn send(_raw: &[u8], refuse: bool) -> Result<String, ToyError> {
///     if refuse {
///         Err(ToyError::Refused("FEE_TOO_LOW".to_owned()))
///     } else {
///         Err(ToyError::Timeout("no answer from the node".to_owned()))
///     }
/// }
///
/// #[async_trait]
/// impl CommitSubmitter for ToySubmitter {
///     fn sender(&self) -> Address {
///         self.sender
///     }
///
///     async fn submit(
///         &self,
///         prepared: &PreparedCommit,
///         _nonce: u64,
///         _fees: Fees,
///     ) -> Result<SubmittedCommit, SubmitError> {
///         let raw = prepared.calldata.clone();
///         match send(&raw, self.refuse).await {
///             Ok(id) => Ok(SubmittedCommit { id: Some(id) }),
///             Err(ToyError::Refused(error)) => Err(SubmitError::Rejected(error)),
///             Err(ToyError::Timeout(error)) => Err(SubmitError::Ambiguous { error, raw }),
///         }
///     }
///
///     async fn resubmit(&self, _raw: &[u8]) -> Result<SubmittedCommit, SubmitError> {
///         Ok(SubmittedCommit { id: None })
///     }
///
///     async fn status(&self, _tx: &SubmittedCommit) -> Result<CommitStatus, String> {
///         Ok(CommitStatus::Pending)
///     }
/// }
/// ```
#[async_trait]
pub trait CommitSubmitter: Send + Sync + 'static {
    /// The account whose nonce orders this watchdog's transactions.
    fn sender(&self) -> Address;

    /// Signs and submits `prepared` at `nonce` and `fees`.
    async fn submit(&self, prepared: &PreparedCommit, nonce: u64, fees: Fees) -> Result<SubmittedCommit, SubmitError>;

    /// Rebroadcasts exact signed bytes from an earlier [`SubmitError::Ambiguous`].
    ///
    /// The bytes keep their hash, nonce and fee, so no replacement rule applies. A node that
    /// already knows them may answer with an "already known" refusal; implementations must treat
    /// that as success. Return a [`SubmittedCommit`] with no tracking id when the node confirms
    /// it knows the transaction but Blokli returns no id.
    async fn resubmit(&self, raw: &[u8]) -> Result<SubmittedCommit, SubmitError>;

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

/// The aggregator's live notes tree position, which a commitment binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitAggregatorState {
    /// The notes tree root, as a decimal field element.
    pub notes_root: String,
    /// The number of committed leaves.
    pub note_index: u64,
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
                max_priority_fee_per_gas: max_priority_fee_per_gas.min(max_fee_per_gas),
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
    /// The notes tree root the proof binds, as a decimal field element.
    pub current_notes_root: String,
    /// The notes tree index the proof binds.
    pub current_note_index: u64,
}

/// Why [`CommitProver::prepare`] did not return a proof.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PrepareError {
    /// The requested notes that are already in the committed tree. The batch is stale: re-check
    /// the note statuses and re-prove only what is still pending.
    #[error("{} requested note(s) are already in the notes tree", .0.len())]
    Stale(Vec<String>),
    /// The proof could not be made.
    #[error("{0}")]
    Failed(String),
}

/// A submitted transaction, identified the way the submitter tracks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmittedCommit {
    /// Blokli's tracking id. `None` means the node reported the exact transaction as already
    /// known, so it is broadcast but Blokli returned no id to poll.
    pub id: Option<String>,
}

impl SubmittedCommit {
    fn tracked(id: String) -> Self {
        Self { id: Some(id) }
    }

    fn already_known() -> Self {
        Self { id: None }
    }

    fn label(&self) -> &str {
        self.id.as_deref().unwrap_or("already-known")
    }
}

/// How a submitted commitment is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitStatus {
    /// Broadcast, not mined yet. Includes Blokli's tracking timeout: the transaction may still
    /// land, so the watchdog keeps waiting and then bumps.
    Pending,
    /// Mined and succeeded.
    Confirmed,
    /// Mined and reverted, typically because the primary prover committed first.
    Reverted,
    /// Blokli refused the transaction before broadcast. Its nonce is still free, and a fee
    /// recorded for it must not pin a replacement.
    NotBroadcast,
    /// Never mined: Blokli failed to submit it. Its nonce is still free.
    Dropped,
}

/// Why [`CommitSubmitter::submit`] did not return a tracking id.
///
/// Implementations must return [`SubmitError::Rejected`] only when they know the transaction was
/// not broadcast: its nonce and fee floor are then free. Return [`SubmitError::Ambiguous`] with
/// the exact signed bytes when the request may have reached Blokli or the node; the watchdog
/// rebroadcasts those bytes while the nonce is unspent.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SubmitError {
    /// The transaction may or may not have been broadcast. The nonce must not advance.
    #[error("ambiguous submission: {error}")]
    Ambiguous {
        /// The submitter's description of the failure.
        error: String,
        /// The exact signed transaction bytes, for an identical rebroadcast.
        raw: Vec<u8>,
    },
    /// Nothing was broadcast.
    #[error("submission rejected: {0}")]
    Rejected(String),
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
        if expected_block_time == 0 {
            return Err("Blokli reports an expected block time of zero".to_owned());
        }
        Ok(CommitChainInfo {
            block_number,
            expected_block_time: Duration::from_secs(expected_block_time),
            max_fee_per_gas: info.max_fee_per_gas.as_deref().map(parse_wei).transpose()?,
            max_priority_fee_per_gas: info.max_priority_fee_per_gas.as_deref().map(parse_wei).transpose()?,
        })
    }

    async fn aggregator_state(&self) -> Result<CommitAggregatorState, String> {
        let state = self
            .0
            .query_curvy_aggregator_state()
            .await
            .map_err(|error| error.to_string())?;
        Ok(CommitAggregatorState {
            notes_root: super::indexer::hex_to_dec(&state.notes_tree_root.0)?,
            note_index: state
                .note_index
                .0
                .parse::<u64>()
                .map_err(|error| format!("Blokli's aggregator note index is not an integer: {error}"))?,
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
        let signer_key = Zeroizing::new(signer_key.trim().to_owned());
        let decoded = Zeroizing::new(
            const_hex::decode(strip_hex_prefix(signer_key.as_str())).map_err(|error| {
                CommitWatchdogError::InvalidConfig(format!("the watchdog signer key is not hex: {error}"))
            })?,
        );
        let signer = Zeroizing::new(<[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| {
            CommitWatchdogError::InvalidConfig(format!(
                "the watchdog signer key is {} bytes; an EVM private key is 32",
                decoded.len()
            ))
        })?);
        let sender = curvy_abi::address_of(signer_key.as_str())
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
        let key = Zeroizing::new(std::env::var(signer_key_env).map_err(|_| {
            CommitWatchdogError::InvalidConfig(format!(
                "environment variable {signer_key_env} must hold the watchdog's EVM private key"
            ))
        })?);
        Self::new(blokli, blokli_url, key.as_str())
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
    async fn prepare(&self, note_ids: &[String]) -> Result<PreparedCommit, PrepareError> {
        if note_ids.is_empty() {
            return Err(PrepareError::Failed(
                "a commitment needs at least one note id".to_owned(),
            ));
        }
        if note_ids.len() > MAX_NOTES_PER_PROOF {
            return Err(PrepareError::Failed(format!(
                "a commitment takes at most {MAX_NOTES_PER_PROOF} note ids, got {}",
                note_ids.len()
            )));
        }
        let fields = note_ids
            .iter()
            .map(|note_id| note_field(note_id))
            .collect::<Result<Vec<_>, _>>()
            .map_err(PrepareError::Failed)?;
        let note_count = fields.len();
        let (client, _) = self
            .client()
            .await
            .map_err(|error| PrepareError::Failed(error.to_string()))?;
        // Rebuilds the whole notes tree and reconciles it against the chain root; serial hashing
        // that must not hold a runtime worker.
        let leaves = sdk::off_runtime_workers(client.sync())
            .await
            .map_err(|error| PrepareError::Failed(format!("sync the Curvy notes tree: {error}")))?;
        // The primary prover may have committed one of these while we were syncing. Building the
        // commitment would fail on the duplicate leaf; report a stale batch so the caller can
        // drop it and re-prove the remainder.
        let committed = leaves.iter().cloned().collect::<HashSet<_>>();
        let stale = note_ids
            .iter()
            .zip(&fields)
            .filter(|(_, field)| committed.contains(field))
            .map(|(note_id, _)| note_id.clone())
            .collect::<Vec<_>>();
        if !stale.is_empty() {
            return Err(PrepareError::Stale(stale));
        }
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
        .map_err(|error| PrepareError::Failed(format!("join the pending-notes proof: {error}")))?
        .map_err(|error| PrepareError::Failed(error.to_string()))?;

        let proof = proof_from_snarkjs(&bound.proof_json)
            .map_err(|error| PrepareError::Failed(format!("decode the proof: {error}")))?;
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
        .map_err(|error| PrepareError::Failed(format!("encode commitPendingNotes: {error}")))?;
        Ok(PreparedCommit {
            calldata,
            gas_limit: COMMIT_GAS_BASE + COMMIT_GAS_PER_NOTE * note_count as u64,
            note_ids: note_ids.to_vec(),
            current_notes_root: fr_to_dec(&pending.current_notes_root),
            current_note_index: pending.current_note_index,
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
        let raw = signed.0;
        classify_submission(self.blokli.submit_and_track_transaction(&raw).await, raw)
    }

    async fn resubmit(&self, raw: &[u8]) -> Result<SubmittedCommit, SubmitError> {
        classify_resubmission(self.blokli.submit_and_track_transaction(raw).await, raw.to_vec())
    }

    async fn status(&self, tx: &SubmittedCommit) -> Result<CommitStatus, String> {
        let Some(id) = &tx.id else {
            // The node said it already knows the exact transaction. Blokli returned no tracking
            // id, so the nonce and note statuses are the only safe progress signals.
            return Ok(CommitStatus::Pending);
        };
        let transaction = self
            .blokli
            .query_transaction_status(id.clone())
            .await
            .map_err(|error| error.to_string())?;
        Ok(match transaction.status {
            TransactionStatus::Confirmed => CommitStatus::Confirmed,
            TransactionStatus::Reverted => CommitStatus::Reverted,
            TransactionStatus::ValidationFailed => CommitStatus::NotBroadcast,
            TransactionStatus::SubmissionFailed => CommitStatus::Dropped,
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

fn classify_submission(
    result: Result<String, BlokliClientError>,
    raw: Vec<u8>,
) -> Result<SubmittedCommit, SubmitError> {
    match result {
        Ok(id) => Ok(SubmittedCommit::tracked(id)),
        Err(error) if error.refusal_code() == Some(RefusalCode::AlreadyKnown) => Ok(SubmittedCommit::already_known()),
        Err(error) => Err(classify_submit_error(error, raw)),
    }
}

/// Classify a rebroadcast of exact bytes. A capacity or RPC refusal from Blokli does not mean the
/// node refused the transaction: the request may have reached the node, or Blokli may simply be
/// overloaded. Keep the bytes so the next tick can try again.
fn classify_resubmission(
    result: Result<String, BlokliClientError>,
    raw: Vec<u8>,
) -> Result<SubmittedCommit, SubmitError> {
    match result {
        Ok(id) => Ok(SubmittedCommit::tracked(id)),
        Err(error) if error.refusal_code() == Some(RefusalCode::AlreadyKnown) => Ok(SubmittedCommit::already_known()),
        Err(error)
            if matches!(
                error.refusal_code(),
                Some(RefusalCode::SubmissionCapacityExceeded | RefusalCode::RpcError)
            ) =>
        {
            Err(SubmitError::Ambiguous {
                error: error.to_string(),
                raw,
            })
        }
        Err(error) => Err(classify_submit_error(error, raw)),
    }
}

fn classify_submit_error(error: BlokliClientError, raw: Vec<u8>) -> SubmitError {
    match error.kind() {
        // The request may have reached Blokli, or the node, before the answer was lost. A
        // response we could not parse also leaves open whether the mutation was accepted.
        ErrorKind::Timeout
        | ErrorKind::Reqwest(_)
        | ErrorKind::Cynic(_)
        | ErrorKind::Subscription(_)
        | ErrorKind::NoData
        | ErrorKind::ParseError
        | ErrorKind::Serialization(_) => SubmitError::Ambiguous {
            error: error.to_string(),
            raw,
        },
        // Blokli answered: it refused the transaction.
        _ => SubmitError::Rejected(error.to_string()),
    }
}

/// Strip at most one `0x` or `0X` prefix, unlike `trim_start_matches`, which strips repeats.
fn strip_hex_prefix(value: &str) -> &str {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value)
}

fn decode_address(value: &str) -> Result<[u8; 20], String> {
    let decoded = const_hex::decode(strip_hex_prefix(value.trim()))
        .map_err(|error| format!("invalid address `{value}`: {error}"))?;
    <[u8; 20]>::try_from(decoded.as_slice())
        .map_err(|_| format!("invalid address `{value}`: expected 20 bytes, got {}", decoded.len()))
}

fn note_field(note_id: &str) -> Result<Fr, String> {
    let decoded = const_hex::decode(strip_hex_prefix(note_id.trim()))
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
    /// Fee of the transaction in `tx`; for an ambiguous attempt with no tracking id, the fee of
    /// the raw bytes waiting in `raw`.
    fees: Fees,
    /// The last broadcast transaction, if Blokli returned a tracking id.
    tx: Option<SubmittedCommit>,
    /// Exact signed bytes whose submission was ambiguous and that may still be in the mempool.
    /// The tuple keeps the fee those bytes carry.
    raw: Option<(Fees, Vec<u8>)>,
    /// When the current transaction's fees may be bumped. It survives status-query errors.
    deadline: tokio::time::Instant,
    /// The fee of the transaction this one replaced, if that earlier transaction may have reached
    /// the mempool. Restored if this one is refused before broadcast.
    prior_fees: Option<Fees>,
    /// Whether `raw` came from an ambiguous replacement; its higher fee must be kept while it may
    /// still be in the mempool.
    ambiguous_replacement: bool,
}

/// What a status sweep found.
#[derive(Clone, Debug, Default)]
struct StatusCheck {
    /// Still status 1: committable.
    pending: Vec<Candidate>,
    /// Status 2: already committed, by us or the primary prover.
    committed: usize,
    /// Status 0 or an unknown status: dropped, not counted as committed.
    dropped: usize,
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
            blokli = %endpoint_label(&self.config.blokli_url),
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

    /// One pass: advance an active commitment, then discover, drop included notes, and commit one
    /// batch per proof until nothing due remains or a batch needs a later tick.
    pub async fn tick(&mut self) -> Result<CommitOutcome, CommitWatchdogError> {
        let info = self.chain.chain_info().await.map_err(CommitWatchdogError::Chain)?;

        // A transaction left pending by an earlier tick is watched before discovery. Its status,
        // nonce and the individual note statuses are enough to finish it; a failing pending-note
        // page must not stop a live transaction from being polled, replayed or bumped.
        if self.active.is_some() {
            match self.advance(&info).await {
                Ok(BatchOutcome::Retry) => {}
                Ok(outcome) => return Ok(outcome.into_outcome()),
                Err(error) => return Err(error),
            }
        }

        // Discovery is only needed before selecting a new batch.
        self.discover(&info).await?;

        let mut committed_by_us = 0_usize;
        let mut committed_by_others = 0_usize;
        let mut retries = 0_usize;
        loop {
            // Re-read the head, block time and fees for every batch: a gas spike must be met by
            // the batch's own suggestion, not by the tick's first one.
            let info = self.chain.chain_info().await.map_err(CommitWatchdogError::Chain)?;
            let Some(batch) = self.next_batch(&info, &mut committed_by_others).await? else {
                break;
            };
            match self.commit_batch(batch, &info, &mut committed_by_others).await? {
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
            let (page, page_cursor) = self.pending_page(from_block, after.clone()).await?;
            // Adopt the page's cursor before the empty-page check so a reorg recovery that found
            // no notes also drops the orphaned block hash instead of retrying it forever.
            after = page_cursor;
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

    /// One pending-note page and the cursor to continue from, recovering once from a cursor whose
    /// block a reorg replaced.
    ///
    /// This mirrors [`super::lifecycle`]'s `recovering_anchor`: an anchored cursor is refused
    /// after its block is reorganised away, so the retry drops the anchor and rescans a margin of
    /// blocks before it, clamped to the discovery floor. The error cannot be told apart from an
    /// outage, so a second failure is returned.
    async fn pending_page(
        &self,
        from_block: u64,
        after: Option<CurvyEventCursor>,
    ) -> Result<(PendingNotesPage, Option<CurvyEventCursor>), CommitWatchdogError> {
        match self.index.pending_notes(from_block, after.clone(), PAGE_SIZE).await {
            Ok(page) => Ok((page, after)),
            Err(error) => {
                let Some(anchored) = after.as_ref().filter(|cursor| cursor.block_hash.is_some()) else {
                    return Err(CommitWatchdogError::Index(error));
                };
                tracing::warn!(
                    %error,
                    "the Curvy pending cursor was rejected; rescanning from before it without its anchor"
                );
                let rewound = super::state::unanchored_before(anchored)
                    .map_err(|error| CommitWatchdogError::Index(error.to_string()))?;
                let clamped = clamp_cursor(rewound, from_block)?;
                let page = self
                    .index
                    .pending_notes(from_block, clamped.clone(), PAGE_SIZE)
                    .await
                    .map_err(CommitWatchdogError::Index)?;
                Ok((page, clamped))
            }
        }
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

    /// Picks the next batch by checking due notes in chain-order chunks.
    ///
    /// A due note may already be included, or dropped by a reorg, while the primary prover was
    /// busy with the previous batch. Chunks stop as soon as enough pending notes fill one proof;
    /// notes in later chunks stay candidates for the next batch.
    async fn next_batch(
        &mut self,
        info: &CommitChainInfo,
        committed_by_others: &mut usize,
    ) -> Result<Option<Vec<Candidate>>, CommitWatchdogError> {
        let due = self.due(info);
        let mut batch = Vec::with_capacity(MAX_NOTES_PER_PROOF);
        for chunk in due.chunks(STATUS_CHECK_CHUNK) {
            let check = self.check_statuses(chunk).await?;
            *committed_by_others += check.committed;
            batch.extend(check.pending);
            if batch.len() >= MAX_NOTES_PER_PROOF {
                batch.truncate(MAX_NOTES_PER_PROOF);
                return Ok(Some(batch));
            }
        }
        if batch.is_empty() { Ok(None) } else { Ok(Some(batch)) }
    }

    /// Asks the index about `candidates`, bounded in concurrency, and separates them into still
    /// pending, already committed, and dropped (unknown) notes.
    async fn check_statuses(&mut self, candidates: &[Candidate]) -> Result<StatusCheck, CommitWatchdogError> {
        if candidates.is_empty() {
            return Ok(StatusCheck::default());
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
            .map_err(CommitWatchdogError::Index)?
            .into_iter()
            .collect::<HashMap<_, _>>();
        let mut check = StatusCheck::default();
        for candidate in candidates {
            let status = statuses.get(&candidate.note_id).ok_or_else(|| {
                CommitWatchdogError::Index(format!("the index returned no status for note {}", candidate.note_id))
            })?;
            match *status {
                1 => check.pending.push(candidate.clone()),
                2 => {
                    self.candidates.remove(&candidate.note_id);
                    check.committed += 1;
                }
                other => {
                    self.candidates.remove(&candidate.note_id);
                    check.dropped += 1;
                    tracing::warn!(
                        note = %candidate.note_id,
                        status = other,
                        "dropping a Curvy note that is neither pending nor included"
                    );
                }
            }
        }
        if check.committed > 0 || check.dropped > 0 {
            tracing::debug!(
                committed = check.committed,
                dropped = check.dropped,
                pending = check.pending.len(),
                "checked Curvy note statuses"
            );
        }
        Ok(check)
    }

    /// Proves, re-checks, signs and submits one batch, then watches it to a conclusion.
    async fn commit_batch(
        &mut self,
        batch: Vec<Candidate>,
        info: &CommitChainInfo,
        committed_by_others: &mut usize,
    ) -> Result<BatchOutcome, CommitWatchdogError> {
        // Fees are known before proving, so a cap that the chain's suggestion already exceeds
        // costs no proof. A same-nonce replacement also outbids the last transaction we signed.
        let fees = Fees::from_chain(info)?;
        let nonce = self.next_nonce().await?;
        let Some(fees) = self.replacement_fees(nonce, fees) else {
            tracing::warn!(
                max_fee_per_gas = fees.max_fee_per_gas,
                cap = self.config.fee_cap,
                "the Curvy commit fee cap was hit; not sending"
            );
            return Ok(BatchOutcome::FeeCapReached {
                max_fee_per_gas: fees.max_fee_per_gas,
                cap: self.config.fee_cap,
            });
        };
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
        let prior_fees = self
            .last_signed
            .filter(|(last_nonce, _)| nonce <= *last_nonce)
            .map(|(_, fees)| fees);

        let mut pending = batch;
        let mut prepared = None;
        for _ in 0..MAX_PREPARE_ROUNDS {
            let note_ids = pending
                .iter()
                .map(|candidate| candidate.note_id.clone())
                .collect::<Vec<_>>();
            let candidate = match self.prover.prepare(&note_ids).await {
                Ok(candidate) => candidate,
                Err(PrepareError::Stale(stale)) => {
                    // Drop the notes the prover found in the committed tree, and re-check the rest:
                    // the primary prover may have committed more than the proof noticed.
                    let stale = stale
                        .into_iter()
                        .filter(|note_id| pending.iter().any(|candidate| candidate.note_id == *note_id))
                        .collect::<HashSet<_>>();
                    let committed = stale.len();
                    if committed > 0 {
                        *committed_by_others += committed;
                        for note_id in &stale {
                            self.candidates.remove(note_id);
                        }
                        pending.retain(|candidate| !stale.contains(&candidate.note_id));
                    }
                    let check = self.check_statuses(&pending).await?;
                    if check.pending.is_empty() {
                        return Ok(BatchOutcome::CommittedByOthers(check.committed));
                    }
                    *committed_by_others += check.committed;
                    tracing::info!(
                        committed,
                        remaining = check.pending.len(),
                        "the Curvy batch is already in the notes tree; re-proving the notes still pending"
                    );
                    pending = check.pending;
                    continue;
                }
                Err(PrepareError::Failed(error)) => return Err(CommitWatchdogError::Prover(error)),
            };
            // Proving takes seconds; the primary prover may have committed some of these, or a
            // disjoint batch that moved the root, while the proof was being made.
            let check = self.check_statuses(&pending).await?;
            if check.pending.is_empty() {
                return Ok(BatchOutcome::CommittedByOthers(check.committed));
            }
            let live = self
                .chain
                .aggregator_state()
                .await
                .map_err(CommitWatchdogError::Chain)?;
            if live.notes_root != candidate.current_notes_root || live.note_index != candidate.current_note_index {
                tracing::info!(
                    prepared_root = %candidate.current_notes_root,
                    live_root = %live.notes_root,
                    prepared_index = candidate.current_note_index,
                    live_index = live.note_index,
                    "the Curvy notes tree moved while proving; re-proving against the live root"
                );
                *committed_by_others += check.committed;
                pending = check.pending;
                continue;
            }
            if check.pending.len() == pending.len() {
                prepared = Some((candidate, pending));
                break;
            }
            tracing::info!(
                dropped = pending.len() - check.pending.len(),
                remaining = check.pending.len(),
                "the primary Curvy prover committed notes while the watchdog proved; re-proving the remainder"
            );
            *committed_by_others += check.committed;
            pending = check.pending;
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
                    tx = %tx.label(),
                    "submitted a Curvy pending-notes commitment"
                );
                // The active commitment is authoritative from this point on. `advance` mutates it
                // in place and clears it only when the batch reaches a terminal state.
                self.active = Some(ActiveCommit {
                    prepared,
                    candidates: pending,
                    nonce,
                    fees,
                    tx: Some(tx),
                    raw: None,
                    deadline: tokio::time::Instant::now() + self.bump_wait(info),
                    prior_fees,
                    ambiguous_replacement: false,
                });
                self.advance(info).await
            }
            Err(SubmitError::Ambiguous { error, raw }) => {
                // The transaction may be in the mempool. Keep its exact bytes and fee floor before
                // reading the chain count: a transient count failure must not lose either.
                self.last_signed = Some((nonce, fees));
                self.active = Some(ActiveCommit {
                    prepared,
                    candidates: pending.clone(),
                    nonce,
                    fees,
                    tx: None,
                    raw: Some((fees, raw)),
                    deadline: tokio::time::Instant::now() + self.bump_wait(info),
                    prior_fees,
                    ambiguous_replacement: true,
                });
                let count = self
                    .chain
                    .transaction_count(self.sender)
                    .await
                    .map_err(CommitWatchdogError::Chain)?;
                self.nonce = Some(count);
                if count > nonce {
                    let (count, check) = self.settle(&pending).await?;
                    tracing::info!(
                        notes = check.committed,
                        remaining = check.pending.len(),
                        nonce,
                        transaction_count = count,
                        "the ambiguous Curvy commitment's nonce was spent"
                    );
                    return Ok(settled_outcome(check, false));
                }
                let check = self.check_statuses(&pending).await?;
                if check.pending.is_empty() {
                    self.active = None;
                    return Ok(settled_outcome(check, false));
                }
                tracing::warn!(
                    %error,
                    notes = check.pending.len(),
                    nonce,
                    transaction_count = count,
                    "a Curvy commitment submission was ambiguous; the nonce was not advanced"
                );
                Ok(BatchOutcome::Ambiguous {
                    notes: check.pending.len(),
                    error,
                })
            }
            Err(SubmitError::Rejected(error)) => Err(CommitWatchdogError::Submitter(error)),
        }
    }

    /// Watches the active commitment, bumping its fees when it is not mined in time.
    async fn advance(&mut self, info: &CommitChainInfo) -> Result<BatchOutcome, CommitWatchdogError> {
        let poll = status_poll(self.bump_wait(info));
        while self.active.is_some() {
            // Resolve ambiguous bytes before polling a tracking id. Rebroadcasting identical bytes
            // keeps their hash, nonce and fee, so no replacement rule applies.
            let (nonce, candidates, raw, prepared_root, prepared_index) = {
                let Some(active) = self.active.as_ref() else {
                    return Ok(BatchOutcome::Retry);
                };
                (
                    active.nonce,
                    active.candidates.clone(),
                    active.raw.clone(),
                    active.prepared.current_notes_root.clone(),
                    active.prepared.current_note_index,
                )
            };
            if let Some((raw_fees, raw)) = raw {
                let count = self
                    .chain
                    .transaction_count(self.sender)
                    .await
                    .map_err(CommitWatchdogError::Chain)?;
                if count > nonce {
                    let (count, check) = self.settle(&candidates).await?;
                    tracing::info!(
                        notes = check.committed,
                        remaining = check.pending.len(),
                        nonce,
                        transaction_count = count,
                        "the ambiguous Curvy commitment's nonce was spent"
                    );
                    return Ok(settled_outcome(check, false));
                }

                // The ambiguous bytes may have been signed seconds ago. Before replaying them,
                // make sure the proof still matches the notes and the tree. A primary commit can
                // make it revert, and the replay would only waste gas.
                let check = self.check_statuses(&candidates).await?;
                let live = self
                    .chain
                    .aggregator_state()
                    .await
                    .map_err(CommitWatchdogError::Chain)?;
                if check.pending.len() < candidates.len()
                    || live.notes_root != prepared_root
                    || live.note_index != prepared_index
                {
                    // Keep `last_signed`: the earlier ambiguous send may still be in the mempool.
                    let (count, check) = self.settle_checked(check).await?;
                    tracing::info!(
                        notes = check.committed,
                        remaining = check.pending.len(),
                        transaction_count = count,
                        "the Curvy proof is stale before its ambiguous bytes are replayed; re-proving"
                    );
                    return Ok(settled_outcome(check, false));
                }

                match self.submitter.resubmit(&raw).await {
                    Ok(tx) => {
                        let wait = self.bump_wait(info);
                        if let Some(active) = self.active.as_mut() {
                            // The replay promoted an ambiguous replacement to the live
                            // transaction. Its predecessor may still be in the mempool, so keep
                            // its fee as the floor for a later NotBroadcast. A first-send replay
                            // has no live transaction and must preserve the existing prior fee.
                            if active.tx.is_some() && raw_fees != active.fees {
                                active.prior_fees = Some(active.fees);
                            }
                            active.tx = Some(tx);
                            active.fees = raw_fees;
                            active.raw = None;
                            active.ambiguous_replacement = false;
                            active.deadline = tokio::time::Instant::now() + wait;
                        }
                        tracing::info!(nonce, "rebroadcast an ambiguous Curvy commitment");
                    }
                    Err(SubmitError::Ambiguous { error, .. }) => {
                        let notes = candidates.len();
                        tracing::warn!(
                            %error,
                            notes,
                            nonce,
                            "rebroadcasting an ambiguous Curvy commitment was ambiguous again"
                        );
                        return Ok(BatchOutcome::Ambiguous { notes, error });
                    }
                    Err(SubmitError::Rejected(error)) => {
                        // The exact bytes were refused, so they are not in the mempool. Release
                        // their fee floor. Keep watching an older transaction at this nonce, if
                        // there is one; otherwise settle below.
                        let restore = self.active.as_ref().and_then(|active| {
                            if active.tx.is_some() {
                                Some((nonce, active.fees))
                            } else {
                                active.prior_fees.map(|fees| (nonce, fees))
                            }
                        });
                        if let Some(active) = self.active.as_mut() {
                            active.raw = None;
                            active.ambiguous_replacement = false;
                        }
                        self.last_signed = restore;
                        tracing::warn!(%error, nonce, "rebroadcasting a Curvy commitment was rejected");
                    }
                }
            }

            loop {
                let Some(active) = self.active.as_ref() else {
                    return Ok(BatchOutcome::Retry);
                };
                let Some(tx) = active.tx.clone() else {
                    let (count, check) = self.settle(&candidates).await?;
                    tracing::info!(
                        notes = check.committed,
                        remaining = check.pending.len(),
                        nonce,
                        transaction_count = count,
                        "the ambiguous Curvy commitment was refused before broadcast; re-proving"
                    );
                    return Ok(settled_outcome(check, false));
                };
                let nonce = active.nonce;
                let candidates = active.candidates.clone();
                let prepared_root = active.prepared.current_notes_root.clone();
                let prepared_index = active.prepared.current_note_index;
                let prior_fees = active.prior_fees;
                let ambiguous_replacement = active.ambiguous_replacement;
                let deadline = active.deadline;

                let status = self
                    .submitter
                    .status(&tx)
                    .await
                    .map_err(CommitWatchdogError::Submitter)?;
                match status {
                    CommitStatus::Confirmed => {
                        let outcome = self.settle_confirmed(nonce, &candidates);
                        tracing::info!(
                            notes = candidates.len(),
                            nonce,
                            tx = %tx.label(),
                            "committed pending Curvy notes"
                        );
                        return Ok(outcome);
                    }
                    CommitStatus::Reverted | CommitStatus::Dropped | CommitStatus::NotBroadcast => {
                        // A revert means the bound root or index was stale. A refused replacement
                        // may still have an earlier transaction in the mempool, so restore the
                        // previous fee floor. A dropped transaction never lowers it, and an
                        // ambiguous replacement keeps its higher floor because it may be live.
                        if matches!(status, CommitStatus::NotBroadcast) && !ambiguous_replacement {
                            self.last_signed = prior_fees.map(|fees| (nonce, fees));
                        }
                        let (count, check) = self.settle(&candidates).await?;
                        tracing::info!(
                            status = ?status,
                            notes = check.committed,
                            remaining = check.pending.len(),
                            transaction_count = count,
                            "our Curvy commitment did not land; re-checking the notes"
                        );
                        return Ok(settled_outcome(check, false));
                    }
                    CommitStatus::Pending => {}
                }

                // While Pending, a spent nonce means a replacement mined or Blokli's tracker timed
                // out. Do not keep bumping a nonce the chain already consumed. Only a confirmed
                // receipt proves our transaction committed the notes.
                let count = self
                    .chain
                    .transaction_count(self.sender)
                    .await
                    .map_err(CommitWatchdogError::Chain)?;
                if count > nonce {
                    let confirmed = self.transaction_confirmed(&tx).await?;
                    if confirmed {
                        let outcome = self.settle_confirmed(nonce, &candidates);
                        tracing::info!(
                            notes = candidates.len(),
                            nonce,
                            transaction_count = count,
                            tx = %tx.label(),
                            "our Curvy commitment consumed its nonce and confirmed"
                        );
                        return Ok(outcome);
                    }
                    let (count, check) = self.settle(&candidates).await?;
                    tracing::info!(
                        notes = check.committed,
                        remaining = check.pending.len(),
                        nonce,
                        transaction_count = count,
                        confirmed,
                        "our Curvy commitment consumed its nonce"
                    );
                    return Ok(settled_outcome(check, false));
                }

                // A disjoint commit moves the root and index while our own notes stay pending. Our
                // transaction can only revert, so re-prove instead of bumping it.
                let live = self
                    .chain
                    .aggregator_state()
                    .await
                    .map_err(CommitWatchdogError::Chain)?;
                if live.notes_root != prepared_root || live.note_index != prepared_index {
                    let (count, check) = self.settle(&candidates).await?;
                    tracing::info!(
                        notes = check.committed,
                        remaining = check.pending.len(),
                        transaction_count = count,
                        "the Curvy notes tree moved while our commitment was pending; re-proving"
                    );
                    return Ok(settled_outcome(check, false));
                }

                // The primary prover can commit our notes while our transaction sits in the mempool.
                let check = self.check_statuses(&candidates).await?;
                if check.pending.is_empty() {
                    let (count, check) = self.settle_checked(check).await?;
                    tracing::info!(
                        notes = check.committed,
                        transaction_count = count,
                        tx = %tx.label(),
                        "the primary Curvy prover committed our notes while our transaction was pending"
                    );
                    return Ok(settled_outcome(check, false));
                }
                if check.pending.len() < candidates.len() {
                    let (count, check) = self.settle_checked(check).await?;
                    tracing::info!(
                        committed = candidates.len() - check.pending.len(),
                        remaining = check.pending.len(),
                        transaction_count = count,
                        "the Curvy notes tree moved while our commitment was pending; re-proving the remainder"
                    );
                    return Ok(settled_outcome(check, false));
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(poll).await;
            }

            // Before each bump, re-read the chain's suggestion and count, and check the tree and note
            // statuses again. A gas spike is matched in one step, not 12.5% at a time.
            let fresh = self.chain.chain_info().await.map_err(CommitWatchdogError::Chain)?;
            let chain_fees = Fees::from_chain(&fresh)?;
            let Some(active) = self.active.as_ref() else {
                return Ok(BatchOutcome::Retry);
            };
            let nonce = active.nonce;
            let candidates = active.candidates.clone();
            let prepared_root = active.prepared.current_notes_root.clone();
            let prepared_index = active.prepared.current_note_index;
            let active_fees = active.fees;

            let count = self
                .chain
                .transaction_count(self.sender)
                .await
                .map_err(CommitWatchdogError::Chain)?;
            if count > nonce {
                let confirmed = match active.tx.as_ref() {
                    Some(tx) => self.transaction_confirmed(tx).await?,
                    None => false,
                };
                if confirmed {
                    let outcome = self.settle_confirmed(nonce, &candidates);
                    tracing::info!(
                        notes = candidates.len(),
                        nonce,
                        transaction_count = count,
                        "our Curvy commitment consumed its nonce and confirmed before the bump"
                    );
                    return Ok(outcome);
                }
                let (count, check) = self.settle(&candidates).await?;
                tracing::info!(
                    notes = check.committed,
                    remaining = check.pending.len(),
                    nonce,
                    transaction_count = count,
                    confirmed,
                    "our Curvy commitment consumed its nonce before the bump"
                );
                return Ok(settled_outcome(check, false));
            }
            // Check the notes first, then read the tree, matching the initial submission's order.
            // A disjoint commit during the status sweep must not leave a stale replacement.
            let check = self.check_statuses(&candidates).await?;
            if check.pending.is_empty() {
                let (count, check) = self.settle_checked(check).await?;
                tracing::info!(
                    notes = check.committed,
                    transaction_count = count,
                    "the primary Curvy prover committed our notes before the watchdog bumped"
                );
                return Ok(settled_outcome(check, false));
            }
            if check.pending.len() < candidates.len() {
                let (count, check) = self.settle_checked(check).await?;
                tracing::info!(
                    committed = candidates.len() - check.pending.len(),
                    remaining = check.pending.len(),
                    transaction_count = count,
                    "the Curvy notes tree moved before the bump; re-proving the remainder"
                );
                return Ok(settled_outcome(check, false));
            }
            let live = self
                .chain
                .aggregator_state()
                .await
                .map_err(CommitWatchdogError::Chain)?;
            if live.notes_root != prepared_root || live.note_index != prepared_index {
                let (count, check) = self.settle(&candidates).await?;
                tracing::info!(
                    notes = check.committed,
                    remaining = check.pending.len(),
                    transaction_count = count,
                    "the Curvy notes tree moved before the bump; not bumping a stale transaction"
                );
                return Ok(settled_outcome(check, false));
            }

            let Some(bumped) = self.bumped_fees(nonce, chain_fees, active_fees) else {
                tracing::warn!(
                    max_fee_per_gas = active_fees.max_fee_per_gas,
                    cap = self.config.fee_cap,
                    "the Curvy commit fee cap was hit; not bumping"
                );
                return Ok(BatchOutcome::FeeCapReached {
                    max_fee_per_gas: active_fees.max_fee_per_gas,
                    cap: self.config.fee_cap,
                });
            };
            let Some(active) = self.active.as_ref() else {
                return Ok(BatchOutcome::Retry);
            };
            match self.submitter.submit(&active.prepared, nonce, bumped).await {
                Ok(tx) => {
                    self.last_signed = Some((nonce, bumped));
                    let tx_label = tx.label().to_owned();
                    let wait = self.bump_wait(&fresh);
                    if let Some(active) = self.active.as_mut() {
                        active.tx = Some(tx);
                        active.fees = bumped;
                        active.raw = None;
                        active.prior_fees = Some(active_fees);
                        active.ambiguous_replacement = false;
                        active.deadline = tokio::time::Instant::now() + wait;
                    }
                    tracing::info!(
                        notes = candidates.len(),
                        nonce,
                        max_fee_per_gas = bumped.max_fee_per_gas,
                        max_priority_fee_per_gas = bumped.max_priority_fee_per_gas,
                        tx = %tx_label,
                        "bumped a pending Curvy commitment's fees"
                    );
                }
                Err(SubmitError::Ambiguous { error, raw }) => {
                    // The replacement may be in the mempool. Keep its exact bytes and fee floor
                    // before reading the chain count; do not reset the bump deadline.
                    self.last_signed = Some((nonce, bumped));
                    if let Some(active) = self.active.as_mut() {
                        active.raw = Some((bumped, raw));
                        active.ambiguous_replacement = true;
                    }
                    let count = self
                        .chain
                        .transaction_count(self.sender)
                        .await
                        .map_err(CommitWatchdogError::Chain)?;
                    self.nonce = Some(count);
                    let notes = candidates.len();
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
                    return Err(CommitWatchdogError::Submitter(error));
                }
            }
            // The loop continues after a successful bump.
            tracing::trace!("watching the bumped Curvy commitment");
        }
        Ok(BatchOutcome::Retry)
    }

    /// Whether a transaction has a confirmed receipt, rather than merely a spent nonce.
    async fn transaction_confirmed(&self, tx: &SubmittedCommit) -> Result<bool, CommitWatchdogError> {
        Ok(matches!(
            self.submitter
                .status(tx)
                .await
                .map_err(CommitWatchdogError::Submitter)?,
            CommitStatus::Confirmed
        ))
    }

    /// Clears a confirmed batch. A receipt proves the notes are committed even when the note index
    /// still lags at PENDING, so this must not wait for the status sweep.
    fn settle_confirmed(&mut self, nonce: u64, candidates: &[Candidate]) -> BatchOutcome {
        self.nonce = Some(nonce + 1);
        self.remove_candidates(candidates);
        self.active = None;
        BatchOutcome::CommittedByUs(candidates.len())
    }

    /// Re-checks the notes and clears the active commitment, keeping it on a query failure.
    async fn settle(&mut self, candidates: &[Candidate]) -> Result<(u64, StatusCheck), CommitWatchdogError> {
        let check = self.check_statuses(candidates).await?;
        self.settle_checked(check).await
    }

    /// Clears the active commitment and adopts the chain's count after a successful status check.
    async fn settle_checked(&mut self, check: StatusCheck) -> Result<(u64, StatusCheck), CommitWatchdogError> {
        let count = self
            .chain
            .transaction_count(self.sender)
            .await
            .map_err(CommitWatchdogError::Chain)?;
        self.active = None;
        self.nonce = Some(count);
        Ok((count, check))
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
    fn replacement_fees(&self, nonce: u64, fees: Fees) -> Option<Fees> {
        match self.last_signed {
            Some((last_nonce, last_fees)) if nonce <= last_nonce => self.capped_replacement(last_fees, fees),
            _ => Some(fees),
        }
    }

    /// The fee pair for a bump: at least 12.5% over the active transaction and at least the
    /// chain's current suggestion, so a spike is matched in one step. The chain's suggestion is
    /// capped first, otherwise a spike above the cap would skip a bump to the cap entirely. When
    /// the normal raise would cross the cap but the cap itself clears the 10% replacement rule,
    /// the replacement is clamped to the cap. `None` means no valid replacement fits the cap.
    fn bumped_fees(&self, nonce: u64, chain_fees: Fees, active_fees: Fees) -> Option<Fees> {
        let floor = match self.last_signed {
            Some((last_nonce, last_fees)) if nonce <= last_nonce => max_fees(active_fees, last_fees),
            _ => active_fees,
        };
        self.capped_replacement(floor, chain_fees)
    }

    fn capped_chain_fees(&self, fees: Fees) -> Fees {
        let max_fee_per_gas = fees.max_fee_per_gas.min(self.config.fee_cap);
        Fees {
            max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas.min(max_fee_per_gas),
        }
    }

    /// Builds a replacement over `last` that never exceeds the cap. The normal 12.5% raise is
    /// preferred; if it crosses the cap, the cap is used when it is at least 10% above `last`.
    fn capped_replacement(&self, last: Fees, chain_fees: Fees) -> Option<Fees> {
        let chain_fees = self.capped_chain_fees(chain_fees);
        let bumped = bump_fees(last)?;
        if bumped.max_fee_per_gas <= self.config.fee_cap {
            return Some(max_fees(chain_fees, bumped));
        }
        // The normal raise would exceed the cap. A 10% raise is the node's replacement minimum;
        // use the cap itself when it meets that minimum for both fees.
        let minimum_max = last.max_fee_per_gas.checked_add(last.max_fee_per_gas.div_ceil(10))?;
        let minimum_priority = last
            .max_priority_fee_per_gas
            .checked_add(last.max_priority_fee_per_gas.div_ceil(10).max(1))?;
        if self.config.fee_cap < minimum_max || self.config.fee_cap < minimum_priority {
            return None;
        }
        Some(max_fees(
            chain_fees,
            Fees {
                max_fee_per_gas: self.config.fee_cap,
                max_priority_fee_per_gas: minimum_priority,
            },
        ))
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
            Self::CommittedByOthers(0) => CommitOutcome::NothingDue,
            Self::CommittedByOthers(notes) => CommitOutcome::CommittedByOthers { notes },
            Self::FeeCapReached { max_fee_per_gas, cap } => CommitOutcome::FeeCapReached { max_fee_per_gas, cap },
            Self::Ambiguous { notes, error } => CommitOutcome::AmbiguousSubmission { notes, error },
            Self::Retry => CommitOutcome::NothingDue,
        }
    }
}

/// The outcome of a batch whose statuses have been settled. `ours` reports whether our own
/// transaction spent the nonce; a note committed by someone else is still success.
fn settled_outcome(check: StatusCheck, ours: bool) -> BatchOutcome {
    if !check.pending.is_empty() {
        return BatchOutcome::Retry;
    }
    if ours && check.committed > 0 {
        BatchOutcome::CommittedByUs(check.committed)
    } else {
        BatchOutcome::CommittedByOthers(check.committed)
    }
}

fn status_poll(wait: Duration) -> Duration {
    (wait / 4).max(MIN_STATUS_POLL).min(MAX_STATUS_POLL)
}

/// Raise both EIP-1559 fees by at least 12.5%, rounding the raise up. `None` means the raise
/// overflowed a `u128`, which is treated as the fee cap.
fn bump_fees(fees: Fees) -> Option<Fees> {
    let max_fee_per_gas = bump(fees.max_fee_per_gas)?;
    let max_priority_fee_per_gas = bump(fees.max_priority_fee_per_gas)?;
    Some(Fees {
        max_fee_per_gas,
        max_priority_fee_per_gas: max_priority_fee_per_gas.min(max_fee_per_gas),
    })
}

fn bump(value: u128) -> Option<u128> {
    value.checked_add(value.div_ceil(8).max(1))
}

fn max_fees(left: Fees, right: Fees) -> Fees {
    let max_fee_per_gas = left.max_fee_per_gas.max(right.max_fee_per_gas);
    Fees {
        max_fee_per_gas,
        max_priority_fee_per_gas: left
            .max_priority_fee_per_gas
            .max(right.max_priority_fee_per_gas)
            .min(max_fee_per_gas),
    }
}

/// Clamp a rewound cursor to the discovery floor. The cursor is exclusive, so a cursor before the
/// floor is dropped and the retry starts at the floor instead of inventing an earlier block.
fn clamp_cursor(
    cursor: Option<CurvyEventCursor>,
    from_block: u64,
) -> Result<Option<CurvyEventCursor>, CommitWatchdogError> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    let block = cursor
        .block
        .0
        .parse::<u64>()
        .map_err(|error| CommitWatchdogError::Index(format!("invalid cursor block: {error}")))?;
    if block < from_block { Ok(None) } else { Ok(Some(cursor)) }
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
        collections::{HashMap, VecDeque},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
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
        notes: Arc<Mutex<Vec<CurvyPendingNote>>>,
        statuses: Arc<Mutex<HashMap<String, u8>>>,
        queries: Arc<Mutex<Vec<String>>>,
        fail_pending_once: Arc<AtomicBool>,
        fail_anchored_once: Arc<AtomicBool>,
    }

    impl FakeIndex {
        fn new(notes: Vec<CurvyPendingNote>) -> Self {
            let statuses = notes
                .iter()
                .map(|note| (note_id(note), 1_u8))
                .collect::<HashMap<_, _>>();
            Self {
                notes: Arc::new(Mutex::new(notes)),
                statuses: Arc::new(Mutex::new(statuses)),
                queries: Arc::new(Mutex::new(Vec::new())),
                fail_pending_once: Arc::new(AtomicBool::new(false)),
                fail_anchored_once: Arc::new(AtomicBool::new(false)),
            }
        }

        fn push(&self, note: CurvyPendingNote) {
            self.statuses.lock().expect("statuses").insert(note_id(&note), 1);
            self.notes.lock().expect("notes").push(note);
        }

        fn fail_pending_once(&self) {
            self.fail_pending_once.store(true, Ordering::SeqCst);
        }

        fn fail_anchored_once(&self) {
            self.fail_anchored_once.store(true, Ordering::SeqCst);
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
            if self.fail_pending_once.swap(false, Ordering::SeqCst) {
                return Err("the pending-notes page is unavailable".to_owned());
            }
            if after.as_ref().is_some_and(|cursor| cursor.block_hash.is_some())
                && self.fail_anchored_once.swap(false, Ordering::SeqCst)
            {
                return Err("the anchored cursor's block was reorganised away".to_owned());
            }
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
                .lock()
                .expect("notes")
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
        fees: Arc<Mutex<Fees>>,
        state: Arc<Mutex<CommitAggregatorState>>,
        nonce: Arc<AtomicU64>,
    }

    impl FakeChain {
        fn new(
            head: u64,
            block_time: Duration,
            fees: Arc<Mutex<Fees>>,
            state: Arc<Mutex<CommitAggregatorState>>,
            nonce: Arc<AtomicU64>,
        ) -> Self {
            Self {
                head,
                block_time,
                fees,
                state,
                nonce,
            }
        }
    }

    #[async_trait]
    impl CommitChain for FakeChain {
        async fn chain_info(&self) -> Result<CommitChainInfo, String> {
            let fees = *self.fees.lock().expect("fees");
            Ok(CommitChainInfo {
                block_number: self.head,
                expected_block_time: self.block_time,
                max_fee_per_gas: Some(fees.max_fee_per_gas),
                max_priority_fee_per_gas: Some(fees.max_priority_fee_per_gas),
            })
        }

        async fn aggregator_state(&self) -> Result<CommitAggregatorState, String> {
            Ok(self.state.lock().expect("state").clone())
        }

        async fn transaction_count(&self, _sender: Address) -> Result<u64, String> {
            Ok(self.nonce.load(Ordering::SeqCst))
        }
    }

    struct FakeProver {
        batches: Arc<Mutex<Vec<Vec<String>>>>,
        state: Arc<Mutex<CommitAggregatorState>>,
        stale_once: Arc<AtomicBool>,
        on_prepare: Option<Arc<dyn Fn() + Send + Sync>>,
    }

    impl FakeProver {
        fn new(state: Arc<Mutex<CommitAggregatorState>>) -> Self {
            Self {
                batches: Arc::new(Mutex::new(Vec::new())),
                state,
                stale_once: Arc::new(AtomicBool::new(false)),
                on_prepare: None,
            }
        }

        fn with_prepare_hook(state: Arc<Mutex<CommitAggregatorState>>, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
            Self {
                batches: Arc::new(Mutex::new(Vec::new())),
                state,
                stale_once: Arc::new(AtomicBool::new(false)),
                on_prepare: Some(hook),
            }
        }

        fn with_stale_once(self) -> Self {
            self.stale_once.store(true, Ordering::SeqCst);
            self
        }

        fn batches(&self) -> Vec<Vec<String>> {
            self.batches.lock().expect("batches").clone()
        }
    }

    #[async_trait]
    impl CommitProver for FakeProver {
        async fn prepare(&self, note_ids: &[String]) -> Result<PreparedCommit, PrepareError> {
            let state = self.state.lock().expect("state").clone();
            self.batches.lock().expect("batches").push(note_ids.to_vec());
            if self.stale_once.swap(false, Ordering::SeqCst) {
                let stale = note_ids.iter().take(1).cloned().collect::<Vec<_>>();
                return Err(PrepareError::Stale(stale));
            }
            if let Some(hook) = &self.on_prepare {
                hook();
            }
            Ok(PreparedCommit {
                calldata: note_ids.join(",").into_bytes(),
                gas_limit: COMMIT_GAS_BASE + COMMIT_GAS_PER_NOTE * note_ids.len() as u64,
                note_ids: note_ids.to_vec(),
                current_notes_root: state.notes_root,
                current_note_index: state.note_index,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum FakeResubmit {
        Success(CommitStatus),
        Ambiguous,
        Rejected,
    }

    #[derive(Clone, Copy)]
    enum StatusScript {
        /// Every transaction confirms immediately.
        Confirm,
        /// No transaction ever mines, so the watchdog keeps bumping until the cap.
        Pending,
        /// The first transaction reverts, later ones confirm.
        FirstReverts,
        /// The first transaction stays pending, later ones confirm.
        FirstPendingThenConfirm,
        /// The first transaction is refused before broadcast, later ones confirm.
        FirstNotBroadcastThenConfirm,
        /// The first transaction stays pending, the bump is refused, later ones confirm.
        FirstPendingSecondNotBroadcastThenConfirm,
        /// The first transaction stays pending, the bump is dropped, later ones confirm.
        FirstPendingSecondDroppedThenConfirm,
        /// The first status poll is pending; the next poll for the same transaction confirms.
        FirstPollPendingThenConfirmed,
    }

    #[derive(Clone, Debug)]
    struct Submission {
        nonce: u64,
        fees: Fees,
        note_ids: Vec<String>,
        ambiguous: bool,
        raw: Option<Vec<u8>>,
    }

    struct FakeSubmitter {
        sender: Address,
        calls: Arc<Mutex<Vec<Submission>>>,
        nonce: Arc<AtomicU64>,
        script: Arc<Mutex<StatusScript>>,
        ambiguous_remaining: Arc<AtomicUsize>,
        /// Make a submission ambiguous once this many submissions have been recorded.
        ambiguous_after: Arc<AtomicUsize>,
        rejected_remaining: Arc<AtomicUsize>,
        /// Reject a submission once this many submissions have been recorded.
        rejected_after: Arc<AtomicUsize>,
        resubmits: Arc<Mutex<Vec<Vec<u8>>>>,
        resubmit_script: Arc<Mutex<VecDeque<FakeResubmit>>>,
        resubmit_status: Arc<Mutex<CommitStatus>>,
        on_resubmit: Option<Arc<dyn Fn() + Send + Sync>>,
        /// Fail the first status query for this tracking id.
        fail_status_for: Arc<Mutex<Option<String>>>,
        polls: Arc<Mutex<HashMap<String, usize>>>,
        on_first_status: Option<Arc<dyn Fn() + Send + Sync>>,
        on_first_pending: Option<Arc<dyn Fn() + Send + Sync>>,
        on_revert: Option<Arc<dyn Fn() + Send + Sync>>,
    }

    impl FakeSubmitter {
        fn new(sender: Address, nonce: Arc<AtomicU64>, script: StatusScript) -> Self {
            Self {
                sender,
                calls: Arc::new(Mutex::new(Vec::new())),
                nonce,
                script: Arc::new(Mutex::new(script)),
                ambiguous_remaining: Arc::new(AtomicUsize::new(0)),
                ambiguous_after: Arc::new(AtomicUsize::new(usize::MAX)),
                rejected_remaining: Arc::new(AtomicUsize::new(0)),
                rejected_after: Arc::new(AtomicUsize::new(usize::MAX)),
                resubmits: Arc::new(Mutex::new(Vec::new())),
                resubmit_script: Arc::new(Mutex::new(VecDeque::new())),
                resubmit_status: Arc::new(Mutex::new(CommitStatus::Confirmed)),
                on_resubmit: None,
                fail_status_for: Arc::new(Mutex::new(None)),
                polls: Arc::new(Mutex::new(HashMap::new())),
                on_first_status: None,
                on_first_pending: None,
                on_revert: None,
            }
        }

        fn with_ambiguous_first(self, count: usize) -> Self {
            self.ambiguous_after.store(0, Ordering::SeqCst);
            self.ambiguous_remaining.store(count, Ordering::SeqCst);
            self
        }

        fn with_ambiguous_after(self, after: usize) -> Self {
            self.ambiguous_after.store(after, Ordering::SeqCst);
            self.ambiguous_remaining.store(1, Ordering::SeqCst);
            self
        }

        fn with_resubmit_script(self, script: Vec<FakeResubmit>) -> Self {
            self.resubmit_script.lock().expect("resubmit script").extend(script);
            self
        }

        fn with_resubmit_hook(self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
            Self {
                on_resubmit: Some(hook),
                ..self
            }
        }

        fn set_script(&self, script: StatusScript) {
            *self.script.lock().expect("script") = script;
        }

        fn with_rejected_after(self, after: usize) -> Self {
            self.rejected_after.store(after, Ordering::SeqCst);
            self.rejected_remaining.store(1, Ordering::SeqCst);
            self
        }

        fn with_status_error_after(self, note_id: &str) -> Self {
            *self.fail_status_for.lock().expect("fail status") = Some(note_id.to_owned());
            self
        }

        fn with_first_status_hook(self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
            Self {
                on_first_status: Some(hook),
                ..self
            }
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

        fn resubmits(&self) -> Vec<Vec<u8>> {
            self.resubmits.lock().expect("resubmits").clone()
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
            if self.rejected_remaining.load(Ordering::SeqCst) > 0
                && calls.len() >= self.rejected_after.load(Ordering::SeqCst)
            {
                self.rejected_remaining.fetch_sub(1, Ordering::SeqCst);
                return Err(SubmitError::Rejected("transient submit error".to_owned()));
            }
            if self.ambiguous_remaining.load(Ordering::SeqCst) > 0
                && calls.len() >= self.ambiguous_after.load(Ordering::SeqCst)
            {
                self.ambiguous_remaining.fetch_sub(1, Ordering::SeqCst);
                calls.push(Submission {
                    nonce,
                    fees,
                    note_ids: prepared.note_ids.clone(),
                    ambiguous: true,
                    raw: Some(prepared.calldata.clone()),
                });
                return Err(SubmitError::Ambiguous {
                    error: "transport timeout".to_owned(),
                    raw: prepared.calldata.clone(),
                });
            }
            let id = format!("tx-{}", calls.len());
            calls.push(Submission {
                nonce,
                fees,
                note_ids: prepared.note_ids.clone(),
                ambiguous: false,
                raw: None,
            });
            Ok(SubmittedCommit::tracked(id))
        }

        async fn resubmit(&self, raw: &[u8]) -> Result<SubmittedCommit, SubmitError> {
            self.resubmits.lock().expect("resubmits").push(raw.to_vec());
            if let Some(hook) = &self.on_resubmit {
                hook();
            }
            let next = self
                .resubmit_script
                .lock()
                .expect("resubmit script")
                .pop_front()
                .unwrap_or(FakeResubmit::Success(CommitStatus::Confirmed));
            match next {
                FakeResubmit::Success(status) => {
                    *self.resubmit_status.lock().expect("resubmit status") = status;
                    Ok(SubmittedCommit::tracked("resubmitted".to_owned()))
                }
                FakeResubmit::Ambiguous => Err(SubmitError::Ambiguous {
                    error: "resubmit overloaded".to_owned(),
                    raw: raw.to_vec(),
                }),
                FakeResubmit::Rejected => Err(SubmitError::Rejected("resubmit refused".to_owned())),
            }
        }

        async fn status(&self, tx: &SubmittedCommit) -> Result<CommitStatus, String> {
            let id = tx.id.clone().expect("tracking id");
            let fail = {
                let mut fail = self.fail_status_for.lock().expect("fail status");
                if fail.as_deref() == Some(id.as_str()) {
                    fail.take();
                    true
                } else {
                    false
                }
            };
            if fail {
                return Err("the status query timed out".to_owned());
            }
            if id == "resubmitted" {
                return Ok(*self.resubmit_status.lock().expect("resubmit status"));
            }
            let index = id
                .strip_prefix("tx-")
                .and_then(|index| index.parse::<usize>().ok())
                .expect("tracking id");
            let poll = {
                let mut polls = self.polls.lock().expect("polls");
                let poll = *polls.get(&id).unwrap_or(&0);
                polls.insert(id.clone(), poll + 1);
                poll
            };
            let call = self
                .calls
                .lock()
                .expect("calls")
                .get(index)
                .expect("submission")
                .clone();
            if poll == 0
                && let Some(hook) = &self.on_first_status
            {
                hook();
            }
            let script = *self.script.lock().expect("script");
            let status = match script {
                StatusScript::Confirm => CommitStatus::Confirmed,
                StatusScript::Pending => CommitStatus::Pending,
                StatusScript::FirstReverts if index == 0 => CommitStatus::Reverted,
                StatusScript::FirstReverts => CommitStatus::Confirmed,
                StatusScript::FirstPendingThenConfirm if index == 0 => CommitStatus::Pending,
                StatusScript::FirstPendingThenConfirm => CommitStatus::Confirmed,
                StatusScript::FirstNotBroadcastThenConfirm if index == 0 => CommitStatus::NotBroadcast,
                StatusScript::FirstNotBroadcastThenConfirm => CommitStatus::Confirmed,
                StatusScript::FirstPendingSecondNotBroadcastThenConfirm if index == 0 => CommitStatus::Pending,
                StatusScript::FirstPendingSecondNotBroadcastThenConfirm if index == 1 => CommitStatus::NotBroadcast,
                StatusScript::FirstPendingSecondNotBroadcastThenConfirm => CommitStatus::Confirmed,
                StatusScript::FirstPendingSecondDroppedThenConfirm if index == 0 => CommitStatus::Pending,
                StatusScript::FirstPendingSecondDroppedThenConfirm if index == 1 => CommitStatus::Dropped,
                StatusScript::FirstPendingSecondDroppedThenConfirm => CommitStatus::Confirmed,
                StatusScript::FirstPollPendingThenConfirmed if poll == 0 => CommitStatus::Pending,
                StatusScript::FirstPollPendingThenConfirmed => CommitStatus::Confirmed,
            };
            if matches!(status, CommitStatus::Confirmed | CommitStatus::Reverted) {
                self.nonce.fetch_max(call.nonce + 1, Ordering::SeqCst);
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

    /// The chain state one test drives: fees and the notes-tree position are shared with the fake
    /// prover and chain, so a hook can move the root under a proof.
    struct TestWorld {
        head: u64,
        block_time: Duration,
        fees: Arc<Mutex<Fees>>,
        state: Arc<Mutex<CommitAggregatorState>>,
        nonce: Arc<AtomicU64>,
        grace_age: Duration,
        fee_cap: u128,
        lookback: u64,
    }

    impl TestWorld {
        fn new(head: u64, block_time: Duration, fees: Fees, grace_age: Duration, fee_cap: u128) -> Self {
            Self {
                head,
                block_time,
                fees: Arc::new(Mutex::new(fees)),
                state: Arc::new(Mutex::new(CommitAggregatorState {
                    notes_root: "0".to_owned(),
                    note_index: 0,
                })),
                nonce: Arc::new(AtomicU64::new(0)),
                grace_age,
                fee_cap,
                lookback: 1_000,
            }
        }

        fn set_lookback(&mut self, lookback: u64) {
            self.lookback = lookback;
        }

        fn set_state(&self, notes_root: &str, note_index: u64) {
            let mut state = self.state.lock().expect("state");
            state.notes_root = notes_root.to_owned();
            state.note_index = note_index;
        }

        fn info(&self) -> CommitChainInfo {
            let fees = *self.fees.lock().expect("fees");
            CommitChainInfo {
                block_number: self.head,
                expected_block_time: self.block_time,
                max_fee_per_gas: Some(fees.max_fee_per_gas),
                max_priority_fee_per_gas: Some(fees.max_priority_fee_per_gas),
            }
        }

        fn prover(&self) -> FakeProver {
            FakeProver::new(Arc::clone(&self.state))
        }

        fn harness(
            &self,
            index: FakeIndex,
            prover: FakeProver,
            submitter: impl FnOnce(Address, Arc<AtomicU64>) -> FakeSubmitter,
        ) -> Harness {
            let index = Arc::new(index);
            let chain = Arc::new(FakeChain::new(
                self.head,
                self.block_time,
                Arc::clone(&self.fees),
                Arc::clone(&self.state),
                Arc::clone(&self.nonce),
            ));
            let prover = Arc::new(prover);
            let submitter = Arc::new(submitter(Address::from([0x11; 20]), Arc::clone(&self.nonce)));
            let config = CommitWatchdogConfig {
                fee_cap: self.fee_cap,
                lookback: self.lookback,
                ..config(self.grace_age)
            };
            let watchdog =
                CommitWatchdog::new(config, index.clone(), chain, prover.clone(), submitter.clone()).expect("watchdog");
            Harness {
                watchdog,
                index,
                prover,
                submitter,
                nonce: Arc::clone(&self.nonce),
            }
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
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(FakeIndex::new(vec![note]), world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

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
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(FakeIndex::new(vec![note.clone()]), world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(harness.prover.batches(), vec![vec![note_id(&note)]]);
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].nonce, 0);
        assert_eq!(calls[0].fees, default_fees());
    }

    #[tokio::test]
    async fn the_age_boundary_counts_blocks_in_chain_time() {
        let world = TestWorld::new(
            100,
            Duration::from_secs(5),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let due = pending_note(1, 94, 0);
        let young = pending_note(2, 95, 1);
        let mut harness = world.harness(
            FakeIndex::new(vec![due.clone(), young.clone()]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(
            harness.prover.batches(),
            vec![vec![note_id(&due)]],
            "six blocks at five seconds is exactly the grace age; five blocks is short"
        );
    }

    #[tokio::test]
    async fn the_primary_committing_before_signing_sends_nothing() {
        let note = pending_note(1, 0, 0);
        let note_id = note_id(&note);
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook_note = note_id.clone();
        let prover = FakeProver::with_prepare_hook(
            Arc::clone(&world.state),
            Arc::new(move || {
                statuses.lock().expect("statuses").insert(hook_note.clone(), 2);
            }),
        );
        let mut harness = world.harness(index, prover, |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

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
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(note_id.clone(), 2);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Pending).with_first_pending_hook(hook)
        });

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
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let index = FakeIndex::new(notes);
        let statuses = Arc::clone(&index.statuses);
        let first = ids[0].clone();
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(first.clone(), 2);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::FirstReverts).with_revert_hook(hook)
        });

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
        let world = TestWorld::new(100, Duration::from_millis(10), fees, Duration::ZERO, 200);
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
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
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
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
        assert_eq!(calls.len(), 1, "the ambiguous bytes are rebroadcast, not replaced");
        assert_eq!(
            harness.submitter.resubmits(),
            vec![calls[0].raw.clone().expect("the signed bytes were kept")],
            "the identical signed transaction is resubmitted"
        );
    }

    #[tokio::test]
    async fn an_active_commitment_advances_when_discovery_fails() {
        let world = TestWorld::new(
            100,
            Duration::ZERO,
            Fees {
                max_fee_per_gas: 95,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Pending),
        );

        let first = harness.watchdog.tick().await.expect("first tick");
        assert_eq!(
            first,
            CommitOutcome::FeeCapReached {
                max_fee_per_gas: 95,
                cap: 100,
            }
        );
        assert!(harness.watchdog.active.is_some(), "the transaction is still live");

        harness.submitter.set_script(StatusScript::Confirm);
        harness.index.fail_pending_once();
        let second = harness
            .watchdog
            .tick()
            .await
            .expect("active transaction still advances");
        assert_eq!(second, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(harness.submitter.calls().len(), 1);
        assert!(harness.watchdog.active.is_none());
    }

    #[tokio::test]
    async fn an_active_commitment_bumps_when_discovery_fails() {
        let world = TestWorld::new(
            100,
            Duration::ZERO,
            Fees {
                max_fee_per_gas: 95,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Pending),
        );

        harness.watchdog.tick().await.expect("first tick");
        harness.watchdog.config.fee_cap = 200;
        harness.index.fail_pending_once();
        let outcome = harness.watchdog.tick().await.expect("the bump does not need discovery");
        assert!(matches!(outcome, CommitOutcome::FeeCapReached { cap: 200, .. }));
        assert!(
            harness.submitter.calls().len() > 1,
            "the active transaction is bumped despite the failed pending-note page"
        );
    }

    #[tokio::test]
    async fn a_confirmed_receipt_commits_even_when_the_note_index_lags() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let nonce = Arc::clone(&world.nonce);
        let hook = Arc::new(move || {
            nonce.store(1, Ordering::SeqCst);
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::FirstPollPendingThenConfirmed)
                    .with_first_status_hook(hook)
            },
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(harness.submitter.calls().len(), 1);
        assert!(
            harness.watchdog.candidates.is_empty(),
            "a confirmed receipt removes the batch even before its note status catches up"
        );
    }

    #[tokio::test]
    async fn a_replayed_bump_keeps_the_replaced_fee_floor() {
        let world = TestWorld::new(
            100,
            Duration::ZERO,
            Fees {
                max_fee_per_gas: 80,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let note = pending_note(1, 0, 0);
        let id = note_id(&note);
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(id.clone(), 2);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingThenConfirm)
                .with_ambiguous_after(1)
                .with_resubmit_script(vec![FakeResubmit::Success(CommitStatus::NotBroadcast)])
                .with_resubmit_hook(hook)
        });

        let first = harness.watchdog.tick().await.expect("first tick");
        assert_eq!(
            first,
            CommitOutcome::AmbiguousSubmission {
                notes: 1,
                error: "transport timeout".to_owned(),
            }
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].fees.max_fee_per_gas, 90);

        let second = harness.watchdog.tick().await.expect("second tick");
        assert_eq!(second, CommitOutcome::CommittedByOthers { notes: 1 });
        assert_eq!(
            harness.watchdog.last_signed,
            Some((
                0,
                Fees {
                    max_fee_per_gas: 80,
                    max_priority_fee_per_gas: 10,
                }
            )),
            "the transaction replaced by the replayed bump remains the fee floor"
        );
    }

    #[tokio::test]
    async fn a_first_send_replay_keeps_the_existing_predecessor_floor() {
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            Fees {
                max_fee_per_gas: 80,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let note = pending_note(1, 0, 0);
        let id = note_id(&note);
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(id.clone(), 2);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
                .with_ambiguous_first(1)
                .with_resubmit_script(vec![FakeResubmit::Success(CommitStatus::NotBroadcast)])
                .with_resubmit_hook(hook)
        });
        harness.watchdog.last_signed = Some((
            0,
            Fees {
                max_fee_per_gas: 70,
                max_priority_fee_per_gas: 7,
            },
        ));

        harness.watchdog.tick().await.expect("ambiguous first send");
        let outcome = harness.watchdog.tick().await.expect("first-send replay");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        assert_eq!(
            harness.watchdog.last_signed,
            Some((
                0,
                Fees {
                    max_fee_per_gas: 70,
                    max_priority_fee_per_gas: 7,
                }
            )),
            "a first-send replay has no live transaction and keeps the existing predecessor"
        );
    }

    #[tokio::test]
    async fn an_ambiguous_replay_is_not_sent_after_the_primary_commits() {
        let note = pending_note(1, 0, 0);
        let id = note_id(&note);
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm).with_ambiguous_first(1)
        });

        harness.watchdog.tick().await.expect("ambiguous first tick");
        statuses.lock().expect("statuses").insert(id, 2);
        let outcome = harness.watchdog.tick().await.expect("second tick");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        assert!(
            harness.submitter.resubmits().is_empty(),
            "the primary prover's commit must not be followed by a stale replay"
        );
        assert_eq!(
            harness.watchdog.last_signed,
            Some((0, default_fees())),
            "the ambiguous send may still be in the mempool"
        );
    }

    #[tokio::test]
    async fn an_ambiguous_replay_is_not_sent_after_a_root_move() {
        let note = pending_note(1, 0, 0);
        let id = note_id(&note);
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(FakeIndex::new(vec![note]), world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm).with_ambiguous_first(1)
        });

        harness.watchdog.tick().await.expect("ambiguous first tick");
        world.set_state("1", 1);

        let outcome = harness.watchdog.tick().await.expect("second tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert!(
            harness.submitter.resubmits().is_empty(),
            "a proof bound to the old root is not replayed"
        );
        assert_eq!(
            harness.prover.batches(),
            vec![vec![id.clone()], vec![id]],
            "the remainder is re-proved against the live root"
        );
    }

    #[tokio::test]
    async fn a_transient_resubmit_refusal_keeps_the_ambiguous_bytes() {
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            Fees {
                max_fee_per_gas: 95,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
                    .with_ambiguous_first(1)
                    .with_resubmit_script(vec![
                        FakeResubmit::Ambiguous,
                        FakeResubmit::Success(CommitStatus::Confirmed),
                    ])
            },
        );

        harness.watchdog.tick().await.expect("ambiguous first tick");
        let second = harness.watchdog.tick().await.expect("transient replay refusal");
        assert_eq!(
            second,
            CommitOutcome::AmbiguousSubmission {
                notes: 1,
                error: "resubmit overloaded".to_owned(),
            }
        );
        assert_eq!(harness.submitter.resubmits().len(), 1);
        assert_eq!(harness.nonce.load(Ordering::SeqCst), 0);
        assert_eq!(
            harness.watchdog.last_signed,
            Some((
                0,
                Fees {
                    max_fee_per_gas: 95,
                    max_priority_fee_per_gas: 10
                }
            ))
        );
        assert!(
            harness
                .watchdog
                .active
                .as_ref()
                .and_then(|active| active.raw.as_ref())
                .is_some(),
            "the exact bytes are kept for the next tick"
        );

        let third = harness.watchdog.tick().await.expect("third tick");
        assert_eq!(third, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(harness.submitter.resubmits().len(), 2);
    }

    #[tokio::test]
    async fn a_rejected_resubmit_of_an_ambiguous_first_send_clears_the_fee_floor() {
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            Fees {
                max_fee_per_gas: 95,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let note = pending_note(1, 0, 0);
        let id = note_id(&note);
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(id.clone(), 2);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
                .with_ambiguous_first(1)
                .with_resubmit_script(vec![FakeResubmit::Rejected])
                .with_resubmit_hook(hook)
        });

        harness.watchdog.tick().await.expect("ambiguous first tick");
        let outcome = harness.watchdog.tick().await.expect("definite replay refusal");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        assert!(
            harness.watchdog.last_signed.is_none(),
            "no predecessor remains to floor"
        );
        assert!(harness.watchdog.active.is_none());
        assert_eq!(harness.submitter.resubmits().len(), 1);
    }

    #[tokio::test]
    async fn a_rejected_resubmit_of_an_ambiguous_bump_restores_the_predecessor_floor() {
        let world = TestWorld::new(
            100,
            Duration::ZERO,
            Fees {
                max_fee_per_gas: 80,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let note = pending_note(1, 0, 0);
        let id = note_id(&note);
        let index = FakeIndex::new(vec![note]);
        let statuses = Arc::clone(&index.statuses);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(id.clone(), 2);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingThenConfirm)
                .with_ambiguous_after(1)
                .with_resubmit_script(vec![FakeResubmit::Rejected])
                .with_resubmit_hook(hook)
        });

        harness.watchdog.tick().await.expect("ambiguous bump");
        let outcome = harness.watchdog.tick().await.expect("definite replay refusal");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        assert_eq!(
            harness.watchdog.last_signed,
            Some((
                0,
                Fees {
                    max_fee_per_gas: 80,
                    max_priority_fee_per_gas: 10,
                }
            )),
            "the live predecessor's fee is restored"
        );
        assert!(harness.watchdog.active.is_none());
        assert_eq!(harness.submitter.resubmits().len(), 1);
    }

    #[test]
    fn resubmit_classifies_transient_refusals_as_ambiguous() {
        fn blokli_error(kind: &'static str, code: &str) -> BlokliClientError {
            ErrorKind::BlokliError {
                kind,
                code: code.to_owned(),
                message: "test refusal".to_owned(),
            }
            .into()
        }

        for (kind, code) in [
            ("overloaded", "SUBMISSION_CAPACITY_EXCEEDED"),
            ("rpc error", "RPC_ERROR"),
        ] {
            let raw = vec![1, 2, 3];
            match classify_resubmission(Err(blokli_error(kind, code)), raw.clone()) {
                Err(SubmitError::Ambiguous { raw: kept, .. }) => assert_eq!(kept, raw),
                other => panic!("expected an ambiguous resubmit, got {other:?}"),
            }
        }
        assert!(matches!(
            classify_resubmission(Err(blokli_error("rpc error", "FEE_TOO_LOW")), vec![1]),
            Err(SubmitError::Rejected(_))
        ));
    }

    #[tokio::test]
    async fn more_than_256_notes_are_split_into_batches() {
        let notes = (0..300)
            .map(|index| pending_note(index as u64, 0, index as u64))
            .collect::<Vec<_>>();
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(FakeIndex::new(notes), world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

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

    #[tokio::test]
    async fn a_transient_status_error_keeps_the_bumped_active_commitment() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Pending).with_status_error_after("tx-1"),
        );

        let error = harness.watchdog.tick().await.expect_err("the status query fails");
        assert!(error.to_string().contains("timed out"), "{error}");
        let active = harness.watchdog.active.as_ref().expect("the active commitment is kept");
        assert_eq!(
            active.tx.as_ref().and_then(|tx| tx.id.as_deref()),
            Some("tx-1"),
            "the bumped transaction id is kept"
        );
        assert_eq!(
            active.fees,
            bump_fees(default_fees()).expect("the fee raise fits"),
            "the bumped fees are kept"
        );
    }

    #[tokio::test]
    async fn a_spent_nonce_clears_a_pending_commitment() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let index = FakeIndex::new(vec![pending_note(1, 0, 0)]);
        let statuses = Arc::clone(&index.statuses);
        let note_id = note_id(&pending_note(1, 0, 0));
        let nonce = Arc::clone(&world.nonce);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(note_id.clone(), 2);
            nonce.store(1, Ordering::SeqCst);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Pending).with_first_status_hook(hook)
        });

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        assert!(
            harness.watchdog.active.is_none(),
            "a spent nonce clears the active commitment"
        );
        assert_eq!(harness.nonce.load(Ordering::SeqCst), 1);
        assert_eq!(harness.submitter.calls().len(), 1, "no nonce-too-low bump is attempted");
    }

    #[tokio::test]
    async fn a_confirmed_receipt_after_a_spent_nonce_is_committed_by_us() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let index = FakeIndex::new(vec![pending_note(1, 0, 0)]);
        let statuses = Arc::clone(&index.statuses);
        let note_id = note_id(&pending_note(1, 0, 0));
        let nonce = Arc::clone(&world.nonce);
        let hook = Arc::new(move || {
            statuses.lock().expect("statuses").insert(note_id.clone(), 2);
            nonce.store(1, Ordering::SeqCst);
        });
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::FirstPollPendingThenConfirmed).with_first_status_hook(hook)
        });

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert!(harness.watchdog.active.is_none());
        assert_eq!(harness.submitter.calls().len(), 1);
    }

    #[tokio::test]
    async fn a_root_move_before_signing_reproves_against_the_live_root() {
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let state = Arc::clone(&world.state);
        let hook = Arc::new(move || {
            let mut state = state.lock().expect("state");
            if state.notes_root == "0" {
                state.notes_root = "1".to_owned();
                state.note_index = 1;
            }
        });
        let prover = FakeProver::with_prepare_hook(Arc::clone(&world.state), hook);
        let mut harness = world.harness(FakeIndex::new(vec![pending_note(1, 0, 0)]), prover, |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(harness.prover.batches().len(), 2, "the stale proof is replaced");
        assert_eq!(harness.submitter.calls().len(), 1, "only the fresh proof is sent");
    }

    #[tokio::test]
    async fn a_root_move_while_pending_reproves_instead_of_bumping() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let state = Arc::clone(&world.state);
        let hook = Arc::new(move || {
            let mut state = state.lock().expect("state");
            if state.notes_root == "0" {
                state.notes_root = "1".to_owned();
                state.note_index = 1;
            }
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingThenConfirm).with_first_status_hook(hook)
            },
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(
            harness.prover.batches().len(),
            2,
            "the stale transaction is replaced by a new proof"
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2, "the stale transaction is not bumped");
        assert_eq!(
            calls.iter().map(|call| call.nonce).collect::<Vec<_>>(),
            vec![0, 0],
            "the replacement reuses the pending nonce"
        );
        assert_eq!(calls[1].fees, bump_fees(default_fees()).expect("the fee raise fits"));
    }

    #[tokio::test]
    async fn a_stale_prepare_reproves_only_the_remainder() {
        let notes = vec![pending_note(1, 0, 0), pending_note(2, 0, 1)];
        let ids = notes.iter().map(note_id).collect::<Vec<_>>();
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(
            FakeIndex::new(notes),
            world.prover().with_stale_once(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(
            harness.prover.batches(),
            vec![ids.clone(), vec![ids[1].clone()]],
            "the stale note is dropped and only the remainder is re-proved"
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].note_ids, vec![ids[1].clone()]);
        assert!(
            !harness.watchdog.candidates.contains_key(&ids[0]),
            "the note the prover found committed is no longer a candidate"
        );
    }

    #[tokio::test]
    async fn a_fully_stale_prepare_counts_the_notes_as_committed_by_others() {
        let note = pending_note(1, 0, 0);
        let id = note_id(&note);
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![note]),
            world.prover().with_stale_once(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByOthers { notes: 1 });
        assert_eq!(harness.prover.batches(), vec![vec![id.clone()]]);
        assert!(
            harness.submitter.calls().is_empty(),
            "a batch the primary already committed needs no transaction"
        );
        assert!(harness.watchdog.candidates.is_empty());
    }

    #[tokio::test]
    async fn an_unknown_note_status_is_dropped_not_committed() {
        let note = pending_note(1, 0, 0);
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let index = FakeIndex::new(vec![note.clone()]);
        index.statuses.lock().expect("statuses").insert(note_id(&note), 0);
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::NothingDue);
        assert!(harness.prover.batches().is_empty(), "a dropped note is not proved");
        assert!(harness.submitter.calls().is_empty());
        assert!(
            harness.watchdog.candidates.is_empty(),
            "a dropped note leaves the candidate set"
        );
    }

    #[tokio::test]
    async fn lookback_skips_notes_older_than_its_floor() {
        let mut world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::from_secs(30),
            DEFAULT_FEE_CAP,
        );
        world.set_lookback(50);
        let old = pending_note(1, 10, 0);
        let recent = pending_note(2, 60, 1);
        let mut harness = world.harness(
            FakeIndex::new(vec![old.clone(), recent.clone()]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(
            harness.prover.batches(),
            vec![vec![note_id(&recent)]],
            "only the note inside the lookback is committed"
        );
    }

    #[tokio::test]
    async fn discovery_pages_forward_and_survives_a_reorged_cursor() {
        let mut world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        world.set_lookback(100);
        let notes = (0..1_001)
            .map(|index| pending_note(index as u64, 60, index as u64))
            .collect::<Vec<_>>();
        let first = notes[0].clone();
        let index = FakeIndex::new(vec![first]);
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

        harness.watchdog.discover(&world.info()).await.expect("first discovery");
        assert_eq!(harness.watchdog.candidates.len(), 1);
        assert_eq!(harness.watchdog.cursor.as_ref().expect("cursor").block.0, "60");

        for note in notes.iter().skip(1) {
            harness.index.push(note.clone());
        }
        harness.index.fail_anchored_once();
        harness
            .watchdog
            .discover(&world.info())
            .await
            .expect("recovering discovery");
        assert_eq!(
            harness.watchdog.candidates.len(),
            1_001,
            "the retry reads every page after the reorg"
        );
        assert_eq!(harness.watchdog.cursor.as_ref().expect("cursor").block.0, "60");
    }

    #[tokio::test]
    async fn a_bump_overflow_is_treated_as_the_fee_cap() {
        let fees = Fees {
            max_fee_per_gas: u128::MAX,
            max_priority_fee_per_gas: 0,
        };
        let world = TestWorld::new(100, Duration::from_millis(10), fees, Duration::ZERO, u128::MAX);
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Pending),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(
            outcome,
            CommitOutcome::FeeCapReached {
                max_fee_per_gas: u128::MAX,
                cap: u128::MAX,
            }
        );
        assert_eq!(harness.submitter.calls().len(), 1, "the overflow stops the bump loop");
        assert!(
            harness.watchdog.active.is_some(),
            "the pending transaction is left in place"
        );
    }

    #[tokio::test]
    async fn the_priority_fee_is_clamped_to_the_max_fee() {
        let fees = Fees {
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 200,
        };
        let world = TestWorld::new(100, Duration::from_secs(1), fees, Duration::ZERO, DEFAULT_FEE_CAP);
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Confirm),
        );

        harness.watchdog.tick().await.expect("tick");
        assert_eq!(
            harness.submitter.calls()[0].fees,
            Fees {
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 100,
            }
        );
    }

    #[tokio::test]
    async fn a_gas_spike_is_matched_in_one_bump() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            Fees {
                max_fee_per_gas: 2,
                max_priority_fee_per_gas: 1,
            },
            Duration::ZERO,
            60,
        );
        let fees = Arc::clone(&world.fees);
        let hook = Arc::new(move || {
            *fees.lock().expect("fees") = Fees {
                max_fee_per_gas: 50,
                max_priority_fee_per_gas: 2,
            };
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::Pending).with_first_status_hook(hook),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(
            outcome,
            CommitOutcome::FeeCapReached {
                max_fee_per_gas: 57,
                cap: 60,
            }
        );
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 3, "the initial transaction and two bumps");
        assert_eq!(calls[0].fees.max_fee_per_gas, 2);
        assert_eq!(
            calls[1].fees.max_fee_per_gas, 50,
            "the chain's new suggestion is matched in one bump"
        );
        assert_eq!(calls[2].fees.max_fee_per_gas, 57);
    }

    #[tokio::test]
    async fn a_not_broadcast_transaction_does_not_pin_a_high_fee() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            Fees {
                max_fee_per_gas: 95,
                max_priority_fee_per_gas: 1,
            },
            Duration::ZERO,
            100,
        );
        let fees = Arc::clone(&world.fees);
        let hook = Arc::new(move || {
            *fees.lock().expect("fees") = Fees {
                max_fee_per_gas: 2,
                max_priority_fee_per_gas: 1,
            };
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::FirstNotBroadcastThenConfirm)
                    .with_first_status_hook(hook)
            },
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].fees.max_fee_per_gas, 95);
        assert_eq!(
            calls[1].fees.max_fee_per_gas, 2,
            "a refused transaction does not floor the replacement fee"
        );
    }

    #[tokio::test]
    async fn a_rejected_replacement_keeps_the_fee_floor() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let state = Arc::clone(&world.state);
        let hook = Arc::new(move || {
            let mut state = state.lock().expect("state");
            if state.notes_root == "0" {
                state.notes_root = "1".to_owned();
                state.note_index = 1;
            }
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingThenConfirm)
                    .with_first_status_hook(hook)
                    .with_rejected_after(1)
            },
        );

        let error = harness
            .watchdog
            .tick()
            .await
            .expect_err("the replacement submission is rejected");
        assert!(error.to_string().contains("transient"), "{error}");
        assert_eq!(
            harness.submitter.calls().len(),
            1,
            "only the initial transaction was sent"
        );
        assert_eq!(
            harness.watchdog.last_signed,
            Some((0, default_fees())),
            "the failed replacement must not clear the live transaction's fee floor"
        );

        let outcome = harness.watchdog.tick().await.expect("second tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].nonce, 0);
        assert_eq!(
            calls[1].fees,
            bump_fees(default_fees()).expect("the fee raise fits"),
            "the retry outbids the initial transaction, not a rejected attempt"
        );
    }

    #[tokio::test]
    async fn a_not_broadcast_bump_keeps_the_prior_fee_floor() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingSecondNotBroadcastThenConfirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls.iter().map(|call| call.nonce).collect::<Vec<_>>(), vec![0, 0, 0]);
        assert_eq!(calls[1].fees.max_fee_per_gas, 1_125);
        assert_eq!(
            calls[2].fees.max_fee_per_gas, 1_125,
            "a refused bump restores the earlier transaction's floor"
        );
    }

    #[tokio::test]
    async fn a_dropped_bump_keeps_the_prior_fee_floor() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingSecondDroppedThenConfirm),
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[2].fees.max_fee_per_gas, 1_266,
            "a dropped bump keeps the earlier replacement's floor"
        );
    }

    #[tokio::test]
    async fn a_chain_fee_spike_above_the_cap_bumps_to_the_cap() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            Fees {
                max_fee_per_gas: 2,
                max_priority_fee_per_gas: 1,
            },
            Duration::ZERO,
            100,
        );
        let fees = Arc::clone(&world.fees);
        let hook = Arc::new(move || {
            *fees.lock().expect("fees") = Fees {
                max_fee_per_gas: 112,
                max_priority_fee_per_gas: 2,
            };
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingThenConfirm).with_first_status_hook(hook)
            },
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1].fees,
            Fees {
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 2,
            },
            "the chain suggestion is capped before the 12.5% bump is applied"
        );
    }

    #[tokio::test]
    async fn a_root_move_replacement_clamps_the_chain_suggestion_to_the_cap() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            Fees {
                max_fee_per_gas: 80,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let state = Arc::clone(&world.state);
        let fees = Arc::clone(&world.fees);
        let hook = Arc::new(move || {
            let mut state = state.lock().expect("state");
            if state.notes_root == "0" {
                state.notes_root = "1".to_owned();
                state.note_index = 1;
            }
            *fees.lock().expect("fees") = Fees {
                max_fee_per_gas: 110,
                max_priority_fee_per_gas: 2,
            };
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingThenConfirm).with_first_status_hook(hook)
            },
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2, "the root move forces a replacement proof");
        assert_eq!(
            calls[1].fees,
            Fees {
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 12,
            },
            "the replacement suggestion is capped before the 12.5% bump"
        );
    }

    #[tokio::test]
    async fn an_ambiguous_submission_is_rebroadcast_instead_of_hitting_the_cap() {
        let world = TestWorld::new(
            100,
            Duration::from_secs(1),
            Fees {
                max_fee_per_gas: 95,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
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
        assert_eq!(harness.submitter.calls()[0].fees.max_fee_per_gas, 95);
        assert!(harness.submitter.resubmits().is_empty());

        // A lower chain suggestion must not force a 107 gwei replacement above the 100 cap.
        *world.fees.lock().expect("fees") = Fees {
            max_fee_per_gas: 80,
            max_priority_fee_per_gas: 2,
        };
        let outcome = harness.watchdog.tick().await.expect("second tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        assert_eq!(harness.submitter.calls().len(), 1, "the exact bytes are rebroadcast");
        assert_eq!(harness.submitter.resubmits().len(), 1);
    }

    #[tokio::test]
    async fn a_replacement_clamps_to_the_cap_when_the_normal_bump_crosses_it() {
        let world = TestWorld::new(
            100,
            Duration::from_millis(10),
            Fees {
                max_fee_per_gas: 90,
                max_priority_fee_per_gas: 10,
            },
            Duration::ZERO,
            100,
        );
        let state = Arc::clone(&world.state);
        let fees = Arc::clone(&world.fees);
        let hook = Arc::new(move || {
            let mut state = state.lock().expect("state");
            if state.notes_root == "0" {
                state.notes_root = "1".to_owned();
                state.note_index = 1;
            }
            *fees.lock().expect("fees") = Fees {
                max_fee_per_gas: 110,
                max_priority_fee_per_gas: 2,
            };
        });
        let mut harness = world.harness(
            FakeIndex::new(vec![pending_note(1, 0, 0)]),
            world.prover(),
            |sender, nonce| {
                FakeSubmitter::new(sender, nonce, StatusScript::FirstPendingThenConfirm).with_first_status_hook(hook)
            },
        );

        let outcome = harness.watchdog.tick().await.expect("tick");
        assert_eq!(outcome, CommitOutcome::CommittedByUs { notes: 1 });
        let calls = harness.submitter.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1].fees,
            Fees {
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 11,
            },
            "the cap is 10% above 90, so it is a valid replacement even though 112.5% would not fit"
        );
    }

    #[tokio::test]
    async fn an_empty_reorg_recovery_drops_the_orphaned_cursor() {
        let mut world = TestWorld::new(
            100,
            Duration::from_secs(1),
            default_fees(),
            Duration::ZERO,
            DEFAULT_FEE_CAP,
        );
        world.set_lookback(10);
        let index = FakeIndex::new(vec![pending_note(1, 90, 0)]);
        let mut harness = world.harness(index, world.prover(), |sender, nonce| {
            FakeSubmitter::new(sender, nonce, StatusScript::Confirm)
        });

        harness.watchdog.discover(&world.info()).await.expect("first discovery");
        assert_eq!(harness.watchdog.cursor.as_ref().expect("cursor").block.0, "90");

        harness.index.notes.lock().expect("notes").clear();
        harness.index.fail_anchored_once();
        harness.watchdog.discover(&world.info()).await.expect("empty recovery");
        assert!(
            harness.watchdog.cursor.is_none(),
            "an empty page after a reorg must not keep the orphaned block hash"
        );
    }

    #[test]
    fn numeric_and_address_helpers_cover_their_error_paths() {
        assert_eq!(parse_wei("42"), Ok(42));
        assert_eq!(parse_wei(" 0x2a "), Ok(42));
        assert!(parse_wei("0xzz").is_err());
        assert!(parse_wei("not a number").is_err());

        assert_eq!(strip_hex_prefix("0xabc"), "abc");
        assert_eq!(strip_hex_prefix("0Xabc"), "abc");
        assert_eq!(strip_hex_prefix("abc"), "abc");

        let address = decode_address("0x0000000000000000000000000000000000000001").expect("address");
        assert_eq!(address[19], 1);
        assert!(decode_address("0x01").is_err());
        assert!(decode_address("0xzz").is_err());

        let field =
            note_field("0x0000000000000000000000000000000000000000000000000000000000000001").expect("field element");
        assert_eq!(fr_to_dec(&field), "1");
        assert!(note_field("0x01").is_err());
        assert!(note_field("0xzz").is_err());
    }

    #[test]
    fn fee_and_poll_helpers_cover_cap_and_overflow_paths() {
        let missing = CommitChainInfo {
            block_number: 0,
            expected_block_time: Duration::from_secs(1),
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
        };
        assert!(Fees::from_chain(&missing).is_err());

        let suggested = CommitChainInfo {
            max_fee_per_gas: Some(100),
            max_priority_fee_per_gas: Some(200),
            ..missing
        };
        assert_eq!(
            Fees::from_chain(&suggested).expect("fees"),
            Fees {
                max_fee_per_gas: 100,
                max_priority_fee_per_gas: 100,
            }
        );

        assert_eq!(bump(8), Some(9));
        assert_eq!(bump(u128::MAX), None);
        assert_eq!(
            bump_fees(Fees {
                max_fee_per_gas: u128::MAX,
                max_priority_fee_per_gas: 0,
            }),
            None
        );
        assert_eq!(
            max_fees(
                Fees {
                    max_fee_per_gas: 10,
                    max_priority_fee_per_gas: 9,
                },
                Fees {
                    max_fee_per_gas: 5,
                    max_priority_fee_per_gas: 20,
                }
            ),
            Fees {
                max_fee_per_gas: 10,
                max_priority_fee_per_gas: 10,
            }
        );
        assert_eq!(status_poll(Duration::ZERO), MIN_STATUS_POLL);
        assert_eq!(status_poll(Duration::from_secs(100)), MAX_STATUS_POLL);
    }

    #[test]
    fn cursor_and_candidate_helpers_cover_validation() {
        let mut note = pending_note(1, 10, 0);
        let candidate = Candidate::from_note(&note).expect("candidate");
        assert_eq!(candidate.block, 10);
        assert_eq!(candidate.position, (10, 0, 0, 0));

        let cursor = cursor_of(&note.position);
        assert_eq!(cursor.block.0, "10");
        assert!(clamp_cursor(None, 5).expect("none cursor").is_none());
        assert!(
            clamp_cursor(Some(CurvyEventCursor::new(4, 0, 0, 0)), 5)
                .expect("below floor")
                .is_none()
        );
        let at_floor = CurvyEventCursor::new(5, 0, 0, 0);
        assert_eq!(
            clamp_cursor(Some(at_floor.clone()), 5).expect("at floor"),
            Some(at_floor)
        );
        let mut invalid = cursor;
        invalid.block.0 = "not a block".to_owned();
        assert!(clamp_cursor(Some(invalid), 0).is_err());

        note.position.block.0 = "not a block".to_owned();
        assert!(Candidate::from_note(&note).is_err());
        note.position.block.0 = "10".to_owned();
        note.position.transaction_index.0 = "not an index".to_owned();
        assert!(Candidate::from_note(&note).is_err());
        note.position.transaction_index.0 = "0".to_owned();
        note.position.log_index.0 = "not a log".to_owned();
        assert!(Candidate::from_note(&note).is_err());
        note.position.log_index.0 = "0".to_owned();
        note.position.event_item_index.0 = "not an item".to_owned();
        assert!(Candidate::from_note(&note).is_err());
    }

    #[test]
    fn config_validation_rejects_zero_values() {
        let config = CommitWatchdogConfig {
            poll_interval: Duration::ZERO,
            ..CommitWatchdogConfig::default()
        };
        assert!(config.validate().is_err());
        let config = CommitWatchdogConfig {
            bump_wait_blocks: 0,
            ..CommitWatchdogConfig::default()
        };
        assert!(config.validate().is_err());
        let config = CommitWatchdogConfig {
            fee_cap: 0,
            ..CommitWatchdogConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn zero_committed_by_others_is_nothing_due() {
        assert_eq!(
            BatchOutcome::CommittedByOthers(0).into_outcome(),
            CommitOutcome::NothingDue
        );
    }

    #[test]
    fn the_endpoint_label_drops_credentials_and_paths() {
        let url = Url::parse("https://user:secret@example.com:8443/blokli?token=secret").expect("url");
        assert_eq!(endpoint_label(&url), "https://example.com:8443");
    }

    #[test]
    fn an_already_known_submission_is_success_without_a_tracking_id() {
        let error = BlokliClientError::from(ErrorKind::BlokliError {
            kind: "rpc error",
            code: "ALREADY_KNOWN".to_owned(),
            message: "known transaction".to_owned(),
        });
        let result = classify_submission(Err(error), vec![0x02, 0x01]);
        assert_eq!(result.expect("already known is success"), SubmittedCommit { id: None });
    }
}
