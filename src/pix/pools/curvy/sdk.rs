//! The bridge to `curvy-sdk`: proofs, contract payloads and the node's private funding pool.
//!
//! The split with the rest of the pool is deliberate. Everything *this* module does needs the SDK
//! — Groth16 proving, calldata, the aggregator's fee arithmetic — and everything the rest does
//! (discovery, correlation, durable state, the [`DepositPool`] contract) does not. The seam is
//! [`CurvySdkAdapter`], which is also what a test fakes to drive the pool without a chain.
//!
//! ## Where the money is
//!
//! A PIX deposit is a Curvy *allocation*: the Entry spends a note it owns in the shielded pool and
//! the aggregator emits a note owned by the SSA's Baby JubJub key, discoverable only by the Exit's
//! scan identity. Before any of that the Entry needs a note to spend, which is the **shield**:
//! wxHOPR moved into the pool through a deterministic entry portal.
//!
//! | movement | signed by | paid by |
//! |---|---|---|
//! | funding the shield portal | the node's connector (Safe module) | the **Safe** |
//! | deploying + shielding the portal, committing notes | operator key | the operator account (gas) |
//! | allocations (PIX deposits) | operator key | the shielded note (value), operator (gas) |
//! | sweep of a recovered allocation | the SSA key (proof), operator key (gas) | the note |
//!
//! The Safe funds the portal for the same reason the plain pool deposits from it: that is where
//! the node's PIX float lives. The pool itself never holds an EVM key of its own — the *funder*
//! is a callback built over the node's chain API — so the only EVM key it does hold is the
//! operator's, which the Curvy deployment requires for its role-gated calls anyway.
//!
//! The Curvy *spender* — the account that owns the shielded funding note and receives change — is
//! generated once per node and persisted alongside the rest of the state. It is not derived from
//! the node's chain key, which the pool does not have and does not need.
//!
//! ## Durability
//!
//! Every step that spends or commits something is recorded before it is submitted and reconciled
//! afterwards: a shield is resumable from `Prepared`/`Funded`, an allocation is idempotent per
//! [`PixAddressId`], and an aggregation whose outcome was lost marks the state *ambiguous* until
//! Blokli has indexed one of its outputs — the alternative is a double spend.
//! A rejected replay, forgotten request, or three inclusion timeouts without progress permit
//! replacement using the same inputs and allocations. Progress and timeout counts survive
//! restarts; authentication and rate-limit errors do not trigger replacement. Every uncertain
//! proof keeps its private outputs in the journal until a winner is finalized;
//! reaching the attempt limit pauses new proofs without evicting recovery data. Checking
//! deployment consistency only reads notes, while funding operations resolve these attempts.
//! Finality checks take one snapshot at most every five seconds, returning between checks so
//! the pool can wait without holding the chain lock. An unavailable checkpoint is explicit.
//!
//! [`DepositPool`]: hopr_api::chain::DepositPool

use std::{fmt::Write, str::FromStr, sync::Arc};

use async_trait::async_trait;
use blokli_client::api::BlokliQueryClient;
use curvy_core::{
    eddsa::ScalarSigningKey,
    field::{Bn254Fr, Fr, fr_to_be_32, fr_to_biguint, fr_to_dec},
    stealth,
};
use curvy_sdk::{
    Account, CircuitFamily, CircuitRef, CurvyClient, Identity, LandedShield, OwnedNote, PreparedDeposit,
    PreparedDirectShield, Route, ScanRecipient, ShieldKind, TxLedger, ViewerIdentity,
};
use curvy_types::OnchainNote;
use futures::{StreamExt, future::BoxFuture};
use hopr_api::{
    node::{PixAddressId, PixPoolId},
    types::{
        chain::prelude::{CurvyErc777Payload, CurvyNote, Erc777Payload},
        crypto::prelude::{BjjPublicKey, CurvyScanPublicKey},
        primitive::prelude::{Address, BytesRepresentable, HoprBalance, U256},
    },
};
use redb::{ReadableDatabase, TableDefinition};
use serde::{Deserialize, Serialize};

use super::{
    CommittedCurvyNote, CurvyNoteSource, CurvyShielding, CurvySubmission, CurvyWithdrawalOutcome,
    NOTE_CHECK_CONCURRENCY, Url,
    detect::{bjj_point, scan_public_key_dec},
    indexer, notes_cache,
    relayer::{self, RelayClient},
    state::{RedbCurvyDepositState, SPENDER_AAD, id_bytes},
    token::VaultToken,
};
use crate::pix::store::sealed::Sealer;

const SDK_STATE_TABLE: TableDefinition<u8, Vec<u8>> = TableDefinition::new("curvy_pix_sdk_state");
const SDK_STATE_KEY: u8 = 0;
const SDK_ALLOCATIONS_TABLE: TableDefinition<[u8; PixAddressId::SIZE], Vec<u8>> =
    TableDefinition::new("curvy_pix_sdk_allocations");
/// Verifier profile `(2, 9)`: nine regular outputs, one reserved for change.
const MAX_ALLOCATIONS_PER_PROOF: usize = 7;
/// The pending-commitment circuit's batch: the most note ids one commit proof takes.
const MAX_COMMITMENTS_PER_PROOF: usize = curvy_sdk::MAX_COMMIT_NOTES;
/// The PIX withdrawal profile takes at most ten notes.
const MAX_WITHDRAWAL_INPUTS: usize = 10;
/// An aggregation spends one or two committed input notes.
const MAX_ALLOCATION_INPUTS: usize = 2;
/// How many times, and how far apart, to look for a confirmed shield's note.
const SHIELD_OBSERVATIONS: usize = 3;
const SHIELD_OBSERVATION_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
/// Search budget for an exact whole-note withdrawal; see `select_notes`.
/// The default of `CurvyDepositPoolConfig::direct_shield_settle_grace`: three minutes, the
/// operator's allowance for Gnosis finality; see there for the trade-off.
pub(super) const DEFAULT_SHIELD_SETTLE_GRACE: std::time::Duration = std::time::Duration::from_secs(180);
const MAX_NOTE_SELECTION_STEPS: usize = 1 << 16;
/// Never evict an uncertain proof to make room: its private outputs may still be needed.
const MAX_RELAY_AGGREGATION_ATTEMPTS: usize = 8;
/// Three full inclusion waits without observed progress permit a replacement on the next call.
const MAX_RELAY_TIMEOUTS_WITHOUT_PROGRESS: u8 = 3;
/// How often, and after what waits, the outputs of an aggregation the relayer reports as on chain
/// are looked for again. The relayer learns of the transaction before the note source has indexed
/// it, so the first look can come too early; half a second later was enough in the one case
/// measured. The wait doubles from the first delay up to the longest one, so a short lag costs
/// little and a long one few lookups: with these values the looks come 0.25, 0.75, 1.75, 3.75,
/// 5.75, 7.75 and 9.75 s after the first. Kept short, because the chain lock is held meanwhile.
const RELAY_OUTPUT_RETRIES: usize = 7;
#[cfg(not(test))]
const RELAY_OUTPUT_FIRST_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
#[cfg(not(test))]
const RELAY_OUTPUT_MAX_DELAY: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(test)]
const RELAY_OUTPUT_FIRST_DELAY: std::time::Duration = std::time::Duration::from_millis(5);
#[cfg(test)]
const RELAY_OUTPUT_MAX_DELAY: std::time::Duration = std::time::Duration::from_millis(20);
/// A finality check runs once per call, with backoff between full snapshots.
const RELAY_FINALITY_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
const RELAY_FINALITY_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long an allocation waits for the finalized notes tree it prefers committed funding from.
/// The read only sharpens the choice of note, so a slow one is cut short and the choice is made
/// without it.
const FUNDING_SNAPSHOT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Transfers `amount` of wxHOPR to a shield portal, resolving once the transfer is confirmed.
///
/// Built by the pool over the node's chain API — see the module docs for why the Safe pays.
///
/// Answers like a [`DirectShielder`], and for the same reason: whether the transfer was broadcast is
/// known only when its confirmation arrives, and the journal needs to tell a refusal from a lost
/// answer. A [`Confirmed`] is a transfer that took effect.
pub type PortalFunder =
    Arc<dyn Fn(Address, HoprBalance) -> BoxFuture<'static, Result<Confirmed, ShieldFailure>> + Send + Sync>;

/// Performs a direct shield on behalf of the account that holds the float.
///
/// Takes the shield router's ERC-777 payload plus the router, and is responsible for making the
/// `send` originate from the fund-holding account — the node's Safe. A callback rather than a
/// method so the pool keeps no chain key of its own and the SDK bridge stays ignorant of how the
/// Safe is driven.
///
/// Arguments: the payload (the aggregator and the note the router shields), the shield router to
/// `send` it to, and the gross amount.
///
/// One future for the whole of it, because the connector only enqueues a transaction when it is
/// handed over: whether it is broadcast — every refusal before that, by Blokli or by the RPC node —
/// is known only when the confirmation arrives. The outcome is therefore a [`ShieldFailure`], which
/// says what the Safe's float is left in, or [`Confirmed`].
///
/// The node's chain API must implement `ChainWriteAccountOperations::submission_failure` (the
/// connector does; a type that wraps it must forward it, as `&`, `Box` and `Arc` do through
/// `auto_impl`): the trait's default classifies every failure as unknown, which would hold the
/// float through the whole settle grace for a transaction that was never sent.
///
/// A confirmation is a shield that took effect: the connector turns a failed inner call of the
/// Safe into an error ([`ShieldFailure::Reverted`]), so a [`Confirmed`] whose note the aggregator
/// does not know yet is the aggregator lagging, not a failed shield.
///
/// # Example
///
/// A shielder answers with the [`Confirmed`] transaction, or with the [`ShieldFailure`] that says
/// what the float was left in, and the adapter's journal follows from that answer. This one is a
/// test double, as the crate's own tests use: it refuses an empty shield before sending anything,
/// which leaves the float where it was and lets the next funding send again, and confirms every
/// other one. A real shielder hands the `send` to the Safe and maps the chain API's answer.
///
/// ```
/// use std::sync::Arc;
///
/// use futures::future::BoxFuture;
/// use hopr_api::types::{chain::prelude::Erc777Payload, primitive::prelude::Address};
/// use hopr_strategy::pix::pools::curvy::{Confirmed, DirectShielder, ShieldFailure};
///
/// let shielder: DirectShielder = Arc::new(|_payload: Erc777Payload, _router: Address, gross: u128| {
///     Box::pin(async move {
///         if gross == 0 {
///             return Err(ShieldFailure::NotSubmitted("nothing to shield".into()));
///         }
///         Ok(Confirmed { tx: "0x01".into() })
///     }) as BoxFuture<'static, Result<Confirmed, ShieldFailure>>
/// });
/// # drop(shielder);
/// ```
pub type DirectShielder =
    Arc<dyn Fn(Erc777Payload, Address, u128) -> BoxFuture<'static, Result<Confirmed, ShieldFailure>> + Send + Sync>;

/// A shield's transaction — a direct shield, or the Safe's transfer to a portal — confirmed on chain.
///
/// See [`DirectShielder`] for a shielder that answers with one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Confirmed {
    /// The transaction hash.
    pub tx: String,
}

/// Whether a [`CurvySdkAdapter::fund`] call may send again a shield that was handed to the chain
/// and has not shown.
///
/// A funding waits out lag by calling `fund` again within its budget, and those calls must never
/// pay for one shield twice: the first copy may still land after its grace, and a second would
/// debit the Safe again. So only the first call of a funding decides that a grace is over; a
/// retry only looks, however long the sleep and the chain reads before it took, and leaves the
/// decision to the next funding. See [`CurvySdkAdapter::fund`] for a funding that uses both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShieldResend {
    /// Send it again once its grace is over: the first call of a funding.
    AfterGrace,
    /// Only look for it, and fail as settling when it has not shown: a retry within a funding.
    ObserveOnly,
}

/// How a shield's transaction failed, as far as the float is concerned.
///
/// The chain API classifies its own errors: see `ChainWriteAccountOperations::submission_failure`.
/// See [`DirectShielder`] for a shielder that answers with one.
#[derive(Debug, thiserror::Error)]
pub enum ShieldFailure {
    /// Refused before anything was broadcast: nothing moved and no nonce was consumed.
    #[error("{0}")]
    NotSubmitted(String),
    /// Rejected by the chain, or the Safe's inner call failed: the float did not move.
    #[error("{reason}")]
    Reverted { reason: String },
    /// No answer — a tracking timeout, a transport failure: the transaction may have been
    /// broadcast, and may still land.
    #[error("{0}")]
    Unconfirmed(String),
}

/// What one allocation can draw on from funding notes listed largest first: the sum of the
/// largest [`MAX_ALLOCATION_INPUTS`] of them. Shared by the allocation, which selects those notes,
/// and the balance, which reports what they hold.
fn spendable_total(largest_first: impl IntoIterator<Item = u128>) -> Result<u128, RsSdkCurvyAdapterError> {
    largest_first
        .into_iter()
        .take(MAX_ALLOCATION_INPUTS)
        .try_fold(0_u128, |total, amount| {
            total
                .checked_add(amount)
                .ok_or_else(|| RsSdkCurvyAdapterError::InvalidValue("funding total overflows u128".to_owned()))
        })
}

/// A Unix time for a message, which may be unknown.
fn unix_time(time: Option<u64>) -> String {
    time.map_or_else(|| "an unknown time".to_owned(), |time| format!("{time} (Unix seconds)"))
}

/// Seconds since the Unix epoch, or `None` when the clock is not usable (set before the epoch).
pub(super) fn unix_now() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

/// The spends whose outcome is not settled yet — every relayed attempt, every operator attempt and
/// the ambiguous allocation — as their inputs and the change they journal. Only a journal written
/// by an earlier version can still carry an ambiguous set: nothing writes one now, and the
/// reconciliation only clears it, but such a journal must still be read as it was meant. Their inputs stay in
/// `funding` at full value until the outcome is observed.
fn in_flight_spends(state: &SdkState) -> Vec<(&[StoredNote], &StoredNote)> {
    state
        .relay_aggregations
        .iter()
        .map(|attempt| (attempt.inputs.as_slice(), &attempt.change))
        .chain(
            state
                .operator_aggregations
                .iter()
                .map(|attempt| (attempt.inputs.as_slice(), &attempt.change)),
        )
        .chain(
            state
                .ambiguous_change
                .as_ref()
                .filter(|_| state.ambiguous_allocation && !state.ambiguous_inputs.is_empty())
                .map(|change| (state.ambiguous_inputs.as_slice(), change)),
        )
        .collect()
}

/// Which in-flight shield a journal write is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShieldJournal {
    /// The direct shield, through the shield router.
    Direct,
    /// The portal shield, whose Safe transaction funds the portal.
    Portal,
}

/// Records how far the Safe's transaction for the in-flight shield got. Never the stage: a
/// confirmation can be of a transaction whose inner transfer failed, when Blokli omits the Safe's
/// execution result, so only a balance read decides that a portal is funded.
fn journal_submission(
    state: &parking_lot::Mutex<SdkState>,
    store: &RedbCurvySdkStore,
    journal: ShieldJournal,
    submission: ShieldSubmission,
) -> Result<(), RsSdkCurvyAdapterError> {
    let mut state = state.lock();
    match journal {
        ShieldJournal::Direct => {
            if let Some(in_flight) = state.direct_shield_in_flight.as_mut() {
                in_flight.submission = submission;
            }
        }
        ShieldJournal::Portal => {
            if let Some(in_flight) = state.shield_in_flight.as_mut() {
                in_flight.submission = submission;
            }
        }
    }
    store.save(&state)
}

/// Runs the Safe's transaction between the journal writes that bracket it: `Unknown` from `since`
/// before, so that a crash or a dropped caller inside reads as "handed to the chain at `since`",
/// and what the outcome shows after. Run in a task of its own, so that nothing can stop it between
/// the two.
async fn shield_journalled(
    state: &parking_lot::Mutex<SdkState>,
    store: &RedbCurvySdkStore,
    journal: ShieldJournal,
    shield: BoxFuture<'static, Result<Confirmed, ShieldFailure>>,
) -> Result<(Result<Confirmed, ShieldFailure>, Option<u64>), RsSdkCurvyAdapterError> {
    journal_submission(state, store, journal, ShieldSubmission::Unknown { since: unix_now() })?;
    let outcome = shield.await;
    // When the outcome arrived, not when the call began: the sequencer's queue and the connector's
    // tracking window come before it, and a grace measured from the call would have spent them.
    let at = unix_now();
    match &outcome {
        Ok(confirmed) => journal_submission(
            state,
            store,
            journal,
            ShieldSubmission::Submitted {
                tx: confirmed.tx.clone(),
                at,
            },
        )?,
        // The float did not move: the next funding sends.
        Err(ShieldFailure::NotSubmitted(_) | ShieldFailure::Reverted { .. }) => {
            journal_submission(state, store, journal, ShieldSubmission::NotSubmitted)?
        }
        // It may have been broadcast: unknown from now, which is what the grace runs from.
        Err(ShieldFailure::Unconfirmed(_)) => {
            journal_submission(state, store, journal, ShieldSubmission::Unknown { since: at })?
        }
    }
    Ok((outcome, at))
}

/// The one stage transition of a portal shield: the portal is funded. Called only once a balance
/// read has shown the portal holding the shield's amount.
fn journal_portal_funded(
    state: &parking_lot::Mutex<SdkState>,
    store: &RedbCurvySdkStore,
) -> Result<(), RsSdkCurvyAdapterError> {
    let mut state = state.lock();
    if let Some(in_flight) = state.shield_in_flight.as_mut() {
        in_flight.stage = StoredShieldStage::Funded;
    }
    store.save(&state)
}

/// Records that the portal deployment `tx` confirmed.
fn journal_portal_deployed(
    state: &parking_lot::Mutex<SdkState>,
    store: &RedbCurvySdkStore,
    tx: &str,
) -> Result<(), RsSdkCurvyAdapterError> {
    let mut state = state.lock();
    if let Some(in_flight) = state.shield_in_flight.as_mut() {
        in_flight.deployed = Some(tx.to_owned());
    }
    store.save(&state)
}

/// The shield router's ERC-777 payload for a direct shield: `abi.encode(aggregator, note)`, with
/// the note as the aggregator's `directShield` takes it, carrying the gross amount.
fn direct_shield_payload(aggregator: Address, note: &OnchainNote) -> Result<Erc777Payload, RsSdkCurvyAdapterError> {
    let word = |name: &str, value: &str| {
        U256::from_dec_str(value).map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("note {name}: {error}")))
    };
    Ok(Erc777Payload::Curvy(CurvyErc777Payload::DirectShield {
        aggregator,
        note: CurvyNote {
            owner_hash: word("owner hash", &note.owner_hash)?,
            token: word("token", &note.token)?,
            amount: word("amount", &note.amount)?,
            ephemeral_key: [
                word("ephemeral key[0]", &note.ephemeral_key[0])?,
                word("ephemeral key[1]", &note.ephemeral_key[1])?,
            ],
            view_tag: u16::try_from(note.view_tag)
                .map_err(|_| RsSdkCurvyAdapterError::InvalidValue(format!("note view tag: {}", note.view_tag)))?,
        },
    }))
}

/// Curvy chain operations that require SDK knowledge.
///
/// The pool owns note retrieval, durable note state, cursors, correlation and the
/// [`DepositPool`](hopr_api::chain::DepositPool) behaviour. Proof generation and contract payload
/// construction are delegated to the Curvy SDK through this narrow adapter.
#[async_trait]
pub trait CurvySdkAdapter: Send + Sync + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Shields `gross` wxHOPR from the Safe into the pool's funding, adding to whatever is there;
    /// `recovery_address` is the portal's recovery address where a portal is used.
    ///
    /// Crash-resumable, not idempotent: an interrupted shield is resumed rather than started
    /// again, with the amount (and recovery address) it was journalled with — the arguments only
    /// size a new shield, so a changed amount cannot wedge funding — but once a shield has landed
    /// and been journalled, the next call shields again. A direct shield whose Safe
    /// transaction was handed to the chain without an answer is looked for on every call and sent
    /// again only after a grace, failing as settling until then, and only when `resend` is
    /// [`ShieldResend::AfterGrace`]. An error after
    /// the note is journalled — committing it did not go through — is not one, so that a retry
    /// cannot shield twice for one failure.
    ///
    /// # Example
    ///
    /// One funding, as the pool runs it: the first call may send again a shield whose grace is
    /// over, and every retry while a shield settles only looks for it. Once this funding has
    /// booked its note, the next one shields `gross` again and adds a second note; a shield that
    /// was interrupted is resumed instead, with the amount and recovery address it was journalled
    /// with, whatever the next call asks for.
    ///
    /// ```no_run
    /// use std::time::Duration;
    ///
    /// use hopr_api::types::primitive::prelude::{Address, HoprBalance};
    /// use hopr_strategy::pix::pools::curvy::{CurvySdkAdapter, RsSdkCurvyAdapterError, ShieldResend};
    ///
    /// async fn top_up<A>(adapter: &A, gross: HoprBalance, recovery: Address) -> Result<(), RsSdkCurvyAdapterError>
    /// where
    ///     A: CurvySdkAdapter<Error = RsSdkCurvyAdapterError>,
    /// {
    ///     let mut outcome = adapter.fund(gross, recovery, ShieldResend::AfterGrace).await;
    ///     for _ in 0..10 {
    ///         match outcome {
    ///             Err(RsSdkCurvyAdapterError::ShieldSettling { .. })
    ///             | Err(RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { .. }) => {
    ///                 tokio::time::sleep(Duration::from_secs(5)).await;
    ///                 // However long that took, a retry never sends the shield again.
    ///                 outcome = adapter.fund(gross, recovery, ShieldResend::ObserveOnly).await;
    ///             }
    ///             _ => break,
    ///         }
    ///     }
    ///     outcome
    /// }
    /// ```
    async fn fund(
        &self,
        gross: HoprBalance,
        recovery_address: Address,
        resend: ShieldResend,
    ) -> Result<(), Self::Error>;

    /// Whether a shield is journalled as in flight, so that the next [`fund`](Self::fund) resumes it
    /// with its own amount instead of sending a new one. The Safe may already have paid for it.
    async fn shield_in_flight(&self) -> bool {
        false
    }

    /// What one allocation can draw on from the pool's funding notes, as the pool's own ledger
    /// has them, net of allocations.
    ///
    /// An allocation spends at most two committed notes, so this is the sum of the largest ones,
    /// not of every note: funding left in many small notes cannot pay one deposit, and reporting
    /// its total would stop a top-up that is needed.
    ///
    /// A note counts from the moment its shield is journalled, before it is committed and
    /// spendable, so what is reported can run ahead of what an allocation can draw on right now.
    /// A spend still in flight — an aggregation whose outcome is not observed yet, under either
    /// submission mode — counts for what the next allocation will find once it settles: its inputs
    /// are out and its journalled change is in. With several attempts at the same spend that is
    /// the smallest change, which every one of them leaves at least.
    async fn available_balance(&self) -> Result<HoprBalance, Self::Error>;

    /// Allocates the given amounts to the given Baby JubJub owners, each discoverable by its scan
    /// identity. Succeeds or fails as a whole per proof.
    async fn allocate(
        &self,
        deposits: Vec<(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)>,
    ) -> Result<(), Self::Error>;

    /// Withdraws committed notes owned by the recovered PIX secret to `dst`.
    async fn withdraw(
        &self,
        secret: &ScalarSigningKey,
        notes: Vec<CommittedCurvyNote>,
        dst: Address,
        amount: Option<HoprBalance>,
    ) -> Result<CurvyWithdrawalOutcome, Self::Error>;

    /// Whether the chain still knows the notes this adapter believes it owns.
    ///
    /// `false` can mean the endpoint is behind. It never authorizes discarding recovery state.
    async fn chain_state_is_consistent(&self) -> Result<bool, Self::Error>;

    /// Discards everything chain-specific, keeping only the node's Curvy identity.
    fn reset_chain_state(&self) -> Result<(), Self::Error>;
}

/// Runtime configuration for the rs-sdk allocation and withdrawal bridge.
pub struct RsSdkCurvyAdapterConfig {
    /// The registry id of the pool this adapter settles for; its deployment is checked against the
    /// [registry](crate::pix::registry) when it is discovered. Default: the original pool.
    pub pool: PixPoolId,
    /// Curvy operator EVM key: role-gated portal deployment and pending-note commitment, and the
    /// submitter of allocation and withdrawal calls.
    ///
    /// Required for operator submission, operator withdrawal submission, or portal shielding.
    /// Empty only when direct shielding is paired with relayed proof submission and relayed
    /// withdrawals.
    pub operator_private_key: String,
    /// Token identifier used by all pool notes: stated, or resolved through Blokli on first use.
    pub token: VaultToken,
    /// Transaction route for locally-submitted calls. Production should use [`Route::Blokli`].
    ///
    /// Orthogonal to [`Self::submission`]: this picks *how* a self-submitted transaction reaches
    /// the chain, while `submission` decides whether this node submits at all.
    pub route: Route,
    /// The protocol fee collector, required when the aggregator charges a non-zero fee.
    ///
    /// Unset, a relayed submission uses the collector the gateway publishes at `/protocol`, and a
    /// self-submitted one uses none: asking the gateway would tell the relayer when an allocation
    /// runs, and would make the allocation depend on a service it otherwise does not use.
    pub fee_recipient: Option<Identity>,
    /// How the float is moved into the vault. See [`CurvyShielding`].
    pub shielding: CurvyShielding,
    /// Who puts proofs on chain, and therefore who commits pending notes. See
    /// [`CurvySubmission`].
    ///
    /// Governs allocations and commitments. Withdrawals follow it only when
    /// [`Self::withdrawal_submission`] is unset.
    pub submission: CurvySubmission,
    /// Who submits withdrawals alone, when that differs from [`Self::submission`].
    ///
    /// Set to [`CurvySubmission::Operator`] on an Exit: its withdrawals are public and gain
    /// nothing from relaying, while a self-submitted allocation would link this node to the
    /// shielded pool. `None` inherits [`Self::submission`].
    pub withdrawal_submission: Option<CurvySubmission>,
    /// Base URL of the Curvy relayer, required under [`CurvySubmission::Relayer`].
    pub relayer_url: Option<Url>,
    /// How long to wait for a relayed submission to reach the chain. Three completed waits
    /// without a new status or transaction hash permit an aggregation replacement.
    pub relay_timeout: std::time::Duration,
    /// Where the SDK reads notes from when it rebuilds the committed-notes tree. See
    /// [`CurvyNoteSource`].
    pub note_source: CurvyNoteSource,
    /// Curvy's shared indexer, required under [`CurvyNoteSource::CurvyIndexer`].
    pub curvy_indexer_url: Option<Url>,
    /// How long a direct shield whose outcome is unknown is waited for before it is sent again.
    /// See `CurvyDepositPoolConfig::direct_shield_settle_grace`.
    pub direct_shield_settle_grace: std::time::Duration,
}

impl RsSdkCurvyAdapterConfig {
    /// Self-submitting configuration: portal shielding, proofs signed with `operator_private_key`.
    ///
    /// This is what the localcluster runs, and what every caller got before the modes existed.
    pub fn new(operator_private_key: String, token: impl Into<VaultToken>) -> Self {
        Self {
            pool: PixPoolId::ORIGINAL,
            operator_private_key,
            token: token.into(),
            route: Route::Blokli,
            fee_recipient: None,
            shielding: CurvyShielding::Portal,
            submission: CurvySubmission::Operator,
            withdrawal_submission: None,
            relayer_url: None,
            relay_timeout: std::time::Duration::from_secs(120),
            note_source: CurvyNoteSource::Blokli,
            curvy_indexer_url: None,
            direct_shield_settle_grace: DEFAULT_SHIELD_SETTLE_GRACE,
        }
    }

    /// Sets the registry id of the pool this adapter settles for.
    pub fn with_pool(mut self, pool: PixPoolId) -> Self {
        self.pool = pool;
        self
    }

    /// Sets how long a direct shield of unknown outcome is waited for before it is sent again.
    ///
    /// Past the grace, the next funding sends the shield again; a retry within one funding never
    /// does (see [`ShieldResend`]). A portal funding is never sent again, and is reported as
    /// unresolved past the grace instead.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use hopr_strategy::pix::pools::curvy::RsSdkCurvyAdapterConfig;
    ///
    /// let operator_key = String::new();
    /// let config =
    ///     RsSdkCurvyAdapterConfig::new(operator_key, 4).with_direct_shield_settle_grace(Duration::from_secs(300));
    /// assert_eq!(config.direct_shield_settle_grace, Duration::from_secs(300));
    /// ```
    pub fn with_direct_shield_settle_grace(mut self, grace: std::time::Duration) -> Self {
        self.direct_shield_settle_grace = grace;
        self
    }

    /// Selects where the SDK reads notes from; `curvy_indexer_url` is required for
    /// [`CurvyNoteSource::CurvyIndexer`] and validated by the pool before this is reached.
    pub fn with_note_source(mut self, note_source: CurvyNoteSource, curvy_indexer_url: Option<Url>) -> Self {
        self.note_source = note_source;
        self.curvy_indexer_url = curvy_indexer_url;
        self
    }

    /// Applies the pool's configured modes.
    pub fn with_modes(
        mut self,
        shielding: CurvyShielding,
        submission: CurvySubmission,
        relayer_url: Option<Url>,
    ) -> Self {
        self.shielding = shielding;
        self.submission = submission;
        self.relayer_url = relayer_url;
        self
    }

    /// Sets the mode that submits withdrawals alone; `None` inherits [`Self::submission`].
    ///
    /// ```
    /// use hopr_strategy::pix::pools::curvy::{CurvyShielding, CurvySubmission, RsSdkCurvyAdapterConfig};
    ///
    /// // An Exit: allocations relayed, withdrawals signed here.
    /// let exit = RsSdkCurvyAdapterConfig::new(format!("0x{}", "11".repeat(32)), 2)
    ///     .with_modes(CurvyShielding::Direct, CurvySubmission::Relayer, None)
    ///     .with_withdrawal_submission(Some(CurvySubmission::Operator));
    /// assert_eq!(exit.submission, CurvySubmission::Relayer);
    /// assert_eq!(exit.effective_withdrawal_submission(), CurvySubmission::Operator);
    ///
    /// // Unset, both follow `submission`.
    /// let inherited = RsSdkCurvyAdapterConfig::new(format!("0x{}", "11".repeat(32)), 2).with_modes(
    ///     CurvyShielding::Direct,
    ///     CurvySubmission::Relayer,
    ///     None,
    /// );
    /// assert_eq!(inherited.effective_withdrawal_submission(), CurvySubmission::Relayer);
    /// ```
    pub fn with_withdrawal_submission(mut self, mode: Option<CurvySubmission>) -> Self {
        self.withdrawal_submission = mode;
        self
    }

    /// The mode that submits withdrawals: [`Self::withdrawal_submission`] when set, else
    /// [`Self::submission`]. The one place the withdrawal path asks.
    pub fn effective_withdrawal_submission(&self) -> CurvySubmission {
        self.withdrawal_submission.unwrap_or(self.submission)
    }

    fn validate_signer(&self) -> Result<(), RsSdkCurvyAdapterError> {
        if self.submission == CurvySubmission::Operator
            || self.effective_withdrawal_submission() == CurvySubmission::Operator
            || self.shielding == CurvyShielding::Portal
        {
            curvy_abi::address_of(&self.operator_private_key).map_err(|_| {
                RsSdkCurvyAdapterError::InvalidValue(
                    "a valid EVM signing key is required for operator submission, operator withdrawal submission, or \
                     portal shielding"
                        .to_owned(),
                )
            })?;
        }
        Ok(())
    }

    /// Whether this node commits its own pending notes.
    ///
    /// Only when it submits its own proofs. Under [`CurvySubmission::Relayer`] the deployment's
    /// shared batch-prover commits, and the relayer refuses `commitPendingNotes` anyway. A
    /// withdrawal-only override does not change it: commitments are part of the allocation
    /// pipeline, not the withdrawal one.
    pub fn commits_locally(&self) -> bool {
        self.submission == CurvySubmission::Operator
    }
}

/// Polls `fut` to completion without holding a runtime worker.
///
/// The SDK rebuilds the whole committed-notes tree inside its async calls (`sync`), which is
/// serial hashing that would otherwise stall the worker polling it, and with it packet traffic.
/// On a multi-thread runtime the future runs under [`tokio::task::block_in_place`], which hands
/// the worker's core to another thread. On any other runtime flavor (the current-thread runtimes
/// of the tests, where `block_in_place` panics) it is simply awaited.
pub(super) async fn off_runtime_workers<F: std::future::Future>(fut: F) -> F::Output {
    let handle = tokio::runtime::Handle::current();
    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        fut.await
    }
}

/// Errors raised by the rs-sdk bridge.
#[derive(Debug, thiserror::Error)]
pub enum RsSdkCurvyAdapterError {
    #[error(transparent)]
    Sdk(#[from] anyhow::Error),
    #[error(transparent)]
    Relay(#[from] relayer::RelayError),
    #[error(
        "a legacy relayer aggregation lacks saved output notes; preserve this database and recover its intent before \
         spending"
    )]
    IncompleteRelayRecovery,
    #[error("invalid Curvy adapter value: {0}")]
    InvalidValue(String),
    /// No committed note can fund the request.
    ///
    /// Raised before this item's aggregation is built, so it proves that item moved no funds.
    /// When an earlier chunk of the same call already submitted one, [`Self::AfterSubmission`] is
    /// used instead, because then the *call* moved funds even though this item did not.
    #[error("the private pool has no committed note large enough to fund {required} wei")]
    NoFunding { required: u128 },
    /// A failure raised after an aggregation in the same call was submitted, so it does not prove
    /// the call moved no funds.
    ///
    /// `out_of_funding` keeps the exhaustion meaning of a tagged [`Self::NoFunding`], so a pool
    /// running dry is still recognisable by [`super::is_out_of_funding`] after an earlier chunk
    /// submitted.
    #[error("Curvy allocation failed after an earlier chunk was submitted: {source}")]
    AfterSubmission {
        source: anyhow::Error,
        out_of_funding: bool,
    },
    /// A failure with the call's deposits the journal can place: the ones already completed, and the
    /// ones no aggregation ever carried. A failure before the chunk loop (a reconciliation, a conflicting
    /// record, a failed note commit) leaves the latter empty: the deposits waiting behind it keep `error`'s
    /// own class, pending for the pending classes.
    /// `error` keeps its own class: the pool's classifiers look through this wrapper.
    #[error("{error}")]
    WithProgress {
        error: Box<RsSdkCurvyAdapterError>,
        settled: Vec<PixAddressId>,
        unsubmitted: Vec<PixAddressId>,
    },
    /// A failure raised before this call submitted anything, such as a fee lookup the relayer
    /// could not answer, so it proves the call moved no funds.
    #[error("Curvy allocation failed before anything was submitted: {source}")]
    BeforeSubmission {
        source: anyhow::Error,
        out_of_funding: bool,
    },
    #[error("the requested withdrawal is {requested}, but only {available} is stored")]
    InsufficientNotes { requested: u128, available: u128 },
    #[error(
        "the requested withdrawal is {requested}, but the selected whole notes total {selected}; Curvy cannot produce \
         change"
    )]
    InexactWithdrawal { requested: u128, selected: u128 },
    #[error("PIX allocation ID was reused with a different address, scan identity, or amount")]
    ConflictingAllocation,
    #[error("an earlier Curvy allocation has an ambiguous outcome and must be reconciled")]
    AmbiguousAllocation,
    /// Raised before the aggregation was handed to the relayer or the chain, so it moved no funds.
    #[error("the Session of a Curvy allocation closed before it was submitted")]
    AllocationCancelled,
    #[error(
        "Curvy aggregation has {MAX_RELAY_AGGREGATION_ATTEMPTS} unresolved attempts; waiting for an existing attempt \
         to settle"
    )]
    RelayAttemptLimit,
    #[error("waiting for the winning Curvy aggregation outputs to become finalized; all attempts are retained")]
    RelayFinalityPending,
    #[error("cannot confirm Curvy aggregation finality: {0}; all attempts are retained")]
    RelayFinalityUnavailable(String),
    #[error(
        "the shield of {gross} base units (note {note}) was handed to the chain at {} and has not shown yet (the \
         Curvy aggregator does not know its note, or the portal holds no funds); it is looked for again on the next \
         funding, and sent again if it has not shown by {}",
        unix_time(*since),
        unix_time(*resend_after)
    )]
    ShieldSettling {
        note: String,
        gross: u128,
        since: Option<u64>,
        resend_after: Option<u64>,
    },
    #[error(
        "the shield of {gross} base units (note {note}) confirmed in transaction {tx}, but it has not shown yet (the \
         Curvy aggregator has not indexed its note, or the portal's balance is read from behind); it is not sent \
         again within the grace, which ends at {}, and is looked for again on the next funding",
        unix_time(*resend_after)
    )]
    ShieldConfirmedUnindexed {
        note: String,
        gross: u128,
        tx: String,
        /// When the grace ends: what a caller that waits for the shield to show must not outlast.
        resend_after: Option<u64>,
    },
    #[error(
        "the Curvy shield portal {portal} contains {actual} base units instead of the expected {required}; check its \
         balance and the transactions that funded it: the portal's recovery address can reclaim what it holds"
    )]
    UnexpectedShieldFunding {
        portal: String,
        actual: u128,
        required: u128,
    },
    #[error(
        "the Safe's transfer of {gross} base units to the Curvy shield portal {portal} has not shown within the \
         grace (transaction {}, handed to the chain at {}), and is not sent again, since the first copy may still \
         land and a portal holding twice the amount cannot be shielded: check the portal's balance and the \
         transaction; the portal's recovery address can reclaim a portal's funds",
        tx.as_deref().unwrap_or("unknown"),
        unix_time(*since)
    )]
    PortalFundingUnresolved {
        portal: String,
        gross: u128,
        tx: Option<String>,
        since: Option<u64>,
    },
    #[error("funding the Curvy shield portal from the Safe failed: {0}")]
    Funding(String),
    #[error("Blokli does not expose the Curvy deployment: {0}")]
    Discovery(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct StoredNote {
    owner_pub: [String; 2],
    shared_secret: String,
    ephemeral_key: [String; 2],
    view_tag: u16,
    amount: String,
    token: String,
}

impl From<&OwnedNote> for StoredNote {
    fn from(note: &OwnedNote) -> Self {
        Self {
            owner_pub: [fr_to_dec(&note.owner_pub.0), fr_to_dec(&note.owner_pub.1)],
            shared_secret: fr_to_dec(&note.shared_secret),
            ephemeral_key: [fr_to_dec(&note.ephemeral_key.0), fr_to_dec(&note.ephemeral_key.1)],
            view_tag: note.view_tag,
            amount: fr_to_dec(&note.amount),
            token: fr_to_dec(&note.token),
        }
    }
}

impl TryFrom<&StoredNote> for OwnedNote {
    type Error = RsSdkCurvyAdapterError;

    fn try_from(note: &StoredNote) -> Result<Self, Self::Error> {
        let field = |value: &str, name: &str| {
            Bn254Fr::try_from_dec(value)
                .map(Bn254Fr::into_inner)
                .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("{name}: {error}")))
        };
        Ok(Self {
            owner_pub: (
                field(&note.owner_pub[0], "owner x")?,
                field(&note.owner_pub[1], "owner y")?,
            ),
            shared_secret: field(&note.shared_secret, "shared secret")?,
            ephemeral_key: (
                field(&note.ephemeral_key[0], "ephemeral x")?,
                field(&note.ephemeral_key[1], "ephemeral y")?,
            ),
            view_tag: note.view_tag,
            amount: field(&note.amount, "amount")?,
            token: field(&note.token, "token")?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum StoredShieldStage {
    Prepared,
    Funded,
}

/// A relayer submission whose outcome is not yet known.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct StoredRelayIntent {
    intent: String,
    action: String,
    /// What the submission spends, so a resolved intent can be matched to its allocations.
    spend_key: String,
}

/// Everything needed to replay the same proof and recover its private change after a crash.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredRelayAggregation {
    intent: String,
    chain_id: u64,
    aggregator: String,
    max_inputs: usize,
    proof: curvy_abi::curvy_types::Groth16Proof,
    /// The calldata words the proof is bound to, sent as the relayer's `publicSignals`. The
    /// relayer recomputes the proof's commitment from them, so it is not journalled.
    public_signals: Vec<String>,
    request_key: String,
    spend_key: String,
    inputs: Vec<StoredNote>,
    change: StoredNote,
    emitted: Vec<StoredNote>,
    allocation_ids: Vec<[u8; PixAddressId::SIZE]>,
    /// Written before POST. Only a first-attempt rejection can safely release the inputs.
    attempted: bool,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    transaction_hash: Option<String>,
    /// A rejected, forgotten or stalled request needs a fresh proof, but an earlier POST may still land.
    #[serde(default)]
    rebuild: bool,
    #[serde(default)]
    last_status: Option<relayer::RelayStatus>,
    #[serde(default)]
    timeouts_without_progress: u8,
    /// The circuit family version the proof was made for. Records written before circuit versions
    /// load as `None`; the aggregator refuses their proofs.
    #[serde(default)]
    circuit: Option<CircuitRef>,
    /// The relayer refused this proof with a `409`: another submission held the spend. Records
    /// written before the field cannot tell that from a lost response, so they load as `true`.
    #[serde(default = "conflicted_by_default")]
    conflicted: bool,
}

fn conflicted_by_default() -> bool {
    true
}

impl StoredRelayAggregation {
    fn observe_progress(&mut self, status: relayer::RelayStatus, transaction_hash: Option<String>) {
        if self.last_status != Some(status)
            || transaction_hash
                .as_ref()
                .is_some_and(|hash| Some(hash) != self.transaction_hash.as_ref())
        {
            self.timeouts_without_progress = 0;
        }
        self.last_status = Some(status);
        self.transaction_hash = transaction_hash.or(self.transaction_hash.take());
    }
}

/// Accept the single-attempt journal written by earlier versions, including `null`.
fn deserialize_relay_aggregations<'de, D>(deserializer: D) -> Result<Vec<StoredRelayAggregation>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Journal {
        Attempts(Vec<StoredRelayAggregation>),
        Legacy(Option<Box<StoredRelayAggregation>>),
    }
    Ok(match Journal::deserialize(deserializer)? {
        Journal::Attempts(attempts) => attempts,
        Journal::Legacy(attempt) => attempt.into_iter().map(|attempt| *attempt).collect(),
    })
}

/// One self-submitted aggregation, journalled with its private outputs before broadcast.
///
/// The operator path's counterpart to [`StoredRelayAggregation`]. Every attempt for one logical
/// spend uses the same inputs and allocations, so the nullifiers let at most one of them land;
/// the journal keeps each attempt's change and emitted notes until the winner is known, because
/// until then any of them may be the one whose secrets are needed.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredOperatorAggregation {
    chain_id: u64,
    aggregator: String,
    inputs: Vec<StoredNote>,
    change: StoredNote,
    emitted: Vec<StoredNote>,
    allocation_ids: Vec<[u8; PixAddressId::SIZE]>,
}

/// What the relayer says of the attempts older than a refused proof.
enum OlderRelayAttempts {
    /// One was active and has landed: its journal entry and the landed submission.
    Landed(usize, Box<StoredRelayAggregation>, relayer::RelaySubmission),
    /// None is active and these have failed since the journal last heard of them, with their request ids.
    NewlyFailed(Vec<(usize, String)>),
    Unsettled,
}

#[derive(Debug)]
struct RelayAggregationOutcome {
    request_id: Option<String>,
    transaction_hash: Option<String>,
    allocations: usize,
}

/// A direct shield in flight.
///
/// Fewer stages than [`StoredShield`]: nothing is funded ahead of time, so there is no
/// funded-but-not-shielded window to resume from. The record exists so that a crash between
/// submitting and observing the note does not shield twice — the chain is searched for the note,
/// at any amount the vault's fees gave it, before a resubmission.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredDirectShield {
    note: StoredNote,
    gross: String,
    /// How far the Safe's transaction got; see [`ShieldSubmission`].
    #[serde(default)]
    submission: ShieldSubmission,
    /// The note index's head when the shield was journalled: no earlier block can hold its note.
    /// `None`, also for a journal without the field, searches the whole index.
    #[serde(default)]
    from_block: Option<u64>,
}

/// What the journal knows of the Safe's transaction for a direct shield in flight.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum ShieldSubmission {
    /// Not known: handed to the chain at `since` (Unix seconds) with no outcome recorded, or from a
    /// journal that predates this record, where `since` is unknown. Resumed by looking at the chain
    /// first; if the note is not there, the transaction is given `direct_shield_settle_grace` from
    /// `since` to land before it is sent again.
    Unknown {
        #[serde(default)]
        since: Option<u64>,
    },
    /// Refused before it was broadcast, or rejected by the chain: the float did not move, and
    /// sending is safe.
    NotSubmitted,
    /// Confirmed on chain at `at` (Unix seconds), which means the Safe's inner call succeeded: the
    /// shield took effect, and it is not sent again while the aggregator may still be indexing its
    /// note — for `direct_shield_settle_grace` from `at`. That bound exists because the connector
    /// reports a failed inner call only when Blokli fills in the Safe's execution result; without
    /// it, a failed shield looks confirmed and its note never appears. Past the grace, or with no
    /// `at` (a journal from before it was recorded), the shield is treated as a failed inner call
    /// and sent again.
    Submitted {
        tx: String,
        #[serde(default)]
        at: Option<u64>,
    },
}

impl Default for ShieldSubmission {
    fn default() -> Self {
        Self::Unknown { since: None }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredShield {
    note: StoredNote,
    gross: String,
    recovery: String,
    portal_address: String,
    stage: StoredShieldStage,
    /// How far the Safe's transfer to the portal got, which a pre-upgrade journal reads as
    /// unknown; see [`ShieldSubmission`], whose rules apply with "the portal holds `gross`" in
    /// place of "the aggregator knows the note".
    #[serde(default)]
    submission: ShieldSubmission,
    /// As [`StoredDirectShield::from_block`].
    #[serde(default)]
    from_block: Option<u64>,
    /// The portal deployment's transaction once it confirmed. From then on the note is only looked
    /// for: deploying the same portal again reverts.
    #[serde(default)]
    deployed: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum StoredAllocationStage {
    Prepared,
    Completed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct StoredAllocation {
    id: [u8; PixAddressId::SIZE],
    address: [u8; 32],
    #[serde(default)]
    scan_key: Vec<u8>,
    amount: String,
    stage: StoredAllocationStage,
}

impl StoredAllocation {
    fn recipient(
        address: &BjjPublicKey,
        scan_key: CurvyScanPublicKey,
    ) -> Result<ScanRecipient, RsSdkCurvyAdapterError> {
        let owner = bjj_point(address).map_err(|error| RsSdkCurvyAdapterError::InvalidValue(error.to_owned()))?;
        // Curvy addresses the recipient by affine coordinates, so both compressed
        // halves of the advertised scan identity are decompressed here.
        let (big_k, big_v) = scan_public_key_dec(&scan_key).map_err(RsSdkCurvyAdapterError::InvalidValue)?;
        let viewer = ViewerIdentity::new(big_k, big_v)?;
        Ok(ScanRecipient::new(viewer, owner.as_tuple()))
    }

    /// The same recipient and base-unit amount passed to the original aggregation prover.
    fn prover_allocation(&self) -> Result<(ScanRecipient, u128), RsSdkCurvyAdapterError> {
        let address = BjjPublicKey::try_from(self.address.as_slice())
            .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(error.to_string()))?;
        let scan_key = CurvyScanPublicKey::try_from(self.scan_key.as_slice())
            .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(error.to_string()))?;
        let amount = self
            .amount
            .parse::<u128>()
            .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(error.to_string()))?;
        Ok((Self::recipient(&address, scan_key)?, amount))
    }

    fn new(
        id: PixAddressId,
        address: &BjjPublicKey,
        scan_key: CurvyScanPublicKey,
        amount: HoprBalance,
    ) -> Result<Self, RsSdkCurvyAdapterError> {
        let scan_key: [u8; hopr_api::types::crypto::prelude::CURVY_SCAN_PUBLIC_KEY_SIZE] = scan_key.into();
        Ok(Self {
            id: id_bytes(&id),
            address: address
                .as_ref()
                .try_into()
                .map_err(|_| RsSdkCurvyAdapterError::InvalidValue("BJJ address must be 32 bytes".to_owned()))?,
            scan_key: scan_key.to_vec(),
            amount: amount.amount().to_string(),
            stage: StoredAllocationStage::Prepared,
        })
    }

    fn matches(&self, address: &BjjPublicKey, scan_key: CurvyScanPublicKey, amount: HoprBalance) -> bool {
        let scan_key: [u8; hopr_api::types::crypto::prelude::CURVY_SCAN_PUBLIC_KEY_SIZE] = scan_key.into();
        self.address.as_slice() == address.as_ref()
            && self.scan_key == scan_key
            && self.amount == amount.amount().to_string()
    }
}

impl StoredShield {
    fn prepared(&self) -> Result<PreparedDeposit, RsSdkCurvyAdapterError> {
        let gross = self
            .gross
            .parse()
            .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("shield gross: {error}")))?;
        Ok(PreparedDeposit::from_recovery_parts(
            OwnedNote::try_from(&self.note)?,
            gross,
            self.recovery.clone(),
            self.portal_address.clone(),
        ))
    }
}

/// The node's Curvy identity: the stealth private keys `(k, v)` the spender account is derived
/// from. Generated once, then persisted.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredSpender {
    k: String,
    v: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SdkState {
    /// The spender identity, sealed under the PIX recovery password: hex of what
    /// [`RedbCurvySdkStore::set_spender`] produced. Read through [`RedbCurvySdkStore::spender`].
    #[serde(default)]
    sealed_spender: Option<String>,
    /// Read only for the atomic migration of databases written while the identity was stored in
    /// the clear; [`RedbCurvySdkStore::load`] seals it and the clear copy is never written again.
    #[serde(default, rename = "spender", skip_serializing)]
    legacy_spender: Option<StoredSpender>,
    funding: Vec<StoredNote>,
    /// Emitted notes that must be committed before their change can fund another allocation.
    pending: Vec<StoredNote>,
    /// Set after an ambiguous aggregation to prevent accidental double spending.
    ambiguous_allocation: bool,
    #[serde(default)]
    ambiguous_inputs: Vec<StoredNote>,
    #[serde(default)]
    ambiguous_change: Option<StoredNote>,
    #[serde(default)]
    ambiguous_emitted: Vec<StoredNote>,
    #[serde(default)]
    shield_in_flight: Option<StoredShield>,
    #[serde(default)]
    direct_shield_in_flight: Option<StoredDirectShield>,
    /// Relayer submissions whose outcome we have not confirmed, keyed by our own intent id.
    ///
    /// Written *before* the submission is sent, which is what makes a lost response
    /// recoverable: the relayer can be asked what became of an intent it may never have
    /// received, where a `requestId` we never saw would tell us nothing.
    #[serde(default)]
    relay_intents: Vec<StoredRelayIntent>,
    /// Competing proofs for one logical spend, all using the same inputs and allocations.
    #[serde(
        default,
        alias = "relay_aggregation",
        deserialize_with = "deserialize_relay_aggregations"
    )]
    relay_aggregations: Vec<StoredRelayAggregation>,
    /// Read only for atomic migration of databases written before the keyed table.
    #[serde(default, rename = "allocations", skip_serializing)]
    legacy_allocations: Vec<StoredAllocation>,
    #[serde(default)]
    ambiguous_allocation_ids: Vec<[u8; PixAddressId::SIZE]>,
    /// Self-submitted aggregations whose outcome is not yet known; see
    /// [`StoredOperatorAggregation`].
    #[serde(default)]
    operator_aggregations: Vec<StoredOperatorAggregation>,
}

#[derive(Clone)]
struct RedbCurvySdkStore {
    db: Arc<redb::Database>,
    sealer: Sealer,
    /// How many of the next saves fail, as a full disk would: the only way a test reaches a
    /// journal write that did not go through. Shared by the store's clones.
    #[cfg(test)]
    failing_saves: Arc<std::sync::atomic::AtomicUsize>,
}

impl RedbCurvySdkStore {
    fn new(state: &RedbCurvyDepositState) -> Result<Self, RsSdkCurvyAdapterError> {
        let db = state.shared_database();
        let write = db.begin_write().map_err(db_error)?;
        write.open_table(SDK_STATE_TABLE).map_err(db_error)?;
        write.open_table(SDK_ALLOCATIONS_TABLE).map_err(db_error)?;
        write.commit().map_err(db_error)?;
        Ok(Self {
            db,
            sealer: state.sealer(),
            #[cfg(test)]
            failing_saves: Default::default(),
        })
    }

    /// The spender identity `state` carries, opened; `None` until one was generated.
    fn spender(&self, state: &SdkState) -> Result<Option<StoredSpender>, RsSdkCurvyAdapterError> {
        state
            .sealed_spender
            .as_deref()
            .map(|sealed| {
                let sealed = const_hex::decode(sealed).map_err(|error| {
                    RsSdkCurvyAdapterError::InvalidValue(format!("sealed spender identity: {error}"))
                })?;
                let opened = self.sealer.open(SPENDER_AAD, &sealed).map_err(|error| {
                    RsSdkCurvyAdapterError::InvalidValue(format!("sealed spender identity: {error}"))
                })?;
                serde_json::from_slice(&opened)
                    .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("sealed spender identity: {error}")))
            })
            .transpose()
    }

    /// Seals `spender` into `state`; durable once `state` is saved.
    fn set_spender(&self, state: &mut SdkState, spender: &StoredSpender) -> Result<(), RsSdkCurvyAdapterError> {
        let encoded = serde_json::to_vec(spender).map_err(anyhow::Error::new)?;
        let sealed = self
            .sealer
            .seal(SPENDER_AAD, &encoded)
            .map_err(|error| RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("sealing the spender identity: {error}")))?;
        state.sealed_spender = Some(const_hex::encode(sealed));
        Ok(())
    }

    fn load(&self) -> Result<SdkState, RsSdkCurvyAdapterError> {
        let mut state: SdkState = {
            let read = self.db.begin_read().map_err(db_error)?;
            let table = read.open_table(SDK_STATE_TABLE).map_err(db_error)?;
            table
                .get(SDK_STATE_KEY)
                .map_err(db_error)?
                .map(|value| serde_json::from_slice(&value.value()).map_err(anyhow::Error::new))
                .transpose()?
                .unwrap_or_default()
        };
        let legacy = std::mem::take(&mut state.legacy_allocations);
        let legacy_spender = std::mem::take(&mut state.legacy_spender);
        if let Some(spender) = &legacy_spender
            && state.sealed_spender.is_none()
        {
            self.set_spender(&mut state, spender)?;
        }
        if !legacy.is_empty() || legacy_spender.is_some() {
            // The records, the sealed identity and the removal of the clear copies become
            // durable together. "Removal" from the live state only: the pages the clear
            // identity sat in are freed, not overwritten (see the `state` module docs).
            self.save_update(&state, &legacy, &[])?;
            if legacy_spender.is_some() {
                tracing::info!("sealed the Curvy spender identity of a pre-sealing state database");
            }
        }
        Ok(state)
    }

    fn allocation(&self, id: &[u8; PixAddressId::SIZE]) -> Result<Option<StoredAllocation>, RsSdkCurvyAdapterError> {
        let read = self.db.begin_read().map_err(db_error)?;
        let table = read.open_table(SDK_ALLOCATIONS_TABLE).map_err(db_error)?;
        Ok(table
            .get(*id)
            .map_err(db_error)?
            .map(|value| serde_json::from_slice(&value.value()).map_err(anyhow::Error::new))
            .transpose()?)
    }

    fn completed_allocations(
        &self,
        ids: &[[u8; PixAddressId::SIZE]],
    ) -> Result<Vec<StoredAllocation>, RsSdkCurvyAdapterError> {
        ids.iter()
            .map(|id| {
                let mut allocation = self.allocation(id)?.ok_or_else(|| {
                    RsSdkCurvyAdapterError::InvalidValue("missing prepared allocation record".to_owned())
                })?;
                allocation.stage = StoredAllocationStage::Completed;
                Ok(allocation)
            })
            .collect()
    }

    fn save(&self, state: &SdkState) -> Result<(), RsSdkCurvyAdapterError> {
        self.save_update(state, &[], &[])
    }

    fn save_update(
        &self,
        state: &SdkState,
        allocations: &[StoredAllocation],
        remove: &[[u8; PixAddressId::SIZE]],
    ) -> Result<(), RsSdkCurvyAdapterError> {
        #[cfg(test)]
        if self
            .failing_saves
            .try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |left| left.checked_sub(1),
            )
            .is_ok()
        {
            return Err(db_error("the test failed this save"));
        }
        let encoded = serde_json::to_vec(state).map_err(anyhow::Error::new)?;
        let write = self.db.begin_write().map_err(db_error)?;
        {
            let mut table = write.open_table(SDK_STATE_TABLE).map_err(db_error)?;
            table.insert(SDK_STATE_KEY, encoded).map_err(db_error)?;
            let mut records = write.open_table(SDK_ALLOCATIONS_TABLE).map_err(db_error)?;
            for allocation in allocations {
                let encoded = serde_json::to_vec(allocation).map_err(anyhow::Error::new)?;
                records.insert(allocation.id, encoded).map_err(db_error)?;
            }
            for id in remove {
                records.remove(*id).map_err(db_error)?;
            }
        }
        write.commit().map_err(db_error)?;
        Ok(())
    }

    fn reset(&self, state: &SdkState) -> Result<(), RsSdkCurvyAdapterError> {
        let encoded = serde_json::to_vec(state).map_err(anyhow::Error::new)?;
        let write = self.db.begin_write().map_err(db_error)?;
        write.delete_table(SDK_ALLOCATIONS_TABLE).map_err(db_error)?;
        write.open_table(SDK_ALLOCATIONS_TABLE).map_err(db_error)?;
        write
            .open_table(SDK_STATE_TABLE)
            .map_err(db_error)?
            .insert(SDK_STATE_KEY, encoded)
            .map_err(db_error)?;
        write.commit().map_err(db_error)?;
        Ok(())
    }
}

/// An [`Identity`] from the public keys the gateway spells out: `S`, `V` and the BabyJubJub owner
/// key, each `"x.y"` decimal — the spelling `Identity` uses for its meta-keys. `who` names the
/// key in errors.
fn stealth_identity(keys: &relayer::CurvyPublicKeys, who: &str) -> Result<Identity, RsSdkCurvyAdapterError> {
    let (x, y) = keys.bjj_public_key.split_once('.').ok_or_else(|| {
        RsSdkCurvyAdapterError::InvalidValue(format!("{who} {:?} is not an `x.y` point", keys.bjj_public_key))
    })?;
    let coordinate = |value: &str, name: &str| {
        Bn254Fr::try_from_dec(value)
            .map(Bn254Fr::into_inner)
            .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("{who} {name}: {error}")))
    };
    Ok(Identity {
        big_k: keys.spend_public_key.clone(),
        big_v: keys.view_public_key.clone(),
        bjj_pub: (coordinate(x, "x")?, coordinate(y, "y")?),
    })
}

impl RsSdkCurvyAdapterError {
    /// The failure itself, seen through the batch progress [`Self::WithProgress`] carries.
    pub(crate) fn class(&self) -> &Self {
        match self {
            Self::WithProgress { error, .. } => error,
            other => other,
        }
    }
}

/// Marks an otherwise fund-free-looking error as following a submission in the same call.
///
/// An error that is already unambiguously not fund-free is left alone, so its own variant still
/// tells the caller what happened.
pub(crate) fn tag_after_submission(error: RsSdkCurvyAdapterError) -> RsSdkCurvyAdapterError {
    let (fund_free_looking, out_of_funding) = match &error {
        RsSdkCurvyAdapterError::NoFunding { .. } => (true, true),
        RsSdkCurvyAdapterError::AllocationCancelled => (true, false),
        RsSdkCurvyAdapterError::BeforeSubmission { out_of_funding, .. } => (true, *out_of_funding),
        RsSdkCurvyAdapterError::Sdk(inner) => (super::is_pre_submission_refusal(&inner.to_string()), false),
        _ => (false, false),
    };
    if fund_free_looking {
        RsSdkCurvyAdapterError::AfterSubmission {
            source: anyhow::anyhow!("{error}"),
            out_of_funding,
        }
    } else {
        error
    }
}

fn before_submission(error: RsSdkCurvyAdapterError) -> RsSdkCurvyAdapterError {
    RsSdkCurvyAdapterError::BeforeSubmission {
        source: error.into(),
        out_of_funding: false,
    }
}

fn relay_error(error: relayer::RelayError) -> RsSdkCurvyAdapterError {
    RsSdkCurvyAdapterError::Relay(error)
}

/// A random v4 UUID, which is the only shape the relayer accepts for an intent id.
///
/// Hand-rolled rather than pulling in a crate for one call site: this needs no parsing, no
/// formatting variants and no ordering, only 122 random bits in the documented layout.
fn uuid_v4() -> String {
    let mut bytes = hopr_api::types::crypto_random::random_bytes::<16>();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn db_error(error: impl std::fmt::Display) -> RsSdkCurvyAdapterError {
    RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!(error.to_string()))
}

/// The Curvy deployment behind a Blokli endpoint, read from `chain_info` rather than configured.
#[derive(Clone, Debug)]
pub struct CurvyChainEndpoints {
    pub aggregator: String,
    /// The entry-portal factory, absent on a portal-less deployment.
    ///
    /// `None` when Blokli does not name one, or names the zero address — which is exactly how a
    /// direct-shield-only deployment is configured (`portalFactory` left at `address(0)`, making
    /// `portalShield` permanently unreachable). Required only for
    /// [`CurvyShielding::Portal`].
    pub portal_factory: Option<String>,
    /// The vault, which pulls a shield's funds from whoever calls the aggregator.
    pub vault: String,
    /// The shield router a direct shield is `send` to. `None` when Blokli does not name one — it
    /// names it only once it has found code at the router's canonical address.
    pub shield_router: Option<String>,
    pub token_address: String,
    pub chain_id: u64,
    /// The HOPR network's name, which the pool [registry](crate::pix::registry) keys deployments by.
    pub network: String,
}

impl CurvyChainEndpoints {
    /// Reads the Curvy contract addresses, the chain id and the network's name from Blokli.
    pub async fn discover<C: BlokliQueryClient + Send + Sync>(client: &C) -> Result<Self, RsSdkCurvyAdapterError> {
        let chain_info = client
            .query_chain_info()
            .await
            .map_err(|error| RsSdkCurvyAdapterError::Discovery(error.to_string()))?;
        let contracts: std::collections::HashMap<String, String> =
            serde_json::from_str(&chain_info.contract_addresses.0)
                .map_err(|error| RsSdkCurvyAdapterError::Discovery(format!("contract address map: {error}")))?;
        let contract = |name: &str| {
            contracts
                .get(name)
                .cloned()
                .ok_or_else(|| RsSdkCurvyAdapterError::Discovery(format!("no `{name}` contract in chain_info")))
        };
        // A named-but-zero address is how a portal-less deployment states "no factory", so it
        // is folded into the same `None` as an absent key rather than being carried as a
        // plausible-looking address that every call to it would silently fail against.
        let optional_contract = |name: &str| contracts.get(name).filter(|address| !is_zero_address(address)).cloned();
        Ok(Self {
            aggregator: contract("curvy_aggregator")?,
            portal_factory: optional_contract("curvy_portal_factory"),
            vault: contract("curvy_vault")?,
            shield_router: optional_contract("curvy_shield_router"),
            token_address: contract("token")?,
            chain_id: u64::try_from(chain_info.chain_id)
                .map_err(|_| RsSdkCurvyAdapterError::Discovery("negative chain id".to_owned()))?,
            network: chain_info.network.clone(),
        })
    }
}

/// Whether a hex address string is the zero address, ignoring case and an optional `0x`.
fn is_zero_address(address: &str) -> bool {
    let trimmed = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
        .unwrap_or(address);
    !trimmed.is_empty() && trimmed.chars().all(|c| c == '0')
}

impl CurvyChainEndpoints {
    /// The shield router, or a diagnostic saying why a direct shield cannot run without it.
    pub fn require_shield_router(&self) -> Result<&str, RsSdkCurvyAdapterError> {
        self.shield_router.as_deref().ok_or_else(|| {
            RsSdkCurvyAdapterError::Discovery(
                "Blokli names no Curvy shield router (`curvy_shield_router`), so `shielding: direct` cannot run: the \
                 router is not deployed on this network, or this Blokli predates it. Nothing was sent — a `send` to \
                 an undeployed router would strand the float."
                    .to_owned(),
            )
        })
    }

    /// The portal factory, or a diagnostic naming the mode that needs it.
    pub fn require_portal_factory(&self) -> Result<&str, RsSdkCurvyAdapterError> {
        self.portal_factory.as_deref().ok_or_else(|| {
            RsSdkCurvyAdapterError::Discovery(
                "this Curvy deployment has no entry-portal factory, so `shielding: portal` cannot work against it; \
                 use `shielding: direct`"
                    .to_owned(),
            )
        })
    }
}

/// The HTTP client for the SDK's [`curvy_chain_blokli::BlokliChain`] under a DNS override:
/// `BlokliChain::new`'s 30 s timeout, with the URL's host pinned to `addr`.
pub(super) fn blokli_http_client(url: &Url, addr: std::net::SocketAddr) -> anyhow::Result<reqwest::Client> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("the Blokli DNS override needs a host in the Blokli URL"))?;
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .resolve(host, addr)
        .build()
        .map_err(|error| anyhow::anyhow!("could not build the Curvy pool's Blokli HTTP client: {error}"))
}

/// Constructs a Curvy client whose reads and submissions go through `blokli`, except the note
/// index the SDK rebuilds its tree from, which `notes` serves (the adapter passes
/// `CachedBlokliNotes` or [`CurvyNoteSource::CurvyIndexer`]'s client).
pub fn blokli_curvy_client(
    blokli: Arc<curvy_chain_blokli::BlokliChain>,
    endpoints: &CurvyChainEndpoints,
    notes: Arc<dyn curvy_chain_api::NoteIndexSource>,
) -> Arc<CurvyClient> {
    Arc::new(CurvyClient::new(
        blokli.clone(),
        blokli.clone(),
        notes,
        blokli.clone(),
        blokli.clone(),
        blokli.clone(),
        blokli,
        endpoints.aggregator.clone(),
        // The SDK still wants a factory address. On a portal-less deployment there is none, and
        // the zero address is the honest stand-in: every portal call would revert anyway, and
        // `require_portal_factory` is what stops one being attempted.
        endpoints
            .portal_factory
            .clone()
            .unwrap_or_else(|| format!("0x{}", "0".repeat(40))),
        endpoints.chain_id,
    ))
}

/// Concrete [`CurvySdkAdapter`] backed directly by `curvy-sdk`.
///
/// The Curvy client is built on first use rather than at construction, because learning the
/// deployment's contract addresses is a query and construction is synchronous.
pub struct RsSdkCurvyAdapter<C> {
    blokli: Arc<C>,
    blokli_url: String,
    /// `pub(super)` so the pool's wiring tests can read the modes back out of a built adapter.
    pub(super) config: RsSdkCurvyAdapterConfig,
    funder: PortalFunder,
    /// Present only for [`CurvyShielding::Direct`]; the portal path never uses it.
    shielder: Option<DirectShielder>,
    /// Present whenever either effective mode is [`CurvySubmission::Relayer`].
    pub(super) relay: Option<Arc<RelayClient>>,
    store: RedbCurvySdkStore,
    state: Arc<parking_lot::Mutex<SdkState>>,
    spender: Account,
    client: tokio::sync::OnceCell<(Arc<CurvyClient>, CurvyChainEndpoints)>,
    /// Serialises everything that submits a transaction or spends a note.
    chain: Arc<tokio::sync::Mutex<()>>,
    /// Prevent repeated funding calls from downloading the notes tree in a tight loop.
    next_relay_finality_check: parking_lot::Mutex<Option<tokio::time::Instant>>,
    /// A caller-built client for the Curvy indexer; `None` builds the default one.
    indexer_http: Option<reqwest::Client>,
    /// A client for the SDK's Blokli chain; `None` lets `BlokliChain::new` build its own.
    pub(super) blokli_http: Option<reqwest::Client>,
    /// Set once by the embedder; unset, every allocation runs to its end.
    deposit_cancel: std::sync::OnceLock<crate::pix::strategy::PixDepositCancel>,
}

impl<C> RsSdkCurvyAdapter<C>
where
    C: BlokliQueryClient + Send + Sync + 'static,
{
    /// This adapter's Blokli client as a
    /// [`SweepGasPriceSource`](crate::pix::strategy::SweepGasPriceSource).
    ///
    /// The same `Arc` the rest of the adapter reads through, so a gas-aware sweep deferral sees the
    /// price over the pool's own endpoint and DNS override rather than a second connection.
    pub(super) fn sweep_gas_price_source(&self) -> Arc<dyn crate::pix::strategy::SweepGasPriceSource> {
        Arc::new(crate::pix::strategy::BlokliSweepGasPrice::new(Arc::clone(&self.blokli)))
    }

    /// Creates the bridge, loading — or generating and persisting — the node's Curvy identity.
    pub fn new(
        blokli: Arc<C>,
        blokli_url: impl Into<String>,
        config: RsSdkCurvyAdapterConfig,
        funder: PortalFunder,
        shielder: Option<DirectShielder>,
        relay: Option<Arc<RelayClient>>,
        state: &RedbCurvyDepositState,
    ) -> Result<Self, RsSdkCurvyAdapterError> {
        config.validate_signer()?;
        let store = RedbCurvySdkStore::new(state)?;
        let mut persisted = store.load()?;
        let spender = match store.spender(&persisted)? {
            Some(spender) => Account::from_meta_keys(&full_width_key(&spender.k), &full_width_key(&spender.v))?,
            None => {
                let (k, v, ..) =
                    stealth::new_meta().map_err(|error| RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("{error}")))?;
                let (k, v) = (full_width_key(&k), full_width_key(&v));
                let spender = Account::from_meta_keys(&k, &v)?;
                store.set_spender(&mut persisted, &StoredSpender { k, v })?;
                store.save(&persisted)?;
                tracing::info!("generated this node's Curvy spender identity");
                spender
            }
        };
        // The SDK's chain adapter appends `/graphql` to whatever it is given, and a doubled slash
        // is a 404 on Blokli — so the base is normalised here rather than trusting every caller.
        let blokli_url = blokli_url.into().trim_end_matches('/').to_owned();
        Ok(Self {
            blokli,
            blokli_url,
            config,
            funder,
            shielder,
            relay,
            store,
            state: Arc::new(parking_lot::Mutex::new(persisted)),
            spender,
            client: tokio::sync::OnceCell::new(),
            chain: Arc::new(tokio::sync::Mutex::new(())),
            next_relay_finality_check: parking_lot::Mutex::new(None),
            indexer_http: None,
            blokli_http: None,
            deposit_cancel: std::sync::OnceLock::new(),
        })
    }

    /// Routes the Curvy indexer's requests through `http` instead of a default client.
    pub(super) fn with_indexer_http_client(mut self, http: Option<reqwest::Client>) -> Self {
        self.indexer_http = http;
        self
    }

    /// Routes the SDK's Blokli chain through `http`, for the Blokli DNS override.
    pub(super) fn with_blokli_http_client(mut self, http: reqwest::Client) -> Self {
        self.blokli_http = Some(http);
        self
    }

    /// Stops a closed Session's allocations at the safe points before submission.
    pub(crate) fn attach_deposit_cancel(&self, cancel: crate::pix::strategy::PixDepositCancel) {
        if self.deposit_cancel.set(cancel).is_err() {
            tracing::warn!("a second pix deposit cancel attached to the Curvy adapter; it keeps the first");
        }
    }

    /// Whether any of `ids` belongs to a closed Session.
    fn allocations_cancelled(&self, ids: &[[u8; PixAddressId::SIZE]]) -> bool {
        let Some(cancel) = self.deposit_cancel.get() else {
            return false;
        };
        ids.iter()
            .any(|id| PixAddressId::try_from(&id[..]).is_ok_and(|id| cancel.is_session_cancelled(&id.session_id())))
    }

    async fn client(&self) -> Result<&(Arc<CurvyClient>, CurvyChainEndpoints), RsSdkCurvyAdapterError> {
        self.client
            .get_or_try_init(|| async {
                let endpoints = CurvyChainEndpoints::discover(self.blokli.as_ref()).await?;
                // Before anything is built on the deployment: a pool must not run under an id
                // that the registry binds to another deployment on this network.
                crate::pix::registry::verify_deployment(
                    self.config.pool,
                    &endpoints.network,
                    endpoints.chain_id,
                    &endpoints.aggregator,
                )
                .map_err(|error| {
                    tracing::error!(%error, pool = %self.config.pool, "the Curvy deployment is not the one registered for this pool id");
                    RsSdkCurvyAdapterError::Discovery(error.to_string())
                })?;
                tracing::info!(
                    pool = %self.config.pool,
                    network = %endpoints.network,
                    aggregator = %endpoints.aggregator,
                    portal_factory = endpoints.portal_factory.as_deref().unwrap_or("<none: direct-shield only>"),
                    shield_router = endpoints.shield_router.as_deref().unwrap_or("<none: no direct shielding>"),
                    vault = %endpoints.vault,
                    token = %endpoints.token_address,
                    chain_id = endpoints.chain_id,
                    "discovered the Curvy deployment through Blokli"
                );
                let chain = Arc::new(match &self.blokli_http {
                    Some(http) => curvy_chain_blokli::BlokliChain::with_client(self.blokli_url.clone(), http.clone()),
                    None => curvy_chain_blokli::BlokliChain::new(self.blokli_url.clone()),
                });
                let notes: Arc<dyn curvy_chain_api::NoteIndexSource> = match self.config.note_source {
                    CurvyNoteSource::Blokli => {
                        notes_cache::CachedBlokliNotes::new_prefetched(chain.clone(), Arc::clone(&self.blokli))
                    }
                    CurvyNoteSource::CurvyIndexer => {
                        let url = self.config.curvy_indexer_url.clone().ok_or_else(|| {
                            RsSdkCurvyAdapterError::InvalidValue(
                                "`note_source: curvy_indexer` needs `curvy_indexer_url`".to_owned(),
                            )
                        })?;
                        let api = match &self.indexer_http {
                            Some(http) => indexer::HttpSyncApi::with_http_client(
                                url,
                                http.clone(),
                                super::INDEXER_REQUEST_TIMEOUT,
                            ),
                            None => indexer::HttpSyncApi::new(url, super::INDEXER_REQUEST_TIMEOUT)
                                .map_err(RsSdkCurvyAdapterError::InvalidValue)?,
                        };
                        tracing::info!(
                            chain_id = endpoints.chain_id,
                            "reading Curvy notes from Curvy's indexer"
                        );
                        Arc::new(indexer::CurvyIndexerNotes(indexer::CurvyIndexerClient::new(
                            api,
                            Arc::new(endpoints.chain_id),
                        )))
                    }
                };
                let client = blokli_curvy_client(chain, &endpoints, notes);
                Ok((client, endpoints))
            })
            .await
    }

    /// The vault token id every note of this pool carries, looked up the first time it is needed
    /// when the operator did not state one.
    async fn token(&self) -> Result<u64, RsSdkCurvyAdapterError> {
        if let Some(token) = self.config.token.get() {
            return Ok(token);
        }
        // The lookup matches on the token the Safe holds, which discovery has already read.
        let (_, endpoints) = self.client().await?;
        self.config
            .token
            .resolve_for(&endpoints.token_address)
            .await
            .map_err(RsSdkCurvyAdapterError::Discovery)
    }

    /// Shields without an entry portal, paid by whatever account the [`DirectShielder`] drives —
    /// the node's Safe.
    ///
    /// Takes the chain lock, held by the caller, so that the submission can keep it past this
    /// future being dropped.
    ///
    /// The note is journalled **before** submission, and so is how far the Safe's transaction got
    /// ([`ShieldSubmission`]): a journalled note is looked for on chain before it would be shielded
    /// again, a transaction that was submitted is never sent again, and one that was refused or
    /// reverted is. The submission itself runs to the end of its journalling in a task of its own,
    /// so that dropping this future cannot leave a submitted transaction journalled as unknown.
    async fn direct_shield(
        &self,
        requested: u128,
        chain: tokio::sync::OwnedMutexGuard<()>,
        resend: ShieldResend,
    ) -> Result<Vec<TxLedger>, RsSdkCurvyAdapterError> {
        let Some(shielder) = self.shielder.clone() else {
            return Err(RsSdkCurvyAdapterError::InvalidValue(
                "direct shielding was selected but the pool was built without a shielder".to_owned(),
            ));
        };
        let (client, endpoints) = self.client().await?;

        // Resume an in-flight shield rather than preparing a second one: the note is
        // deterministic in its inputs, but a fresh `prepare_direct_shield` would seal a new one.
        //
        // The router and token checks come before anything is prepared or journalled, but only
        // once a journalled note has been checked against the chain: a shield that landed under
        // an earlier version, or against a Blokli that predates the router, needs no router to be
        // recorded, and refusing it here would leave it journalled for good.
        //
        // The journalled amount is authoritative for a shield in flight: the requested one only
        // sizes a new shield. Holding the two to each other would wedge funding for good after a
        // crash followed by a change of the configured top-up.
        let mut router: Option<Address> = None;
        let in_flight = self.state.lock().direct_shield_in_flight.clone();
        let (gross, prepared, submission, from_block) = match in_flight {
            Some(stored) => {
                let journalled = stored.gross.parse::<u128>().map_err(|error| {
                    RsSdkCurvyAdapterError::InvalidValue(format!("journalled direct shield amount: {error}"))
                })?;
                if journalled != requested {
                    tracing::warn!(
                        %requested,
                        %journalled,
                        "resuming the journalled direct shield with its own amount; the requested amount applies to the next funding"
                    );
                }
                let note = OwnedNote::try_from(&stored.note)?;
                (
                    journalled,
                    PreparedDirectShield::from_recovery_parts(note, journalled),
                    stored.submission,
                    stored.from_block,
                )
            }
            None => {
                router = Some(self.shield_router_checked(endpoints).await?);
                let from_block = Self::shield_search_start(client).await;
                let prepared = client
                    .prepare_direct_shield(&self.spender, requested, self.token().await?)
                    .await?;
                let mut state = self.state.lock();
                state.direct_shield_in_flight = Some(StoredDirectShield {
                    note: StoredNote::from(&prepared.note),
                    gross: requested.to_string(),
                    submission: ShieldSubmission::NotSubmitted,
                    from_block,
                });
                self.store.save(&state)?;
                (requested, prepared, ShieldSubmission::NotSubmitted, from_block)
            }
        };

        // The chain lock, from here to the end: the submission task hands it back, and what
        // follows — recording the funding note and committing it — needs it held, or a concurrent
        // allocation could select a note that is not committed yet.
        let mut held = Some(chain);

        // A note the aggregator already holds was shielded by an earlier attempt whose outcome was
        // not recorded. Shielding again would spend the float twice. It may hold it at another
        // amount: see `landed_shield`.
        let first = Self::landed_shield(client, &prepared.note, gross, ShieldKind::Direct, from_block).await?;
        let mut observed = Some(first).filter(|landed| !landed.is_empty());
        if observed.is_none() {
            match &submission {
                ShieldSubmission::NotSubmitted => {}
                // Confirmed on chain, so the shield took effect and is never sent again; the
                // aggregator indexes it when it does, and the next funding reads again.
                ShieldSubmission::Submitted { tx, at } => {
                    let grace = self.config.direct_shield_settle_grace.as_secs();
                    // A clock that cannot be read cannot say the grace is over, and a retry within
                    // a funding never decides that it is.
                    if resend == ShieldResend::ObserveOnly
                        || at.is_some_and(|at| unix_now().is_none_or(|now| now < at.saturating_add(grace)))
                    {
                        return Err(RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
                            note: note_id(&prepared.note),
                            gross,
                            tx: tx.clone(),
                            resend_after: at.map(|at| at.saturating_add(grace)),
                        });
                    }
                    tracing::warn!(
                        %tx,
                        note = %note_id(&prepared.note),
                        %gross,
                        "a confirmed direct shield's note never appeared within the grace; treating it as a failed \
                         inner call of the Safe, and sending it again"
                    );
                    journal_submission(
                        &self.state,
                        &self.store,
                        ShieldJournal::Direct,
                        ShieldSubmission::NotSubmitted,
                    )?;
                }
                // Handed to the chain with no outcome recorded. Within the grace it is only looked
                // for, once per funding, which the read above was; the full observation is for
                // deciding what to do once the grace is over.
                ShieldSubmission::Unknown { since } => {
                    let grace = self.config.direct_shield_settle_grace.as_secs();
                    // A clock that cannot be read cannot say the grace is over.
                    if let Some(since) =
                        since.filter(|since| unix_now().is_none_or(|now| now < since.saturating_add(grace)))
                    {
                        return Err(RsSdkCurvyAdapterError::ShieldSettling {
                            note: note_id(&prepared.note),
                            gross,
                            since: Some(since),
                            resend_after: Some(since.saturating_add(grace)),
                        });
                    }
                    // Past the grace, but a retry within a funding only looks: the read above was
                    // its look, and the next funding observes in full and decides.
                    if resend == ShieldResend::ObserveOnly {
                        return Err(RsSdkCurvyAdapterError::ShieldSettling {
                            note: note_id(&prepared.note),
                            gross,
                            since: *since,
                            resend_after: since.map(|since| since.saturating_add(grace)),
                        });
                    }
                    observed = self
                        .observe_landed_shield(client, &prepared.note, gross, ShieldKind::Direct, from_block, true)
                        .await?;
                    if observed.is_none() {
                        match since {
                            Some(since) => tracing::warn!(
                                note = %note_id(&prepared.note),
                                %gross,
                                since,
                                grace = ?self.config.direct_shield_settle_grace,
                                "the journalled direct shield's grace has elapsed and its note is unknown; sending it again"
                            ),
                            None => tracing::warn!(
                                note = %note_id(&prepared.note),
                                %gross,
                                "the journalled direct shield has no record of a submission and its note is unknown; \
                                 sending it again"
                            ),
                        }
                    }
                }
            }
        }
        let observed = match observed {
            Some(observed) => observed,
            None => {
                let router = match router {
                    Some(router) => router,
                    None => self.shield_router_checked(endpoints).await?,
                };
                let aggregator: Address = endpoints
                    .aggregator
                    .parse()
                    .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("aggregator address: {error}")))?;
                let payload = direct_shield_payload(aggregator, &prepared.onchain_note)?;
                tracing::info!(%gross, %router, "shielding the Curvy funding note from the Safe through the shield router");
                let shield = shielder(payload, router, gross);
                let (state, store) = (Arc::clone(&self.state), self.store.clone());
                let guard = held.take().expect("held above");
                let (outcome, guard) = tokio::spawn(async move {
                    let outcome = shield_journalled(&state, &store, ShieldJournal::Direct, shield).await;
                    (outcome, guard)
                })
                .await
                .map_err(|error| {
                    RsSdkCurvyAdapterError::InvalidValue(format!("the direct shield submission: {error}"))
                })?;
                held = Some(guard);
                let (outcome, at) = outcome?;
                match outcome {
                    Ok(confirmed) => {
                        tracing::info!(tx = %confirmed.tx, "the direct shield confirmed on chain");
                        match self
                            .observe_landed_shield(client, &prepared.note, gross, ShieldKind::Direct, from_block, false)
                            .await?
                        {
                            Some(observed) => observed,
                            // Confirmed is journalled `Submitted` and stays so: the aggregator is
                            // behind, and the next funding reads again.
                            None => {
                                return Err(RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
                                    note: note_id(&prepared.note),
                                    gross,
                                    tx: confirmed.tx,
                                    resend_after: at
                                        .map(|at| at.saturating_add(self.config.direct_shield_settle_grace.as_secs())),
                                });
                            }
                        }
                    }
                    Err(ShieldFailure::NotSubmitted(reason) | ShieldFailure::Reverted { reason }) => {
                        return Err(RsSdkCurvyAdapterError::Funding(reason));
                    }
                    Err(ShieldFailure::Unconfirmed(reason)) => {
                        tracing::warn!(%reason, "the direct shield's outcome is unknown; not sent again until its grace is over");
                        return Err(RsSdkCurvyAdapterError::ShieldSettling {
                            note: note_id(&prepared.note),
                            gross,
                            since: at,
                            resend_after: at
                                .map(|since| since.saturating_add(self.config.direct_shield_settle_grace.as_secs())),
                        });
                    }
                }
            }
        };

        let _chain = held;
        self.book_shield(&prepared.note, &observed, ShieldJournal::Direct)?;
        // As in `shield`: journalled is funded, and committing is retried by every reconciliation.
        match self.recover_pending().await {
            Ok(ledger) => Ok(ledger),
            Err(error) => {
                tracing::warn!(%error, "the funding note is journalled but could not be committed yet; the next reconciliation retries");
                Ok(Vec::new())
            }
        }
    }

    /// Books the notes a shield of `prepared` landed as funding, and as pending while they are not
    /// committed, and clears the shield in flight, in one durable write.
    ///
    /// Built on a copy and made live only once that copy is saved. A save that fails leaves the
    /// shield in flight, in memory as on disk, so that a retry resumes it, finds its note and books
    /// it. Booked in memory first, the retry would find nothing in flight and, since `fund` adds
    /// funding, shield a second time for the one failure.
    fn book_shield(
        &self,
        prepared: &OwnedNote,
        landed: &[LandedShield],
        journal: ShieldJournal,
    ) -> Result<(), RsSdkCurvyAdapterError> {
        let mut state = self.state.lock();
        let mut booked = SdkState::clone(&state);
        let funding_nullifiers = booked
            .funding
            .iter()
            .map(OwnedNote::try_from)
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .map(OwnedNote::nullifier)
            .collect::<Vec<_>>();
        // Every fee variant of one note has the same nullifier, so only one of them can be spent:
        // a committed one first, then the largest, is booked.
        if let Some(shield) = landed
            .iter()
            .max_by_key(|shield| (shield.status == 2, shield.note.amount))
        {
            for other in landed
                .iter()
                .filter(|other| note_id(&other.note) != note_id(&shield.note))
            {
                tracing::warn!(
                    booked = %note_id(&shield.note),
                    unspendable = %note_id(&other.note),
                    amount = %fr_to_dec(&other.note.amount),
                    "the Curvy funding note landed more than once under different fees; the variants share one nullifier, so only the booked one can be spent"
                );
            }
            if shield.note.amount != prepared.amount {
                tracing::info!(
                    prepared = %fr_to_dec(&prepared.amount),
                    landed = %fr_to_dec(&shield.note.amount),
                    "the Curvy funding note landed with the net amount the vault's fees gave when the shield executed"
                );
            }
            let stored = StoredNote::from(&shield.note);
            if !funding_nullifiers.contains(&shield.note.nullifier()) {
                booked.funding.push(stored.clone());
            }
            if shield.status != 2 && !booked.pending.iter().any(|pending| pending == &stored) {
                booked.pending.push(stored);
            }
        }
        match journal {
            ShieldJournal::Direct => booked.direct_shield_in_flight = None,
            ShieldJournal::Portal => booked.shield_in_flight = None,
        }
        self.store.save(&booked)?;
        *state = booked;
        Ok(())
    }

    /// The router a direct shield sends through, once the deployment is known to have one and the
    /// configured token to be the one the Safe sends. Both before the Safe is asked to send
    /// anything: without a router there is nowhere safe to send the float, and a note naming the
    /// wrong token would only revert in the router after the Safe had paid for the transaction.
    async fn shield_router_checked(&self, endpoints: &CurvyChainEndpoints) -> Result<Address, RsSdkCurvyAdapterError> {
        let router: Address = endpoints
            .require_shield_router()?
            .parse()
            .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("shield router address: {error}")))?;
        self.check_vault_token(endpoints).await?;
        Ok(router)
    }

    /// Refuses a direct shield whose note would name a different token than the one the Safe
    /// sends — a wrong [`RsSdkCurvyAdapterConfig`] token id — before anything reaches the chain.
    async fn check_vault_token(&self, endpoints: &CurvyChainEndpoints) -> Result<(), RsSdkCurvyAdapterError> {
        let token = self.token().await?;
        // An id the pool resolved was picked by this very comparison. Only a stated one can
        // disagree with the deployment.
        if !self.config.token.is_configured() {
            return Ok(());
        }
        let vault_token = self
            .blokli
            .query_curvy_vault_token(token.to_string())
            .await
            .map_err(|error| RsSdkCurvyAdapterError::Discovery(format!("vault token {token}: {error}")))?;
        if !vault_token.token_address.eq_ignore_ascii_case(&endpoints.token_address) {
            return Err(RsSdkCurvyAdapterError::InvalidValue(format!(
                "Curvy vault token {token} is {}, but the Safe holds {}: the configured token id is wrong for this \
                 deployment",
                vault_token.token_address, endpoints.token_address
            )));
        }
        Ok(())
    }

    /// What a shield of `note` landed once its transaction has confirmed, or `None` if no version
    /// of the note has shown after a few reads. `first_read_missed` carries a read the caller
    /// already made and missed with, so that it is not made twice.
    ///
    /// The chain is read a few times, so that nothing is recorded as funding on the strength of a
    /// receipt alone, and since the aggregator's index may be a block behind the chain.
    async fn observe_landed_shield(
        &self,
        client: &CurvyClient,
        note: &OwnedNote,
        gross: u128,
        kind: ShieldKind,
        from_block: Option<u64>,
        first_read_missed: bool,
    ) -> Result<Option<Vec<LandedShield>>, RsSdkCurvyAdapterError> {
        for attempt in usize::from(first_read_missed)..SHIELD_OBSERVATIONS {
            if attempt > 0 {
                tokio::time::sleep(SHIELD_OBSERVATION_INTERVAL).await;
            }
            let landed = Self::landed_shield(client, note, gross, kind, from_block).await?;
            if !landed.is_empty() {
                return Ok(Some(landed));
            }
        }
        Ok(None)
    }

    /// Every note a shield of `note` landed. The vault charges the fees in force when the shield
    /// executes, so a fee update after `note` was prepared lands it at another amount, under
    /// another id. See [`CurvyClient::landed_shield_notes`].
    ///
    /// A journal without a starting block searches the whole index.
    async fn landed_shield(
        client: &CurvyClient,
        note: &OwnedNote,
        gross: u128,
        kind: ShieldKind,
        from_block: Option<u64>,
    ) -> Result<Vec<LandedShield>, RsSdkCurvyAdapterError> {
        client
            .landed_shield_notes(note, gross, kind, from_block.unwrap_or(0))
            .await
            .map_err(RsSdkCurvyAdapterError::from)
    }

    /// The note index's head, as the earliest block a shield about to be journalled could land in.
    /// An index that cannot say leaves the whole history to search.
    async fn shield_search_start(client: &CurvyClient) -> Option<u64> {
        match client.notes.head_block().await {
            Ok(head) => Some(head),
            Err(error) => {
                tracing::warn!(%error, "no Curvy index head to journal; the shield's note will be searched for from genesis");
                None
            }
        }
    }

    /// Shields `gross` into the pool as one more funding note. A journalled shield is resumed
    /// first, with its own amount (and recovery address) rather than the requested ones, and is
    /// sent again only as `resend` allows.
    async fn shield(
        &self,
        gross: u128,
        recovery_address: &str,
        resend: ShieldResend,
    ) -> Result<Vec<TxLedger>, RsSdkCurvyAdapterError> {
        let chain = Arc::clone(&self.chain).lock_owned().await;
        let (client, endpoints) = self.client().await?;
        self.reconcile_relay_aggregation().await?;
        self.recover_pending().await?;
        if self.config.shielding == CurvyShielding::Direct {
            return self.direct_shield(gross, chain, resend).await;
        }
        // Held to the end, and handed to the task that funds the portal.
        let mut held = Some(chain);
        // As for a direct shield, the journalled amount and recovery address are authoritative for
        // a shield in flight; the caller's only size a new one.
        let shield = if let Some(shield) = self.state.lock().shield_in_flight.clone() {
            if shield.gross != gross.to_string() || shield.recovery != recovery_address {
                tracing::warn!(
                    requested = %gross,
                    journalled = %shield.gross,
                    journalled_recovery = %shield.recovery,
                    "resuming the journalled shield with its own amount and recovery address; the requested ones apply to the next funding"
                );
            }
            shield
        } else {
            let from_block = Self::shield_search_start(client).await;
            let prepared = client
                .prepare_deposit(&self.spender, gross, self.token().await?, recovery_address)
                .await?;
            let shield = StoredShield {
                note: StoredNote::from(&prepared.note),
                gross: prepared.gross.to_string(),
                recovery: prepared.recovery,
                portal_address: prepared.portal_address,
                stage: StoredShieldStage::Prepared,
                submission: ShieldSubmission::NotSubmitted,
                from_block,
                deployed: None,
            };
            let mut state = self.state.lock();
            state.shield_in_flight = Some(shield.clone());
            self.store.save(&state)?;
            shield
        };
        let prepared = shield.prepared()?;
        // From here on the journalled amount, which is `gross` unless the shield was resumed.
        let gross = prepared.gross;
        let mut landed =
            Self::landed_shield(client, &prepared.note, gross, ShieldKind::Portal, shield.from_block).await?;
        let mut ledger = Vec::new();
        if let Some(tx) = shield.deployed.clone().filter(|_| landed.is_empty()) {
            let unindexed = || RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
                note: note_id(&prepared.note),
                gross,
                tx: tx.clone(),
                resend_after: None,
            };
            // A retry within a funding only looks, and the read above was its look.
            if resend == ShieldResend::ObserveOnly {
                return Err(unindexed());
            }
            landed = self
                .observe_landed_shield(
                    client,
                    &prepared.note,
                    gross,
                    ShieldKind::Portal,
                    shield.from_block,
                    true,
                )
                .await?
                .ok_or_else(unindexed)?;
        }
        if landed.is_empty() {
            if shield.stage == StoredShieldStage::Prepared {
                let portal_balance = client
                    .erc20_balance(&endpoints.token_address, &prepared.portal_address)
                    .await?;
                let grace = self.config.direct_shield_settle_grace.as_secs();
                let within = |since: u64| unix_now().is_none_or(|now| now < since.saturating_add(grace));
                // As for a direct shield, with "the portal holds the funds" for "the aggregator
                // knows the note": whether the Safe sends again follows from how far its last
                // transfer got.
                let portal = Address::from_str(&prepared.portal_address)
                    .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("shield portal address: {error}")))?;
                // Unlike a direct shield, a portal funding is never sent again on a guess: the
                // first copy may land after the grace, and a portal holding twice `gross` can
                // never be shielded, so past the grace the operator is asked instead.
                let unresolved = |tx: Option<String>, since: Option<u64>| {
                    tracing::warn!(
                        note = %note_id(&prepared.note),
                        %gross,
                        ?tx,
                        ?since,
                        grace = ?self.config.direct_shield_settle_grace,
                        "the portal funding has not shown within the grace; it is not sent again"
                    );
                    RsSdkCurvyAdapterError::PortalFundingUnresolved {
                        portal: portal.to_string(),
                        gross,
                        tx,
                        since,
                    }
                };
                let send = match &shield.submission {
                    ShieldSubmission::NotSubmitted => portal_balance == 0,
                    // Confirmed, so it took effect; a portal that reads empty is the read being
                    // behind, until the grace says it is not.
                    ShieldSubmission::Submitted { tx, at } => {
                        if portal_balance != 0 {
                            false
                        } else if at.is_some_and(within) {
                            return Err(RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
                                note: note_id(&prepared.note),
                                gross,
                                tx: tx.clone(),
                                resend_after: at.map(|at| at.saturating_add(grace)),
                            });
                        } else {
                            return Err(unresolved(Some(tx.clone()), *at));
                        }
                    }
                    // Handed to the chain with no outcome recorded: looked for once per funding,
                    // which the read above was. A journal that never recorded when has nothing to
                    // wait for, and nothing was ever sent that the balance does not show.
                    ShieldSubmission::Unknown { since } => {
                        if portal_balance != 0 {
                            false
                        } else if let Some(since) = *since {
                            if within(since) {
                                return Err(RsSdkCurvyAdapterError::ShieldSettling {
                                    note: note_id(&prepared.note),
                                    gross,
                                    since: Some(since),
                                    resend_after: Some(since.saturating_add(grace)),
                                });
                            }
                            return Err(unresolved(None, Some(since)));
                        } else if resend == ShieldResend::ObserveOnly {
                            // Sent again on the next funding, never on a retry within this one.
                            return Err(RsSdkCurvyAdapterError::ShieldSettling {
                                note: note_id(&prepared.note),
                                gross,
                                since: None,
                                resend_after: None,
                            });
                        } else {
                            true
                        }
                    }
                };
                if send {
                    tracing::info!(%portal, gross, "funding the Curvy shield portal from the Safe");
                    // In a task of its own, holding the chain lock: a Safe transaction cannot be
                    // un-sent, and a caller that is dropped while it is in flight (an API request
                    // whose client went away) would otherwise lose it with the journal still at
                    // `Prepared`, and a retry would fund the portal a second time. The task runs it
                    // to the end of its journalling — how far the transfer got — because a balance
                    // read by a parent that may be gone by then is no record of what the Safe sent.
                    // The stage is not part of it: only a balance read says the portal is funded.
                    let funding = (self.funder)(portal, HoprBalance::from(U256::from(gross)));
                    let (state, store) = (Arc::clone(&self.state), self.store.clone());
                    let guard = held.take().expect("held above");
                    let (outcome, guard) = tokio::spawn(async move {
                        let outcome = shield_journalled(&state, &store, ShieldJournal::Portal, funding).await;
                        (outcome, guard)
                    })
                    .await
                    .map_err(|error| RsSdkCurvyAdapterError::InvalidValue(format!("the portal funding: {error}")))?;
                    held = Some(guard);
                    let (outcome, at) = outcome?;
                    match outcome {
                        Ok(confirmed) => {
                            // A portal that reads empty is the read being behind, or a Safe call that
                            // failed inside a confirmed transaction: the journal stays `Prepared`
                            // with the confirmation, and the grace decides on a later call. One
                            // holding anything but `gross` is not the shield this journal describes.
                            let actual = client
                                .erc20_balance(&endpoints.token_address, &prepared.portal_address)
                                .await?;
                            if actual == 0 {
                                return Err(RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
                                    note: note_id(&prepared.note),
                                    gross,
                                    tx: confirmed.tx,
                                    resend_after: at.map(|at| at.saturating_add(grace)),
                                });
                            }
                            if actual != gross {
                                return Err(RsSdkCurvyAdapterError::UnexpectedShieldFunding {
                                    portal: portal.to_string(),
                                    actual,
                                    required: gross,
                                });
                            }
                        }
                        Err(ShieldFailure::NotSubmitted(reason) | ShieldFailure::Reverted { reason }) => {
                            return Err(RsSdkCurvyAdapterError::Funding(reason));
                        }
                        Err(ShieldFailure::Unconfirmed(reason)) => {
                            tracing::warn!(%reason, "the portal funding's outcome is unknown; not sent again until its grace is over");
                            return Err(RsSdkCurvyAdapterError::ShieldSettling {
                                note: note_id(&prepared.note),
                                gross,
                                since: at,
                                resend_after: at.map(|since| since.saturating_add(grace)),
                            });
                        }
                    }
                } else {
                    if portal_balance != gross {
                        return Err(RsSdkCurvyAdapterError::UnexpectedShieldFunding {
                            portal: portal.to_string(),
                            actual: portal_balance,
                            required: gross,
                        });
                    }
                }
                journal_portal_funded(&self.state, &self.store)?;
            }
            let entry = client
                .shield_prepared_deposit(&prepared, &self.config.operator_private_key, self.config.route)
                .await?;
            tracing::info!(tx = %entry.tx_hash, backend = %entry.backend, "shielded the Curvy funding note");
            let tx = entry.tx_hash.clone();
            ledger.push(entry);
            journal_portal_deployed(&self.state, &self.store, &tx)?;
            landed = self
                .observe_landed_shield(
                    client,
                    &prepared.note,
                    gross,
                    ShieldKind::Portal,
                    shield.from_block,
                    false,
                )
                .await?
                .ok_or_else(|| RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
                    note: note_id(&prepared.note),
                    gross,
                    tx,
                    resend_after: None,
                })?;
        }
        let _chain = held;
        self.book_shield(&prepared.note, &landed, ShieldJournal::Portal)?;
        // The note is journalled: the shield is done whatever happens to committing it, and a
        // retry of `fund` on this error would shield a second time. Every reconciliation retries
        // the commitment instead.
        match self.recover_pending().await {
            Ok(entries) => ledger.extend(entries),
            Err(error) => {
                tracing::warn!(%error, "the funding note is journalled but could not be committed yet; the next reconciliation retries")
            }
        }
        Ok(ledger)
    }

    /// Reconciles an ambiguous aggregation after Blokli has indexed at least one output.
    ///
    /// Returning `Ok(false)` keeps allocation blocked because an all-unknown result
    /// cannot distinguish a rejected transaction from one that has not been indexed yet.
    async fn reconcile_ambiguous_allocation(&self) -> Result<bool, RsSdkCurvyAdapterError> {
        let (client, _) = self.client().await?;
        let (inputs, change, emitted, allocation_ids) = {
            let state = self.state.lock();
            if !state.ambiguous_allocation {
                return Ok(true);
            }
            if state.ambiguous_inputs.is_empty() {
                return Ok(false);
            }
            let Some(change) = state.ambiguous_change.clone() else {
                return Ok(false);
            };
            (
                state.ambiguous_inputs.clone(),
                change,
                state.ambiguous_emitted.clone(),
                state.ambiguous_allocation_ids.clone(),
            )
        };
        let emitted_notes = emitted.iter().map(OwnedNote::try_from).collect::<Result<Vec<_>, _>>()?;
        let mut observed = false;
        for note in &emitted_notes {
            if matches!(client.note_status(&note.note_id()).await?, 1 | 2) {
                observed = true;
                break;
            }
        }
        if !observed {
            return Ok(false);
        }
        {
            let mut state = self.state.lock();
            state.funding.retain(|note| !inputs.contains(note));
            state.funding.push(change);
            state.pending.extend(emitted);
            state.ambiguous_allocation = false;
            state.ambiguous_inputs.clear();
            state.ambiguous_change = None;
            state.ambiguous_emitted.clear();
            let completed = self.store.completed_allocations(&allocation_ids)?;
            state.ambiguous_allocation_ids.clear();
            self.store.save_update(&state, &completed, &[])?;
        }
        self.recover_pending().await?;
        Ok(true)
    }

    /// Commits every emitted note Blokli has not yet seen committed. Must be called with the
    /// chain lock held.
    async fn recover_pending(&self) -> Result<Vec<TxLedger>, RsSdkCurvyAdapterError> {
        // Committing is the deployment's job wherever a relayer runs: the relayer refuses
        // `commitPendingNotes`, and the shared batch-prover alongside it commits every pending
        // note anyway. Doing it here too would be a second party racing the same transaction.
        // The pool does not depend on who commits — discovery waits for "committed and final"
        // through Blokli either way — so this only stops us paying for it twice.
        if self.config.submission == CurvySubmission::Relayer {
            let mut state = self.state.lock();
            if !state.pending.is_empty() {
                tracing::debug!(
                    notes = state.pending.len(),
                    "leaving pending Curvy notes to the deployment's batch-prover"
                );
                state.pending.clear();
                self.store.save(&state)?;
            }
            return Ok(Vec::new());
        }
        let pending = self.state.lock().pending.clone();
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        let (client, _) = self.client().await?;
        let notes = pending.iter().map(OwnedNote::try_from).collect::<Result<Vec<_>, _>>()?;
        let mut ledger = Vec::new();
        for chunk in notes.chunks(MAX_COMMITMENTS_PER_PROOF) {
            let mut ids = Vec::new();
            for note in chunk {
                if client.note_status(&note.note_id()).await? != 2 {
                    ids.push(note.note_id());
                }
            }
            if !ids.is_empty() {
                let entries = off_runtime_workers(client.commit(
                    &ids,
                    CircuitFamily::Pix,
                    &self.config.operator_private_key,
                    self.config.route,
                ))
                .await?;
                for entry in &entries {
                    tracing::info!(tx = %entry.tx_hash, notes = ids.len(), "committed pending Curvy notes");
                }
                ledger.extend(entries);
            }
        }
        let mut state = self.state.lock();
        state.pending.clear();
        self.store.save(&state)?;
        Ok(ledger)
    }

    /// The relayer operator's identity, as the recipient of an aggregation's gas-reimbursement
    /// note, together with what that note must be worth.
    ///
    /// `Ok(None)` when the deployment runs no paymaster: aggregations are then accepted without a
    /// fee note, and adding one would give the operator money for nothing.
    async fn relay_fee_recipient(
        relay: &RelayClient,
        chain_id: u64,
        token: u64,
    ) -> Result<Option<(Identity, u128)>, RsSdkCurvyAdapterError> {
        // Drawn several times and priced from the highest: the quote is one random draw from a
        // gas-price view that flips between two modes about seven times apart, so a single draw
        // is the low one half the time. The headroom carries a low draw over the spread measured
        // so far; the highest of several draws guards against a wider one. See
        // [`RelayClient::paymaster_quote`].
        let Some(info) = relay.paymaster_quote(chain_id).await.map_err(relay_error)? else {
            return Ok(None);
        };
        // A fee note in a token the operator does not take is refused after we have paid to prove
        // it, so it is worth catching here.
        if let Some(accepted) = &info.accepted_vault_token_ids
            && !accepted.iter().any(|id| id == &token.to_string())
        {
            return Err(RsSdkCurvyAdapterError::InvalidValue(format!(
                "the Curvy relayer does not accept fee notes in vault token {token}; it takes {}",
                accepted.join(", ")
            )));
        }
        // The quote is native gas; the note is paid in the vault token, so it is converted at
        // the gateway's USD prices the way the relayer's gate converts it.
        let network = relay.network(chain_id).await.map_err(relay_error)?;
        let (native, fee_token) = relayer::fee_note_valuations(&network, token).map_err(|error| {
            RsSdkCurvyAdapterError::InvalidValue(format!("pricing the relayer's fee note: {error}"))
        })?;
        let amount = info.required_fee_in_token(&native, &fee_token).map_err(|error| {
            RsSdkCurvyAdapterError::InvalidValue(format!("pricing the relayer's fee note: {error}"))
        })?;
        let identity = stealth_identity(&info.operator, "the relayer's operator key")?;
        Ok(Some((identity, amount)))
    }

    /// The protocol fee collector an aggregation's fee note is sealed to: the configured identity,
    /// else the one the gateway publishes at `/protocol`. `Ok(None)` when neither names one; the
    /// SDK then builds a fee-free aggregation, or refuses a fee it would have to seal to nobody.
    async fn fee_recipient(&self) -> Result<Option<Identity>, RsSdkCurvyAdapterError> {
        if let Some(identity) = &self.config.fee_recipient {
            return Ok(Some(identity.clone()));
        }
        // Only a relayed submission asks the gateway. A self-submitted allocation must not tell
        // the relayer when it runs — that timing is a correlation the shielded pool exists to
        // prevent — nor fail when the relayer is unreachable, so it uses the configured collector
        // or none at all. With a non-zero protocol fee and none configured, the proof is refused
        // for want of a fee note's recipient, which is the honest failure.
        if self.config.submission != CurvySubmission::Relayer {
            return Ok(None);
        }
        let Some(relay) = self.relay.as_ref() else {
            return Ok(None);
        };
        let info = relay.protocol().await.map_err(relay_error)?;
        info.fee_collector
            .as_ref()
            .map(|keys| stealth_identity(keys, "the protocol fee collector's key"))
            .transpose()
    }

    fn prepare_relay_aggregation(
        &self,
        request: &curvy_sdk::PixAggregationRequest,
        endpoints: &CurvyChainEndpoints,
        inputs: &[OwnedNote],
        allocations: &[StoredAllocation],
    ) -> Result<(), RsSdkCurvyAdapterError> {
        let mut current = self.state.lock();
        let inputs = inputs.iter().map(StoredNote::from).collect::<Vec<_>>();
        let allocation_ids = allocations.iter().map(|row| row.id).collect::<Vec<_>>();
        // The last safe point after the proof; a replacement reuses its nullifiers, so it pays no more than the
        // original.
        let is_replacement = !current.relay_aggregations.is_empty();
        if !is_replacement && self.allocations_cancelled(&allocation_ids) {
            return Err(RsSdkCurvyAdapterError::AllocationCancelled);
        }
        if let Some(previous) = current.relay_aggregations.last() {
            if !previous.rebuild {
                return Err(RsSdkCurvyAdapterError::AmbiguousAllocation);
            }
            // The nullifier guarantee only applies to replacements of this exact spend.
            if previous.inputs != inputs
                || previous.allocation_ids != allocation_ids
                || previous.spend_key != request.spend_key
                || previous.chain_id != endpoints.chain_id
                || !previous.aggregator.eq_ignore_ascii_case(&endpoints.aggregator)
            {
                return Err(RsSdkCurvyAdapterError::InvalidValue(
                    "a replacement aggregation must preserve its deployment, inputs and allocations".to_owned(),
                ));
            }
            for allocation in allocations {
                if self.store.allocation(&allocation.id)?.as_ref() != Some(allocation) {
                    return Err(RsSdkCurvyAdapterError::ConflictingAllocation);
                }
            }
        }
        if current.relay_aggregations.len() >= MAX_RELAY_AGGREGATION_ATTEMPTS {
            return Err(RsSdkCurvyAdapterError::RelayAttemptLimit);
        }
        let mut next = current.clone();
        next.relay_aggregations.push(StoredRelayAggregation {
            intent: uuid_v4(),
            chain_id: endpoints.chain_id,
            aggregator: endpoints.aggregator.clone(),
            max_inputs: request.max_inputs,
            proof: request.proof.clone(),
            public_signals: request.public_signals.clone(),
            request_key: request.request_key.clone(),
            spend_key: request.spend_key.clone(),
            inputs,
            change: StoredNote::from(&request.change),
            emitted: request
                .emitted_notes
                .iter()
                .filter(|note| note.amount != Fr::from(0u8))
                .map(StoredNote::from)
                .collect(),
            allocation_ids,
            attempted: false,
            request_id: None,
            transaction_hash: None,
            rebuild: false,
            last_status: None,
            timeouts_without_progress: 0,
            circuit: Some(request.circuit),
            conflicted: false,
        });
        self.store.save_update(&next, allocations, &[])?;
        *current = next;
        Ok(())
    }

    /// Refresh fees and witnesses without selecting new inputs or changing the recipients.
    async fn rebuild_relay_aggregation(&self) -> Result<(), RsSdkCurvyAdapterError> {
        let pending = self
            .state
            .lock()
            .relay_aggregations
            .last()
            .cloned()
            .ok_or(RsSdkCurvyAdapterError::AmbiguousAllocation)?;
        let inputs = pending
            .inputs
            .iter()
            .map(OwnedNote::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let records = pending
            .allocation_ids
            .iter()
            .map(|id| {
                self.store.allocation(id)?.ok_or_else(|| {
                    RsSdkCurvyAdapterError::InvalidValue("missing prepared allocation record".to_owned())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let allocations = records
            .iter()
            .map(StoredAllocation::prover_allocation)
            .collect::<Result<Vec<_>, RsSdkCurvyAdapterError>>()?;
        let (client, endpoints) = self.client().await?;
        let relay = self.relay.as_ref().ok_or_else(|| {
            RsSdkCurvyAdapterError::InvalidValue("configure the relayer to recover the pending aggregation".to_owned())
        })?;
        let relay_fee = Self::relay_fee_recipient(relay, endpoints.chain_id, self.token().await?).await?;
        let fee_recipient = self.fee_recipient().await?;
        let request = off_runtime_workers(client.build_pix_aggregation(
            &self.spender,
            &inputs,
            &allocations,
            relay_fee.as_ref().map(|(identity, amount)| (identity, *amount)),
            fee_recipient.as_ref(),
        ))
        .await?;
        self.prepare_relay_aggregation(&request, endpoints, &inputs, &records)
    }

    /// A shared spend key alone does not prove that a conflicting submission has our outputs.
    async fn relay_outputs_known(&self, pending: &StoredRelayAggregation) -> Result<bool, RsSdkCurvyAdapterError> {
        self.notes_known(&pending.emitted).await
    }

    async fn notes_known(&self, notes: &[StoredNote]) -> Result<bool, RsSdkCurvyAdapterError> {
        if notes.is_empty() {
            return Ok(false);
        }
        let (client, _) = self.client().await?;
        for stored in notes {
            let note = OwnedNote::try_from(stored)?;
            if !matches!(client.note_status(&note.note_id()).await?, 1 | 2) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every note's status satisfies `accept`, asking Blokli about up to
    /// [`NOTE_CHECK_CONCURRENCY`] notes at once. Used by the reconciliation check only.
    ///
    /// Each lookup is a Blokli round trip of a few hundred milliseconds, so asking one note at a
    /// time makes a journal with a dozen notes cost seconds, past the Exit's deposit-data
    /// deadline. The answer does not depend on the order, and the check stops at the first
    /// rejected status or the first error, dropping the lookups still in flight. Notes that
    /// cannot be converted fail before any request is made. The relay retry loops do not use it:
    /// their usual answer is "not yet", which a sequential check gives after one lookup.
    async fn all_notes_have_status<'a>(
        client: &CurvyClient,
        notes: impl IntoIterator<Item = &'a StoredNote>,
        accept: impl Fn(u8) -> bool,
    ) -> Result<bool, RsSdkCurvyAdapterError> {
        let ids = notes
            .into_iter()
            .map(|stored| Ok(OwnedNote::try_from(stored)?.note_id()))
            .collect::<Result<Vec<_>, RsSdkCurvyAdapterError>>()?;
        let mut statuses = futures::stream::iter(ids)
            .map(|id| async move { client.note_status(&id).await })
            .buffer_unordered(NOTE_CHECK_CONCURRENCY);
        while let Some(status) = statuses.next().await {
            if !accept(status?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Both supported note sources pin snapshots to finalized checkpoints. Keep every
    /// competing change note until the winning outputs are in that finalized tree.
    async fn check_relay_outputs_finalized(
        &self,
        pending: &StoredRelayAggregation,
    ) -> Result<(), RsSdkCurvyAdapterError> {
        self.check_outputs_finalized(&pending.emitted).await
    }

    async fn check_outputs_finalized(&self, emitted: &[StoredNote]) -> Result<(), RsSdkCurvyAdapterError> {
        let (client, _) = self.client().await?;
        let ids = emitted
            .iter()
            .map(|stored| Ok(fr_to_dec(&OwnedNote::try_from(stored)?.note_id())))
            .collect::<Result<Vec<_>, RsSdkCurvyAdapterError>>()?;
        {
            let mut next = self.next_relay_finality_check.lock();
            if next.is_some_and(|next| tokio::time::Instant::now() < next) {
                return Err(RsSdkCurvyAdapterError::RelayFinalityPending);
            }
            *next = Some(tokio::time::Instant::now() + RELAY_FINALITY_CHECK_INTERVAL);
        }
        let snapshot = tokio::time::timeout(RELAY_FINALITY_CHECK_TIMEOUT, client.notes.notes_tree_snapshot())
            .await
            .map_err(|_| RsSdkCurvyAdapterError::RelayFinalityUnavailable("the note source timed out".to_owned()))?
            .map_err(|error| RsSdkCurvyAdapterError::Sdk(error.into()))?
            .ok_or_else(|| {
                RsSdkCurvyAdapterError::RelayFinalityUnavailable(
                    "the note source returned no finalized checkpoint; retry when a checkpoint is available".to_owned(),
                )
            })?;
        let leaves = snapshot.leaves.iter().collect::<std::collections::HashSet<_>>();
        if ids.iter().all(|id| leaves.contains(id)) {
            Ok(())
        } else {
            Err(RsSdkCurvyAdapterError::RelayFinalityPending)
        }
    }

    fn save_relay_attempt(&self, index: usize, pending: StoredRelayAggregation) -> Result<(), RsSdkCurvyAdapterError> {
        let mut current = self.state.lock();
        let mut next = current.clone();
        next.relay_aggregations[index] = pending;
        self.store.save(&next)?;
        *current = next;
        Ok(())
    }

    fn finish_relay_aggregation(
        &self,
        winner: Option<usize>,
    ) -> Result<Option<RelayAggregationOutcome>, RsSdkCurvyAdapterError> {
        let mut current = self.state.lock();
        if winner.is_none() && current.relay_aggregations.len() > 1 {
            return Err(RsSdkCurvyAdapterError::AmbiguousAllocation);
        }
        let Some(pending) = current.relay_aggregations.get(winner.unwrap_or(0)) else {
            return Ok(None);
        };
        let mut next = current.clone();
        let completed = if winner.is_some() {
            next.funding.retain(|note| !pending.inputs.contains(note));
            if OwnedNote::try_from(&pending.change)?.amount != Fr::from(0u8) {
                next.funding.push(pending.change.clone());
            }
            next.pending.extend(pending.emitted.clone());
            self.store.completed_allocations(&pending.allocation_ids)?
        } else {
            Vec::new()
        };
        let outcome = winner.map(|_| RelayAggregationOutcome {
            request_id: pending.request_id.clone(),
            transaction_hash: pending.transaction_hash.clone(),
            allocations: pending.allocation_ids.len(),
        });
        next.relay_aggregations.clear();
        let remove = if winner.is_some() {
            &[][..]
        } else {
            &pending.allocation_ids[..]
        };
        self.store.save_update(&next, &completed, remove)?;
        *current = next;
        *self.next_relay_finality_check.lock() = None;
        if let Some(outcome) = &outcome {
            tracing::info!(
                request_id = outcome.request_id.as_deref(),
                tx = outcome.transaction_hash.as_deref(),
                allocations = outcome.allocations,
                relayed = true,
                "aggregated Curvy PIX allocations"
            );
        }
        Ok(outcome)
    }

    /// Forgets a closed Session's only aggregation, which the relayer does not hold, so nothing pays it.
    fn discard_cancelled_relay_aggregation(&self) -> Result<Option<RelayAggregationOutcome>, RsSdkCurvyAdapterError> {
        tracing::info!("discarding a closed session's Curvy aggregation the relayer does not hold");
        self.finish_relay_aggregation(None)?;
        Ok(None)
    }

    async fn relay_winner(&self, attempts: &[StoredRelayAggregation]) -> Result<Option<usize>, RsSdkCurvyAdapterError> {
        for (index, attempt) in attempts.iter().enumerate() {
            if attempt.attempted && self.relay_outputs_known(attempt).await? {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    /// The winner of an aggregation the relayer has just reported as on chain.
    ///
    /// The note source indexes the transaction a moment after the relayer reports it. A single
    /// look that comes in between finds no outputs, and the landed aggregation would be reported
    /// as ambiguous: its deposit is made, but the caller is told it is not. So the outputs are
    /// looked for again, with a growing wait in between, before giving up.
    async fn observe_relay_winner(
        &self,
        attempts: &[StoredRelayAggregation],
    ) -> Result<Option<usize>, RsSdkCurvyAdapterError> {
        use backon::Retryable;

        /// Why a look found no winner: only outputs that are not indexed yet are worth another look.
        enum Look {
            NotIndexed,
            Failed(RsSdkCurvyAdapterError),
        }
        // No jitter: one caller looks, with the chain lock held, so the wait should stay bounded.
        let backoff = backon::ExponentialBuilder::default()
            .with_min_delay(RELAY_OUTPUT_FIRST_DELAY)
            .with_max_delay(RELAY_OUTPUT_MAX_DELAY)
            .with_factor(2.0)
            .with_max_times(RELAY_OUTPUT_RETRIES);
        let looks = std::sync::atomic::AtomicUsize::new(0);
        let winner = (|| async {
            looks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match self.relay_winner(attempts).await {
                Ok(Some(winner)) => Ok(winner),
                Ok(None) => Err(Look::NotIndexed),
                Err(error) => Err(Look::Failed(error)),
            }
        })
        .retry(backoff)
        .sleep(backon::FuturesTimerSleeper)
        .when(|look| matches!(look, Look::NotIndexed))
        .await;
        match winner {
            Ok(winner) => {
                let looks = looks.into_inner();
                if looks > 1 {
                    tracing::info!(
                        observations = looks,
                        "the note source indexed a relayed Curvy aggregation after the relayer reported it"
                    );
                }
                Ok(Some(winner))
            }
            Err(Look::NotIndexed) => Ok(None),
            Err(Look::Failed(error)) => Err(error),
        }
    }

    /// What the relayer knows of one attempt: by request id, then by intent if the id is gone, by
    /// intent alone if the id was never learnt, and nothing for an attempt never posted.
    async fn lookup_relay_attempt(
        relay: &relayer::RelayClient,
        attempt: &StoredRelayAggregation,
    ) -> Result<Option<relayer::RelaySubmission>, relayer::RelayError> {
        if let Some(id) = &attempt.request_id {
            match relay.status(id).await {
                // The intent may outlive the request-id lookup. Consult it before proving again.
                Err(error @ relayer::RelayError::MissingRequest(_)) => relay
                    .by_intent(&attempt.intent, attempt.chain_id)
                    .await
                    .and_then(|found| found.map(Some).ok_or(error)),
                result => result.map(Some),
            }
        } else if attempt.attempted {
            relay.by_intent(&attempt.intent, attempt.chain_id).await
        } else {
            Ok(None)
        }
    }

    /// Asks about the attempts older than `newest`, a proof the relayer refused with a `409`,
    /// newest first. Only the POST tells whether the spend is free: this finds an older attempt
    /// that has landed, and whether the refused proof is possibly stale.
    async fn ask_older_relay_attempts(
        &self,
        relay: &relayer::RelayClient,
        attempts: &[StoredRelayAggregation],
        newest: usize,
    ) -> Result<OlderRelayAttempts, RsSdkCurvyAdapterError> {
        let mut newly_failed = Vec::new();
        // One request timeout for the whole scan: the chain lock is held, and the POST waits behind it.
        let deadline = tokio::time::Instant::now() + relay.request_timeout();
        for (index, attempt) in attempts[..newest].iter().enumerate().rev() {
            // `Failed` is final: only the newest attempt is posted again, and a landing is found on chain by
            // `relay_winner`.
            if attempt.last_status == Some(relayer::RelayStatus::Failed) {
                continue;
            }
            let lookup = tokio::time::timeout_at(deadline, Self::lookup_relay_attempt(relay, attempt)).await;
            let Ok(lookup) = lookup else {
                tracing::debug!(index, "out of time to ask about older Curvy aggregation attempts");
                break;
            };
            let submission = match lookup {
                Ok(Some(submission)) => submission,
                Ok(None) => continue,
                Err(error) => {
                    // The POST answers with the same fault or with the 409, which is only a deferral.
                    if !error.permits_replacement() {
                        tracing::debug!(%error, index, "could not ask about an older Curvy aggregation attempt");
                    }
                    continue;
                }
            };
            if submission.status == relayer::RelayStatus::Failed {
                // Only news frees the spend: a failure already seen did not stop the relayer refusing.
                // A named 409 shares one request id between attempts, so any row holding it counts.
                let seen = attempts.iter().any(|other| {
                    other.last_status == Some(relayer::RelayStatus::Failed)
                        && other.request_id.as_deref() == Some(submission.request_id.as_str())
                });
                if !seen {
                    newly_failed.push((index, submission.request_id.clone()));
                }
                continue;
            }
            tracing::info!(
                request_id = %submission.request_id,
                status = ?submission.status,
                "an older Curvy aggregation attempt holds the spend"
            );
            let mut holder = attempt.clone();
            holder.request_id = Some(submission.request_id.clone());
            holder.observe_progress(submission.status, submission.transaction_hash.clone());
            self.save_relay_attempt(index, holder.clone())?;
            // Not waited for: the chain lock is held, and the caller asks again soon.
            return Ok(if submission.status.is_on_chain() {
                OlderRelayAttempts::Landed(index, Box::new(holder), submission)
            } else {
                OlderRelayAttempts::Unsettled
            });
        }
        Ok(if newly_failed.is_empty() {
            OlderRelayAttempts::Unsettled
        } else {
            OlderRelayAttempts::NewlyFailed(newly_failed)
        })
    }

    /// Called with the chain lock held before funding operations, never by the read-only
    /// deployment consistency check. At most one replacement is proved per invocation.
    async fn reconcile_relay_aggregation(&self) -> Result<Option<RelayAggregationOutcome>, RsSdkCurvyAdapterError> {
        self.reconcile_relay_aggregation_with(|| self.rebuild_relay_aggregation())
            .await
    }

    async fn reconcile_relay_aggregation_with<F, Fut>(
        &self,
        mut rebuild: F,
    ) -> Result<Option<RelayAggregationOutcome>, RsSdkCurvyAdapterError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<(), RsSdkCurvyAdapterError>>,
    {
        let mut rebuilt = false;
        loop {
            let attempts = {
                let state = self.state.lock();
                if state
                    .relay_intents
                    .iter()
                    .any(|intent| intent.action.eq_ignore_ascii_case("aggregation"))
                {
                    return Err(RsSdkCurvyAdapterError::IncompleteRelayRecovery);
                }
                state.relay_aggregations.clone()
            };
            let Some(mut pending) = attempts.last().cloned() else {
                return Ok(None);
            };
            let (_, endpoints) = self.client().await?;
            if attempts.iter().any(|attempt| {
                endpoints.chain_id != attempt.chain_id
                    || !endpoints.aggregator.eq_ignore_ascii_case(&attempt.aggregator)
            }) {
                return Err(RsSdkCurvyAdapterError::InvalidValue(
                    "pending aggregation belongs to another deployment".to_owned(),
                ));
            }
            if let Some(winner) = self.relay_winner(&attempts).await? {
                if attempts.len() > 1 {
                    self.check_relay_outputs_finalized(&attempts[winner]).await?;
                }
                return self.finish_relay_aggregation(Some(winner));
            }
            // A proof made before circuit versions is refused by the aggregator. One never posted is
            // proved again rather than replayed; one already posted is left to the relayer's verdict,
            // since it may have landed before the upgrade.
            // Only a lone never-posted attempt is provably unpaid; a posted one may still pay its whole batch, once.
            let never_posted = attempts.len() == 1 && !pending.attempted;
            if never_posted && self.allocations_cancelled(&pending.allocation_ids) {
                return self.discard_cancelled_relay_aggregation();
            }
            if pending.circuit.is_none() && !pending.attempted && !pending.rebuild {
                pending.rebuild = true;
                self.save_relay_attempt(attempts.len() - 1, pending.clone())?;
            }
            if pending.rebuild {
                if attempts.len() >= MAX_RELAY_AGGREGATION_ATTEMPTS {
                    return Err(RsSdkCurvyAdapterError::RelayAttemptLimit);
                }
                rebuild().await?;
                rebuilt = true;
                continue;
            }
            let relay = self.relay.as_ref().ok_or_else(|| {
                RsSdkCurvyAdapterError::InvalidValue(
                    "configure the relayer to recover the pending aggregation".to_owned(),
                )
            })?;
            let mut index = attempts.len() - 1;
            let lookup = Self::lookup_relay_attempt(relay, &pending).await;
            // The Session can close while the lookup is in flight.
            let discardable = never_posted && self.allocations_cancelled(&pending.allocation_ids);
            let known = match lookup {
                Ok(known) => known,
                Err(relayer::RelayError::MissingRequest(_)) if discardable => {
                    return self.discard_cancelled_relay_aggregation();
                }
                Err(error) => {
                    if error.permits_replacement() {
                        pending.rebuild = true;
                        self.save_relay_attempt(index, pending)?;
                        if !rebuilt {
                            continue;
                        }
                    }
                    return Err(error.into());
                }
            };
            // A proof the relayer refused with a `409` means another submission held the spend. Look for
            // an older attempt that has landed; once one has failed the refused proof is possibly stale.
            let mut landed_older = None;
            if known.is_none() && pending.attempted && pending.conflicted && index > 0 {
                match self.ask_older_relay_attempts(relay, &attempts, index).await? {
                    OlderRelayAttempts::Landed(older, holder, landed) => landed_older = Some((older, *holder, landed)),
                    OlderRelayAttempts::NewlyFailed(failed) if attempts.len() < MAX_RELAY_AGGREGATION_ATTEMPTS => {
                        // One save, so a crash cannot lose the news or act on it twice.
                        let mut current = self.state.lock();
                        let mut next = current.clone();
                        for (older, request_id) in failed {
                            // The id too, so another row naming this request does not find it new.
                            next.relay_aggregations[older].request_id = Some(request_id);
                            next.relay_aggregations[older].last_status = Some(relayer::RelayStatus::Failed);
                        }
                        next.relay_aggregations[index].rebuild = true;
                        self.store.save(&next)?;
                        *current = next;
                        continue;
                    }
                    _ => {}
                }
            }
            let submission = if let Some(known) = known {
                known
            } else if let Some((older, holder, landed)) = landed_older {
                index = older;
                pending = holder;
                landed
            } else if discardable {
                return self.discard_cancelled_relay_aggregation();
            } else {
                // The relayer does not hold it, and a proof without a circuit version cannot be
                // posted again: prove it again.
                let Some(circuit) = pending.circuit else {
                    pending.rebuild = true;
                    self.save_relay_attempt(index, pending)?;
                    continue;
                };
                let was_attempted = pending.attempted;
                pending.attempted = true;
                self.save_relay_attempt(index, pending.clone())?;
                match relay
                    .submit(
                        curvy_abi::RelayAction::Aggregation,
                        pending.chain_id,
                        pending.max_inputs,
                        circuit,
                        &pending.proof,
                        &pending.public_signals,
                        &pending.request_key,
                        &pending.spend_key,
                        &pending.intent,
                    )
                    .await
                {
                    Ok(submission) => submission,
                    Err(error) => {
                        if matches!(error, relayer::RelayError::Conflict(_)) {
                            // Never drop it: its change note's secrets are only in the journal.
                            pending.conflicted = true;
                            self.save_relay_attempt(index, pending.clone())?;
                        }
                        if matches!(error, relayer::RelayError::Rejected(_)) {
                            if !was_attempted && attempts.len() == 1 {
                                self.finish_relay_aggregation(None)?;
                            } else {
                                if was_attempted {
                                    pending.rebuild = true;
                                    self.save_relay_attempt(index, pending)?;
                                } else {
                                    // This candidate's only POST was definitively refused.
                                    // Keep the older uncertain proofs, but do not fill the
                                    // journal with replacements that were never accepted.
                                    let mut current = self.state.lock();
                                    let mut next = current.clone();
                                    next.relay_aggregations.pop();
                                    self.store.save(&next)?;
                                    *current = next;
                                }
                                if !rebuilt {
                                    continue;
                                }
                            }
                        }
                        return Err(error.into());
                    }
                }
            };
            pending.request_id = Some(submission.request_id.clone());
            pending.observe_progress(submission.status, submission.transaction_hash.clone());
            self.save_relay_attempt(index, pending.clone())?;
            let landed = match relay.await_inclusion(submission, self.config.relay_timeout).await {
                Ok(landed) => landed,
                Err(error) => {
                    if error.permits_replacement() {
                        pending.rebuild = true;
                        self.save_relay_attempt(index, pending)?;
                        if !rebuilt {
                            continue;
                        }
                    } else if let relayer::RelayError::Timeout {
                        status,
                        transaction_hash,
                        progressed,
                        ..
                    } = &error
                    {
                        pending.observe_progress(*status, transaction_hash.clone());
                        if *progressed {
                            pending.timeouts_without_progress = 0;
                        }
                        pending.timeouts_without_progress = pending.timeouts_without_progress.saturating_add(1);
                        pending.rebuild = pending.timeouts_without_progress >= MAX_RELAY_TIMEOUTS_WITHOUT_PROGRESS;
                        self.save_relay_attempt(index, pending)?;
                    } else if matches!(error, relayer::RelayError::Failed(_)) {
                        if attempts.len() == 1 {
                            self.finish_relay_aggregation(None)?;
                        } else {
                            // Failure of one candidate says nothing about the other proofs. Journal it,
                            // so a later look at this attempt does not count the failure as news again.
                            // The replayed proof is possibly stale (its fee root expired, say): a fresh
                            // one in this call pays the deposits waiting behind it. A proof made in this
                            // call that fails too is returned, so a call fills at most one journal slot.
                            pending.rebuild = true;
                            pending.last_status = Some(relayer::RelayStatus::Failed);
                            self.save_relay_attempt(index, pending)?;
                            if !rebuilt {
                                continue;
                            }
                        }
                    }
                    return Err(error.into());
                }
            };
            pending.observe_progress(landed.status, landed.transaction_hash.clone());
            let transaction_hash = pending.transaction_hash.clone();
            self.save_relay_attempt(index, pending)?;
            // A 409 can refer to an older candidate. Identify the winner by its outputs.
            let attempts = self.state.lock().relay_aggregations.clone();
            let Some(winner) = self.observe_relay_winner(&attempts).await? else {
                return Err(RsSdkCurvyAdapterError::AmbiguousAllocation);
            };
            // Persist metadata before waiting for finality, including a conflict that
            // identified an older candidate whose original POST response was lost.
            let mut winning_attempt = attempts[winner].clone();
            winning_attempt.request_id = Some(landed.request_id);
            winning_attempt.transaction_hash = transaction_hash.or(winning_attempt.transaction_hash);
            self.save_relay_attempt(winner, winning_attempt.clone())?;
            if attempts.len() > 1 {
                self.check_relay_outputs_finalized(&winning_attempt).await?;
            }
            return self.finish_relay_aggregation(Some(winner));
        }
    }

    /// Journals a self-submitted aggregation, then submits it.
    ///
    /// The attempt's inputs and private outputs — and the allocation records — become durable
    /// *before* the SDK broadcasts, so a crash at any later point leaves something to reconcile
    /// against the chain instead of an allocation with no recovery data. A replacement must
    /// preserve the inputs and allocations of the attempts it competes with: that is what lets
    /// the nullifiers guarantee at most one of them lands.
    async fn submit_operator_aggregation(
        &self,
        client: &CurvyClient,
        endpoints: &CurvyChainEndpoints,
        request: curvy_sdk::PixAggregationRequest,
        inputs: &[OwnedNote],
        records: &[StoredAllocation],
    ) -> Result<Vec<TxLedger>, RsSdkCurvyAdapterError> {
        let index = {
            let mut current = self.state.lock();
            let attempt = StoredOperatorAggregation {
                chain_id: endpoints.chain_id,
                aggregator: endpoints.aggregator.clone(),
                inputs: inputs.iter().map(StoredNote::from).collect(),
                change: StoredNote::from(&request.change),
                emitted: request
                    .emitted_notes
                    .iter()
                    .filter(|note| note.amount != Fr::from(0u8))
                    .map(StoredNote::from)
                    .collect(),
                allocation_ids: records.iter().map(|record| record.id).collect(),
            };
            // A replacement is exempt: see `reconcile_operator_aggregation_with`.
            let is_replacement = !current.operator_aggregations.is_empty();
            if !is_replacement && self.allocations_cancelled(&attempt.allocation_ids) {
                return Err(RsSdkCurvyAdapterError::AllocationCancelled);
            }
            if let Some(previous) = current.operator_aggregations.last()
                && (previous.inputs != attempt.inputs
                    || previous.allocation_ids != attempt.allocation_ids
                    || previous.chain_id != attempt.chain_id
                    || !previous.aggregator.eq_ignore_ascii_case(&attempt.aggregator))
            {
                return Err(RsSdkCurvyAdapterError::InvalidValue(
                    "a replacement aggregation must preserve its deployment, inputs and allocations".to_owned(),
                ));
            }
            if current.operator_aggregations.len() >= MAX_RELAY_AGGREGATION_ATTEMPTS {
                return Err(RsSdkCurvyAdapterError::RelayAttemptLimit);
            }
            let mut next = current.clone();
            next.operator_aggregations.push(attempt);
            self.store.save_update(&next, records, &[])?;
            *current = next;
            current.operator_aggregations.len() - 1
        };
        match client
            .submit_pix_aggregation(request, &self.config.operator_private_key, self.config.route)
            .await
        {
            Ok(result) => {
                if index > 0 {
                    // Earlier attempts spent the same inputs; only a finalized tree rules out a
                    // reorg that lets one of them win after all.
                    let emitted = self.state.lock().operator_aggregations[index].emitted.clone();
                    self.check_outputs_finalized(&emitted).await?;
                }
                self.finish_operator_aggregation(Some(index))?;
                for entry in &result.ledger {
                    tracing::info!(tx = %entry.tx_hash, allocations = records.len(), "aggregated Curvy PIX allocations");
                }
                Ok(result.ledger)
            }
            Err(error) => {
                if curvy_sdk::ambiguous_pix_aggregation(&error).is_none()
                    && curvy_sdk::ambiguous_submission(&error).is_none()
                {
                    // The SDK knows this attempt did not land. Earlier ones still may.
                    self.drop_operator_attempt(index)?;
                }
                Err(error.into())
            }
        }
    }

    /// Settles the journal: `Some(winner)` books that attempt's outputs and completes its
    /// allocations; `None` releases the inputs and forgets the allocations, which is only sound
    /// when no attempt can land.
    fn finish_operator_aggregation(&self, winner: Option<usize>) -> Result<(), RsSdkCurvyAdapterError> {
        let mut current = self.state.lock();
        let Some(attempt) = current.operator_aggregations.get(winner.unwrap_or(0)).cloned() else {
            return Ok(());
        };
        let mut next = current.clone();
        next.operator_aggregations.clear();
        let (completed, remove) = if winner.is_some() {
            next.funding.retain(|note| !attempt.inputs.contains(note));
            if OwnedNote::try_from(&attempt.change)?.amount != Fr::from(0u8) {
                next.funding.push(attempt.change.clone());
            }
            next.pending.extend(attempt.emitted.clone());
            (self.store.completed_allocations(&attempt.allocation_ids)?, Vec::new())
        } else {
            (Vec::new(), attempt.allocation_ids.clone())
        };
        self.store.save_update(&next, &completed, &remove)?;
        *current = next;
        Ok(())
    }

    /// Forgets one attempt the SDK reported as definitively failed; the last one out also
    /// releases the inputs and allocations.
    fn drop_operator_attempt(&self, index: usize) -> Result<(), RsSdkCurvyAdapterError> {
        if self.state.lock().operator_aggregations.len() == 1 {
            return self.finish_operator_aggregation(None);
        }
        let mut current = self.state.lock();
        let mut next = current.clone();
        next.operator_aggregations.remove(index);
        self.store.save(&next)?;
        *current = next;
        Ok(())
    }

    /// Resolves a journalled self-submitted aggregation before anything else spends funding.
    ///
    /// An attempt whose outputs the chain knows is the winner and is booked. When none is
    /// known — the process stopped after journalling, before or after broadcast — a replacement
    /// is proved over the same inputs and allocations and submitted: if an earlier copy is still
    /// on its way, the two share nullifiers and only one can land, and the journal keeps both
    /// sets of outputs until the chain says which. Called with the chain lock held.
    async fn reconcile_operator_aggregation(&self) -> Result<(), RsSdkCurvyAdapterError> {
        self.reconcile_operator_aggregation_with(|| async { self.retry_operator_aggregation().await.map(|_| ()) })
            .await
    }

    /// A crash between journal and broadcast leaves an attempt whose outputs never show. A closed
    /// Session's attempt is retried anyway: holding it back would block every later allocation, and
    /// the shared nullifiers cap the cost at the uncertain attempt's batch, paid once.
    async fn reconcile_operator_aggregation_with<F, Fut>(&self, retry: F) -> Result<(), RsSdkCurvyAdapterError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), RsSdkCurvyAdapterError>>,
    {
        let attempts = self.state.lock().operator_aggregations.clone();
        if attempts.is_empty() {
            return Ok(());
        }
        let (_, endpoints) = self.client().await?;
        if attempts.iter().any(|attempt| {
            endpoints.chain_id != attempt.chain_id || !endpoints.aggregator.eq_ignore_ascii_case(&attempt.aggregator)
        }) {
            return Err(RsSdkCurvyAdapterError::InvalidValue(
                "pending aggregation belongs to another deployment".to_owned(),
            ));
        }
        for (index, attempt) in attempts.iter().enumerate() {
            if self.notes_known(&attempt.emitted).await? {
                if attempts.len() > 1 {
                    self.check_outputs_finalized(&attempt.emitted).await?;
                }
                self.finish_operator_aggregation(Some(index))?;
                tracing::info!(
                    allocations = attempt.allocation_ids.len(),
                    "a journalled Curvy PIX aggregation landed"
                );
                return self.recover_pending().await.map(|_| ());
            }
        }
        // Its call stops before the journal, so only a crash leaves one: whether it was broadcast is unknown.
        if attempts.len() >= MAX_RELAY_AGGREGATION_ATTEMPTS {
            return Err(RsSdkCurvyAdapterError::RelayAttemptLimit);
        }
        retry().await
    }

    /// Proves and submits a replacement for the journalled aggregation, over its inputs.
    async fn retry_operator_aggregation(&self) -> Result<Vec<TxLedger>, RsSdkCurvyAdapterError> {
        let pending = self
            .state
            .lock()
            .operator_aggregations
            .last()
            .cloned()
            .ok_or(RsSdkCurvyAdapterError::AmbiguousAllocation)?;
        let inputs = pending
            .inputs
            .iter()
            .map(OwnedNote::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let records = pending
            .allocation_ids
            .iter()
            .map(|id| {
                self.store.allocation(id)?.ok_or_else(|| {
                    RsSdkCurvyAdapterError::InvalidValue("missing prepared allocation record".to_owned())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let allocations = records
            .iter()
            .map(StoredAllocation::prover_allocation)
            .collect::<Result<Vec<_>, RsSdkCurvyAdapterError>>()?;
        let (client, endpoints) = self.client().await?;
        let fee_recipient = self.fee_recipient().await?;
        tracing::info!(
            attempts = self.state.lock().operator_aggregations.len(),
            "no journalled Curvy PIX aggregation landed; proving a replacement over the same inputs"
        );
        let request = off_runtime_workers(client.build_pix_aggregation(
            &self.spender,
            &inputs,
            &allocations,
            None,
            fee_recipient.as_ref(),
        ))
        .await?;
        let mut ledger = self
            .submit_operator_aggregation(client, endpoints, request, &inputs, &records)
            .await?;
        ledger.extend(self.recover_pending().await?);
        Ok(ledger)
    }

    /// Records an intent before submitting under it, and clears it once the outcome is known.
    fn journal_intent(&self, intent: &str, action: &str, spend_key: &str) -> Result<(), RsSdkCurvyAdapterError> {
        let mut state = self.state.lock();
        state.relay_intents.push(StoredRelayIntent {
            intent: intent.to_owned(),
            action: action.to_owned(),
            spend_key: spend_key.to_owned(),
        });
        self.store.save(&state)
    }

    fn clear_intent(&self, intent: &str) -> Result<(), RsSdkCurvyAdapterError> {
        let mut state = self.state.lock();
        state.relay_intents.retain(|stored| stored.intent != intent);
        self.store.save(&state)
    }

    /// Submits a proof through the relayer and waits for it to land.
    ///
    /// The intent id is ours and is journalled first, so a lost response is recoverable: the
    /// relayer can be asked what became of that intent even though we never saw a `requestId`.
    #[allow(clippy::too_many_arguments)]
    async fn relay_submit(
        &self,
        relay: &RelayClient,
        chain_id: u64,
        action: curvy_abi::RelayAction,
        max_inputs: usize,
        circuit: CircuitRef,
        proof: &curvy_abi::curvy_types::Groth16Proof,
        public_signals: &[String],
        request_key: &str,
        spend_key: &str,
    ) -> Result<(), RsSdkCurvyAdapterError> {
        let intent = uuid_v4();
        self.journal_intent(&intent, action.as_str(), spend_key)?;
        let submitted = relay
            .submit(
                action,
                chain_id,
                max_inputs,
                circuit,
                proof,
                public_signals,
                request_key,
                spend_key,
                &intent,
            )
            .await;
        let submission = match submitted {
            Ok(submission) => submission,
            Err(error) => {
                // The submission may still have arrived, so ask by intent before deciding.
                match relay.by_intent(&intent, chain_id).await {
                    Ok(Some(recovered)) => recovered,
                    // Definitively never arrived: nothing was spent, so the intent is noise.
                    Ok(None) => {
                        self.clear_intent(&intent)?;
                        return Err(relay_error(error));
                    }
                    // Could not tell. Leave the intent journalled for the next start to resolve.
                    Err(_) => return Err(relay_error(error)),
                }
            }
        };
        let outcome = relay
            .await_inclusion(submission, self.config.relay_timeout)
            .await
            .map_err(relay_error);
        match outcome {
            Ok(landed) => {
                tracing::info!(
                    tx = landed.transaction_hash.as_deref().unwrap_or("<unreported>"),
                    action = action.as_str(),
                    "the Curvy relayer submitted a PIX proof"
                );
                self.clear_intent(&intent)?;
                Ok(())
            }
            // Deliberately keeps the intent: a timeout is not a refusal, and the submission may
            // land after we stop watching.
            Err(error) => Err(error),
        }
    }

    /// Finishes what earlier operations left behind, ahead of `allocate_all`'s chunk loop: reconciles the
    /// journals and sorts `deposits` into the ones still to allocate and the ones an earlier run completed
    /// (the flag), then commits the pending notes in operator mode; a relayer deployment leaves them to its
    /// batch-prover. Must be called with the chain lock held.
    async fn settle_earlier_operations(
        &self,
        deposits: &[(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)],
    ) -> Result<
        (
            Vec<(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)>,
            bool,
            Vec<TxLedger>,
        ),
        RsSdkCurvyAdapterError,
    > {
        // Reconciliation resumes an aggregation an earlier run may have broadcast, and a rebuild
        // re-proves one it may still land. Whatever the error here, it is not a pre-submission
        // refusal: the caller tags it as such rather than reading it as fund-free.
        self.reconcile_relay_aggregation().await?;
        let ambiguous = self.state.lock().ambiguous_allocation;
        if ambiguous && !self.reconcile_ambiguous_allocation().await? {
            return Err(RsSdkCurvyAdapterError::AmbiguousAllocation);
        }
        self.reconcile_operator_aggregation().await?;
        let (pending, completed_earlier) = {
            // Every journal has been reconciled above, so a prepared record none of them names
            // was never submitted: its preparation was interrupted before the attempt was
            // journalled. It is prepared again rather than blocking the allocation for good.
            let journalled = {
                let state = self.state.lock();
                state
                    .relay_aggregations
                    .iter()
                    .flat_map(|attempt| attempt.allocation_ids.iter())
                    .chain(
                        state
                            .operator_aggregations
                            .iter()
                            .flat_map(|attempt| attempt.allocation_ids.iter()),
                    )
                    .chain(state.ambiguous_allocation_ids.iter())
                    .copied()
                    .collect::<std::collections::HashSet<_>>()
            };
            let mut pending = Vec::new();
            let mut completed_earlier = false;
            for (id, address, scan_key, amount) in deposits {
                if let Some(existing) = self.store.allocation(&id_bytes(id))? {
                    if !existing.matches(address, *scan_key, *amount) {
                        return Err(RsSdkCurvyAdapterError::ConflictingAllocation);
                    }
                    match existing.stage {
                        StoredAllocationStage::Completed => {
                            completed_earlier = true;
                            continue;
                        }
                        StoredAllocationStage::Prepared if journalled.contains(&existing.id) => {
                            return Err(RsSdkCurvyAdapterError::AmbiguousAllocation);
                        }
                        StoredAllocationStage::Prepared => {
                            tracing::info!(allocation = ?id, "re-preparing an allocation that was never submitted");
                        }
                    }
                }
                pending.push((*id, *address, *scan_key, *amount));
            }
            (pending, completed_earlier)
        };
        let receipts = self.recover_pending().await?;
        Ok((pending, completed_earlier, receipts))
    }

    async fn allocate_all(
        &self,
        deposits: &[(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)],
    ) -> Result<Vec<TxLedger>, RsSdkCurvyAdapterError> {
        let _chain = self.chain.lock().await;
        let call_ids = deposits.iter().map(|(id, ..)| *id).collect::<Vec<_>>();
        let (client, endpoints) = self.client().await?;
        // The batch may be a retry of a call whose first chunk landed, so what it settled is kept.
        let (pending, completed_earlier, mut receipts) = self
            .settle_earlier_operations(deposits)
            .await
            .map_err(|error| self.with_settled_progress(tag_after_submission(error), deposits))?;
        // Whether any aggregation has been submitted (or reconciled) ahead of the current chunk.
        // Once true, no later error proves the call moved no funds: a chunk it follows may land.
        //
        // A deposit that is already `Completed` counts as well. `allocate` re-runs the whole batch
        // after tree lag, so this can be the retry of a call whose first chunk landed; its
        // deposits are skipped here, but the caller fans a failure out to every deposit it handed
        // in, and would refund theirs.
        let mut submitted = !receipts.is_empty() || completed_earlier;
        for chunk in pending.chunks(MAX_ALLOCATIONS_PER_PROOF) {
            let chunk_result = self.allocate_chunk(client, endpoints, chunk).await;
            // A failure here may follow an aggregation a previous chunk (or this one, before the
            // failure) already submitted, so it does not prove the call moved no funds.
            let chunk_result =
                chunk_result.map_err(|error| self.after_chunk_failure(error, submitted, chunk, &call_ids));
            submitted = true;
            receipts.extend(chunk_result?);
        }
        Ok(receipts)
    }

    /// What a failed chunk's `error` becomes. Past an earlier submission, or when the chunk's own aggregation
    /// settled some of its deposits before the failure (a note commit after the submission), it carries the
    /// progress of `call_ids`. Otherwise nothing of the call is known to have settled, and it keeps its own
    /// class: a refusal before the submission stays fund-free, an unknown outcome stays ambiguous.
    /// A record that cannot be read does not count as settled.
    fn after_chunk_failure(
        &self,
        error: RsSdkCurvyAdapterError,
        submitted: bool,
        chunk: &[(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)],
        call_ids: &[PixAddressId],
    ) -> RsSdkCurvyAdapterError {
        let settled_here = || {
            chunk.iter().any(|(id, ..)| {
                matches!(
                    self.store.allocation(&id_bytes(id)),
                    Ok(Some(record)) if record.stage == StoredAllocationStage::Completed
                )
            })
        };
        if submitted || settled_here() {
            self.with_batch_progress(tag_after_submission(error), call_ids)
        } else {
            error
        }
    }

    /// Wraps `error` with which of `ids` an earlier chunk settled and which no aggregation carried.
    /// Every allocation record is saved before its aggregation is submitted, and removed only when no attempt
    /// can land any more, so an id with no record moved nothing. A record that cannot be read is logged and
    /// leaves its own id ambiguous, in neither list, while the others keep what their records say.
    fn with_batch_progress(&self, error: RsSdkCurvyAdapterError, ids: &[PixAddressId]) -> RsSdkCurvyAdapterError {
        let (mut settled, mut unsubmitted) = (Vec::new(), Vec::new());
        for id in ids {
            match self.store.allocation(&id_bytes(id)) {
                Ok(Some(record)) if record.stage == StoredAllocationStage::Completed => settled.push(*id),
                Ok(Some(_)) => {}
                Ok(None) => unsubmitted.push(*id),
                Err(read_error) => {
                    tracing::warn!(
                        %read_error,
                        allocation = ?id,
                        "could not read an allocation record; it stays ambiguous"
                    );
                }
            }
        }
        RsSdkCurvyAdapterError::WithProgress {
            error: Box::new(error),
            settled,
            unsubmitted,
        }
    }

    /// Like [`Self::with_batch_progress`] for a failure before the chunk loop: only the settled deposits are
    /// kept, so the ones waiting behind the earlier operation keep the error's class. A deposit is settled when
    /// its record is `Completed` with these very terms, so an id reused with others is not. A record that cannot
    /// be read is logged and counts as not settled. With nothing settled, `error` is returned as it is.
    fn with_settled_progress(
        &self,
        error: RsSdkCurvyAdapterError,
        deposits: &[(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)],
    ) -> RsSdkCurvyAdapterError {
        let settled = deposits
            .iter()
            .filter_map(|(id, address, scan_key, amount)| {
                let record = self
                    .store
                    .allocation(&id_bytes(id))
                    .inspect_err(|read_error| {
                        tracing::warn!(
                            %read_error,
                            allocation = ?id,
                            "could not read an allocation record; it counts as not settled"
                        );
                    })
                    .ok()
                    .flatten()?;
                (record.stage == StoredAllocationStage::Completed && record.matches(address, *scan_key, *amount))
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        if settled.is_empty() {
            return error;
        }
        RsSdkCurvyAdapterError::WithProgress {
            error: Box::new(error),
            settled,
            unsubmitted: Vec::new(),
        }
    }

    /// Allocates one chunk, the body of [`Self::allocate_all`]'s loop.
    async fn allocate_chunk(
        &self,
        client: &CurvyClient,
        endpoints: &CurvyChainEndpoints,
        chunk: &[(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)],
    ) -> Result<Vec<TxLedger>, RsSdkCurvyAdapterError> {
        let chunk_ids = chunk.iter().map(|(id, ..)| id_bytes(id)).collect::<Vec<_>>();
        if self.allocations_cancelled(&chunk_ids) {
            return Err(RsSdkCurvyAdapterError::AllocationCancelled);
        }
        let mut receipts = Vec::new();
        {
            let token = self.token().await.map_err(before_submission)?;
            // A relayed aggregation carries a gas-reimbursement note for the relayer's operator;
            // a self-submitted one pays its own gas and carries none.
            let relay_fee = match (self.config.submission, self.relay.as_ref()) {
                (CurvySubmission::Relayer, Some(relay)) => Self::relay_fee_recipient(relay, endpoints.chain_id, token)
                    .await
                    .map_err(before_submission)?,
                (CurvySubmission::Relayer, None) => {
                    return Err(RsSdkCurvyAdapterError::InvalidValue(
                        "relayed submission was selected but the pool was built without a relayer".to_owned(),
                    ));
                }
                (CurvySubmission::Operator, _) => None,
            };
            let fee_recipient = self.fee_recipient().await.map_err(before_submission)?;

            let allocations = chunk
                .iter()
                .map(|(_id, address, scan_key, amount)| {
                    let amount = balance_u128(*amount)?;
                    Ok((StoredAllocation::recipient(address, *scan_key)?, amount))
                })
                .collect::<Result<Vec<_>, RsSdkCurvyAdapterError>>()?;
            let total = allocations.iter().try_fold(0_u128, |total, (_, amount)| {
                total
                    .checked_add(*amount)
                    .ok_or_else(|| RsSdkCurvyAdapterError::InvalidValue("allocation total overflows u128".to_owned()))
            })?;
            // The relayer's note is paid out of the same inputs as the allocations, so the funding
            // has to cover it too. Leaving it out would pick a note that covers the allocations
            // alone, and the build would then fail on it with an SDK error rather than
            // `NoFunding` — so an exhausted pool would not be recognised as one.
            let relayer_amount = relay_fee.as_ref().map_or(0, |(_, amount)| *amount);
            let minimum = client
                .pix_minimum_input(&Fr::from(token), total, relayer_amount)
                .await
                .map_err(|error| before_submission(error.into()))?;
            let mut candidates = self
                .state
                .lock()
                .funding
                .iter()
                .map(|stored| {
                    let note = OwnedNote::try_from(stored)?;
                    let amount = fr_to_biguint(&note.amount).try_into().map_err(|_| {
                        RsSdkCurvyAdapterError::InvalidValue("funding amount does not fit u128".to_owned())
                    })?;
                    Ok((stored.clone(), note, amount))
                })
                .collect::<Result<Vec<(_, _, u128)>, RsSdkCurvyAdapterError>>()?;
            candidates.sort_unstable_by_key(|candidate| std::cmp::Reverse(candidate.2));
            // Only a choice between notes that each pay is worth the extra snapshot read.
            let finalized = if candidates.iter().filter(|candidate| candidate.2 >= minimum).count() >= 2 {
                Self::finalized_leaves(client).await
            } else {
                None
            };
            let largest = candidates.iter().find(|candidate| candidate.2 >= minimum);
            // The build looks every input up in the finalized tree and refuses one it cannot find yet.
            let committed = finalized.as_ref().and_then(|leaves| {
                candidates
                    .iter()
                    .find(|candidate| candidate.2 >= minimum && leaves.contains(&fr_to_dec(&candidate.1.note_id())))
            });
            if let (Some(committed), Some(largest)) = (committed, largest)
                && committed.0 != largest.0
            {
                tracing::info!(
                    spent = %HoprBalance::from(U256::from(committed.2)),
                    largest = %HoprBalance::from(U256::from(largest.2)),
                    "spending a funding note the finalized tree holds, not a larger one it does not hold yet"
                );
            }
            let funding = if let Some(single) = committed.or(largest) {
                vec![single.clone()]
            } else {
                let selected = candidates.into_iter().take(MAX_ALLOCATION_INPUTS).collect::<Vec<_>>();
                let available = spendable_total(selected.iter().map(|candidate| candidate.2))?;
                if available < minimum {
                    return Err(RsSdkCurvyAdapterError::NoFunding { required: minimum });
                }
                selected
            };
            let allocation_records = chunk
                .iter()
                .map(|(id, address, scan_key, amount)| StoredAllocation::new(*id, address, *scan_key, *amount))
                .collect::<Result<Vec<_>, _>>()?;
            let funding_notes = funding.iter().map(|(_, note, _)| note.clone()).collect::<Vec<_>>();
            let request = off_runtime_workers(client.build_pix_aggregation(
                &self.spender,
                &funding_notes,
                &allocations,
                relay_fee.as_ref().map(|(identity, amount)| (identity, *amount)),
                fee_recipient.as_ref(),
            ))
            .await
            // The build only reads and proves: nothing is journalled or sent before it returns.
            .map_err(|error| before_submission(error.into()))?;
            if self.config.submission == CurvySubmission::Relayer {
                self.prepare_relay_aggregation(&request, endpoints, &funding_notes, &allocation_records)?;
                // Past this point the aggregation may have been POSTed: a rebuild inside the
                // reconcile re-proves it and can refuse on a rotated fee key or a re-quoted fee,
                // which looks fund-free but is not. Tagged here because the caller's per-chunk
                // rule only applies from the *second* chunk on. Errors retain the request and
                // its outputs.
                let settled = self.reconcile_relay_aggregation().await.map_err(tag_after_submission)?;
                // Only a closed Session discards a fresh journal unsettled, and only before its POST.
                if settled.is_none() {
                    return Err(RsSdkCurvyAdapterError::AllocationCancelled);
                }
            } else {
                receipts.extend(
                    self.submit_operator_aggregation(client, endpoints, request, &funding_notes, &allocation_records)
                        .await?,
                );
            }
            receipts.extend(self.recover_pending().await?);
        }
        Ok(receipts)
    }

    /// The finalized tree's leaves, as the decimal note ids the SDK's build looks its inputs up by.
    /// It is read only to choose between funding notes, so a failure is never an allocation
    /// failure: the choice is then made as before and the build finds out for itself. Every
    /// failure warns, since losing the preference costs the allocation the tree lag.
    async fn finalized_leaves(client: &CurvyClient) -> Option<std::collections::HashSet<String>> {
        match tokio::time::timeout(FUNDING_SNAPSHOT_TIMEOUT, client.notes.notes_tree_snapshot()).await {
            Ok(Ok(Some(snapshot))) => Some(snapshot.leaves.into_iter().collect()),
            Ok(Ok(None)) => {
                tracing::warn!("no finalized notes tree is available yet; choosing funding without it");
                None
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "could not read the finalized notes tree; choosing funding without it");
                None
            }
            Err(_) => {
                tracing::warn!(
                    timeout = ?FUNDING_SNAPSHOT_TIMEOUT,
                    "timed out reading the finalized notes tree; choosing funding without it"
                );
                None
            }
        }
    }

    fn owned_note(note: &CommittedCurvyNote) -> Result<OwnedNote, RsSdkCurvyAdapterError> {
        let view_tag: u8 = fr_to_biguint(&note.note.view_tag)
            .try_into()
            .map_err(|_| RsSdkCurvyAdapterError::InvalidValue("note view tag does not fit one byte".to_owned()))?;
        Ok(OwnedNote {
            owner_pub: note.note.owner_pub,
            shared_secret: note.note.shared_secret,
            ephemeral_key: note.note.ephemeral_key,
            view_tag: view_tag.into(),
            amount: note.note.amount,
            token: note.note.token,
        })
    }

    /// Picks the notes to withdraw. Curvy cannot make change on a withdrawal, so a partial
    /// `amount` has to be an exact sum of whole notes.
    ///
    /// The exact subset is searched for rather than taken as a descending prefix: `[7, 5]` for
    /// `5` must pick the `5`, which a greedy prefix never reaches. The search is bounded by
    /// [`MAX_NOTE_SELECTION_STEPS`], because a deposit address holds a handful of notes and an
    /// unbounded subset-sum over a pathological one is not worth stalling a sweep for. When
    /// nothing exact is found, the greedy prefix is still what the error reports.
    ///
    /// Zero-amount notes are left out: the withdrawal refuses them as inputs, and the scan stores
    /// none, but a store written before it may hold some.
    fn select_notes(
        notes: Vec<CommittedCurvyNote>,
        amount: Option<HoprBalance>,
    ) -> Result<Vec<OwnedNote>, RsSdkCurvyAdapterError> {
        let mut notes = notes.iter().map(Self::owned_note).collect::<Result<Vec<_>, _>>()?;
        notes.retain(|note| note.amount != Fr::from(0u8));
        let Some(target) = amount else {
            return Ok(notes);
        };
        let target = balance_u128(target)?;
        notes.sort_by_key(|note| std::cmp::Reverse(fr_to_biguint(&note.amount)));
        let values = notes
            .iter()
            .map(|note| {
                u128::try_from(fr_to_biguint(&note.amount))
                    .map_err(|_| RsSdkCurvyAdapterError::InvalidValue("note amount does not fit u128".to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let available = values.iter().try_fold(0_u128, |total, value| {
            total
                .checked_add(*value)
                .ok_or_else(|| RsSdkCurvyAdapterError::InvalidValue("note total overflows u128".to_owned()))
        })?;
        if available < target {
            return Err(RsSdkCurvyAdapterError::InsufficientNotes {
                requested: target,
                available,
            });
        }
        if let Some(indices) = exact_note_subset(&values, target, MAX_NOTE_SELECTION_STEPS) {
            let mut notes = notes.into_iter().map(Some).collect::<Vec<_>>();
            return Ok(indices.into_iter().filter_map(|index| notes[index].take()).collect());
        }
        let mut selected = 0_u128;
        for value in &values {
            if selected >= target {
                break;
            }
            selected += value;
        }
        Err(RsSdkCurvyAdapterError::InexactWithdrawal {
            requested: target,
            selected,
        })
    }

    async fn withdraw_notes(
        &self,
        secret: &ScalarSigningKey,
        notes: Vec<OwnedNote>,
        destination: Address,
    ) -> Result<CurvyWithdrawalOutcome, RsSdkCurvyAdapterError> {
        let _chain = self.chain.lock().await;
        let (client, endpoints) = self.client().await?;
        // Resolved once, before the first proof, and by the withdrawal mode rather than the
        // allocation one: an Exit keeps its allocations relayed and submits its own withdrawals.
        // Checked up front because a relayed withdrawal with no client can never be submitted, and
        // learning that after paying for a proof is a waste of one.
        let relay = match (self.config.effective_withdrawal_submission(), self.relay.as_ref()) {
            (CurvySubmission::Relayer, Some(relay)) => Some(relay),
            (CurvySubmission::Relayer, None) => {
                return Err(RsSdkCurvyAdapterError::InvalidValue(
                    "relayed submission was selected but the pool was built without a relayer".to_owned(),
                ));
            }
            (CurvySubmission::Operator, _) => None,
        };
        let mut spent_note_ids = Vec::new();
        let mut withdrawn = 0_u128;
        for chunk in notes.chunks(MAX_WITHDRAWAL_INPUTS) {
            let spends = chunk.iter().map(|note| (secret, note)).collect::<Vec<_>>();
            let request = off_runtime_workers(client.build_pix_withdrawal(&spends, &destination.to_string())).await?;
            // No fee note here, unlike an aggregation: the vault reimburses the submitter's gas
            // on chain, which is why the relayer does not price withdrawals at all.
            let amount = match relay {
                Some(relay) => {
                    self.relay_submit(
                        relay,
                        endpoints.chain_id,
                        curvy_abi::RelayAction::Withdrawal,
                        request.max_inputs,
                        request.circuit,
                        &request.proof,
                        &request.public_signals,
                        &request.request_key,
                        &request.spend_key,
                    )
                    .await?;
                    tracing::info!(
                        notes = chunk.len(),
                        amount = request.delivered,
                        "relayed a Curvy PIX withdrawal"
                    );
                    request.delivered
                }
                None => {
                    // `submit_pix_withdrawal` signs a *legacy* (type-0) transaction whose gas price
                    // is twice the `chainInfo.gasPrice` Blokli reports, and submits it through
                    // Blokli's `sendTransactionSync`. There is no replacement and no bump: one
                    // attempt, and an ambiguous outcome is resolved by asking whether the
                    // withdrawal's nullifiers were spent, never by resending at a higher price. The
                    // doubling is the only headroom it has against a rise between that read and
                    // inclusion, so a sustained spike can leave the transaction unmined until the
                    // endpoint gives up.
                    let (amount, ledger) = client
                        .submit_pix_withdrawal(&request, &self.config.operator_private_key, self.config.route)
                        .await?;
                    for entry in &ledger {
                        tracing::info!(tx = %entry.tx_hash, notes = chunk.len(), amount, "withdrew Curvy PIX notes");
                    }
                    amount
                }
            };
            withdrawn = withdrawn.saturating_add(amount);
            spent_note_ids.extend(chunk.iter().map(note_id));
        }
        Ok(CurvyWithdrawalOutcome {
            spent_note_ids,
            withdrawn: HoprBalance::from(U256::from(withdrawn)),
        })
    }
}

#[async_trait]
impl<C> CurvySdkAdapter for RsSdkCurvyAdapter<C>
where
    C: BlokliQueryClient + Send + Sync + 'static,
{
    type Error = RsSdkCurvyAdapterError;

    async fn fund(
        &self,
        gross: HoprBalance,
        recovery_address: Address,
        resend: ShieldResend,
    ) -> Result<(), Self::Error> {
        self.shield(balance_u128(gross)?, &recovery_address.to_string(), resend)
            .await
            .map(|_| ())
    }

    async fn shield_in_flight(&self) -> bool {
        let state = self.state.lock();
        state.direct_shield_in_flight.is_some() || state.shield_in_flight.is_some()
    }

    async fn available_balance(&self) -> Result<HoprBalance, Self::Error> {
        // `state.funding` keeps the inputs of an aggregation at full value until its outcome
        // settles, and only then swaps them for the change. What the next allocation will find is
        // the funding without those inputs, and with the journalled change in their place. Not
        // filtered by note status — a note shielded a moment ago is listed before it is committed
        // — which is what the trait documents.
        let mut amounts = {
            let state = self.state.lock();
            let spends = in_flight_spends(&state);
            // The amount alone, as the decimal it is stored in: rebuilding the whole note would
            // convert five field elements per note on every flush, and a note whose other fields
            // do not parse would fail a balance that only needs its amount.
            let amount = |note: &StoredNote| {
                note.amount.parse::<u128>().map_err(|error| {
                    RsSdkCurvyAdapterError::InvalidValue(format!("funding amount does not fit u128: {error}"))
                })
            };
            let mut amounts = state
                .funding
                .iter()
                .filter(|note| !spends.iter().any(|(inputs, _)| inputs.contains(note)))
                .map(amount)
                .collect::<Result<Vec<u128>, _>>()?;
            // Attempts that share their inputs are rivals for one spend: whichever wins leaves at
            // least the smallest change. A zero counts towards that smallest — a rival leaving
            // nothing means the spend may leave nothing — and only then is dropped, since a change
            // of zero is no note at all.
            let mut changes: Vec<(&[StoredNote], u128)> = Vec::new();
            for (inputs, change) in &spends {
                let change = amount(change)?;
                match changes.iter_mut().find(|(rival, _)| rival == inputs) {
                    Some((_, smallest)) => *smallest = (*smallest).min(change),
                    None => changes.push((inputs, change)),
                }
            }
            amounts.extend(
                changes
                    .into_iter()
                    .map(|(_, change)| change)
                    .filter(|change| *change != 0),
            );
            amounts
        };
        // The largest notes are what `allocate_all` picks when no single note suffices.
        amounts.sort_unstable_by_key(|amount| std::cmp::Reverse(*amount));
        Ok(HoprBalance::from(U256::from(spendable_total(amounts)?)))
    }

    async fn allocate(
        &self,
        deposits: Vec<(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)>,
    ) -> Result<(), Self::Error> {
        self.allocate_all(&deposits).await.map(|_| ())
    }

    async fn withdraw(
        &self,
        secret: &ScalarSigningKey,
        notes: Vec<CommittedCurvyNote>,
        dst: Address,
        amount: Option<HoprBalance>,
    ) -> Result<CurvyWithdrawalOutcome, Self::Error> {
        self.withdraw_notes(secret, Self::select_notes(notes, amount)?, dst)
            .await
    }

    async fn chain_state_is_consistent(&self) -> Result<bool, Self::Error> {
        // Take one immutable snapshot without waiting behind proof generation/submission.
        // A pending spend is still from this deployment if its inputs or any candidate's
        // outputs are known. Resolving which candidate won belongs to the funding path.
        //
        // Only a relayed attempt's inputs are left out of the per-note check below, because only
        // relayed attempts are checked on their own just after. An operator attempt's or an
        // ambiguous allocation's inputs stay in, so they are still checked against this chain;
        // `in_flight_spends` lists those too, and leaving them out here would let a journal whose
        // funding is all in flight pass without a single read.
        let (funding, pending, attempts) = {
            let state = self.state.lock();
            (
                state
                    .funding
                    .iter()
                    .filter(|note| {
                        !state
                            .relay_aggregations
                            .iter()
                            .any(|attempt| attempt.inputs.contains(note))
                    })
                    .cloned()
                    .collect::<Vec<_>>(),
                state.pending.clone(),
                state.relay_aggregations.clone(),
            )
        };
        if let Some(first) = attempts.first() {
            let (_, endpoints) = self.client().await?;
            if attempts.iter().any(|attempt| {
                attempt.chain_id != endpoints.chain_id
                    || !attempt.aggregator.eq_ignore_ascii_case(&endpoints.aggregator)
            }) {
                return Ok(false);
            }
            if !self.notes_known(&first.inputs).await? {
                let mut outputs_known = false;
                for attempt in &attempts {
                    if attempt.attempted && self.relay_outputs_known(attempt).await? {
                        outputs_known = true;
                        break;
                    }
                }
                if !outputs_known {
                    return Ok(false);
                }
            }
        }
        // Discovered even for an empty journal: this check is what a fresh pool passes before it hands
        // out deposit data, and it must not pass on a deployment the registry refuses for the pool id.
        let (client, _) = self.client().await?;
        if funding.is_empty() && pending.is_empty() {
            return Ok(true);
        }
        Self::all_notes_have_status(client, funding.iter().chain(pending.iter()), |status| status != 0).await
    }

    fn reset_chain_state(&self) -> Result<(), Self::Error> {
        let mut state = self.state.lock();
        *state = SdkState {
            sealed_spender: state.sealed_spender.clone(),
            ..Default::default()
        };
        self.store.reset(&state)
    }
}

fn balance_u128(balance: HoprBalance) -> Result<u128, RsSdkCurvyAdapterError> {
    u128::try_from(balance.amount())
        .map_err(|_| RsSdkCurvyAdapterError::InvalidValue(format!("{balance} does not fit u128")))
}

/// Indices of a subset of `values` summing exactly to `target`, or `None` when there is none or
/// the search runs out of `budget` steps.
///
/// `values` must be sorted descending and their total must fit `u128`. Depth-first over
/// include/exclude, pruning a branch as soon as the values left cannot reach the target.
fn exact_note_subset(values: &[u128], target: u128, budget: usize) -> Option<Vec<usize>> {
    fn search(
        values: &[u128],
        suffix: &[u128],
        start: usize,
        remaining: u128,
        steps: &mut usize,
        picked: &mut Vec<usize>,
    ) -> bool {
        if remaining == 0 {
            return true;
        }
        for index in start..values.len() {
            if suffix[index] < remaining || *steps == 0 {
                return false;
            }
            *steps -= 1;
            if values[index] > remaining {
                continue;
            }
            picked.push(index);
            if search(values, suffix, index + 1, remaining - values[index], steps, picked) {
                return true;
            }
            picked.pop();
        }
        false
    }

    // suffix[i] = values[i..].sum(); the trailing zero makes the bound total for every index.
    let mut suffix = vec![0_u128; values.len() + 1];
    for index in (0..values.len()).rev() {
        suffix[index] = suffix[index + 1] + values[index];
    }
    let mut steps = budget;
    let mut picked = Vec::new();
    search(values, &suffix, 0, target, &mut steps, &mut picked).then_some(picked)
}

/// Left-pads a stealth private key to the 64 hex digits the SDK requires.
///
/// `stealth::new_meta` used to print a scalar without its leading zero bytes, so roughly one spend key
/// in 256 and one view key in 48 came out shorter than 32 bytes, and nodes have persisted such keys.
/// `Account::from_meta_keys` parses the spend key as exactly 32 bytes, and from `curvy-core` 0.1.1 on the
/// view key as well — a node then fails to start depending on its random draw. The padding changes the
/// encoding only: the scalar, and so every key derived from it, is the same.
fn full_width_key(key: &str) -> String {
    format!("{key:0>64}")
}

fn note_id(note: &OwnedNote) -> String {
    fr_to_be_32(&note.note_id())
        .iter()
        .fold(String::from("0x"), |mut encoded, byte| {
            let _ = write!(encoded, "{byte:02x}");
            encoded
        })
}

#[cfg(test)]
mod tests {
    /// A shield whose transaction has confirmed.
    fn confirmed_shield() -> Confirmed {
        Confirmed {
            tx: format!("0x{}", "ab".repeat(32)),
        }
    }

    /// The payload the chain API encodes is the note as the SDK prepared it, word for word, and
    /// the same note is what `directShield(note)` would take.
    #[test]
    fn the_direct_shield_payload_is_the_sdk_note() -> anyhow::Result<()> {
        let note = OnchainNote {
            owner_hash: "1".to_owned(),
            token: "2".to_owned(),
            amount: "1000".to_owned(),
            ephemeral_key: ["4".to_owned(), "5".to_owned()],
            view_tag: 6,
        };
        let aggregator = Address::from([0xcc; 20]);
        assert_eq!(
            direct_shield_payload(aggregator, &note)?,
            Erc777Payload::Curvy(CurvyErc777Payload::DirectShield {
                aggregator,
                note: CurvyNote {
                    owner_hash: 1.into(),
                    token: 2.into(),
                    amount: 1000.into(),
                    ephemeral_key: [4.into(), 5.into()],
                    view_tag: 6,
                },
            })
        );
        let mut wide = note.clone();
        wide.view_tag = u64::from(u16::MAX) + 1;
        assert!(
            direct_shield_payload(aggregator, &wide).is_err(),
            "a view tag wider than uint16 is refused"
        );
        Ok(())
    }

    /// A CPU-bound tree rebuild must not stall the runtime's only worker: a ticker sharing it
    /// stays on time while the build runs through `off_runtime_workers`. The multi-thread runtime
    /// exercises its `block_in_place` branch.
    #[test]
    fn off_runtime_workers_keeps_the_worker_free() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::{Duration, Instant},
        };

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        // The build is driven from a spawned task: the root future of `block_on` would run on
        // this thread, leaving the single worker to the ticker regardless.
        let (build_time, worst) = runtime
            .block_on(runtime.spawn(async {
                assert_eq!(
                    tokio::runtime::Handle::current().runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                );
                let stop = Arc::new(AtomicBool::new(false));
                let ticker = tokio::spawn({
                    let stop = Arc::clone(&stop);
                    async move {
                        let mut interval = tokio::time::interval(Duration::from_millis(1));
                        let mut worst = Duration::ZERO;
                        let mut last = Instant::now();
                        while !stop.load(Ordering::Relaxed) {
                            interval.tick().await;
                            let now = Instant::now();
                            worst = worst.max(now.duration_since(last));
                            last = now;
                        }
                        worst
                    }
                });
                tokio::time::sleep(Duration::from_millis(20)).await;
                let leaves = (0..20_000u64).map(Fr::from).collect::<Vec<_>>();
                let started = Instant::now();
                off_runtime_workers(async {
                    curvy_core::imt::Imt::from_leaves(30, &leaves);
                })
                .await;
                let build_time = started.elapsed();
                stop.store(true, Ordering::Relaxed);
                (build_time, ticker.await.expect("ticker"))
            }))
            .expect("test task");
        assert!(
            build_time > Duration::from_millis(100),
            "the build must be heavy enough to matter: {build_time:?}"
        );
        assert!(
            worst * 4 < build_time,
            "the ticker stalled for {worst:?} during a {build_time:?} build"
        );
    }

    use curvy_core::{field::Fr, witness::Note};
    use hopr_api::{
        ChainKeypair,
        types::{
            crypto::prelude::{BjjKeypair, Bn254Keypair, Keypair},
            crypto_random::Randomizable,
            internal::prelude::HoprPseudonym,
        },
    };

    use super::{super::state::TEST_PASSWORD, *};
    use crate::pix::pools::curvy::{
        OwnedCurvyDeposit,
        detect::{public_key_from_dec, spend_meta_key_dec, view_key_dec},
    };

    type Adapter = RsSdkCurvyAdapter<blokli_client::BlokliClient>;

    /// Funding scattered over more notes than one allocation can spend is not available to it:
    /// three notes of 40 report 80, what the two largest pay, not 120.
    #[tokio::test]
    async fn the_available_balance_is_what_one_allocation_can_draw_on() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let server = relayer::http_tests::Server::new(|_, _| panic!("no chain access needed")).await;
        let adapter = test_adapter(&state, server.url.clone())?;
        let note = |amount: u128| StoredNote {
            owner_pub: ["1".to_owned(), "2".to_owned()],
            shared_secret: "3".to_owned(),
            ephemeral_key: ["4".to_owned(), "5".to_owned()],
            view_tag: 6,
            amount: amount.to_string(),
            token: "7".to_owned(),
        };
        let balance = |amount: u128| HoprBalance::from(U256::from(amount));

        adapter.state.lock().funding = vec![note(40), note(40), note(40)];
        assert_eq!(
            adapter.available_balance().await?,
            balance(80),
            "the two largest of three"
        );

        adapter.state.lock().funding = vec![note(40), note(100)];
        assert_eq!(adapter.available_balance().await?, balance(140), "two notes: both");

        adapter.state.lock().funding.clear();
        assert_eq!(adapter.available_balance().await?, balance(0), "no notes: nothing");
        Ok(())
    }

    fn test_adapter(state: &RedbCurvyDepositState, url: Url) -> anyhow::Result<Adapter> {
        test_adapter_with_shielder(state, url, None)
    }

    fn test_adapter_with_shielder(
        state: &RedbCurvyDepositState,
        url: Url,
        shielder: Option<DirectShielder>,
    ) -> anyhow::Result<Adapter> {
        test_adapter_with(state, url, shielder, CurvySubmission::Relayer)
    }

    /// Self-submitting, with no relayer at all.
    fn operator_adapter(state: &RedbCurvyDepositState, url: Url) -> anyhow::Result<Adapter> {
        test_adapter_with(state, url, None, CurvySubmission::Operator)
    }

    fn test_adapter_with(
        state: &RedbCurvyDepositState,
        url: Url,
        shielder: Option<DirectShielder>,
        submission: CurvySubmission,
    ) -> anyhow::Result<Adapter> {
        // As the pool builds it: a client only when a relayed submission needs one.
        adapter_with_modes(
            state,
            url,
            shielder,
            submission,
            None,
            submission == CurvySubmission::Relayer,
        )
    }

    /// The same, with a withdrawal-only mode and, optionally, no relayer client.
    ///
    /// The pool builds a relayer client whenever either mode relays, so a missing one is a state
    /// only a hand-built adapter reaches — and the one that shows which mode the withdrawal path
    /// asks, because a relayed withdrawal without a client fails before it proves anything.
    fn adapter_with_modes(
        state: &RedbCurvyDepositState,
        url: Url,
        shielder: Option<DirectShielder>,
        submission: CurvySubmission,
        withdrawal: Option<CurvySubmission>,
        with_relay: bool,
    ) -> anyhow::Result<Adapter> {
        // Stable full-width keys keep recovery tests independent of random SDK key
        // encodings that can omit leading zero bytes on a subsequent reload.
        let store = RedbCurvySdkStore::new(state)?;
        let mut persisted = store.load()?;
        if store.spender(&persisted)?.is_none() {
            store.set_spender(
                &mut persisted,
                &StoredSpender {
                    k: "01".repeat(32),
                    v: "02".repeat(32),
                },
            )?;
            store.save(&persisted)?;
        }
        let blokli = Arc::new(blokli_client::BlokliClient::new(url.clone(), Default::default()));
        // The key is needed by either operator mode, not just by the allocation one.
        let operator_key = if submission == CurvySubmission::Operator || withdrawal == Some(CurvySubmission::Operator) {
            format!("0x{}", "11".repeat(32))
        } else {
            String::new()
        };
        let config = RsSdkCurvyAdapterConfig::new(operator_key, 4)
            .with_modes(CurvyShielding::Direct, submission, Some(url.clone()))
            .with_withdrawal_submission(withdrawal);
        let adapter = Adapter::new(
            blokli,
            url.to_string(),
            config,
            Arc::new(|_, _| Box::pin(async { panic!("unexpected funding call") })),
            shielder,
            if with_relay {
                Some(Arc::new(RelayClient::new(
                    url.clone(),
                    std::time::Duration::from_secs(2),
                )?))
            } else {
                None
            },
            state,
        )?;
        let endpoints = CurvyChainEndpoints {
            aggregator: format!("0x{}", "01".repeat(20)),
            portal_factory: None,
            vault: format!("0x{}", "02".repeat(20)),
            shield_router: Some(format!("0x{}", "05".repeat(20))),
            token_address: format!("0x{}", "03".repeat(20)),
            chain_id: 100,
            network: "test".to_owned(),
        };
        let chain = Arc::new(curvy_chain_blokli::BlokliChain::new(url.as_str().trim_end_matches('/')));
        let client = blokli_curvy_client(chain.clone(), &endpoints, chain);
        assert!(adapter.client.set((client, endpoints)).is_ok());
        Ok(adapter)
    }

    /// A confirmed direct shield is recorded as funding once the aggregator knows its note, and
    /// until then it is waited for, never sent again.
    #[tokio::test]
    async fn a_confirmed_direct_shield_counts_only_once_its_note_is_on_chain() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        for inner_call_succeeds in [false, true] {
            let state = RedbCurvyDepositState::in_memory()?;
            // Resume a journalled shield, so the test needs no fee quote to prepare one.
            let note = Adapter::owned_note(&fixture(7))?;
            let store = RedbCurvySdkStore::new(&state)?;
            let mut persisted = store.load()?;
            persisted.direct_shield_in_flight = Some(StoredDirectShield {
                note: StoredNote::from(&note),
                gross: "7".to_owned(),
                submission: ShieldSubmission::NotSubmitted,
                from_block: None,
            });
            store.save(&persisted)?;

            let landed = Arc::new(AtomicBool::new(false));
            let submissions = Arc::new(AtomicUsize::new(0));
            let last_gross = Arc::new(AtomicU64::new(0));
            // Only the journalled notes land: a lookup also asks for the note at today's fees.
            let journalled = [note_id(&note), note_id(&Adapter::owned_note(&fixture(8))?)];
            let server = relayer::http_tests::Server::new({
                let landed = landed.clone();
                move |path, body| {
                    assert_eq!(path, "/graphql");
                    let query = body["query"].as_str().unwrap();
                    if let Some(response) = feeless_empty_index_response(query) {
                        return Some(response);
                    }
                    if query.contains("curvyVaultToken") {
                        return Some(vault_token_response(&"03".repeat(20)));
                    }
                    assert!(query.contains("curvyNoteStatus"));
                    let id = body["variables"]["noteId"].as_str().unwrap().to_ascii_lowercase();
                    Some(note_status_response(
                        landed.load(Ordering::SeqCst) && journalled.contains(&id),
                    ))
                }
            })
            .await;
            let shielder: DirectShielder = {
                let landed = landed.clone();
                let submissions = submissions.clone();
                let last_gross = last_gross.clone();
                Arc::new(move |_, _, gross| {
                    submissions.fetch_add(1, Ordering::SeqCst);
                    last_gross.store(gross as u64, Ordering::SeqCst);
                    // The transaction confirms either way; only the inner call differs.
                    landed.store(inner_call_succeeds, Ordering::SeqCst);
                    Box::pin(async { Ok(confirmed_shield()) })
                })
            };
            let adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder.clone()))?;
            let safe = Address::from([9_u8; 20]);

            if inner_call_succeeds {
                adapter
                    .fund(HoprBalance::from(U256::from(7_u8)), safe, ShieldResend::AfterGrace)
                    .await?;
                let stored = store.load()?;
                assert_eq!(stored.funding, vec![StoredNote::from(&note)]);
                assert!(stored.direct_shield_in_flight.is_none(), "the journal is settled");
                assert_eq!(submissions.load(Ordering::SeqCst), 1);

                // Funding adds: a second shield — journalled here in place of preparing one, which
                // would need a fee quote, and picked up by a fresh adapter as after a restart —
                // lands as a second note beside the first, and while it is in flight it is resumed
                // with its journalled amount whatever amount is requested.
                let second = Adapter::owned_note(&fixture(8))?;
                let mut persisted = store.load()?;
                persisted.direct_shield_in_flight = Some(StoredDirectShield {
                    note: StoredNote::from(&second),
                    gross: "7".to_owned(),
                    submission: ShieldSubmission::NotSubmitted,
                    from_block: None,
                });
                store.save(&persisted)?;
                landed.store(false, Ordering::SeqCst);
                let restarted = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;
                restarted
                    .fund(HoprBalance::from(U256::from(8_u8)), safe, ShieldResend::AfterGrace)
                    .await?;
                assert_eq!(
                    last_gross.load(Ordering::SeqCst),
                    7,
                    "the journalled amount is resumed, not the requested one"
                );
                let stored = store.load()?;
                assert_eq!(
                    stored.funding,
                    vec![StoredNote::from(&note), StoredNote::from(&second)],
                    "the second funding is added, not substituted"
                );
                assert_eq!(submissions.load(Ordering::SeqCst), 2);
            } else {
                // Confirmed, and the aggregator does not know the note: never sent again.
                for _ in 0..2 {
                    let error = adapter
                        .fund(HoprBalance::from(U256::from(7_u8)), safe, ShieldResend::AfterGrace)
                        .await
                        .unwrap_err();
                    assert!(
                        matches!(error, RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { gross: 7, .. }),
                        "{error}"
                    );
                    assert_eq!(
                        submissions.load(Ordering::SeqCst),
                        1,
                        "a confirmed shield is not resent"
                    );
                }
                let stored = store.load()?;
                assert!(stored.funding.is_empty(), "no phantom funding note");
                assert!(
                    matches!(
                        stored.direct_shield_in_flight.map(|shield| shield.submission),
                        Some(ShieldSubmission::Submitted { .. })
                    ),
                    "journalled as confirmed"
                );
                // The aggregator catches up, and the shield settles without a second send.
                landed.store(true, Ordering::SeqCst);
                adapter
                    .fund(HoprBalance::from(U256::from(7_u8)), safe, ShieldResend::AfterGrace)
                    .await?;
                assert_eq!(submissions.load(Ordering::SeqCst), 1);
                assert_eq!(store.load()?.funding, vec![StoredNote::from(&note)]);
            }
        }
        Ok(())
    }

    /// The note the adapter bakes into an aggregation is priced from the highest paymaster draw,
    /// not from whichever one the first GET happened to return: the gate re-prices at submit time
    /// from a two-mode gas view, so a note sized to a low draw has only the headroom's margin over
    /// the high mode, and is refused before it is queued if the spread is ever wider than that.
    #[tokio::test]
    async fn the_relayer_fee_note_is_priced_from_the_highest_quote_draw() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let draws = Arc::new(AtomicUsize::new(0));
        let server = relayer::http_tests::Server::new({
            let draws = draws.clone();
            move |path, _| {
                if path.starts_with("/relay/paymaster") {
                    // Low for every draw but the last, as the prod gateway alternates.
                    let draw = draws.fetch_add(1, Ordering::SeqCst);
                    let price = if draw + 1 < relayer::FEE_QUOTE_SAMPLES {
                        "16"
                    } else {
                        "118"
                    };
                    return Some((200, relayer::http_tests::paymaster_body(price)));
                }
                assert_eq!(path, "/networks/100");
                Some((
                    200,
                    serde_json::json!({"data":{
                        "slug":"gnosis","chainId":"100","currencies":[
                            {"symbol":"XDAI","price":"1","decimals":18,"vaultTokenId":"1","nativeCurrency":true},
                            {"symbol":"WXHOPR","price":"0.010698345713752304","decimals":18,
                             "vaultTokenId":"2","nativeCurrency":false}
                        ]},"error":null}),
                ))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let relay = adapter.relay.as_ref().expect("relayed submission");
        let (_, amount) = Adapter::relay_fee_recipient(relay, 100, 2)
            .await?
            .expect("the paymaster prices a note");

        // The same arithmetic, on the quote the gate would read: 675 000 gas at 118 wei of a $1
        // native, in a $0.01069834 wxHOPR, buffered and with the headroom on top.
        let network = relayer::RelayClient::network(relay, 100)
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let (native, token) = relayer::fee_note_valuations(&network, 2)?;
        let high = relayer::PaymasterInfo {
            operator: relayer::CurvyPublicKeys {
                spend_public_key: "1.2".into(),
                view_public_key: "3.4".into(),
                bjj_public_key: "5.6".into(),
            },
            accepted_vault_token_ids: None,
            submit_aggregation_gas_units: "675000".into(),
            gas_price_wei: "118".into(),
            client_buffer_bps: 1_500,
            relayer_tolerance_bps: 500,
        };
        let low = relayer::PaymasterInfo {
            gas_price_wei: "16".into(),
            ..high.clone()
        };
        assert_eq!(amount, high.required_fee_in_token(&native, &token)?);
        assert!(amount > low.required_fee_in_token(&native, &token)?);
        // And the headroom covers the miss on its own: had every draw come back low, the note
        // would still clear a gate that reads the chain's median tip.
        assert!(low.required_fee_in_token(&native, &token)? >= high.gate_floor_in_token(118, &native, &token)?);
        assert_eq!(draws.load(Ordering::SeqCst), relayer::FEE_QUOTE_SAMPLES);
        Ok(())
    }

    /// The relayer's fee note is paid out of the funding, so the funding is chosen against the
    /// minimum *with* the note in it. A note that covers the allocation alone is not enough: the
    /// build would refuse it with an SDK error, which does not read as an exhausted pool, so the
    /// shortfall has to surface as `NoFunding` before anything is built.
    #[tokio::test]
    async fn funding_selection_counts_the_relayer_fee_note() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, body| {
            Some(if path.starts_with("/relay/paymaster") {
                (200, relayer::http_tests::paymaster_body("118"))
            } else if path == "/networks/100" {
                (
                    200,
                    serde_json::json!({"data":{
                        "slug":"gnosis","chainId":"100","currencies":[
                            {"symbol":"XDAI","price":"1","decimals":18,"vaultTokenId":"1","nativeCurrency":true},
                            {"symbol":"WXHOPR","price":"0.010698345713752304","decimals":18,
                             "vaultTokenId":"4","nativeCurrency":false}
                        ]},"error":null}),
                )
            } else if path == "/protocol" {
                (200, serde_json::json!({"data":{"feeCollector":null}}))
            } else if path == "/graphql" && body["query"].as_str().unwrap_or_default().contains("curvyVaultFees") {
                // No protocol or gas fee, so the minimum is the allocation plus the relayer's note.
                (
                    200,
                    serde_json::json!({ "data": {
                        "curvyVaultFees": { "__typename": "CurvyVaultFees", "depositFee": "0", "withdrawalFee": "0" },
                        "curvyAggregatorFees": {
                            "__typename": "CurvyAggregatorFees",
                            "protocolFeePerThousand": "0",
                            "commitmentFeeRoot": "0x01",
                            "feeNotePublicKey": ["1", "2"],
                        },
                        "curvyVaultTokenCount": { "__typename": "CurvyVaultTokenCount", "count": "0" },
                    }}),
                )
            } else {
                (
                    500,
                    serde_json::json!({ "error": format!("unexpected request to {path}") }),
                )
            })
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        {
            // Covers the 7-unit allocation many times over, and the relayer's note not at all.
            let store = RedbCurvySdkStore::new(&state)?;
            let mut persisted = store.load()?;
            persisted.funding = vec![StoredNote::from(&Adapter::owned_note(&fixture(1_000))?)];
            store.save(&persisted)?;
        }
        let adapter = test_adapter(&state, server.url.clone())?;
        let relay = adapter.relay.as_ref().expect("relayed submission");
        let network = relayer::RelayClient::network(relay, 100)
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let (native, token) = relayer::fee_note_valuations(&network, 4)?;
        let relay_fee = serde_json::from_value::<relayer::PaymasterInfo>(relayer::http_tests::paymaster_body("118"))?
            .required_fee_in_token(&native, &token)?;
        assert!(relay_fee > 1_000, "the funding note cannot cover the relayer's note");

        let note = fixture(7);
        let deposits = [(
            note.deposit.id,
            note.deposit.address,
            scan_key("07", "0b")?,
            note.deposit.amount,
        )];
        let error = adapter.allocate_all(&deposits).await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::NoFunding { required } if required == 7 + relay_fee),
            "{error}"
        );
        assert!(crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).moved_no_funds());
        Ok(())
    }

    /// A Blokli whose finalized tree holds exactly `leaves`, consistent with the aggregator's
    /// state, with no fees, no paymaster and no fee collector: the minimum is the allocation
    /// alone. The fee root is deliberately not the one the SDK rebuilds, so a build whose inputs
    /// are all in the tree stops right after looking them up, before anything is proved. Also
    /// returns how many `curvySyncCheckpoint` queries were made; the first `failing` of them
    /// answer with an error instead of the checkpoint. Fee reads after the first
    /// `fee_reads_before_failure` answer HTTP 500.
    async fn finalized_tree_server(
        leaves: Arc<parking_lot::Mutex<Vec<Fr>>>,
        failing: usize,
        fee_reads_before_failure: usize,
    ) -> (relayer::http_tests::Server, Arc<std::sync::atomic::AtomicUsize>) {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = reads.clone();
        let fee_reads = std::sync::atomic::AtomicUsize::new(0);
        let hex = |value: &Fr| format!("0x{}", const_hex::encode(fr_to_be_32(value)));
        let server = relayer::http_tests::Server::new(move |path, body| {
            let query = body["query"].as_str().unwrap_or_default().to_owned();
            let leaves = leaves.lock().clone();
            let root = hex(&curvy_core::imt::Imt::from_leaves(30, &leaves).root());
            Some(if path.starts_with("/relay/paymaster") {
                (404, serde_json::Value::Null)
            } else if path == "/protocol" {
                (200, serde_json::json!({"data":{"feeCollector":null}}))
            } else if query.contains("curvyVaultFees")
                && fee_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= fee_reads_before_failure
            {
                (500, serde_json::json!({"error":"the fee read failed"}))
            } else if query.contains("curvyVaultFees") {
                (
                    200,
                    serde_json::json!({"data":{
                        "curvyVaultFees":{"__typename":"CurvyVaultFees","depositFee":"0","withdrawalFee":"0"},
                        "curvyAggregatorFees":{
                            "__typename":"CurvyAggregatorFees","protocolFeePerThousand":"0",
                            "commitmentFeeRoot":"0x01","feeNotePublicKey":["1","2"]
                        },
                        "curvyVaultTokenCount":{"__typename":"CurvyVaultTokenCount","count":"0"}
                    }}),
                )
            } else if query.contains("curvySyncCheckpoint") {
                if counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < failing {
                    return Some((
                        200,
                        serde_json::json!({"data":{"curvySyncCheckpoint":{
                            "__typename":"QueryFailedError","code":"INTERNAL","message":"the checkpoint is unavailable"
                        }}}),
                    ));
                }
                (
                    200,
                    serde_json::json!({"data":{"curvySyncCheckpoint":{
                        "__typename":"CurvySyncCheckpoint","blockHash":"0x1234","blockNumber":"1",
                        "noteCount":leaves.len(),"notesRoot":root,"treeDepth":30
                    }}}),
                )
            } else if query.contains("curvySyncNotes") {
                let notes = leaves
                    .iter()
                    .enumerate()
                    .map(|(index, id)| serde_json::json!({"leafIndex":index,"noteId":hex(id)}))
                    .collect::<Vec<_>>();
                (
                    200,
                    serde_json::json!({"data":{"curvySyncNotes":{
                        "__typename":"CurvySyncNotePage","checkpoint":"0x1234",
                        "total":notes.len(),"nextIndex":notes.len(),"notes":notes
                    }}}),
                )
            } else if query.contains("curvyAggregatorState") {
                (
                    200,
                    serde_json::json!({"data":{"curvyAggregatorState":{
                        "__typename":"CurvyAggregatorState","notesTreeRoot":root,
                        "noteIndex":leaves.len().to_string(),"notesBatchIndex":"0","nullifiersBatchIndex":"0"
                    }}}),
                )
            } else {
                (
                    500,
                    serde_json::json!({"error":format!("unexpected request to {path}: {query}")}),
                )
            })
        })
        .await;
        (server, reads)
    }

    /// Funds a new adapter with a note of `committed` units that the finalized tree holds and a
    /// fresh one of `fresh` units it does not hold yet, then allocates 7 units and returns the error the
    /// build stops with and how many times the finalized tree's checkpoint was read by then. The
    /// first `failing` reads fail.
    async fn allocate_over_committed_and_fresh(
        committed: u64,
        fresh: u64,
        failing: usize,
        fee_reads_before_failure: usize,
    ) -> anyhow::Result<(RsSdkCurvyAdapterError, usize)> {
        let leaves = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (server, reads) = finalized_tree_server(leaves.clone(), failing, fee_reads_before_failure).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        // Owned by the spender, so the SDK's ownership check passes and the build reaches the tree.
        let note = |amount: u64| OwnedNote {
            owner_pub: adapter.spender.bjj_pub,
            shared_secret: Fr::from(amount),
            ephemeral_key: (Fr::from(4u8), Fr::from(5u8)),
            view_tag: 6,
            amount: Fr::from(amount),
            token: Fr::from(4u8),
        };
        let (committed, fresh) = (note(committed), note(fresh));
        *leaves.lock() = vec![committed.note_id()];
        {
            let mut current = adapter.state.lock();
            current.funding = vec![StoredNote::from(&committed), StoredNote::from(&fresh)];
            adapter.store.save(&current)?;
        }
        let allocation = fixture(7);
        let deposits = [(
            allocation.deposit.id,
            allocation.deposit.address,
            scan_key("07", "0b")?,
            allocation.deposit.amount,
        )];
        let error = adapter.allocate_all(&deposits).await.unwrap_err();
        Ok((error, reads.load(std::sync::atomic::Ordering::SeqCst)))
    }

    /// gnosis/gnosis_vpn#897: a top-up shielded a moment ago is the largest note, but not
    /// spendable until the finalized tree holds it. An older note in that tree covers the
    /// allocation, so the allocation must spend it rather than wait out the lag.
    #[tokio::test]
    async fn funding_selection_prefers_a_note_in_the_finalized_tree() -> anyhow::Result<()> {
        let (error, reads) = allocate_over_committed_and_fresh(100, 1_000, 0, usize::MAX).await?;
        let error = error.to_string();
        assert!(
            !error.contains("not found in committed tree"),
            "the note not yet in the tree was selected: {error}"
        );
        assert!(error.contains("rebuilt gas-fee root"), "{error}");
        assert_eq!(reads, 2, "the selection's read and the build's own: {error}");
        Ok(())
    }

    /// With no note in the finalized tree that covers the allocation on its own, the selection is
    /// what it always was, and the caller waits out the tree lag on the fresh note. There is no
    /// choice to make, so the tree is not read for one.
    #[tokio::test]
    async fn funding_selection_falls_back_without_a_committed_note_that_covers() -> anyhow::Result<()> {
        let (error, reads) = allocate_over_committed_and_fresh(5, 1_000, 0, usize::MAX).await?;
        let error = error.to_string();
        assert!(
            error.contains("PIX aggregation input not found in committed tree"),
            "{error}"
        );
        assert_eq!(reads, 1, "only the build reads the tree: {error}");
        Ok(())
    }

    /// The read only sharpens the choice: when the finalized tree cannot be read, the selection
    /// is what it always was rather than a failed allocation.
    #[tokio::test]
    async fn funding_selection_falls_back_when_the_finalized_tree_cannot_be_read() -> anyhow::Result<()> {
        let (error, reads) = allocate_over_committed_and_fresh(100, 1_000, 1, usize::MAX).await?;
        let error = error.to_string();
        assert!(
            error.contains("PIX aggregation input not found in committed tree"),
            "{error}"
        );
        assert_eq!(reads, 2, "the failed selection read and the build's own: {error}");
        Ok(())
    }

    /// The build reads the fees again after the funding is chosen. That read fails before anything
    /// is journalled or sent, so the allocation is fund-free and retried.
    #[tokio::test]
    async fn a_fee_read_failing_inside_the_build_is_fund_free() -> anyhow::Result<()> {
        let (error, _) = allocate_over_committed_and_fresh(100, 1_000, 0, 1).await?;
        assert!(
            matches!(
                error,
                RsSdkCurvyAdapterError::BeforeSubmission {
                    out_of_funding: false,
                    ..
                }
            ),
            "{error}"
        );
        assert!(crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).moved_no_funds());
        Ok(())
    }

    /// hoprnet/hoprnet#8766: under a DNS override the SDK's chain reads Blokli through the pinned
    /// client. Its URL names a host nothing resolves, so only the pin can reach the tree server.
    #[tokio::test]
    async fn the_sdk_reads_blokli_through_the_pinned_client() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let discovery = relayer::http_tests::Server::concurrent(|_| async {
            Some((
                200,
                serde_json::json!({"data":{"chainInfo":{
                    "__typename":"ChainInfo","channelClosureGracePeriod":"100","channelDst":null,
                    "blockNumber":1,"chainId":100,"gasPrice":"1","ledgerDst":null,"maxFeePerGas":null,
                    "maxPriorityFeePerGas":null,"minTicketWinningProbability":0.5,
                    "keyBindingFee":"0.01 wxHOPR","safeRegistryDst":null,"ticketPrice":"0.01 wxHOPR",
                    "network":"gnosis","expectedBlockTime":"5","finality":"2",
                    "contractAddresses":serde_json::json!({
                        "curvy_aggregator":format!("0x{}", "01".repeat(20)),
                        "curvy_vault":format!("0x{}", "02".repeat(20)),
                        "token":format!("0x{}", "03".repeat(20)),
                    }).to_string()
                }}}),
            ))
        })
        .await;
        let (tree, reads) = finalized_tree_server(Arc::new(parking_lot::Mutex::new(Vec::new())), 0, usize::MAX).await;
        let url: Url = "http://blokli.invalid".parse()?;
        let addr = std::net::SocketAddr::new("127.0.0.1".parse()?, tree.url.port().expect("a test server port"));
        // Same adapter as the other tests, but with discovery left to run for real.
        let mut adapter =
            test_adapter(&state, discovery.url.clone())?.with_blokli_http_client(blokli_http_client(&url, addr)?);
        adapter.client = tokio::sync::OnceCell::new();
        adapter.blokli_url = url.as_str().trim_end_matches('/').to_owned();
        let (client, _) = adapter.client().await?;
        let snapshot = client
            .notes
            .notes_tree_snapshot()
            .await?
            .expect("the pinned server serves the tree");
        assert!(snapshot.leaves.is_empty(), "{:?}", snapshot.leaves);
        assert!(
            reads.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "the tree never reached the pinned server"
        );
        Ok(())
    }

    /// What a fresh pool with the id `pool` answers to its first consistency check, the one it has to pass
    /// before it hands out deposit data, when Blokli reports `network` and `aggregator`.
    async fn discover_as(
        pool: PixPoolId,
        network: &'static str,
        aggregator: &'static str,
    ) -> anyhow::Result<Result<(), RsSdkCurvyAdapterError>> {
        let state = RedbCurvyDepositState::in_memory()?;
        let discovery = relayer::http_tests::Server::concurrent(move |_| async move {
            Some((
                200,
                serde_json::json!({"data":{"chainInfo":{
                    "__typename":"ChainInfo","channelClosureGracePeriod":"100","channelDst":null,
                    "blockNumber":1,"chainId":100,"gasPrice":"1","ledgerDst":null,"maxFeePerGas":null,
                    "maxPriorityFeePerGas":null,"minTicketWinningProbability":0.5,
                    "keyBindingFee":"0.01 wxHOPR","safeRegistryDst":null,"ticketPrice":"0.01 wxHOPR",
                    "network":network,"expectedBlockTime":"5","finality":"2",
                    "contractAddresses":serde_json::json!({
                        "curvy_aggregator":aggregator,
                        "curvy_vault":format!("0x{}", "02".repeat(20)),
                        "token":format!("0x{}", "03".repeat(20)),
                    }).to_string()
                }}}),
            ))
        })
        .await;
        let mut adapter = test_adapter(&state, discovery.url.clone())?;
        adapter.client = tokio::sync::OnceCell::new();
        adapter.config.pool = pool;
        Ok(adapter.chain_state_is_consistent().await.map(|consistent| {
            assert!(
                consistent,
                "an empty journal is consistent with any deployment it may use"
            );
        }))
    }

    /// The registry binds a pool id to one deployment per public network. An adapter refuses any
    /// other deployment it discovers there, and one a local network serves is not checked.
    #[tokio::test]
    async fn a_deployment_the_registry_does_not_list_for_the_pool_id_is_refused() -> anyhow::Result<()> {
        const REGISTERED: &str = "0x3f2b578c6844b8d65b67dba4107db61d51b9020c";
        const OTHER: &str = "0x0101010101010101010101010101010101010101";

        discover_as(PixPoolId::ORIGINAL, "piz-palu-prod", REGISTERED)
            .await?
            .map_err(|error| anyhow::anyhow!("the registered deployment of the original pool: {error}"))?;

        let wrong_contract = discover_as(PixPoolId::ORIGINAL, "piz-palu-prod", OTHER).await?;
        assert!(
            matches!(&wrong_contract, Err(RsSdkCurvyAdapterError::Discovery(why)) if why.contains("must not use this id")),
            "{wrong_contract:?}"
        );

        let unassigned = discover_as(PixPoolId::new(7), "piz-palu-prod", REGISTERED).await?;
        assert!(
            matches!(&unassigned, Err(RsSdkCurvyAdapterError::Discovery(why)) if why.contains("not assigned")),
            "{unassigned:?}"
        );

        discover_as(PixPoolId::new(7), "anvil-localhost", OTHER)
            .await?
            .map_err(|error| anyhow::anyhow!("a network the registry does not list is not pinned: {error}"))?;
        Ok(())
    }

    #[tokio::test]
    async fn fee_discovery_failures_do_not_prepare_allocations() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        for failed_path in ["/relay/paymaster", "/protocol"] {
            let fail = Arc::new(AtomicBool::new(true));
            let queried_chain = Arc::new(AtomicBool::new(false));
            let server = relayer::http_tests::Server::new({
                let fail = fail.clone();
                let queried_chain = queried_chain.clone();
                move |path, _| {
                    if path.starts_with(failed_path) && fail.load(Ordering::SeqCst) {
                        return Some((500, serde_json::json!({"error":"RPC_ERROR"})));
                    }
                    Some(if path.starts_with("/relay/paymaster") {
                        (404, serde_json::Value::Null)
                    } else if path == "/protocol" {
                        (200, serde_json::json!({"data":{"feeCollector":null}}))
                    } else {
                        assert_eq!(path, "/graphql");
                        queried_chain.store(true, Ordering::SeqCst);
                        (500, serde_json::json!({"error":"stop before proving"}))
                    })
                }
            })
            .await;
            let state = RedbCurvyDepositState::in_memory()?;
            let adapter = test_adapter(&state, server.url.clone())?;
            let note = fixture(7);
            let deposits = [(
                note.deposit.id,
                note.deposit.address,
                scan_key("07", "0b")?,
                note.deposit.amount,
            )];
            let error = adapter.allocate_all(&deposits).await.unwrap_err();
            assert!(
                crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).moved_no_funds(),
                "a fee lookup that failed before anything was submitted can be retried"
            );
            assert!(adapter.store.allocation(&id_bytes(&note.deposit.id))?.is_none());
            assert!(!queried_chain.load(Ordering::SeqCst));
            fail.store(false, Ordering::SeqCst);
            let result = adapter.allocate_all(&deposits).await;
            assert!(!matches!(result, Err(RsSdkCurvyAdapterError::AmbiguousAllocation)));
            assert!(
                queried_chain.load(Ordering::SeqCst),
                "retry reached preparation with the same allocation ID"
            );
            assert!(adapter.store.allocation(&id_bytes(&note.deposit.id))?.is_none());
        }
        Ok(())
    }

    fn stored_fixture(amount: u64) -> anyhow::Result<StoredAllocation> {
        let note = fixture(amount);
        Ok(StoredAllocation::new(
            note.deposit.id,
            &note.deposit.address,
            scan_key("07", "0b")?,
            note.deposit.amount,
        )?)
    }

    #[test]
    fn persisted_allocations_rebuild_the_original_prover_inputs() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state.redb");
        let mut expected = Vec::new();
        {
            let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            let store = RedbCurvySdkStore::new(&state)?;
            let mut records = Vec::new();
            for (id, spend, view, amount) in [
                (1, "07", "0b", 1u128),
                (2, "0d", "11", (1u128 << 96) + 123),
                (3, "13", "17", u128::MAX),
            ] {
                let note = fixture(id);
                let scan_key = scan_key(spend, view)?;
                let balance = HoprBalance::from(U256::from(amount));
                // Exactly the conversion used by allocate_all, before the database round trip.
                expected.push((
                    id_bytes(&note.deposit.id),
                    StoredAllocation::recipient(&note.deposit.address, scan_key)?,
                    balance_u128(balance)?,
                ));
                records.push(StoredAllocation::new(
                    note.deposit.id,
                    &note.deposit.address,
                    scan_key,
                    balance,
                )?);
            }
            store.save_update(&SdkState::default(), &records, &[])?;
        }
        let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
        let store = RedbCurvySdkStore::new(&state)?;
        for (id, original, amount) in expected {
            let record = store.allocation(&id)?.unwrap();
            let (restored, restored_amount) = record.prover_allocation()?;
            assert_eq!(restored.owner_pub, original.owner_pub);
            assert_eq!(restored.viewer, original.viewer);
            assert_eq!(restored_amount, amount);
        }
        // A corrupt journal must fail before calling the prover with another recipient/value.
        for field in ["scan_key", "amount"] {
            let mut record = stored_fixture(7)?;
            if field == "scan_key" {
                record.scan_key.clear();
            } else {
                record.amount = U256::MAX.to_string();
            }
            assert!(record.prover_allocation().is_err());
        }
        Ok(())
    }

    #[test]
    fn a_clear_spender_identity_is_sealed_on_load_and_survives_reopening() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state.redb");
        let (k, v) = ("01".repeat(32), "02".repeat(32));
        {
            let db = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            let store = RedbCurvySdkStore::new(&db)?;
            // What a node wrote before the identity was sealed: the keys in the clear.
            let mut legacy = serde_json::to_value(SdkState::default())?;
            legacy["spender"] = serde_json::json!({ "k": k, "v": v });
            let write = store.db.begin_write()?;
            write
                .open_table(SDK_STATE_TABLE)?
                .insert(SDK_STATE_KEY, serde_json::to_vec(&legacy)?)?;
            write.commit()?;

            let loaded = store.load()?;
            assert!(loaded.legacy_spender.is_none());
            let spender = store.spender(&loaded)?.expect("the identity survived sealing");
            assert_eq!((spender.k, spender.v), (k.clone(), v.clone()));
            let read = store.db.begin_read()?;
            let bytes = read.open_table(SDK_STATE_TABLE)?.get(SDK_STATE_KEY)?.unwrap().value();
            let json = serde_json::from_slice::<serde_json::Value>(&bytes)?;
            assert!(json.get("spender").is_none(), "the clear copy is gone");
            assert!(json.get("sealed_spender").is_some());
            let text = String::from_utf8(bytes)?;
            assert!(
                !text.contains(&k) && !text.contains(&v),
                "the keys are not on disk in the clear"
            );
        }
        let db = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
        let store = RedbCurvySdkStore::new(&db)?;
        let spender = store.spender(&store.load()?)?.expect("sealed identity reopens");
        assert_eq!((spender.k, spender.v), (k, v));
        Ok(())
    }

    #[test]
    fn allocation_history_migrates_atomically_and_survives_reopening() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state.redb");
        let mut completed = stored_fixture(7)?;
        completed.stage = StoredAllocationStage::Completed;
        let prepared = stored_fixture(8)?;
        {
            let db = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            let store = RedbCurvySdkStore::new(&db)?;
            let mut legacy = serde_json::to_value(SdkState::default())?;
            legacy["allocations"] = serde_json::json!([completed, prepared]);
            let write = store.db.begin_write()?;
            write
                .open_table(SDK_STATE_TABLE)?
                .insert(SDK_STATE_KEY, serde_json::to_vec(&legacy)?)?;
            write.commit()?;
            let loaded = store.load()?;
            assert!(loaded.legacy_allocations.is_empty());
            assert_eq!(store.allocation(&completed.id)?, Some(completed.clone()));
            assert_eq!(store.allocation(&prepared.id)?, Some(prepared.clone()));
            let read = store.db.begin_read()?;
            let bytes = read.open_table(SDK_STATE_TABLE)?.get(SDK_STATE_KEY)?.unwrap().value();
            assert!(
                serde_json::from_slice::<serde_json::Value>(&bytes)?
                    .get("allocations")
                    .is_none()
            );
        }
        let db = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
        let store = RedbCurvySdkStore::new(&db)?;
        store.load()?;
        assert_eq!(store.allocation(&completed.id)?, Some(completed));
        assert_eq!(store.allocation(&prepared.id)?, Some(prepared));
        Ok(())
    }

    #[test]
    fn saving_active_state_does_not_rewrite_allocation_history() -> anyhow::Result<()> {
        let db = RedbCurvyDepositState::in_memory()?;
        let store = RedbCurvySdkStore::new(&db)?;
        let state = SdkState::default();
        let record = stored_fixture(7)?;
        let records = (0u64..10_000)
            .map(|n| {
                let mut row = record.clone();
                row.id[..8].copy_from_slice(&n.to_be_bytes());
                row.stage = StoredAllocationStage::Completed;
                row
            })
            .collect::<Vec<_>>();
        store.save_update(&state, &records, &[])?;
        store.save(&state)?;
        assert_eq!(store.allocation(&records[0].id)?, Some(records[0].clone()));
        assert_eq!(store.allocation(&records[9999].id)?, Some(records[9999].clone()));
        let read = store.db.begin_read()?;
        let encoded = read.open_table(SDK_STATE_TABLE)?.get(SDK_STATE_KEY)?.unwrap().value();
        assert_eq!(encoded, serde_json::to_vec(&state)?);
        assert!(encoded.len() < 1000);
        Ok(())
    }

    /// An operator attempt journalled with the given inputs, outputs and allocations.
    fn operator_attempt(
        inputs: &[u64],
        change: u64,
        emitted: &[u64],
        allocation_ids: Vec<[u8; PixAddressId::SIZE]>,
    ) -> anyhow::Result<StoredOperatorAggregation> {
        let stored = |amount: u64| -> anyhow::Result<StoredNote> {
            Ok(StoredNote::from(&Adapter::owned_note(&fixture(amount))?))
        };
        Ok(StoredOperatorAggregation {
            chain_id: 100,
            aggregator: format!("0x{}", "01".repeat(20)),
            inputs: inputs.iter().map(|amount| stored(*amount)).collect::<Result<_, _>>()?,
            change: stored(change)?,
            emitted: emitted.iter().map(|amount| stored(*amount)).collect::<Result<_, _>>()?,
            allocation_ids,
        })
    }

    /// A relayed attempt journalled with the given inputs and change.
    fn relay_attempt(inputs: &[u64], change: u64) -> anyhow::Result<StoredRelayAggregation> {
        let stored = |amount: u64| -> anyhow::Result<StoredNote> {
            Ok(StoredNote::from(&Adapter::owned_note(&fixture(amount))?))
        };
        Ok(StoredRelayAggregation {
            intent: "intent".to_owned(),
            chain_id: 100,
            aggregator: format!("0x{}", "01".repeat(20)),
            max_inputs: 2,
            proof: relayer::http_tests::proof(),
            public_signals: vec!["1".to_owned()],
            request_key: "relay".to_owned(),
            spend_key: "0x1".to_owned(),
            inputs: inputs.iter().map(|amount| stored(*amount)).collect::<Result<_, _>>()?,
            change: stored(change)?,
            emitted: Vec::new(),
            allocation_ids: Vec::new(),
            attempted: true,
            request_id: None,
            transaction_hash: None,
            rebuild: false,
            last_status: None,
            timeouts_without_progress: 0,
            circuit: Some(relayer::http_tests::PIX_1),
            conflicted: false,
        })
    }

    /// An adapter whose funding is `amounts`, as notes that are in no way alike.
    async fn adapter_funded_with(
        state: &RedbCurvyDepositState,
        amounts: &[u64],
    ) -> anyhow::Result<(Adapter, relayer::http_tests::Server)> {
        let server = relayer::http_tests::Server::new(|_, _| panic!("no chain access needed")).await;
        let adapter = test_adapter(state, server.url.clone())?;
        adapter.state.lock().funding = amounts
            .iter()
            .map(|amount| Ok(StoredNote::from(&Adapter::owned_note(&fixture(*amount))?)))
            .collect::<anyhow::Result<_>>()?;
        Ok((adapter, server))
    }

    fn base_units(amount: u128) -> HoprBalance {
        HoprBalance::from(U256::from(amount))
    }

    /// The inputs of a relayed spend are still in the funding until it settles, but the next
    /// allocation will not find them: it finds the change, which the policy must see or it skips
    /// the top-up that allocation needs.
    #[tokio::test]
    async fn a_relayed_spend_in_flight_counts_for_its_change() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, _server) = adapter_funded_with(&state, &[100]).await?;
        assert_eq!(adapter.available_balance().await?, base_units(100));

        adapter.state.lock().relay_aggregations = vec![relay_attempt(&[100], 10)?];
        assert_eq!(adapter.available_balance().await?, base_units(10));

        adapter.state.lock().relay_aggregations.clear();
        assert_eq!(
            adapter.available_balance().await?,
            base_units(100),
            "settled: the list again"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_operator_spend_in_flight_counts_for_its_change() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, _server) = adapter_funded_with(&state, &[100]).await?;

        adapter.state.lock().operator_aggregations = vec![operator_attempt(&[100], 10, &[], Vec::new())?];
        assert_eq!(adapter.available_balance().await?, base_units(10));

        adapter.state.lock().operator_aggregations.clear();
        assert_eq!(
            adapter.available_balance().await?,
            base_units(100),
            "settled: the list again"
        );
        Ok(())
    }

    /// Nothing writes an ambiguous set any more, so this is a journal from an earlier version.
    #[tokio::test]
    async fn an_ambiguous_set_from_an_earlier_version_counts_for_its_change() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, _server) = adapter_funded_with(&state, &[100]).await?;
        let attempt = operator_attempt(&[100], 10, &[], Vec::new())?;

        {
            let mut state = adapter.state.lock();
            state.ambiguous_allocation = true;
            state.ambiguous_inputs = attempt.inputs;
            state.ambiguous_change = Some(attempt.change);
        }
        assert_eq!(adapter.available_balance().await?, base_units(10));

        // A cleared flag with stale fields counts nothing: the inputs are at full value.
        adapter.state.lock().ambiguous_allocation = false;
        assert_eq!(
            adapter.available_balance().await?,
            base_units(100),
            "flag clear: ignored"
        );

        {
            let mut state = adapter.state.lock();
            state.ambiguous_allocation = false;
            state.ambiguous_inputs.clear();
            state.ambiguous_change = None;
        }
        assert_eq!(
            adapter.available_balance().await?,
            base_units(100),
            "settled: the list again"
        );
        Ok(())
    }

    /// Replacement attempts spend the same inputs, and whichever wins leaves at least the smallest
    /// of their changes. Notes the spend does not touch are counted as they are.
    #[tokio::test]
    async fn rival_attempts_at_one_spend_count_for_the_smallest_change() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, _server) = adapter_funded_with(&state, &[100, 50]).await?;

        adapter.state.lock().relay_aggregations = vec![relay_attempt(&[100], 10)?, relay_attempt(&[100], 8)?];

        assert_eq!(
            adapter.available_balance().await?,
            base_units(58),
            "8 for the spend, 50 untouched"
        );
        Ok(())
    }

    /// A rival that leaves no change is the smallest change there is: the spend may leave nothing,
    /// so it counts for nothing, in whichever order the attempts were journalled. Counting the
    /// other rival's change instead would report funding a top-up is needed for.
    #[tokio::test]
    async fn a_rival_attempt_with_no_change_counts_for_nothing() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, _server) = adapter_funded_with(&state, &[100, 50]).await?;

        for rivals in [[10, 0], [0, 10]] {
            adapter.state.lock().relay_aggregations = rivals
                .iter()
                .map(|change| relay_attempt(&[100], *change))
                .collect::<anyhow::Result<_>>()?;
            assert_eq!(
                adapter.available_balance().await?,
                base_units(50),
                "nothing for the spend, 50 untouched: {rivals:?}"
            );
        }
        Ok(())
    }

    /// Only a relayed attempt is checked on its own, so an operator attempt's inputs, and an
    /// ambiguous set's from an earlier version, are still checked note by note. Leaving them out
    /// would let a journal whose funding is all in flight pass without a single read.
    #[tokio::test]
    async fn a_spend_in_flight_that_is_not_relayed_is_still_checked_against_the_chain() -> anyhow::Result<()> {
        let known = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = relayer::http_tests::Server::new({
            let known = known.clone();
            move |_, body| Some(recovery_chain_response(&body, &known.lock(), false))
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let attempt = operator_attempt(&[100], 10, &[], Vec::new())?;
        adapter.state.lock().funding = attempt.inputs.clone();

        for ambiguous in [false, true] {
            {
                let mut state = adapter.state.lock();
                if ambiguous {
                    state.operator_aggregations.clear();
                    state.ambiguous_allocation = true;
                    state.ambiguous_inputs = attempt.inputs.clone();
                    state.ambiguous_change = Some(attempt.change.clone());
                } else {
                    state.operator_aggregations = vec![attempt.clone()];
                }
            }
            *known.lock() = Vec::new();
            assert!(
                !adapter.chain_state_is_consistent().await?,
                "inputs this chain does not know (ambiguous: {ambiguous})"
            );
            *known.lock() = attempt.inputs.clone();
            assert!(
                adapter.chain_state_is_consistent().await?,
                "inputs this chain knows (ambiguous: {ambiguous})"
            );
        }
        Ok(())
    }

    fn prepared_record(
        amount: u64,
    ) -> anyhow::Result<(
        StoredAllocation,
        (PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance),
    )> {
        let note = fixture(amount);
        let key = scan_key("07", "0b")?;
        let record = StoredAllocation::new(note.deposit.id, &note.deposit.address, key, note.deposit.amount)?;
        Ok((
            record,
            (note.deposit.id, note.deposit.address, key, note.deposit.amount),
        ))
    }

    /// A process that stopped while proving leaves a prepared record and no journal: nothing was
    /// broadcast, so the allocation is prepared again instead of being refused for good.
    #[tokio::test]
    async fn an_interrupted_operator_preparation_is_prepared_again() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let reached_chain = Arc::new(AtomicBool::new(false));
        let server = relayer::http_tests::Server::new({
            let reached_chain = reached_chain.clone();
            move |_, _| {
                reached_chain.store(true, Ordering::SeqCst);
                Some((500, serde_json::json!({"error": "stop here"})))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let (record, deposit) = prepared_record(7)?;
        {
            let adapter = operator_adapter(&state, server.url.clone())?;
            adapter.store.save_update(&adapter.state.lock(), &[record], &[])?;
        }
        // Reopened, as after a restart.
        let adapter = operator_adapter(&state, server.url.clone())?;
        let error = adapter.allocate_all(&[deposit]).await.unwrap_err();
        assert!(!matches!(error, RsSdkCurvyAdapterError::AmbiguousAllocation), "{error}");
        assert!(reached_chain.load(Ordering::SeqCst), "went on to price the allocation");
        Ok(())
    }

    /// The attempt, its private outputs and its allocation records are durable before the SDK
    /// sends anything; a definitive failure then releases them again.
    #[tokio::test]
    async fn an_operator_aggregation_is_journalled_before_it_is_broadcast() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let state = RedbCurvyDepositState::in_memory()?;
        let store = RedbCurvySdkStore::new(&state)?;
        let (record, _) = prepared_record(7)?;
        let journalled = Arc::new(AtomicBool::new(false));
        let server = relayer::http_tests::Server::new({
            let journalled = journalled.clone();
            let store = RedbCurvySdkStore::new(&state)?;
            let id = record.id;
            move |_, _| {
                // The first thing the SDK does on the way to broadcasting is ask the chain.
                let persisted = store.load().unwrap();
                let recorded = store.allocation(&id).unwrap();
                if persisted.operator_aggregations.len() == 1
                    && recorded.is_some_and(|record| record.stage == StoredAllocationStage::Prepared)
                {
                    journalled.store(true, Ordering::SeqCst);
                }
                Some((500, serde_json::json!({"error": "rejected before broadcast"})))
            }
        })
        .await;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let input = Adapter::owned_note(&fixture(20))?;
        let request = curvy_sdk::PixAggregationRequest {
            proof: relayer::http_tests::proof(),
            public_signals: vec!["1".to_owned()],
            commitment: "0".to_owned(),
            circuit: relayer::http_tests::PIX_1,
            max_inputs: 2,
            allocations: vec![Adapter::owned_note(&fixture(7))?],
            change: Adapter::owned_note(&fixture(13))?,
            relayer: None,
            emitted_notes: vec![Adapter::owned_note(&fixture(7))?],
            request_key: "operator".to_owned(),
            spend_key: "0x1".to_owned(),
        };
        let (client, endpoints) = adapter.client().await?;
        let error = adapter
            .submit_operator_aggregation(client, endpoints, request, &[input], std::slice::from_ref(&record))
            .await
            .unwrap_err();
        assert!(
            journalled.load(Ordering::SeqCst),
            "journalled before the first chain request: {error}"
        );
        let persisted = store.load()?;
        assert!(
            persisted.operator_aggregations.is_empty(),
            "a definitive failure is released"
        );
        assert!(store.allocation(&record.id)?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn a_journalled_operator_aggregation_that_landed_is_booked_on_restart() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let store = RedbCurvySdkStore::new(&state)?;
        let (record, _) = prepared_record(7)?;
        let attempt = operator_attempt(&[20], 13, &[7], vec![record.id])?;
        let mut persisted = store.load()?;
        persisted.funding = attempt.inputs.clone();
        persisted.operator_aggregations = vec![attempt.clone()];
        store.save_update(&persisted, std::slice::from_ref(&record), &[])?;

        let known = attempt.emitted.clone();
        let server =
            relayer::http_tests::Server::new(move |_, body| Some(recovery_chain_response(&body, &known, true))).await;
        let adapter = operator_adapter(&state, server.url.clone())?;
        adapter
            .reconcile_operator_aggregation_with(|| async { panic!("a landed attempt is not replaced") })
            .await?;
        let persisted = store.load()?;
        assert_eq!(persisted.funding, vec![attempt.change], "inputs spent, change booked");
        assert!(persisted.operator_aggregations.is_empty());
        assert_eq!(
            store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Completed
        );
        Ok(())
    }

    /// Nothing landed: whether the process stopped before or after broadcast is unknowable, so a
    /// replacement over the same inputs is proved, and the earlier outputs are kept meanwhile.
    #[tokio::test]
    async fn a_journalled_operator_aggregation_that_did_not_land_is_replaced_over_the_same_inputs() -> anyhow::Result<()>
    {
        let state = RedbCurvyDepositState::in_memory()?;
        let store = RedbCurvySdkStore::new(&state)?;
        let (record, _) = prepared_record(7)?;
        let attempt = operator_attempt(&[20], 13, &[7], vec![record.id])?;
        let mut persisted = store.load()?;
        persisted.funding = attempt.inputs.clone();
        persisted.operator_aggregations = vec![attempt.clone()];
        store.save_update(&persisted, std::slice::from_ref(&record), &[])?;

        let server = relayer::http_tests::Server::new(|_, body| Some(recovery_chain_response(&body, &[], true))).await;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let retried = std::sync::atomic::AtomicBool::new(false);
        let error = adapter
            .reconcile_operator_aggregation_with(|| async {
                retried.store(true, std::sync::atomic::Ordering::SeqCst);
                Err(RsSdkCurvyAdapterError::AmbiguousAllocation)
            })
            .await
            .unwrap_err();
        assert!(matches!(error, RsSdkCurvyAdapterError::AmbiguousAllocation));
        assert!(retried.load(std::sync::atomic::Ordering::SeqCst));
        let persisted = store.load()?;
        assert_eq!(
            persisted.operator_aggregations.len(),
            1,
            "the earlier outputs stay journalled"
        );
        assert_eq!(persisted.funding, attempt.inputs, "the inputs stay reserved");
        assert_eq!(
            store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Prepared
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_replacement_keeps_the_earlier_attempt() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|_, _| panic!("no chain access needed")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let (record, _) = prepared_record(7)?;
        let first = operator_attempt(&[20], 13, &[7], vec![record.id])?;
        let second = operator_attempt(&[20], 14, &[7], vec![record.id])?;
        {
            let mut current = adapter.state.lock();
            current.funding = first.inputs.clone();
            current.operator_aggregations = vec![first.clone(), second];
            adapter
                .store
                .save_update(&current, std::slice::from_ref(&record), &[])?;
        }
        adapter.drop_operator_attempt(1)?;
        let persisted = adapter.store.load()?;
        assert_eq!(persisted.operator_aggregations.len(), 1);
        assert_eq!(persisted.operator_aggregations[0].change, first.change);
        assert!(adapter.store.allocation(&record.id)?.is_some());
        // The last attempt out releases the allocation; the inputs were never spent.
        adapter.drop_operator_attempt(0)?;
        let persisted = adapter.store.load()?;
        assert!(persisted.operator_aggregations.is_empty());
        assert_eq!(persisted.funding, first.inputs);
        assert!(adapter.store.allocation(&record.id)?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn completed_allocations_still_prevent_duplicate_funding() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|_, _| panic!("a duplicate must make no HTTP requests")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let note = fixture(7);
        let key = scan_key("07", "0b")?;
        let mut record = StoredAllocation::new(note.deposit.id, &note.deposit.address, key, note.deposit.amount)?;
        record.stage = StoredAllocationStage::Completed;
        adapter.store.save_update(&adapter.state.lock(), &[record], &[])?;
        let deposits = [(note.deposit.id, note.deposit.address, key, note.deposit.amount)];
        assert!(adapter.allocate_all(&deposits).await?.is_empty());
        let changed = [(
            note.deposit.id,
            note.deposit.address,
            key,
            HoprBalance::from(U256::from(9)),
        )];
        assert!(matches!(
            adapter.allocate_all(&changed).await,
            Err(RsSdkCurvyAdapterError::ConflictingAllocation)
        ));
        Ok(())
    }

    /// The state `allocate` retries into after tree lag: an earlier attempt's first chunk landed,
    /// so its deposits are `Completed`, and the rest of the batch then fails a fund-free check.
    ///
    /// The caller fans that one error out to every deposit it handed in, the landed ones
    /// included, so it must not read as fund-free.
    #[tokio::test]
    async fn a_failure_after_a_landed_chunk_is_not_fund_free() -> anyhow::Result<()> {
        // Prices an allocation at exactly its total, with no fees and no per-token gas, so an
        // empty funding store fails with `NoFunding`.
        let server = relayer::http_tests::Server::new(|path, body| {
            if path != "/graphql" || !body["query"].as_str().unwrap_or_default().contains("curvyVaultFees") {
                return Some((
                    500,
                    serde_json::json!({ "error": format!("unexpected request to {path}") }),
                ));
            }
            Some((
                200,
                serde_json::json!({ "data": {
                    "curvyVaultFees": { "__typename": "CurvyVaultFees", "depositFee": "0", "withdrawalFee": "0" },
                    "curvyAggregatorFees": {
                        "__typename": "CurvyAggregatorFees",
                        "protocolFeePerThousand": "0",
                        "commitmentFeeRoot": "0x01",
                        "feeNotePublicKey": ["1", "2"],
                    },
                    "curvyVaultTokenCount": { "__typename": "CurvyVaultTokenCount", "count": "0" },
                }}),
            ))
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let key = scan_key("07", "0b")?;
        let deposit = |note: &CommittedCurvyNote| (note.deposit.id, note.deposit.address, key, note.deposit.amount);
        let (landed, rest) = (fixture(7), fixture(8));

        // With nothing completed, the drain is a plain `NoFunding`, which is fund-free.
        let error = adapter.allocate_all(&[deposit(&rest)]).await.unwrap_err();
        assert!(matches!(error, RsSdkCurvyAdapterError::NoFunding { .. }), "{error}");

        let mut record = StoredAllocation::new(landed.deposit.id, &landed.deposit.address, key, landed.deposit.amount)?;
        record.stage = StoredAllocationStage::Completed;
        adapter.store.save_update(&adapter.state.lock(), &[record], &[])?;

        let error = adapter
            .allocate_all(&[deposit(&landed), deposit(&rest)])
            .await
            .unwrap_err();
        let RsSdkCurvyAdapterError::WithProgress {
            error: failure,
            settled,
            unsubmitted,
        } = &error
        else {
            panic!("expected WithProgress, got {error}");
        };
        assert!(
            matches!(
                **failure,
                RsSdkCurvyAdapterError::AfterSubmission {
                    out_of_funding: true,
                    ..
                }
            ),
            "{failure}"
        );
        assert_eq!(settled, &vec![landed.deposit.id]);
        assert_eq!(unsubmitted, &vec![rest.deposit.id]);
        let error: crate::errors::StrategyError =
            crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).into();
        assert!(!error.moved_no_funds());

        // Per item, the batch tells the landed deposit from the one a top-up can still pay.
        let landed_outcome = crate::pix::pools::curvy::batch_item_outcome(&error, landed.deposit.id);
        assert!(matches!(landed_outcome, Ok((id, ())) if id == landed.deposit.id));
        let unpaid = crate::pix::pools::curvy::batch_item_outcome(&error, rest.deposit.id).unwrap_err();
        assert!(unpaid.moved_no_funds(), "{unpaid}");
        assert!(crate::pix::pools::curvy::is_out_of_funding(&unpaid), "{unpaid}");
        Ok(())
    }

    /// The chain fee read prices the chunk before anything is journalled or submitted, so its
    /// failure is fund-free and retried; after a landed chunk it still reports the batch progress.
    #[tokio::test]
    async fn a_failed_chain_fee_read_is_fund_free() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| {
            Some((500, serde_json::json!({ "error": format!("{path} is down") })))
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let key = scan_key("07", "0b")?;
        let deposit = |note: &CommittedCurvyNote| (note.deposit.id, note.deposit.address, key, note.deposit.amount);
        let (landed, rest) = (fixture(7), fixture(8));

        let error = adapter.allocate_all(&[deposit(&rest)]).await.unwrap_err();
        assert!(
            matches!(
                error,
                RsSdkCurvyAdapterError::BeforeSubmission {
                    out_of_funding: false,
                    ..
                }
            ),
            "{error}"
        );
        assert!(crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).moved_no_funds());

        let mut record = StoredAllocation::new(landed.deposit.id, &landed.deposit.address, key, landed.deposit.amount)?;
        record.stage = StoredAllocationStage::Completed;
        adapter.store.save_update(&adapter.state.lock(), &[record], &[])?;
        let error = adapter
            .allocate_all(&[deposit(&landed), deposit(&rest)])
            .await
            .unwrap_err();
        let RsSdkCurvyAdapterError::WithProgress {
            error: failure,
            settled,
            unsubmitted,
        } = &error
        else {
            panic!("expected WithProgress, got {error}");
        };
        assert!(
            matches!(**failure, RsSdkCurvyAdapterError::AfterSubmission { .. }),
            "{failure}"
        );
        assert_eq!(settled, &vec![landed.deposit.id]);
        assert_eq!(unsubmitted, &vec![rest.deposit.id]);
        Ok(())
    }

    /// A later chunk's failure that `tag_after_submission` leaves alone keeps its own class, and
    /// still reports which deposits landed and which no aggregation carried.
    #[tokio::test]
    async fn an_untagged_failure_after_a_landed_chunk_reports_the_batch_progress() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| panic!("no request expected, got {path}")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let key = scan_key("07", "0b")?;
        let (landed, rest) = (fixture(7), fixture(8));

        let mut record = StoredAllocation::new(landed.deposit.id, &landed.deposit.address, key, landed.deposit.amount)?;
        record.stage = StoredAllocationStage::Completed;
        adapter.store.save_update(&adapter.state.lock(), &[record], &[])?;
        // An amount no allocation can carry fails the chunk with `InvalidValue`, which is untagged.
        let oversized = HoprBalance::from(U256::MAX);
        let error = adapter
            .allocate_all(&[
                (landed.deposit.id, landed.deposit.address, key, landed.deposit.amount),
                (rest.deposit.id, rest.deposit.address, key, oversized),
            ])
            .await
            .unwrap_err();
        let RsSdkCurvyAdapterError::WithProgress {
            error: failure,
            settled,
            unsubmitted,
        } = &error
        else {
            panic!("expected WithProgress, got {error}");
        };
        assert!(
            matches!(**failure, RsSdkCurvyAdapterError::InvalidValue(_)),
            "{failure}"
        );
        assert_eq!(settled, &vec![landed.deposit.id]);
        assert_eq!(unsubmitted, &vec![rest.deposit.id]);

        let error: crate::errors::StrategyError =
            crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).into();
        let landed_outcome = crate::pix::pools::curvy::batch_item_outcome(&error, landed.deposit.id);
        assert!(matches!(landed_outcome, Ok((id, ())) if id == landed.deposit.id));
        let unpaid = crate::pix::pools::curvy::batch_item_outcome(&error, rest.deposit.id).unwrap_err();
        assert!(unpaid.moved_no_funds(), "{unpaid}");
        Ok(())
    }

    /// `is_pre_submission_refusal` recognises the SDK's validation failures by their text, so each
    /// one is produced here from the SDK in use. A reworded message fails this test rather than
    /// silently turning a fund-free failure into a counted one.
    ///
    /// Every case trips one local check in `build_pix_aggregation`, before it reads the tree; the
    /// fee-key mismatch comes from `fee_note`, which `build_pix_aggregation` calls once proving.
    #[tokio::test]
    async fn the_sdk_pre_submission_refusals_are_still_recognised() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| {
            Some((
                500,
                serde_json::json!({ "error": format!("validation reached {path}") }),
            ))
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let (client, _) = adapter.client().await?;
        let spender = &adapter.spender;
        let own = spender.identity();

        // A valid input and allocation; each case below breaks exactly one thing.
        let mut input = Adapter::owned_note(&fixture(100))?;
        input.owner_pub = spender.bjj_pub;
        input.token = Fr::from(4u64);
        let mut recipient = StoredAllocation::recipient(&fixture(7).deposit.address, scan_key("07", "0b")?)?;
        recipient.owner_pub = (Fr::from(5u64), Fr::from(6u64));
        let allocation = (recipient.clone(), 7u128);

        let zero_input = OwnedNote {
            amount: Fr::from(0u64),
            ..input.clone()
        };
        let other_token = OwnedNote {
            token: Fr::from(9u64),
            ..input.clone()
        };
        let foreign_input = OwnedNote {
            owner_pub: (Fr::from(5u64), Fr::from(6u64)),
            ..input.clone()
        };
        let to_self = (
            curvy_sdk::account::ScanRecipient::new(recipient.viewer.clone(), spender.bjj_pub),
            7u128,
        );

        #[allow(clippy::type_complexity)]
        let cases: Vec<(&str, Vec<OwnedNote>, Vec<_>, Option<(&Identity, u128)>)> = vec![
            (
                "PIX aggregation requires one or two",
                vec![],
                vec![allocation.clone()],
                None,
            ),
            (
                "PIX aggregation requires between one and",
                vec![input.clone()],
                vec![],
                None,
            ),
            (
                "PIX relayer note must carry a non-zero gas reimbursement",
                vec![input.clone()],
                vec![allocation.clone()],
                Some((&own, 0)),
            ),
            (
                "PIX aggregation inputs must have non-zero amounts",
                vec![zero_input],
                vec![allocation.clone()],
                None,
            ),
            (
                "PIX aggregation inputs must use one token",
                vec![input.clone(), other_token],
                vec![allocation.clone()],
                None,
            ),
            (
                "PIX aggregation input is not owned by the funding account",
                vec![foreign_input],
                vec![allocation.clone()],
                None,
            ),
            (
                "PIX allocation amounts must be non-zero",
                vec![input.clone()],
                vec![(recipient.clone(), 0)],
                None,
            ),
            (
                "PIX allocation owner must differ from the funding account",
                vec![input.clone()],
                vec![to_self],
                None,
            ),
            (
                "PIX relayer owner must differ from the funding account",
                vec![input.clone()],
                vec![allocation.clone()],
                Some((&own, 1)),
            ),
        ];
        for (expected, inputs, allocations, relayer) in cases {
            let message = client
                .build_pix_aggregation(spender, &inputs, &allocations, relayer, None)
                .await
                .expect_err(expected)
                .to_string();
            assert!(message.contains(expected), "expected {expected:?}, got {message:?}");
            assert!(super::super::is_pre_submission_refusal(&message), "{message:?}");
        }

        let message = curvy_sdk::send::fee_note(
            Some(&own),
            (Fr::from(5u64), Fr::from(6u64)),
            Fr::from(1u64),
            input.token,
            b"seed",
        )
        .expect_err("a fee note sealed to the wrong collector")
        .to_string();
        assert!(super::super::is_pre_submission_refusal(&message), "{message:?}");
        Ok(())
    }

    fn prepare_recovery_fixture(adapter: &Adapter) -> anyhow::Result<(StoredAllocation, StoredNote)> {
        prepare_recovery_fixture_for(adapter, stored_fixture(7)?)
    }

    fn prepare_recovery_fixture_for(
        adapter: &Adapter,
        record: StoredAllocation,
    ) -> anyhow::Result<(StoredAllocation, StoredNote)> {
        let mut input = Adapter::owned_note(&fixture(100))?;
        input.shared_secret = Fr::from(101u64);
        let mut change = input.clone();
        change.amount = Fr::from(90u64);
        change.shared_secret = Fr::from(102u64);
        let allocated = Adapter::owned_note(&fixture(7))?;
        let request = curvy_sdk::PixAggregationRequest {
            proof: relayer::http_tests::proof(),
            public_signals: vec!["1".to_owned()],
            commitment: "0".to_owned(),
            circuit: relayer::http_tests::PIX_1,
            max_inputs: 2,
            allocations: vec![allocated.clone()],
            change: change.clone(),
            relayer: None,
            emitted_notes: vec![allocated, change.clone()],
            request_key: "exact-proof".to_owned(),
            spend_key: "same-inputs".to_owned(),
        };
        {
            let mut state = adapter.state.lock();
            state.funding = vec![StoredNote::from(&input)];
            adapter.store.save(&state)?;
        }
        adapter.prepare_relay_aggregation(
            &request,
            &adapter.client.get().unwrap().1,
            &[input],
            std::slice::from_ref(&record),
        )?;
        Ok((record, StoredNote::from(&change)))
    }

    /// Blokli's answer to `curvyVaultToken`: the vault's token `0x<hex_address>`.
    fn vault_token_response(hex_address: &str) -> (u16, serde_json::Value) {
        let zero = format!("0x{}", "0".repeat(64));
        (
            200,
            serde_json::json!({"data":{"curvyVaultToken":{
                "__typename":"CurvyVaultToken",
                "tokenAddress": format!("0x{hex_address}"),
                "gasFees":{"tokenId":zero,"portalDeployment":zero,"pendingNoteCommitment":zero,"withdrawal":zero}
            }}}),
        )
    }

    fn note_status_response(known: bool) -> (u16, serde_json::Value) {
        (
            200,
            serde_json::json!({"data":{"curvyNoteStatus":{"__typename":"CurvyNoteStatus","status":if known {2} else {0}}}}),
        )
    }

    /// Stand in for the expensive prover while exercising the real recovery state machine.
    fn prepare_replacement_fixture(adapter: &Adapter) -> Result<(), RsSdkCurvyAdapterError> {
        let attempts = adapter.store.load()?.relay_aggregations;
        let previous = attempts.last().unwrap();
        let mut emitted = previous
            .emitted
            .iter()
            .map(OwnedNote::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        for note in &mut emitted {
            note.shared_secret += Fr::from(100u64);
        }
        let mut change = OwnedNote::try_from(&previous.change)?;
        change.shared_secret += Fr::from(100u64);
        let inputs = previous
            .inputs
            .iter()
            .map(OwnedNote::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let records = previous
            .allocation_ids
            .iter()
            .map(|id| Ok(adapter.store.allocation(id)?.unwrap()))
            .collect::<Result<Vec<_>, RsSdkCurvyAdapterError>>()?;
        let request = curvy_sdk::PixAggregationRequest {
            proof: relayer::http_tests::proof(),
            public_signals: vec![attempts.len().to_string()],
            commitment: "0".to_owned(),
            circuit: relayer::http_tests::PIX_1,
            max_inputs: previous.max_inputs,
            allocations: vec![emitted[0].clone()],
            change,
            relayer: None,
            emitted_notes: emitted,
            request_key: format!("replacement-{}", attempts.len()),
            spend_key: previous.spend_key.clone(),
        };
        adapter.prepare_relay_aggregation(&request, &adapter.client.get().unwrap().1, &inputs, &records)
    }

    fn recovery_chain_response(
        body: &serde_json::Value,
        known: &[StoredNote],
        finalized: bool,
    ) -> (u16, serde_json::Value) {
        let query = body["query"].as_str().unwrap();
        let ids = known
            .iter()
            .map(|stored| note_id(&OwnedNote::try_from(stored).unwrap()))
            .collect::<Vec<_>>();
        if query.contains("curvySyncCheckpoint") {
            return (
                200,
                serde_json::json!({"data":{"curvySyncCheckpoint":{
                    "__typename":"CurvySyncCheckpoint", "blockHash":"0x1234", "notesRoot":"0x0",
                    "noteCount":if finalized {ids.len()} else {0}, "treeDepth":30
                }}}),
            );
        }
        if query.contains("curvySyncNotes") {
            let notes = ids
                .iter()
                .enumerate()
                .map(|(index, id)| {
                    serde_json::json!({
                        "leafIndex":index, "noteId":id
                    })
                })
                .collect::<Vec<_>>();
            return (
                200,
                serde_json::json!({"data":{"curvySyncNotes":{
                    "__typename":"CurvySyncNotePage", "checkpoint":"0x1234", "total":notes.len(), "notes":notes
                }}}),
            );
        }
        assert!(query.contains("curvyNoteStatus"));
        note_status_response(
            ids.iter()
                .any(|id| Some(id.as_str()) == body["variables"]["noteId"].as_str()),
        )
    }

    #[tokio::test]
    async fn lost_or_rejected_status_lookups_rebuild_without_losing_either_candidate() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for failure in ["status404", "status410", "intent400", "poll404", "poll410"] {
            for winner in [0, 1] {
                let state = RedbCurvyDepositState::in_memory()?;
                let store = RedbCurvySdkStore::new(&state)?;
                let notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let posts = Arc::new(AtomicUsize::new(0));
                let reads = AtomicUsize::new(0);
                let server = relayer::http_tests::Server::new({
                    let notes = notes.clone();
                    let posts = posts.clone();
                    move |path, body| {
                        if path == "/graphql" {
                            return Some(recovery_chain_response(&body, &notes.lock(), true));
                        }
                        if path.starts_with("/relay/intent/") {
                            return Some((if failure == "intent400" { 400 } else { 404 }, serde_json::Value::Null));
                        }
                        if path == "/relay/submission/original/status" {
                            if failure.starts_with("poll") && reads.fetch_add(1, Ordering::SeqCst) == 0 {
                                return Some((200, serde_json::json!({"requestId":"original", "status":"queued"})));
                            }
                            return Some((
                                if failure.ends_with("410") { 410 } else { 404 },
                                serde_json::Value::Null,
                            ));
                        }
                        assert_eq!(path, "/relay/submit");
                        assert_eq!(posts.fetch_add(1, Ordering::SeqCst), 0);
                        let attempts = store.load().unwrap().relay_aggregations;
                        assert_eq!(attempts.len(), 2);
                        assert!(attempts.iter().all(|attempt| attempt.attempted));
                        assert_eq!(attempts[0].inputs, attempts[1].inputs);
                        assert_eq!(attempts[0].allocation_ids, attempts[1].allocation_ids);
                        assert_eq!(body["spendKey"], attempts[0].spend_key);
                        *notes.lock() = attempts[winner].emitted.clone();
                        Some((
                            if winner == 0 { 409 } else { 200 },
                            serde_json::json!({
                                "requestId":"winner", "status":"included", "transactionHash":"0xabc"
                            }),
                        ))
                    }
                })
                .await;
                let adapter = test_adapter(&state, server.url.clone())?;
                let (record, _) = prepare_recovery_fixture(&adapter)?;
                {
                    let mut current = adapter.state.lock();
                    let attempt = &mut current.relay_aggregations[0];
                    attempt.attempted = true;
                    if failure != "intent400" {
                        attempt.request_id = Some("original".into());
                    }
                    adapter.store.save(&current)?;
                }
                let builds = AtomicUsize::new(0);
                let outcome = adapter
                    .reconcile_relay_aggregation_with(|| async {
                        builds.fetch_add(1, Ordering::SeqCst);
                        prepare_replacement_fixture(&adapter)
                    })
                    .await?
                    .unwrap();
                assert_eq!(builds.load(Ordering::SeqCst), 1);
                assert_eq!(posts.load(Ordering::SeqCst), 1);
                assert_eq!(outcome.request_id.as_deref(), Some("winner"));
                assert!(adapter.store.load()?.relay_aggregations.is_empty());
                let completed = adapter.store.allocation(&record.id)?.unwrap();
                assert_eq!(completed.stage, StoredAllocationStage::Completed);
                assert!(notes.lock().contains(&adapter.store.load()?.funding[0]));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_proof_without_a_circuit_version_is_proved_again() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Never posted, and posted but unknown to the relayer: neither is posted again.
        for attempted in [false, true] {
            let state = RedbCurvyDepositState::in_memory()?;
            let store = RedbCurvySdkStore::new(&state)?;
            let notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let posts = Arc::new(AtomicUsize::new(0));
            let server = relayer::http_tests::Server::new({
                let notes = notes.clone();
                let posts = posts.clone();
                move |path, body| {
                    if path == "/graphql" {
                        return Some(recovery_chain_response(&body, &notes.lock(), true));
                    }
                    if path.starts_with("/relay/intent/") {
                        assert!(attempted);
                        return Some((404, serde_json::json!({"error":"not found"})));
                    }
                    assert_eq!(path, "/relay/submit");
                    assert_eq!(posts.fetch_add(1, Ordering::SeqCst), 0);
                    let attempts = store.load().unwrap().relay_aggregations;
                    // Only the replacement is posted.
                    assert_eq!(attempts.len(), 2);
                    assert!(attempts[0].attempted == attempted && attempts[0].rebuild);
                    assert_eq!(attempts[1].circuit, Some(relayer::http_tests::PIX_1));
                    assert_eq!(body["requestKey"], attempts[1].request_key);
                    assert_eq!(body["circuitFamily"], "pix");
                    *notes.lock() = attempts[1].emitted.clone();
                    Some((
                        200,
                        serde_json::json!({"requestId":"versioned", "status":"included", "transactionHash":"0xabc"}),
                    ))
                }
            })
            .await;
            let adapter = test_adapter(&state, server.url.clone())?;
            prepare_recovery_fixture(&adapter)?;
            {
                let mut current = adapter.state.lock();
                current.relay_aggregations[0].circuit = None;
                current.relay_aggregations[0].attempted = attempted;
                adapter.store.save(&current)?;
            }
            let builds = AtomicUsize::new(0);
            let outcome = adapter
                .reconcile_relay_aggregation_with(|| async {
                    builds.fetch_add(1, Ordering::SeqCst);
                    prepare_replacement_fixture(&adapter)
                })
                .await?
                .unwrap();
            assert_eq!(builds.load(Ordering::SeqCst), 1);
            assert_eq!(posts.load(Ordering::SeqCst), 1);
            assert_eq!(outcome.request_id.as_deref(), Some("versioned"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn intent_lookup_recovers_a_forgotten_request_without_reproving() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let landed = Arc::new(AtomicBool::new(false));
        let server = relayer::http_tests::Server::new({
            let landed = landed.clone();
            move |path, _| {
                Some(if path == "/graphql" {
                    note_status_response(landed.load(Ordering::SeqCst))
                } else if path.starts_with("/relay/intent/") {
                    landed.store(true, Ordering::SeqCst);
                    (200, serde_json::json!({"requestId":"recovered", "status":"included"}))
                } else {
                    assert_eq!(path, "/relay/submission/original/status");
                    (404, serde_json::Value::Null)
                })
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].request_id = Some("original".into());
            adapter.store.save(&current)?;
        }
        let outcome = adapter
            .reconcile_relay_aggregation_with(|| async { panic!("intent lookup should recover the existing proof") })
            .await?
            .unwrap();
        assert_eq!(outcome.request_id.as_deref(), Some("recovered"));
        assert!(adapter.store.load()?.relay_aggregations.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn operational_relayer_errors_never_trigger_replacement() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for phase in ["status", "intent", "post", "poll"] {
            for code in [401, 403, 429] {
                let reads = AtomicUsize::new(0);
                let server = relayer::http_tests::Server::new(move |path, _| {
                    if path == "/graphql" {
                        return Some(note_status_response(false));
                    }
                    if phase == "post" && path.starts_with("/relay/intent/") {
                        return Some((404, serde_json::Value::Null));
                    }
                    if phase == "poll" && reads.fetch_add(1, Ordering::SeqCst) == 0 {
                        return Some((200, serde_json::json!({"requestId":"saved", "status":"queued"})));
                    }
                    Some((code, serde_json::json!({"error":"operational error"})))
                })
                .await;
                let state = RedbCurvyDepositState::in_memory()?;
                let adapter = test_adapter(&state, server.url.clone())?;
                prepare_recovery_fixture(&adapter)?;
                {
                    let mut current = adapter.state.lock();
                    let attempt = &mut current.relay_aggregations[0];
                    attempt.attempted = true;
                    if matches!(phase, "status" | "poll") {
                        attempt.request_id = Some("saved".into());
                    }
                    attempt.last_status = Some(relayer::RelayStatus::Queued);
                    adapter.store.save(&current)?;
                }
                let before = serde_json::to_value(adapter.store.load()?)?;
                let error = adapter
                    .reconcile_relay_aggregation_with(|| async {
                        panic!("access and rate-limit errors must not trigger proving")
                    })
                    .await
                    .unwrap_err();
                assert!(matches!(
                    error,
                    RsSdkCurvyAdapterError::Relay(
                        relayer::RelayError::AccessDenied(_) | relayer::RelayError::RateLimited(_)
                    )
                ));
                assert_eq!(serde_json::to_value(adapter.store.load()?)?, before);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn forgotten_replacements_stop_after_one_new_proof_per_call() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let builds = AtomicUsize::new(0);
        let server = relayer::http_tests::Server::new(|path, _| {
            Some(if path == "/graphql" {
                note_status_response(false)
            } else if path == "/relay/submit" {
                (
                    200,
                    serde_json::json!({"requestId":"forgotten-again", "status":"queued"}),
                )
            } else {
                (404, serde_json::Value::Null)
            })
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].request_id = Some("original".into());
            adapter.store.save(&current)?;
        }
        let error = adapter
            .reconcile_relay_aggregation_with(|| async {
                builds.fetch_add(1, Ordering::SeqCst);
                prepare_replacement_fixture(&adapter)
            })
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RsSdkCurvyAdapterError::Relay(relayer::RelayError::MissingRequest(_))
        ));
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        let attempts = adapter.store.load()?.relay_aggregations;
        assert_eq!(attempts.len(), 2);
        assert!(attempts.iter().all(|attempt| attempt.rebuild));
        Ok(())
    }

    #[tokio::test]
    async fn stalled_requests_rebuild_after_bounded_timeouts_and_survive_restart() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state.redb");
        let mut state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
        let database = Arc::new(parking_lot::Mutex::new(Some(state.shared_database())));
        let sealer = state.sealer();
        let progress = Arc::new(AtomicUsize::new(0));
        let posts = Arc::new(AtomicUsize::new(0));
        let notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = relayer::http_tests::Server::new({
            let database = database.clone();
            let sealer = sealer.clone();
            let progress = progress.clone();
            let posts = posts.clone();
            let notes = notes.clone();
            move |route, body| {
                if route == "/graphql" {
                    return Some(recovery_chain_response(&body, &notes.lock(), true));
                }
                if route == "/relay/submit" {
                    posts.fetch_add(1, Ordering::SeqCst);
                    let store = RedbCurvySdkStore {
                        db: database.lock().as_ref().unwrap().clone(),
                        sealer: sealer.clone(),
                        failing_saves: Default::default(),
                    };
                    let attempts = store.load().unwrap().relay_aggregations;
                    assert_eq!(attempts.len(), 2);
                    assert!(attempts.iter().all(|attempt| attempt.attempted));
                    *notes.lock() = attempts[1].emitted.clone();
                    return Some((200, serde_json::json!({"requestId":"replacement", "status":"included"})));
                }
                assert_eq!(route, "/relay/submission/original/status");
                Some((
                    200,
                    match progress.load(Ordering::SeqCst) {
                        0 => serde_json::json!({"requestId":"original", "status":"queued"}),
                        1 => serde_json::json!({"requestId":"original", "status":"submitted", "transactionHash":"0xa"}),
                        _ => serde_json::json!({"requestId":"original", "status":"submitted", "transactionHash":"0xb"}),
                    },
                ))
            }
        })
        .await;
        let mut adapter = test_adapter(&state, server.url.clone())?;
        adapter.config.relay_timeout = std::time::Duration::ZERO;
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].request_id = Some("original".into());
            adapter.store.save(&current)?;
        }
        // Both a changed status and a new transaction hash restart the budget.
        for (phase, timeouts) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2), (2, 3)] {
            progress.store(phase, Ordering::SeqCst);
            assert!(matches!(
                adapter
                    .reconcile_relay_aggregation_with(|| async {
                        panic!("a replacement should not be proved before the timeout budget expires")
                    })
                    .await,
                Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Timeout { .. }))
            ));
            let durable = adapter.store.load()?;
            assert_eq!(durable.relay_aggregations.len(), 1);
            assert_eq!(durable.relay_aggregations[0].timeouts_without_progress, timeouts);
            assert_eq!(
                durable.relay_aggregations[0].rebuild,
                timeouts == MAX_RELAY_TIMEOUTS_WITHOUT_PROGRESS
            );
            assert_eq!(durable.funding, durable.relay_aggregations[0].inputs);
            assert_eq!(
                adapter.store.allocation(&record.id)?.unwrap().stage,
                StoredAllocationStage::Prepared
            );
            *database.lock() = None;
            drop(adapter);
            drop(state);
            state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            *database.lock() = Some(state.shared_database());
            adapter = test_adapter(&state, server.url.clone())?;
            adapter.config.relay_timeout = std::time::Duration::ZERO;
        }
        assert_eq!(posts.load(Ordering::SeqCst), 0);
        let outcome = adapter
            .reconcile_relay_aggregation_with(|| async { prepare_replacement_fixture(&adapter) })
            .await?
            .unwrap();
        assert_eq!(outcome.request_id.as_deref(), Some("replacement"));
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        assert!(adapter.store.load()?.relay_aggregations.is_empty());
        assert_eq!(
            adapter.store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Completed
        );
        Ok(())
    }

    #[tokio::test]
    async fn finality_checks_return_promptly_back_off_and_keep_all_outputs_until_finalized() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mode = Arc::new(AtomicUsize::new(0));
        let snapshots = Arc::new(AtomicUsize::new(0));
        let notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = relayer::http_tests::Server::new({
            let mode = mode.clone();
            let snapshots = snapshots.clone();
            let notes = notes.clone();
            move |route, body| {
                assert_eq!(route, "/graphql", "finality never needs the relayer");
                if body["query"].as_str().unwrap().contains("curvySyncCheckpoint") {
                    snapshots.fetch_add(1, Ordering::SeqCst);
                    if mode.load(Ordering::SeqCst) == 0 {
                        return Some((
                            200,
                            serde_json::json!({"data":{"curvySyncCheckpoint":{
                                "__typename":"QueryFailedError", "code":"NOT_FOUND", "message":"no checkpoint yet"
                            }}}),
                        ));
                    }
                    if mode.load(Ordering::SeqCst) == 3 {
                        return Some((
                            200,
                            serde_json::json!({"errors":[{
                                "message":"Cannot query field curvySyncCheckpoint"
                            }]}),
                        ));
                    }
                }
                Some(recovery_chain_response(
                    &body,
                    &notes.lock(),
                    mode.load(Ordering::SeqCst) == 2,
                ))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].rebuild = true;
            adapter.store.save(&current)?;
        }
        prepare_replacement_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[1].attempted = true;
            *notes.lock() = current.relay_aggregations[1].emitted.clone();
            adapter.store.save(&current)?;
        }
        let before = serde_json::to_value(adapter.store.load()?)?;
        for (index, phase) in [0, 1, 3].into_iter().enumerate() {
            mode.store(phase, Ordering::SeqCst);
            // Simulate the next scheduled retry without making this test sleep for five seconds.
            *adapter.next_relay_finality_check.lock() = Some(tokio::time::Instant::now());
            let error = tokio::time::timeout(std::time::Duration::from_secs(1), adapter.allocate_all(&[]))
                .await?
                .unwrap_err();
            if phase == 0 {
                assert!(matches!(error, RsSdkCurvyAdapterError::RelayFinalityUnavailable(_)));
                assert!(error.to_string().contains("no finalized checkpoint"));
            } else if phase == 1 {
                assert!(matches!(error, RsSdkCurvyAdapterError::RelayFinalityPending));
            } else {
                assert!(matches!(error, RsSdkCurvyAdapterError::Sdk(_)));
                assert!(error.to_string().contains("Cannot query field curvySyncCheckpoint"));
            }
            assert!(
                adapter.chain.try_lock().is_ok(),
                "funding calls release the chain lock between checks"
            );
            for _ in 0..3 {
                assert!(matches!(
                    adapter.allocate_all(&[]).await,
                    Err(RsSdkCurvyAdapterError::RelayFinalityPending)
                ));
            }
            assert_eq!(snapshots.load(Ordering::SeqCst), index + 1);
            assert_eq!(serde_json::to_value(adapter.store.load()?)?, before);
        }
        mode.store(2, Ordering::SeqCst);
        *adapter.next_relay_finality_check.lock() = Some(tokio::time::Instant::now());
        adapter.reconcile_relay_aggregation().await?;
        assert_eq!(snapshots.load(Ordering::SeqCst), 4);
        assert!(adapter.store.load()?.relay_aggregations.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn rejected_replays_preserve_both_attempts_until_either_winner_is_finalized() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        for (winner, lost_replacement_response) in [(0, false), (1, false), (0, true), (1, true)] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("state.redb");
            let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            let database = Arc::new(parking_lot::Mutex::new(Some(state.shared_database())));
            let sealer = state.sealer();
            let chain_notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let finalized = Arc::new(AtomicBool::new(false));
            let sent = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let builds = AtomicUsize::new(0);
            let server = relayer::http_tests::Server::new({
                let database = database.clone();
                let sealer = sealer.clone();
                let chain_notes = chain_notes.clone();
                let finalized = finalized.clone();
                let sent = sent.clone();
                move |route, body| {
                    if route == "/graphql" {
                        return Some(recovery_chain_response(
                            &body,
                            &chain_notes.lock(),
                            finalized.load(Ordering::SeqCst),
                        ));
                    }
                    if route.starts_with("/relay/intent/") {
                        return Some((404, serde_json::Value::Null));
                    }
                    assert_eq!(route, "/relay/submit");
                    let mut sent = sent.lock();
                    sent.push(body);
                    match sent.len() {
                        1 => None,
                        2 => Some((400, serde_json::json!({"error":"fee note below the new minimum"}))),
                        3 => {
                            // Every candidate's private outputs are durable before sending its proof.
                            let store = RedbCurvySdkStore {
                                db: database.lock().as_ref().unwrap().clone(),
                                sealer: sealer.clone(),
                                failing_saves: Default::default(),
                            };
                            let durable = store.load().unwrap();
                            assert_eq!(durable.relay_aggregations.len(), 2);
                            let old = &durable.relay_aggregations[0];
                            let new = &durable.relay_aggregations[1];
                            assert!(old.attempted && new.attempted);
                            assert_ne!(old.change, new.change);
                            assert_eq!(old.inputs, new.inputs);
                            assert_eq!(old.allocation_ids, new.allocation_ids);
                            assert_eq!(
                                store.allocation(&old.allocation_ids[0]).unwrap().unwrap().stage,
                                StoredAllocationStage::Prepared
                            );
                            *chain_notes.lock() = durable.relay_aggregations[winner].emitted.clone();
                            if lost_replacement_response {
                                None
                            } else {
                                Some((
                                    if winner == 0 { 409 } else { 200 },
                                    serde_json::json!({
                                        "requestId":"winner", "status":"included", "transactionHash":"0xabc"
                                    }),
                                ))
                            }
                        }
                        _ => panic!("recovery should use chain outputs without further submissions"),
                    }
                }
            })
            .await;
            let mut adapter = test_adapter(&state, server.url.clone())?;
            adapter.config.relay_timeout = std::time::Duration::ZERO;
            let (record, _) = prepare_recovery_fixture(&adapter)?;
            assert!(adapter.reconcile_relay_aggregation().await.is_err());
            let result = adapter
                .reconcile_relay_aggregation_with(|| async {
                    builds.fetch_add(1, Ordering::SeqCst);
                    prepare_replacement_fixture(&adapter)
                })
                .await;
            if lost_replacement_response {
                assert!(matches!(
                    result,
                    Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Transport(_)))
                ));
            } else {
                assert!(
                    matches!(result, Err(RsSdkCurvyAdapterError::RelayFinalityPending)),
                    "{result:?}"
                );
            }
            assert_eq!(builds.load(Ordering::SeqCst), 1);
            let durable = adapter.store.load()?;
            assert_eq!(durable.relay_aggregations.len(), 2);
            assert_eq!(durable.funding, durable.relay_aggregations[0].inputs);
            let winning_change = durable.relay_aggregations[winner].change.clone();
            {
                let requests = sent.lock();
                assert_eq!(requests.len(), 3);
                assert_eq!(requests[0], requests[1]);
                assert_eq!(requests[0]["spendKey"], requests[2]["spendKey"]);
                assert_ne!(requests[0]["intentId"], requests[2]["intentId"]);
                assert_ne!(requests[0]["requestKey"], requests[2]["requestKey"]);
            }
            // Closing the database and restarting must preserve the losing candidate too.
            *database.lock() = None;
            drop(adapter);
            drop(state);
            let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            *database.lock() = Some(state.shared_database());
            let adapter = test_adapter(&state, server.url.clone())?;
            finalized.store(true, Ordering::SeqCst);
            let outcome = adapter.reconcile_relay_aggregation().await?.unwrap();
            assert_eq!(outcome.allocations, 1);
            if !lost_replacement_response {
                assert_eq!(outcome.request_id.as_deref(), Some("winner"));
                assert_eq!(outcome.transaction_hash.as_deref(), Some("0xabc"));
            }
            assert_eq!(adapter.store.load()?.funding, vec![winning_change]);
            assert!(adapter.store.load()?.relay_aggregations.is_empty());
            assert_eq!(
                adapter.store.allocation(&record.id)?.unwrap().stage,
                StoredAllocationStage::Completed
            );
            assert!(adapter.reconcile_relay_aggregation().await?.is_none());
            assert_eq!(adapter.store.load()?.funding.len(), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn consistency_checks_neither_wait_for_the_chain_lock_nor_contact_the_relayer() -> anyhow::Result<()> {
        let known = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = relayer::http_tests::Server::new({
            let known = known.clone();
            move |path, body| {
                assert_eq!(path, "/graphql", "a consistency check must not contact the relayer");
                Some(recovery_chain_response(&body, &known.lock(), false))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].rebuild = true;
            adapter.store.save(&current)?;
        }
        prepare_replacement_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[1].attempted = true;
            adapter.store.save(&current)?;
        }
        let before = adapter.store.load()?;
        let _chain = adapter.chain.lock().await;
        for (notes, consistent) in [
            (before.funding.clone(), true),
            (before.relay_aggregations[0].emitted.clone(), true),
            (before.relay_aggregations[1].emitted.clone(), true),
            (Vec::new(), false),
        ] {
            *known.lock() = notes;
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(1), adapter.chain_state_is_consistent()).await??,
                consistent
            );
        }
        assert_eq!(
            serde_json::to_value(before)?,
            serde_json::to_value(adapter.store.load()?)?
        );
        Ok(())
    }

    #[tokio::test]
    async fn replacement_failure_cannot_release_an_earlier_uncertain_spend() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| {
            Some(if path == "/graphql" {
                note_status_response(false)
            } else {
                (
                    200,
                    serde_json::json!({"requestId":"failed-new", "status":"failed", "error":"reverted"}),
                )
            })
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].rebuild = true;
            adapter.store.save(&current)?;
        }
        let original = adapter.store.load()?.funding;
        assert!(matches!(
            adapter
                .reconcile_relay_aggregation_with(|| async { prepare_replacement_fixture(&adapter) })
                .await,
            Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Failed(_)))
        ));
        let durable = adapter.store.load()?;
        assert_eq!(durable.funding, original);
        assert_eq!(durable.relay_aggregations.len(), 2);
        assert_eq!(
            adapter.store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Prepared
        );
        Ok(())
    }

    #[tokio::test]
    async fn first_rejections_of_replacements_do_not_accumulate_or_erase_uncertain_attempts() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let posts = Arc::new(AtomicUsize::new(0));
        let server = relayer::http_tests::Server::new({
            let posts = posts.clone();
            move |path, _| {
                if path == "/graphql" {
                    return Some(note_status_response(false));
                }
                assert_eq!(path, "/relay/submit");
                posts.fetch_add(1, Ordering::SeqCst);
                Some((400, serde_json::json!({"error":"fee still insufficient"})))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].rebuild = true;
            adapter.store.save(&current)?;
        }
        let before = serde_json::to_value(adapter.store.load()?)?;
        for _ in 0..3 {
            assert!(matches!(
                adapter
                    .reconcile_relay_aggregation_with(|| async { prepare_replacement_fixture(&adapter) })
                    .await,
                Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Rejected(_)))
            ));
            assert_eq!(serde_json::to_value(adapter.store.load()?)?, before);
            assert_eq!(
                adapter.store.allocation(&record.id)?.unwrap().stage,
                StoredAllocationStage::Prepared
            );
        }
        assert_eq!(posts.load(Ordering::SeqCst), 3, "at most one new proof per invocation");
        Ok(())
    }

    #[tokio::test]
    async fn replacement_fee_discovery_failure_keeps_the_original_recovery_journal() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| {
            Some(if path == "/graphql" {
                note_status_response(false)
            } else {
                assert!(path.starts_with("/relay/paymaster"));
                (503, serde_json::json!({"error":"quote unavailable"}))
            })
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].rebuild = true;
            adapter.store.save(&current)?;
        }
        let before = serde_json::to_value(adapter.store.load()?)?;
        assert!(matches!(
            adapter.reconcile_relay_aggregation().await,
            Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Transport(_)))
        ));
        assert_eq!(serde_json::to_value(adapter.store.load()?)?, before);
        Ok(())
    }

    #[tokio::test]
    async fn reaching_the_attempt_limit_preserves_every_candidate() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| {
            assert_eq!(path, "/graphql");
            Some(note_status_response(false))
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        prepare_recovery_fixture(&adapter)?;
        for index in 0..MAX_RELAY_AGGREGATION_ATTEMPTS {
            {
                let mut current = adapter.state.lock();
                current.relay_aggregations[index].attempted = true;
                current.relay_aggregations[index].rebuild = true;
                adapter.store.save(&current)?;
            }
            if index + 1 < MAX_RELAY_AGGREGATION_ATTEMPTS {
                prepare_replacement_fixture(&adapter)?;
            }
        }
        let before = serde_json::to_value(adapter.store.load()?)?;
        assert!(matches!(
            adapter.reconcile_relay_aggregation().await,
            Err(RsSdkCurvyAdapterError::RelayAttemptLimit)
        ));
        assert_eq!(serde_json::to_value(adapter.store.load()?)?, before);
        Ok(())
    }

    #[tokio::test]
    async fn legacy_single_attempt_journals_load_without_losing_outputs() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|_, _| panic!("no network needed")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        prepare_recovery_fixture(&adapter)?;
        let mut encoded = serde_json::to_value(adapter.store.load()?)?;
        let attempts = encoded.as_object_mut().unwrap().remove("relay_aggregations").unwrap();
        let mut legacy = attempts[0].clone();
        legacy.as_object_mut().unwrap().remove("rebuild");
        legacy.as_object_mut().unwrap().remove("transaction_hash");
        legacy.as_object_mut().unwrap().remove("last_status");
        legacy.as_object_mut().unwrap().remove("timeouts_without_progress");
        legacy.as_object_mut().unwrap().remove("circuit");
        encoded["relay_aggregation"] = legacy;
        let write = adapter.store.db.begin_write()?;
        write
            .open_table(SDK_STATE_TABLE)?
            .insert(SDK_STATE_KEY, serde_json::to_vec(&encoded)?)?;
        write.commit()?;
        let recovered = adapter.store.load()?;
        assert_eq!(recovered.relay_aggregations.len(), 1);
        assert_eq!(
            recovered.relay_aggregations[0].change,
            adapter.state.lock().relay_aggregations[0].change
        );
        assert!(!recovered.relay_aggregations[0].rebuild);
        assert!(recovered.relay_aggregations[0].circuit.is_none());
        assert_eq!(recovered.relay_aggregations[0].timeouts_without_progress, 0);
        assert!(recovered.relay_aggregations[0].last_status.is_none());
        adapter.store.save(&recovered)?;
        assert_eq!(adapter.store.load()?.relay_aggregations.len(), 1);
        encoded["relay_aggregation"] = serde_json::Value::Null;
        assert!(
            serde_json::from_value::<SdkState>(encoded)?
                .relay_aggregations
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn relayed_aggregations_recover_after_uncertain_responses_and_restart() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        for failure in ["lost_post", "poll_error", "timeout", "missing_intent"] {
            let recovering = Arc::new(AtomicBool::new(false));
            let landed = Arc::new(AtomicBool::new(false));
            let requests = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let server = relayer::http_tests::Server::new({
                let recovering = recovering.clone();
                let landed = landed.clone();
                let requests = requests.clone();
                move |path, body| {
                    if path == "/graphql" {
                        return Some(note_status_response(landed.load(Ordering::SeqCst)));
                    }
                    if path == "/relay/submit" {
                        requests.lock().push(body);
                        if recovering.load(Ordering::SeqCst) {
                            landed.store(true, Ordering::SeqCst);
                            return Some((200, serde_json::json!({"requestId":"saved","status":"included"})));
                        }
                        if failure == "lost_post" || failure == "missing_intent" {
                            return None;
                        }
                        return Some((200, serde_json::json!({"requestId":"saved","status":"queued"})));
                    }
                    if recovering.load(Ordering::SeqCst) {
                        if failure == "missing_intent" && path.starts_with("/relay/intent/") {
                            return Some((404, serde_json::Value::Null));
                        }
                        landed.store(true, Ordering::SeqCst);
                        return Some((200, serde_json::json!({"requestId":"saved","status":"included"})));
                    }
                    Some((500, serde_json::json!({"error":"temporarily unavailable"})))
                }
            })
            .await;
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("state.redb");
            let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            let mut adapter = test_adapter(&state, server.url.clone())?;
            if failure == "timeout" {
                adapter.config.relay_timeout = std::time::Duration::ZERO;
            }
            let (record, change) = prepare_recovery_fixture(&adapter)?;
            let before = adapter.store.load()?.relay_aggregations.into_iter().next().unwrap();
            assert!(!before.attempted);
            let result = adapter.reconcile_relay_aggregation().await;
            assert!(
                matches!(result, Err(RsSdkCurvyAdapterError::Relay(_))),
                "{failure}: {result:?}"
            );
            let durable = adapter.store.load()?;
            let pending = durable.relay_aggregations.into_iter().next().unwrap();
            assert_eq!(pending.change, change);
            assert_eq!(pending.intent, before.intent);
            assert_eq!(pending.inputs, durable.funding);
            assert_eq!(
                adapter.store.allocation(&record.id)?.unwrap().stage,
                StoredAllocationStage::Prepared
            );
            drop(adapter);
            drop(state);

            // The restarted process loads every output before checking status or retransmitting.
            recovering.store(true, Ordering::SeqCst);
            let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
            let adapter = test_adapter(&state, server.url.clone())?;
            adapter.reconcile_relay_aggregation().await?;
            let recovered = adapter.store.load()?;
            assert!(recovered.relay_aggregations.is_empty());
            assert_eq!(recovered.funding, vec![change]);
            assert_eq!(
                adapter.store.allocation(&record.id)?.unwrap().stage,
                StoredAllocationStage::Completed
            );
            adapter.reconcile_relay_aggregation().await?;
            assert_eq!(adapter.store.load()?.funding, recovered.funding);
            let sent = requests.lock();
            if failure == "missing_intent" {
                assert_eq!(sent.len(), 2);
                assert_eq!(sent[0], sent[1]);
            } else {
                assert_eq!(sent.len(), 1);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn relayed_aggregation_is_durable_before_post_and_recovers_without_the_relayer() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let state = RedbCurvyDepositState::in_memory()?;
        let landed = Arc::new(AtomicBool::new(false));
        let server = relayer::http_tests::Server::new({
            let db = state.shared_database();
            let sealer = state.sealer();
            let landed = landed.clone();
            move |path, _| {
                if path == "/graphql" {
                    return Some(note_status_response(landed.load(Ordering::SeqCst)));
                }
                let store = RedbCurvySdkStore {
                    db: db.clone(),
                    sealer: sealer.clone(),
                    failing_saves: Default::default(),
                };
                let pending = store.load().unwrap().relay_aggregations.into_iter().next().unwrap();
                assert!(pending.attempted);
                assert!(!pending.inputs.is_empty());
                assert!(!pending.emitted.is_empty());
                assert_eq!(
                    store.allocation(&pending.allocation_ids[0]).unwrap().unwrap().stage,
                    StoredAllocationStage::Prepared
                );
                // The transaction lands, but the process gets no response to save.
                landed.store(true, Ordering::SeqCst);
                None
            }
        })
        .await;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (_, change) = prepare_recovery_fixture(&adapter)?;
        assert!(adapter.reconcile_relay_aggregation().await.is_err());
        drop(adapter);
        let adapter = test_adapter(&state, server.url.clone())?;
        adapter.reconcile_relay_aggregation().await?;
        assert_eq!(adapter.store.load()?.funding, vec![change]);
        Ok(())
    }

    /// The relayer reports inclusion before the note source has indexed the outputs. The
    /// aggregation landed, so it must complete rather than be reported as ambiguous.
    #[tokio::test]
    async fn relayed_aggregation_completes_when_the_note_source_lags_the_relayer() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let lookups = Arc::new(AtomicUsize::new(0));
        let submissions = Arc::new(AtomicUsize::new(0));
        let server = relayer::http_tests::Server::new({
            let lookups = lookups.clone();
            let submissions = submissions.clone();
            move |path, _| {
                if path == "/graphql" {
                    // Unknown for the first two looks, indexed from the third.
                    return Some(note_status_response(lookups.fetch_add(1, Ordering::SeqCst) >= 2));
                }
                if path == "/relay/submit" {
                    submissions.fetch_add(1, Ordering::SeqCst);
                }
                Some((200, serde_json::json!({"requestId":"saved","status":"included"})))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (record, change) = prepare_recovery_fixture(&adapter)?;
        let outcome = adapter.reconcile_relay_aggregation().await?;
        assert!(outcome.is_some(), "the landed aggregation is reported as done");
        assert!(lookups.load(Ordering::SeqCst) >= 3, "the outputs were looked for again");
        assert_eq!(submissions.load(Ordering::SeqCst), 1);
        let durable = adapter.store.load()?;
        assert!(durable.relay_aggregations.is_empty());
        assert_eq!(durable.funding, vec![change]);
        assert_eq!(
            adapter.store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Completed
        );
        Ok(())
    }

    /// Outputs that stay unknown for every look still leave the aggregation ambiguous, and it
    /// completes on a later call without being proved or posted again.
    #[tokio::test]
    async fn relayed_aggregation_stays_ambiguous_until_the_note_source_knows_its_outputs() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let indexed = Arc::new(AtomicBool::new(false));
        let lookups = Arc::new(AtomicUsize::new(0));
        let submissions = Arc::new(AtomicUsize::new(0));
        let server = relayer::http_tests::Server::new({
            let indexed = indexed.clone();
            let lookups = lookups.clone();
            let submissions = submissions.clone();
            move |path, _| {
                if path == "/graphql" {
                    lookups.fetch_add(1, Ordering::SeqCst);
                    return Some(note_status_response(indexed.load(Ordering::SeqCst)));
                }
                if path == "/relay/submit" {
                    submissions.fetch_add(1, Ordering::SeqCst);
                }
                Some((200, serde_json::json!({"requestId":"saved","status":"included"})))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (record, change) = prepare_recovery_fixture(&adapter)?;
        assert!(matches!(
            adapter.reconcile_relay_aggregation().await,
            Err(RsSdkCurvyAdapterError::AmbiguousAllocation)
        ));
        assert_eq!(lookups.load(Ordering::SeqCst), RELAY_OUTPUT_RETRIES + 1);
        assert_eq!(adapter.store.load()?.relay_aggregations.len(), 1);
        assert_eq!(
            adapter.store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Prepared
        );

        indexed.store(true, Ordering::SeqCst);
        adapter.reconcile_relay_aggregation().await?;
        let durable = adapter.store.load()?;
        assert!(durable.relay_aggregations.is_empty());
        assert_eq!(durable.funding, vec![change]);
        assert_eq!(
            adapter.store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Completed
        );
        assert_eq!(submissions.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn relayed_conflict_with_other_outputs_never_replaces_funding() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| {
            Some(if path == "/graphql" {
                note_status_response(false)
            } else {
                (
                    if path == "/relay/submit" { 409 } else { 200 },
                    serde_json::json!({"requestId":"other","status":"included"}),
                )
            })
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        let original = adapter.store.load()?.funding;
        assert!(matches!(
            adapter.reconcile_relay_aggregation().await,
            Err(RsSdkCurvyAdapterError::AmbiguousAllocation)
        ));
        assert!(adapter.store.load()?.relay_aggregations.len() == 1);
        assert_eq!(adapter.store.load()?.funding, original);
        assert_eq!(
            adapter.store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Prepared
        );
        // A new operation must stop at recovery rather than reusing the old inputs.
        assert!(matches!(
            adapter.allocate_all(&[]).await,
            Err(RsSdkCurvyAdapterError::AmbiguousAllocation)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn relayed_initial_rejection_releases_prepared_allocations() -> anyhow::Result<()> {
        let server =
            relayer::http_tests::Server::new(|_, _| Some((400, serde_json::json!({"error":"invalid proof"})))).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        let original = adapter.store.load()?.funding;
        assert!(matches!(
            adapter.reconcile_relay_aggregation().await,
            Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Rejected(_)))
        ));
        assert!(adapter.store.load()?.relay_aggregations.is_empty());
        assert!(adapter.store.allocation(&record.id)?.is_none());
        assert_eq!(adapter.store.load()?.funding, original);
        Ok(())
    }

    #[tokio::test]
    async fn relayed_terminal_failure_releases_inputs_without_losing_funding() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|_, _| {
            Some((
                200,
                serde_json::json!({"requestId":"failed","status":"failed","error":"transaction reverted"}),
            ))
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        let original = adapter.store.load()?.funding;
        assert!(matches!(
            adapter.reconcile_relay_aggregation().await,
            Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Failed(_)))
        ));
        assert!(adapter.store.load()?.relay_aggregations.is_empty());
        assert!(adapter.store.allocation(&record.id)?.is_none());
        assert_eq!(adapter.store.load()?.funding, original);
        Ok(())
    }

    fn cancellable(adapter: Adapter) -> (Adapter, crate::pix::strategy::PixDepositCancel) {
        let cancel = crate::pix::strategy::PixDepositCancel::default();
        adapter.attach_deposit_cancel(cancel.clone());
        (adapter, cancel)
    }

    fn session_of(record: &StoredAllocation) -> anyhow::Result<HoprPseudonym> {
        Ok(PixAddressId::try_from(&record.id[..])?.session_id())
    }

    /// Answers every lookup with "unknown"; any other request would be a submission.
    async fn relayer_that_holds_nothing() -> relayer::http_tests::Server {
        relayer::http_tests::Server::new(|path, _| {
            if path == "/graphql" {
                return Some(note_status_response(false));
            }
            let lookup = path.starts_with("/relay/intent/") || path.starts_with("/relay/submission/");
            assert!(lookup, "a closed session's aggregation reached {path}");
            Some((404, serde_json::Value::Null))
        })
        .await
    }

    #[tokio::test]
    async fn a_closed_sessions_allocation_is_refused_before_its_proof() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| panic!("no request expected, got {path}")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, cancel) = cancellable(test_adapter(&state, server.url.clone())?);
        let (closed, closed_deposit) = prepared_record(7)?;
        let (_, open_deposit) = prepared_record(8)?;
        cancel.cancel_session(session_of(&closed)?);

        let (client, endpoints) = adapter.client.get().unwrap();
        let result = adapter
            .allocate_chunk(client, endpoints, &[closed_deposit, open_deposit])
            .await;

        assert!(matches!(result, Err(RsSdkCurvyAdapterError::AllocationCancelled)));
        assert!(
            crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(
                RsSdkCurvyAdapterError::AllocationCancelled.into()
            )
            .moved_no_funds(),
            "the open session's deposit is retried on its own"
        );
        assert!(matches!(
            tag_after_submission(RsSdkCurvyAdapterError::AllocationCancelled),
            RsSdkCurvyAdapterError::AfterSubmission { .. }
        ));
        Ok(())
    }

    /// A cancel made while the proof runs is seen under the journal's lock: nothing is journalled.
    #[tokio::test]
    async fn a_closed_sessions_proof_is_never_journalled() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| panic!("no request expected, got {path}")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, cancel) = cancellable(test_adapter(&state, server.url.clone())?);
        let record = stored_fixture(7)?;
        cancel.cancel_session(session_of(&record)?);
        let error = prepare_recovery_fixture_for(&adapter, record).unwrap_err();

        assert!(matches!(
            error.downcast_ref::<RsSdkCurvyAdapterError>(),
            Some(RsSdkCurvyAdapterError::AllocationCancelled)
        ));
        let persisted = adapter.store.load()?;
        assert!(persisted.relay_aggregations.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_closed_sessions_aggregation_never_posted_is_discarded() -> anyhow::Result<()> {
        let server = relayer_that_holds_nothing().await;
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, cancel) = cancellable(test_adapter(&state, server.url.clone())?);
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        let original = adapter.store.load()?.funding;
        cancel.cancel_session(session_of(&record)?);

        assert!(adapter.reconcile_relay_aggregation().await?.is_none());

        let persisted = adapter.store.load()?;
        assert!(persisted.relay_aggregations.is_empty());
        assert!(adapter.store.allocation(&record.id)?.is_none());
        assert_eq!(persisted.funding, original, "its inputs stay spendable");
        Ok(())
    }

    /// Holding a posted attempt back would block every later allocation; its nullifiers cap the cost.
    #[tokio::test]
    async fn a_closed_sessions_posted_aggregation_unknown_to_the_relayer_is_rebuilt() -> anyhow::Result<()> {
        let server = relayer_that_holds_nothing().await;
        let state = RedbCurvyDepositState::in_memory()?;
        let (adapter, cancel) = cancellable(test_adapter(&state, server.url.clone())?);
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            current.relay_aggregations[0].request_id = Some("forgotten".to_owned());
            adapter.store.save(&current)?;
        }
        cancel.cancel_session(session_of(&record)?);

        let builds = std::sync::atomic::AtomicUsize::new(0);
        let error = adapter
            .reconcile_relay_aggregation_with(|| async {
                builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                prepare_replacement_fixture(&adapter)?;
                // Stops before the replacement's POST, which this relayer refuses to see.
                Err(RsSdkCurvyAdapterError::RelayAttemptLimit)
            })
            .await
            .unwrap_err();

        assert!(matches!(error, RsSdkCurvyAdapterError::RelayAttemptLimit), "{error}");
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1, "not wedged");
        let attempts = adapter.store.load()?.relay_aggregations;
        assert_eq!(attempts.len(), 2, "the replacement is journalled");
        assert_eq!(attempts[1].allocation_ids, vec![record.id]);
        Ok(())
    }

    /// An uncertain POST may still land; replaying the same proof adds nothing to what it already pays.
    #[tokio::test]
    async fn a_closed_sessions_uncertain_post_unknown_to_the_relayer_is_replayed() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let state = RedbCurvyDepositState::in_memory()?;
        let store = RedbCurvySdkStore::new(&state)?;
        let notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let posts = Arc::new(AtomicUsize::new(0));
        let server = relayer::http_tests::Server::new({
            let notes = notes.clone();
            let posts = posts.clone();
            move |path, body| {
                if path == "/graphql" {
                    return Some(recovery_chain_response(&body, &notes.lock(), true));
                }
                if path.starts_with("/relay/intent/") {
                    return Some((404, serde_json::json!({"error":"not found"})));
                }
                assert_eq!(path, "/relay/submit");
                posts.fetch_add(1, Ordering::SeqCst);
                let attempts = store.load().unwrap().relay_aggregations;
                assert_eq!(attempts.len(), 1, "the original proof, not a replacement");
                assert_eq!(body["requestKey"], attempts[0].request_key);
                *notes.lock() = attempts[0].emitted.clone();
                Some((
                    200,
                    serde_json::json!({"requestId":"replayed", "status":"included", "transactionHash":"0xabc"}),
                ))
            }
        })
        .await;
        let (adapter, cancel) = cancellable(test_adapter(&state, server.url.clone())?);
        let (record, _) = prepare_recovery_fixture(&adapter)?;
        {
            // The first POST answered 503: attempted, but no request id saved.
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].attempted = true;
            adapter.store.save(&current)?;
        }
        cancel.cancel_session(session_of(&record)?);

        let outcome = adapter.reconcile_relay_aggregation().await?;

        assert_eq!(outcome.unwrap().request_id.as_deref(), Some("replayed"));
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_closed_sessions_crash_left_operator_aggregation_is_retried() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let store = RedbCurvySdkStore::new(&state)?;
        let (record, _) = prepared_record(7)?;
        let attempt = operator_attempt(&[20], 13, &[7], vec![record.id])?;
        let mut persisted = store.load()?;
        persisted.funding = attempt.inputs.clone();
        persisted.operator_aggregations = vec![attempt.clone()];
        store.save_update(&persisted, std::slice::from_ref(&record), &[])?;

        let server = relayer::http_tests::Server::new(|_, body| Some(recovery_chain_response(&body, &[], true))).await;
        let (adapter, cancel) = cancellable(operator_adapter(&state, server.url.clone())?);
        cancel.cancel_session(session_of(&record)?);
        let retried = std::sync::atomic::AtomicBool::new(false);
        adapter
            .reconcile_operator_aggregation_with(|| async {
                retried.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await?;

        assert!(
            retried.load(std::sync::atomic::Ordering::SeqCst),
            "a stuck attempt would block every allocation"
        );
        Ok(())
    }

    #[tokio::test]
    async fn legacy_relay_metadata_cannot_be_silently_discarded() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|_, _| panic!("legacy recovery must fail before spending")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter(&state, server.url.clone())?;
        adapter.journal_intent("legacy", "aggregation", "inputs")?;
        assert!(matches!(
            adapter.reconcile_relay_aggregation().await,
            Err(RsSdkCurvyAdapterError::IncompleteRelayRecovery)
        ));
        assert_eq!(adapter.store.load()?.relay_intents.len(), 1);
        Ok(())
    }

    /// A self-submitted allocation must not ask the relayer anything.
    ///
    /// The pool builds a relayer client whenever either mode relays, so an Exit's allocation path
    /// has one available. Reading the gateway's fee collector from it would tell the relayer when
    /// an allocation runs — the correlation the shielded pool exists to prevent — and make the
    /// allocation depend on a service it does not use.
    #[tokio::test]
    async fn a_self_submitted_allocation_never_asks_the_relayer() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let protocol_calls = Arc::new(AtomicUsize::new(0));
        let server = relayer::http_tests::Server::new({
            let protocol_calls = protocol_calls.clone();
            move |path, body| {
                if path != "/graphql" || !body["query"].as_str().unwrap_or_default().contains("curvyVaultFees") {
                    if path.ends_with("/protocol") {
                        protocol_calls.fetch_add(1, Ordering::SeqCst);
                    }
                    return Some((
                        500,
                        serde_json::json!({ "error": format!("unexpected request to {path}") }),
                    ));
                }
                Some((
                    200,
                    serde_json::json!({ "data": {
                        "curvyVaultFees": { "__typename": "CurvyVaultFees", "depositFee": "0", "withdrawalFee": "0" },
                        "curvyAggregatorFees": {
                            "__typename": "CurvyAggregatorFees",
                            "protocolFeePerThousand": "0",
                            "commitmentFeeRoot": "0x01",
                            "feeNotePublicKey": ["1", "2"],
                        },
                        "curvyVaultTokenCount": { "__typename": "CurvyVaultTokenCount", "count": "0" },
                    }}),
                ))
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        // Allocations self-submitted, withdrawals relayed: the client exists and must stay unused.
        let adapter = adapter_with_modes(
            &state,
            server.url.clone(),
            None,
            CurvySubmission::Operator,
            Some(CurvySubmission::Relayer),
            true,
        )?;
        let key = scan_key("07", "0b")?;
        let note = fixture(7);

        // An empty funding store is what this ends in; asking the relayer would have failed first.
        let error = adapter
            .allocate_all(&[(note.deposit.id, note.deposit.address, key, note.deposit.amount)])
            .await
            .unwrap_err();
        assert!(matches!(error, RsSdkCurvyAdapterError::NoFunding { .. }), "{error}");
        assert_eq!(
            protocol_calls.load(Ordering::SeqCst),
            0,
            "the allocation asked the relayer for its fee collector"
        );
        Ok(())
    }

    #[test]
    fn portal_signer_is_required_independently_of_submission_mode() {
        for shielding in [CurvyShielding::Direct, CurvyShielding::Portal] {
            for submission in [CurvySubmission::Operator, CurvySubmission::Relayer] {
                // The withdrawal-only mode asks for the same key: an Exit whose allocations are
                // relayed still signs its own withdrawals.
                for withdrawal in [None, Some(CurvySubmission::Operator), Some(CurvySubmission::Relayer)] {
                    let needs_key = shielding == CurvyShielding::Portal
                        || submission == CurvySubmission::Operator
                        || withdrawal == Some(CurvySubmission::Operator);
                    for key in [
                        "",
                        "invalid",
                        "0000000000000000000000000000000000000000000000000000000000000000",
                    ] {
                        let cfg = RsSdkCurvyAdapterConfig::new(key.to_owned(), 3)
                            .with_modes(shielding, submission, None)
                            .with_withdrawal_submission(withdrawal);
                        assert_eq!(
                            cfg.validate_signer().is_err(),
                            needs_key,
                            "{shielding:?} {submission:?} {withdrawal:?}"
                        );
                    }
                    let cfg = RsSdkCurvyAdapterConfig::new("01".repeat(32), 3)
                        .with_modes(shielding, submission, None)
                        .with_withdrawal_submission(withdrawal);
                    assert!(cfg.validate_signer().is_ok());
                }
            }
        }
    }

    /// A withdrawal is submitted by the withdrawal mode, not the allocation one.
    ///
    /// Driven without a proof, which is the only way here: the withdrawal path builds a Groth16
    /// proof before it submits anything, and the proving artifacts are not on a test machine. So
    /// the adapter is built without a relayer client — a state the pool never produces — and the
    /// routing shows in whether the withdrawal asks for that client at all.
    #[tokio::test]
    async fn a_withdrawal_is_submitted_by_the_withdrawal_mode() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let url: Url = "http://127.0.0.1:1/".parse()?;
        // Little-endian, so the value is seven: anything near the top of the range is not a scalar.
        let mut scalar = [0_u8; 32];
        scalar[0] = 7;
        let secret = ScalarSigningKey::from_le_bytes(scalar)?;
        let destination = Address::from([0x5a; 20]);
        let no_notes = Vec::new();

        // The Exit: allocations relayed, withdrawals self-submitted. The absent relayer client is
        // never asked for, because the withdrawal path resolves the withdrawal mode.
        let exit = adapter_with_modes(
            &state,
            url.clone(),
            None,
            CurvySubmission::Relayer,
            Some(CurvySubmission::Operator),
            false,
        )?;
        assert_eq!(exit.config.effective_withdrawal_submission(), CurvySubmission::Operator);
        let outcome = exit.withdraw(&secret, no_notes.clone(), destination, None).await?;
        assert!(outcome.spent_note_ids.is_empty(), "no notes were given to sweep");

        // The mirror image: allocations self-submitted, withdrawals relayed. Now the missing
        // client is what the withdrawal asks for, and it is refused before any proof is made.
        let entry = adapter_with_modes(
            &state,
            url,
            None,
            CurvySubmission::Operator,
            Some(CurvySubmission::Relayer),
            false,
        )?;
        let error = entry
            .withdraw(&secret, no_notes, destination, None)
            .await
            .err()
            .expect("a relayed withdrawal without a relayer client is refused");
        assert!(error.to_string().contains("without a relayer"), "{error}");
        Ok(())
    }

    #[test]
    fn the_gateway_fee_collector_becomes_a_sealing_identity() -> anyhow::Result<()> {
        // Curvy staging's `/protocol` fee collector, whose owner key is the Gnosis aggregator's
        // `feeNotePublicKey`.
        let keys = relayer::CurvyPublicKeys {
            spend_public_key: "98196467739045737361624042364526845165893723256538881225564237194894305749964.\
                               85819546747324778252702861357825104568382762224457080263515028979058114370157"
                .to_owned(),
            view_public_key: "21579150582945393796432405977169743203548565927228117293904839000735742388195.\
                              2199873391156304912266865805931783414728595814770346143973990126650821750981"
                .to_owned(),
            bjj_public_key: "6696655508272513187635510409223451359447854228192370110374659020120287021020.\
                             14667705991255323606553352965901746640607929945787383727539340760340072797708"
                .to_owned(),
        };
        let identity = stealth_identity(&keys, "the protocol fee collector's key")?;
        assert_eq!(identity.big_k, keys.spend_public_key);
        assert_eq!(identity.big_v, keys.view_public_key);
        assert_eq!(
            identity.bjj_pub.0,
            Bn254Fr::try_from_dec("6696655508272513187635510409223451359447854228192370110374659020120287021020")?
                .into_inner()
        );
        assert_eq!(
            identity.bjj_pub.1,
            Bn254Fr::try_from_dec("14667705991255323606553352965901746640607929945787383727539340760340072797708")?
                .into_inner()
        );

        let error = match stealth_identity(
            &relayer::CurvyPublicKeys {
                bjj_public_key: "not-a-point".to_owned(),
                ..keys
            },
            "the protocol fee collector's key",
        ) {
            Ok(_) => panic!("a key without a dot is not a point"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("the protocol fee collector's key"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn an_intent_id_is_a_v4_uuid() {
        let intent = uuid_v4();
        // The relayer's schema is `z.string().uuid()`, so a malformed id is a 400 before the
        // proof is even looked at.
        assert_eq!(intent.len(), 36, "{intent}");
        let parts = intent.split('-').collect::<Vec<_>>();
        assert_eq!(
            parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12],
            "{intent}"
        );
        assert!(intent.chars().all(|c| c.is_ascii_hexdigit() || c == '-'), "{intent}");
        // Version 4 and the RFC 4122 variant, which a strict parser checks.
        assert_eq!(parts[2].chars().next(), Some('4'), "{intent}");
        assert!(
            matches!(parts[3].chars().next(), Some('8' | '9' | 'a' | 'b')),
            "{intent}"
        );
    }

    #[test]
    fn intent_ids_do_not_repeat() {
        // A repeated intent would make two distinct submissions look like one retry of the same.
        let ids = (0..64).map(|_| uuid_v4()).collect::<std::collections::HashSet<_>>();
        assert_eq!(ids.len(), 64);
    }

    #[test]
    fn committing_is_the_deployments_job_only_when_a_relayer_runs() {
        // The relayer refuses `commitPendingNotes` and its batch-prover does the work, so a
        // relayed node must not also submit them; a self-submitting one has nobody else to do it.
        let relayed = RsSdkCurvyAdapterConfig::new(String::new(), 3).with_modes(
            CurvyShielding::Direct,
            CurvySubmission::Relayer,
            Some("https://api.curvy.box".parse().expect("valid URL")),
        );
        assert!(!relayed.commits_locally());

        let self_submitted = RsSdkCurvyAdapterConfig::new("0xkey".to_owned(), 3);
        assert!(self_submitted.commits_locally());
    }

    #[test]
    fn the_zero_address_is_recognised_in_every_spelling() {
        for zero in [
            "0x0000000000000000000000000000000000000000",
            "0X0000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000",
            "0x0",
        ] {
            assert!(is_zero_address(zero), "{zero} is the zero address");
        }
        for real in [
            "0x0000000000000000000000000000000000000001",
            "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            "",
        ] {
            assert!(!is_zero_address(real), "{real} is not the zero address");
        }
    }

    #[test]
    fn a_portal_less_deployment_refuses_portal_shielding_by_name() {
        let endpoints = CurvyChainEndpoints {
            aggregator: "0x01".to_owned(),
            portal_factory: None,
            vault: "0x02".to_owned(),
            shield_router: None,
            token_address: "0x03".to_owned(),
            chain_id: 100,
            network: "test".to_owned(),
        };
        let error = endpoints
            .require_portal_factory()
            .expect_err("a portal-less deployment cannot portal-shield");
        let message = error.to_string();
        // The message has to name the way out, not just the fact of failure: an operator seeing
        // this has picked the wrong mode for their deployment.
        assert!(message.contains("shielding: direct"), "{message}");
    }

    #[test]
    fn a_portal_deployment_hands_back_its_factory() -> anyhow::Result<()> {
        let endpoints = CurvyChainEndpoints {
            aggregator: "0x01".to_owned(),
            portal_factory: Some("0xfac".to_owned()),
            vault: "0x02".to_owned(),
            shield_router: None,
            token_address: "0x03".to_owned(),
            chain_id: 100,
            network: "test".to_owned(),
        };
        assert_eq!(endpoints.require_portal_factory()?, "0xfac");
        Ok(())
    }

    #[test]
    fn a_deployment_without_a_router_refuses_direct_shielding_by_name() {
        let endpoints = CurvyChainEndpoints {
            aggregator: "0x01".to_owned(),
            portal_factory: None,
            vault: "0x02".to_owned(),
            shield_router: None,
            token_address: "0x03".to_owned(),
            chain_id: 100,
            network: "test".to_owned(),
        };
        let message = endpoints
            .require_shield_router()
            .expect_err("no router, no direct shield")
            .to_string();
        assert!(message.contains("curvy_shield_router"), "{message}");
    }

    /// The two refusals that must happen before the Safe is asked to send anything: no router to
    /// send to, or a note that would name another token than the one being sent.
    #[tokio::test]
    async fn a_direct_shield_is_refused_before_the_safe_sends_anything() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for (router, vault_token, expected) in [
            (None, "03".repeat(20), "curvy_shield_router"),
            (
                Some(format!("0x{}", "05".repeat(20))),
                "04".repeat(20),
                "token id is wrong",
            ),
        ] {
            let state = RedbCurvyDepositState::in_memory()?;
            let server = relayer::http_tests::Server::new(move |path, body| {
                assert_eq!(path, "/graphql");
                assert!(body["query"].as_str().unwrap().contains("curvyVaultToken"));
                Some(vault_token_response(&vault_token))
            })
            .await;
            let submissions = Arc::new(AtomicUsize::new(0));
            let shielder: DirectShielder = {
                let submissions = submissions.clone();
                Arc::new(move |_, _, _| {
                    submissions.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Ok(confirmed_shield()) })
                })
            };
            let mut adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;
            adapter
                .client
                .get_mut()
                .expect("set by the test adapter")
                .1
                .shield_router = router;

            let error = adapter
                .fund(
                    HoprBalance::from(U256::from(7_u8)),
                    Address::from([9_u8; 20]),
                    ShieldResend::AfterGrace,
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(submissions.load(Ordering::SeqCst), 0, "the Safe sent nothing");
            assert!(
                adapter.store.load()?.direct_shield_in_flight.is_none(),
                "nothing was journalled"
            );
        }
        Ok(())
    }

    /// The bridge with no token id stated. It takes the id from the vault, matching on the Safe's
    /// token it already knows from discovery, and does not then check the answer it was given.
    #[tokio::test]
    async fn an_unstated_token_id_is_resolved_from_the_vault_once() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let queries = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let server = relayer::http_tests::Server::new({
            let queries = queries.clone();
            move |path, body| {
                assert_eq!(path, "/graphql");
                let query = body["query"].as_str().unwrap();
                if query.contains("curvyVaultTokenCount") {
                    queries.lock().push("count");
                    return Some((
                        200,
                        serde_json::json!({"data":{"curvyVaultTokenCount":{
                            "__typename":"CurvyVaultTokenCount","count":"2"
                        }}}),
                    ));
                }
                assert!(query.contains("curvyVaultToken"), "{query}");
                queries.lock().push("token");
                // The token the test adapter's Safe holds.
                Some(vault_token_response(&"03".repeat(20)))
            }
        })
        .await;
        let mut adapter = test_adapter_with_shielder(&state, server.url.clone(), None)?;
        adapter.config.token = VaultToken::from_blokli(adapter.blokli.clone());

        assert_eq!(adapter.token().await?, 2);
        let (_, endpoints) = adapter.client().await?;
        adapter.check_vault_token(endpoints).await?;
        assert_eq!(adapter.token().await?, 2);
        assert_eq!(
            *queries.lock(),
            ["count", "token"],
            "one lookup, and no second read to check its own answer"
        );
        Ok(())
    }

    /// A shield journalled by an earlier version landed through the aggregator directly, and the
    /// node now runs against a Blokli that predates the router. Recording it needs no router: the
    /// chain already holds the note, so nothing is sent and nothing is refused.
    #[tokio::test]
    async fn a_landed_shield_is_recorded_without_a_router() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let state = RedbCurvyDepositState::in_memory()?;
        let note = Adapter::owned_note(&fixture(7))?;
        let store = RedbCurvySdkStore::new(&state)?;
        let mut persisted = store.load()?;
        persisted.direct_shield_in_flight = Some(StoredDirectShield {
            note: StoredNote::from(&note),
            gross: "7".to_owned(),
            submission: ShieldSubmission::NotSubmitted,
            from_block: None,
        });
        store.save(&persisted)?;

        let server = relayer::http_tests::Server::new(move |path, body| {
            assert_eq!(path, "/graphql");
            let query = body["query"].as_str().unwrap();
            if let Some(response) = feeless_empty_index_response(query) {
                return Some(response);
            }
            assert!(
                query.contains("curvyNoteStatus"),
                "only the chain's notes are needed to record a landed shield, not {query}"
            );
            Some(note_status_response(true))
        })
        .await;
        let submissions = Arc::new(AtomicUsize::new(0));
        let shielder: DirectShielder = {
            let submissions = submissions.clone();
            Arc::new(move |_, _, _| {
                submissions.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(confirmed_shield()) })
            })
        };
        let mut adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;
        adapter
            .client
            .get_mut()
            .expect("set by the test adapter")
            .1
            .shield_router = None;

        adapter
            .fund(
                HoprBalance::from(U256::from(7_u8)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;
        let stored = store.load()?;
        assert_eq!(
            stored.funding,
            vec![StoredNote::from(&note)],
            "the landed shield is the funding note"
        );
        assert!(stored.direct_shield_in_flight.is_none(), "the journal is settled");
        assert_eq!(submissions.load(Ordering::SeqCst), 0, "the Safe sent nothing");
        Ok(())
    }

    /// A shield that is not journalled is a new one, and the requested amount sizes it.
    #[tokio::test]
    async fn a_fresh_direct_shield_sends_the_requested_amount() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let landed = Arc::new(AtomicBool::new(false));
        let sent_gross = Arc::new(AtomicU64::new(0));
        let server = relayer::http_tests::Server::new({
            let landed = landed.clone();
            move |path, body| {
                assert_eq!(path, "/graphql");
                let query = body["query"].as_str().unwrap();
                if query.contains("curvyVaultFees") {
                    return Some((
                        200,
                        serde_json::json!({ "data": {
                            "curvyVaultFees": { "__typename": "CurvyVaultFees", "depositFee": "0", "withdrawalFee": "0" },
                            "curvyAggregatorFees": {
                                "__typename": "CurvyAggregatorFees",
                                "protocolFeePerThousand": "0",
                                "commitmentFeeRoot": "0x01",
                                "feeNotePublicKey": ["1", "2"],
                            },
                            "curvyVaultTokenCount": { "__typename": "CurvyVaultTokenCount", "count": "0" },
                        }}),
                    ));
                }
                if query.contains("curvyVaultToken") {
                    return Some(vault_token_response(&"03".repeat(20)));
                }
                if let Some(response) = feeless_empty_index_response(query) {
                    return Some(response);
                }
                assert!(query.contains("curvyNoteStatus"), "{query}");
                Some(note_status_response(landed.load(Ordering::SeqCst)))
            }
        })
        .await;
        let shielder: DirectShielder = {
            let landed = landed.clone();
            let sent_gross = sent_gross.clone();
            Arc::new(move |_, _, gross| {
                sent_gross.store(gross as u64, Ordering::SeqCst);
                landed.store(true, Ordering::SeqCst);
                Box::pin(async { Ok(confirmed_shield()) })
            })
        };
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;

        adapter
            .fund(
                HoprBalance::from(U256::from(100_u8)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;

        assert_eq!(sent_gross.load(Ordering::SeqCst), 100);
        let stored = RedbCurvySdkStore::new(&state)?.load()?;
        assert_eq!(stored.funding.len(), 1);
        assert!(stored.direct_shield_in_flight.is_none(), "the journal is settled");
        Ok(())
    }

    /// An aggregator that answers note-status reads from `landed` and counts them.
    async fn note_status_server(
        landed: &Arc<std::sync::atomic::AtomicBool>,
        reads: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> relayer::http_tests::Server {
        use std::sync::atomic::Ordering;
        let (landed, reads) = (landed.clone(), reads.clone());
        relayer::http_tests::Server::new(move |path, body| {
            assert_eq!(path, "/graphql");
            let query = body["query"].as_str().unwrap();
            if let Some(response) = feeless_empty_index_response(query) {
                return Some(response);
            }
            if query.contains("curvyVaultToken") {
                return Some(vault_token_response(&"03".repeat(20)));
            }
            assert!(query.contains("curvyNoteStatus"), "{query}");
            reads.fetch_add(1, Ordering::SeqCst);
            Some(note_status_response(landed.load(Ordering::SeqCst)))
        })
        .await
    }

    /// What a scripted shielder does with one submission.
    #[derive(Clone, Copy)]
    enum Outcome {
        /// Refused before anything was broadcast.
        Refuse,
        /// Mined and failed.
        Revert,
        /// No answer: the note does not land, as far as anyone can tell.
        Unconfirmed,
        /// No answer, after a wait of real time over a second: the call and the outcome differ.
        SlowUnconfirmed,
        /// Confirmed, and the note lands.
        Confirm,
    }

    /// A shielder that counts its submissions and answers each from `script`, then confirms.
    fn scripted_shielder(
        landed: &Arc<std::sync::atomic::AtomicBool>,
        submissions: &Arc<std::sync::atomic::AtomicUsize>,
        script: Vec<Outcome>,
    ) -> DirectShielder {
        use std::sync::atomic::Ordering;
        let (landed, submissions) = (landed.clone(), submissions.clone());
        Arc::new(move |_, _, _| {
            let attempt = submissions.fetch_add(1, Ordering::SeqCst);
            match script.get(attempt).copied().unwrap_or(Outcome::Confirm) {
                Outcome::Refuse => {
                    Box::pin(async { Err(ShieldFailure::NotSubmitted("the Safe holds too little".to_owned())) })
                }
                Outcome::Revert => Box::pin(async {
                    Err(ShieldFailure::Reverted {
                        reason: "reverted".to_owned(),
                    })
                }),
                Outcome::Unconfirmed => {
                    Box::pin(async { Err(ShieldFailure::Unconfirmed("tracking timed out".to_owned())) })
                }
                Outcome::SlowUnconfirmed => Box::pin(async {
                    std::thread::sleep(std::time::Duration::from_millis(1100));
                    Err(ShieldFailure::Unconfirmed("tracking timed out".to_owned()))
                }),
                Outcome::Confirm => {
                    landed.store(true, Ordering::SeqCst);
                    Box::pin(async { Ok(confirmed_shield()) })
                }
            }
        })
    }

    fn journal_direct_shield(
        state: &RedbCurvyDepositState,
        gross: &str,
        submission: Option<ShieldSubmission>,
    ) -> anyhow::Result<(OwnedNote, RedbCurvySdkStore)> {
        let note = Adapter::owned_note(&fixture(7))?;
        let store = RedbCurvySdkStore::new(state)?;
        let mut persisted = store.load()?;
        let mut journal = serde_json::json!({ "note": StoredNote::from(&note), "gross": gross });
        if let Some(submission) = submission {
            journal["submission"] = serde_json::to_value(submission)?;
        }
        // Through JSON, so that a journal without the field is exactly what a legacy one is.
        persisted.direct_shield_in_flight = Some(serde_json::from_value(journal)?);
        store.save(&persisted)?;
        Ok((note, store))
    }

    /// The harness the shield tests share: a journalled shield, an aggregator, a scripted shielder.
    struct ShieldRig {
        state: RedbCurvyDepositState,
        note: OwnedNote,
        store: RedbCurvySdkStore,
        landed: Arc<std::sync::atomic::AtomicBool>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
        submissions: Arc<std::sync::atomic::AtomicUsize>,
        adapter: Adapter,
        _server: relayer::http_tests::Server,
    }

    async fn shield_rig(
        gross: &str,
        submission: Option<ShieldSubmission>,
        note_is_there: bool,
        script: Vec<Outcome>,
    ) -> anyhow::Result<ShieldRig> {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        let state = RedbCurvyDepositState::in_memory()?;
        let (note, store) = journal_direct_shield(&state, gross, submission)?;
        let (landed, reads, submissions) = (
            Arc::new(AtomicBool::new(note_is_there)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let server = note_status_server(&landed, &reads).await;
        let shielder = scripted_shielder(&landed, &submissions, script);
        let adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;
        Ok(ShieldRig {
            state,
            note,
            store,
            landed,
            reads,
            submissions,
            adapter,
            _server: server,
        })
    }

    impl ShieldRig {
        async fn fund(&self) -> Result<(), RsSdkCurvyAdapterError> {
            self.fund_with(ShieldResend::AfterGrace).await
        }

        async fn fund_with(&self, resend: ShieldResend) -> Result<(), RsSdkCurvyAdapterError> {
            self.adapter
                .fund(HoprBalance::from(U256::from(7_u8)), Address::from([9_u8; 20]), resend)
                .await
        }

        fn sent(&self) -> usize {
            self.submissions.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn journal(&self) -> anyhow::Result<Option<ShieldSubmission>> {
            Ok(self
                .store
                .load()?
                .direct_shield_in_flight
                .map(|stored| stored.submission))
        }
    }

    /// A refusal before anything was broadcast moves nothing and wedges nothing: the next funding
    /// sends.
    #[tokio::test]
    async fn a_refused_direct_shield_is_sent_again() -> anyhow::Result<()> {
        let rig = shield_rig("7", Some(ShieldSubmission::NotSubmitted), false, vec![Outcome::Refuse]).await?;

        let error = rig.fund().await.unwrap_err();
        assert!(matches!(error, RsSdkCurvyAdapterError::Funding(_)), "{error}");
        assert_eq!(rig.journal()?, Some(ShieldSubmission::NotSubmitted));

        rig.fund().await?;
        assert_eq!(rig.sent(), 2);
        assert_eq!(rig.store.load()?.funding, vec![StoredNote::from(&rig.note)]);
        Ok(())
    }

    /// A transaction the chain rejected did not move the float either.
    #[tokio::test]
    async fn a_reverted_direct_shield_is_sent_again() -> anyhow::Result<()> {
        let rig = shield_rig("7", Some(ShieldSubmission::NotSubmitted), false, vec![Outcome::Revert]).await?;

        let error = rig.fund().await.unwrap_err();
        assert!(matches!(error, RsSdkCurvyAdapterError::Funding(_)), "{error}");
        assert_eq!(rig.journal()?, Some(ShieldSubmission::NotSubmitted));

        rig.fund().await?;
        assert_eq!(rig.sent(), 2);
        Ok(())
    }

    /// A transaction with no answer may still land: it is waited for through its grace, looked for
    /// on every funding, and only sent again after it.
    #[tokio::test]
    async fn an_unconfirmed_direct_shield_settles_before_it_is_sent_again() -> anyhow::Result<()> {
        let rig = shield_rig(
            "7",
            Some(ShieldSubmission::NotSubmitted),
            false,
            vec![Outcome::Unconfirmed, Outcome::Confirm],
        )
        .await?;

        let error = rig.fund().await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldSettling { gross: 7, .. }),
            "{error}"
        );
        assert!(error.to_string().contains(&note_id(&rig.note)), "{error}");
        assert!(matches!(
            rig.journal()?,
            Some(ShieldSubmission::Unknown { since: Some(_) })
        ));

        // Within the grace: looked for, not sent.
        let error = rig.fund().await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldSettling { .. }),
            "{error}"
        );
        assert_eq!(rig.sent(), 1, "nothing is sent within the grace");

        // Past it, from the journal's own `since`.
        let mut persisted = rig.store.load()?;
        persisted.direct_shield_in_flight.as_mut().unwrap().submission = ShieldSubmission::Unknown {
            since: Some(unix_now().unwrap() - 3600),
        };
        rig.store.save(&persisted)?;
        // The adapter reads its own copy of the state: a restarted one picks the journal up.
        let restarted = {
            let server = note_status_server(&rig.landed, &rig.reads).await;
            let shielder = scripted_shielder(&rig.landed, &rig.submissions, vec![Outcome::Confirm; 3]);
            (
                test_adapter_with_shielder(&rig.state, server.url.clone(), Some(shielder))?,
                server,
            )
        };
        restarted
            .0
            .fund(
                HoprBalance::from(U256::from(7_u8)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;
        assert_eq!(rig.sent(), 2, "sent again once the grace was over");
        assert!(
            rig.store.load()?.direct_shield_in_flight.is_none(),
            "the journal is settled"
        );
        Ok(())
    }

    /// The grace runs from when the outcome arrived, not from when the call was made: the
    /// sequencer's queue and the connector's tracking window come in between.
    #[tokio::test]
    async fn an_unconfirmed_direct_shield_is_dated_from_its_outcome() -> anyhow::Result<()> {
        let rig = shield_rig(
            "7",
            Some(ShieldSubmission::NotSubmitted),
            false,
            vec![Outcome::SlowUnconfirmed],
        )
        .await?;
        let before = unix_now().unwrap();

        let error = rig.fund().await.unwrap_err();

        let Some(ShieldSubmission::Unknown { since: Some(since) }) = rig.journal()? else {
            panic!("journalled as unknown: {error}");
        };
        assert!(
            since > before,
            "dated from the outcome ({since}), not the call ({before})"
        );
        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldSettling { since: Some(reported), .. } if reported == since),
            "{error}"
        );
        Ok(())
    }

    /// A transaction confirmed on chain is not sent again while the aggregator may be indexing its
    /// note: it is read once per funding, and the shield settles when the aggregator catches up.
    /// Past the grace the note's absence is taken for a failed inner call of the Safe, and it is
    /// sent again.
    #[tokio::test]
    async fn a_confirmed_direct_shield_with_no_note_is_not_resent_within_its_grace() -> anyhow::Result<()> {
        let tx = confirmed_shield().tx;
        let at = Some(unix_now().unwrap());
        let submitted = ShieldSubmission::Submitted { tx: tx.clone(), at };
        let rig = shield_rig("7", Some(submitted.clone()), false, vec![]).await?;

        let error = rig.fund().await.unwrap_err();

        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { gross: 7, .. }),
            "{error}"
        );
        let grace = rig.adapter.config.direct_shield_settle_grace.as_secs();
        assert!(
            matches!(
                error,
                RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { resend_after, .. }
                    if resend_after == at.map(|at| at + grace)
            ),
            "the error says when the grace ends: {error}"
        );
        assert!(error.to_string().contains(&tx), "{error}");
        assert_eq!(rig.sent(), 0, "nothing is sent within the grace");
        assert_eq!(
            rig.reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one read per funding"
        );
        assert_eq!(rig.journal()?, Some(submitted));

        rig.landed.store(true, std::sync::atomic::Ordering::SeqCst);
        rig.fund().await?;
        assert_eq!(rig.sent(), 0);
        assert_eq!(rig.store.load()?.funding, vec![StoredNote::from(&rig.note)]);
        Ok(())
    }

    /// Past the grace — or with no time recorded — a confirmed shield whose note never appeared is
    /// treated as a failed inner call, and sent again.
    #[tokio::test]
    async fn a_confirmed_direct_shield_with_no_note_is_resent_after_its_grace() -> anyhow::Result<()> {
        for at in [Some(unix_now().unwrap() - 3600), None] {
            let rig = shield_rig(
                "7",
                Some(ShieldSubmission::Submitted {
                    tx: confirmed_shield().tx,
                    at,
                }),
                false,
                vec![],
            )
            .await?;

            rig.fund().await?;

            assert_eq!(rig.sent(), 1, "sent again, {at:?}");
            assert_eq!(rig.store.load()?.funding, vec![StoredNote::from(&rig.note)]);
        }
        Ok(())
    }

    /// A transaction confirmed on chain whose note is there is simply recorded.
    #[tokio::test]
    async fn a_confirmed_direct_shield_is_recorded_without_sending() -> anyhow::Result<()> {
        let rig = shield_rig(
            "7",
            Some(ShieldSubmission::Submitted {
                tx: confirmed_shield().tx,
                at: None,
            }),
            true,
            vec![],
        )
        .await?;

        rig.fund().await?;

        assert_eq!(rig.sent(), 0);
        assert_eq!(rig.store.load()?.funding, vec![StoredNote::from(&rig.note)]);
        Ok(())
    }

    /// A shield whose booking does not reach the disk is still in flight, in memory as on disk: the
    /// retry resumes it, finds its note and books it, rather than reading a journal with nothing in
    /// flight and shielding a second time for the one failure.
    #[tokio::test]
    async fn a_shield_whose_booking_is_not_saved_stays_in_flight() -> anyhow::Result<()> {
        let rig = shield_rig("7", Some(ShieldSubmission::NotSubmitted), true, vec![]).await?;
        rig.adapter
            .store
            .failing_saves
            .store(1, std::sync::atomic::Ordering::SeqCst);

        let error = rig.fund().await.unwrap_err();
        assert!(error.to_string().contains("the test failed this save"), "{error}");
        {
            let live = rig.adapter.state.lock();
            assert!(
                live.direct_shield_in_flight.is_some(),
                "still in flight in memory, not booked"
            );
            assert!(live.funding.is_empty(), "nothing booked in memory");
        }
        assert!(rig.journal()?.is_some(), "still in flight on disk");

        rig.fund().await?;
        assert_eq!(rig.sent(), 0, "the note was there: nothing was sent, either time");
        assert_eq!(
            rig.store.load()?.funding,
            vec![StoredNote::from(&rig.note)],
            "the one shield, booked once"
        );
        assert!(rig.journal()?.is_none(), "settled");
        Ok(())
    }

    /// A journal from before the submission was recorded reads as unknown, with no time: the chain
    /// is looked at first, and the Safe sends only if the note is not there.
    #[tokio::test]
    async fn a_legacy_direct_shield_journal_is_looked_for_before_it_is_sent() -> anyhow::Result<()> {
        for note_is_there in [true, false] {
            let rig = shield_rig("7", None, note_is_there, vec![]).await?;
            assert_eq!(
                rig.journal()?,
                Some(ShieldSubmission::Unknown { since: None }),
                "a missing field is unknown"
            );

            rig.fund().await?;

            assert_eq!(
                rig.sent(),
                usize::from(!note_is_there),
                "sent only when the note was not there"
            );
            assert_eq!(rig.store.load()?.funding, vec![StoredNote::from(&rig.note)]);
        }
        Ok(())
    }

    /// A retry within one funding only looks for a direct shield, however far past its grace it
    /// is: it never sends again, and leaves the journal as it was for the next funding, whose first
    /// attempt decides.
    #[tokio::test]
    async fn an_observe_only_attempt_never_sends_a_direct_shield_again() -> anyhow::Result<()> {
        let past = Some(unix_now().unwrap() - 3600);
        for submission in [
            ShieldSubmission::Unknown { since: past },
            ShieldSubmission::Unknown { since: None },
            ShieldSubmission::Submitted {
                tx: confirmed_shield().tx,
                at: past,
            },
        ] {
            let rig = shield_rig("7", Some(submission.clone()), false, vec![Outcome::Confirm]).await?;

            let error = rig.fund_with(ShieldResend::ObserveOnly).await.unwrap_err();
            assert!(
                matches!(
                    error,
                    RsSdkCurvyAdapterError::ShieldSettling { gross: 7, .. }
                        | RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { gross: 7, .. }
                ),
                "{submission:?}: {error}"
            );
            assert_eq!(rig.sent(), 0, "a retry does not send again: {submission:?}");
            assert_eq!(rig.journal()?, Some(submission.clone()), "left for the next funding");

            rig.fund().await?;
            assert_eq!(rig.sent(), 1, "the next funding sends: {submission:?}");
        }
        Ok(())
    }

    /// As for a direct shield, the portal shield's journal is authoritative: a different amount
    /// or recovery address resumes it rather than refusing it.
    #[tokio::test]
    async fn a_journalled_portal_shield_is_resumed_with_its_own_amount() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let note = Adapter::owned_note(&fixture(7))?;
        let store = RedbCurvySdkStore::new(&state)?;
        let mut persisted = store.load()?;
        persisted.shield_in_flight = Some(StoredShield {
            note: StoredNote::from(&note),
            gross: "7".to_owned(),
            recovery: format!("0x{}", "aa".repeat(20)),
            portal_address: format!("0x{}", "bb".repeat(20)),
            stage: StoredShieldStage::Funded,
            submission: ShieldSubmission::NotSubmitted,
            from_block: None,
            deployed: None,
        });
        store.save(&persisted)?;
        let server = relayer::http_tests::Server::new(|path, body| {
            assert_eq!(path, "/graphql");
            let query = body["query"].as_str().unwrap();
            if let Some(response) = feeless_empty_index_response(query) {
                return Some(response);
            }
            assert!(query.contains("curvyNoteStatus"), "{query}");
            Some(note_status_response(true))
        })
        .await;
        let mut adapter = test_adapter(&state, server.url.clone())?;
        adapter.config.shielding = CurvyShielding::Portal;

        adapter
            .fund(
                HoprBalance::from(U256::from(8_u8)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;

        let stored = store.load()?;
        assert_eq!(
            stored.funding,
            vec![StoredNote::from(&note)],
            "the journalled shield landed"
        );
        assert!(stored.shield_in_flight.is_none(), "the journal is settled");
        Ok(())
    }

    /// What the portal tests share: a journalled portal shield at `stage`, and an aggregator that
    /// knows no note and reports `portal_balance` for the portal.
    struct PortalRig {
        _state: RedbCurvyDepositState,
        store: RedbCurvySdkStore,
        portal_balance: Arc<std::sync::atomic::AtomicU64>,
        adapter: Adapter,
        _server: relayer::http_tests::Server,
    }

    async fn portal_rig(
        stage: StoredShieldStage,
        submission: ShieldSubmission,
        funder: PortalFunder,
    ) -> anyhow::Result<PortalRig> {
        use std::sync::atomic::{AtomicU64, Ordering};
        let state = RedbCurvyDepositState::in_memory()?;
        let note = Adapter::owned_note(&fixture(7))?;
        let store = RedbCurvySdkStore::new(&state)?;
        let mut persisted = store.load()?;
        persisted.shield_in_flight = Some(StoredShield {
            note: StoredNote::from(&note),
            gross: "7".to_owned(),
            recovery: format!("0x{}", "aa".repeat(20)),
            portal_address: format!("0x{}", "bb".repeat(20)),
            stage,
            submission,
            from_block: None,
            deployed: None,
        });
        store.save(&persisted)?;
        let portal_balance = Arc::new(AtomicU64::new(0));
        let balance = portal_balance.clone();
        let server = relayer::http_tests::Server::new(move |path, body| {
            assert_eq!(path, "/graphql");
            let query = body["query"].as_str().unwrap();
            if query.contains("hoprBalance") {
                return Some((
                    200,
                    serde_json::json!({"data":{
                        "hoprBalance":{
                            "__typename":"HoprBalance",
                            "address":format!("0x{}", "bb".repeat(20)),
                            "balance":format!("0.{:018} wxHOPR", balance.load(Ordering::SeqCst)),
                        },
                        "chainInfo":{
                            "__typename":"ChainInfo",
                            "contractAddresses":serde_json::json!({"token": format!("0x{}", "03".repeat(20))}).to_string(),
                        },
                    }}),
                ));
            }
            if let Some(response) = feeless_empty_index_response(query) {
                return Some(response);
            }
            assert!(query.contains("curvyNoteStatus"), "{query}");
            Some(note_status_response(false))
        })
        .await;
        let mut adapter = test_adapter(&state, server.url.clone())?;
        adapter.config.shielding = CurvyShielding::Portal;
        adapter.funder = funder;
        Ok(PortalRig {
            _state: state,
            store,
            portal_balance,
            adapter,
            _server: server,
        })
    }

    impl PortalRig {
        async fn fund(&self) -> Result<(), RsSdkCurvyAdapterError> {
            self.fund_with(ShieldResend::AfterGrace).await
        }

        async fn fund_with(&self, resend: ShieldResend) -> Result<(), RsSdkCurvyAdapterError> {
            self.adapter
                .fund(HoprBalance::from(U256::from(7_u8)), Address::from([9_u8; 20]), resend)
                .await
        }

        fn stage(&self) -> anyhow::Result<Option<StoredShieldStage>> {
            Ok(self.store.load()?.shield_in_flight.map(|stored| stored.stage))
        }
    }

    /// The Safe's transfer to the portal is journalled by the task that makes it, not by the
    /// caller that awaits it: a caller dropped between the transfer and the write would otherwise
    /// leave the journal not knowing it happened, and a retry would fund the portal twice. The
    /// retry reads the portal, finds it funded, and moves on without the Safe.
    #[tokio::test]
    async fn a_portal_funding_is_journalled_even_if_the_caller_is_dropped() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let funder: PortalFunder = {
            let (calls, gate) = (calls.clone(), gate.clone());
            Arc::new(move |_, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                let gate = gate.clone();
                Box::pin(async move {
                    gate.notified().await;
                    Ok(confirmed_shield())
                })
            })
        };
        let rig = portal_rig(StoredShieldStage::Prepared, ShieldSubmission::NotSubmitted, funder).await?;

        // The caller gives up while the transfer is in flight.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), rig.fund())
                .await
                .is_err()
        );
        assert_eq!(rig.stage()?, Some(StoredShieldStage::Prepared), "still in flight");
        rig.portal_balance.store(7, Ordering::SeqCst);
        gate.notify_one();
        for _ in 0..100 {
            if matches!(submission_of(&rig)?, Some(ShieldSubmission::Submitted { .. })) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            matches!(submission_of(&rig)?, Some(ShieldSubmission::Submitted { .. })),
            "the task journalled the confirmation"
        );

        // Whatever the retry goes on to do, it does not fund the portal again.
        let _ = rig.fund().await;
        assert_eq!(
            rig.stage()?,
            Some(StoredShieldStage::Funded),
            "the balance read says funded"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the portal is funded once");
        Ok(())
    }

    /// A portal funder that counts its transfers and answers each from `script`, then confirms. A
    /// confirmed transfer leaves `gross` in the portal when `lands` says so.
    fn scripted_funder(
        portal_balance: &Arc<std::sync::atomic::AtomicU64>,
        calls: &Arc<std::sync::atomic::AtomicUsize>,
        lands: bool,
        script: Vec<Outcome>,
    ) -> PortalFunder {
        use std::sync::atomic::Ordering;
        let (balance, calls) = (portal_balance.clone(), calls.clone());
        Arc::new(move |_, _| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            match script.get(attempt).copied().unwrap_or(Outcome::Confirm) {
                Outcome::Refuse => {
                    Box::pin(async { Err(ShieldFailure::NotSubmitted("the Safe holds too little".to_owned())) })
                }
                Outcome::Revert => Box::pin(async {
                    Err(ShieldFailure::Reverted {
                        reason: "reverted".to_owned(),
                    })
                }),
                Outcome::Unconfirmed | Outcome::SlowUnconfirmed => {
                    Box::pin(async { Err(ShieldFailure::Unconfirmed("tracking timed out".to_owned())) })
                }
                Outcome::Confirm => {
                    if lands {
                        balance.store(7, Ordering::SeqCst);
                    }
                    Box::pin(async { Ok(confirmed_shield()) })
                }
            }
        })
    }

    /// A portal rig around a scripted funder; `lands` is whether its confirmed transfers show in
    /// the portal's balance.
    async fn scripted_portal_rig(
        submission: ShieldSubmission,
        lands: bool,
        script: Vec<Outcome>,
    ) -> anyhow::Result<(PortalRig, Arc<std::sync::atomic::AtomicUsize>)> {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let placeholder: PortalFunder = Arc::new(|_, _| Box::pin(async { panic!("unexpected funding call") }));
        let mut rig = portal_rig(StoredShieldStage::Prepared, submission, placeholder).await?;
        // Built after the rig, for the balance its aggregator reports.
        rig.adapter.funder = scripted_funder(&rig.portal_balance, &calls, lands, script);
        Ok((rig, calls))
    }

    fn submission_of(rig: &PortalRig) -> anyhow::Result<Option<ShieldSubmission>> {
        Ok(rig.store.load()?.shield_in_flight.map(|stored| stored.submission))
    }

    /// A refusal before anything was broadcast moves nothing and wedges nothing: the next funding
    /// sends, as for a direct shield.
    #[tokio::test]
    async fn a_refused_portal_funding_is_sent_again() -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        let (rig, calls) = scripted_portal_rig(ShieldSubmission::NotSubmitted, true, vec![Outcome::Refuse]).await?;

        let error = rig.fund().await.unwrap_err();

        assert!(matches!(error, RsSdkCurvyAdapterError::Funding(_)), "{error}");
        assert_eq!(submission_of(&rig)?, Some(ShieldSubmission::NotSubmitted));
        assert_eq!(rig.stage()?, Some(StoredShieldStage::Prepared));
        let _ = rig.fund().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "sent again");
        Ok(())
    }

    /// A transaction the chain rejected moved nothing either.
    #[tokio::test]
    async fn a_reverted_portal_funding_is_sent_again() -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        let (rig, calls) = scripted_portal_rig(ShieldSubmission::NotSubmitted, true, vec![Outcome::Revert]).await?;

        let error = rig.fund().await.unwrap_err();

        assert!(matches!(error, RsSdkCurvyAdapterError::Funding(_)), "{error}");
        assert_eq!(submission_of(&rig)?, Some(ShieldSubmission::NotSubmitted));
        let _ = rig.fund().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "sent again");
        Ok(())
    }

    /// A transfer with no answer may still land: it is waited for within the grace, and sent
    /// again once the grace is over.
    #[tokio::test]
    async fn an_unconfirmed_portal_funding_settles_within_the_grace_and_is_reported_unresolved_after_it()
    -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        let (rig, calls) =
            scripted_portal_rig(ShieldSubmission::NotSubmitted, true, vec![Outcome::Unconfirmed]).await?;

        let error = rig.fund().await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldSettling { .. }),
            "{error}"
        );
        assert!(matches!(
            submission_of(&rig)?,
            Some(ShieldSubmission::Unknown { since: Some(_) })
        ));

        let error = rig.fund().await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldSettling { .. }),
            "{error}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "not sent again within the grace");

        // The grace is over.
        journal_submission(
            &rig.adapter.state,
            &rig.store,
            ShieldJournal::Portal,
            ShieldSubmission::Unknown {
                since: Some(unix_now().unwrap() - 3600),
            },
        )?;
        let error = rig.fund().await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::PortalFundingUnresolved { tx: None, .. }),
            "{error}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "not sent again: the first copy may still land"
        );
        Ok(())
    }

    /// A pre-upgrade journal has no record of a submission: the portal is looked at before the
    /// Safe sends, and not sent to when it already holds the funds.
    #[tokio::test]
    async fn a_legacy_portal_journal_is_looked_at_before_it_is_sent() -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        for funded in [true, false] {
            let (rig, calls) = scripted_portal_rig(ShieldSubmission::Unknown { since: None }, true, vec![]).await?;
            rig.portal_balance.store(if funded { 7 } else { 0 }, Ordering::SeqCst);
            let _ = rig.fund().await;
            assert_eq!(calls.load(Ordering::SeqCst), usize::from(!funded));
            assert_eq!(rig.stage()?, Some(StoredShieldStage::Funded));
        }
        Ok(())
    }

    /// As for a direct shield, a retry within one funding never funds the portal again: a journal
    /// with no time for its transfer is sent again by the next funding only.
    #[tokio::test]
    async fn an_observe_only_attempt_never_funds_the_portal_again() -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        let (rig, calls) = scripted_portal_rig(ShieldSubmission::Unknown { since: None }, true, vec![]).await?;

        let error = rig.fund_with(ShieldResend::ObserveOnly).await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldSettling { gross: 7, .. }),
            "{error}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "a retry does not send again");
        assert_eq!(submission_of(&rig)?, Some(ShieldSubmission::Unknown { since: None }));

        let _ = rig.fund().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the next funding sends");
        Ok(())
    }

    /// A confirmed transfer whose balance reads zero may be the read being behind: it is waited
    /// for, never sent again within the grace, and funded once the read shows the balance. The
    /// stage stays `Prepared` meanwhile, because only a balance read says the portal is funded.
    #[tokio::test]
    async fn a_confirmed_portal_funding_that_reads_empty_is_waited_for() -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        let (rig, calls) = scripted_portal_rig(ShieldSubmission::NotSubmitted, false, vec![]).await?;
        for _ in 0..2 {
            let error = rig.fund().await.unwrap_err();
            assert!(
                matches!(error, RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { .. }),
                "{error}"
            );
            assert_eq!(
                rig.stage()?,
                Some(StoredShieldStage::Prepared),
                "not funded on a confirmation"
            );
            assert!(matches!(submission_of(&rig)?, Some(ShieldSubmission::Submitted { .. })));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "not sent again within the grace");

        rig.portal_balance.store(7, Ordering::SeqCst);
        let _ = rig.fund().await;

        assert_eq!(
            rig.stage()?,
            Some(StoredShieldStage::Funded),
            "funded once the read shows it"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "sent once, in all");
        Ok(())
    }

    /// Confirmed, yet not showing within the grace, may be a failed inner call of the Safe or a
    /// read that is still behind. The portal is not funded again either way: a first copy that
    /// lands after all would leave twice `gross` in it, and nothing can shield that. The operator
    /// is asked instead.
    #[tokio::test]
    async fn a_confirmed_portal_funding_that_never_shows_is_reported_unresolved_not_sent_again() -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        let (rig, calls) = scripted_portal_rig(ShieldSubmission::NotSubmitted, false, vec![]).await?;
        let error = rig.fund().await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { .. }),
            "{error}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // The grace is over.
        journal_submission(
            &rig.adapter.state,
            &rig.store,
            ShieldJournal::Portal,
            ShieldSubmission::Submitted {
                tx: "0xabc".to_owned(),
                at: Some(unix_now().unwrap() - 3600),
            },
        )?;
        for _ in 0..2 {
            let error = rig.fund().await.unwrap_err();
            assert!(
                matches!(&error, RsSdkCurvyAdapterError::PortalFundingUnresolved { tx: Some(tx), .. } if tx == "0xabc"),
                "{error}"
            );
            assert!(error.to_string().contains("recovery address"), "{error}");
        }

        assert_eq!(calls.load(Ordering::SeqCst), 1, "not sent again");
        assert!(
            matches!(submission_of(&rig)?, Some(ShieldSubmission::Submitted { .. })),
            "the journal is kept as it was"
        );
        Ok(())
    }

    /// A shield lookup's reads besides note statuses, for fakes that answer only those: no fees,
    /// and an index at block 0 that holds nothing. Ask it before matching `curvyVaultToken`, which
    /// the fee query's `curvyVaultTokenCount` also contains.
    fn feeless_empty_index_response(query: &str) -> Option<(u16, serde_json::Value)> {
        if query.contains("curvyVaultFees") {
            Some(shield_fees_response(0))
        } else if query.contains("chainInfo") {
            Some(chain_info_response(0))
        } else if query.contains("curvyPendingNotes") {
            Some((
                200,
                serde_json::json!({"data":{"curvyPendingNotes":{"__typename":"CurvyPendingNotes","notes":[]}}}),
            ))
        } else {
            None
        }
    }

    /// The vault's fees with `tokens` tokens registered and no deposit fee.
    fn shield_fees_response(tokens: u64) -> (u16, serde_json::Value) {
        (
            200,
            serde_json::json!({ "data": {
                "curvyVaultFees": { "__typename": "CurvyVaultFees", "depositFee": "0", "withdrawalFee": "0" },
                "curvyAggregatorFees": {
                    "__typename": "CurvyAggregatorFees",
                    "protocolFeePerThousand": "0",
                    "commitmentFeeRoot": "0x01",
                    "feeNotePublicKey": ["1", "2"],
                },
                "curvyVaultTokenCount": { "__typename": "CurvyVaultTokenCount", "count": tokens.to_string() },
            }}),
        )
    }

    fn chain_info_response(head: u64) -> (u16, serde_json::Value) {
        (
            200,
            serde_json::json!({"data":{"chainInfo":{
                "__typename":"ChainInfo","blockNumber":head,"chainId":100,"network":"gnosis","finality":2
            }}}),
        )
    }

    /// Blokli as a shield's lookup reads it: one registered token whose commitment fee can change,
    /// an index head with the pending notes it holds, and the note ids the aggregator knows.
    struct ShieldChain {
        token: String,
        commitment_fee: parking_lot::Mutex<u128>,
        head: parking_lot::Mutex<u64>,
        known: parking_lot::Mutex<Vec<String>>,
        pending: parking_lot::Mutex<Vec<serde_json::Value>>,
        searched_from: parking_lot::Mutex<Vec<String>>,
        /// Transactions the operator submitted, each confirmed.
        submitted: std::sync::atomic::AtomicUsize,
    }

    impl ShieldChain {
        fn new(token: u64, commitment_fee: u128, head: u64) -> Arc<Self> {
            Arc::new(Self {
                token: token.to_string(),
                commitment_fee: parking_lot::Mutex::new(commitment_fee),
                head: parking_lot::Mutex::new(head),
                known: Default::default(),
                pending: Default::default(),
                searched_from: Default::default(),
                submitted: Default::default(),
            })
        }

        /// The aggregator holds `note`, committed.
        fn know(&self, note: &OwnedNote) {
            self.known.lock().push(note_id(note));
        }

        /// The index holds `note`'s `PendingNotes` item, from `block`.
        fn index(&self, note: &OwnedNote, block: u64) {
            self.pending.lock().push(serde_json::json!({
                "noteId": note_id(note),
                "ephemeralKey": [fr_to_dec(&note.ephemeral_key.0), fr_to_dec(&note.ephemeral_key.1)],
                "viewTag": note.view_tag,
                "tokenId": fr_to_dec(&note.token),
                "amount": fr_to_dec(&note.amount),
                "isPlaintext": true,
                "position": {
                    "block": block, "transactionIndex": 0, "logIndex": 0, "eventItemIndex": 0,
                    "transactionHash": format!("0x{block:064x}"),
                },
            }));
        }

        async fn serve(self: &Arc<Self>) -> relayer::http_tests::Server {
            let chain = Arc::clone(self);
            relayer::http_tests::Server::new(move |path, body| chain.respond(path, &body)).await
        }

        fn respond(&self, path: &str, body: &serde_json::Value) -> Option<(u16, serde_json::Value)> {
            assert_eq!(path, "/graphql");
            let query = body["query"].as_str().unwrap();
            let variables = &body["variables"];
            if query.contains("curvyVaultFees") {
                return Some(shield_fees_response(1));
            }
            if query.contains("curvyVaultToken") {
                return Some((
                    200,
                    serde_json::json!({"data":{"curvyVaultToken":{
                        "__typename":"CurvyVaultToken",
                        "tokenAddress": format!("0x{}", "03".repeat(20)),
                        "gasFees":{
                            "tokenId": self.token,
                            "portalDeployment": "0",
                            "pendingNoteCommitment": self.commitment_fee.lock().to_string(),
                            "withdrawal": "0",
                        }
                    }}}),
                ));
            }
            if query.contains("transactionCount") {
                return Some((
                    200,
                    serde_json::json!({"data":{"transactionCount":{"__typename":"TransactionCount","count":0}}}),
                ));
            }
            if query.contains("gasPrice") {
                return Some((
                    200,
                    serde_json::json!({"data":{"chainInfo":{"__typename":"ChainInfo","chainId":100,"gasPrice":"1"}}}),
                ));
            }
            if query.contains("sendTransactionSync") {
                self.submitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let raw = variables["raw"].as_str().unwrap();
                let raw = const_hex::decode(raw.trim_start_matches("0x")).unwrap();
                let hash = hopr_api::types::crypto::types::Hash::create(&[raw.as_slice()]);
                return Some((
                    200,
                    serde_json::json!({"data":{"sendTransactionSync":{
                        "__typename":"Transaction","id":"1","status":"CONFIRMED",
                        "transactionHash":format!("0x{}", const_hex::encode(hash.as_ref())),
                        "submittedAt":"2026-11-16T00:00:00Z"
                    }}}),
                ));
            }
            if query.contains("chainInfo") {
                return Some(chain_info_response(*self.head.lock()));
            }
            if query.contains("curvyPendingNotes") {
                let from = variables["fromBlock"].as_str().unwrap().to_owned();
                let start: u64 = from.parse().unwrap();
                self.searched_from.lock().push(from);
                let notes = self
                    .pending
                    .lock()
                    .iter()
                    .filter(|row| row["position"]["block"].as_u64().unwrap() >= start)
                    .cloned()
                    .collect::<Vec<_>>();
                return Some((
                    200,
                    serde_json::json!({"data":{"curvyPendingNotes":{"__typename":"CurvyPendingNotes","notes":notes}}}),
                ));
            }
            if query.contains("curvyNoteStatus") {
                let id = variables["noteId"].as_str().unwrap().to_ascii_lowercase();
                return Some(note_status_response(self.known.lock().contains(&id)));
            }
            panic!("unexpected query {query}")
        }
    }

    /// Journals a direct shield of `note` through JSON with `fields` added, so that a field left
    /// out reads as it does in a journal written without it.
    fn journal_direct_shield_with(
        state: &RedbCurvyDepositState,
        note: &OwnedNote,
        fields: serde_json::Value,
    ) -> anyhow::Result<()> {
        let store = RedbCurvySdkStore::new(state)?;
        let mut persisted = store.load()?;
        let mut journal = serde_json::json!({ "note": StoredNote::from(note) });
        for (key, value) in fields.as_object().expect("journal fields are an object") {
            journal[key] = value.clone();
        }
        persisted.direct_shield_in_flight = Some(serde_json::from_value(journal)?);
        store.save(&persisted)?;
        Ok(())
    }

    /// A shielder that confirms every submission and counts them.
    fn counting_shielder() -> (DirectShielder, Arc<std::sync::atomic::AtomicUsize>) {
        let submissions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shielder: DirectShielder = {
            let submissions = submissions.clone();
            Arc::new(move |_, _, _| {
                submissions.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Ok(confirmed_shield()) })
            })
        };
        (shielder, submissions)
    }

    /// The vault's commitment fee rose between preparing the note and executing the shield, so
    /// the vault committed the note at a smaller net amount, under another id. A confirmed shield
    /// past its grace is sent again only when no version of its note landed: this one is recorded
    /// at its landed amount, and the Safe sends nothing.
    #[tokio::test]
    async fn a_confirmed_shield_that_landed_under_new_fees_is_recorded_not_sent_again() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let journalled = OwnedNote {
            amount: Fr::from(990_u64),
            ..Adapter::owned_note(&fixture(7))?
        };
        let landed = OwnedNote {
            amount: Fr::from(987_u64),
            ..journalled.clone()
        };
        let submitted = ShieldSubmission::Submitted {
            tx: confirmed_shield().tx,
            at: Some(0),
        };
        journal_direct_shield_with(
            &state,
            &journalled,
            serde_json::json!({ "gross": "1000", "submission": submitted, "from_block": 40 }),
        )?;
        // The fee the shield paid is still the one in force.
        let chain = ShieldChain::new(1, 13, 60);
        chain.know(&landed);
        let server = chain.serve().await;
        let (shielder, submissions) = counting_shielder();
        let adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;

        adapter
            .fund(
                HoprBalance::from(U256::from(1_000_u32)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;
        let stored = adapter.store.load()?;
        assert_eq!(stored.funding, vec![StoredNote::from(&landed)]);
        assert!(stored.pending.is_empty(), "the landed note is already committed");
        assert!(stored.direct_shield_in_flight.is_none(), "the journal is settled");
        assert_eq!(
            submissions.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the float is not sent a second time"
        );
        Ok(())
    }

    /// A journal with no submission record and no starting block, whose shield landed under fees
    /// that have changed again since: neither the journalled amount nor today's fees
    /// give the landed note, the index's `PendingNotes` does, searched from genesis.
    #[tokio::test]
    async fn a_legacy_journal_finds_a_shield_that_landed_under_since_replaced_fees() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let journalled = OwnedNote {
            amount: Fr::from(990_u64),
            ..Adapter::owned_note(&fixture(7))?
        };
        let landed = OwnedNote {
            amount: Fr::from(987_u64),
            ..journalled.clone()
        };
        journal_direct_shield_with(&state, &journalled, serde_json::json!({ "gross": "1000" }))?;
        let chain = ShieldChain::new(1, 20, 60);
        chain.know(&landed);
        chain.index(&landed, 50);
        let server = chain.serve().await;
        let (shielder, submissions) = counting_shielder();
        let adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;

        adapter
            .fund(
                HoprBalance::from(U256::from(1_000_u32)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;
        let stored = adapter.store.load()?;
        assert_eq!(stored.funding, vec![StoredNote::from(&landed)]);
        assert!(stored.direct_shield_in_flight.is_none());
        assert_eq!(submissions.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            *chain.searched_from.lock(),
            ["0"],
            "a legacy journal searches from genesis"
        );
        Ok(())
    }

    /// A note that landed twice, under two fees. Its variants share one nullifier, so only one of
    /// them can be spent, and only that one is booked: a committed one, the larger.
    #[tokio::test]
    async fn fee_variants_of_one_note_are_booked_once() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let journalled = OwnedNote {
            amount: Fr::from(990_u64),
            ..Adapter::owned_note(&fixture(7))?
        };
        let variant = OwnedNote {
            amount: Fr::from(987_u64),
            ..journalled.clone()
        };
        assert_eq!(journalled.nullifier(), variant.nullifier());
        journal_direct_shield_with(&state, &journalled, serde_json::json!({ "gross": "1000" }))?;
        let chain = ShieldChain::new(1, 20, 60);
        chain.know(&journalled);
        chain.know(&variant);
        chain.index(&variant, 50);
        let server = chain.serve().await;
        let (shielder, submissions) = counting_shielder();
        let adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;

        adapter
            .fund(
                HoprBalance::from(U256::from(1_000_u32)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;
        let stored = adapter.store.load()?;
        assert_eq!(stored.funding, vec![StoredNote::from(&journalled)]);
        assert_eq!(
            adapter.available_balance().await?,
            HoprBalance::from(U256::from(990_u32))
        );
        assert!(stored.direct_shield_in_flight.is_none());
        assert_eq!(submissions.load(std::sync::atomic::Ordering::SeqCst), 0);
        Ok(())
    }

    /// A confirmed portal deployment is journalled before its note is looked for. Until the note
    /// shows, no funding and no retry within one deploys the same portal again.
    #[tokio::test]
    async fn a_confirmed_portal_deployment_is_never_sent_again() -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        let state = RedbCurvyDepositState::in_memory()?;
        let note = Adapter::owned_note(&fixture(7))?;
        let store = RedbCurvySdkStore::new(&state)?;
        let mut persisted = store.load()?;
        persisted.shield_in_flight = Some(StoredShield {
            note: StoredNote::from(&note),
            gross: "7".to_owned(),
            recovery: format!("0x{}", "aa".repeat(20)),
            portal_address: format!("0x{}", "bb".repeat(20)),
            stage: StoredShieldStage::Funded,
            submission: ShieldSubmission::Submitted {
                tx: confirmed_shield().tx,
                at: Some(0),
            },
            from_block: Some(60),
            deployed: None,
        });
        store.save(&persisted)?;
        let chain = ShieldChain::new(1, 0, 60);
        let server = chain.serve().await;
        let mut adapter = operator_adapter(&state, server.url.clone())?;
        adapter.config.shielding = CurvyShielding::Portal;

        for resend in [
            ShieldResend::AfterGrace,
            ShieldResend::AfterGrace,
            ShieldResend::ObserveOnly,
        ] {
            let error = adapter
                .fund(
                    HoprBalance::from(U256::from(7_u8)),
                    Address::from([0xaa_u8; 20]),
                    resend,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    RsSdkCurvyAdapterError::ShieldConfirmedUnindexed { resend_after: None, .. }
                ),
                "{resend:?}: {error}"
            );
            assert_eq!(chain.submitted.load(Ordering::SeqCst), 1, "deployed once: {resend:?}");
        }
        assert!(
            store
                .load()?
                .shield_in_flight
                .and_then(|shield| shield.deployed)
                .is_some(),
            "the deployment is journalled"
        );

        chain.know(&note);
        adapter
            .fund(
                HoprBalance::from(U256::from(7_u8)),
                Address::from([0xaa_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;
        let stored = store.load()?;
        assert_eq!(stored.funding, vec![StoredNote::from(&note)]);
        assert!(stored.shield_in_flight.is_none(), "the journal is settled");
        assert_eq!(chain.submitted.load(Ordering::SeqCst), 1);
        Ok(())
    }

    /// A new shield end to end, with the fee rising while the Safe's call is in flight: the
    /// journal records where to search from, and what gets recorded is the note the vault
    /// committed.
    #[tokio::test]
    async fn a_new_shield_records_the_note_the_vault_committed() -> anyhow::Result<()> {
        const GROSS: u128 = 1_000_000;
        const PREPARED_FEE: u128 = 1_000;
        const LANDED_FEE: u128 = 1_337;
        let state = RedbCurvyDepositState::in_memory()?;
        let chain = ShieldChain::new(4, PREPARED_FEE, 77);
        let server = chain.serve().await;
        let journal = Arc::new(RedbCurvySdkStore::new(&state)?);
        let submissions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shielder: DirectShielder = {
            let chain = Arc::clone(&chain);
            let journal = Arc::clone(&journal);
            let submissions = submissions.clone();
            Arc::new(move |_, _, gross| {
                let chain = Arc::clone(&chain);
                let journal = Arc::clone(&journal);
                let submissions = submissions.clone();
                Box::pin(async move {
                    let shield = journal
                        .load()
                        .map_err(|error| ShieldFailure::NotSubmitted(error.to_string()))?
                        .direct_shield_in_flight
                        .expect("journalled before the Safe is asked");
                    assert_eq!(shield.from_block, Some(77), "the index head when journalled");
                    // The fee rises, and the shield executes under it.
                    *chain.commitment_fee.lock() = LANDED_FEE;
                    let prepared = OwnedNote::try_from(&shield.note)
                        .map_err(|error| ShieldFailure::NotSubmitted(error.to_string()))?;
                    chain.know(&OwnedNote {
                        amount: Fr::from(gross - LANDED_FEE),
                        ..prepared
                    });
                    *chain.head.lock() = 78;
                    submissions.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(confirmed_shield())
                })
            })
        };
        let adapter = test_adapter_with_shielder(&state, server.url.clone(), Some(shielder))?;

        adapter
            .fund(
                HoprBalance::from(U256::from(GROSS)),
                Address::from([9_u8; 20]),
                ShieldResend::AfterGrace,
            )
            .await?;
        let stored = adapter.store.load()?;
        assert_eq!(stored.funding.len(), 1);
        let funded = OwnedNote::try_from(&stored.funding[0])?;
        assert_eq!(
            funded.amount,
            Fr::from(GROSS - LANDED_FEE),
            "the vault's net, not the prepared one"
        );
        assert!(stored.direct_shield_in_flight.is_none());
        assert_eq!(submissions.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            chain.searched_from.lock().iter().all(|from| from == "77"),
            "searched from the journalled block: {:?}",
            chain.searched_from.lock()
        );
        Ok(())
    }

    #[test]
    fn sdk_note_conversion_preserves_the_complete_note() -> anyhow::Result<()> {
        let committed = fixture(7);
        let converted = Adapter::owned_note(&committed)?;
        let converted = converted.to_core();
        assert_eq!(converted.owner_pub, committed.note.owner_pub);
        assert_eq!(converted.shared_secret, committed.note.shared_secret);
        assert_eq!(converted.ephemeral_key, committed.note.ephemeral_key);
        assert_eq!(converted.view_tag, committed.note.view_tag);
        assert_eq!(converted.amount, committed.note.amount);
        assert_eq!(converted.token, committed.note.token);
        Ok(())
    }

    #[test]
    fn sdk_note_conversion_rejects_a_non_byte_view_tag() {
        let mut committed = fixture(7);
        committed.note.view_tag = Fr::from(256_u64);

        assert!(matches!(
            Adapter::owned_note(&committed),
            Err(RsSdkCurvyAdapterError::InvalidValue(_))
        ));
    }

    /// A valid compressed scan identity, derived from real Curvy meta-keys because the
    /// type rejects byte strings that are not curve points.
    fn scan_key(spend_private_key: &str, view_private_key: &str) -> anyhow::Result<CurvyScanPublicKey> {
        let (spend_meta_key, _) =
            stealth::get_meta(&full_width_key(spend_private_key), &full_width_key(view_private_key))?;
        let mut v = [0u8; 32];
        let v_bytes = const_hex::decode(view_private_key)?;
        v[32 - v_bytes.len()..].copy_from_slice(&v_bytes);
        let view = hopr_api::types::crypto::prelude::Bn254Keypair::from_secret_be(&v)?;
        Ok(CurvyScanPublicKey::new(
            public_key_from_dec(&spend_meta_key).map_err(anyhow::Error::msg)?,
            *view.public(),
        ))
    }

    #[test]
    fn stored_allocation_binds_id_address_and_amount() -> anyhow::Result<()> {
        let committed = fixture(7);
        let bound = scan_key("07", "0b")?;
        let other = scan_key("08", "0d")?;
        let allocation = StoredAllocation::new(
            committed.deposit.id,
            &committed.deposit.address,
            bound,
            committed.deposit.amount,
        )?;

        assert!(allocation.matches(&committed.deposit.address, bound, committed.deposit.amount));
        assert!(!allocation.matches(&committed.deposit.address, bound, HoprBalance::from(U256::from(8_u8))));
        assert!(!allocation.matches(&committed.deposit.address, other, committed.deposit.amount));
        Ok(())
    }

    #[test]
    fn recipient_decompresses_both_halves_of_the_scan_identity() -> anyhow::Result<()> {
        let committed = fixture(7);
        let key = scan_key("07", "0b")?;
        let (big_k, big_v) = stealth::get_meta(&full_width_key("07"), &full_width_key("0b"))?;
        let recipient = StoredAllocation::recipient(&committed.deposit.address, key)?;
        assert_eq!(recipient.viewer.big_k, big_k);
        assert_eq!(recipient.viewer.big_v, big_v);
        Ok(())
    }

    /// The public keys `(K, V)` of the 31-byte scalars `01…01` and `02…02`, derived by HOPR's own
    /// key types rather than through Curvy's hex parsing.
    fn short_key_identity() -> anyhow::Result<(String, String)> {
        let (mut k, mut v) = ([1u8; 32], [2u8; 32]);
        (k[0], v[0]) = (0, 0);
        Ok((
            spend_meta_key_dec(ChainKeypair::from_secret(&k)?.public()),
            view_key_dec(Bn254Keypair::from_secret_be(&v)?.public()).map_err(anyhow::Error::msg)?,
        ))
    }

    #[test]
    fn short_keys_are_padded_to_the_width_the_sdk_parses() -> anyhow::Result<()> {
        // Valid scalars whose top byte is zero, as `new_meta` used to print them: 31 bytes.
        let (short_spend, short_view) = ("01".repeat(31), "02".repeat(31));
        assert!(Account::from_meta_keys(&short_spend, &"02".repeat(32)).is_err());
        let (k, v) = (full_width_key(&short_spend), full_width_key(&short_view));
        assert_eq!(k, format!("00{short_spend}"));
        assert_eq!(v, format!("00{short_view}"));
        let account = Account::from_meta_keys(&k, &v)?;
        let (big_k, big_v) = short_key_identity()?;
        assert_eq!(account.big_k, big_k);
        assert_eq!(account.big_v, big_v);
        assert_eq!(full_width_key(&k), k);
        Ok(())
    }

    /// A node that persisted its identity while `new_meta` still printed short keys must keep
    /// starting: `curvy-core` 0.1.1 rejects a short view key where earlier releases accepted one.
    #[tokio::test]
    async fn a_persisted_short_spender_identity_still_loads() -> anyhow::Result<()> {
        let server =
            relayer::http_tests::Server::new(|_, _| panic!("loading an identity makes no HTTP requests")).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let store = RedbCurvySdkStore::new(&state)?;
        let mut persisted = store.load()?;
        store.set_spender(
            &mut persisted,
            &StoredSpender {
                k: "01".repeat(31),
                v: "02".repeat(31),
            },
        )?;
        store.save(&persisted)?;

        let adapter = test_adapter(&state, server.url.clone())?;
        let (big_k, big_v) = short_key_identity()?;
        assert_eq!(adapter.spender.big_k, big_k);
        assert_eq!(adapter.spender.big_v, big_v);
        Ok(())
    }

    #[test]
    fn withdrawals_leave_out_zero_amount_notes() -> anyhow::Result<()> {
        let amounts = |selected: Vec<OwnedNote>| {
            selected
                .iter()
                .map(|note| u128::try_from(fr_to_biguint(&note.amount)).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            amounts(Adapter::select_notes(vec![fixture(7), fixture(0)], None)?),
            vec![7]
        );
        assert!(Adapter::select_notes(vec![fixture(0)], None)?.is_empty());
        assert_eq!(
            amounts(Adapter::select_notes(
                vec![fixture(0), fixture(5), fixture(7)],
                Some(HoprBalance::from(U256::from(5_u8)))
            )?),
            vec![5]
        );
        Ok(())
    }

    #[test]
    fn partial_withdrawal_rejects_an_inexact_whole_note_total() {
        let result = Adapter::select_notes(
            vec![fixture(3), fixture(8), fixture(5)],
            Some(HoprBalance::from(U256::from(10_u8))),
        );
        assert!(matches!(
            result,
            Err(RsSdkCurvyAdapterError::InexactWithdrawal {
                requested: 10,
                selected: 13
            })
        ));
    }

    #[test]
    fn partial_withdrawal_accepts_an_exact_whole_note_total() -> anyhow::Result<()> {
        let selected = Adapter::select_notes(
            vec![fixture(3), fixture(8), fixture(5)],
            Some(HoprBalance::from(U256::from(13_u8))),
        )?;
        let total = selected
            .iter()
            .map(|note| u128::try_from(fr_to_biguint(&note.amount)).unwrap())
            .sum::<u128>();
        assert_eq!(total, 13);
        Ok(())
    }

    #[test]
    fn partial_withdrawal_finds_an_exact_note_outside_the_descending_prefix() -> anyhow::Result<()> {
        let selected = Adapter::select_notes(vec![fixture(7), fixture(5)], Some(HoprBalance::from(U256::from(5_u8))))?;
        let amounts = selected
            .iter()
            .map(|note| u128::try_from(fr_to_biguint(&note.amount)).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(amounts, vec![5]);
        Ok(())
    }

    #[test]
    fn partial_withdrawal_finds_an_exact_combination_that_skips_the_largest_note() -> anyhow::Result<()> {
        let selected = Adapter::select_notes(
            vec![fixture(9), fixture(6), fixture(4), fixture(3)],
            Some(HoprBalance::from(U256::from(10_u8))),
        )?;
        let mut amounts = selected
            .iter()
            .map(|note| u128::try_from(fr_to_biguint(&note.amount)).unwrap())
            .collect::<Vec<_>>();
        amounts.sort_unstable();
        assert_eq!(amounts, vec![4, 6]);
        Ok(())
    }

    #[test]
    fn exact_note_subset_gives_up_when_the_budget_runs_out() {
        assert_eq!(exact_note_subset(&[9, 6, 4, 3], 10, 1_000), Some(vec![1, 2]));
        assert_eq!(exact_note_subset(&[9, 6, 4, 3], 10, 2), None);
        assert_eq!(exact_note_subset(&[9, 6, 4, 3], 11, 1_000), None);
    }

    fn fixture(amount: u64) -> CommittedCurvyNote {
        let address = *BjjKeypair::from_secret(&[1_u8; 32]).unwrap().public();
        CommittedCurvyNote {
            deposit: OwnedCurvyDeposit {
                id: PixAddressId::new(&HoprPseudonym::random(), std::num::NonZeroU32::new(1).unwrap()),
                address,
                amount: HoprBalance::from(U256::from(amount)),
            },
            note: Note {
                owner_pub: (Fr::from(1_u8), Fr::from(2_u8)),
                shared_secret: Fr::from(amount),
                ephemeral_key: (Fr::from(4_u8), Fr::from(5_u8)),
                view_tag: Fr::from(6_u8),
                amount: Fr::from(amount),
                token: Fr::from(1_u8),
            },
            leaf_index: amount,
        }
    }

    /// A relayer with one active proof per spend key. Attempt 0 is `stuck` (its `status` answers are
    /// consumed in order, the last one repeating; none means 404), and the spend is refused with a 409
    /// while `refuse` is set. An accepted POST answers `accepted`, and with `land` its outputs are indexed.
    #[derive(Default)]
    struct SpendRelayer {
        stuck: Vec<(u16, serde_json::Value)>,
        mid: Vec<(u16, serde_json::Value)>,
        finalized: bool,
        by_intent: Option<serde_json::Value>,
        refuse: bool,
        accepted: serde_json::Value,
        /// Answers to the first accepted POSTs, in order; `accepted` answers the rest.
        accepted_script: Vec<serde_json::Value>,
        land: bool,
        posts: Vec<String>,
        polls: usize,
        notes: Vec<StoredNote>,
    }

    /// The next scripted answer, the last one repeating.
    fn next_reply(queue: &mut Vec<(u16, serde_json::Value)>) -> Option<(u16, serde_json::Value)> {
        if queue.len() > 1 {
            Some(queue.remove(0))
        } else {
            queue.first().cloned()
        }
    }

    fn answer(status: &str, id: &str) -> (u16, serde_json::Value) {
        (
            200,
            serde_json::json!({"requestId":id,"status":status,"transactionHash":"0x64","error":"gas_fee_root_expired"}),
        )
    }

    async fn spend_relayer(
        state: &RedbCurvyDepositState,
        model: Arc<parking_lot::Mutex<SpendRelayer>>,
    ) -> anyhow::Result<relayer::http_tests::Server> {
        let store = RedbCurvySdkStore::new(state)?;
        Ok(relayer::http_tests::Server::new(move |path, body| {
            let mut model = model.lock();
            let missing = (404, serde_json::json!({"error":"NotFoundError","message":"not found"}));
            if path == "/graphql" {
                return Some(recovery_chain_response(&body, &model.notes, model.finalized));
            }
            if path == "/relay/submission/stuck/status" {
                model.polls += 1;
                let reply = next_reply(&mut model.stuck).unwrap_or(missing);
                if reply.1["status"] == "included" {
                    model.notes = store.load().unwrap().relay_aggregations[0].emitted.clone();
                }
                return Some(reply);
            }
            if path == "/relay/submission/mid/status" {
                return Some(next_reply(&mut model.mid).unwrap_or(missing));
            }
            if path == "/relay/submission/accepted/status" {
                return Some((200, model.accepted.clone()));
            }
            if let Some(intent) = path.strip_prefix("/relay/intent/") {
                let first = store.load().unwrap().relay_aggregations[0].intent.clone();
                return Some(match &model.by_intent {
                    Some(reply) if intent.starts_with(&first) => (200, reply.clone()),
                    _ => missing,
                });
            }
            assert_eq!(path, "/relay/submit");
            model.posts.push(body["requestKey"].as_str().unwrap().to_owned());
            if model.refuse {
                return Some((
                    409,
                    serde_json::json!({"error":"ConflictError","message":"another proof generation is active"}),
                ));
            }
            let reply = if model.accepted_script.is_empty() {
                model.accepted.clone()
            } else {
                model.accepted_script.remove(0)
            };
            if model.land && reply["status"] == "included" {
                model.notes = store.load().unwrap().relay_aggregations.last().unwrap().emitted.clone();
            }
            Some((200, reply))
        })
        .await)
    }

    async fn spend_adapter(
        stuck: Vec<(u16, serde_json::Value)>,
        configure: impl FnOnce(&mut SpendRelayer),
        timeout: std::time::Duration,
    ) -> anyhow::Result<(
        RedbCurvyDepositState,
        Arc<parking_lot::Mutex<SpendRelayer>>,
        relayer::http_tests::Server,
        Adapter,
    )> {
        let mut relayer = SpendRelayer {
            stuck,
            refuse: true,
            accepted: answer("included", "accepted").1,
            land: true,
            finalized: true,
            ..Default::default()
        };
        configure(&mut relayer);
        let model = Arc::new(parking_lot::Mutex::new(relayer));
        let state = RedbCurvyDepositState::in_memory()?;
        let server = spend_relayer(&state, model.clone()).await?;
        let mut adapter = test_adapter(&state, server.url.clone())?;
        adapter.config.relay_timeout = timeout;
        Ok((state, model, server, adapter))
    }

    /// `total` attempts over one spend, the oldest held under `stuck`; the newest was refused when there are several.
    fn held_journal(adapter: &Adapter, total: usize) -> anyhow::Result<StoredAllocation> {
        let (record, _) = prepare_recovery_fixture(adapter)?;
        for round in 0..total {
            if round > 0 {
                prepare_replacement_fixture(adapter)?;
            }
            let mut current = adapter.state.lock();
            let attempt = &mut current.relay_aggregations[round];
            attempt.attempted = true;
            attempt.request_id = (round == 0).then(|| "stuck".to_owned());
            attempt.rebuild = round + 1 < total;
            attempt.conflicted = round > 0;
            adapter.store.save(&current)?;
        }
        Ok(record)
    }

    async fn reconcile_counting(
        adapter: &Adapter,
        builds: &std::sync::atomic::AtomicUsize,
    ) -> Result<Option<RelayAggregationOutcome>, RsSdkCurvyAdapterError> {
        adapter
            .reconcile_relay_aggregation_with(|| async {
                builds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                prepare_replacement_fixture(adapter)
            })
            .await
    }

    fn is_conflict<T>(result: &Result<T, RsSdkCurvyAdapterError>) -> bool {
        matches!(
            result,
            Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(message))) if message.contains("HTTP 409")
        )
    }

    fn assert_completed(adapter: &Adapter, record: &StoredAllocation) -> anyhow::Result<()> {
        assert!(adapter.store.load()?.relay_aggregations.is_empty());
        assert_eq!(
            adapter.store.allocation(&record.id)?.unwrap().stage,
            StoredAllocationStage::Completed
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_proof_polls_the_holder_and_is_posted_until_the_relayer_fails_it() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_state, model, _server, adapter) =
            spend_adapter(vec![answer("submitted", "stuck")], |_| {}, std::time::Duration::ZERO).await?;
        let record = held_journal(&adapter, 1)?;
        let builds = AtomicUsize::new(0);
        // Three timeouts without progress mark the held submission for replacement.
        for _ in 0..3 {
            assert!(matches!(
                reconcile_counting(&adapter, &builds).await,
                Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Timeout { .. }))
            ));
        }
        assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(adapter.store.load()?.relay_aggregations[1].conflicted);
        // Each later call polls the holder and posts the same refused proof; nothing is proved.
        for round in 1..=4 {
            let polls = model.lock().polls;
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
            assert!(model.lock().polls > polls, "round {round} did not ask the holder");
            assert_eq!(model.lock().posts.len(), 1 + round);
            assert_eq!(builds.load(Ordering::SeqCst), 1);
            assert_eq!(adapter.store.load()?.relay_aggregations.len(), 2);
        }
        {
            let mut model = model.lock();
            model.stuck = vec![answer("failed", "stuck")];
            model.refuse = false;
        }
        let outcome = reconcile_counting(&adapter, &builds).await?.unwrap();
        assert_eq!(outcome.request_id.as_deref(), Some("accepted"));
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        let model = model.lock();
        assert!(model.posts[..5].iter().all(|key| key == "replacement-1"));
        assert_eq!(model.posts.last().unwrap(), "replacement-2");
        assert!(model.notes.contains(&adapter.store.load()?.funding[0]));
        drop(model);
        assert_completed(&adapter, &record)
    }

    #[tokio::test]
    async fn a_held_submission_that_lands_finishes_with_its_own_outputs() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_state, model, _server, adapter) =
            spend_adapter(vec![answer("included", "stuck")], |_| {}, std::time::Duration::ZERO).await?;
        let record = held_journal(&adapter, 2)?;
        let change = adapter.store.load()?.relay_aggregations[0].change.clone();
        let builds = AtomicUsize::new(0);
        let outcome = reconcile_counting(&adapter, &builds).await?.unwrap();
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert!(model.lock().posts.is_empty());
        assert_eq!(outcome.request_id.as_deref(), Some("stuck"));
        assert_eq!(adapter.store.load()?.funding, vec![change]);
        assert_completed(&adapter, &record)
    }

    #[tokio::test]
    async fn a_released_spend_settles_whatever_the_old_attempt_still_reads() -> anyhow::Result<()> {
        use std::sync::atomic::AtomicUsize;
        // The old status never moves, or its request id is gone while the intent record still reads `submitted`.
        for intent_only in [false, true] {
            let (_state, model, _server, adapter) = spend_adapter(
                if intent_only {
                    vec![]
                } else {
                    vec![answer("submitted", "stuck")]
                },
                |model| model.by_intent = intent_only.then(|| answer("submitted", "stuck").1),
                std::time::Duration::ZERO,
            )
            .await?;
            let record = held_journal(&adapter, 2)?;
            let builds = AtomicUsize::new(0);
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
            model.lock().refuse = false;
            reconcile_counting(&adapter, &builds).await?.unwrap();
            assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_completed(&adapter, &record)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_failure_the_relayer_keeps_refusing_proves_once_and_a_stale_proof_is_replaced() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_state, model, _server, adapter) = spend_adapter(
            vec![answer("failed", "stuck")],
            |model| model.accepted = answer("failed", "accepted").1,
            std::time::Duration::ZERO,
        )
        .await?;
        let record = held_journal(&adapter, 2)?;
        let builds = AtomicUsize::new(0);
        for _ in 0..10 {
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
        }
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert_eq!(adapter.store.load()?.relay_aggregations.len(), 3);
        // Released: the refused proof is stale and fails, and a fresh one lands in the same call.
        {
            let mut model = model.lock();
            model.refuse = false;
            model.accepted_script = vec![answer("failed", "accepted").1, answer("included", "accepted").1];
        }
        reconcile_counting(&adapter, &builds).await?.unwrap();
        assert_eq!(builds.load(Ordering::SeqCst), 2);
        assert_eq!(model.lock().posts[10..], ["replacement-2", "replacement-3"]);
        assert_completed(&adapter, &record)
    }

    /// A fresh proof that fails too is returned, so a call fills one journal slot at most. With the older failure
    /// already known the replay is posted first, fails, and only then is the fresh proof made.
    #[tokio::test]
    async fn a_fresh_proof_that_fails_too_is_returned_and_costs_one_slot_per_call() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for known in [false, true] {
            let (_state, model, _server, adapter) = spend_adapter(
                vec![answer("failed", "stuck")],
                |model| {
                    model.refuse = false;
                    model.accepted = answer("failed", "accepted").1;
                },
                std::time::Duration::ZERO,
            )
            .await?;
            held_journal(&adapter, 2)?;
            if known {
                let mut current = adapter.state.lock();
                current.relay_aggregations[0].last_status = Some(relayer::RelayStatus::Failed);
                adapter.store.save(&current)?;
            }
            let builds = AtomicUsize::new(0);
            for call in 1..=3 {
                assert!(matches!(
                    reconcile_counting(&adapter, &builds).await,
                    Err(RsSdkCurvyAdapterError::Relay(relayer::RelayError::Failed(_)))
                ));
                assert_eq!(builds.load(Ordering::SeqCst), call);
                assert_eq!(adapter.store.load()?.relay_aggregations.len(), 2 + call);
                // Known: the replay of `replacement-1` goes first. Not known: the scan's news rebuilds before any post.
                let first = if known { 1 } else { 2 };
                let posts = (first..2 + call)
                    .map(|n| format!("replacement-{n}"))
                    .collect::<Vec<_>>();
                assert_eq!(model.lock().posts, posts);
            }
        }
        Ok(())
    }

    /// With a full journal there is no slot for a fresh proof: the newest failing on replay ends in the limit.
    #[tokio::test]
    async fn a_full_journal_whose_newest_proof_fails_on_replay_ends_in_the_attempt_limit() -> anyhow::Result<()> {
        let (_state, _model, _server, adapter) = spend_adapter(
            vec![answer("failed", "stuck")],
            |model| {
                model.refuse = false;
                model.accepted = answer("failed", "accepted").1;
            },
            std::time::Duration::ZERO,
        )
        .await?;
        held_journal(&adapter, MAX_RELAY_AGGREGATION_ATTEMPTS)?;
        let builds = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..2 {
            assert!(matches!(
                reconcile_counting(&adapter, &builds).await,
                Err(RsSdkCurvyAdapterError::RelayAttemptLimit)
            ));
            assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(
                adapter.store.load()?.relay_aggregations.len(),
                MAX_RELAY_AGGREGATION_ATTEMPTS
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_active_older_attempt_outranks_a_failed_one_in_between() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_state, model, _server, adapter) = spend_adapter(
            vec![answer("submitted", "stuck")],
            |model| model.mid = vec![answer("failed", "mid")],
            std::time::Duration::ZERO,
        )
        .await?;
        held_journal(&adapter, 3)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[1].request_id = Some("mid".into());
            adapter.store.save(&current)?;
        }
        let builds = AtomicUsize::new(0);
        for _ in 0..3 {
            let polls = model.lock().polls;
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
            assert!(model.lock().polls > polls);
        }
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert_eq!(adapter.store.load()?.relay_aggregations.len(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_lookup_of_an_older_attempt_still_ends_in_the_posts_conflict() -> anyhow::Result<()> {
        let (_state, _model, _server, adapter) = spend_adapter(
            vec![(503, serde_json::json!({"error":"unavailable"}))],
            |_| {},
            std::time::Duration::ZERO,
        )
        .await?;
        held_journal(&adapter, 2)?;
        let builds = std::sync::atomic::AtomicUsize::new(0);
        assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
        assert_eq!(adapter.store.load()?.relay_aggregations.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_held_spend_does_not_delay_the_post() -> anyhow::Result<()> {
        let (_state, model, _server, adapter) = spend_adapter(
            vec![answer("submitted", "stuck")],
            |_| {},
            std::time::Duration::from_secs(60),
        )
        .await?;
        held_journal(&adapter, 2)?;
        let builds = std::sync::atomic::AtomicUsize::new(0);
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(1), reconcile_counting(&adapter, &builds)).await?;
        assert!(is_conflict(&result));
        assert_eq!(model.lock().posts.len(), 1);
        Ok(())
    }

    /// The older attempt lands, but its outputs are not finalized: the landing is journalled, and
    /// both entries stay until finality.
    #[tokio::test]
    async fn a_landed_older_attempt_keeps_both_journal_entries_until_finalized() -> anyhow::Result<()> {
        let (_state, model, _server, adapter) = spend_adapter(
            vec![answer("included", "stuck")],
            |model| model.finalized = false,
            std::time::Duration::ZERO,
        )
        .await?;
        let record = held_journal(&adapter, 2)?;
        let newest = serde_json::to_value(&adapter.store.load()?.relay_aggregations[1])?;
        let builds = std::sync::atomic::AtomicUsize::new(0);
        assert!(matches!(
            reconcile_counting(&adapter, &builds).await,
            Err(RsSdkCurvyAdapterError::RelayFinalityPending)
        ));
        let durable = adapter.store.load()?;
        assert_eq!(durable.relay_aggregations.len(), 2);
        assert_eq!(serde_json::to_value(&durable.relay_aggregations[1])?, newest);
        assert_eq!(durable.relay_aggregations[0].transaction_hash.as_deref(), Some("0x64"));
        let change = durable.relay_aggregations[0].change.clone();
        model.lock().finalized = true;
        *adapter.next_relay_finality_check.lock() = Some(tokio::time::Instant::now());
        reconcile_counting(&adapter, &builds).await?.unwrap();
        assert_eq!(adapter.store.load()?.funding, vec![change]);
        assert!(model.lock().posts.is_empty());
        assert_completed(&adapter, &record)
    }

    /// A failure seen while polling the newest attempt is not news again once the next one is refused.
    #[tokio::test]
    async fn a_failure_seen_while_polling_does_not_prove_again_behind_a_refusal() -> anyhow::Result<()> {
        let (_state, model, _server, adapter) = spend_adapter(
            vec![],
            |model| model.mid = vec![answer("submitted", "mid"), answer("failed", "mid")],
            std::time::Duration::from_secs(3),
        )
        .await?;
        held_journal(&adapter, 2)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[1].request_id = Some("mid".into());
            current.relay_aggregations[1].conflicted = false;
            adapter.store.save(&current)?;
        }
        let builds = std::sync::atomic::AtomicUsize::new(0);
        // The failure is replaced in the same call; the fresh proof is refused.
        for _ in 0..5 {
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
        }
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(adapter.store.load()?.relay_aggregations.len(), 3);
        assert_eq!(model.lock().posts.len(), 5);
        Ok(())
    }

    #[tokio::test]
    async fn one_failed_request_behind_two_attempts_triggers_one_rebuild() -> anyhow::Result<()> {
        for shared in [true, false] {
            let (_state, _model, _server, adapter) = spend_adapter(
                vec![answer("failed", "stuck")],
                |model| model.mid = vec![answer("failed", "mid")],
                std::time::Duration::ZERO,
            )
            .await?;
            held_journal(&adapter, 3)?;
            {
                // The middle attempt was polled to `Failed` under the id of the first, or under its own.
                let mut current = adapter.state.lock();
                current.relay_aggregations[1].request_id = Some(if shared { "stuck" } else { "mid" }.into());
                current.relay_aggregations[1].last_status = Some(relayer::RelayStatus::Failed);
                adapter.store.save(&current)?;
            }
            let builds = std::sync::atomic::AtomicUsize::new(0);
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
            // A distinct request that failed is news again; the same one is not.
            assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), usize::from(!shared));
        }
        Ok(())
    }

    /// The whole scan of older attempts shares one request timeout, not one per attempt.
    #[tokio::test]
    async fn hanging_lookups_of_older_attempts_cost_one_request_timeout_in_all() -> anyhow::Result<()> {
        let timeout = std::time::Duration::from_millis(500);
        let (_state, _model, _server, mut adapter) = spend_adapter(vec![], |_| {}, std::time::Duration::ZERO).await?;
        // Every lookup by request id hangs; the newest attempt is unknown by intent, and the POST is refused.
        let hanging = relayer::http_tests::Server::concurrent(|request| async move {
            if request.path == "/relay/submit" {
                return Some((
                    409,
                    serde_json::json!({"error":"ConflictError","message":"another proof generation is active"}),
                ));
            }
            if request.path.starts_with("/relay/intent/") {
                return Some((404, serde_json::json!({"error":"NotFoundError","message":"not found"})));
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            None
        })
        .await;
        adapter.relay = Some(Arc::new(relayer::RelayClient::new(hanging.url.clone(), timeout)?));
        held_journal(&adapter, MAX_RELAY_AGGREGATION_ATTEMPTS)?;
        {
            let mut current = adapter.state.lock();
            for (round, attempt) in current.relay_aggregations.iter_mut().enumerate().skip(1).take(6) {
                attempt.request_id = Some(format!("older-{round}"));
            }
            adapter.store.save(&current)?;
        }
        let builds = std::sync::atomic::AtomicUsize::new(0);
        let started = std::time::Instant::now();
        let result = reconcile_counting(&adapter, &builds).await;
        let elapsed = started.elapsed();
        assert!(is_conflict(&result), "{result:?}");
        // Seven older attempts would cost seven timeouts one by one.
        assert!(elapsed < timeout * 4, "{elapsed:?}");
        assert_eq!(
            adapter.store.load()?.relay_aggregations.len(),
            MAX_RELAY_AGGREGATION_ATTEMPTS
        );
        Ok(())
    }

    /// `allocate` runs the batch again after a retryable error. When that run fails in reconciliation behind
    /// an earlier operation, the deposits the first run settled stay settled and the rest stay pending.
    #[tokio::test]
    async fn a_reconciliation_failure_keeps_the_settled_items_of_the_batch() -> anyhow::Result<()> {
        let (_state, _model, _server, adapter) =
            spend_adapter(vec![answer("submitted", "stuck")], |_| {}, std::time::Duration::ZERO).await?;
        held_journal(&adapter, 2)?;
        let key = scan_key("07", "0b")?;
        let deposit = |note: &CommittedCurvyNote| (note.deposit.id, note.deposit.address, key, note.deposit.amount);
        let (landed, rest) = (fixture(7), fixture(8));

        // Nothing settled: the error is returned as it is.
        let error = adapter.allocate_all(&[deposit(&rest)]).await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(_))),
            "{error}"
        );

        let mut record = StoredAllocation::new(landed.deposit.id, &landed.deposit.address, key, landed.deposit.amount)?;
        record.stage = StoredAllocationStage::Completed;
        adapter.store.save_update(&adapter.state.lock(), &[record], &[])?;
        let error = adapter
            .allocate_all(&[deposit(&landed), deposit(&rest)])
            .await
            .unwrap_err();
        let RsSdkCurvyAdapterError::WithProgress {
            error: failure,
            settled,
            unsubmitted,
        } = &error
        else {
            panic!("expected WithProgress, got {error}");
        };
        assert!(
            matches!(
                **failure,
                RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(_))
            ),
            "{failure}"
        );
        assert_eq!(settled, &vec![landed.deposit.id]);
        assert!(unsubmitted.is_empty(), "the waiting deposit must not turn fund-free");

        // Per item: the settled one succeeded, the other keeps the pending class.
        let error: crate::errors::StrategyError =
            crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).into();
        assert!(matches!(
            crate::pix::pools::curvy::batch_item_outcome(&error, landed.deposit.id),
            Ok((id, ())) if id == landed.deposit.id
        ));
        let waiting = crate::pix::pools::curvy::batch_item_outcome(&error, rest.deposit.id).unwrap_err();
        assert!(waiting.is_reconciliation_pending(), "{waiting}");
        assert!(!waiting.moved_no_funds(), "{waiting}");

        // An id reused with other terms is not settled: it is refused later, and stays pending behind the conflict.
        let changed = (
            landed.deposit.id,
            landed.deposit.address,
            key,
            HoprBalance::from(U256::from(9)),
        );
        let error = adapter.allocate_all(&[changed, deposit(&rest)]).await.unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(_))),
            "{error:?}"
        );
        Ok(())
    }

    /// A deposit whose own aggregation is the one in conflict has a `Prepared` record with these very terms.
    /// It is not paid yet, so it stays pending rather than count as settled.
    #[tokio::test]
    async fn a_prepared_deposit_behind_its_own_conflict_is_not_settled() -> anyhow::Result<()> {
        let (_state, _model, _server, adapter) =
            spend_adapter(vec![answer("submitted", "stuck")], |_| {}, std::time::Duration::ZERO).await?;
        let record = held_journal(&adapter, 2)?;
        let (held, key) = (fixture(7).deposit, scan_key("07", "0b")?);
        let id = PixAddressId::try_from(&record.id[..])?;
        assert!(
            record.matches(&held.address, key, held.amount),
            "the deposit must use the record's own terms"
        );
        let error = adapter
            .allocate_all(&[(id, held.address, key, held.amount)])
            .await
            .unwrap_err();
        assert!(
            matches!(error, RsSdkCurvyAdapterError::Relay(relayer::RelayError::Conflict(_))),
            "{error:?}"
        );
        Ok(())
    }

    /// The operator reconciliation fails behind a settled item: the item stays settled.
    #[tokio::test]
    async fn an_operator_reconciliation_failure_keeps_the_settled_items() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|path, _| {
            Some((500, serde_json::json!({ "error": format!("{path} is down") })))
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let key = scan_key("07", "0b")?;
        let (landed, rest) = (fixture(7), fixture(8));
        let mut record = StoredAllocation::new(landed.deposit.id, &landed.deposit.address, key, landed.deposit.amount)?;
        record.stage = StoredAllocationStage::Completed;
        {
            let endpoints = adapter.client.get().unwrap().1.clone();
            let mut current = adapter.state.lock();
            let note = StoredNote::from(&Adapter::owned_note(&fixture(5))?);
            current.operator_aggregations = vec![StoredOperatorAggregation {
                chain_id: endpoints.chain_id,
                aggregator: endpoints.aggregator.clone(),
                inputs: vec![note.clone()],
                change: note.clone(),
                emitted: vec![note],
                allocation_ids: vec![],
            }];
            adapter.store.save_update(&current, &[record], &[])?;
        }
        let deposit = |note: &CommittedCurvyNote| (note.deposit.id, note.deposit.address, key, note.deposit.amount);
        let error = adapter
            .allocate_all(&[deposit(&landed), deposit(&rest)])
            .await
            .unwrap_err();
        let RsSdkCurvyAdapterError::WithProgress {
            settled, unsubmitted, ..
        } = &error
        else {
            panic!("expected WithProgress, got {error:?}");
        };
        assert_eq!(settled, &vec![landed.deposit.id]);
        assert!(unsubmitted.is_empty());
        Ok(())
    }

    /// The exits of `allocate_all` between the client and the chunk loop that read an earlier operation's state.
    #[derive(Clone, Copy, Debug)]
    enum EarlyExit {
        /// `recover_pending` fails on a pending note, the chain read answering 500.
        PendingNotes,
        /// An ambiguous set of an older journal whose outputs the chain does not know yet.
        AmbiguousUnseen,
        /// The same set, the chain read failing.
        AmbiguousChainDown,
        /// An id reused with other terms.
        ReusedId,
        /// A `Prepared` record an ambiguous set names.
        JournalledPrepared,
    }

    impl EarlyExit {
        const ALL: [Self; 5] = [
            Self::PendingNotes,
            Self::AmbiguousUnseen,
            Self::AmbiguousChainDown,
            Self::ReusedId,
            Self::JournalledPrepared,
        ];

        fn reads_the_chain(self) -> bool {
            matches!(
                self,
                Self::PendingNotes | Self::AmbiguousUnseen | Self::AmbiguousChainDown
            )
        }

        fn is_the_failure(self, error: &RsSdkCurvyAdapterError) -> bool {
            match self {
                Self::PendingNotes | Self::AmbiguousChainDown => !matches!(
                    error,
                    RsSdkCurvyAdapterError::AmbiguousAllocation
                        | RsSdkCurvyAdapterError::ConflictingAllocation
                        | RsSdkCurvyAdapterError::WithProgress { .. }
                ),
                Self::AmbiguousUnseen | Self::JournalledPrepared => {
                    matches!(error, RsSdkCurvyAdapterError::AmbiguousAllocation)
                }
                Self::ReusedId => matches!(error, RsSdkCurvyAdapterError::ConflictingAllocation),
            }
        }
    }

    /// Runs `allocate_all` into `exit` over `[landed?, rest]`, `landed` being a `Completed` deposit when `settle`
    /// is set. Returns the error and the chain queries the server saw.
    async fn allocate_into_exit(
        exit: EarlyExit,
        settle: bool,
    ) -> anyhow::Result<(
        RsSdkCurvyAdapterError,
        CommittedCurvyNote,
        CommittedCurvyNote,
        Vec<String>,
    )> {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let down = matches!(exit, EarlyExit::PendingNotes | EarlyExit::AmbiguousChainDown);
        let server = relayer::http_tests::Server::new({
            let seen = seen.clone();
            move |_, body| {
                seen.lock().push(body["query"].as_str().unwrap_or_default().to_owned());
                Some(if down {
                    (500, serde_json::json!({"error":"chain read is down"}))
                } else {
                    note_status_response(false)
                })
            }
        })
        .await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let key = scan_key("07", "0b")?;
        let (landed, rest) = (fixture(7), fixture(8));
        let note = StoredNote::from(&Adapter::owned_note(&fixture(5))?);
        let mut records = Vec::new();
        if settle {
            let mut record =
                StoredAllocation::new(landed.deposit.id, &landed.deposit.address, key, landed.deposit.amount)?;
            record.stage = StoredAllocationStage::Completed;
            records.push(record);
        }
        {
            let mut current = adapter.state.lock();
            match exit {
                EarlyExit::PendingNotes => current.pending = vec![note],
                EarlyExit::AmbiguousUnseen | EarlyExit::AmbiguousChainDown => {
                    current.ambiguous_allocation = true;
                    current.ambiguous_inputs = vec![note.clone()];
                    current.ambiguous_change = Some(note.clone());
                    current.ambiguous_emitted = vec![note];
                }
                EarlyExit::ReusedId => records.push(StoredAllocation::new(
                    rest.deposit.id,
                    &rest.deposit.address,
                    key,
                    HoprBalance::from(U256::from(9)),
                )?),
                EarlyExit::JournalledPrepared => {
                    current.ambiguous_allocation_ids = vec![id_bytes(&rest.deposit.id)];
                    records.push(StoredAllocation::new(
                        rest.deposit.id,
                        &rest.deposit.address,
                        key,
                        rest.deposit.amount,
                    )?);
                }
            }
            adapter.store.save_update(&current, &records, &[])?;
        }
        let deposit = |note: &CommittedCurvyNote| (note.deposit.id, note.deposit.address, key, note.deposit.amount);
        let batch = if settle {
            vec![deposit(&landed), deposit(&rest)]
        } else {
            vec![deposit(&rest)]
        };
        let error = adapter.allocate_all(&batch).await.unwrap_err();
        let seen = seen.lock().clone();
        Ok((error, landed, rest, seen))
    }

    /// The first chunk settles in operator mode and its note commit fails: the chunk's deposits are settled, the
    /// chunks never sent are unsubmitted, and the failure no longer proves the call moved no funds. A refusal
    /// before anything settled stays fund-free.
    #[tokio::test]
    async fn a_chunk_that_settled_before_its_failure_reports_its_progress() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|_, _| None).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let key = scan_key("07", "0b")?;
        let deposits = (1..=8)
            .map(|amount| {
                let note = fixture(amount);
                (note.deposit.id, note.deposit.address, key, note.deposit.amount)
            })
            .collect::<Vec<_>>();
        let ids = deposits.iter().map(|(id, ..)| *id).collect::<Vec<_>>();
        let chunk = &deposits[..MAX_ALLOCATIONS_PER_PROOF];

        let error = adapter.after_chunk_failure(RsSdkCurvyAdapterError::NoFunding { required: 10 }, false, chunk, &ids);
        assert!(matches!(error, RsSdkCurvyAdapterError::NoFunding { .. }), "{error:?}");

        let records = chunk
            .iter()
            .map(|(id, address, key, amount)| {
                let mut record = StoredAllocation::new(*id, address, *key, *amount)?;
                record.stage = StoredAllocationStage::Completed;
                Ok(record)
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        adapter.store.save_update(&adapter.state.lock(), &records, &[])?;
        let error = adapter.after_chunk_failure(RsSdkCurvyAdapterError::NoFunding { required: 10 }, false, chunk, &ids);
        let RsSdkCurvyAdapterError::WithProgress {
            settled, unsubmitted, ..
        } = &error
        else {
            panic!("expected WithProgress, got {error:?}");
        };
        assert_eq!(settled, &ids[..MAX_ALLOCATIONS_PER_PROOF]);
        assert_eq!(unsubmitted, &ids[MAX_ALLOCATIONS_PER_PROOF..]);
        let error: crate::errors::StrategyError =
            crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).into();
        assert!(!error.moved_no_funds(), "{error}");
        Ok(())
    }

    /// One unreadable record leaves its own id ambiguous and keeps what the other records say.
    #[tokio::test]
    async fn an_unreadable_record_leaves_only_its_own_id_ambiguous() -> anyhow::Result<()> {
        let server = relayer::http_tests::Server::new(|_, _| None).await;
        let state = RedbCurvyDepositState::in_memory()?;
        let adapter = operator_adapter(&state, server.url.clone())?;
        let key = scan_key("07", "0b")?;
        let (a, b, c) = (fixture(1), fixture(2), fixture(3));
        let mut record = StoredAllocation::new(a.deposit.id, &a.deposit.address, key, a.deposit.amount)?;
        record.stage = StoredAllocationStage::Completed;
        adapter.store.save_update(&adapter.state.lock(), &[record], &[])?;
        {
            let write = adapter.store.db.begin_write()?;
            write
                .open_table(SDK_ALLOCATIONS_TABLE)?
                .insert(id_bytes(&b.deposit.id), b"not json".to_vec())?;
            write.commit()?;
        }
        assert!(adapter.store.allocation(&id_bytes(&b.deposit.id)).is_err());

        let ids = [a.deposit.id, b.deposit.id, c.deposit.id];
        let error = adapter.with_batch_progress(RsSdkCurvyAdapterError::NoFunding { required: 10 }, &ids);
        let RsSdkCurvyAdapterError::WithProgress {
            settled, unsubmitted, ..
        } = &error
        else {
            panic!("expected WithProgress, got {error:?}");
        };
        assert_eq!(settled, &[a.deposit.id]);
        assert_eq!(unsubmitted, &[c.deposit.id]);
        Ok(())
    }

    /// `allocate` runs the batch again after a retryable error. When that run fails before its chunk loop, the
    /// deposits the first run settled stay settled and the rest keep the failure's class.
    #[tokio::test]
    async fn an_early_failure_keeps_the_settled_items() -> anyhow::Result<()> {
        for exit in EarlyExit::ALL {
            let (error, landed, rest, seen) = allocate_into_exit(exit, true).await?;
            let RsSdkCurvyAdapterError::WithProgress {
                error: failure,
                settled,
                unsubmitted,
            } = &error
            else {
                panic!("{exit:?}: expected WithProgress, got {error:?}");
            };
            assert!(exit.is_the_failure(failure), "{exit:?}: {failure:?}");
            assert_eq!(settled, &vec![landed.deposit.id], "{exit:?}");
            assert!(
                unsubmitted.is_empty(),
                "{exit:?}: the waiting deposit must not turn fund-free"
            );
            // The chain was read for the exits that need it, and by nothing but the note status.
            assert_eq!(!seen.is_empty(), exit.reads_the_chain(), "{exit:?}: {seen:?}");
            assert!(
                seen.iter().all(|query| query.contains("curvyNoteStatus")),
                "{exit:?}: {seen:?}"
            );

            let error: crate::errors::StrategyError =
                crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).into();
            assert!(
                matches!(
                    crate::pix::pools::curvy::batch_item_outcome(&error, landed.deposit.id),
                    Ok((id, ())) if id == landed.deposit.id
                ),
                "{exit:?}"
            );
            let waiting = crate::pix::pools::curvy::batch_item_outcome(&error, rest.deposit.id).unwrap_err();
            let pending = matches!(exit, EarlyExit::AmbiguousUnseen | EarlyExit::JournalledPrepared);
            assert_eq!(waiting.is_reconciliation_pending(), pending, "{exit:?}: {waiting}");
            assert!(!waiting.moved_no_funds(), "{exit:?}: {waiting}");
        }
        Ok(())
    }

    /// With nothing settled, an early failure is returned as it is.
    #[tokio::test]
    async fn an_early_failure_with_nothing_settled_stays_bare() -> anyhow::Result<()> {
        for exit in EarlyExit::ALL {
            let (error, ..) = allocate_into_exit(exit, false).await?;
            assert!(exit.is_the_failure(&error), "{exit:?}: {error:?}");
        }
        Ok(())
    }

    /// The replay fails and the real rebuild is refused by the SDK before it proves. That refusal reads fund-free
    /// on its own; behind a posted aggregation it must not.
    #[tokio::test]
    async fn a_refused_rebuild_after_a_failed_replay_is_not_fund_free() -> anyhow::Result<()> {
        let state = RedbCurvyDepositState::in_memory()?;
        let server = relayer::http_tests::Server::new(|path, body| {
            let query = body["query"].as_str().unwrap_or_default();
            Some(if path == "/protocol" {
                (200, serde_json::json!({"data":{"feeCollector":null}}))
            } else if path == "/relay/submit" {
                answer("failed", "replayed")
            } else if path.starts_with("/relay/") {
                (404, serde_json::Value::Null)
            } else if query.contains("curvyVaultFees") {
                (
                    200,
                    serde_json::json!({"data":{
                        "curvyVaultFees":{"__typename":"CurvyVaultFees","depositFee":"0","withdrawalFee":"0"},
                        "curvyAggregatorFees":{
                            "__typename":"CurvyAggregatorFees","protocolFeePerThousand":"0",
                            "commitmentFeeRoot":"0x01","feeNotePublicKey":["1","2"]
                        },
                        "curvyVaultTokenCount":{"__typename":"CurvyVaultTokenCount","count":"0"}
                    }}),
                )
            } else {
                recovery_chain_response(&body, &[], true)
            })
        })
        .await;
        let adapter = test_adapter(&state, server.url.clone())?;
        held_journal(&adapter, 2)?;
        let rest = fixture(8);
        let key = scan_key("07", "0b")?;
        let error = adapter
            .allocate_all(&[(rest.deposit.id, rest.deposit.address, key, rest.deposit.amount)])
            .await
            .unwrap_err();
        assert!(
            super::super::is_pre_submission_refusal(&error.to_string()),
            "the test did not reach the SDK's refusal: {error:?}"
        );
        assert!(!crate::pix::pools::curvy::CurvyDepositPoolError::Adapter(error.into()).moved_no_funds());
        Ok(())
    }

    /// One failed request found by intent on a row with no request id is news once, not again when another row
    /// names the same request.
    #[tokio::test]
    async fn a_failure_found_by_intent_is_news_once_even_for_another_row_with_that_id() -> anyhow::Result<()> {
        let (_state, _model, _server, adapter) = spend_adapter(
            vec![],
            |model| {
                model.by_intent = Some(answer("failed", "mid").1);
                model.mid = vec![
                    (503, serde_json::json!({"error":"unavailable"})),
                    answer("failed", "mid"),
                ];
            },
            std::time::Duration::ZERO,
        )
        .await?;
        held_journal(&adapter, 3)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[0].request_id = None;
            current.relay_aggregations[1].request_id = Some("mid".into());
            adapter.store.save(&current)?;
        }
        let builds = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..4 {
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
        }
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1);
        Ok(())
    }

    /// The attempt's own `Failed` is old news even when its row has no request id to compare (an older journal).
    #[tokio::test]
    async fn a_row_already_marked_failed_is_not_news_again() -> anyhow::Result<()> {
        for marked in [false, true] {
            let (_state, _model, _server, adapter) = spend_adapter(
                vec![],
                |model| model.by_intent = Some(answer("failed", "stuck").1),
                std::time::Duration::ZERO,
            )
            .await?;
            held_journal(&adapter, 2)?;
            {
                let mut current = adapter.state.lock();
                current.relay_aggregations[0].request_id = None;
                current.relay_aggregations[0].last_status = marked.then_some(relayer::RelayStatus::Failed);
                adapter.store.save(&current)?;
            }
            let builds = std::sync::atomic::AtomicUsize::new(0);
            for _ in 0..4 {
                assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
            }
            assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), usize::from(!marked));
        }
        Ok(())
    }

    /// An older attempt whose lookup hangs ends the scan at the deadline, and what it found before is used.
    #[tokio::test]
    async fn a_scan_out_of_time_still_uses_the_failures_it_found() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        for news_first in [false, true] {
            let state = RedbCurvyDepositState::in_memory()?;
            let store = Arc::new(RedbCurvySdkStore::new(&state)?);
            let refuse = Arc::new(AtomicBool::new(true));
            let posts = Arc::new(AtomicUsize::new(0));
            let notes = Arc::new(parking_lot::Mutex::new(Vec::<StoredNote>::new()));
            let server = relayer::http_tests::Server::concurrent({
                let (refuse, posts, notes) = (refuse.clone(), posts.clone(), notes.clone());
                move |request| {
                    let (refuse, posts, notes, store) = (refuse.clone(), posts.clone(), notes.clone(), store.clone());
                    async move {
                        let path = request.path.as_str();
                        if path == "/graphql" {
                            return Some(recovery_chain_response(&request.body, &notes.lock(), true));
                        }
                        if path == "/relay/submission/hang/status" {
                            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                            return None;
                        }
                        if path == "/relay/submission/failed/status" {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            return Some(answer("failed", "failed"));
                        }
                        if path == "/relay/submit" {
                            if refuse.load(Ordering::SeqCst) {
                                return Some((409, serde_json::json!({"error":"ConflictError","message":"active"})));
                            }
                            // Without news the replayed proof is stale, and the fresh one lands.
                            if posts.fetch_add(1, Ordering::SeqCst) == 0 && !news_first {
                                return Some(answer("failed", "replayed"));
                            }
                            *notes.lock() = store.load().unwrap().relay_aggregations.last().unwrap().emitted.clone();
                            return Some(answer("included", "fresh"));
                        }
                        Some((404, serde_json::json!({"error":"NotFoundError","message":"not found"})))
                    }
                }
            })
            .await;
            let mut adapter = test_adapter(&state, server.url.clone())?;
            adapter.relay = Some(Arc::new(relayer::RelayClient::new(
                server.url.clone(),
                std::time::Duration::from_millis(600),
            )?));
            let record = held_journal(&adapter, 3)?;
            {
                // Newest first: the second row is asked before the first.
                let mut current = adapter.state.lock();
                let (first, second) = if news_first {
                    ("hang", "failed")
                } else {
                    ("failed", "hang")
                };
                current.relay_aggregations[0].request_id = Some(first.into());
                current.relay_aggregations[1].request_id = Some(second.into());
                adapter.store.save(&current)?;
            }
            let builds = AtomicUsize::new(0);
            for _ in 0..2 {
                assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
                // The failure found before the deadline is acted on once; a hang alone is not news.
                assert_eq!(builds.load(Ordering::SeqCst), usize::from(news_first));
            }
            refuse.store(false, Ordering::SeqCst);
            reconcile_counting(&adapter, &builds).await?.unwrap();
            assert_eq!(builds.load(Ordering::SeqCst), 1);
            assert_completed(&adapter, &record)?;
        }
        Ok(())
    }

    /// Rows already `Failed` are final: the scan neither asks about them nor spends the deadline on them,
    /// and reaches the older attempt that holds the spend.
    #[tokio::test]
    async fn failed_rows_are_skipped_so_the_scan_reaches_an_older_landing() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let state = RedbCurvyDepositState::in_memory()?;
        let store = Arc::new(RedbCurvySdkStore::new(&state)?);
        let notes = Arc::new(parking_lot::Mutex::new(Vec::<StoredNote>::new()));
        let failed_asked = Arc::new(AtomicUsize::new(0));
        let server = relayer::http_tests::Server::concurrent({
            let (notes, failed_asked) = (notes.clone(), failed_asked.clone());
            move |request| {
                let (notes, failed_asked, store) = (notes.clone(), failed_asked.clone(), store.clone());
                async move {
                    let path = request.path.as_str();
                    if path == "/graphql" {
                        return Some(recovery_chain_response(&request.body, &notes.lock(), true));
                    }
                    if path == "/relay/submission/stuck/status" {
                        *notes.lock() = store.load().unwrap().relay_aggregations[0].emitted.clone();
                        return Some(answer("included", "stuck"));
                    }
                    if path.starts_with("/relay/submission/failed-") {
                        failed_asked.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        return None;
                    }
                    if path == "/relay/submit" {
                        return Some((409, serde_json::json!({"error":"ConflictError","message":"active"})));
                    }
                    Some((404, serde_json::json!({"error":"NotFoundError","message":"not found"})))
                }
            }
        })
        .await;
        let mut adapter = test_adapter(&state, server.url.clone())?;
        adapter.relay = Some(Arc::new(relayer::RelayClient::new(
            server.url.clone(),
            std::time::Duration::from_secs(3),
        )?));
        let record = held_journal(&adapter, 4)?;
        {
            // Two rows newer than the landed one are `Failed` already, and their lookups would hang.
            let mut current = adapter.state.lock();
            for (round, attempt) in current.relay_aggregations.iter_mut().enumerate().skip(1).take(2) {
                attempt.request_id = Some(format!("failed-{round}"));
                attempt.last_status = Some(relayer::RelayStatus::Failed);
            }
            adapter.store.save(&current)?;
        }
        let builds = AtomicUsize::new(0);
        reconcile_counting(&adapter, &builds).await?.unwrap();
        assert_eq!(failed_asked.load(Ordering::SeqCst), 0);
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert_completed(&adapter, &record)
    }

    #[tokio::test]
    async fn several_attempts_failing_at_once_prove_afresh_once() -> anyhow::Result<()> {
        let (_state, _model, _server, adapter) = spend_adapter(
            vec![answer("failed", "stuck")],
            |model| model.mid = vec![answer("failed", "mid")],
            std::time::Duration::ZERO,
        )
        .await?;
        held_journal(&adapter, 3)?;
        {
            let mut current = adapter.state.lock();
            current.relay_aggregations[1].request_id = Some("mid".into());
            adapter.store.save(&current)?;
        }
        let builds = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..5 {
            assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
        }
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(adapter.store.load()?.relay_aggregations.len(), 4);
        Ok(())
    }

    #[tokio::test]
    async fn a_journal_from_before_conflicts_were_recorded_heals_in_one_call() -> anyhow::Result<()> {
        let (_state, model, _server, adapter) =
            spend_adapter(vec![answer("failed", "stuck")], |_| {}, std::time::Duration::ZERO).await?;
        let record = held_journal(&adapter, 2)?;
        {
            let mut current = adapter.state.lock();
            // Written by a build that had no `conflicted` field.
            let mut json = serde_json::to_value(&*current)?;
            for attempt in json["relay_aggregations"].as_array_mut().unwrap() {
                attempt.as_object_mut().unwrap().remove("conflicted");
            }
            *current = serde_json::from_value(json)?;
            adapter.store.save(&current)?;
        }
        assert!(
            adapter
                .store
                .load()?
                .relay_aggregations
                .iter()
                .all(|attempt| attempt.conflicted)
        );
        model.lock().refuse = false;
        let builds = std::sync::atomic::AtomicUsize::new(0);
        reconcile_counting(&adapter, &builds).await?.unwrap();
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(model.lock().posts, vec!["replacement-2"], "the old proof is not posted");
        assert_completed(&adapter, &record)
    }

    #[tokio::test]
    async fn a_conflict_with_no_known_holder_keeps_the_attempt_and_posts_it_again() -> anyhow::Result<()> {
        for attempts in [1, 2] {
            let (_state, model, _server, adapter) = spend_adapter(vec![], |_| {}, std::time::Duration::ZERO).await?;
            held_journal(&adapter, attempts)?;
            if attempts == 1 {
                // Never given an id: the relayer may not have received it at all.
                let mut current = adapter.state.lock();
                current.relay_aggregations[0].request_id = None;
                adapter.store.save(&current)?;
            }
            for round in 1..=2 {
                let builds = std::sync::atomic::AtomicUsize::new(0);
                assert!(is_conflict(&reconcile_counting(&adapter, &builds).await));
                assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert_eq!(model.lock().posts.len(), round);
                let durable = adapter.store.load()?;
                assert_eq!(durable.relay_aggregations.len(), attempts);
                assert!(durable.relay_aggregations.last().unwrap().conflicted);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_full_journal_still_posts_the_newest() -> anyhow::Result<()> {
        let (_state, model, _server, adapter) =
            spend_adapter(vec![answer("failed", "stuck")], |_| {}, std::time::Duration::ZERO).await?;
        let record = held_journal(&adapter, MAX_RELAY_AGGREGATION_ATTEMPTS)?;
        model.lock().refuse = false;
        let builds = std::sync::atomic::AtomicUsize::new(0);
        reconcile_counting(&adapter, &builds).await?.unwrap();
        assert_eq!(builds.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            model.lock().posts,
            vec![format!("replacement-{}", MAX_RELAY_AGGREGATION_ATTEMPTS - 1)]
        );
        assert_completed(&adapter, &record)
    }
}
