//! Durable state of the Curvy pool: query cursors, owned notes and their commitment status, and
//! the per-SSA scan secrets — everything that must survive a restart for a deposit to remain
//! discoverable and, later, sweepable.
//!
//! The store is a [`redb`] database. Two invariants the encodings and transactions below exist
//! to keep:
//!
//! * **An ownership decision and the cursor that produced it commit together.** A crash between "this note is ours" and
//!   "advance past it" would either replay the note (harmless, the record is idempotent) or — the other way round —
//!   skip it forever. The two are one write transaction.
//! * **A scan secret is durable before its public half is ever sent.** [`generate_deposit_data`] persists the secret
//!   first and returns the public identity second, so the Entry can never hold a scan identity the Exit has already
//!   lost.
//!
//! Owned notes stay stored after commitment. Reopening the same database therefore makes them
//! available to both [`notify_deposit`] and withdrawal after a restart.
//!
//! **Secrets are sealed at rest.** The scan secrets here, and the spender identity the SDK bridge
//! keeps in the same file, are stored under a key derived from the PIX recovery password
//! (the scheme is `pix::store::sealed`'s, shared with the recovery store). The file
//! mode keeps other local users out; the sealing keeps a backup or a copied disk from being
//! spending authority over the pool's float. A database written before sealing existed is
//! sealed in place on its next open.
//!
//! Sealing in place does not erase what was there. redb is copy-on-write and leaves freed pages
//! as they were, so a migrated file can still carry the clear scan secrets and spender identity
//! in its free space, and every copy of it taken before the migration carries them outright —
//! the password protects neither. For such a file the sealing only covers what is written from
//! now on: treat its earlier copies, and the file itself, as exposing the secrets it held.
//!
//! [`generate_deposit_data`]: hopr_api::chain::DepositPool::generate_deposit_data
//! [`notify_deposit`]: hopr_api::chain::DepositPool::notify_deposit

use std::{path::Path, sync::Arc};

use blokli_client::api::types::{CurvyEventCursor, Hex32, Uint64};
use curvy_core::{
    field::{fr_from_be_32_checked, fr_to_be_32},
    witness::Note,
};
use hopr_api::{
    node::PixAddressId,
    types::{
        crypto::prelude::{BjjPublicKey, CurvyScanSecret},
        primitive::prelude::{Address, BytesRepresentable, HoprBalance, IntoEndian, U256},
    },
};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};

use super::{CommittedCurvyNote, DetectedCurvyNote, OwnedCurvyDeposit, detect::parse_curvy_note_id, sdk::unix_now};
use crate::pix::store::{
    private_db::open_private_database,
    sealed::{PasswordSlots, SEALED_32_SIZE, Sealer, UnlockError},
};

const CURSOR_TABLE: TableDefinition<u8, Vec<u8>> = TableDefinition::new("curvy_pix_cursor");
const NOTE_ID_SIZE: usize = 32;
const OWNED_NOTE_KEY_SIZE: usize = PixAddressId::SIZE + NOTE_ID_SIZE;
const OWNED_NOTES_TABLE: TableDefinition<[u8; OWNED_NOTE_KEY_SIZE], Vec<u8>> =
    TableDefinition::new("curvy_pix_owned_notes_v2");
const NOTE_SESSIONS_TABLE: TableDefinition<[u8; NOTE_ID_SIZE], [u8; PixAddressId::SIZE]> =
    TableDefinition::new("curvy_pix_note_sessions");
/// Per-SSA scan secrets, keyed by allocation and sealed under the PIX recovery password. See the module
/// docs for the ordering they rely on.
pub(super) const SCAN_SECRETS_TABLE: TableDefinition<[u8; PixAddressId::SIZE], Vec<u8>> =
    TableDefinition::new("curvy_pix_sealed_scan_secrets");
/// Where databases written before sealing kept the same secrets in the clear. Drained into
/// [`SCAN_SECRETS_TABLE`] and dropped on open.
pub(super) const LEGACY_SCAN_SECRETS_TABLE: TableDefinition<[u8; PixAddressId::SIZE], Vec<u8>> =
    TableDefinition::new("curvy_pix_scan_secrets");
/// Where a scan secret's historical replay starts, keyed by allocation id and event family. See
/// [`CurvyDepositState::replay_floor`].
const REPLAY_FLOOR_KEY_SIZE: usize = PixAddressId::SIZE + 1;
const REPLAY_FLOORS_TABLE: TableDefinition<[u8; REPLAY_FLOOR_KEY_SIZE], Vec<u8>> =
    TableDefinition::new("curvy_pix_replay_floors");
/// Where the withdrawals of each owned note went: an encoded [`NoteWithdrawal`]. A note without an
/// entry was never offered for withdrawal.
const NOTE_WITHDRAWALS_TABLE: TableDefinition<[u8; OWNED_NOTE_KEY_SIZE], [u8; NOTE_WITHDRAWAL_SIZE]> =
    TableDefinition::new("curvy_pix_note_withdrawals");
const NOTE_WITHDRAWAL_SIZE: usize = 1 + Address::SIZE;
/// The settled allocations: an encoded [`SettledSweep`] each. An entry outlives everything else the
/// store has for its allocation.
const SETTLED_SWEEPS_TABLE: TableDefinition<[u8; PixAddressId::SIZE], [u8; SETTLED_SWEEP_SIZE]> =
    TableDefinition::new("curvy_pix_settled_sweeps");
const SETTLED_SWEEP_SIZE: usize = 32 + Address::SIZE;
/// What each allocation's deposit has to be worth: an encoded [`ExpectedDeposit`].
const EXPECTED_DEPOSITS_TABLE: TableDefinition<[u8; PixAddressId::SIZE], [u8; EXPECTED_DEPOSIT_SIZE]> =
    TableDefinition::new("curvy_pix_announced_deposits");
const EXPECTED_DEPOSIT_SIZE: usize = 72;
/// Since when, in Unix seconds, each allocation with a scan secret and no announced amount is
/// waited for.
const UNANNOUNCED_TABLE: TableDefinition<[u8; PixAddressId::SIZE], u64> =
    TableDefinition::new("curvy_pix_unannounced_since");
/// How long a deposit is waited for, counted from when its amount was first announced, or from when
/// the store first knew of an allocation whose amount never was. What arrived until then counts as
/// the whole deposit, so an underpaid allocation can be settled.
pub const DEPOSIT_COMPLETION_WINDOW: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
/// How many blocks [`unanchored_before`] moves a position back: a new allocation's pending replay
/// floor sits this far before the pending cursor, and a cursor whose block was reorganised away is
/// rescanned from this far before it, so that a reorganisation cannot place an event just before
/// either.
const REPLAY_FLOOR_REORG_MARGIN: u64 = 64;
const KDF_SALT_TABLE: TableDefinition<u8, [u8; 16]> = TableDefinition::new("curvy_pix_kdf_salt");
const KDF_VERIFIER_TABLE: TableDefinition<u8, [u8; SEALED_32_SIZE]> = TableDefinition::new("curvy_pix_kdf_verifier");
const PASSWORD_SLOTS: PasswordSlots = PasswordSlots {
    salt: KDF_SALT_TABLE,
    verifier: KDF_VERIFIER_TABLE,
    verifier_plaintext: *b"hopr-pix-curvy-state-db-verifier",
    verifier_aad: b"curvy-pix:verifier",
};
/// The slot a scan secret is sealed into: this tag followed by the allocation id.
const SCAN_SECRET_AAD_TAG: &[u8] = b"curvy-pix:scan-secret:";
/// The slot the SDK bridge seals the node's spender identity into.
pub(super) const SPENDER_AAD: &[u8] = b"curvy-pix:spender";
/// Password every test store is opened with.
#[cfg(test)]
pub(super) const TEST_PASSWORD: &str = "curvy test state password";
const PENDING_CURSOR_KEY: u8 = 0;
const COMMITTED_CURSOR_KEY: u8 = 1;
const CURSOR_SIZE_WITHOUT_HASH: usize = 32;
const OWNED_NOTE_VERSION: u8 = 1;
const OWNED_NOTE_SIZE: usize = 344;

/// Persistent state errors for the Curvy lifecycle tracker.
#[derive(Debug, thiserror::Error)]
pub enum CurvyStateError {
    #[error("Curvy PIX state database error: {0}")]
    Database(String),
    #[error("corrupt Curvy PIX state: {0}")]
    Corrupt(String),
    #[error("the configured password does not match the Curvy PIX state database")]
    WrongPassword,
    #[error("the system clock is set before 1970")]
    UnusableClock,
}

fn state_db_error(error: impl std::fmt::Display) -> CurvyStateError {
    CurvyStateError::Database(error.to_string())
}

/// A position a reorg margin of blocks before `cursor`, without a block anchor; `None` (genesis)
/// when the cursor is within the margin of genesis.
///
/// The event item index is kept. A chain-position source (Blokli) orders by block first, so it
/// re-reads every event of the margin, the old position's replacements included. Curvy's indexer
/// reads a committed cursor as that leaf index alone and serves finalized checkpoints only, so it
/// resumes exactly where it was, rather than re-reading the tree or skipping its first leaf.
pub(super) fn unanchored_before(cursor: &CurvyEventCursor) -> Result<Option<CurvyEventCursor>, CurvyStateError> {
    let block = cursor_component(&cursor.block, "block")?;
    let item = cursor_component(&cursor.event_item_index, "event item index")?;
    Ok((block > REPLAY_FLOOR_REORG_MARGIN)
        .then(|| CurvyEventCursor::new(block - REPLAY_FLOOR_REORG_MARGIN, 0, 0, item)))
}

fn replay_floor_key(id: &PixAddressId, kind: CurvyEventKind) -> [u8; REPLAY_FLOOR_KEY_SIZE] {
    let mut key = [0_u8; REPLAY_FLOOR_KEY_SIZE];
    key[..PixAddressId::SIZE].copy_from_slice(&id_bytes(id));
    key[PixAddressId::SIZE] = kind.cursor_key();
    key
}

fn scan_secret_aad(id: &PixAddressId) -> Vec<u8> {
    [SCAN_SECRET_AAD_TAG, id.as_ref()].concat()
}

/// The fixed-size encoding of an allocation id, as the tables key on it.
pub(super) fn id_bytes(id: &PixAddressId) -> [u8; PixAddressId::SIZE] {
    let mut bytes = [0u8; PixAddressId::SIZE];
    bytes.copy_from_slice(id.as_ref());
    bytes
}

/// Independently checkpointed Curvy event families.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurvyEventKind {
    /// Pending notes that still require local ownership detection.
    Pending,
    /// Committed notes that are correlated against retained owned IDs.
    Committed,
}

impl CurvyEventKind {
    fn cursor_key(self) -> u8 {
        match self {
            Self::Pending => PENDING_CURSOR_KEY,
            Self::Committed => COMMITTED_CURSOR_KEY,
        }
    }
}

pub(super) fn cursor_component(value: &Uint64, name: &str) -> Result<u64, CurvyStateError> {
    value
        .0
        .parse()
        .map_err(|error| CurvyStateError::Corrupt(format!("invalid Curvy cursor {name}: {error}")))
}

fn encode_cursor(cursor: &CurvyEventCursor) -> Result<Vec<u8>, CurvyStateError> {
    let mut encoded =
        Vec::with_capacity(CURSOR_SIZE_WITHOUT_HASH + cursor.block_hash.as_ref().map_or(0, |hash| hash.0.len()));
    encoded.extend_from_slice(&cursor_component(&cursor.block, "block")?.to_be_bytes());
    encoded.extend_from_slice(&cursor_component(&cursor.transaction_index, "transaction index")?.to_be_bytes());
    encoded.extend_from_slice(&cursor_component(&cursor.log_index, "log index")?.to_be_bytes());
    encoded.extend_from_slice(&cursor_component(&cursor.event_item_index, "event item index")?.to_be_bytes());
    if let Some(hash) = &cursor.block_hash {
        encoded.extend_from_slice(hash.0.as_bytes());
    }
    Ok(encoded)
}

fn decode_cursor(encoded: &[u8]) -> Result<CurvyEventCursor, CurvyStateError> {
    if encoded.len() < CURSOR_SIZE_WITHOUT_HASH {
        return Err(CurvyStateError::Corrupt(format!(
            "Curvy cursor has {} bytes, expected at least {CURSOR_SIZE_WITHOUT_HASH}",
            encoded.len()
        )));
    }
    let read_u64 = |offset: usize| {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&encoded[offset..offset + 8]);
        u64::from_be_bytes(bytes)
    };
    let mut cursor = CurvyEventCursor::new(read_u64(0), read_u64(8), read_u64(16), read_u64(24));
    if encoded.len() > CURSOR_SIZE_WITHOUT_HASH {
        cursor.block_hash = Some(Hex32(
            String::from_utf8(encoded[CURSOR_SIZE_WITHOUT_HASH..].to_vec())
                .map_err(|error| CurvyStateError::Corrupt(format!("cursor block hash is not UTF-8: {error}")))?,
        ));
    }
    Ok(cursor)
}

#[derive(Clone)]
struct StoredOwnedNote {
    detected: DetectedCurvyNote,
    committed: bool,
    leaf_index: Option<u64>,
}

fn encode_note_field(encoded: &mut Vec<u8>, value: &curvy_core::Fr) {
    encoded.extend_from_slice(&fr_to_be_32(value));
}

fn decode_note_field(encoded: &[u8], offset: &mut usize, name: &str) -> Result<curvy_core::Fr, CurvyStateError> {
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&encoded[*offset..*offset + 32]);
    *offset += 32;
    fr_from_be_32_checked(&bytes)
        .ok_or_else(|| CurvyStateError::Corrupt(format!("owned-note {name} is not a canonical BN254 field element")))
}

fn encode_owned_note(note: &StoredOwnedNote) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(OWNED_NOTE_SIZE);
    encoded.push(OWNED_NOTE_VERSION);
    encoded.extend_from_slice(&id_bytes(&note.detected.deposit.id));
    encoded.extend_from_slice(note.detected.deposit.address.as_ref());
    encoded.extend_from_slice(&note.detected.deposit.amount.amount().to_be_bytes());
    encode_note_field(&mut encoded, &note.detected.note.amount);
    encode_note_field(&mut encoded, &note.detected.note.token);
    encode_note_field(&mut encoded, &note.detected.note.owner_pub.0);
    encode_note_field(&mut encoded, &note.detected.note.owner_pub.1);
    encode_note_field(&mut encoded, &note.detected.note.shared_secret);
    encode_note_field(&mut encoded, &note.detected.note.ephemeral_key.0);
    encode_note_field(&mut encoded, &note.detected.note.ephemeral_key.1);
    encode_note_field(&mut encoded, &note.detected.note.view_tag);
    encoded.push(u8::from(note.committed));
    encoded.extend_from_slice(&note.leaf_index.unwrap_or(u64::MAX).to_be_bytes());
    encoded
}

fn decode_owned_note(encoded: &[u8]) -> Result<StoredOwnedNote, CurvyStateError> {
    if encoded.len() != OWNED_NOTE_SIZE {
        return Err(CurvyStateError::Corrupt(format!(
            "owned-note record has {} bytes, expected {OWNED_NOTE_SIZE}",
            encoded.len()
        )));
    }

    if encoded[0] != OWNED_NOTE_VERSION {
        return Err(CurvyStateError::Corrupt(format!(
            "unsupported owned-note record version {}",
            encoded[0]
        )));
    }

    let id = PixAddressId::try_from(&encoded[1..1 + PixAddressId::SIZE])
        .map_err(|error| CurvyStateError::Corrupt(format!("invalid PIX allocation ID: {error}")))?;
    let address_offset = 1 + PixAddressId::SIZE;
    let amount_offset = address_offset + 32;
    let address = BjjPublicKey::try_from(&encoded[address_offset..amount_offset])
        .map_err(|error| CurvyStateError::Corrupt(format!("invalid BJJ address: {error}")))?;
    let fields_offset = amount_offset + 32;
    let amount = HoprBalance::from(U256::from_be_bytes(&encoded[amount_offset..fields_offset]));
    let mut offset = fields_offset;
    let note = Note {
        amount: decode_note_field(encoded, &mut offset, "amount")?,
        token: decode_note_field(encoded, &mut offset, "token")?,
        owner_pub: (
            decode_note_field(encoded, &mut offset, "owner x")?,
            decode_note_field(encoded, &mut offset, "owner y")?,
        ),
        shared_secret: decode_note_field(encoded, &mut offset, "shared secret")?,
        ephemeral_key: (
            decode_note_field(encoded, &mut offset, "ephemeral key x")?,
            decode_note_field(encoded, &mut offset, "ephemeral key y")?,
        ),
        view_tag: decode_note_field(encoded, &mut offset, "view tag")?,
    };
    let committed = match encoded[offset] {
        0 => false,
        1 => true,
        value => {
            return Err(CurvyStateError::Corrupt(format!(
                "invalid owned-note committed flag {value}"
            )));
        }
    };
    let mut leaf_index_bytes = [0_u8; 8];
    leaf_index_bytes.copy_from_slice(&encoded[offset + 1..offset + 9]);
    let raw_leaf_index = u64::from_be_bytes(leaf_index_bytes);
    let leaf_index = (raw_leaf_index != u64::MAX).then_some(raw_leaf_index);
    if committed != leaf_index.is_some() {
        return Err(CurvyStateError::Corrupt(
            "owned-note commitment flag and leaf index disagree".to_owned(),
        ));
    }

    Ok(StoredOwnedNote {
        detected: DetectedCurvyNote {
            deposit: OwnedCurvyDeposit { id, address, amount },
            note,
        },
        committed,
        leaf_index,
    })
}

pub(super) fn note_id_key(note_id: &str) -> Result<[u8; NOTE_ID_SIZE], CurvyStateError> {
    parse_curvy_note_id(note_id)
        .map(|note_id| fr_to_be_32(&note_id.into_inner()))
        .map_err(|error| CurvyStateError::Corrupt(error.to_string()))
}

fn owned_note_key(id: &PixAddressId, note_id: &str) -> Result<[u8; OWNED_NOTE_KEY_SIZE], CurvyStateError> {
    let mut key = [0_u8; OWNED_NOTE_KEY_SIZE];
    key[..PixAddressId::SIZE].copy_from_slice(&id_bytes(id));
    key[PixAddressId::SIZE..].copy_from_slice(&note_id_key(note_id)?);
    Ok(key)
}

/// What an allocation's deposit has to be worth, and since when it is waited for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExpectedDeposit {
    /// The deposit address it was announced for.
    address: [u8; 32],
    /// The highest amount announced.
    total: U256,
    /// When that amount was first announced, in Unix seconds.
    announced_at: u64,
}

impl ExpectedDeposit {
    fn encode(&self) -> [u8; EXPECTED_DEPOSIT_SIZE] {
        let mut encoded = [0_u8; EXPECTED_DEPOSIT_SIZE];
        encoded[..32].copy_from_slice(&self.address);
        encoded[32..64].copy_from_slice(&self.total.to_be_bytes());
        encoded[64..].copy_from_slice(&self.announced_at.to_be_bytes());
        encoded
    }

    fn decode(encoded: &[u8; EXPECTED_DEPOSIT_SIZE]) -> Self {
        let mut address = [0_u8; 32];
        address.copy_from_slice(&encoded[..32]);
        let mut announced_at = [0_u8; 8];
        announced_at.copy_from_slice(&encoded[64..]);
        Self {
            address,
            total: U256::from_be_bytes(&encoded[32..64]),
            announced_at: u64::from_be_bytes(announced_at),
        }
    }

    /// What is expected of the deposit at `now`.
    fn at(&self, now: Option<u64>) -> ExpectedAmount {
        if is_waited_for(self.announced_at, now) {
            ExpectedAmount::AtLeast(HoprBalance::from(self.total))
        } else {
            ExpectedAmount::Elapsed
        }
    }
}

/// Whether [`DEPOSIT_COMPLETION_WINDOW`], started at `since`, is still open at `now`. It is for a
/// start in the future and without a usable clock: giving up too early loses the rest of a
/// deposit, giving up late only repeats a sweep.
fn is_waited_for(since: u64, now: Option<u64>) -> bool {
    now.is_none_or(|now| now.saturating_sub(since) < DEPOSIT_COMPLETION_WINDOW.as_secs())
}

/// What the notes of an allocation have to be worth before it can count as swept. See
/// [`CurvyDepositState::expected_amount`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedAmount {
    /// No amount was announced, so notes may be missing without anyone knowing. The allocation
    /// cannot count as swept yet.
    Unknown,
    /// The deposit was announced to be worth at least this much.
    AtLeast(HoprBalance),
    /// [`DEPOSIT_COMPLETION_WINDOW`] has passed: what arrived counts as the whole deposit.
    Elapsed,
}

impl ExpectedAmount {
    /// The announced amount still waited for; zero if there is none.
    pub fn announced(&self) -> HoprBalance {
        match self {
            Self::AtLeast(amount) => *amount,
            Self::Unknown | Self::Elapsed => HoprBalance::zero(),
        }
    }
}

/// What [`CurvyDepositState::settle_sweep`] found an allocation to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettleOutcome {
    /// Swept to the destination, and settled now.
    Settled,
    /// Not empty: it owns another note with value, or its deposit is or may be incomplete.
    Open,
    /// Empty, but not every spent note is known to have gone to the destination.
    PaidElsewhere,
}

/// Whose allocation was settled, and where its notes went. See
/// [`CurvyDepositState::settled_sweep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettledSweep {
    /// The deposit address, whose key signed the withdrawals.
    pub owner: BjjPublicKey,
    /// The destination of every withdrawal.
    pub dst: Address,
}

impl SettledSweep {
    fn encode(&self) -> [u8; SETTLED_SWEEP_SIZE] {
        let mut encoded = [0_u8; SETTLED_SWEEP_SIZE];
        encoded[..32].copy_from_slice(self.owner.as_ref());
        encoded[32..].copy_from_slice(self.dst.as_ref());
        encoded
    }

    fn decode(encoded: &[u8; SETTLED_SWEEP_SIZE]) -> Result<Self, CurvyStateError> {
        Ok(Self {
            owner: BjjPublicKey::try_from(&encoded[..32])
                .map_err(|error| CurvyStateError::Corrupt(format!("invalid settled BJJ address: {error}")))?,
            dst: decode_destination(&encoded[32..])?,
        })
    }
}

fn decode_destination(encoded: &[u8]) -> Result<Address, CurvyStateError> {
    Address::try_from(encoded)
        .map_err(|error| CurvyStateError::Corrupt(format!("invalid withdrawal destination: {error}")))
}

/// What is known of the withdrawals of one owned note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoteWithdrawal {
    /// Every withdrawal that may have been submitted goes to this destination.
    Attempted(Address),
    /// Where one that landed went is not known: withdrawals to different destinations may have been
    /// submitted, or one by a version that kept no record of them.
    Unknown,
    /// One to this destination has landed.
    Landed(Address),
}

impl NoteWithdrawal {
    fn encode(&self) -> [u8; NOTE_WITHDRAWAL_SIZE] {
        let (tag, dst) = match self {
            Self::Attempted(dst) => (0, Some(dst)),
            Self::Unknown => (1, None),
            Self::Landed(dst) => (2, Some(dst)),
        };
        let mut encoded = [0_u8; NOTE_WITHDRAWAL_SIZE];
        encoded[0] = tag;
        if let Some(dst) = dst {
            encoded[1..].copy_from_slice(dst.as_ref());
        }
        encoded
    }

    fn decode(encoded: &[u8; NOTE_WITHDRAWAL_SIZE]) -> Result<Self, CurvyStateError> {
        match encoded[0] {
            0 => decode_destination(&encoded[1..]).map(Self::Attempted),
            1 => Ok(Self::Unknown),
            2 => decode_destination(&encoded[1..]).map(Self::Landed),
            tag => Err(CurvyStateError::Corrupt(format!("invalid note withdrawal tag {tag}"))),
        }
    }

    /// This, once another withdrawal to `dst` may be submitted.
    fn and_attempted(self, dst: &Address) -> Self {
        match self {
            Self::Attempted(earlier) if earlier != *dst => Self::Unknown,
            known => known,
        }
    }

    /// Whether the note, if it is spent, went to `dst`.
    fn paid(&self, dst: &Address) -> bool {
        matches!(self, Self::Attempted(to) | Self::Landed(to) if to == dst)
    }
}

fn warn_settled(note_id: &str, note: &DetectedCurvyNote) {
    tracing::warn!(
        %note_id,
        allocation = ?note.deposit.id,
        amount = %note.deposit.amount,
        "a Curvy PIX note arrived for an allocation that is already settled; it is not recorded"
    );
}

/// The note id in an [`owned_note_key`], as `0x` and 64 hex digits.
fn note_id_of(key: &[u8; OWNED_NOTE_KEY_SIZE]) -> String {
    format!("0x{}", const_hex::encode(&key[PixAddressId::SIZE..]))
}

fn session_note_range(id: &PixAddressId) -> ([u8; OWNED_NOTE_KEY_SIZE], [u8; OWNED_NOTE_KEY_SIZE]) {
    let mut start = [0_u8; OWNED_NOTE_KEY_SIZE];
    let mut end = [u8::MAX; OWNED_NOTE_KEY_SIZE];
    let id = id_bytes(id);
    start[..PixAddressId::SIZE].copy_from_slice(&id);
    end[..PixAddressId::SIZE].copy_from_slice(&id);
    (start, end)
}

/// Storage used by the Curvy pool for crash-safe query resumption, note correlation and scan
/// secrets.
///
/// ```
/// # use hopr_strategy::pix::pools::curvy::{CurvyDepositState, CurvyEventKind, RedbCurvyDepositState};
/// fn resume_from(state: &impl CurvyDepositState) -> anyhow::Result<()> {
///     // `None` until the first page of notes has been recorded: scanning starts from genesis.
///     match state.cursor(CurvyEventKind::Committed)? {
///         Some(cursor) => println!("resuming committed notes after {cursor:?}"),
///         None => println!("scanning committed notes from the start"),
///     }
///     Ok(())
/// }
///
/// let dir = tempfile::tempdir()?;
/// resume_from(&RedbCurvyDepositState::open(
///     dir.path().join("curvy-pix.redb"),
///     "correct horse battery",
/// )?)?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub trait CurvyDepositState: Send + Sync + 'static {
    fn cursor(&self, kind: CurvyEventKind) -> Result<Option<CurvyEventCursor>, CurvyStateError>;

    /// Records an owned candidate and advances the cursor atomically.
    fn record_owned_candidate(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<(), CurvyStateError>;

    /// Records an owned candidate, returning `true` only when it was not already present.
    ///
    /// A first insert writes `note` and advances the pending cursor to `cursor`, and returns
    /// `true`. A duplicate writes nothing and does not advance the cursor, and returns `false`.
    ///
    /// So does a note of an allocation without a [`scan_secret`](Self::scan_secret): the
    /// allocation has been settled by [`settle_sweep`](Self::settle_sweep), and its key is gone.
    /// The checks and the insert must be atomic, since a sweep can settle the allocation while the
    /// watcher records a note for it.
    ///
    /// # Examples
    ///
    /// ```
    /// # use blokli_client::api::types::CurvyEventCursor;
    /// # use hopr_api::node::PixAddressId;
    /// # use hopr_api::types::crypto::prelude::{BjjPublicKey, Bn254Keypair, CurvyScanSecret, PublicKey};
    /// # use hopr_api::types::primitive::prelude::{BytesRepresentable, HoprBalance};
    /// # use hopr_strategy::pix::pools::curvy::{
    /// #     CurvyDepositState, DetectedCurvyNote, OwnedCurvyDeposit, RedbCurvyDepositState,
    /// # };
    /// let dir = tempfile::tempdir()?;
    /// let state = RedbCurvyDepositState::open(dir.path().join("curvy-pix.redb"), "correct horse battery")?;
    /// let id = PixAddressId::try_from(&[7u8; PixAddressId::SIZE][..])?;
    /// let mut secret = [0u8; 32];
    /// secret[31] = 1;
    /// let address = BjjPublicKey::from_privkey(&secret)?;
    /// let note = DetectedCurvyNote {
    ///     deposit: OwnedCurvyDeposit {
    ///         id,
    ///         address,
    ///         amount: HoprBalance::zero(),
    ///     },
    ///     note: curvy_core::witness::Note {
    ///         amount: curvy_core::Fr::from(10u64),
    ///         token: curvy_core::Fr::from(4u64),
    ///         owner_pub: (curvy_core::Fr::from(1u64), curvy_core::Fr::from(2u64)),
    ///         shared_secret: curvy_core::Fr::from(3u64),
    ///         ephemeral_key: (curvy_core::Fr::from(4u64), curvy_core::Fr::from(5u64)),
    ///         view_tag: curvy_core::Fr::from(6u64),
    ///     },
    /// };
    /// // The allocation's scan secret is stored before anyone can pay it.
    /// let scan_secret = CurvyScanSecret::new(
    ///     Bn254Keypair::from_secret_be(&secret)?,
    ///     PublicKey::from_privkey(&secret)?,
    /// );
    /// state.store_scan_secret(&id, &scan_secret)?;
    /// let note_id = "0x0000000000000000000000000000000000000000000000000000000000000001";
    /// let cursor = CurvyEventCursor::new(1, 0, 0, 0);
    /// assert!(state.record_owned_candidate_if_new(note_id, note.clone(), &cursor)?);
    /// assert!(!state.record_owned_candidate_if_new(note_id, note, &cursor)?);
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    fn record_owned_candidate_if_new(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<bool, CurvyStateError>;

    /// Marks a known note committed and advances the cursor atomically.
    fn record_completion(
        &self,
        note_id: &str,
        leaf_index: u64,
        cursor: &CurvyEventCursor,
    ) -> Result<Option<CommittedCurvyNote>, CurvyStateError>;

    /// Advances past an event which does not belong to this node.
    fn advance_cursor(&self, kind: CurvyEventKind, cursor: &CurvyEventCursor) -> Result<(), CurvyStateError>;

    /// Returns the total value of all committed notes owned by one PIX allocation.
    fn committed_amount(&self, id: &PixAddressId) -> Result<HoprBalance, CurvyStateError>;

    /// Loads complete committed notes for a reconstructed PIX allocation.
    fn committed_notes(&self, id: &PixAddressId) -> Result<Vec<CommittedCurvyNote>, CurvyStateError>;

    /// Whether the PIX allocation `id` owns a note with value, committed or not, other than
    /// `note_ids`.
    ///
    /// Must answer from one consistent view of the store, so that a note committing meanwhile is
    /// always counted.
    fn owns_value_besides(&self, id: &PixAddressId, note_ids: &[String]) -> Result<bool, CurvyStateError>;

    /// Remembers that the deposit of `id` to `address` is announced to be worth at least `amount`.
    ///
    /// Only an amount above the one stored before changes anything: it replaces that amount and
    /// restarts [`DEPOSIT_COMPLETION_WINDOW`]. Another address than the one stored before is an
    /// error.
    ///
    /// Returns `false` and stores nothing if the allocation has no
    /// [`scan_secret`](Self::scan_secret), as after [`settle_sweep`](Self::settle_sweep). The
    /// checks and the write must be atomic.
    fn store_expected_amount(
        &self,
        id: &PixAddressId,
        address: &BjjPublicKey,
        amount: HoprBalance,
    ) -> Result<bool, CurvyStateError>;

    /// What the notes of `id` have to be worth, spent ones included, before the allocation can
    /// count as swept: the highest amount given to
    /// [`store_expected_amount`](Self::store_expected_amount).
    ///
    /// [`ExpectedAmount::Unknown`] if no amount was stored, also for an allocation from before
    /// amounts were stored. Either answer becomes [`ExpectedAmount::Elapsed`] once
    /// [`DEPOSIT_COMPLETION_WINDOW`] has passed.
    fn expected_amount(&self, id: &PixAddressId) -> Result<ExpectedAmount, CurvyStateError>;

    /// Settles a landed sweep of `id` to `dst`, whose spent notes are `spent_note_ids` and belong to
    /// `owner`.
    ///
    /// Returns [`SettleOutcome::Open`] unless the allocation is empty: it owns no other note with
    /// value, committed or not, and its spent notes are worth its
    /// [`expected_amount`](Self::expected_amount), which must not be [`ExpectedAmount::Unknown`].
    /// Returns [`SettleOutcome::PaidElsewhere`] for an empty allocation if a spent note with value
    /// is not known to have gone to `dst`: by [`mark_spent`](Self::mark_spent), or because every
    /// [`record_withdrawal`](Self::record_withdrawal) of it names `dst`.
    ///
    /// Otherwise returns [`SettleOutcome::Settled`] and removes everything the store has for the
    /// allocation: its notes, its scan secret, its replay floors and its expected amount. What
    /// stays is the answer of [`settled_sweep`](Self::settled_sweep). With the other outcomes
    /// nothing is removed: the spent notes tell a retry what has landed.
    ///
    /// The checks, the removal and the record must be atomic: the recovery key is deleted once this
    /// has settled the allocation, so a note that is recorded in between is lost.
    ///
    /// ```
    /// # use hopr_api::node::PixAddressId;
    /// # use hopr_api::types::crypto::prelude::{BjjPublicKey, Bn254Keypair, CurvyScanSecret, PublicKey};
    /// # use hopr_api::types::primitive::prelude::{Address, BytesRepresentable, HoprBalance};
    /// # use hopr_strategy::pix::pools::curvy::{
    /// #     CurvyDepositState, ExpectedAmount, RedbCurvyDepositState, SettleOutcome,
    /// # };
    /// let dir = tempfile::tempdir()?;
    /// let state = RedbCurvyDepositState::open(dir.path().join("curvy-pix.redb"), "correct horse battery")?;
    /// let id = PixAddressId::try_from(&[7u8; PixAddressId::SIZE][..])?;
    /// let mut secret = [0u8; 32];
    /// secret[31] = 1;
    /// let address = BjjPublicKey::from_privkey(&secret)?;
    /// let scan_secret = CurvyScanSecret::new(
    ///     Bn254Keypair::from_secret_be(&secret)?,
    ///     PublicKey::from_privkey(&secret)?,
    /// );
    /// state.store_scan_secret(&id, &scan_secret)?;
    ///
    /// // The deposit is announced, and a withdrawal of a note lands that the store does not hold.
    /// assert_eq!(state.expected_amount(&id)?, ExpectedAmount::Unknown);
    /// assert!(state.store_expected_amount(&id, &address, HoprBalance::new_base(1))?);
    /// assert_eq!(
    ///     state.expected_amount(&id)?,
    ///     ExpectedAmount::AtLeast(HoprBalance::new_base(1))
    /// );
    /// let spent = ["0x0000000000000000000000000000000000000000000000000000000000000001".to_owned()];
    /// let safe = Address::from([9u8; 20]);
    /// state.record_withdrawal(&id, &spent, &safe)?;
    /// assert!(state.marked_spent(&id)?.is_empty());
    /// state.mark_spent(&id, &spent, &safe)?;
    /// assert_eq!(state.marked_spent(&id)?, spent);
    /// assert!(!state.owns_value_besides(&id, &spent)?);
    ///
    /// // The notes in the store are not worth the deposit yet, so the allocation stays open.
    /// assert_eq!(state.settle_sweep(&id, &spent, &address, &safe)?, SettleOutcome::Open);
    /// assert!(state.scan_secret(&id)?.is_some());
    /// assert!(state.settled_sweep(&id)?.is_none());
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    fn settle_sweep(
        &self,
        id: &PixAddressId,
        spent_note_ids: &[String],
        owner: &BjjPublicKey,
        dst: &Address,
    ) -> Result<SettleOutcome, CurvyStateError>;

    /// How `id` was settled by [`settle_sweep`](Self::settle_sweep), or `None` if it was not. Tells
    /// a sweep that is repeated for a settled allocation from one whose notes are not known.
    ///
    /// Kept until [`store_scan_secret`](Self::store_scan_secret) puts the id to use again.
    fn settled_sweep(&self, id: &PixAddressId) -> Result<Option<SettledSweep>, CurvyStateError>;

    /// Remembers that a withdrawal of the notes `note_ids` of `id` to `dst` may be submitted from
    /// now on. Must be durable before it is: if its outcome is lost, this tells where a note went
    /// that turns out to be spent.
    fn record_withdrawal(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError>;

    /// Remembers that a withdrawal of the notes `note_ids` of `id` to `dst` has landed.
    ///
    /// They stay in the store until [`settle_sweep`](Self::settle_sweep) removes them, but are not
    /// withdrawn again, even before the index reports them as spent.
    fn mark_spent(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError>;

    /// The ids (`0x`-prefixed 32-byte hex) of the notes of `id` marked by
    /// [`mark_spent`](Self::mark_spent).
    fn marked_spent(&self, id: &PixAddressId) -> Result<Vec<String>, CurvyStateError>;

    /// The ids (`0x`-prefixed 32-byte hex) of every note this store believes it owns.
    fn owned_note_ids(&self) -> Result<Vec<String>, CurvyStateError>;

    /// Persists the Exit-side scan secret for `id`, generated with the deposit data for that
    /// allocation. Must be durable before the public half leaves the node.
    ///
    /// The allocation can be paid from then on, so it no longer counts as settled: the
    /// [`settled_sweep`](Self::settled_sweep) of an earlier use of the id is removed with the same
    /// write.
    fn store_scan_secret(&self, id: &PixAddressId, secret: &CurvyScanSecret) -> Result<(), CurvyStateError>;

    /// The scan secret stored for `id`, if [`store_scan_secret`](Self::store_scan_secret) ran.
    fn scan_secret(&self, id: &PixAddressId) -> Result<Option<CurvyScanSecret>, CurvyStateError>;

    /// Forgets the scan secret and the expected amount for `id`, once nothing can arrive for it
    /// any more.
    fn remove_scan_secret(&self, id: &PixAddressId) -> Result<(), CurvyStateError>;

    /// Where a historical replay for `id` has to start in the `kind` family: no later than the
    /// position the shared cursor had when the allocation's scan secret was first stored, since
    /// no note for it can predate that. `None` means "replay from genesis", which is also what
    /// the default answers (allocations stored before floors existed, and stores that do not
    /// keep them).
    ///
    /// ```
    /// # use hopr_api::node::PixAddressId;
    /// # use hopr_api::types::primitive::prelude::BytesRepresentable;
    /// # use hopr_strategy::pix::pools::curvy::{CurvyDepositState, CurvyEventKind, RedbCurvyDepositState};
    /// let dir = tempfile::tempdir()?;
    /// let state = RedbCurvyDepositState::open(dir.path().join("curvy-pix.redb"), "correct horse battery")?;
    /// // No scan secret was stored for this allocation: its replay starts at genesis.
    /// let id = PixAddressId::try_from(&[7u8; PixAddressId::SIZE][..])?;
    /// assert_eq!(state.replay_floor(&id, CurvyEventKind::Pending)?, None);
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    fn replay_floor(
        &self,
        id: &PixAddressId,
        kind: CurvyEventKind,
    ) -> Result<Option<CurvyEventCursor>, CurvyStateError> {
        let _ = (id, kind);
        Ok(None)
    }

    /// Drops everything that describes a particular chain — cursors, notes, withdrawals, scan secrets,
    /// expected amounts and settled sweeps — so the store can be reused against a chain that knows none of it. See
    /// [`CurvyDepositPool`](super::CurvyDepositPool) for when that is decided.
    fn wipe_chain_state(&self) -> Result<(), CurvyStateError>;
}

/// Redb-backed Curvy lifecycle state.
pub struct RedbCurvyDepositState {
    db: Arc<redb::Database>,
    sealer: Sealer,
}

impl RedbCurvyDepositState {
    /// Opens (or creates) the durable note store at a node-stable path, sealed under `password`.
    ///
    /// The path must be reused across restarts; an ephemeral path loses the private note state
    /// that makes committed deposits sweepable. The password must be the one the file was first
    /// opened with, or this fails with [`CurvyStateError::WrongPassword`]; a database written
    /// before sealing existed adopts the password of this open and has its secrets sealed in
    /// place.
    ///
    /// ```
    /// # use hopr_strategy::pix::pools::curvy::{CurvyDepositState, CurvyEventKind, RedbCurvyDepositState};
    /// let dir = tempfile::tempdir()?;
    /// // In a node, a path derived from its identity, so a restart reopens the same file.
    /// let path = dir
    ///     .path()
    ///     .join("curvy-pix-0x0000000000000000000000000000000000000001.redb");
    /// let state = RedbCurvyDepositState::open(&path, "correct horse battery")?;
    /// assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);
    /// drop(state);
    /// // Reopening finds the same store rather than a fresh one.
    /// let state = RedbCurvyDepositState::open(&path, "correct horse battery")?;
    /// assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Self, CurvyStateError> {
        let db = open_private_database(path).map_err(state_db_error)?;
        let sealer = PASSWORD_SLOTS.unlock(&db, password).map_err(|error| match error {
            UnlockError::WrongPassword => CurvyStateError::WrongPassword,
            other => state_db_error(other),
        })?;
        let state = Self::with_database(db, sealer)?;
        state.seal_legacy_scan_secrets()?;
        state.wait_for_unannounced_deposits()?;
        Ok(state)
    }

    #[cfg(test)]
    pub(super) fn in_memory() -> Result<Self, CurvyStateError> {
        let db = redb::Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(state_db_error)?;
        Self::with_database(db, Sealer::random())
    }

    /// Removes the notes `note_ids` of `id`, as if they had never been found.
    #[cfg(test)]
    pub(super) fn forget_notes(&self, id: &PixAddressId, note_ids: &[String]) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        Self::remove_notes_tx(&write, id, note_ids)?;
        write.commit().map_err(state_db_error)
    }

    /// Leaves the store as a version that kept no announcements would have written it.
    #[cfg(test)]
    pub(super) fn forget_announcements(&self) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        write.delete_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
        write.delete_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
        write.commit().map_err(state_db_error)
    }

    /// Leaves the store as a version that kept no withdrawals would have written it.
    #[cfg(test)]
    pub(super) fn forget_withdrawals(&self) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        write.delete_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
        write.delete_table(SETTLED_SWEEPS_TABLE).map_err(state_db_error)?;
        write.commit().map_err(state_db_error)
    }

    /// Moves every announcement, and every wait for one, `by` into the past.
    #[cfg(test)]
    pub(super) fn backdate_expected_deposits(&self, by: std::time::Duration) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        {
            let mut unannounced = write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
            let since = unannounced
                .iter()
                .map_err(state_db_error)?
                .map(|entry| {
                    entry
                        .map(|(key, since)| (key.value(), since.value()))
                        .map_err(state_db_error)
                })
                .collect::<Result<Vec<_>, _>>()?;
            for (key, since) in since {
                unannounced
                    .insert(key, since.saturating_sub(by.as_secs()))
                    .map_err(state_db_error)?;
            }
            let mut deposits = write.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
            let mut moved = Vec::new();
            for entry in deposits.iter().map_err(state_db_error)? {
                let (key, value) = entry.map_err(state_db_error)?;
                let mut expected = ExpectedDeposit::decode(&value.value());
                expected.announced_at = expected.announced_at.saturating_sub(by.as_secs());
                moved.push((key.value(), expected.encode()));
            }
            for (key, value) in moved {
                deposits.insert(key, value).map_err(state_db_error)?;
            }
        }
        write.commit().map_err(state_db_error)
    }

    fn with_database(db: redb::Database, sealer: Sealer) -> Result<Self, CurvyStateError> {
        let write = db.begin_write().map_err(state_db_error)?;
        let keeps_withdrawals = write
            .list_tables()
            .map_err(state_db_error)?
            .any(|table| table.name() == NOTE_WITHDRAWALS_TABLE.name());
        write.open_table(CURSOR_TABLE).map_err(state_db_error)?;
        write.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
        write.open_table(NOTE_SESSIONS_TABLE).map_err(state_db_error)?;
        write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
        write.open_table(REPLAY_FLOORS_TABLE).map_err(state_db_error)?;
        write.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
        write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
        write.open_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
        write.open_table(SETTLED_SWEEPS_TABLE).map_err(state_db_error)?;
        if !keeps_withdrawals {
            // The version that wrote this database may have submitted a withdrawal of any note in it.
            let notes = write.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
            let mut withdrawals = write.open_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
            for entry in notes.iter().map_err(state_db_error)? {
                let key = entry.map_err(state_db_error)?.0.value();
                withdrawals
                    .insert(key, NoteWithdrawal::Unknown.encode())
                    .map_err(state_db_error)?;
            }
        }
        write.commit().map_err(state_db_error)?;
        Ok(Self {
            db: Arc::new(db),
            sealer,
        })
    }

    /// Starts [`DEPOSIT_COMPLETION_WINDOW`] for every allocation of a database that stored neither
    /// amounts nor their time. Without a usable clock it starts at a later open.
    fn wait_for_unannounced_deposits(&self) -> Result<(), CurvyStateError> {
        let Some(now) = unix_now() else {
            return Ok(());
        };
        let write = self.db.begin_write().map_err(state_db_error)?;
        {
            let secrets = write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
            let deposits = write.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
            let mut unannounced = write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
            for entry in secrets.iter().map_err(state_db_error)? {
                let key = entry.map_err(state_db_error)?.0.value();
                if deposits.get(key).map_err(state_db_error)?.is_none()
                    && unannounced.get(key).map_err(state_db_error)?.is_none()
                {
                    unannounced.insert(key, now).map_err(state_db_error)?;
                }
            }
        }
        write.commit().map_err(state_db_error)
    }

    /// See [`CurvyDepositState::expected_amount`].
    fn expected_amount_in(
        deposits: &impl ReadableTable<[u8; PixAddressId::SIZE], [u8; EXPECTED_DEPOSIT_SIZE]>,
        unannounced: &impl ReadableTable<[u8; PixAddressId::SIZE], u64>,
        id: &PixAddressId,
    ) -> Result<ExpectedAmount, CurvyStateError> {
        let now = unix_now();
        if let Some(expected) = deposits.get(id_bytes(id)).map_err(state_db_error)? {
            return Ok(ExpectedDeposit::decode(&expected.value()).at(now));
        }
        let since = unannounced.get(id_bytes(id)).map_err(state_db_error)?;
        Ok(match since {
            Some(since) if !is_waited_for(since.value(), now) => ExpectedAmount::Elapsed,
            _ => ExpectedAmount::Unknown,
        })
    }

    /// Moves every scan secret a pre-sealing database kept in the clear into the sealed table,
    /// and drops the clear table, in one transaction. Dropping the table frees its pages without
    /// overwriting them; see the module docs for what that leaves in the file.
    fn seal_legacy_scan_secrets(&self) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        let moved = {
            let legacy = write.open_table(LEGACY_SCAN_SECRETS_TABLE).map_err(state_db_error)?;
            let mut sealed = write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
            let mut moved = 0usize;
            for entry in legacy.iter().map_err(state_db_error)? {
                let (key, value) = entry.map_err(state_db_error)?;
                let id = PixAddressId::try_from(key.value().as_slice()).map_err(|error| {
                    CurvyStateError::Corrupt(format!("invalid stored Curvy scan secret id: {error}"))
                })?;
                let secret = self
                    .sealer
                    .seal(&scan_secret_aad(&id), &value.value())
                    .map_err(state_db_error)?;
                sealed.insert(key.value(), secret).map_err(state_db_error)?;
                moved += 1;
            }
            moved
        };
        write.delete_table(LEGACY_SCAN_SECRETS_TABLE).map_err(state_db_error)?;
        write.commit().map_err(state_db_error)?;
        if moved > 0 {
            tracing::info!(
                count = moved,
                "sealed the Curvy scan secrets of a pre-sealing state database"
            );
        }
        Ok(())
    }

    /// The database, shared with the SDK bridge so its state lives in the same file and is wiped
    /// together with this one.
    pub(super) fn shared_database(&self) -> Arc<redb::Database> {
        Arc::clone(&self.db)
    }

    /// The key this store's secrets are sealed under, shared with the SDK bridge so the spender
    /// identity it keeps in the same file is sealed the same way.
    pub(super) fn sealer(&self) -> Sealer {
        self.sealer.clone()
    }

    fn put_cursor(
        cursor_table: &mut redb::Table<'_, u8, Vec<u8>>,
        kind: CurvyEventKind,
        cursor: &CurvyEventCursor,
    ) -> Result<(), CurvyStateError> {
        cursor_table
            .insert(kind.cursor_key(), encode_cursor(cursor)?)
            .map_err(state_db_error)?;
        Ok(())
    }

    /// Removes the notes `note_ids` of `id` within `write`.
    fn remove_notes_tx(
        write: &redb::WriteTransaction,
        id: &PixAddressId,
        note_ids: &[String],
    ) -> Result<(), CurvyStateError> {
        let mut notes = write.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
        let mut sessions = write.open_table(NOTE_SESSIONS_TABLE).map_err(state_db_error)?;
        let mut withdrawals = write.open_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
        for note_id in note_ids {
            notes.remove(owned_note_key(id, note_id)?).map_err(state_db_error)?;
            withdrawals
                .remove(owned_note_key(id, note_id)?)
                .map_err(state_db_error)?;
            sessions.remove(note_id_key(note_id)?).map_err(state_db_error)?;
        }
        Ok(())
    }

    /// Replaces what is known of the withdrawals of each of the notes `note_ids` of `id` by what
    /// `update` makes of it.
    fn update_withdrawals(
        &self,
        id: &PixAddressId,
        note_ids: &[String],
        update: impl Fn(Option<NoteWithdrawal>) -> NoteWithdrawal,
    ) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        {
            let mut withdrawals = write.open_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
            for note_id in note_ids {
                let key = owned_note_key(id, note_id)?;
                let earlier = withdrawals
                    .get(key)
                    .map_err(state_db_error)?
                    .map(|withdrawal| NoteWithdrawal::decode(&withdrawal.value()))
                    .transpose()?;
                withdrawals
                    .insert(key, update(earlier).encode())
                    .map_err(state_db_error)?;
            }
        }
        write.commit().map_err(state_db_error)
    }

    /// Removes the scan secret, the replay floors and the expected amount of `id` within `write`.
    fn remove_scan_secret_tx(write: &redb::WriteTransaction, id: &PixAddressId) -> Result<(), CurvyStateError> {
        let mut table = write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
        table.remove(id_bytes(id)).map_err(state_db_error)?;
        let mut floors = write.open_table(REPLAY_FLOORS_TABLE).map_err(state_db_error)?;
        for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
            floors.remove(replay_floor_key(id, kind)).map_err(state_db_error)?;
        }
        let mut expected = write.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
        expected.remove(id_bytes(id)).map_err(state_db_error)?;
        let mut unannounced = write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
        unannounced.remove(id_bytes(id)).map_err(state_db_error)?;
        Ok(())
    }

    fn record_owned_candidate_tx(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
        only_if_new: bool,
    ) -> Result<bool, CurvyStateError> {
        let id = note.deposit.id;
        let note_id_key = note_id_key(note_id)?;
        let owned_note_key = owned_note_key(&id, note_id)?;
        let write = self.db.begin_write().map_err(state_db_error)?;
        let inserted = {
            let mut notes = write.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
            let inserted = notes.get(owned_note_key).map_err(state_db_error)?.is_none();
            if only_if_new {
                if !inserted {
                    return Ok(false);
                }
                let secrets = write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
                if secrets.get(id_bytes(&id)).map_err(state_db_error)?.is_none() {
                    warn_settled(note_id, &note);
                    return Ok(false);
                }
            }
            if inserted {
                notes
                    .insert(
                        owned_note_key,
                        encode_owned_note(&StoredOwnedNote {
                            detected: note,
                            committed: false,
                            leaf_index: None,
                        }),
                    )
                    .map_err(state_db_error)?;
            }
            let mut sessions = write.open_table(NOTE_SESSIONS_TABLE).map_err(state_db_error)?;
            sessions.insert(note_id_key, id_bytes(&id)).map_err(state_db_error)?;
            let mut cursor_table = write.open_table(CURSOR_TABLE).map_err(state_db_error)?;
            Self::put_cursor(&mut cursor_table, CurvyEventKind::Pending, cursor)?;
            inserted
        };
        write.commit().map_err(state_db_error)?;
        Ok(inserted)
    }
}

impl CurvyDepositState for RedbCurvyDepositState {
    fn cursor(&self, kind: CurvyEventKind) -> Result<Option<CurvyEventCursor>, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(CURSOR_TABLE).map_err(state_db_error)?;
        table
            .get(kind.cursor_key())
            .map_err(state_db_error)?
            .map(|value| decode_cursor(&value.value()))
            .transpose()
    }

    fn record_owned_candidate(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<(), CurvyStateError> {
        self.record_owned_candidate_tx(note_id, note, cursor, false).map(|_| ())
    }

    fn record_owned_candidate_if_new(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<bool, CurvyStateError> {
        let key = owned_note_key(&note.deposit.id, note_id)?;
        {
            let read = self.db.begin_read().map_err(state_db_error)?;
            let notes = read.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
            if notes.get(key).map_err(state_db_error)?.is_some() {
                return Ok(false);
            }
        }
        self.record_owned_candidate_tx(note_id, note, cursor, true)
    }

    fn record_completion(
        &self,
        note_id: &str,
        leaf_index: u64,
        cursor: &CurvyEventCursor,
    ) -> Result<Option<CommittedCurvyNote>, CurvyStateError> {
        let note_id_key = note_id_key(note_id)?;
        let write = self.db.begin_write().map_err(state_db_error)?;
        let detected = {
            let sessions = write.open_table(NOTE_SESSIONS_TABLE).map_err(state_db_error)?;
            let id = sessions
                .get(note_id_key)
                .map_err(state_db_error)?
                .map(|value| PixAddressId::try_from(value.value().as_slice()))
                .transpose()
                .map_err(|error| CurvyStateError::Corrupt(format!("invalid note session ID: {error}")))?;
            let mut notes = write.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
            let key = id.as_ref().map(|id| owned_note_key(id, note_id)).transpose()?;
            let stored = if let Some(key) = key {
                notes
                    .get(key)
                    .map_err(state_db_error)?
                    .map(|value| decode_owned_note(&value.value()))
                    .transpose()?
            } else {
                None
            };

            let detected = stored.as_ref().map(|note| CommittedCurvyNote {
                deposit: note.detected.deposit,
                note: note.detected.note.clone(),
                leaf_index,
            });
            if let (Some(key), Some(note)) = (key, stored) {
                notes
                    .insert(
                        key,
                        encode_owned_note(&StoredOwnedNote {
                            committed: true,
                            leaf_index: Some(leaf_index),
                            ..note
                        }),
                    )
                    .map_err(state_db_error)?;
            }
            let mut cursor_table = write.open_table(CURSOR_TABLE).map_err(state_db_error)?;
            Self::put_cursor(&mut cursor_table, CurvyEventKind::Committed, cursor)?;
            detected
        };
        write.commit().map_err(state_db_error)?;
        Ok(detected)
    }

    fn advance_cursor(&self, kind: CurvyEventKind, cursor: &CurvyEventCursor) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        {
            let mut table = write.open_table(CURSOR_TABLE).map_err(state_db_error)?;
            Self::put_cursor(&mut table, kind, cursor)?;
        }
        write.commit().map_err(state_db_error)
    }

    fn committed_amount(&self, id: &PixAddressId) -> Result<HoprBalance, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
        let mut total = HoprBalance::zero();
        let (start, end) = session_note_range(id);
        for entry in table.range(start..=end).map_err(state_db_error)? {
            let (_, value) = entry.map_err(state_db_error)?;
            let note = decode_owned_note(&value.value())?;
            if note.committed {
                total += note.detected.deposit.amount;
            }
        }
        Ok(total)
    }

    fn committed_notes(&self, id: &PixAddressId) -> Result<Vec<CommittedCurvyNote>, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
        let mut notes = Vec::new();
        let (start, end) = session_note_range(id);
        for entry in table.range(start..=end).map_err(state_db_error)? {
            let (_, value) = entry.map_err(state_db_error)?;
            let stored = decode_owned_note(&value.value())?;
            if let Some(leaf_index) = stored.leaf_index {
                notes.push(CommittedCurvyNote {
                    deposit: stored.detected.deposit,
                    note: stored.detected.note,
                    leaf_index,
                });
            }
        }
        Ok(notes)
    }

    fn owns_value_besides(&self, id: &PixAddressId, note_ids: &[String]) -> Result<bool, CurvyStateError> {
        let except = note_ids
            .iter()
            .map(|note_id| owned_note_key(id, note_id))
            .collect::<Result<Vec<_>, _>>()?;
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
        let (start, end) = session_note_range(id);
        for entry in table.range(start..=end).map_err(state_db_error)? {
            let (key, value) = entry.map_err(state_db_error)?;
            if except.contains(&key.value()) {
                continue;
            }
            if !decode_owned_note(&value.value())?.detected.deposit.amount.is_zero() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn settle_sweep(
        &self,
        id: &PixAddressId,
        spent_note_ids: &[String],
        owner: &BjjPublicKey,
        dst: &Address,
    ) -> Result<SettleOutcome, CurvyStateError> {
        let spent = spent_note_ids
            .iter()
            .map(|note_id| owned_note_key(id, note_id))
            .collect::<Result<Vec<_>, _>>()?;
        let write = self.db.begin_write().map_err(state_db_error)?;
        let mut owned = Vec::new();
        {
            let notes = write.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
            let deposits = write.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
            let unannounced = write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
            let withdrawals = write.open_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
            let expected = Self::expected_amount_in(&deposits, &unannounced, id)?;
            let mut total = HoprBalance::zero();
            let mut paid = true;
            let (start, end) = session_note_range(id);
            for entry in notes.range(start..=end).map_err(state_db_error)? {
                let (key, value) = entry.map_err(state_db_error)?;
                let key = key.value();
                let amount = decode_owned_note(&value.value())?.detected.deposit.amount;
                if !amount.is_zero() {
                    if !spent.contains(&key) {
                        // Dropping `write` aborts it.
                        return Ok(SettleOutcome::Open);
                    }
                    paid &= withdrawals
                        .get(key)
                        .map_err(state_db_error)?
                        .map(|withdrawal| NoteWithdrawal::decode(&withdrawal.value()))
                        .transpose()?
                        .is_some_and(|withdrawal| withdrawal.paid(dst));
                }
                total += amount;
                owned.push(note_id_of(&key));
            }
            if expected == ExpectedAmount::Unknown || total < expected.announced() {
                return Ok(SettleOutcome::Open);
            }
            if !paid {
                return Ok(SettleOutcome::PaidElsewhere);
            }
            let mut settled = write.open_table(SETTLED_SWEEPS_TABLE).map_err(state_db_error)?;
            settled
                .insert(
                    id_bytes(id),
                    SettledSweep {
                        owner: *owner,
                        dst: *dst,
                    }
                    .encode(),
                )
                .map_err(state_db_error)?;
        }
        Self::remove_notes_tx(&write, id, &owned)?;
        Self::remove_scan_secret_tx(&write, id)?;
        write.commit().map_err(state_db_error)?;
        Ok(SettleOutcome::Settled)
    }

    fn settled_sweep(&self, id: &PixAddressId) -> Result<Option<SettledSweep>, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(SETTLED_SWEEPS_TABLE).map_err(state_db_error)?;
        table
            .get(id_bytes(id))
            .map_err(state_db_error)?
            .map(|settled| SettledSweep::decode(&settled.value()))
            .transpose()
    }

    fn record_withdrawal(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError> {
        self.update_withdrawals(id, note_ids, |earlier| {
            earlier.map_or(NoteWithdrawal::Attempted(*dst), |earlier| earlier.and_attempted(dst))
        })
    }

    fn mark_spent(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError> {
        self.update_withdrawals(id, note_ids, |_| NoteWithdrawal::Landed(*dst))
    }

    fn marked_spent(&self, id: &PixAddressId) -> Result<Vec<String>, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let withdrawals = read.open_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
        let mut spent = Vec::new();
        let (start, end) = session_note_range(id);
        for entry in withdrawals.range(start..=end).map_err(state_db_error)? {
            let (key, withdrawal) = entry.map_err(state_db_error)?;
            if matches!(NoteWithdrawal::decode(&withdrawal.value())?, NoteWithdrawal::Landed(_)) {
                spent.push(note_id_of(&key.value()));
            }
        }
        Ok(spent)
    }

    fn store_expected_amount(
        &self,
        id: &PixAddressId,
        address: &BjjPublicKey,
        amount: HoprBalance,
    ) -> Result<bool, CurvyStateError> {
        let mut address_bytes = [0_u8; 32];
        address_bytes.copy_from_slice(address.as_ref());
        let write = self.db.begin_write().map_err(state_db_error)?;
        {
            let secrets = write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
            if secrets.get(id_bytes(id)).map_err(state_db_error)?.is_none() {
                return Ok(false);
            }
            let mut deposits = write.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
            let stored = deposits
                .get(id_bytes(id))
                .map_err(state_db_error)?
                .map(|value| ExpectedDeposit::decode(&value.value()));
            if let Some(stored) = stored {
                if stored.address != address_bytes {
                    return Err(CurvyStateError::Corrupt(
                        "PIX allocation ID was announced with two different addresses".to_owned(),
                    ));
                }
                if amount.amount() <= stored.total {
                    return Ok(true);
                }
            }
            let expected = ExpectedDeposit {
                address: address_bytes,
                total: amount.amount(),
                announced_at: unix_now().ok_or(CurvyStateError::UnusableClock)?,
            };
            deposits
                .insert(id_bytes(id), expected.encode())
                .map_err(state_db_error)?;
            let mut unannounced = write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
            unannounced.remove(id_bytes(id)).map_err(state_db_error)?;
        }
        write.commit().map_err(state_db_error)?;
        Ok(true)
    }

    fn expected_amount(&self, id: &PixAddressId) -> Result<ExpectedAmount, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let deposits = read.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
        let unannounced = read.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
        Self::expected_amount_in(&deposits, &unannounced, id)
    }

    fn owned_note_ids(&self) -> Result<Vec<String>, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(NOTE_SESSIONS_TABLE).map_err(state_db_error)?;
        let mut ids = Vec::new();
        for entry in table.iter().map_err(state_db_error)? {
            let (key, _) = entry.map_err(state_db_error)?;
            ids.push(format!("0x{}", const_hex::encode(key.value())));
        }
        Ok(ids)
    }

    fn store_scan_secret(&self, id: &PixAddressId, secret: &CurvyScanSecret) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        {
            let mut table = write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
            let sealed = self
                .sealer
                .seal(&scan_secret_aad(id), secret.to_bytes().as_ref())
                .map_err(state_db_error)?;
            let existed = table.insert(id_bytes(id), sealed).map_err(state_db_error)?.is_some();
            let mut settled = write.open_table(SETTLED_SWEEPS_TABLE).map_err(state_db_error)?;
            settled.remove(id_bytes(id)).map_err(state_db_error)?;
            if !existed {
                if let Some(now) = unix_now() {
                    let mut unannounced = write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
                    unannounced.insert(id_bytes(id), now).map_err(state_db_error)?;
                }
                let cursors = write.open_table(CURSOR_TABLE).map_err(state_db_error)?;
                let mut floors = write.open_table(REPLAY_FLOORS_TABLE).map_err(state_db_error)?;
                for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
                    let Some(stored) = cursors.get(kind.cursor_key()).map_err(state_db_error)? else {
                        continue;
                    };
                    let cursor = decode_cursor(&stored.value())?;
                    let floor = match kind {
                        CurvyEventKind::Pending => unanchored_before(&cursor)?,
                        CurvyEventKind::Committed => Some(cursor),
                    };
                    if let Some(floor) = floor {
                        floors
                            .insert(replay_floor_key(id, kind), encode_cursor(&floor)?)
                            .map_err(state_db_error)?;
                    }
                }
            }
        }
        write.commit().map_err(state_db_error)
    }

    fn scan_secret(&self, id: &PixAddressId) -> Result<Option<CurvyScanSecret>, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
        table
            .get(id_bytes(id))
            .map_err(state_db_error)?
            .map(|value| {
                let secret = self
                    .sealer
                    .open(&scan_secret_aad(id), &value.value())
                    .map_err(|error| CurvyStateError::Corrupt(format!("sealed Curvy scan secret: {error}")))?;
                CurvyScanSecret::try_from(secret.as_slice())
                    .map_err(|error| CurvyStateError::Corrupt(format!("invalid stored Curvy scan secret: {error}")))
            })
            .transpose()
    }

    fn remove_scan_secret(&self, id: &PixAddressId) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        Self::remove_scan_secret_tx(&write, id)?;
        write.commit().map_err(state_db_error)
    }

    fn replay_floor(
        &self,
        id: &PixAddressId,
        kind: CurvyEventKind,
    ) -> Result<Option<CurvyEventCursor>, CurvyStateError> {
        let read = self.db.begin_read().map_err(state_db_error)?;
        let table = read.open_table(REPLAY_FLOORS_TABLE).map_err(state_db_error)?;
        table
            .get(replay_floor_key(id, kind))
            .map_err(state_db_error)?
            .map(|value| decode_cursor(&value.value()))
            .transpose()
    }

    fn wipe_chain_state(&self) -> Result<(), CurvyStateError> {
        let write = self.db.begin_write().map_err(state_db_error)?;
        write.delete_table(CURSOR_TABLE).map_err(state_db_error)?;
        write.delete_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
        write.delete_table(NOTE_SESSIONS_TABLE).map_err(state_db_error)?;
        write.delete_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
        write.delete_table(REPLAY_FLOORS_TABLE).map_err(state_db_error)?;
        write.delete_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
        write.delete_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
        write.delete_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
        write.delete_table(SETTLED_SWEEPS_TABLE).map_err(state_db_error)?;
        write.open_table(CURSOR_TABLE).map_err(state_db_error)?;
        write.open_table(OWNED_NOTES_TABLE).map_err(state_db_error)?;
        write.open_table(NOTE_SESSIONS_TABLE).map_err(state_db_error)?;
        write.open_table(SCAN_SECRETS_TABLE).map_err(state_db_error)?;
        write.open_table(REPLAY_FLOORS_TABLE).map_err(state_db_error)?;
        write.open_table(EXPECTED_DEPOSITS_TABLE).map_err(state_db_error)?;
        write.open_table(UNANNOUNCED_TABLE).map_err(state_db_error)?;
        write.open_table(NOTE_WITHDRAWALS_TABLE).map_err(state_db_error)?;
        write.open_table(SETTLED_SWEEPS_TABLE).map_err(state_db_error)?;
        write.commit().map_err(state_db_error)
    }
}

#[cfg(test)]
mod expected_deposit_tests {
    use super::*;

    #[test]
    fn a_deposit_is_waited_for_only_near_its_announcement() {
        let expected = ExpectedDeposit {
            address: [3; 32],
            total: U256::from(7_u8),
            announced_at: 10_000_000,
        };
        assert_eq!(ExpectedDeposit::decode(&expected.encode()), expected);
        let seven = ExpectedAmount::AtLeast(HoprBalance::from(U256::from(7_u8)));
        let window = DEPOSIT_COMPLETION_WINDOW.as_secs();
        for (now, waited_for) in [
            (Some(10_000_000), seven),
            (Some(10_000_000 + window - 1), seven),
            (Some(10_000_000 + window), ExpectedAmount::Elapsed),
            // The clock is behind now, or was ahead when the deposit was announced.
            (Some(10_000_000 - window), seven),
            // The clock is not usable now.
            (None, seven),
        ] {
            assert_eq!(expected.at(now), waited_for, "at {now:?}");
        }
    }
}
