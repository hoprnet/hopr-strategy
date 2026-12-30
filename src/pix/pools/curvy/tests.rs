//! Tests for the Curvy pool, from the detector up to the [`DepositPool`] contract.
//!
//! Everything below the SDK seam is real: Curvy announcements are produced with `curvy-core`'s
//! own stealth primitives and detected with the same code the node runs, notes are persisted in
//! a real redb file, and the pool is driven through its actual trait. What is faked is the chain:
//! a scripted note index in place of Blokli, and an adapter that records what it was asked to
//! shield, allocate and withdraw instead of proving and submitting it.

use std::{
    collections::{HashSet, VecDeque},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use blokli_client::api::types::{
    CurvyCommittedNote, CurvyEventCursor, CurvyEventPosition, CurvyPendingNote, Hex32, Uint64, Uint256,
};
use curvy_core::{
    eddsa::ScalarSigningKey,
    field::{Bn254Fr, fr_to_biguint},
    stealth,
    witness::KnownOwner,
};
use hopr_api::{
    ChainKeypair,
    chain::{DepositPool, PoolTransferSource},
    node::{HasChainApi, PixAddressId, PixDepositData, PixPoolId},
    types::{
        chain::prelude::{CurvyErc777Payload, CurvyNote, Erc777Payload},
        crypto::prelude::{BjjKeypair, BjjPublicKey, Bn254Keypair, CurvyScanPublicKey, CurvyScanSecret, Keypair},
        crypto_random::Randomizable,
        internal::prelude::HoprPseudonym,
        primitive::prelude::{Address, HoprBalance, IntoEndian, U256, XDaiBalance},
    },
};

use super::{
    CommittedCurvyNote, CurvyDepositData, CurvyDepositPool, CurvyDepositPoolConfig, CurvyDepositPoolError,
    CurvyDepositState, CurvyEventKind, CurvyIndexSource, CurvyNoteSource, CurvyOwnersWithdrawalOutcome,
    CurvySdkAdapter, CurvyShielding, CurvyStateError, CurvySubmission, CurvyWithdrawalOutcome,
    DEPOSIT_COMPLETION_WINDOW, DetectedCurvyNote, ExpectedAmount, OwnedCurvyDeposit, RedbCurvyDepositState,
    RsCoreCurvyNoteDetector, SettleOutcome, SettledSweep, committed_note_id,
    detect::{bjj_point, public_key_from_dec, scan_public_key_dec, shared_secret_from_scan_match},
    lifecycle::{CurvyLifecycleError, CurvyLifecycleTracker, ReplayFrom},
    sdk::{RsSdkCurvyAdapterError, ShieldResend},
    state::{LEGACY_SCAN_SECRETS_TABLE, SCAN_SECRETS_TABLE, TEST_PASSWORD, id_bytes, unanchored_before},
    token::{VaultToken, VaultTokenTable},
    validate_mode_requirements,
};
use crate::{
    errors::StrategyError,
    testing::{BlokliTestStateBuilder, ChainNode, create_test_blokli_connector},
};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn pix_id(index: u32) -> PixAddressId {
    PixAddressId::new(
        &HoprPseudonym::random(),
        NonZeroU32::new(index).expect("non-zero PIX allocation index"),
    )
}

fn position(block: u64) -> CurvyEventPosition {
    CurvyEventPosition {
        transaction_hash: Hex32(format!("0x{:064x}", block + 1)),
        block_hash: Hex32(format!("0x{:064x}", block + 2)),
        block: Uint64(block.to_string()),
        transaction_index: Uint64("0".to_owned()),
        log_index: Uint64("0".to_owned()),
        event_item_index: Uint64("0".to_owned()),
    }
}

/// A scan secret from explicit Curvy private keys, in the hopr-types shape.
fn scan_secret(spend_private_key: &str, view_private_key: &str) -> anyhow::Result<CurvyScanSecret> {
    // `get_meta` takes each key as exactly 32 bytes of hex.
    let (spend_meta_key, _) = stealth::get_meta(
        &format!("{spend_private_key:0>64}"),
        &format!("{view_private_key:0>64}"),
    )?;
    let v_bytes = const_hex::decode(view_private_key)?;
    let mut v = [0u8; 32];
    v[32 - v_bytes.len()..].copy_from_slice(&v_bytes);
    Ok(CurvyScanSecret::new(
        Bn254Keypair::from_secret_be(&v)?,
        public_key_from_dec(&spend_meta_key).map_err(anyhow::Error::msg)?,
    ))
}

struct OwnedCandidateFixture {
    id: PixAddressId,
    address: BjjPublicKey,
    detector: RsCoreCurvyNoteDetector,
    scan_secret: CurvyScanSecret,
    note: CurvyPendingNote,
    note_id: String,
}

/// A real Curvy announcement for `scan_key`, sealed to `owner`, encrypted the way the aggregator
/// publishes it — i.e. exactly what Blokli would index for an allocation the Entry made.
fn pending_note_for(
    scan_key: &CurvyScanPublicKey,
    owner: &BjjPublicKey,
    amount: u64,
    token: u64,
    ephemeral_r: &str,
    block: u64,
) -> anyhow::Result<(CurvyPendingNote, String)> {
    let (big_k, big_v) = scan_public_key_dec(scan_key).map_err(anyhow::Error::msg)?;
    let announcement = stealth::send_with_r(ephemeral_r, &big_k, &big_v)?;
    let (ephemeral_x, ephemeral_y) = announcement
        .big_r
        .split_once('.')
        .ok_or_else(|| anyhow::anyhow!("malformed Curvy fixture announcement"))?;
    let ephemeral_x_field = Bn254Fr::try_from_dec(ephemeral_x)?;
    let ephemeral_y_field = Bn254Fr::try_from_dec(ephemeral_y)?;
    let shared_secret = shared_secret_from_scan_match(&announcement.spending_pub_key).map_err(anyhow::Error::new)?;
    let amount = Bn254Fr::from_fr(curvy_core::Fr::from(amount));
    let token = Bn254Fr::from_fr(curvy_core::Fr::from(token));
    let view_tag_value = u16::from_str_radix(&announcement.view_tag, 16)?;
    let view_tag = Bn254Fr::from_fr(curvy_core::Fr::from(u64::from(view_tag_value)));
    let owner_point = bjj_point(owner).map_err(anyhow::Error::msg)?;
    let owned_note = KnownOwner::new(owner_point, shared_secret).note(
        amount.into_inner(),
        token.into_inner(),
        (ephemeral_x_field.into_inner(), ephemeral_y_field.into_inner()),
        view_tag.into_inner(),
    );
    let note_id = format!(
        "0x{:064x}",
        U256::from_be_bytes(curvy_core::field::fr_to_be_32(&owned_note.id()))
    );
    let encrypted = curvy_core::cipher::encrypt_amount_token(
        amount.into_inner(),
        token.into_inner(),
        &fr_to_biguint(&shared_secret.into_inner()),
        (
            &fr_to_biguint(&ephemeral_x_field.into_inner()),
            &fr_to_biguint(&ephemeral_y_field.into_inner()),
        ),
    );
    Ok((
        CurvyPendingNote {
            note_id: Hex32(note_id.clone()),
            ephemeral_key: vec![Uint256(ephemeral_x.to_owned()), Uint256(ephemeral_y.to_owned())],
            view_tag: i32::from(view_tag_value),
            token_id: Uint256(curvy_core::field::fr_to_dec(&encrypted.encrypted_token)),
            amount: Uint256(curvy_core::field::fr_to_dec(&encrypted.encrypted_amount)),
            is_plaintext: false,
            position: position(block),
        },
        note_id,
    ))
}

fn owned_candidate(block: u64) -> anyhow::Result<OwnedCandidateFixture> {
    let id = pix_id(1);
    let mut secret = [0_u8; 32];
    secret[31] = 1;
    let keypair = BjjKeypair::from_secret(&secret)?;
    let address = *keypair.public();
    let scan_secret = scan_secret("01", "02")?;
    let (note, note_id) = pending_note_for(&scan_secret.public(), &address, 10, 4, "3", block)?;
    Ok(OwnedCandidateFixture {
        id,
        address,
        detector: RsCoreCurvyNoteDetector::for_token(4),
        scan_secret,
        note,
        note_id,
    })
}

/// A vault that registers the Safe's token under `id`, read through a Blokli that can be down.
struct ScriptedVault {
    id: u64,
    reachable: AtomicBool,
}

impl ScriptedVault {
    const SAFE_TOKEN: &'static str = "0x03";

    fn registering(id: u64) -> Arc<Self> {
        Arc::new(Self {
            id,
            reachable: AtomicBool::new(true),
        })
    }
}

#[async_trait]
impl VaultTokenTable for ScriptedVault {
    async fn safe_token(&self) -> Result<String, String> {
        if !self.reachable.load(Ordering::SeqCst) {
            return Err("Blokli is not reachable".to_owned());
        }
        Ok(Self::SAFE_TOKEN.to_owned())
    }

    async fn token_count(&self) -> Result<u64, String> {
        Ok(self.id)
    }

    async fn token_address(&self, id: u64) -> Result<String, String> {
        Ok(if id == self.id { Self::SAFE_TOKEN } else { "0x00" }.to_owned())
    }
}

fn completion(note_id: &str, block: u64) -> CurvyCommittedNote {
    CurvyCommittedNote {
        note_id: Hex32(note_id.to_owned()),
        batch_index: Hex32(format!("0x{:064x}", 1)),
        leaf_index: Uint64("7".to_owned()),
        position: position(block),
    }
}

fn ten() -> HoprBalance {
    HoprBalance::from(U256::from(10_u8))
}

fn twenty() -> HoprBalance {
    HoprBalance::from(U256::from(20_u8))
}

// ---------------------------------------------------------------------------
// Detector
// ---------------------------------------------------------------------------

#[test]
fn per_ssa_viewer_discovers_note_without_the_bjj_secret() -> anyhow::Result<()> {
    let fixture = owned_candidate(1)?;
    let detected = fixture
        .detector
        .detect_owned_note(
            &fixture.note,
            &[(fixture.id, fixture.address, fixture.scan_secret.clone())],
        )?
        .ok_or_else(|| anyhow::anyhow!("viewer-owned allocation was not detected"))?;

    assert_eq!(detected.deposit.id, fixture.id);
    assert_eq!(detected.deposit.address, fixture.address);
    assert_eq!(detected.deposit.amount, ten());

    // Another viewer does not see it...
    let unrelated_scan_key = scan_secret("03", "04")?;
    assert!(
        fixture
            .detector
            .detect_owned_note(&fixture.note, &[(pix_id(2), fixture.address, unrelated_scan_key)])?
            .is_none()
    );
    // ...and the right viewer with the wrong owner is not fooled by a matching view tag either.
    let other_owner = *BjjKeypair::random().public();
    assert!(
        fixture
            .detector
            .detect_owned_note(&fixture.note, &[(pix_id(3), other_owner, fixture.scan_secret.clone())])?
            .is_none()
    );
    Ok(())
}

#[test]
fn detector_skips_notes_of_another_token() -> anyhow::Result<()> {
    let fixture = owned_candidate(1)?;
    let other_token = RsCoreCurvyNoteDetector::for_token(5);
    assert!(
        other_token
            .detect_owned_note(&fixture.note, &[(fixture.id, fixture.address, fixture.scan_secret)])?
            .is_none()
    );
    Ok(())
}

#[test]
fn detector_ignores_zero_amount_notes() -> anyhow::Result<()> {
    // Sealed correctly to the allocation, so everything but the amount would make it ours: the
    // sweep refuses zero-amount inputs, and a recorded one would block the allocation's sweep.
    let fixture = owned_candidate(1)?;
    let (zero, _) = pending_note_for(&fixture.scan_secret.public(), &fixture.address, 0, 4, "5", 2)?;
    let watched = [(fixture.id, fixture.address, fixture.scan_secret.clone())];

    assert!(fixture.detector.detect_owned_note(&zero, &watched)?.is_none());
    // The same allocation still finds its real note.
    assert!(fixture.detector.detect_owned_note(&fixture.note, &watched)?.is_some());
    Ok(())
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[test]
fn redb_state_recovers_complete_notes_for_withdrawal_after_restart() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("curvy-pix.redb");
    let fixture = owned_candidate(1)?;
    let id = fixture.id;
    let address = fixture.address;
    let detected = fixture
        .detector
        .detect_owned_note(&fixture.note, &[(id, address, fixture.scan_secret.clone())])?
        .ok_or_else(|| anyhow::anyhow!("fixture note was not detected"))?;
    let amount = detected.deposit.amount;
    let expected_note_id = detected.note.id();
    let candidate_cursor = CurvyEventCursor::from(&position(1));
    let completion_cursor = CurvyEventCursor::from(&position(2));

    {
        let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
        state.store_scan_secret(&id, &fixture.scan_secret)?;
        assert!(state.store_expected_amount(&id, &address, amount)?);
        state.record_owned_candidate(&fixture.note_id, detected, &candidate_cursor)?;
        assert_eq!(state.cursor(CurvyEventKind::Pending)?, Some(candidate_cursor));
        assert_eq!(state.committed_amount(&id)?, HoprBalance::zero());
        assert_eq!(state.owned_note_ids()?, vec![fixture.note_id.clone()]);

        assert_eq!(
            state
                .record_completion(&fixture.note_id, 7, &completion_cursor)?
                .map(|note| (note.deposit, note.leaf_index)),
            Some((OwnedCurvyDeposit { id, address, amount }, 7))
        );
        assert_eq!(state.committed_amount(&id)?, amount);
    }

    let reopened = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
    assert_eq!(reopened.cursor(CurvyEventKind::Committed)?, Some(completion_cursor));
    assert_eq!(reopened.committed_amount(&id)?, amount);
    let notes = reopened.committed_notes(&id)?;
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].note.id(), expected_note_id);
    assert_eq!(notes[0].leaf_index, 7);
    let safe = Address::from(SAFE);
    reopened.mark_spent(&id, std::slice::from_ref(&fixture.note_id), &safe)?;
    assert_eq!(
        reopened.settle_sweep(&id, &[fixture.note_id], &address, &safe)?,
        SettleOutcome::Settled
    );
    drop(reopened);

    let spent_reopened = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
    assert_eq!(spent_reopened.committed_amount(&id)?, HoprBalance::zero());
    assert!(spent_reopened.committed_notes(&id)?.is_empty());
    assert!(spent_reopened.owned_note_ids()?.is_empty());
    Ok(())
}

#[test]
fn a_pre_sealing_database_has_its_scan_secrets_sealed_on_open() -> anyhow::Result<()> {
    use redb::{ReadableDatabase, TableHandle};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("curvy-pix.redb");
    let id = pix_id(1);
    let secret = scan_secret("05", "06")?;
    let clear = secret.to_bytes().as_ref().to_vec();
    {
        // What a node wrote before the state file was sealed: the secret in the clear.
        let db = redb::Database::create(&path)?;
        let write = db.begin_write()?;
        write
            .open_table(LEGACY_SCAN_SECRETS_TABLE)?
            .insert(id_bytes(&id), clear.clone())?;
        write.commit()?;
    }

    let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
    let stored = state.scan_secret(&id)?.expect("the secret survived sealing");
    assert_eq!(stored.view().secret_be().as_ref(), secret.view().secret_be().as_ref());
    {
        let db = state.shared_database();
        let read = db.begin_read()?;
        assert!(
            !read
                .list_tables()?
                .any(|table| table.name() == LEGACY_SCAN_SECRETS_TABLE.name()),
            "the clear table is gone"
        );
        let sealed = read
            .open_table(SCAN_SECRETS_TABLE)?
            .get(id_bytes(&id))?
            .expect("sealed row")
            .value();
        assert_ne!(sealed, clear);
        assert!(
            !sealed.windows(clear.len()).any(|window| window == clear.as_slice()),
            "the clear secret is not in the sealed row"
        );
    }
    drop(state);

    assert!(matches!(
        RedbCurvyDepositState::open(&path, "not the password"),
        Err(CurvyStateError::WrongPassword)
    ));
    let reopened = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
    assert!(reopened.scan_secret(&id)?.is_some());
    Ok(())
}

#[test]
fn scan_secrets_survive_a_restart_and_are_removed_on_request() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("curvy-pix.redb");
    let id = pix_id(1);
    let secret = scan_secret("05", "06")?;

    {
        let state = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
        assert!(state.scan_secret(&id)?.is_none());
        state.store_scan_secret(&id, &secret)?;
    }

    let reopened = RedbCurvyDepositState::open(&path, TEST_PASSWORD)?;
    let stored = reopened.scan_secret(&id)?.expect("the secret was persisted");
    assert_eq!(stored.public(), secret.public());
    assert_eq!(stored.view().secret_be().as_ref(), secret.view().secret_be().as_ref());
    reopened.remove_scan_secret(&id)?;
    assert!(reopened.scan_secret(&id)?.is_none());
    Ok(())
}

#[test]
fn wiping_chain_state_leaves_an_empty_usable_store() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = RedbCurvyDepositState::open(dir.path().join("curvy-pix.redb"), TEST_PASSWORD)?;
    let fixture = owned_candidate(1)?;
    let detected = fixture
        .detector
        .detect_owned_note(
            &fixture.note,
            &[(fixture.id, fixture.address, fixture.scan_secret.clone())],
        )?
        .expect("detected");
    state.record_owned_candidate(&fixture.note_id, detected, &CurvyEventCursor::from(&position(1)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;

    state.wipe_chain_state()?;

    assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);
    assert!(state.owned_note_ids()?.is_empty());
    assert!(state.scan_secret(&fixture.id)?.is_none());
    // Still writable afterwards.
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    assert!(state.scan_secret(&fixture.id)?.is_some());
    Ok(())
}

#[test]
fn replay_floors_are_recorded_once_and_cleared_with_the_secret() -> anyhow::Result<()> {
    let state = RedbCurvyDepositState::in_memory()?;
    let id = pix_id(1);
    let other = pix_id(2);
    let secret = scan_secret("01", "02")?;
    let floors = |id: &PixAddressId| -> Result<_, CurvyStateError> {
        Ok((
            state.replay_floor(id, CurvyEventKind::Pending)?,
            state.replay_floor(id, CurvyEventKind::Committed)?,
        ))
    };

    // No cursors yet: replay from genesis.
    state.store_scan_secret(&id, &secret)?;
    assert_eq!(floors(&id)?, (None, None));

    // The pending floor is unanchored and a margin below; the committed one is verbatim.
    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(100)))?;
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(7)))?;
    state.store_scan_secret(&other, &secret)?;
    let expected = (
        Some(CurvyEventCursor::new(36, 0, 0, 0)),
        Some(CurvyEventCursor::from(&position(7))),
    );
    assert_eq!(floors(&other)?, expected);
    // An allocation stored before the cursors existed keeps its (absent) floors.
    state.store_scan_secret(&id, &secret)?;
    assert_eq!(floors(&id)?, (None, None));

    // Storing the same secret again never overwrites the floors.
    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(500)))?;
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(400)))?;
    state.store_scan_secret(&other, &secret)?;
    assert_eq!(floors(&other)?, expected);

    // A cursor within the margin leaves no pending floor.
    let near = pix_id(3);
    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(64)))?;
    state.store_scan_secret(&near, &secret)?;
    assert_eq!(floors(&near)?.0, None);
    assert!(floors(&near)?.1.is_some());

    state.remove_scan_secret(&other)?;
    assert_eq!(floors(&other)?, (None, None));

    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(500)))?;
    state.store_scan_secret(&other, &secret)?;
    assert!(floors(&other)?.0.is_some());
    state.wipe_chain_state()?;
    assert_eq!(floors(&other)?, (None, None));
    assert_eq!(floors(&near)?, (None, None));
    Ok(())
}

#[test]
fn rewinding_a_cursor_drops_its_anchor_and_keeps_its_item_index() -> anyhow::Result<()> {
    let mut anchored = CurvyEventCursor::new(1_000, 3, 2, 41);
    anchored.block_hash = Some(Hex32(format!("0x{:064x}", 1_002)));
    // A margin of blocks back, unanchored; the item index is what Curvy's indexer resumes from.
    assert_eq!(
        unanchored_before(&anchored)?,
        Some(CurvyEventCursor::new(936, 0, 0, 41))
    );
    // Within the margin of genesis: from genesis.
    assert_eq!(unanchored_before(&CurvyEventCursor::from(&position(64)))?, None);
    Ok(())
}

#[tokio::test]
async fn a_head_snapshot_before_pending_prevents_the_commit_race() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());

    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(1)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // The pending view lags: the note is not served even though its block is below the head.
    // The head advances while pending runs, and the commit is beyond the earlier head's finality
    // bound. The committed phase must still use the earlier observation; otherwise it consumes
    // the commit as foreign before the note is ever known.
    let index = ScriptedIndex::default();
    *index.head.lock() = Some((5, 1));
    *index.head_after_pending.lock() = Some((10, 1));
    index.committed.lock().push(completion(&fixture.note_id, 6));
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(state.committed_amount(&fixture.id)?, HoprBalance::zero());
    // The later head must not let the commit past the note: the cursor stays before it.
    assert_eq!(
        state.cursor(CurvyEventKind::Committed)?,
        Some(CurvyEventCursor::from(&position(1)))
    );

    // The pending view catches up; the note is discovered before its commit is processed.
    index.pending.lock().push(fixture.note);
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), receiver).await??, ten());
    assert_eq!(state.committed_amount(&fixture.id)?, ten());
    Ok(())
}

#[tokio::test]
async fn a_committed_candidate_without_a_pending_cursor_stays_at_genesis() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(5)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;
    let index = ScriptedIndex::default();
    index.committed_candidates.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 6));
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(
        state.cursor(CurvyEventKind::Pending)?,
        Some(CurvyEventCursor::new(0, 0, 0, 0))
    );
    Ok(())
}

#[tokio::test]
async fn a_lagging_pending_note_self_heals_its_committed_replay() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(1)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // The pending view lags and the commit is below the sampled bound, so the forward committed
    // phase consumes it as foreign. The next pending pass must notice the note is behind the
    // committed cursor and queue a committed replay from the allocation's floor.
    let index = ScriptedIndex::default();
    *index.head.lock() = Some((5, 1));
    *index.head_after_pending.lock() = Some((10, 1));
    index.committed.lock().push(completion(&fixture.note_id, 3));
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(state.committed_amount(&fixture.id)?, HoprBalance::zero());

    // The self-heal floor (1) is taken after pending and replayed in the same pass, not after
    // the committed cursor (3).
    index.pending.lock().push(fixture.note);
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), receiver).await??, ten());
    assert_eq!(state.committed_amount(&fixture.id)?, ten());
    Ok(())
}

#[tokio::test]
async fn an_unreadable_self_heal_floor_replays_from_genesis() -> anyhow::Result<()> {
    let inner = RedbCurvyDepositState::in_memory()?;
    let fixture = owned_candidate(2)?;
    inner.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(3)))?;
    inner.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let state = Arc::new(FloorlessState::new(inner));
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // Consume the registration replay before the note is visible, leaving only the self-heal
    // request for the pass below.
    let earlier = ScriptedIndex::default();
    super::lifecycle::run_pass_once(&earlier, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert!(tracker.take_replay().is_none());

    state.fail_replay_floor();

    // Pending discovers the note behind the committed cursor, but the floor read fails, so the
    // self-heal falls back to genesis. The committed replay then fails after the request was
    // taken, so it must be put back with that fallback intact.
    let index = ScriptedIndex::default();
    index.pending.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 3));
    index
        .fail_committed_on_second
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        super::lifecycle::run_pass_once(&index, &tracker)
            .await
            .map_err(anyhow::Error::msg)
            .is_err()
    );
    assert_eq!(tracker.take_late_committed_replay(), Some(None));
    Ok(())
}

#[tokio::test]
async fn a_registration_landing_mid_pass_is_replayed_from_its_pending_half() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let a = owned_candidate(20)?;
    let b = owned_candidate(1)?;
    let tracker = Arc::new(CurvyLifecycleTracker::new(
        Arc::new(RsCoreCurvyNoteDetector::for_token(4)),
        state.clone(),
    ));
    state.store_scan_secret(&a.id, &a.scan_secret)?;
    // The shared cursors are already past A's note, so only a replay can find it.
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        state.advance_cursor(kind, &CurvyEventCursor::from(&position(100)))?;
    }
    let other_secret = scan_secret("05", "06")?;
    let _b_receiver = tracker.watch(b.id, b.address, other_secret, ten())?;

    let index = ScriptedIndex::default();
    index.pending.lock().push(a.note.clone());
    index.committed.lock().push(completion(&a.note_id, 30));
    let receiver = Arc::new(parking_lot::Mutex::new(None));
    let slot = receiver.clone();
    let hook_tracker = tracker.clone();
    let (id, address, secret) = (a.id, a.address, a.scan_secret.clone());
    *index.on_committed.lock() = Some(Box::new(move || {
        *slot.lock() = Some(
            hook_tracker
                .watch(id, address, secret, ten())
                .expect("mid-pass registration succeeds"),
        );
    }));

    // B's registration replay already ran its pending half before A registered; A's request
    // must survive this pass and be served, pending half included, by the next one.
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert!(state.owned_note_ids()?.is_empty());
    assert!(tracker.replay.lock().is_some(), "A's registration replay is kept");

    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(state.owned_note_ids()?, vec![a.note_id.clone()]);
    let receiver = receiver.lock().take().expect("A's waiter was registered");
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), receiver).await??, ten());
    assert_eq!(state.committed_amount(&a.id)?, ten());
    Ok(())
}

#[tokio::test]
async fn a_replay_held_back_by_finality_is_kept_for_the_next_pass() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        state.advance_cursor(kind, &CurvyEventCursor::from(&position(5)))?;
    }
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(10)))?;
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // The index is behind the durable cursor and serves no row above its head: the note is
    // discovered, but its commit at block 9 is not in the replica yet.
    let index = ScriptedIndex::default();
    *index.head.lock() = Some((8, 1));
    index.pending.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 9));
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(state.committed_amount(&fixture.id)?, HoprBalance::zero());
    assert!(tracker.replay.lock().is_none(), "the finished pending half is not kept");
    let kept = tracker
        .take_late_committed_replay()
        .expect("the unfinished committed replay is kept");
    assert_eq!(kept, Some(CurvyEventCursor::from(&position(5))));
    tracker.restore_late_committed_replay(Some(kept));

    // Once the index catches up, the kept committed replay reaches the commit without issuing a
    // pending replay again.
    *index.head.lock() = Some((10, 1));
    index.pending_afters.lock().clear();
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(
        index.pending_afters.lock().as_slice(),
        &[Some(CurvyEventCursor::from(&position(5)))]
    );
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), receiver).await??, ten());
    assert_eq!(state.committed_amount(&fixture.id)?, ten());
    Ok(())
}

#[tokio::test]
async fn a_pending_replay_lagging_behind_the_pending_cursor_is_kept() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(9)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(10)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // The replica is two blocks behind the pending cursor, so the note one block before the
    // cursor is not served yet. The pending replay page ends short; it must be kept rather than
    // consumed.
    let index = ScriptedIndex::default();
    *index.head.lock() = Some((8, 1));
    index.pending.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 9));
    let kept = super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert!(kept, "the unfinished replay is reported as kept");
    assert_eq!(state.committed_amount(&fixture.id)?, HoprBalance::zero());
    assert!(state.owned_note_ids()?.is_empty());
    assert!(tracker.replay.lock().is_some(), "the unfinished replay is kept");

    // Once the replica catches up, the kept pending replay scans the note and the commit.
    *index.head.lock() = Some((10, 1));
    let kept = super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert!(!kept, "the finished replay is not reported as kept");
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), receiver).await??, ten());
    assert_eq!(state.committed_amount(&fixture.id)?, ten());
    Ok(())
}

#[tokio::test]
async fn a_failed_committed_replay_keeps_the_self_heal_request() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(1)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(3)))?;
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // Consume the registration replay before the note is visible, so only the self-heal request
    // can be the one left after the failure.
    let earlier = ScriptedIndex::default();
    super::lifecycle::run_pass_once(&earlier, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert!(tracker.take_replay().is_none());

    // Pending discovers the note behind the committed cursor and queues the self-heal. The
    // committed replay then fails, after the request was taken, so it must be put back.
    let index = ScriptedIndex::default();
    index.pending.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 3));
    index
        .fail_committed_on_second
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        super::lifecycle::run_pass_once(&index, &tracker)
            .await
            .map_err(anyhow::Error::msg)
            .is_err()
    );
    assert!(tracker.take_replay().is_none());
    assert_eq!(
        tracker.take_late_committed_replay(),
        Some(Some(CurvyEventCursor::from(&position(1))))
    );
    assert_eq!(state.committed_amount(&fixture.id)?, HoprBalance::zero());
    Ok(())
}

#[tokio::test]
async fn a_registration_replay_merged_with_a_self_heal_uses_the_earlier_floor() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(3)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(5)))?;
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;
    let replay = tracker.take_replay().expect("the registration requests a replay");
    assert_eq!(replay.committed, Some(CurvyEventCursor::from(&position(3))));
    tracker.restore_late_committed_replay(Some(Some(CurvyEventCursor::from(&position(1)))));

    let index = ScriptedIndex::default();
    super::lifecycle::catch_up(&index, &tracker, Some(&replay))
        .await
        .map_err(anyhow::Error::msg)?;

    // The forward phase starts after 5; the merged replay uses the self-heal's earlier floor 1.
    assert_eq!(
        index.committed_afters.lock().as_slice(),
        &[
            Some(CurvyEventCursor::from(&position(5))),
            Some(CurvyEventCursor::from(&position(1))),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn committed_candidates_cover_a_commit_below_the_sampled_head() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(1)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // The pending view lags, but the source honours the other half of the contract: the note is
    // served as a committed candidate together with its commit. Ownership is recorded before the
    // page's completion is correlated, even though the commit is below the sampled bound.
    let index = ScriptedIndex::default();
    *index.head.lock() = Some((5, 1));
    *index.head_after_pending.lock() = Some((10, 1));
    index.committed_candidates.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 3));
    super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), receiver).await??, ten());
    assert_eq!(state.committed_amount(&fixture.id)?, ten());
    Ok(())
}

fn assert_insert_edge<S: CurvyDepositState>(state: &S) -> anyhow::Result<()> {
    let fixture = owned_candidate(1)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let watched = [(fixture.id, fixture.address, fixture.scan_secret.clone())];
    let cursor = CurvyEventCursor::from(&fixture.note.position);
    let detected = fixture
        .detector
        .detect_owned_note(&fixture.note, &watched)?
        .expect("fixture is owned");
    assert!(state.record_owned_candidate_if_new(&fixture.note_id, detected, &cursor)?);
    let detected = fixture
        .detector
        .detect_owned_note(&fixture.note, &watched)?
        .expect("fixture is owned");
    let later = CurvyEventCursor::from(&position(9));
    assert!(!state.record_owned_candidate_if_new(&fixture.note_id, detected, &later)?);
    assert_eq!(state.owned_note_ids()?, vec![fixture.note_id.clone()]);
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, Some(cursor.clone()));

    // The watcher detected this note before the allocation was settled, and records it after.
    let late = fixture
        .detector
        .detect_owned_note(&fixture.note, &watched)?
        .expect("fixture is owned");
    state.record_completion(&fixture.note_id, 1, &cursor)?;
    assert!(state.store_expected_amount(&fixture.id, &fixture.address, ten())?);
    let safe = Address::from(SAFE);
    state.mark_spent(&fixture.id, std::slice::from_ref(&fixture.note_id), &safe)?;
    assert_eq!(
        state.settle_sweep(&fixture.id, &[fixture.note_id], &fixture.address, &safe)?,
        SettleOutcome::Settled
    );
    let late_id = format!("0x{:064x}", 77);
    assert!(!state.record_owned_candidate_if_new(&late_id, late, &later)?);
    assert!(state.owned_note_ids()?.is_empty(), "a settled allocation takes no note");
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, Some(cursor));
    Ok(())
}

#[test]
fn the_redb_insert_edge_reports_only_the_first_insert() -> anyhow::Result<()> {
    assert_insert_edge(&RedbCurvyDepositState::in_memory()?)
}

#[tokio::test]
async fn process_candidate_reports_only_the_first_insert() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(1)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state);
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    let first = tracker.process_candidate(fixture.note.clone(), None).await?;
    assert!(first.continue_processing);
    assert_eq!(first.inserted, Some(fixture.id));
    assert_eq!(tracker.state.owned_note_ids()?.len(), 1);
    let duplicate = tracker.process_candidate(fixture.note, None).await?;
    assert!(duplicate.continue_processing);
    assert_eq!(duplicate.inserted, None);
    assert_eq!(tracker.state.owned_note_ids()?.len(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Tracker
// ---------------------------------------------------------------------------

#[test_log::test(tokio::test)]
async fn tracker_filters_correlates_and_notifies_locally() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let fixture = owned_candidate(2)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let id = fixture.id;
    let address = fixture.address;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    let receiver = tracker.watch(id, address, fixture.scan_secret.clone(), ten())?;

    let mut unrelated = fixture.note.clone();
    unrelated.note_id = Hex32(format!("0x{:064x}", 0));
    unrelated.position = position(1);
    // A foreign event writes no cursor of its own; the pass commits one per page.
    assert!(tracker.process_candidate(unrelated, None).await?.continue_processing);
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);

    let candidate_cursor = CurvyEventCursor::from(&position(2));
    assert!(tracker.process_candidate(fixture.note, None).await?.continue_processing);
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, Some(candidate_cursor));
    assert_eq!(state.committed_amount(&id)?, HoprBalance::zero());

    let completion_cursor = CurvyEventCursor::from(&position(3));
    tracker
        .process_completion(completion(&fixture.note_id, 3), None)
        .await?;
    assert_eq!(receiver.await?, ten());
    assert_eq!(state.cursor(CurvyEventKind::Committed)?, Some(completion_cursor));
    assert_eq!(state.committed_amount(&id)?, ten());
    Ok(())
}

#[tokio::test]
async fn tracker_does_not_advance_without_registered_addresses() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let fixture = owned_candidate(1)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());

    assert!(!tracker.process_candidate(fixture.note, None).await?.continue_processing);
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);
    Ok(())
}

#[tokio::test]
async fn tracker_quarantines_malformed_public_candidates() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let mut fixture = owned_candidate(4)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;
    fixture.note.view_tag = 256;

    assert!(tracker.process_candidate(fixture.note, None).await?.continue_processing);
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);
    assert!(state.owned_note_ids()?.is_empty());
    Ok(())
}

/// The Exit's side of an unstated token id. Its first use of the id is here, in the watcher, and
/// possibly before the pool has made any other call that would have resolved it — a restart
/// re-registers a recovered allocation straight through `notify_deposit`.
#[tokio::test]
async fn tracker_resolves_the_vault_token_before_judging_a_candidate() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let fixture = owned_candidate(2)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let vault = ScriptedVault::registering(4);
    let tracker = CurvyLifecycleTracker::for_vault_token(VaultToken::from_table(vault.clone()), state.clone());
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // The lookup fails: the event is neither accepted nor skipped, so it is seen again.
    vault.reachable.store(false, Ordering::SeqCst);
    let error = tracker
        .process_candidate(fixture.note.clone(), None)
        .await
        .expect_err("the candidate cannot be judged without the token id");
    assert!(matches!(error, CurvyLifecycleError::VaultToken(_)), "{error}");
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);
    assert!(state.owned_note_ids()?.is_empty());

    // Blokli is back: the same event is now recognised as the allocation it is.
    vault.reachable.store(true, Ordering::SeqCst);
    let cursor = CurvyEventCursor::from(&fixture.note.position);
    assert!(tracker.process_candidate(fixture.note, None).await?.continue_processing);
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, Some(cursor));
    assert_eq!(state.owned_note_ids()?.len(), 1);
    Ok(())
}

#[test]
fn registering_an_address_requests_a_historical_lifecycle_pass() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let fixture = owned_candidate(1)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state);

    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;

    // No cursors yet, so no floors: the request is a replay from genesis.
    assert_eq!(tracker.take_replay(), Some(ReplayFrom::default()));
    assert_eq!(tracker.take_replay(), None);
    Ok(())
}

#[test]
fn interrupted_historical_pass_remains_requested() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let fixture = owned_candidate(1)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state);

    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;
    let replay = tracker.take_replay();
    assert!(replay.is_some());
    assert_eq!(tracker.take_replay(), None);

    tracker.restore_failed_replay(replay);
    assert!(tracker.replay.lock().is_some());

    // A failure of a pass that had no replay must not clear a newer registration's request.
    tracker.restore_failed_replay(None);
    assert!(tracker.replay.lock().is_some());
    Ok(())
}

#[test]
fn merged_replay_requests_keep_the_earlier_floor_and_genesis_wins() -> anyhow::Result<()> {
    let at = |block: u64| Some(CurvyEventCursor::new(block, 0, 0, 0));
    let fixture = owned_candidate(1)?;
    let tracker = CurvyLifecycleTracker::new(
        Arc::new(fixture.detector),
        Arc::new(RedbCurvyDepositState::in_memory()?),
    );
    let merged = |first: ReplayFrom, second: ReplayFrom| {
        tracker.restore_failed_replay(Some(first));
        tracker.restore_failed_replay(Some(second));
        tracker.take_replay().expect("a replay is requested")
    };

    let both = merged(
        ReplayFrom {
            pending: at(100),
            committed: at(50),
        },
        ReplayFrom {
            pending: at(80),
            committed: at(60),
        },
    );
    assert_eq!((both.pending, both.committed), (at(80), at(50)));

    // Within a block, the later components order.
    let tie = merged(
        ReplayFrom {
            pending: Some(CurvyEventCursor::new(5, 1, 0, 0)),
            committed: None,
        },
        ReplayFrom {
            pending: Some(CurvyEventCursor::new(5, 0, 9, 9)),
            committed: at(1),
        },
    );
    assert_eq!(tie.pending, Some(CurvyEventCursor::new(5, 0, 9, 9)));
    // Genesis wins.
    assert_eq!(tie.committed, None);

    let mut garbled = CurvyEventCursor::new(1, 0, 0, 0);
    garbled.block = Uint64("not a number".to_owned());
    let unparsable = merged(
        ReplayFrom {
            pending: at(100),
            committed: at(100),
        },
        ReplayFrom {
            pending: Some(garbled),
            committed: at(200),
        },
    );
    assert_eq!(unparsable.pending, None);
    assert_eq!(unparsable.committed, at(100));
    Ok(())
}

#[test_log::test(tokio::test)]
async fn late_registration_replays_pending_and_committed_history() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let fixture = owned_candidate(2)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let id = fixture.id;
    let address = fixture.address;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());

    // Both shared cursors moved past this allocation's note while a different allocation was
    // active, and the allocation has no replay floor: the replay starts at genesis.
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        state.advance_cursor(kind, &CurvyEventCursor::from(&position(5)))?;
    }
    let receiver = tracker.watch(id, address, fixture.scan_secret.clone(), ten())?;
    let replay = tracker.take_replay();
    assert_eq!(replay, Some(ReplayFrom::default()));

    let index = ScriptedIndex::default();
    index.pending.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 3));
    super::lifecycle::catch_up(&index, &tracker, replay.as_ref())
        .await
        .map_err(anyhow::Error::msg)?;

    assert_eq!(receiver.await?, ten());
    assert_eq!(state.committed_amount(&id)?, ten());
    // The replay never rewound the durable cursors.
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        assert_eq!(state.cursor(kind)?, Some(CurvyEventCursor::from(&position(5))));
    }
    Ok(())
}

/// An allocation registered after the shared cursors moved to block 300: its pending floor is
/// block 136 (the margin below) and its committed floor the committed cursor at block 200.
struct BoundedReplay {
    state: Arc<RedbCurvyDepositState>,
    tracker: CurvyLifecycleTracker<RedbCurvyDepositState>,
    index: ScriptedIndex,
    fixture: OwnedCandidateFixture,
    /// Owned, but pending before the floor.
    early_note_id: String,
    /// Owned, pending inside `(floor, cursor]` and committed inside the committed window.
    window_note_id: String,
}

fn bounded_replay() -> anyhow::Result<BoundedReplay> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(1)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(RsCoreCurvyNoteDetector::for_token(4)), state.clone());
    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(200)))?;
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(200)))?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        state.advance_cursor(kind, &CurvyEventCursor::from(&position(300)))?;
    }

    let (early, early_note_id) = pending_note_for(&fixture.scan_secret.public(), &fixture.address, 10, 4, "5", 100)?;
    let (window, window_note_id) = pending_note_for(&fixture.scan_secret.public(), &fixture.address, 10, 4, "6", 150)?;
    let index = ScriptedIndex::default();
    index.pending.lock().extend([early, window]);
    // Foreign events after the cursors: new to the forward phases, beyond the replay windows.
    let mut foreign = owned_candidate(350)?.note;
    foreign.view_tag = -1;
    index.pending.lock().push(foreign);
    index.committed.lock().push(completion(&window_note_id, 250));
    index.committed.lock().push(completion(&format!("0x{:064x}", 99), 350));
    Ok(BoundedReplay {
        state,
        tracker,
        index,
        fixture,
        early_note_id,
        window_note_id,
    })
}

#[tokio::test]
async fn replay_is_bounded_by_the_floor_and_never_rewinds_the_cursors() -> anyhow::Result<()> {
    let test = bounded_replay()?;
    let receiver = test.tracker.watch(
        test.fixture.id,
        test.fixture.address,
        test.fixture.scan_secret.clone(),
        ten(),
    )?;
    let replay = test.tracker.take_replay();
    assert_eq!(
        replay,
        Some(ReplayFrom {
            pending: Some(CurvyEventCursor::new(136, 0, 0, 0)),
            committed: Some(CurvyEventCursor::from(&position(200))),
        })
    );

    super::lifecycle::catch_up(&test.index, &test.tracker, replay.as_ref())
        .await
        .map_err(anyhow::Error::msg)?;

    assert_eq!(receiver.await?, ten());
    assert_eq!(test.state.committed_amount(&test.fixture.id)?, ten());
    let owned = test.state.owned_note_ids()?;
    assert_eq!(owned, vec![test.window_note_id.clone()]);
    assert!(!owned.contains(&test.early_note_id));
    // The forward phases moved on over the foreign events; the replays held that cursor.
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        assert_eq!(test.state.cursor(kind)?, Some(CurvyEventCursor::from(&position(350))));
    }
    Ok(())
}

#[tokio::test]
async fn replay_scans_new_notes_before_history() -> anyhow::Result<()> {
    let test = bounded_replay()?;
    let _receiver = test.tracker.watch(
        test.fixture.id,
        test.fixture.address,
        test.fixture.scan_secret.clone(),
        ten(),
    )?;
    let replay = test.tracker.take_replay();
    super::lifecycle::catch_up(&test.index, &test.tracker, replay.as_ref())
        .await
        .map_err(anyhow::Error::msg)?;

    let asked: Vec<_> = test
        .index
        .pending_afters
        .lock()
        .iter()
        .map(|after| after.as_ref().map(cursor_ordinal))
        .collect();
    // The durable cursor first (new notes), the floor second (history).
    assert_eq!(asked, vec![Some((300, 0, 0, 0)), Some((136, 0, 0, 0))]);
    Ok(())
}

#[tokio::test]
async fn a_reorged_pending_anchor_is_rescanned_unanchored() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(290)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;
    let stale = CurvyEventCursor::from(&position(300));
    state.advance_cursor(CurvyEventKind::Pending, &stale)?;
    let index = ScriptedIndex::default();
    *index.rejected_anchor.lock() = stale.block_hash.clone();
    // Inside the margin before the stale cursor, so only the rewound rescan sees it.
    index.pending.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 295));

    for _ in 0..2 {
        super::lifecycle::catch_up(&index, &tracker, None)
            .await
            .map_err(anyhow::Error::msg)?;
    }

    assert_eq!(receiver.await?, ten());
    let cursor = state.cursor(CurvyEventKind::Pending)?.expect("a pending cursor");
    assert_ne!(cursor.block_hash, stale.block_hash);
    Ok(())
}

/// A copy of `note` as a replacement block carries it after a reorganisation: same position, new
/// block hash.
fn in_replacement_block(mut note: CurvyCommittedNote) -> CurvyCommittedNote {
    note.position.block_hash = Hex32(format!("0x{:064x}", 0xbeef_u64));
    note
}

#[tokio::test]
async fn a_reorged_committed_anchor_is_rescanned_from_before_it() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(290)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;
    let stale = CurvyEventCursor::from(&position(300));
    state.advance_cursor(CurvyEventKind::Committed, &stale)?;
    let index = ScriptedIndex::default();
    *index.rejected_anchor.lock() = stale.block_hash.clone();
    index.pending.lock().push(fixture.note);
    // The replacement block commits the note at the very position the stale cursor names, which
    // resuming after that position would skip.
    let replacement = in_replacement_block(completion(&fixture.note_id, 300));
    index.committed.lock().push(replacement.clone());

    for _ in 0..2 {
        super::lifecycle::catch_up(&index, &tracker, None)
            .await
            .map_err(anyhow::Error::msg)?;
    }

    assert_eq!(state.committed_amount(&fixture.id)?, ten());
    assert_eq!(receiver.await?, ten());
    // Refreshed with the replacement's canonical position and anchor.
    assert_eq!(
        state.cursor(CurvyEventKind::Committed)?,
        Some(CurvyEventCursor::from(&replacement.position))
    );
    Ok(())
}

#[tokio::test]
async fn a_reorged_committed_floor_is_replayed_from_before_it() -> anyhow::Result<()> {
    let test = bounded_replay()?;
    let receiver = test.tracker.watch(
        test.fixture.id,
        test.fixture.address,
        test.fixture.scan_secret.clone(),
        ten(),
    )?;
    // Read from the persisted floors, as after a restart: the committed one is anchored.
    let replay = test.tracker.take_replay().expect("the registration requests a replay");
    let floor = replay.committed.clone().expect("a committed floor");
    assert!(floor.block_hash.is_some());
    // The floor's block was reorganised away: the index refuses its anchor, and the replacement
    // block commits the allocation's note at the very position the floor names.
    *test.index.rejected_anchor.lock() = floor.block_hash.clone();
    {
        let mut committed = test.index.committed.lock();
        committed.retain(|note| note.note_id.0 != test.window_note_id);
        committed.insert(0, in_replacement_block(completion(&test.window_note_id, 200)));
    }

    // Every pass recovers, not only the first.
    for _ in 0..2 {
        super::lifecycle::catch_up(&test.index, &test.tracker, Some(&replay))
            .await
            .map_err(anyhow::Error::msg)?;
    }

    assert_eq!(test.state.committed_amount(&test.fixture.id)?, ten());
    assert_eq!(receiver.await?, ten());
    // The recovered replay held the durable cursors, as every replay does.
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        assert_eq!(test.state.cursor(kind)?, Some(CurvyEventCursor::from(&position(350))));
    }
    Ok(())
}

#[tokio::test]
async fn an_empty_watch_set_stops_every_phase_without_moving_cursors() -> anyhow::Result<()> {
    let new_tracker = || -> anyhow::Result<_> {
        let state = Arc::new(RedbCurvyDepositState::in_memory()?);
        let fixture = owned_candidate(2)?;
        let tracker = CurvyLifecycleTracker::new(Arc::new(RsCoreCurvyNoteDetector::for_token(4)), state.clone());
        // Registered and then abandoned: nobody is waiting.
        drop(tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?);
        assert!(tracker.watched_allocations().is_empty());
        Ok((state, tracker, fixture))
    };

    // Pending forward.
    let (state, tracker, fixture) = new_tracker()?;
    let index = ScriptedIndex::default();
    index.pending.lock().push(fixture.note.clone());
    super::lifecycle::catch_up(&index, &tracker, None)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, None);

    // Pending replay: nothing new after the cursor, a note inside the replay window.
    let (state, tracker, fixture) = new_tracker()?;
    let held = CurvyEventCursor::from(&position(300));
    state.advance_cursor(CurvyEventKind::Pending, &held)?;
    let index = ScriptedIndex::default();
    index.pending.lock().push(fixture.note.clone());
    let replay = ReplayFrom::default();
    super::lifecycle::catch_up(&index, &tracker, Some(&replay))
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(state.cursor(CurvyEventKind::Pending)?, Some(held));
    assert!(state.owned_note_ids()?.is_empty());

    // Committed forward: a committed page whose candidates meet the empty watch set.
    let (state, tracker, fixture) = new_tracker()?;
    let index = ScriptedIndex::default();
    index.committed.lock().push(completion(&fixture.note_id, 3));
    index.committed_candidates.lock().push(fixture.note);
    super::lifecycle::catch_up(&index, &tracker, None)
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(state.cursor(CurvyEventKind::Committed)?, None);
    assert!(state.owned_note_ids()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn an_unfinished_replay_is_not_kept_for_an_empty_watch_set() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(RsCoreCurvyNoteDetector::for_token(4)), state.clone());
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        state.advance_cursor(kind, &CurvyEventCursor::from(&position(5)))?;
    }
    // Registered and then abandoned: nobody is waiting.
    drop(tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?);
    assert!(tracker.watched_allocations().is_empty());
    // The pass envelope takes the registration request before the explicit replay below.
    assert!(tracker.take_replay().is_some());

    // A committed candidate meets the empty watch set during the replay. The replay window
    // reaches past the sampled head, but there is nobody left to finish it for.
    let index = ScriptedIndex::default();
    *index.head.lock() = Some((5, 1));
    let mut candidate = fixture.note;
    candidate.position = position(2);
    index.committed_candidates.lock().push(candidate);
    index.committed.lock().push(completion(&fixture.note_id, 3));
    let replay = ReplayFrom {
        pending: Some(CurvyEventCursor::from(&position(1))),
        committed: Some(CurvyEventCursor::from(&position(1))),
    };
    super::lifecycle::catch_up(&index, &tracker, Some(&replay))
        .await
        .map_err(anyhow::Error::msg)?;
    assert_eq!(
        state.cursor(CurvyEventKind::Committed)?,
        Some(CurvyEventCursor::from(&position(5)))
    );
    assert!(tracker.take_replay().is_none());
    assert!(tracker.take_late_committed_replay().is_none());
    Ok(())
}

/// A store that keeps no replay floors, like an external implementation written before they
/// existed: it delegates everything and leaves `replay_floor` at its default. Its first flag makes
/// the floor read fail, like an unreadable floor row; its second fails the next
/// `owns_value_besides`; its count is how many upcoming `settle_sweep` calls fail.
struct FloorlessState(RedbCurvyDepositState, AtomicBool, AtomicBool, parking_lot::Mutex<usize>);

impl FloorlessState {
    fn new(inner: RedbCurvyDepositState) -> Self {
        Self(
            inner,
            AtomicBool::new(false),
            AtomicBool::new(false),
            Default::default(),
        )
    }

    fn fail_replay_floor(&self) {
        self.1.store(true, Ordering::SeqCst);
    }

    fn fail_next_value_read(&self) {
        self.2.store(true, Ordering::SeqCst);
    }

    fn fail_settles(&self, count: usize) {
        *self.3.lock() = count;
    }
}

impl CurvyDepositState for FloorlessState {
    fn cursor(&self, kind: CurvyEventKind) -> Result<Option<CurvyEventCursor>, CurvyStateError> {
        self.0.cursor(kind)
    }

    fn record_owned_candidate(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<(), CurvyStateError> {
        self.0.record_owned_candidate(note_id, note, cursor)
    }

    fn record_owned_candidate_if_new(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<bool, CurvyStateError> {
        self.0.record_owned_candidate_if_new(note_id, note, cursor)
    }

    fn record_completion(
        &self,
        note_id: &str,
        leaf_index: u64,
        cursor: &CurvyEventCursor,
    ) -> Result<Option<CommittedCurvyNote>, CurvyStateError> {
        self.0.record_completion(note_id, leaf_index, cursor)
    }

    fn advance_cursor(&self, kind: CurvyEventKind, cursor: &CurvyEventCursor) -> Result<(), CurvyStateError> {
        self.0.advance_cursor(kind, cursor)
    }

    fn committed_amount(&self, id: &PixAddressId) -> Result<HoprBalance, CurvyStateError> {
        self.0.committed_amount(id)
    }

    fn committed_notes(&self, id: &PixAddressId) -> Result<Vec<CommittedCurvyNote>, CurvyStateError> {
        self.0.committed_notes(id)
    }

    fn owns_value_besides(&self, id: &PixAddressId, note_ids: &[String]) -> Result<bool, CurvyStateError> {
        if self.2.swap(false, Ordering::SeqCst) {
            return Err(CurvyStateError::Corrupt(format!("unreadable notes of {id:?}")));
        }
        self.0.owns_value_besides(id, note_ids)
    }

    fn settle_sweep(
        &self,
        id: &PixAddressId,
        spent_note_ids: &[String],
        owner: &BjjPublicKey,
        dst: &Address,
    ) -> Result<SettleOutcome, CurvyStateError> {
        let failing = {
            let mut left = self.3.lock();
            let failing = *left > 0;
            *left = left.saturating_sub(1);
            failing
        };
        if failing {
            return Err(CurvyStateError::Corrupt(format!("cannot settle {id:?}")));
        }
        self.0.settle_sweep(id, spent_note_ids, owner, dst)
    }

    fn settled_sweep(&self, id: &PixAddressId) -> Result<Option<SettledSweep>, CurvyStateError> {
        self.0.settled_sweep(id)
    }

    fn record_withdrawal(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError> {
        self.0.record_withdrawal(id, note_ids, dst)
    }

    fn mark_spent(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError> {
        self.0.mark_spent(id, note_ids, dst)
    }

    fn marked_spent(&self, id: &PixAddressId) -> Result<Vec<String>, CurvyStateError> {
        self.0.marked_spent(id)
    }

    fn store_expected_amount(
        &self,
        id: &PixAddressId,
        address: &BjjPublicKey,
        amount: HoprBalance,
    ) -> Result<bool, CurvyStateError> {
        self.0.store_expected_amount(id, address, amount)
    }

    fn expected_amount(&self, id: &PixAddressId) -> Result<ExpectedAmount, CurvyStateError> {
        self.0.expected_amount(id)
    }

    fn owned_note_ids(&self) -> Result<Vec<String>, CurvyStateError> {
        self.0.owned_note_ids()
    }

    fn store_scan_secret(&self, id: &PixAddressId, secret: &CurvyScanSecret) -> Result<(), CurvyStateError> {
        self.0.store_scan_secret(id, secret)
    }

    fn scan_secret(&self, id: &PixAddressId) -> Result<Option<CurvyScanSecret>, CurvyStateError> {
        self.0.scan_secret(id)
    }

    fn remove_scan_secret(&self, id: &PixAddressId) -> Result<(), CurvyStateError> {
        self.0.remove_scan_secret(id)
    }

    fn replay_floor(
        &self,
        id: &PixAddressId,
        kind: CurvyEventKind,
    ) -> Result<Option<CurvyEventCursor>, CurvyStateError> {
        if self.1.load(Ordering::SeqCst) {
            Err(CurvyStateError::Corrupt(format!(
                "unreadable replay floor for {id:?} {kind:?}"
            )))
        } else {
            Ok(None)
        }
    }

    fn wipe_chain_state(&self) -> Result<(), CurvyStateError> {
        self.0.wipe_chain_state()
    }
}

#[derive(Default)]
struct RacySecretGate {
    state: std::sync::Mutex<RacySecretGateState>,
    changed: std::sync::Condvar,
}

#[derive(Default)]
struct RacySecretGateState {
    initial_checks: usize,
    both_checked: bool,
    store_waiters: usize,
    release_store: bool,
}

impl RacySecretGate {
    const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

    fn wait_for_both_initial_checks(&self) {
        let mut state = self.state.lock().expect("racy secret gate");
        state.initial_checks += 1;
        if state.initial_checks >= 2 {
            state.both_checked = true;
            self.changed.notify_all();
            return;
        }
        let (state, wait) = self
            .changed
            .wait_timeout_while(state, Self::WAIT_TIMEOUT, |state| !state.both_checked)
            .expect("racy secret gate");
        assert!(!wait.timed_out(), "both callers did not reach scan_secret in time");
        drop(state);
    }

    fn wait_for_store_waiters(&self, waiters: usize) {
        let state = self.state.lock().expect("racy secret gate");
        let (state, wait) = self
            .changed
            .wait_timeout_while(state, Self::WAIT_TIMEOUT, |state| state.store_waiters < waiters)
            .expect("racy secret gate");
        assert!(
            !wait.timed_out(),
            "both callers did not reach store_scan_secret in time"
        );
        drop(state);
    }

    fn wait_for_store_release(&self) {
        let mut state = self.state.lock().expect("racy secret gate");
        state.store_waiters += 1;
        self.changed.notify_all();
        let (state, wait) = self
            .changed
            .wait_timeout_while(state, Self::WAIT_TIMEOUT, |state| !state.release_store)
            .expect("racy secret gate");
        assert!(!wait.timed_out(), "the test did not release the secret store in time");
        drop(state);
    }

    fn release_store(&self) {
        let mut state = self.state.lock().expect("racy secret gate");
        state.release_store = true;
        self.changed.notify_all();
    }
}

/// A store whose initial secret check is a check-then-store: both callers pass it before either
/// may write.
struct RacySecretState(FloorlessState, Arc<RacySecretGate>);

impl RacySecretState {
    fn new(inner: RedbCurvyDepositState) -> Self {
        Self(FloorlessState::new(inner), Arc::new(RacySecretGate::default()))
    }
}

impl CurvyDepositState for RacySecretState {
    fn cursor(&self, kind: CurvyEventKind) -> Result<Option<CurvyEventCursor>, CurvyStateError> {
        self.0.cursor(kind)
    }

    fn record_owned_candidate(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<(), CurvyStateError> {
        self.0.record_owned_candidate(note_id, note, cursor)
    }

    fn record_owned_candidate_if_new(
        &self,
        note_id: &str,
        note: DetectedCurvyNote,
        cursor: &CurvyEventCursor,
    ) -> Result<bool, CurvyStateError> {
        self.0.record_owned_candidate_if_new(note_id, note, cursor)
    }

    fn record_completion(
        &self,
        note_id: &str,
        leaf_index: u64,
        cursor: &CurvyEventCursor,
    ) -> Result<Option<CommittedCurvyNote>, CurvyStateError> {
        self.0.record_completion(note_id, leaf_index, cursor)
    }

    fn advance_cursor(&self, kind: CurvyEventKind, cursor: &CurvyEventCursor) -> Result<(), CurvyStateError> {
        self.0.advance_cursor(kind, cursor)
    }

    fn committed_amount(&self, id: &PixAddressId) -> Result<HoprBalance, CurvyStateError> {
        self.0.committed_amount(id)
    }

    fn committed_notes(&self, id: &PixAddressId) -> Result<Vec<CommittedCurvyNote>, CurvyStateError> {
        self.0.committed_notes(id)
    }

    fn owns_value_besides(&self, id: &PixAddressId, note_ids: &[String]) -> Result<bool, CurvyStateError> {
        self.0.owns_value_besides(id, note_ids)
    }

    fn settle_sweep(
        &self,
        id: &PixAddressId,
        spent_note_ids: &[String],
        owner: &BjjPublicKey,
        dst: &Address,
    ) -> Result<SettleOutcome, CurvyStateError> {
        self.0.settle_sweep(id, spent_note_ids, owner, dst)
    }

    fn settled_sweep(&self, id: &PixAddressId) -> Result<Option<SettledSweep>, CurvyStateError> {
        self.0.settled_sweep(id)
    }

    fn record_withdrawal(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError> {
        self.0.record_withdrawal(id, note_ids, dst)
    }

    fn mark_spent(&self, id: &PixAddressId, note_ids: &[String], dst: &Address) -> Result<(), CurvyStateError> {
        self.0.mark_spent(id, note_ids, dst)
    }

    fn marked_spent(&self, id: &PixAddressId) -> Result<Vec<String>, CurvyStateError> {
        self.0.marked_spent(id)
    }

    fn store_expected_amount(
        &self,
        id: &PixAddressId,
        address: &BjjPublicKey,
        amount: HoprBalance,
    ) -> Result<bool, CurvyStateError> {
        self.0.store_expected_amount(id, address, amount)
    }

    fn expected_amount(&self, id: &PixAddressId) -> Result<ExpectedAmount, CurvyStateError> {
        self.0.expected_amount(id)
    }

    fn owned_note_ids(&self) -> Result<Vec<String>, CurvyStateError> {
        self.0.owned_note_ids()
    }

    fn store_scan_secret(&self, id: &PixAddressId, secret: &CurvyScanSecret) -> Result<(), CurvyStateError> {
        // Hold the first write until the test has released it: without the pool's guard both
        // callers must reach this point, as a plain check-then-store would.
        self.1.wait_for_store_release();
        self.0.store_scan_secret(id, secret)
    }

    fn scan_secret(&self, id: &PixAddressId) -> Result<Option<CurvyScanSecret>, CurvyStateError> {
        let secret = self.0.scan_secret(id)?;
        // Hold both callers at their initial miss check, so neither can insert before the other
        // has also seen the absence.
        self.1.wait_for_both_initial_checks();
        Ok(secret)
    }

    fn remove_scan_secret(&self, id: &PixAddressId) -> Result<(), CurvyStateError> {
        self.0.remove_scan_secret(id)
    }

    fn wipe_chain_state(&self) -> Result<(), CurvyStateError> {
        self.0.wipe_chain_state()
    }
}

#[test]
fn a_store_without_replay_floors_replays_from_genesis() -> anyhow::Result<()> {
    let inner = RedbCurvyDepositState::in_memory()?;
    let fixture = owned_candidate(1)?;
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        inner.advance_cursor(kind, &CurvyEventCursor::from(&position(300)))?;
    }
    inner.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    // The inner store does keep a floor; the wrapper does not expose it.
    assert!(inner.replay_floor(&fixture.id, CurvyEventKind::Committed)?.is_some());
    let state = Arc::new(FloorlessState::new(inner));
    assert_eq!(state.replay_floor(&fixture.id, CurvyEventKind::Pending)?, None);

    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state);
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret, ten())?;
    assert_eq!(tracker.take_replay(), Some(ReplayFrom::default()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Deposit data
// ---------------------------------------------------------------------------

#[test]
fn deposit_data_round_trips_through_the_wire_form() -> anyhow::Result<()> {
    let id = pix_id(1);
    let secret = scan_secret("07", "08")?;
    let pool = PixPoolId::new(7);
    let data = CurvyDepositData::new(pool, id, secret.public());

    let wire: PixDepositData = data.clone().try_into()?;
    assert_eq!(wire.pool, pool, "the payload names the pool that generated it");
    assert_eq!(wire.id, id);
    assert_eq!(wire.data.len(), 65);

    let back = CurvyDepositData::try_from(wire)?;
    assert_eq!(back, data);
    assert_eq!(back.pool(), pool);
    assert_eq!(back.scan_key(), &secret.public());

    // Not a scan identity: refused at the boundary, before any pool logic runs.
    let garbage = PixDepositData::new(PixPoolId::ORIGINAL, id, vec![7u8; 65]);
    assert!(CurvyDepositData::try_from(garbage).is_err());
    let empty = PixDepositData::new(PixPoolId::ORIGINAL, id, Vec::new());
    assert!(CurvyDepositData::try_from(empty).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------
// The pool over a scripted chain
// ---------------------------------------------------------------------------

/// A note index the test writes to directly, standing in for Blokli.
#[derive(Default)]
struct ScriptedIndex {
    fail_pending: std::sync::atomic::AtomicBool,
    pending_calls: std::sync::atomic::AtomicUsize,
    /// A head to install after the first pending query, simulating an index advancing mid-pass.
    head_after_pending: parking_lot::Mutex<Option<(u64, u64)>>,
    /// The `after` of every `pending_notes` call, in order.
    pending_afters: parking_lot::Mutex<Vec<Option<CurvyEventCursor>>>,
    /// A block anchor the index refuses, as it would one whose block was reorganised away.
    rejected_anchor: parking_lot::Mutex<Option<Hex32>>,
    snapshot_pending: bool,
    pending: parking_lot::Mutex<Vec<CurvyPendingNote>>,
    /// Committed notes served as candidates, for a source whose pending view missed them.
    committed_candidates: parking_lot::Mutex<Vec<CurvyPendingNote>>,
    committed: parking_lot::Mutex<Vec<CurvyCommittedNote>>,
    /// The `after` of every `committed_notes` call, in order.
    committed_afters: parking_lot::Mutex<Vec<Option<CurvyEventCursor>>>,
    /// A registration to run on the first committed query, simulating one landing mid-pass.
    on_committed: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    committed_calls: std::sync::atomic::AtomicUsize,
    /// Fails every `committed_notes` call from the second one on, as an endpoint outage.
    fail_committed_on_second: AtomicBool,
    /// The indexed head and finality, or `None` until a test sets one. An unset head serves every
    /// row and treats the whole index as final.
    head: parking_lot::Mutex<Option<(u64, u64)>>,
    spent_nullifiers: parking_lot::Mutex<HashSet<String>>,
    /// How often a nullifier was asked for.
    nullifier_calls: std::sync::atomic::AtomicUsize,
    /// What to run on the next `nullifier_spent` call, simulating an event landing meanwhile.
    on_nullifier_check: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    known_notes: parking_lot::Mutex<Option<HashSet<String>>>,
    /// How many times `note_known` has been called.
    note_known_calls: std::sync::atomic::AtomicUsize,
    /// How long every `note_known` call takes, standing in for a Blokli round trip.
    note_known_delay: parking_lot::Mutex<Option<Duration>>,
    /// How many upcoming `indexed_head` calls fail, as an endpoint that is not up yet.
    head_failures: parking_lot::Mutex<usize>,
}

fn ordinal(position: &CurvyEventPosition) -> (u64, u64, u64, u64) {
    let read = |value: &Uint64| value.0.parse::<u64>().expect("numeric position");
    (
        read(&position.block),
        read(&position.transaction_index),
        read(&position.log_index),
        read(&position.event_item_index),
    )
}

fn cursor_ordinal(cursor: &CurvyEventCursor) -> (u64, u64, u64, u64) {
    let read = |value: &Uint64| value.0.parse::<u64>().expect("numeric cursor");
    (
        read(&cursor.block),
        read(&cursor.transaction_index),
        read(&cursor.log_index),
        read(&cursor.event_item_index),
    )
}

impl ScriptedIndex {
    fn check_anchor(&self, after: Option<&CurvyEventCursor>) -> Result<(), String> {
        let rejected = self.rejected_anchor.lock();
        match (after.and_then(|cursor| cursor.block_hash.as_ref()), rejected.as_ref()) {
            (Some(anchor), Some(rejected)) if anchor == rejected => Err("unknown block hash".to_owned()),
            _ => Ok(()),
        }
    }
}

#[async_trait]
impl CurvyIndexSource for ScriptedIndex {
    async fn pending_notes(
        &self,
        after: Option<CurvyEventCursor>,
        first: u32,
    ) -> Result<super::PendingNotesPage, String> {
        self.pending_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.pending_afters.lock().push(after.clone());
        if let Some(head) = self.head_after_pending.lock().take() {
            *self.head.lock() = Some(head);
        }
        self.check_anchor(after.as_ref())?;
        if self.fail_pending.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("endpoint unavailable".to_owned());
        }
        let head = *self.head.lock();
        let visible = |note: &&CurvyPendingNote| head.is_none_or(|(head, _)| ordinal(&note.position).0 <= head);
        if self.snapshot_pending {
            return Ok(super::PendingNotesPage {
                notes: self.pending.lock().iter().filter(visible).cloned().collect(),
                has_more: false,
            });
        }
        let after = after.as_ref().map(cursor_ordinal);
        Ok(super::PendingNotesPage::paged(
            self.pending
                .lock()
                .iter()
                .filter(visible)
                .filter(|note| after.is_none_or(|after| ordinal(&note.position) > after))
                .take(first as usize)
                .cloned()
                .collect(),
            first,
        ))
    }

    async fn committed_notes(
        &self,
        after: Option<CurvyEventCursor>,
        first: u32,
    ) -> Result<Vec<CurvyCommittedNote>, String> {
        if let Some(on_committed) = self.on_committed.lock().take() {
            on_committed();
        }
        self.committed_afters.lock().push(after.clone());
        let call = self.committed_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if self.fail_committed_on_second.load(std::sync::atomic::Ordering::SeqCst) && call >= 2 {
            return Err("committed endpoint unavailable".to_owned());
        }
        self.check_anchor(after.as_ref())?;
        let after = after.as_ref().map(cursor_ordinal);
        let head = *self.head.lock();
        Ok(self
            .committed
            .lock()
            .iter()
            .filter(|note| head.is_none_or(|(head, _)| ordinal(&note.position).0 <= head))
            .filter(|note| after.is_none_or(|after| ordinal(&note.position) > after))
            .take(first as usize)
            .cloned()
            .collect())
    }

    async fn committed_candidates(
        &self,
        after: Option<CurvyEventCursor>,
        first: u32,
    ) -> Result<Vec<CurvyPendingNote>, String> {
        let after = after.as_ref().map(cursor_ordinal);
        let head = *self.head.lock();
        Ok(self
            .committed_candidates
            .lock()
            .iter()
            .filter(|note| head.is_none_or(|(head, _)| ordinal(&note.position).0 <= head))
            .filter(|note| after.is_none_or(|after| ordinal(&note.position) > after))
            .take(first as usize)
            .cloned()
            .collect())
    }

    async fn indexed_head(&self) -> Result<(u64, u64), String> {
        let failing = {
            let mut left = self.head_failures.lock();
            let failing = *left > 0;
            *left = left.saturating_sub(1);
            failing
        };
        if failing {
            return Err("endpoint not up yet".to_owned());
        }
        Ok(self.head.lock().unwrap_or((u64::MAX, 0)))
    }

    async fn nullifier_spent(&self, nullifier: String) -> Result<bool, String> {
        self.nullifier_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(on_nullifier_check) = self.on_nullifier_check.lock().take() {
            on_nullifier_check();
        }
        Ok(self.spent_nullifiers.lock().contains(&nullifier))
    }

    async fn note_known(&self, note_id: String) -> Result<bool, String> {
        self.note_known_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let delay = *self.note_known_delay.lock();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        Ok(self
            .known_notes
            .lock()
            .as_ref()
            .is_none_or(|known| known.contains(&note_id)))
    }
}

/// One recorded `withdraw_owners` call: the destination and, per allocation, its note count.
type OwnerWithdrawal = (Address, Vec<(PixAddressId, usize)>);

/// Records what the pool asked of the SDK instead of proving and submitting it.
///
/// Fails with the SDK adapter's own error type, so that what the pool tells apart by type — a
/// settling direct shield — can be scripted as well as what it tells apart by text.
#[derive(Default)]
struct RecordingAdapter {
    funded: parking_lot::Mutex<Vec<(HoprBalance, Address)>>,
    /// What each `fund` call was allowed to do with a shield whose grace is over, in order.
    resends: parking_lot::Mutex<Vec<ShieldResend>>,
    funding_finality_failures: parking_lot::Mutex<usize>,
    /// What the upcoming `fund` calls fail with, in order, before `fund` succeeds.
    fund_failures: parking_lot::Mutex<VecDeque<RsSdkCurvyAdapterError>>,
    /// What `fund` has added, which is what `available_balance` reports.
    available: parking_lot::Mutex<HoprBalance>,
    /// How many upcoming `allocate` calls answer "not in the committed tree yet".
    tree_lag_failures: parking_lot::Mutex<usize>,
    /// Every `allocate` call, successful or not.
    allocate_attempts: parking_lot::Mutex<usize>,
    /// What the upcoming `allocate` calls fail with, in order.
    allocate_failures: parking_lot::Mutex<VecDeque<RsSdkCurvyAdapterError>>,
    allocations: parking_lot::Mutex<Vec<(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)>>,
    withdrawals: parking_lot::Mutex<Vec<(Address, usize)>>,
    /// How many upcoming `withdraw` calls answer "the index did not reconcile with the chain".
    sweep_lag_failures: parking_lot::Mutex<usize>,
    /// What the upcoming `withdraw` calls fail with, in order.
    withdraw_failures: parking_lot::Mutex<VecDeque<RsSdkCurvyAdapterError>>,
    /// Every `withdraw` and `withdraw_owners` call, successful or not.
    withdraw_attempts: parking_lot::Mutex<usize>,
    /// Every successful `withdraw_owners` call: the destination and, per allocation, how many
    /// notes it was given.
    owner_withdrawals: parking_lot::Mutex<Vec<OwnerWithdrawal>>,
    /// Every successful `withdraw_owners` call: per allocation, the public key of the secret its
    /// notes were given with.
    owner_signers: parking_lot::Mutex<Vec<Vec<(PixAddressId, curvy_core::babyjubjub::BabyJubPoint)>>>,
    /// What the upcoming `withdraw_owners` calls fail with, in order.
    owner_withdraw_failures: parking_lot::Mutex<VecDeque<RsSdkCurvyAdapterError>>,
    /// What to run during the next successful `withdraw` or `withdraw_owners` call, simulating an
    /// event landing while its proof settles.
    on_withdraw: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    consistent: parking_lot::Mutex<bool>,
    resets: parking_lot::Mutex<usize>,
    /// Whether a shield is journalled as in flight, which a funding resumes.
    shield_in_flight: parking_lot::Mutex<bool>,
}

impl RecordingAdapter {
    fn consistent() -> Self {
        Self {
            consistent: parking_lot::Mutex::new(true),
            ..Default::default()
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct ScriptedFailure(String);

/// An SDK failure that only carries text, as the SDK's own `anyhow` errors do.
fn sdk_failure(message: &str) -> RsSdkCurvyAdapterError {
    RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("{message}"))
}

/// What the SDK reports while the funding note is committed on chain but not yet in the tree the
/// SDK rebuilds from its (finalized) snapshot.
const TREE_LAG: &str = "Curvy SDK operation failed: PIX aggregation input not found in committed tree";
/// What the SDK says when the note source's finalized checkpoint trails the chain's note index
/// while a batch settles — the sweep-side face of the same lag.
const INDEX_LAG: &str = "Curvy SDK operation failed: sync: index did not reconcile after retries: 70 indexed leaves \
                         build root 1; checkpoint root 1; chain noteIndex 75 has root 2";

#[async_trait]
impl CurvySdkAdapter for RecordingAdapter {
    type Error = RsSdkCurvyAdapterError;

    async fn fund(
        &self,
        gross: HoprBalance,
        recovery_address: Address,
        resend: ShieldResend,
    ) -> Result<(), Self::Error> {
        self.funded.lock().push((gross, recovery_address));
        self.resends.lock().push(resend);
        if let Some(failure) = self.fund_failures.lock().pop_front() {
            return Err(failure);
        }
        let mut waiting = self.funding_finality_failures.lock();
        if *waiting > 0 {
            *waiting -= 1;
            return Err(RsSdkCurvyAdapterError::RelayFinalityPending);
        }
        *self.available.lock() += gross;
        Ok(())
    }

    async fn shield_in_flight(&self) -> bool {
        *self.shield_in_flight.lock()
    }

    async fn available_balance(&self) -> Result<HoprBalance, Self::Error> {
        Ok(*self.available.lock())
    }

    async fn allocate(
        &self,
        deposits: Vec<(PixAddressId, BjjPublicKey, CurvyScanPublicKey, HoprBalance)>,
    ) -> Result<(), Self::Error> {
        *self.allocate_attempts.lock() += 1;
        if let Some(error) = self.allocate_failures.lock().pop_front() {
            return Err(error);
        }
        {
            let mut lagging = self.tree_lag_failures.lock();
            if *lagging > 0 {
                *lagging -= 1;
                return Err(sdk_failure(TREE_LAG));
            }
        }
        self.allocations.lock().extend(deposits);
        Ok(())
    }

    async fn withdraw(
        &self,
        _secret: &ScalarSigningKey,
        notes: Vec<CommittedCurvyNote>,
        dst: Address,
        _amount: Option<HoprBalance>,
    ) -> Result<CurvyWithdrawalOutcome, Self::Error> {
        *self.withdraw_attempts.lock() += 1;
        {
            let mut lagging = self.sweep_lag_failures.lock();
            if *lagging > 0 {
                *lagging -= 1;
                return Err(sdk_failure(INDEX_LAG));
            }
        }
        if let Some(error) = self.withdraw_failures.lock().pop_front() {
            return Err(error);
        }
        if let Some(on_withdraw) = self.on_withdraw.lock().take() {
            on_withdraw();
        }
        self.withdrawals.lock().push((dst, notes.len()));
        let withdrawn = notes
            .iter()
            .fold(HoprBalance::zero(), |total, note| total + note.deposit.amount);
        Ok(CurvyWithdrawalOutcome {
            // Like the SDK adapter, zero-amount notes are left out of the withdrawal.
            spent_note_ids: notes
                .iter()
                .filter(|note| !note.deposit.amount.is_zero())
                .map(|note| {
                    format!(
                        "0x{:064x}",
                        U256::from_be_bytes(curvy_core::field::fr_to_be_32(&note.note.id()))
                    )
                })
                .collect(),
            withdrawn,
        })
    }

    async fn withdraw_owners(
        &self,
        owners: Vec<(PixAddressId, &ScalarSigningKey, Vec<CommittedCurvyNote>)>,
        dst: Address,
    ) -> Result<CurvyOwnersWithdrawalOutcome, Self::Error> {
        *self.withdraw_attempts.lock() += 1;
        {
            let mut lagging = self.sweep_lag_failures.lock();
            if *lagging > 0 {
                *lagging -= 1;
                return Err(sdk_failure(INDEX_LAG));
            }
        }
        if let Some(error) = self.owner_withdraw_failures.lock().pop_front() {
            return Err(error);
        }
        if let Some(on_withdraw) = self.on_withdraw.lock().take() {
            on_withdraw();
        }
        self.owner_withdrawals
            .lock()
            .push((dst, owners.iter().map(|(id, _, notes)| (*id, notes.len())).collect()));
        self.owner_signers.lock().push(
            owners
                .iter()
                .map(|(id, secret, _)| (*id, *secret.verifying_key()))
                .collect(),
        );
        let withdrawn = owners
            .iter()
            .flat_map(|(_, _, notes)| notes)
            .fold(HoprBalance::zero(), |total, note| total + note.deposit.amount);
        Ok(CurvyOwnersWithdrawalOutcome {
            // Like the SDK adapter, zero-amount notes are left out of the withdrawal.
            spent_note_ids: owners
                .iter()
                .map(|(id, _, notes)| {
                    let spent = notes
                        .iter()
                        .filter(|note| !note.deposit.amount.is_zero())
                        .map(|note| {
                            format!(
                                "0x{:064x}",
                                U256::from_be_bytes(curvy_core::field::fr_to_be_32(&note.note.id()))
                            )
                        })
                        .collect();
                    (*id, spent)
                })
                .collect(),
            withdrawn,
        })
    }

    async fn chain_state_is_consistent(&self) -> Result<bool, Self::Error> {
        Ok(*self.consistent.lock())
    }

    fn reset_chain_state(&self) -> Result<(), Self::Error> {
        *self.resets.lock() += 1;
        Ok(())
    }
}

const SAFE: [u8; 20] = [0x5a; 20];
/// A Safe the node moves to between two sweeps.
const NEXT_SAFE: [u8; 20] = [0xa5; 20];

type ChainNodeOf = ChainNode<
    Arc<crate::testing::TestChainConnector<crate::testing::BlokliTestClient<crate::testing::FullStateEmulator>>>,
>;

/// A node over a real chain connector, so that the `HasChainApi` bound is met by the same kind
/// of type production uses. The chain itself is never touched by these tests.
async fn test_node() -> anyhow::Result<Arc<ChainNodeOf>> {
    let me = ChainKeypair::from_secret(&hex_literal::hex!(
        "492057cf93e99b31d2a85bc5e98a9c3aa0021feec52c227cc8170e8f7d047775"
    ))?;
    let sim = BlokliTestStateBuilder::default()
        .with_generated_accounts(
            &[&me.public().to_address()],
            false,
            XDaiBalance::new_base(1),
            HoprBalance::new_base(1000),
        )
        // The Safe the node identity names, which a funding reads the balance of.
        .with_balances([(
            hopr_api::node::NodeOnchainIdentity::default().safe_address,
            HoprBalance::new_base(1000),
        )])
        .build_dynamic_client(Address::from(SAFE));
    let connector = create_test_blokli_connector(&me, sim, Address::from(SAFE)).await?;
    Ok(Arc::new(ChainNode(Arc::new(connector))))
}

/// The direct shield of the note `(1, 2, 1000, [4, 5], 6)` through `aggregator`.
fn direct_shield_payload(aggregator: Address) -> Erc777Payload {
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
}

/// A direct shield is one ERC-777 `send` from the node's Safe, made by the node's own chain API:
/// the Safe pays the gross amount, the router is credited, and the node account, which only signs,
/// is not drawn on.
#[test_log::test(tokio::test)]
async fn a_direct_shield_is_sent_from_the_safe_by_the_node_chain_api() -> anyhow::Result<()> {
    use hopr_api::{
        chain::ChainValues,
        types::{
            crypto::prelude::OffchainKeypair,
            internal::prelude::{AccountEntry, AccountType},
        },
    };

    let me = ChainKeypair::random();
    let safe: Address = [0x5a; 20].into();
    let router: Address = [0xbb; 20].into();
    let aggregator: Address = [0xcc; 20].into();
    let sim = BlokliTestStateBuilder::default()
        .with_accounts([(
            AccountEntry {
                public_key: *OffchainKeypair::random().public(),
                chain_addr: me.public().to_address(),
                entry_type: AccountType::NotAnnounced,
                safe_address: Some(safe),
                key_id: 0u32.into(),
            },
            HoprBalance::new_base(1000),
            XDaiBalance::new_base(10),
        )])
        .build_dynamic_client(Address::from(SAFE));
    let api = Arc::new(create_test_blokli_connector(&me, sim, Address::from(SAFE)).await?);

    let gross = 25_u128;
    let shielder = super::safe_direct_shielder(Arc::clone(&api));
    shielder(direct_shield_payload(aggregator), router, gross).await?;

    let hopr = |address: Address| {
        let api = Arc::clone(&api);
        async move { ChainValues::balance::<_, Address>(&*api, address).await }
    };
    let moved = HoprBalance::from(U256::from(gross));
    assert_eq!(hopr(safe).await?, HoprBalance::new_base(1000) - moved, "the Safe pays");
    assert_eq!(hopr(router).await?, moved, "the router is credited");
    assert!(
        hopr(me.public().to_address()).await?.is_zero(),
        "the node account signs the module call and pays nothing but gas"
    );
    Ok(())
}

/// One recorded `send_erc777`: the amount, the recipient and the payload.
type RecordedSend = (HoprBalance, Address, Erc777Payload);

/// The chain API the shield tests hand the pool: it records every `send`, its pending future
/// ends as scripted (`None` is a confirmation), and its `submission_failure` answers as scripted,
/// so that what the shielder and the funder make of each answer is the only thing under test:
/// the classification itself belongs to the chain API.
#[derive(Clone, Default)]
struct RecordingChainApi {
    sends: Arc<parking_lot::Mutex<Vec<RecordedSend>>>,
    pending_fails: Option<hopr_api::chain::SubmissionFailure>,
}

impl RecordingChainApi {
    fn pending(&self) -> futures::future::BoxFuture<'static, Result<hopr_api::chain::ChainReceipt, ScriptedFailure>> {
        use futures::FutureExt;
        let failed = self.pending_fails.is_some();
        async move {
            if failed {
                Err(ScriptedFailure("the transaction failed".to_owned()))
            } else {
                Ok(hopr_api::chain::ChainReceipt::default())
            }
        }
        .boxed()
    }
}

#[async_trait]
impl hopr_api::chain::ChainWriteAccountOperations for RecordingChainApi {
    type Error = ScriptedFailure;

    fn submission_failure(&self, error: &Self::Error) -> hopr_api::chain::SubmissionFailure {
        assert_eq!(
            error.0, "the transaction failed",
            "classifies the pending future's error"
        );
        self.pending_fails.expect("only a failure is classified")
    }

    async fn announce(
        &self,
        _multiaddrs: &[hopr_api::types::internal::prelude::Multiaddr],
        _key: &hopr_api::types::crypto::prelude::OffchainKeypair,
    ) -> Result<
        futures::future::BoxFuture<'life0, Result<hopr_api::chain::ChainReceipt, Self::Error>>,
        hopr_api::chain::AnnouncementError<Self::Error>,
    > {
        unreachable!("a shield does not announce")
    }

    async fn withdraw<C: hopr_api::types::primitive::prelude::Currency + Send>(
        &self,
        _balance: hopr_api::types::primitive::prelude::Balance<C>,
        _recipient: &Address,
    ) -> Result<futures::future::BoxFuture<'life0, Result<hopr_api::chain::ChainReceipt, Self::Error>>, Self::Error>
    {
        Ok(self.pending())
    }

    async fn send_erc777(
        &self,
        balance: HoprBalance,
        recipient: &Address,
        payload: &Erc777Payload,
    ) -> Result<futures::future::BoxFuture<'life0, Result<hopr_api::chain::ChainReceipt, Self::Error>>, Self::Error>
    {
        self.sends.lock().push((balance, *recipient, payload.clone()));
        Ok(self.pending())
    }

    async fn withdraw_from_signer<C: hopr_api::types::primitive::prelude::Currency + Send>(
        &self,
        _signer: &ChainKeypair,
        _balance: hopr_api::types::primitive::prelude::Balance<C>,
        _recipient: &Address,
    ) -> Result<futures::future::BoxFuture<'life0, Result<hopr_api::chain::ChainReceipt, Self::Error>>, Self::Error>
    {
        unreachable!("a shield does not withdraw from the node account")
    }

    async fn register_safe(
        &self,
        _safe_address: &Address,
    ) -> Result<
        futures::future::BoxFuture<'life0, Result<hopr_api::chain::ChainReceipt, Self::Error>>,
        hopr_api::chain::SafeRegistrationError<Self::Error>,
    > {
        unreachable!("a shield does not register a Safe")
    }
}

/// What the chain API is handed is exactly the ERC-777 `send` a direct shield is: the gross
/// amount, the router as the recipient, and the router's payload — the aggregator and the note.
#[test_log::test(tokio::test)]
async fn the_direct_shielder_hands_the_router_payload_to_the_chain_api() -> anyhow::Result<()> {
    let api = RecordingChainApi::default();
    let router: Address = [0xbb; 20].into();
    let aggregator: Address = [0xcc; 20].into();
    let gross = 25_u128;

    let shielder = super::safe_direct_shielder(api.clone());
    shielder(direct_shield_payload(aggregator), router, gross).await?;

    let sends = api.sends.lock().clone();
    assert_eq!(
        sends,
        vec![(
            HoprBalance::from(U256::from(gross)),
            router,
            direct_shield_payload(aggregator)
        )],
        "one send: the gross amount to the router, carrying the router's payload"
    );
    Ok(())
}

/// What the shielder and the funder make of the chain API's own classification of a failed
/// transaction: each answer maps to the failure that says what the float is left in, with the
/// error's text as its reason, and a confirmation carries the transaction hash.
#[tokio::test]
async fn a_failed_shield_transaction_is_classified_by_the_chain_api() {
    use hopr_api::chain::SubmissionFailure;

    use super::{Confirmed, ShieldFailure};

    let router: Address = [0xbb; 20].into();
    let hash = hopr_api::chain::ChainReceipt::default().to_string();
    for pending_fails in [
        None,
        Some(SubmissionFailure::NotSubmitted),
        Some(SubmissionFailure::Reverted),
        Some(SubmissionFailure::Unknown),
    ] {
        let api = RecordingChainApi {
            pending_fails,
            ..Default::default()
        };
        let shielder = super::safe_direct_shielder(api.clone());
        let funder = super::safe_funder(api);
        let outcomes = [
            shielder(direct_shield_payload([0xcc; 20].into()), router, 25).await,
            funder(router, HoprBalance::from(U256::from(25_u8))).await,
        ];
        for outcome in outcomes {
            match (pending_fails, outcome) {
                (None, Ok(confirmed)) => assert_eq!(confirmed, Confirmed { tx: hash.clone() }),
                (Some(SubmissionFailure::NotSubmitted), Err(ShieldFailure::NotSubmitted(reason)))
                | (Some(SubmissionFailure::Reverted), Err(ShieldFailure::Reverted { reason }))
                | (Some(SubmissionFailure::Unknown), Err(ShieldFailure::Unconfirmed(reason))) => {
                    assert_eq!(reason, "the transaction failed")
                }
                (script, outcome) => panic!("{script:?} became {outcome:?}"),
            }
        }
    }
}

/// A direct shield that is settling, or confirmed and not yet indexed, is waited out by funding;
/// any other failure of it is not.
#[test]
fn a_settling_direct_shield_is_lag() {
    use super::sdk::RsSdkCurvyAdapterError as Error;
    let settling = Error::ShieldSettling {
        note: "0x01".into(),
        gross: 7,
        since: None,
        resend_after: None,
    };
    let unindexed = Error::ShieldConfirmedUnindexed {
        note: "0x01".into(),
        gross: 7,
        tx: "0x02".into(),
        resend_after: None,
    };
    assert!(super::shield_lag(&settling).is_some(), "{settling}");
    assert!(super::shield_lag(&unindexed).is_some(), "{unindexed}");
    assert!(super::shield_lag(&Error::Funding("refused".into())).is_none());
}

struct Harness {
    pool: CurvyDepositPool<ChainNodeOf, ScriptedIndex, RecordingAdapter, RedbCurvyDepositState>,
    index: Arc<ScriptedIndex>,
    adapter: Arc<RecordingAdapter>,
    _dir: tempfile::TempDir,
}

/// A pool whose deposit and funding budgets are both `tracking_time`.
async fn harness(adapter: RecordingAdapter, tracking_time: Duration) -> anyhow::Result<Harness> {
    harness_with_budgets(adapter, tracking_time, tracking_time).await
}

async fn harness_with_budgets(
    adapter: RecordingAdapter,
    tracking_time: Duration,
    funding_time: Duration,
) -> anyhow::Result<Harness> {
    let dir = tempfile::tempdir()?;
    let state = RedbCurvyDepositState::open(dir.path().join("curvy-pix.redb"), TEST_PASSWORD)?;
    let node = test_node().await?;
    let cfg = CurvyDepositPoolConfig {
        max_deposit_tracking_time: tracking_time,
        max_funding_time: funding_time,
        token: Some(4),
        ..Default::default()
    };
    let pool = CurvyDepositPool::with_parts(
        node,
        cfg,
        ScriptedIndex::default(),
        adapter,
        RsCoreCurvyNoteDetector::for_token(4),
        state,
    );
    Ok(Harness {
        index: Arc::clone(&pool.index),
        adapter: Arc::clone(&pool.adapter),
        pool,
        _dir: dir,
    })
}

#[test_log::test(tokio::test)]
async fn pool_round_trip_generate_deposit_notify_and_sweep() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let address = *owner.public();

    // Exit: the deposit data is a fresh scan identity whose secret is durable before it is
    // handed out, and asking again yields the same identity.
    let data = pool.generate_deposit_data(&id).await?;
    assert_eq!(data.id(), &id);
    let stored = pool.state().scan_secret(&id)?.expect("the secret is persisted");
    assert_eq!(&stored.public(), data.scan_key());
    assert_eq!(pool.generate_deposit_data(&id).await?, data);

    // Entry: whoever decides to fund shields the float from the Safe (the portal's recovery
    // address is the node's Safe, whatever the node says it is); a deposit then allocates from
    // that funding and shields nothing itself.
    assert!(pool.available_balance().await?.is_zero());
    pool.fund(HoprBalance::new_base(100)).await?;
    let safe = pool.node.identity().safe_address;
    assert_eq!(
        harness.adapter.funded.lock().as_slice(),
        &[(HoprBalance::new_base(100), safe)]
    );
    assert_eq!(pool.available_balance().await?, HoprBalance::new_base(100));
    pool.deposit_funds_to(&id, &address, ten(), data.clone()).await?;
    assert_eq!(harness.adapter.funded.lock().len(), 1, "a deposit does not shield");
    assert_eq!(
        harness.adapter.allocations.lock().as_slice(),
        &[(id, address, *data.scan_key(), ten())]
    );

    // The chain publishes the allocation the Entry made, sealed for that scan identity.
    let (pending, note_id) = pending_note_for(data.scan_key(), &address, 10, 4, "11", 5)?;
    harness.index.pending.lock().push(pending);

    // Exit: waits for it to be committed and final.
    let notification = pool.notify_deposit(id, address, ten())?;
    harness.index.committed.lock().push(completion(&note_id, 6));
    let (confirmed_id, confirmed_address, confirmed) = notification.await?;
    assert_eq!((confirmed_id, confirmed_address, confirmed), (id, address, ten()));
    assert_eq!(pool.state().committed_amount(&id)?, ten());

    // Exit: sweeps with the reconstructed key, to the Safe.
    pool.withdraw_deposit(&id, &owner, Address::from(SAFE), None).await?;
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1)]
    );
    assert!(pool.state().committed_notes(&id)?.is_empty());
    assert!(pool.state().scan_secret(&id)?.is_none());
    Ok(())
}

#[test_log::test(tokio::test)]
async fn a_note_committed_before_it_was_seen_pending_is_still_discovered() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let address = *owner.public();
    let data = pool.generate_deposit_data(&id).await?;
    pool.deposit_funds_to(&id, &address, ten(), data.clone()).await?;
    // The announcement never reaches the pending view (Curvy's indexer serves finalized
    // checkpoints, and the batch prover was faster than finality); the committed row is all
    // the Exit ever sees.
    let (candidate, note_id) = pending_note_for(data.scan_key(), &address, 10, 4, "11", 5)?;
    harness.index.committed_candidates.lock().push(candidate);
    let notification = pool.notify_deposit(id, address, ten())?;
    harness.index.committed.lock().push(completion(&note_id, 6));
    let (confirmed_id, confirmed_address, confirmed) = notification.await?;
    assert_eq!((confirmed_id, confirmed_address, confirmed), (id, address, ten()));
    assert_eq!(pool.state().committed_amount(&id)?, ten());
    pool.withdraw_deposit(&id, &owner, Address::from(SAFE), None).await?;
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1)]
    );
    Ok(())
}

#[tokio::test]
async fn sweeping_an_allocation_with_nothing_committed_keeps_the_key() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let id = pix_id(1);

    // `CriteriaNotSatisfied` rather than `Ok`: the strategy deletes the recovery key on `Ok`.
    let result = harness
        .pool
        .withdraw_deposit(&id, &BjjKeypair::random(), Address::from(SAFE), None)
        .await;
    assert!(matches!(result, Err(StrategyError::CriteriaNotSatisfied)), "{result:?}");
    assert!(harness.adapter.withdrawals.lock().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_sweep_removes_zero_amount_notes_from_the_store() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let address = *owner.public();
    let data = pool.generate_deposit_data(&id).await?;
    let (pending, note_id) = pending_note_for(data.scan_key(), &address, 10, 4, "13", 5)?;
    harness.index.pending.lock().push(pending);
    let notification = pool.notify_deposit(id, address, ten())?;
    harness.index.committed.lock().push(completion(&note_id, 6));
    notification.await?;

    // A zero-amount note, as a store written before the scan skipped them holds.
    let zero = KnownOwner::new(
        bjj_point(&address).map_err(anyhow::Error::msg)?,
        Bn254Fr::from_fr(curvy_core::Fr::from(9_u8)),
    )
    .note(
        curvy_core::Fr::from(0_u8),
        curvy_core::Fr::from(4_u8),
        (curvy_core::Fr::from(1_u8), curvy_core::Fr::from(2_u8)),
        curvy_core::Fr::from(3_u8),
    );
    let zero_id = format!(
        "0x{:064x}",
        U256::from_be_bytes(curvy_core::field::fr_to_be_32(&zero.id()))
    );
    pool.state().record_owned_candidate(
        &zero_id,
        DetectedCurvyNote {
            deposit: OwnedCurvyDeposit {
                id,
                address,
                amount: HoprBalance::zero(),
            },
            note: zero,
        },
        &CurvyEventCursor::from(&position(9)),
    )?;
    pool.state()
        .record_completion(&zero_id, 8, &CurvyEventCursor::from(&position(10)))?;
    assert_eq!(pool.state().committed_notes(&id)?.len(), 2);

    pool.withdraw_deposit(&id, &owner, Address::from(SAFE), None).await?;
    assert!(pool.state().committed_notes(&id)?.is_empty());
    assert!(pool.state().owned_note_ids()?.is_empty());
    Ok(())
}

/// Records a committed note of `amount` for allocation `id`, owned by `owner`, straight into the
/// pool's state. `secret` keeps the note ids of one test apart.
fn record_committed_note(
    state: &impl CurvyDepositState,
    id: PixAddressId,
    owner: &BjjKeypair,
    amount: u8,
    secret: u64,
) -> anyhow::Result<String> {
    let note_id = record_owned_note(state, id, owner, amount, secret)?;
    state.record_completion(&note_id, secret, &CurvyEventCursor::from(&position(2 * secret + 1)))?;
    Ok(note_id)
}

/// Records an owned note of `amount` for `id` that has not committed yet, and returns its id. The
/// deposit counts as announced, with no amount to wait for unless one was given before.
fn record_owned_note(
    state: &impl CurvyDepositState,
    id: PixAddressId,
    owner: &BjjKeypair,
    amount: u8,
    secret: u64,
) -> anyhow::Result<String> {
    if state.scan_secret(&id)?.is_none() {
        state.store_scan_secret(&id, &scan_secret("01", "02")?)?;
    }
    let address = *owner.public();
    if state.expected_amount(&id)? == ExpectedAmount::Unknown {
        state.store_expected_amount(&id, &address, HoprBalance::zero())?;
    }
    let note = KnownOwner::new(
        bjj_point(&address).map_err(anyhow::Error::msg)?,
        Bn254Fr::from_fr(curvy_core::Fr::from(secret)),
    )
    .note(
        curvy_core::Fr::from(amount),
        curvy_core::Fr::from(4_u8),
        (curvy_core::Fr::from(1_u8), curvy_core::Fr::from(2_u8)),
        curvy_core::Fr::from(3_u8),
    );
    let note_id = format!(
        "0x{:064x}",
        U256::from_be_bytes(curvy_core::field::fr_to_be_32(&note.id()))
    );
    state.record_owned_candidate(
        &note_id,
        DetectedCurvyNote {
            deposit: OwnedCurvyDeposit {
                id,
                address,
                amount: HoprBalance::from(U256::from(amount)),
            },
            note,
        },
        &CurvyEventCursor::from(&position(2 * secret)),
    )?;
    Ok(note_id)
}

/// Marks every committed note of `id` as spent on chain, by a withdrawal of this pool to [`SAFE`]
/// whose outcome was lost.
fn spend_committed_notes(harness: &Harness, id: &PixAddressId) -> anyhow::Result<()> {
    spend_notes(&harness.index, harness.pool.state(), id)
}

fn spend_notes(index: &ScriptedIndex, state: &impl CurvyDepositState, id: &PixAddressId) -> anyhow::Result<()> {
    for note in state.committed_notes(id)? {
        state.record_withdrawal(id, &[committed_note_id(&note)], &Address::from(SAFE))?;
    }
    report_spent(index, state, id)
}

/// Has the index report every committed note of `id` as spent.
fn report_spent(index: &ScriptedIndex, state: &impl CurvyDepositState, id: &PixAddressId) -> anyhow::Result<()> {
    for note in state.committed_notes(id)? {
        let nullifier = U256::from_be_bytes(curvy_core::field::fr_to_be_32(&note.note.nullifier()));
        index.spent_nullifiers.lock().insert(format!("{nullifier:#066x}"));
    }
    Ok(())
}

/// Has the index serve a note of ten for `address`, announced at `block` and committed in the
/// next one, and returns its id.
fn index_note(
    index: &ScriptedIndex,
    scan_key: &CurvyScanPublicKey,
    address: &BjjPublicKey,
    ephemeral_r: &str,
    block: u64,
) -> anyhow::Result<String> {
    let (note, note_id) = pending_note_for(scan_key, address, 10, 4, ephemeral_r, block)?;
    index.pending.lock().push(note);
    index.committed.lock().push(completion(&note_id, block + 1));
    Ok(note_id)
}

/// Sweeps the first of `keys` to [`SAFE`], on its own or as a batch of one, and returns its outcome.
async fn sweep_first<S: CurvyDepositState>(
    pool: &CurvyDepositPool<ChainNodeOf, ScriptedIndex, RecordingAdapter, S>,
    keys: &[(PixAddressId, BjjKeypair)],
    batch: bool,
) -> Result<(), StrategyError> {
    sweep_first_to(pool, keys, batch, Address::from(SAFE)).await
}

async fn sweep_first_to<S: CurvyDepositState>(
    pool: &CurvyDepositPool<ChainNodeOf, ScriptedIndex, RecordingAdapter, S>,
    keys: &[(PixAddressId, BjjKeypair)],
    batch: bool,
    dst: Address,
) -> Result<(), StrategyError> {
    if batch {
        let outcomes = pool.withdraw_multiple_deposits(&keys[..1], dst).await?;
        assert_eq!(outcomes.len(), 1);
        outcomes.into_iter().next().expect("one outcome").map(|_| ())
    } else {
        pool.withdraw_deposit(&keys[0].0, &keys[0].1, dst, None).await
    }
}

/// Whether a sweep failed because spent notes may have gone to another destination.
fn is_paid_elsewhere(result: &Result<(), StrategyError>) -> bool {
    matches!(
        result,
        Err(StrategyError::Other(error)) if matches!(
            error.downcast_ref::<CurvyDepositPoolError>(),
            Some(CurvyDepositPoolError::PaidElsewhere { .. })
        )
    )
}

/// Records an uncommitted note of ten for `id`, and returns what commits it.
fn late_note(
    harness: &Harness,
    id: PixAddressId,
    owner: &BjjKeypair,
    secret: u64,
) -> anyhow::Result<Box<dyn FnOnce() + Send>> {
    let note_id = record_owned_note(harness.pool.state(), id, owner, 10, secret)?;
    let tracker = Arc::clone(&harness.pool.tracker);
    Ok(Box::new(move || {
        tracker
            .state
            .record_completion(&note_id, secret, &CurvyEventCursor::from(&position(2 * secret + 1)))
            .expect("the late note commits");
    }))
}

/// `count` allocations, each with a scan secret and one committed note of ten.
fn committed_allocations(
    state: &impl CurvyDepositState,
    count: u32,
) -> anyhow::Result<Vec<(PixAddressId, BjjKeypair)>> {
    (1..=count)
        .map(|index| {
            let id = pix_id(index);
            let owner = BjjKeypair::random();
            state.store_scan_secret(&id, &scan_secret("01", "02")?)?;
            record_committed_note(state, id, &owner, 10, u64::from(index))?;
            Ok((id, owner))
        })
        .collect()
}

#[tokio::test]
async fn a_batch_sweep_withdraws_every_owner_in_one_proof() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 3)?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 3);
    assert!(outcomes.iter().all(Result::is_ok), "every allocation is swept");
    assert_eq!(
        harness.adapter.owner_withdrawals.lock().as_slice(),
        &[(
            Address::from(SAFE),
            keys.iter().map(|(id, _)| (*id, 1)).collect::<Vec<_>>()
        )]
    );
    let signers = keys
        .iter()
        .map(|(id, key)| {
            let secret = super::detect::bjj_secret(key).map_err(anyhow::Error::msg)?;
            Ok((*id, *secret.verifying_key()))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    assert_eq!(
        harness.adapter.owner_signers.lock().as_slice(),
        &[signers],
        "each allocation's notes are signed with its own key"
    );
    assert!(
        harness.adapter.withdrawals.lock().is_empty(),
        "no allocation is swept on its own"
    );
    for (id, _) in &keys {
        assert!(pool.state().committed_notes(id)?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_batch_sweep_starts_a_new_proof_past_ten_notes() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 12)?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert!(outcomes.iter().all(Result::is_ok));
    let proofs = harness
        .adapter
        .owner_withdrawals
        .lock()
        .iter()
        .map(|(_, owners)| owners.len())
        .collect::<Vec<_>>();
    assert_eq!(proofs, vec![10, 2]);
    Ok(())
}

#[tokio::test]
async fn a_failed_batch_proof_fails_each_of_its_allocations_and_keeps_their_notes() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    adapter
        .owner_withdraw_failures
        .lock()
        .push_back(sdk_failure("relayer refused the withdrawal"));
    let harness = harness(adapter, Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 2)?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 2);
    assert!(
        outcomes.iter().all(Result::is_err),
        "the proof's allocations fail together"
    );
    for (id, _) in &keys {
        assert_eq!(
            pool.state().committed_notes(id)?.len(),
            1,
            "a failed sweep keeps its notes"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_batch_proof_that_fails_before_submission_sweeps_its_allocations_one_by_one() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    adapter
        .owner_withdraw_failures
        .lock()
        .push_back(RsSdkCurvyAdapterError::BeforeSubmission {
            source: anyhow::anyhow!("PIX withdrawal cannot spend the same note twice"),
            out_of_funding: false,
        });
    let harness = harness(adapter, Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 3)?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 3);
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert!(harness.adapter.owner_withdrawals.lock().is_empty());
    assert_eq!(
        harness.adapter.withdrawals.lock().len(),
        3,
        "each allocation is swept on its own"
    );
    for (id, _) in &keys {
        assert!(pool.state().committed_notes(id)?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_batch_sweep_counts_an_allocation_whose_notes_are_all_spent_as_swept() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 2)?;
    let (spent_id, _) = keys[0];
    spend_committed_notes(&harness, &spent_id)?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 2);
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(
        harness.adapter.owner_withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), vec![(keys[1].0, 1)])],
        "only the allocation with an unspent note is withdrawn"
    );
    assert!(harness.adapter.withdrawals.lock().is_empty());
    assert!(pool.state().committed_notes(&spent_id)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_spent_allocation_with_a_note_still_to_commit_is_not_counted_as_swept() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_millis(300)).await?;
        let pool = &harness.pool;
        let keys = committed_allocations(pool.state(), 1)?;
        let (id, owner) = &keys[0];
        spend_committed_notes(&harness, id)?;
        record_owned_note(pool.state(), *id, owner, 10, 7)?;

        let result = if batch {
            let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;
            assert_eq!(outcomes.len(), 1);
            outcomes.into_iter().next().expect("one outcome").map(|_| ())
        } else {
            pool.withdraw_deposit(id, owner, Address::from(SAFE), None).await
        };
        assert!(
            matches!(result, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {result:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_note_that_commits_while_spent_notes_are_checked_is_still_swept() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
        let pool = &harness.pool;
        let keys = committed_allocations(pool.state(), 1)?;
        let (id, owner) = &keys[0];
        spend_committed_notes(&harness, id)?;
        *harness.index.on_nullifier_check.lock() = Some(late_note(&harness, *id, owner, 7)?);

        let result = if batch {
            let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;
            outcomes.into_iter().next().expect("one outcome").map(|_| ())
        } else {
            pool.withdraw_deposit(id, owner, Address::from(SAFE), None).await
        };

        assert!(result.is_ok(), "batch {batch}: {result:?}");
        assert_eq!(
            harness.adapter.withdrawals.lock().as_slice(),
            &[(Address::from(SAFE), 1)],
            "batch {batch}: the late note is withdrawn"
        );
        assert!(pool.state().committed_notes(id)?.is_empty());
    }
    Ok(())
}

/// A pool over a store whose reads and cleanups can be made to fail.
async fn failing_pool() -> anyhow::Result<CurvyDepositPool<ChainNodeOf, ScriptedIndex, RecordingAdapter, FloorlessState>>
{
    Ok(CurvyDepositPool::with_parts(
        test_node().await?,
        CurvyDepositPoolConfig {
            max_deposit_tracking_time: Duration::from_secs(5),
            token: Some(4),
            ..Default::default()
        },
        ScriptedIndex::default(),
        RecordingAdapter::consistent(),
        RsCoreCurvyNoteDetector::for_token(4),
        FloorlessState::new(RedbCurvyDepositState::in_memory()?),
    ))
}

#[tokio::test]
async fn a_failed_read_does_not_lose_that_an_allocation_was_already_swept() -> anyhow::Result<()> {
    let pool = failing_pool().await?;
    let keys = committed_allocations(pool.state(), 1)?;
    let (id, owner) = &keys[0];
    spend_notes(&pool.index, pool.state(), id)?;
    pool.state().fail_next_value_read();

    let failed = pool.withdraw_deposit(id, owner, Address::from(SAFE), None).await;
    assert!(failed.is_err(), "the store could not be read");
    let retried = pool.withdraw_deposit(id, owner, Address::from(SAFE), None).await;

    assert!(retried.is_ok(), "the retry still sees the spent note: {retried:?}");
    assert!(pool.adapter.withdrawals.lock().is_empty());
    assert!(pool.state().committed_notes(id)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_landed_sweep_whose_cleanup_fails_is_settled_by_the_retry() -> anyhow::Result<()> {
    for batch in [false, true] {
        let pool = failing_pool().await?;
        let keys = committed_allocations(pool.state(), 1)?;
        let (id, _) = &keys[0];
        // Every cleanup attempt of the first sweep.
        pool.state().fail_settles(3);

        let failed = sweep_first(&pool, &keys, batch).await;
        assert!(failed.is_err(), "batch {batch}: the cleanup failed");
        assert_eq!(pool.state().committed_notes(id)?.len(), 1, "the swept note is kept");
        assert!(pool.state().scan_secret(id)?.is_some());

        spend_notes(&pool.index, pool.state(), id)?;
        let retried = sweep_first(&pool, &keys, batch).await;
        assert!(retried.is_ok(), "batch {batch}: {retried:?}");
        assert_eq!(*pool.adapter.withdraw_attempts.lock(), 1, "nothing is withdrawn twice");
        assert!(pool.state().owned_note_ids()?.is_empty());
        assert!(pool.state().scan_secret(id)?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn a_spent_allocation_is_scanned_for_missed_notes_before_it_counts_as_swept() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
        let pool = &harness.pool;
        let id = pix_id(1);
        let owner = BjjKeypair::random();
        let address = *owner.public();
        let data = pool.generate_deposit_data(&id).await?;
        let first = index_note(&harness.index, data.scan_key(), &address, "11", 5)?;
        pool.notify_deposit(id, address, ten())?.await?;
        spend_committed_notes(&harness, &id)?;
        let keys = vec![(id, owner)];

        // Two notes arrived while nobody was watching. One lies behind the cursors, which other
        // allocations moved on, and is served by the committed view only; one lies ahead of them.
        // The index cannot be read at first.
        for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
            pool.state()
                .advance_cursor(kind, &CurvyEventCursor::from(&position(50)))?;
        }
        let (behind, behind_id) = pending_note_for(data.scan_key(), &address, 10, 4, "12", 8)?;
        harness.index.committed_candidates.lock().push(behind);
        harness.index.committed.lock().push(completion(&behind_id, 8));
        index_note(&harness.index, data.scan_key(), &address, "13", 60)?;
        harness.index.fail_pending.store(true, Ordering::SeqCst);
        let blind = sweep_first(pool, &keys, batch).await;
        assert!(
            matches!(blind, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {blind:?}"
        );
        assert_eq!(pool.state().owned_note_ids()?, vec![first], "the spent note is kept");

        harness.index.fail_pending.store(false, Ordering::SeqCst);
        let found = sweep_first(pool, &keys, batch).await;
        assert!(found.is_ok(), "batch {batch}: {found:?}");
        assert_eq!(
            harness.adapter.withdrawals.lock().as_slice(),
            &[(Address::from(SAFE), 2)],
            "batch {batch}: both missed notes are withdrawn"
        );
        assert!(pool.state().owned_note_ids()?.is_empty());
        assert!(pool.state().scan_secret(&id)?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn a_spent_note_the_scan_finds_again_does_not_keep_the_sweep_going() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
        let pool = &harness.pool;
        let id = pix_id(1);
        let owner = BjjKeypair::random();
        let address = *owner.public();
        let data = pool.generate_deposit_data(&id).await?;
        let first = index_note(&harness.index, data.scan_key(), &address, "11", 5)?;
        index_note(&harness.index, data.scan_key(), &address, "12", 7)?;
        pool.notify_deposit(id, address, twenty())?.await?;
        spend_committed_notes(&harness, &id)?;
        // Both notes are spent, and the store holds only one of them.
        let first = [first];
        pool.state().forget_notes(&id, &first)?;
        pool.state().record_withdrawal(&id, &first, &Address::from(SAFE))?;
        let passes = harness.index.pending_calls.load(Ordering::SeqCst);

        let swept = tokio::time::timeout(Duration::from_secs(10), sweep_first(pool, &[(id, owner)], batch)).await?;

        assert!(swept.is_ok(), "batch {batch}: {swept:?}");
        assert!(harness.adapter.withdrawals.lock().is_empty());
        assert!(
            harness.index.pending_calls.load(Ordering::SeqCst) > passes,
            "the history was scanned"
        );
        assert!(pool.state().owned_note_ids()?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_note_that_arrives_during_the_scan_is_found_by_its_second_pass() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let address = *owner.public();
    let data = pool.generate_deposit_data(&id).await?;
    index_note(&harness.index, data.scan_key(), &address, "11", 5)?;
    pool.notify_deposit(id, address, ten())?.await?;
    spend_committed_notes(&harness, &id)?;
    // The committed view is read after the pending one, so the first pass misses this note.
    let (index, scan_key) = (Arc::clone(&harness.index), *data.scan_key());
    *harness.index.on_committed.lock() = Some(Box::new(move || {
        index_note(&index, &scan_key, &address, "12", 7).expect("the index serves the note");
    }));

    let result = sweep_first(pool, &[(id, owner)], false).await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1)]
    );
    assert!(pool.state().owned_note_ids()?.is_empty());
    Ok(())
}

/// An allocation whose deposit of twenty was announced, with one committed note of ten and its
/// deposit data.
async fn half_paid_allocation(harness: &Harness) -> anyhow::Result<(PixAddressId, BjjKeypair, CurvyScanPublicKey)> {
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let scan_key = *pool.generate_deposit_data(&id).await?.scan_key();
    index_note(&harness.index, &scan_key, owner.public(), "11", 5)?;
    // Brings the note into the store; the deposit is then announced with its full amount.
    pool.notify_deposit(id, *owner.public(), ten())?.await?;
    drop(pool.notify_deposit(id, *owner.public(), twenty())?);
    Ok((id, owner, scan_key))
}

#[tokio::test]
async fn a_deposit_paid_in_two_notes_is_swept_in_one_withdrawal() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
        let pool = &harness.pool;
        let (id, owner, scan_key) = half_paid_allocation(&harness).await?;
        let (index, address) = (Arc::clone(&harness.index), *owner.public());
        // The rest arrives only once the sweep is looking for it.
        *harness.index.on_committed.lock() = Some(Box::new(move || {
            index_note(&index, &scan_key, &address, "12", 7).expect("the index serves the note");
        }));

        let result = sweep_first(pool, &[(id, owner)], batch).await;

        assert!(result.is_ok(), "batch {batch}: {result:?}");
        assert_eq!(
            harness.adapter.withdrawals.lock().as_slice(),
            &[(Address::from(SAFE), 2)],
            "batch {batch}: both notes are withdrawn together"
        );
        assert!(harness.adapter.owner_withdrawals.lock().is_empty());
        assert!(pool.state().owned_note_ids()?.is_empty());
        assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::Unknown);
    }
    Ok(())
}

#[tokio::test]
async fn a_sweep_of_a_half_paid_deposit_keeps_what_the_other_half_needs() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_millis(1500)).await?;
        let pool = &harness.pool;
        let (id, owner, scan_key) = half_paid_allocation(&harness).await?;
        let address = *owner.public();
        let keys = [(id, owner)];

        let half = sweep_first(pool, &keys, batch).await;
        assert!(
            matches!(half, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: the recovery key is kept: {half:?}"
        );
        assert_eq!(
            harness.adapter.withdrawals.lock().as_slice(),
            &[(Address::from(SAFE), 1)],
            "batch {batch}: what arrived is withdrawn"
        );
        assert!(pool.state().scan_secret(&id)?.is_some());

        // With the first half spent, the allocation is still not swept.
        spend_committed_notes(&harness, &id)?;
        let again = sweep_first(pool, &keys, batch).await;
        assert!(
            matches!(again, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {again:?}"
        );
        assert_eq!(harness.adapter.withdrawals.lock().len(), 1);

        index_note(&harness.index, &scan_key, &address, "12", 7)?;
        let rest = sweep_first(pool, &keys, batch).await;
        assert!(rest.is_ok(), "batch {batch}: {rest:?}");
        let withdrawn = harness.adapter.withdrawals.lock().len() + harness.adapter.owner_withdrawals.lock().len();
        assert_eq!(withdrawn, 2, "batch {batch}: the other half is withdrawn once");
        assert!(pool.state().owned_note_ids()?.is_empty());
        assert!(pool.state().scan_secret(&id)?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn a_half_paid_allocation_does_not_hold_up_the_rest_of_its_batch() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 3)?;
    for (id, owner) in &keys {
        pool.state().store_expected_amount(id, owner.public(), ten())?;
    }
    pool.state()
        .store_expected_amount(&keys[0].0, keys[0].1.public(), twenty())?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 3);
    assert_eq!(
        harness.adapter.owner_withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), vec![(keys[1].0, 1), (keys[2].0, 1)])],
        "the allocations paid in full are withdrawn together"
    );
    assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 2);
    assert_eq!(pool.state().committed_notes(&keys[0].0)?.len(), 1);
    assert!(pool.state().scan_secret(&keys[0].0)?.is_some());
    Ok(())
}

/// `count` allocations paid in full with one note of ten each, which the index serves, and the
/// scan key of the first.
async fn paid_allocations(
    harness: &Harness,
    count: u32,
) -> anyhow::Result<(Vec<(PixAddressId, BjjKeypair)>, CurvyScanPublicKey)> {
    let mut keys = Vec::new();
    let mut first_scan_key = None;
    for index in 1..=count {
        let id = pix_id(index);
        let owner = BjjKeypair::random();
        let scan_key = *harness.pool.generate_deposit_data(&id).await?.scan_key();
        index_note(
            &harness.index,
            &scan_key,
            owner.public(),
            &format!("2{index}"),
            u64::from(4 * index),
        )?;
        harness.pool.notify_deposit(id, *owner.public(), ten())?.await?;
        first_scan_key.get_or_insert(scan_key);
        keys.push((id, owner));
    }
    Ok((keys, first_scan_key.expect("at least one allocation")))
}

#[tokio::test]
async fn a_note_beyond_the_deposit_that_arrives_during_the_proof_is_withdrawn() -> anyhow::Result<()> {
    for (batch, expected) in [(false, true), (true, true), (false, false), (true, false)] {
        let case = format!("batch {batch}, expected amount {expected}");
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
        let pool = &harness.pool;
        let (keys, scan_key) = paid_allocations(&harness, 2).await?;
        if !expected {
            pool.state().backdate_expected_deposits(DEPOSIT_COMPLETION_WINDOW)?;
            assert_eq!(pool.state().expected_amount(&keys[0].0)?, ExpectedAmount::Elapsed);
        }
        // Nobody watches the allocation while the proof runs, so only the index has this note.
        let (index, address) = (Arc::clone(&harness.index), *keys[0].1.public());
        *harness.adapter.on_withdraw.lock() = Some(Box::new(move || {
            index_note(&index, &scan_key, &address, "31", 40).expect("the index serves the note");
        }));

        let swept = if batch {
            let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;
            assert_eq!(harness.adapter.owner_withdrawals.lock().len(), 1);
            outcomes.into_iter().all(|outcome| outcome.is_ok())
        } else {
            pool.withdraw_deposit(&keys[0].0, &keys[0].1, Address::from(SAFE), None)
                .await
                .is_ok()
        };

        assert!(swept, "{case}");
        let single = harness.adapter.withdrawals.lock().len();
        assert_eq!(
            single,
            if batch { 1 } else { 2 },
            "{case}: the late note is withdrawn too"
        );
        assert!(pool.state().scan_secret(&keys[0].0)?.is_none(), "{case}");
        assert!(pool.state().committed_notes(&keys[0].0)?.is_empty(), "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn every_withdrawal_of_a_sweep_is_followed_by_a_scan() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
        let pool = &harness.pool;
        let (keys, scan_key) = paid_allocations(&harness, 1).await?;
        let (id, address) = (keys[0].0, *keys[0].1.public());
        // The first note is spent already, so the sweep starts with a scan. That finds the second
        // note, and the third arrives while the second is withdrawn.
        spend_committed_notes(&harness, &id)?;
        index_note(&harness.index, &scan_key, &address, "31", 40)?;
        let index = Arc::clone(&harness.index);
        *harness.adapter.on_withdraw.lock() = Some(Box::new(move || {
            index_note(&index, &scan_key, &address, "32", 50).expect("the index serves the note");
        }));

        let swept = sweep_first(pool, &keys, batch).await;

        assert!(swept.is_ok(), "batch {batch}: {swept:?}");
        assert_eq!(
            harness.adapter.withdrawals.lock().as_slice(),
            &[(Address::from(SAFE), 1), (Address::from(SAFE), 1)],
            "batch {batch}: both later notes are withdrawn"
        );
        assert!(pool.state().owned_note_ids()?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn the_rest_of_a_deposit_that_arrives_during_a_late_sweep_is_withdrawn() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
    let pool = &harness.pool;
    let (id, owner, scan_key) = half_paid_allocation(&harness).await?;
    let (index, address) = (Arc::clone(&harness.index), *owner.public());
    // The wait for the rest is over by the time the first half is withdrawn.
    *harness.adapter.on_withdraw.lock() = Some(Box::new(move || {
        index_note(&index, &scan_key, &address, "12", 7).expect("the index serves the note");
    }));

    let swept = sweep_first(pool, &[(id, owner)], false).await;

    assert!(swept.is_ok(), "{swept:?}");
    assert_eq!(harness.adapter.withdrawals.lock().len(), 2);
    assert!(pool.state().scan_secret(&id)?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_sweep_that_cannot_look_for_other_notes_keeps_the_key() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
        let pool = &harness.pool;
        let keys = committed_allocations(pool.state(), 1)?;
        pool.state().remove_scan_secret(&keys[0].0)?;

        let swept = sweep_first(pool, &keys, batch).await;

        assert!(swept.is_err(), "batch {batch}");
        assert_eq!(
            *harness.adapter.withdraw_attempts.lock(),
            1,
            "batch {batch}: what is stored is withdrawn"
        );
        assert_eq!(pool.state().committed_notes(&keys[0].0)?.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_landed_sweep_the_index_cannot_check_is_settled_by_the_next_one() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_millis(1500)).await?;
        let pool = &harness.pool;
        let (keys, _) = paid_allocations(&harness, 1).await?;
        let id = keys[0].0;
        let index = Arc::clone(&harness.index);
        *harness.adapter.on_withdraw.lock() = Some(Box::new(move || {
            index.fail_pending.store(true, Ordering::SeqCst);
        }));

        let blind = sweep_first(pool, &keys, batch).await;
        assert!(
            matches!(blind, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {blind:?}"
        );
        assert!(pool.state().scan_secret(&id)?.is_some());
        assert_eq!(pool.state().committed_notes(&id)?.len(), 1, "the spent note is kept");

        harness.index.fail_pending.store(false, Ordering::SeqCst);
        // The index does not report the nullifier yet.
        let settled = sweep_first(pool, &keys, batch).await;
        assert!(settled.is_ok(), "batch {batch}: {settled:?}");
        assert_eq!(
            *harness.adapter.withdraw_attempts.lock(),
            1,
            "nothing is withdrawn twice"
        );
        assert!(pool.state().scan_secret(&id)?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn an_underpaid_allocation_is_settled_once_the_rest_is_no_longer_expected() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
        let pool = &harness.pool;
        let (id, owner, _) = half_paid_allocation(&harness).await?;
        let keys = [(id, owner)];
        let short = sweep_first(pool, &keys, batch).await;
        assert!(
            matches!(short, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {short:?}"
        );
        spend_committed_notes(&harness, &id)?;

        pool.state().backdate_expected_deposits(DEPOSIT_COMPLETION_WINDOW)?;
        let settled = sweep_first(pool, &keys, batch).await;

        assert!(settled.is_ok(), "batch {batch}: {settled:?}");
        assert_eq!(
            harness.adapter.withdrawals.lock().len(),
            1,
            "nothing is withdrawn twice"
        );
        assert!(pool.state().owned_note_ids()?.is_empty());
        assert!(pool.state().scan_secret(&id)?.is_none());
    }
    Ok(())
}

/// An allocation as an earlier version left it: paid with one note, which the store holds, and
/// without a word on what its deposit is worth.
async fn unannounced_allocation(harness: &Harness) -> anyhow::Result<(PixAddressId, BjjKeypair, CurvyScanPublicKey)> {
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let scan_key = *pool.generate_deposit_data(&id).await?.scan_key();
    index_note(&harness.index, &scan_key, owner.public(), "11", 5)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let found = pool.await_commitment(&id, *owner.public(), ten(), deadline).await?;
    assert!(found, "the note is in the store");
    assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::Unknown);
    Ok((id, owner, scan_key))
}

#[tokio::test]
async fn an_allocation_that_was_never_announced_keeps_its_key_for_a_second_note() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(30)).await?;
        let pool = &harness.pool;
        let (id, owner, scan_key) = unannounced_allocation(&harness).await?;
        let address = *owner.public();
        let keys = [(id, owner)];
        let withdrawn = || harness.adapter.withdrawals.lock().len() + harness.adapter.owner_withdrawals.lock().len();

        let started = tokio::time::Instant::now();
        let first = sweep_first(pool, &keys, batch).await;
        assert!(
            matches!(first, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: the recovery key is kept: {first:?}"
        );
        assert_eq!(withdrawn(), 1, "batch {batch}: what arrived is withdrawn");
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "there is no amount to wait for"
        );
        assert!(pool.state().scan_secret(&id)?.is_some());

        // The second note arrives after the sweep has given up.
        index_note(&harness.index, &scan_key, &address, "12", 7)?;
        let second = sweep_first(pool, &keys, batch).await;
        assert!(
            matches!(second, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {second:?}"
        );
        assert_eq!(withdrawn(), 2, "batch {batch}: the second note is withdrawn too");

        pool.state().backdate_expected_deposits(DEPOSIT_COMPLETION_WINDOW)?;
        let settled = sweep_first(pool, &keys, batch).await;
        assert!(settled.is_ok(), "batch {batch}: {settled:?}");
        assert_eq!(withdrawn(), 2, "batch {batch}: nothing is withdrawn twice");
        assert!(pool.state().scan_secret(&id)?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn an_announcement_during_the_sweep_is_waited_for() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(10)).await?;
    let pool = &harness.pool;
    let (id, owner, scan_key) = unannounced_allocation(&harness).await?;
    let address = *owner.public();
    let (index, tracker) = (Arc::clone(&harness.index), Arc::clone(&pool.tracker));
    // The amount becomes known while the first note is withdrawn; the rest arrives after that.
    *harness.adapter.on_withdraw.lock() = Some(Box::new(move || {
        assert!(
            tracker
                .state
                .store_expected_amount(&id, &address, twenty())
                .expect("the store works")
        );
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            index_note(&index, &scan_key, &address, "12", 7).expect("the index serves the note");
        });
    }));

    let result = sweep_first(pool, &[(id, owner)], false).await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(harness.adapter.withdrawals.lock().len(), 2);
    assert!(pool.state().scan_secret(&id)?.is_none());
    Ok(())
}

#[test]
fn a_store_without_announcements_waits_for_its_allocations_from_its_first_open() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("curvy-pix.redb");
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let state = RedbCurvyDepositState::open(&path, "password")?;
    let spent = [record_committed_note(&state, id, &owner, 10, 1)?];
    state.forget_announcements()?;
    drop(state);

    let state = RedbCurvyDepositState::open(&path, "password")?;
    assert_eq!(state.expected_amount(&id)?, ExpectedAmount::Unknown);
    let safe = Address::from(SAFE);
    state.mark_spent(&id, &spent, &safe)?;
    assert_eq!(
        state.settle_sweep(&id, &spent, owner.public(), &safe)?,
        SettleOutcome::Open,
        "another note may be missing"
    );
    state.backdate_expected_deposits(DEPOSIT_COMPLETION_WINDOW)?;
    drop(state);

    let state = RedbCurvyDepositState::open(&path, "password")?;
    assert_eq!(
        state.expected_amount(&id)?,
        ExpectedAmount::Elapsed,
        "a later open does not start the wait again"
    );
    assert_eq!(
        state.settle_sweep(&id, &spent, owner.public(), &safe)?,
        SettleOutcome::Settled
    );
    assert!(state.scan_secret(&id)?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_refused_announcement_does_not_bind_the_allocation() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let (owner, other) = (BjjKeypair::random(), BjjKeypair::random());
    pool.generate_deposit_data(&id).await?;
    let scan_secret = pool.state().scan_secret(&id)?.expect("a scan secret");
    let waiting = pool.tracker.watch(id, *owner.public(), scan_secret, ten())?;

    assert!(pool.notify_deposit(id, *other.public(), twenty()).is_err());

    assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::Unknown);
    let accepted = pool.notify_deposit(id, *owner.public(), twenty());
    assert!(accepted.is_ok(), "the right address is still accepted");
    assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::AtLeast(twenty()));
    drop(waiting);
    Ok(())
}

#[tokio::test]
async fn announcing_a_deposit_again_keeps_the_amount_it_is_expected_to_reach() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    pool.generate_deposit_data(&id).await?;
    // Serde accepts these bytes, which are no point on the curve.
    let invalid: BjjPublicKey = serde_json::from_value(serde_json::json!(vec![255u8; 32]))?;
    assert!(pool.notify_deposit(id, invalid, twenty()).is_err());
    assert_eq!(
        pool.state().expected_amount(&id)?,
        ExpectedAmount::Unknown,
        "nothing is stored for it"
    );
    let first = pool.notify_deposit(id, *owner.public(), twenty())?;

    let smaller = pool.notify_deposit(id, *owner.public(), ten())?;
    assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::AtLeast(twenty()));

    let thirty = HoprBalance::from(U256::from(30_u8));
    let conflicting = pool.notify_deposit(id, *BjjKeypair::random().public(), thirty);
    assert!(conflicting.is_err(), "another address is refused");
    assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::AtLeast(twenty()));

    // Nobody waits any more, and what is committed already covers the conflicting amount.
    drop((first, smaller));
    record_committed_note(pool.state(), id, &owner, 10, 1)?;
    for amount in [ten(), thirty] {
        let conflicting = pool.notify_deposit(id, *BjjKeypair::random().public(), amount);
        assert!(conflicting.is_err(), "{amount}: another address is still refused");
    }
    assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::AtLeast(twenty()));

    // Repeating what is known does not extend the wait either.
    pool.state().backdate_expected_deposits(DEPOSIT_COMPLETION_WINDOW)?;
    let _repeated = pool.notify_deposit(id, *owner.public(), twenty())?;
    assert_eq!(pool.state().expected_amount(&id)?, ExpectedAmount::Elapsed);
    Ok(())
}

#[tokio::test]
async fn a_note_taken_by_a_partial_withdrawal_counts_once_towards_the_deposit() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
    let pool = &harness.pool;
    let (id, owner, scan_key) = half_paid_allocation(&harness).await?;
    let address = *owner.public();
    pool.withdraw_deposit(&id, &owner, Address::from(SAFE), Some(ten()))
        .await?;
    // The index never reports the taken note's nullifier.
    // Announcing the deposit again does not make the taken note due a second time.
    drop(pool.notify_deposit(id, address, twenty())?);
    let keys = [(id, owner)];

    let short = sweep_first(pool, &keys, false).await;
    assert!(matches!(short, Err(StrategyError::CriteriaNotSatisfied)), "{short:?}");
    index_note(&harness.index, &scan_key, &address, "12", 7)?;
    let rest = sweep_first(pool, &keys, false).await;

    assert!(rest.is_ok(), "{rest:?}");
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1), (Address::from(SAFE), 1)],
        "each note is withdrawn once"
    );
    assert!(pool.state().scan_secret(&id)?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_sweep_to_another_destination_than_the_landed_one_keeps_the_key() -> anyhow::Result<()> {
    for batch in [false, true] {
        for outcome_lost in [false, true] {
            let case = format!("batch {batch}, outcome lost {outcome_lost}");
            let harness = harness(RecordingAdapter::consistent(), Duration::from_millis(1500)).await?;
            let pool = &harness.pool;
            let (keys, _) = paid_allocations(&harness, 1).await?;
            let id = keys[0].0;
            if outcome_lost {
                // The withdrawal lands, but the pool only sees an error.
                harness.adapter.withdraw_failures.lock().push_back(sdk_failure("lost"));
                harness
                    .adapter
                    .owner_withdraw_failures
                    .lock()
                    .push_back(sdk_failure("lost"));
            } else {
                // The withdrawal is reported, but the scan after it fails.
                let index = Arc::clone(&harness.index);
                *harness.adapter.on_withdraw.lock() = Some(Box::new(move || {
                    index.fail_pending.store(true, Ordering::SeqCst);
                }));
            }
            assert!(sweep_first(pool, &keys, batch).await.is_err(), "{case}");
            harness.index.fail_pending.store(false, Ordering::SeqCst);
            report_spent(&harness.index, pool.state(), &id)?;

            let elsewhere = sweep_first_to(pool, &keys, batch, Address::from(NEXT_SAFE)).await;
            assert!(is_paid_elsewhere(&elsewhere), "{case}: {elsewhere:?}");
            assert!(pool.state().scan_secret(&id)?.is_some(), "{case}: nothing is removed");
            assert_eq!(pool.state().committed_notes(&id)?.len(), 1, "{case}");

            let same = sweep_first(pool, &keys, batch).await;
            assert!(same.is_ok(), "{case}: {same:?}");
            assert_eq!(*harness.adapter.withdraw_attempts.lock(), 1, "{case}: withdrawn once");
            assert!(pool.state().scan_secret(&id)?.is_none(), "{case}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_deposit_withdrawn_to_two_destinations_does_not_count_as_swept_to_either() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_millis(1500)).await?;
        let pool = &harness.pool;
        let (id, owner, scan_key) = half_paid_allocation(&harness).await?;
        let address = *owner.public();
        let keys = [(id, owner)];
        assert!(sweep_first(pool, &keys, batch).await.is_err(), "the rest is missing");
        index_note(&harness.index, &scan_key, &address, "12", 7)?;

        let rest = sweep_first_to(pool, &keys, batch, Address::from(NEXT_SAFE)).await;

        assert!(is_paid_elsewhere(&rest), "batch {batch}: {rest:?}");
        assert_eq!(
            *harness.adapter.withdraw_attempts.lock(),
            2,
            "batch {batch}: the rest is still withdrawn"
        );
        for dst in [Address::from(SAFE), Address::from(NEXT_SAFE)] {
            let again = sweep_first_to(pool, &keys, batch, dst).await;
            assert!(is_paid_elsewhere(&again), "batch {batch}, {dst}: {again:?}");
        }
        assert_eq!(*harness.adapter.withdraw_attempts.lock(), 2);
        assert!(pool.state().scan_secret(&id)?.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn a_spent_note_no_withdrawal_is_known_of_does_not_count_as_swept() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_millis(1500)).await?;
        let pool = &harness.pool;
        let (keys, _) = paid_allocations(&harness, 1).await?;
        let id = keys[0].0;
        report_spent(&harness.index, pool.state(), &id)?;

        let swept = sweep_first(pool, &keys, batch).await;

        assert!(is_paid_elsewhere(&swept), "batch {batch}: {swept:?}");
        assert!(harness.adapter.withdrawals.lock().is_empty());
        assert!(pool.state().scan_secret(&id)?.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn a_sweep_repeated_for_a_settled_allocation_succeeds() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_millis(1500)).await?;
        let pool = &harness.pool;
        let (mut keys, _) = paid_allocations(&harness, 2).await?;
        let (never_settled, _) = keys.pop().expect("two allocations");
        let id = keys[0].0;
        assert!(sweep_first(pool, &keys, batch).await.is_ok(), "batch {batch}");
        assert!(pool.state().scan_secret(&id)?.is_none());

        let again = sweep_first(pool, &keys, batch).await;
        assert!(again.is_ok(), "batch {batch}: {again:?}");
        let elsewhere = sweep_first_to(pool, &keys, batch, Address::from(NEXT_SAFE)).await;
        assert!(is_paid_elsewhere(&elsewhere), "batch {batch}: {elsewhere:?}");
        let partial = pool
            .withdraw_deposit(&id, &keys[0].1, Address::from(SAFE), Some(ten()))
            .await;
        assert!(
            matches!(partial, Err(StrategyError::CriteriaNotSatisfied)),
            "{partial:?}"
        );
        let other_key = sweep_first(pool, &[(id, BjjKeypair::random())], batch).await;
        assert!(
            matches!(other_key, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {other_key:?}"
        );
        assert_eq!(*harness.adapter.withdraw_attempts.lock(), 1, "withdrawn once");

        // An allocation whose notes and scan secret are gone without a sweep.
        let notes = pool.state().owned_note_ids()?;
        pool.state().forget_notes(&never_settled, &notes)?;
        pool.state().remove_scan_secret(&never_settled)?;
        let lost = sweep_first(pool, &[(never_settled, BjjKeypair::random())], batch).await;
        assert!(
            matches!(lost, Err(StrategyError::CriteriaNotSatisfied)),
            "batch {batch}: {lost:?}"
        );

        // Once the id can be paid again, the earlier sweep says nothing about it.
        pool.generate_deposit_data(&id).await?;
        assert!(pool.state().settled_sweep(&id)?.is_none());
        assert!(sweep_first(pool, &keys, batch).await.is_err(), "batch {batch}");
    }
    Ok(())
}

#[test]
fn an_allocation_settles_only_to_the_destination_of_all_its_withdrawals() -> anyhow::Result<()> {
    let state = RedbCurvyDepositState::in_memory()?;
    let owner = BjjKeypair::random();
    let (safe, other) = (Address::from(SAFE), Address::from(NEXT_SAFE));
    let unknown = [None, None];
    // What is recorded for the only note of an allocation, and where it settles to then.
    type Record = (&'static str, Address);
    let cases: [(&[Record], [Option<SettleOutcome>; 2]); 7] = [
        (&[], unknown),
        (&[("attempt", safe)], [Some(SettleOutcome::Settled), None]),
        (
            &[("attempt", safe), ("attempt", safe)],
            [Some(SettleOutcome::Settled), None],
        ),
        (&[("attempt", safe), ("attempt", other)], unknown),
        (&[("attempt", safe), ("attempt", other), ("attempt", other)], unknown),
        (
            &[("attempt", safe), ("attempt", other), ("land", other)],
            [None, Some(SettleOutcome::Settled)],
        ),
        (
            &[("land", safe), ("attempt", other)],
            [Some(SettleOutcome::Settled), None],
        ),
    ];
    let ids = (1..=7).map(pix_id).collect::<Vec<_>>();
    for (index, (records, settles)) in cases.into_iter().enumerate() {
        let id = ids[index];
        let spent = [record_committed_note(&state, id, &owner, 10, index as u64 + 1)?];
        for (kind, dst) in records {
            match *kind {
                "attempt" => state.record_withdrawal(&id, &spent, dst)?,
                _ => state.mark_spent(&id, &spent, dst)?,
            }
        }

        // The destination it does not settle to first, since settling removes the notes.
        let mut destinations = [(safe, settles[0]), (other, settles[1])];
        destinations.sort_by_key(|(_, settles)| settles.is_some());
        for (dst, settles) in destinations {
            assert_eq!(
                state.settle_sweep(&id, &spent, owner.public(), &dst)?,
                settles.unwrap_or(SettleOutcome::PaidElsewhere),
                "case {index}, {dst}"
            );
            let settled = settles.map(|_| SettledSweep {
                owner: *owner.public(),
                dst,
            });
            assert_eq!(state.settled_sweep(&id)?, settled, "case {index}, {dst}");
            assert_eq!(
                state.scan_secret(&id)?.is_none(),
                settled.is_some(),
                "case {index}, {dst}"
            );
        }
    }

    assert!(state.settled_sweep(&ids[1])?.is_some());
    state.wipe_chain_state()?;
    assert!(state.settled_sweep(&ids[1])?.is_none());
    Ok(())
}

#[test]
fn a_note_from_before_withdrawals_were_kept_settles_only_by_one_that_landed() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("curvy-pix.redb");
    let owner = BjjKeypair::random();
    let safe = Address::from(SAFE);
    let (old, new, swept) = (pix_id(1), pix_id(2), pix_id(3));
    let state = RedbCurvyDepositState::open(&path, "password")?;
    let old_note = [record_committed_note(&state, old, &owner, 10, 1)?];
    state.forget_withdrawals()?;
    drop(state);

    // The earlier version may have submitted a withdrawal to another destination that lands now.
    let state = RedbCurvyDepositState::open(&path, "password")?;
    assert!(
        state.marked_spent(&old)?.is_empty(),
        "it is still offered for withdrawal"
    );
    let new_note = [record_committed_note(&state, new, &owner, 10, 2)?];
    state.record_withdrawal(&old, &old_note, &safe)?;
    state.record_withdrawal(&new, &new_note, &safe)?;
    let swept_note = [record_committed_note(&state, swept, &owner, 10, 3)?];
    state.mark_spent(&swept, &swept_note, &safe)?;
    assert_eq!(
        state.settle_sweep(&swept, &swept_note, owner.public(), &safe)?,
        SettleOutcome::Settled
    );
    drop(state);

    let state = RedbCurvyDepositState::open(&path, "password")?;
    assert_eq!(
        state.settle_sweep(&old, &old_note, owner.public(), &safe)?,
        SettleOutcome::PaidElsewhere
    );
    assert_eq!(
        state.settle_sweep(&new, &new_note, owner.public(), &safe)?,
        SettleOutcome::Settled,
        "only what the earlier version wrote is in doubt"
    );
    assert!(state.settled_sweep(&swept)?.is_some(), "a restart keeps it");
    state.mark_spent(&old, &old_note, &safe)?;
    assert_eq!(
        state.settle_sweep(&old, &old_note, owner.public(), &safe)?,
        SettleOutcome::Settled
    );
    Ok(())
}

#[tokio::test]
async fn a_note_whose_withdrawal_landed_is_not_offered_again() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
        let pool = &harness.pool;
        let (id, owner, _) = half_paid_allocation(&harness).await?;
        let mut keys = vec![(id, owner)];
        assert!(sweep_first(pool, &keys, batch).await.is_err(), "the rest is missing");
        assert_eq!(*harness.adapter.withdraw_attempts.lock(), 1);

        // The index has not reported the nullifier when the next sweep starts. That one has
        // nothing but the store to know the note by, as after a restart.
        pool.state().backdate_expected_deposits(DEPOSIT_COMPLETION_WINDOW)?;
        let healthy = (pix_id(2), BjjKeypair::random());
        record_committed_note(pool.state(), healthy.0, &healthy.1, 10, 2)?;
        keys.push(healthy);
        let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(Result::is_ok), "batch {batch}: {outcomes:?}");
        assert_eq!(
            harness.adapter.owner_withdrawals.lock().as_slice(),
            &[(Address::from(SAFE), vec![(keys[1].0, 1)])],
            "batch {batch}: only the healthy allocation is withdrawn"
        );
        assert!(pool.state().owned_note_ids()?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_batch_member_that_cannot_be_watched_does_not_fail_the_others() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let (keys, _) = paid_allocations(&harness, 2).await?;
    // Somebody waits for the first allocation at another address.
    let scan_secret = pool.state().scan_secret(&keys[0].0)?.expect("a scan secret");
    let _conflicting = pool
        .tracker
        .watch(keys[0].0, *BjjKeypair::random().public(), scan_secret, twenty())?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    let swept = outcomes
        .iter()
        .filter_map(|outcome| outcome.as_ref().ok().map(|(id, _)| *id))
        .collect::<Vec<_>>();
    assert_eq!(outcomes.len(), 2);
    assert_eq!(swept, vec![keys[1].0]);
    assert!(
        pool.state().scan_secret(&keys[0].0)?.is_some(),
        "its key is still needed"
    );
    Ok(())
}

#[test]
fn an_allocation_is_settled_once_its_expected_amount_is_spent() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("curvy-pix.redb");
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let state = RedbCurvyDepositState::open(&path, "password")?;
    assert_eq!(state.expected_amount(&id)?, ExpectedAmount::Unknown);
    state.store_scan_secret(&id, &scan_secret("01", "02")?)?;
    state.store_expected_amount(&id, owner.public(), HoprBalance::from(U256::from(30_u8)))?;
    let first = record_committed_note(&state, id, &owner, 10, 1)?;
    drop(state);

    let state = RedbCurvyDepositState::open(&path, "password")?;
    let safe = Address::from(SAFE);
    assert_eq!(
        state.settle_sweep(&id, std::slice::from_ref(&first), owner.public(), &safe)?,
        SettleOutcome::Open
    );
    assert_eq!(state.committed_notes(&id)?.len(), 1, "nothing is removed");
    state.mark_spent(&id, std::slice::from_ref(&first), &safe)?;
    assert_eq!(state.marked_spent(&id)?, vec![first.clone()]);
    assert!(state.marked_spent(&pix_id(2))?.is_empty());
    assert!(state.scan_secret(&id)?.is_some());

    let second = record_committed_note(&state, id, &owner, 25, 2)?;
    state.mark_spent(&id, std::slice::from_ref(&second), &safe)?;
    assert_eq!(
        state.settle_sweep(&id, &[first, second], owner.public(), &safe)?,
        SettleOutcome::Settled,
        "more than expected is enough"
    );
    assert!(state.marked_spent(&id)?.is_empty());
    assert_eq!(state.expected_amount(&id)?, ExpectedAmount::Unknown);
    assert!(state.scan_secret(&id)?.is_none());
    assert!(
        !state.store_expected_amount(&id, owner.public(), ten())?,
        "a settled allocation expects nothing"
    );
    assert_eq!(state.expected_amount(&id)?, ExpectedAmount::Unknown);

    state.store_scan_secret(&id, &scan_secret("01", "02")?)?;
    assert!(state.store_expected_amount(&id, owner.public(), ten())?);
    let minute = Duration::from_secs(60);
    state.backdate_expected_deposits(DEPOSIT_COMPLETION_WINDOW - minute)?;
    assert_eq!(state.expected_amount(&id)?, ExpectedAmount::AtLeast(ten()));
    state.backdate_expected_deposits(minute)?;
    assert_eq!(state.expected_amount(&id)?, ExpectedAmount::Elapsed);
    state.store_expected_amount(&id, owner.public(), ten())?;
    assert_eq!(
        state.expected_amount(&id)?,
        ExpectedAmount::Elapsed,
        "repeating the amount does not extend the wait"
    );
    state.store_expected_amount(&id, owner.public(), twenty())?;
    assert_eq!(
        state.expected_amount(&id)?,
        ExpectedAmount::AtLeast(twenty()),
        "a higher one starts anew"
    );
    state.wipe_chain_state()?;
    assert_eq!(state.expected_amount(&id)?, ExpectedAmount::Unknown);
    Ok(())
}

#[tokio::test]
async fn a_scan_is_not_done_while_a_replay_is_left_over() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(RsCoreCurvyNoteDetector::for_token(4)), state.clone());
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        state.advance_cursor(kind, &CurvyEventCursor::from(&position(50)))?;
    }
    let _watch = tracker.watch(fixture.id, fixture.address, fixture.scan_secret.clone(), ten())?;
    let index = ScriptedIndex::default();
    let mut scanned = std::pin::pin!(tracker.scanned());
    assert!(futures::poll!(&mut scanned).is_pending());

    // The sampled head does not cover the replay window yet.
    *index.head.lock() = Some((40, 0));
    let kept = super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert!(kept);
    assert!(futures::poll!(&mut scanned).is_pending());

    *index.head.lock() = Some((60, 0));
    let kept = super::lifecycle::run_pass_once(&index, &tracker)
        .await
        .map_err(anyhow::Error::msg)?;
    assert!(!kept);
    assert!(futures::poll!(&mut scanned).is_ready());
    Ok(())
}

#[tokio::test]
async fn a_partial_withdrawal_does_not_take_its_spent_notes_again() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 1)?;
    let (id, owner) = &keys[0];
    // The adapter reports every note it was given as spent, so the rest commits meanwhile.
    *harness.adapter.on_withdraw.lock() = Some(late_note(&harness, *id, owner, 7)?);
    pool.withdraw_deposit(id, owner, Address::from(SAFE), Some(ten()))
        .await?;

    // The index does not report the first note's nullifier yet.
    let rest = sweep_first(pool, &keys, false).await;

    assert!(rest.is_ok(), "{rest:?}");
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1), (Address::from(SAFE), 1)]
    );
    Ok(())
}

#[tokio::test]
async fn a_key_that_does_not_own_the_spent_notes_does_not_count_them_as_swept() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 1)?;
    let (id, _) = &keys[0];
    spend_committed_notes(&harness, id)?;

    let result = sweep_first(pool, &[(*id, BjjKeypair::random())], false).await;

    assert!(matches!(result, Err(StrategyError::CriteriaNotSatisfied)), "{result:?}");
    assert_eq!(pool.state().committed_notes(id)?.len(), 1);
    assert!(pool.state().scan_secret(id)?.is_some());
    Ok(())
}

#[tokio::test]
async fn a_zero_amount_note_does_not_end_the_wait_for_one_with_value() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
        let pool = &harness.pool;
        let id = pix_id(1);
        let owner = BjjKeypair::random();
        pool.state().store_scan_secret(&id, &scan_secret("01", "02")?)?;
        record_committed_note(pool.state(), id, &owner, 0, 1)?;
        let late = record_owned_note(pool.state(), id, &owner, 10, 2)?;
        harness.index.committed.lock().push(completion(&late, 9));

        let result = sweep_first(pool, &[(id, owner)], batch).await;

        assert!(result.is_ok(), "batch {batch}: {result:?}");
        assert_eq!(harness.adapter.withdrawals.lock().len(), 1);
        assert!(pool.state().owned_note_ids()?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn a_commitment_nobody_was_told_of_is_found_when_the_wait_ends() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(3)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    pool.state().store_scan_secret(&id, &scan_secret("01", "02")?)?;
    // Commits during the first pass, straight into the store: the waiter is not notified.
    *harness.index.on_committed.lock() = Some(late_note(&harness, id, &owner, 7)?);

    let result = sweep_first(pool, &[(id, owner)], false).await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(harness.adapter.withdrawals.lock().len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_later_proof_takes_a_note_that_commits_while_an_earlier_one_settles() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 11)?;
    let (id, owner) = &keys[10];
    *harness.adapter.on_withdraw.lock() = Some(late_note(&harness, *id, owner, 50)?);

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 11);
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    let proofs = harness.adapter.owner_withdrawals.lock();
    assert_eq!(proofs.len(), 2);
    assert_eq!(proofs[1].1, vec![(*id, 2)], "the second proof takes both notes");
    assert!(harness.adapter.withdrawals.lock().is_empty());
    assert!(pool.state().committed_notes(id)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_batch_sweep_withdraws_a_note_that_commits_during_its_own_proof() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 2)?;
    let (id, owner) = &keys[0];
    *harness.adapter.on_withdraw.lock() = Some(late_note(&harness, *id, owner, 50)?);

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 2);
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(harness.adapter.owner_withdrawals.lock().len(), 1);
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1)],
        "the late note is withdrawn before its allocation counts as swept"
    );
    assert!(pool.state().committed_notes(id)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_swept_allocation_with_a_note_still_to_commit_keeps_its_key() -> anyhow::Result<()> {
    for batch in [false, true] {
        let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
        let pool = &harness.pool;
        // Eleven allocations take two proofs; the first one's still owns a pending note.
        let keys = committed_allocations(pool.state(), if batch { 11 } else { 1 })?;
        let (id, owner) = &keys[0];
        record_owned_note(pool.state(), *id, owner, 10, 50)?;

        if batch {
            let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;
            assert_eq!(outcomes.len(), 11);
            let swept = outcomes
                .iter()
                .filter_map(|outcome| outcome.as_ref().ok().map(|(id, _)| *id))
                .collect::<HashSet<_>>();
            assert_eq!(swept, keys[1..].iter().map(|(id, _)| *id).collect::<HashSet<_>>());
            assert!(
                outcomes
                    .iter()
                    .any(|outcome| matches!(outcome, Err(StrategyError::CriteriaNotSatisfied)))
            );
            assert_eq!(harness.adapter.owner_withdrawals.lock().len(), 2);
        } else {
            let result = pool.withdraw_deposit(id, owner, Address::from(SAFE), None).await;
            assert!(matches!(result, Err(StrategyError::CriteriaNotSatisfied)), "{result:?}");
        }
        assert_eq!(
            pool.state().owned_note_ids()?.len(),
            2,
            "batch {batch}: only this allocation's notes are kept"
        );
        assert!(
            pool.state().scan_secret(id)?.is_some(),
            "batch {batch}: the note can still be found"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_batch_sweep_waits_for_a_note_still_to_commit_after_its_proof() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(60)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let address = *owner.public();
    let data = pool.generate_deposit_data(&id).await?;
    let (first, first_id) = pending_note_for(data.scan_key(), &address, 10, 4, "11", 5)?;
    let (second, second_id) = pending_note_for(data.scan_key(), &address, 10, 4, "12", 6)?;
    harness.index.pending.lock().extend([first, second]);
    let notification = pool.notify_deposit(id, address, ten())?;
    harness.index.committed.lock().push(completion(&first_id, 7));
    notification.await?;

    // The index does not report the swept note's nullifier yet, and the second note commits a few
    // passes later.
    let index = Arc::clone(&harness.index);
    *harness.adapter.on_withdraw.lock() = Some(Box::new(move || {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            index.committed.lock().push(completion(&second_id, 8));
        });
    }));

    // Well within the tracking budget: the commitment ends the wait, not its deadline.
    let keys = [(id, owner)];
    let sweep = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE));
    let outcomes = tokio::time::timeout(Duration::from_secs(30), sweep).await??;

    assert_eq!(outcomes.len(), 1);
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(harness.adapter.owner_withdrawals.lock().len(), 1);
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1)],
        "only the second note is withdrawn after the proof"
    );
    assert!(pool.state().owned_note_ids()?.is_empty());
    Ok(())
}

#[test]
fn settling_a_sweep_empties_only_an_allocation_without_other_value() -> anyhow::Result<()> {
    let state = RedbCurvyDepositState::in_memory()?;
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        state.advance_cursor(kind, &CurvyEventCursor::from(&position(300)))?;
    }
    let owner = BjjKeypair::random();
    let (id, other) = (pix_id(1), pix_id(2));
    for id in [&id, &other] {
        state.store_scan_secret(id, &scan_secret("01", "02")?)?;
    }
    let swept = record_committed_note(&state, id, &owner, 10, 1)?;
    let pending = record_owned_note(&state, id, &owner, 10, 2)?;
    let zero = record_committed_note(&state, id, &owner, 0, 3)?;
    let foreign = record_committed_note(&state, other, &owner, 10, 4)?;
    let owned = |state: &RedbCurvyDepositState| anyhow::Ok(state.owned_note_ids()?.into_iter().collect::<HashSet<_>>());

    let safe = Address::from(SAFE);
    state.mark_spent(&id, &[swept.clone(), pending.clone()], &safe)?;
    assert_eq!(
        state.settle_sweep(&id, std::slice::from_ref(&swept), owner.public(), &safe)?,
        SettleOutcome::Open,
        "a pending note is left"
    );
    assert_eq!(
        owned(&state)?,
        HashSet::from([swept.clone(), pending.clone(), zero, foreign.clone()]),
        "nothing is removed yet"
    );
    assert!(state.scan_secret(&id)?.is_some());
    assert!(state.replay_floor(&id, CurvyEventKind::Committed)?.is_some());

    assert_eq!(
        state.settle_sweep(&id, &[swept, pending], owner.public(), &safe)?,
        SettleOutcome::Settled
    );
    assert_eq!(
        owned(&state)?,
        HashSet::from([foreign]),
        "the zero-amount note goes too"
    );
    assert!(state.scan_secret(&id)?.is_none());
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        assert!(state.replay_floor(&id, kind)?.is_none());
    }
    assert!(state.scan_secret(&other)?.is_some(), "another allocation is untouched");
    Ok(())
}

#[tokio::test]
async fn a_note_that_commits_during_a_single_sweep_is_withdrawn_by_it() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 1)?;
    let (id, owner) = &keys[0];
    *harness.adapter.on_withdraw.lock() = Some(late_note(&harness, *id, owner, 7)?);

    // The index never reports the first note's nullifier.
    let swept = pool.withdraw_deposit(id, owner, Address::from(SAFE), None).await;

    assert!(swept.is_ok(), "{swept:?}");
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1), (Address::from(SAFE), 1)],
        "each note is withdrawn once"
    );
    assert!(pool.state().owned_note_ids()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_partial_withdrawal_is_not_answered_by_an_earlier_sweep() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(2)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 1)?;
    let (id, owner) = &keys[0];
    spend_committed_notes(&harness, id)?;

    let result = pool.withdraw_deposit(id, owner, Address::from(SAFE), Some(ten())).await;

    assert!(matches!(result, Err(StrategyError::CriteriaNotSatisfied)), "{result:?}");
    assert!(harness.adapter.withdrawals.lock().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_batch_proof_that_may_have_been_submitted_is_not_split_after_a_later_failure() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    {
        let mut failures = adapter.owner_withdraw_failures.lock();
        failures.push_back(sdk_failure("the Curvy relayer is unreachable: connection reset"));
        failures.push_back(RsSdkCurvyAdapterError::BeforeSubmission {
            source: anyhow::anyhow!("PIX withdrawal cannot spend the same note twice"),
            out_of_funding: false,
        });
    }
    let harness = harness(adapter, Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 2)?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(
        *harness.adapter.withdraw_attempts.lock(),
        2,
        "the unreachable relayer is retried"
    );
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes.iter().all(Result::is_err), "{outcomes:?}");
    assert!(
        harness.adapter.withdrawals.lock().is_empty(),
        "no allocation is swept on its own"
    );
    for (id, _) in &keys {
        assert_eq!(
            pool.state().committed_notes(id)?.len(),
            1,
            "a failed sweep keeps its notes"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_batch_sweep_takes_an_allocation_listed_twice_once() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let mut keys = committed_allocations(pool.state(), 2)?;
    keys.push(keys[0].clone());

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 2, "one outcome per allocation");
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    assert_eq!(
        harness.adapter.owner_withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), vec![(keys[0].0, 1), (keys[1].0, 1)])]
    );
    Ok(())
}

#[tokio::test]
async fn a_batch_sweep_waits_out_index_lag() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    *adapter.sweep_lag_failures.lock() = 1;
    let harness = harness(adapter, Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let keys = committed_allocations(pool.state(), 2)?;

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert!(outcomes.iter().all(Result::is_ok));
    assert_eq!(*harness.adapter.withdraw_attempts.lock(), 2);
    assert_eq!(harness.adapter.owner_withdrawals.lock().len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_batch_sweep_leaves_an_uncommitted_allocation_to_the_single_path() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let mut keys = committed_allocations(pool.state(), 1)?;
    let empty = pix_id(9);
    keys.push((empty, BjjKeypair::random()));

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(
        harness.adapter.owner_withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), vec![(keys[0].0, 1)])]
    );
    let swept = outcomes
        .iter()
        .filter_map(|outcome| outcome.as_ref().ok().map(|(id, _)| *id))
        .collect::<Vec<_>>();
    assert_eq!(swept, vec![keys[0].0]);
    // `CriteriaNotSatisfied`, as for a single sweep: the strategy keeps the key for a retry.
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, Err(StrategyError::CriteriaNotSatisfied)))
    );
    Ok(())
}

#[tokio::test]
async fn packing_reads_an_allocation_again_only_for_a_proof_it_can_fit() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let mut keys = Vec::new();
    // Three allocations of three notes fit one proof and leave a slot nobody can use.
    for index in 1..=12_u32 {
        let (id, owner) = (pix_id(index), BjjKeypair::random());
        for note in 0..3 {
            record_committed_note(pool.state(), id, &owner, 10, u64::from(3 * index + note))?;
        }
        keys.push((id, owner));
    }

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 12);
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    let proofs = harness.adapter.owner_withdrawals.lock();
    assert!(proofs.iter().all(|(_, owners)| owners.len() == 3), "{proofs:?}");
    assert_eq!(proofs.len(), 4);
    let lookups = harness.index.nullifier_calls.load(Ordering::SeqCst);
    assert!(
        lookups <= 2 * 36,
        "each note is looked up at most twice, not {lookups} times"
    );
    Ok(())
}

#[tokio::test]
async fn packing_fills_each_proof_before_starting_the_next() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let mut secret = 0;
    let mut keys = Vec::new();
    for (index, notes) in (1..).zip([4, 4, 3, 2, 10]) {
        let (id, owner) = (pix_id(index), BjjKeypair::random());
        for _ in 0..notes {
            secret += 1;
            record_committed_note(pool.state(), id, &owner, 10, secret)?;
        }
        keys.push((id, owner));
    }
    let [a, b, c, d, e] = [0, 1, 2, 3, 4].map(|index: usize| keys[index].0);

    let outcomes = pool.withdraw_multiple_deposits(&keys, Address::from(SAFE)).await?;

    assert_eq!(outcomes.len(), 5);
    assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    let proofs = harness
        .adapter
        .owner_withdrawals
        .lock()
        .iter()
        .map(|(_, owners)| owners.clone())
        .collect::<Vec<_>>();
    assert_eq!(proofs, vec![vec![(a, 4), (b, 4), (d, 2)], vec![(c, 3)], vec![(e, 10)]]);
    Ok(())
}

#[tokio::test]
async fn already_spent_notes_are_reconciled_away_before_sweeping() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let address = *owner.public();
    let data = pool.generate_deposit_data(&id).await?;
    let (pending, note_id) = pending_note_for(data.scan_key(), &address, 10, 4, "12", 5)?;
    harness.index.pending.lock().push(pending);
    let notification = pool.notify_deposit(id, address, ten())?;
    harness.index.committed.lock().push(completion(&note_id, 6));
    notification.await?;

    // The chain already knows the nullifier: a sweep whose outcome was lost.
    spend_committed_notes(&harness, &id)?;

    let result = pool.withdraw_deposit(&id, &owner, Address::from(SAFE), None).await;
    assert!(
        result.is_ok(),
        "an allocation whose notes are all spent was swept: {result:?}"
    );
    assert!(harness.adapter.withdrawals.lock().is_empty());
    assert!(pool.state().committed_notes(&id)?.is_empty());
    assert!(
        pool.state().scan_secret(&id)?.is_none(),
        "the swept allocation's scan secret is dropped"
    );
    Ok(())
}

#[tokio::test]
async fn generate_deposit_data_records_its_replay_floors() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let id = pix_id(1);
    let state = harness.pool.state();
    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(100)))?;
    state.advance_cursor(CurvyEventKind::Committed, &CurvyEventCursor::from(&position(7)))?;

    harness.pool.generate_deposit_data(&id).await?;

    assert_eq!(
        state.replay_floor(&id, CurvyEventKind::Pending)?,
        Some(CurvyEventCursor::new(36, 0, 0, 0))
    );
    assert_eq!(
        state.replay_floor(&id, CurvyEventKind::Committed)?,
        Some(CurvyEventCursor::from(&position(7)))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_generate_deposit_data_agrees() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let state = RacySecretState::new(RedbCurvyDepositState::open(
        dir.path().join("curvy-pix.redb"),
        TEST_PASSWORD,
    )?);
    let cfg = CurvyDepositPoolConfig {
        max_deposit_tracking_time: Duration::from_secs(5),
        max_funding_time: Duration::from_secs(5),
        token: Some(4),
        ..Default::default()
    };
    let gate = Arc::clone(&state.1);
    let pool = Arc::new(CurvyDepositPool::with_parts(
        test_node().await?,
        cfg,
        ScriptedIndex::default(),
        RecordingAdapter::consistent(),
        RsCoreCurvyNoteDetector::for_token(4),
        state,
    ));
    let id = pix_id(1);
    let start = Arc::new(std::sync::Barrier::new(3));
    let caller = |start: Arc<std::sync::Barrier>| {
        let pool = Arc::clone(&pool);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("caller runtime");
            start.wait();
            let data = runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(10), pool.generate_deposit_data(&id)).await
            });
            data.expect("deposit data generation timed out")
                .map_err(anyhow::Error::from)
        })
    };
    let first = caller(Arc::clone(&start));
    let second = caller(Arc::clone(&start));
    // Release the writes once both callers are inside them (no pool guard), or once the first
    // holds the pool's guard (so the second cannot reach the write).
    let releaser_pool = Arc::clone(&pool);
    let releaser = std::thread::spawn(move || {
        gate.wait_for_store_waiters(1);
        if let Ok(guard) = releaser_pool.scan_secret_init.try_lock() {
            drop(guard);
            gate.wait_for_store_waiters(2);
        }
        gate.release_store();
    });
    start.wait();
    let a = first.join().expect("first caller")?;
    let b = second.join().expect("second caller")?;
    releaser.join().expect("releaser thread");
    assert_eq!(a, b);
    assert_eq!(
        pool.state().scan_secret(&id)?.expect("stored secret").public(),
        *a.scan_key()
    );
    Ok(())
}

#[tokio::test]
async fn notify_deposit_needs_the_deposit_data_generated_here() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let result = harness
        .pool
        .notify_deposit(pix_id(1), *BjjKeypair::random().public(), ten());
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn notify_deposit_times_out_when_nothing_arrives() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(1)).await?;
    let id = pix_id(1);
    let address = *BjjKeypair::random().public();
    harness.pool.generate_deposit_data(&id).await?;

    let result = harness.pool.notify_deposit(id, address, ten())?.await;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn mismatched_deposit_data_is_refused_before_anything_moves() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let data = harness.pool.generate_deposit_data(&pix_id(1)).await?;

    let result = harness
        .pool
        .deposit_funds_to(&pix_id(2), BjjKeypair::random().public(), ten(), data)
        .await;
    assert!(result.is_err());
    assert!(harness.adapter.funded.lock().is_empty());
    assert!(harness.adapter.allocations.lock().is_empty());
    Ok(())
}

/// A payload another pool generated is refused before anything moves, alone or in a batch, and
/// gives its spend budget back.
#[tokio::test]
async fn deposit_data_of_another_pool_is_refused_before_anything_moves() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let own = pool.generate_deposit_data(&id).await?;
    assert_eq!(own.pool(), pool.pool_id(), "a pool's payload names its own id");
    let foreign = CurvyDepositData::new(PixPoolId::new(7), id, *own.scan_key());

    let error = pool
        .deposit_funds_to(&id, BjjKeypair::random().public(), ten(), foreign.clone())
        .await
        .expect_err("a single deposit with another pool's payload must be refused");
    assert!(error.moved_no_funds(), "{error}");

    let outcomes = pool
        .deposit_funds_to_multiple(&[(id, *BjjKeypair::random().public(), ten(), foreign)])
        .await?;
    let error = outcomes[0].as_ref().expect_err("the batch item must be refused");
    assert!(error.moved_no_funds(), "{error}");

    assert!(harness.adapter.funded.lock().is_empty());
    assert!(harness.adapter.allocations.lock().is_empty());
    Ok(())
}

/// Two Curvy pools of one node must not share a state file, and the original pool keeps its name.
#[test]
fn the_default_state_file_is_per_pool() {
    let node = Address::from([0x11u8; 20]);
    assert_eq!(
        super::default_state_path(&node, PixPoolId::ORIGINAL),
        std::path::PathBuf::from(format!("curvy-pix-{node}.redb"))
    );
    assert_eq!(
        super::default_state_path(&node, PixPoolId::new(7)),
        std::path::PathBuf::from(format!("curvy-pix-{node}-pool-7.redb"))
    );
}

/// A pool reads the override named for it first, and the shared one only when it has none.
#[test]
fn a_pools_own_override_wins_over_the_shared_one() -> anyhow::Result<()> {
    let env = |name: &str| {
        match name {
            "HOPRD_CURVY_SUBMISSION" => Some("operator"),
            "HOPRD_CURVY_RELAYER_URL" => Some("https://shared.example/"),
            "HOPRD_CURVY_RELAYER_URL_POOL_7" => Some("https://seventh.example/"),
            "HOPRD_CURVY_TOKEN_POOL_7" => Some("5"),
            _ => None,
        }
        .map(str::to_owned)
    };
    let mut original = CurvyDepositPoolConfig::default();
    super::apply_env_overrides(&mut original, env)?;
    let mut seventh = CurvyDepositPoolConfig {
        pool_id: PixPoolId::new(7),
        ..Default::default()
    };
    super::apply_env_overrides(&mut seventh, env)?;

    assert_eq!(original.submission, super::CurvySubmission::Operator);
    assert_eq!(
        seventh.submission,
        super::CurvySubmission::Operator,
        "no variable of its own"
    );
    assert_eq!(
        original.relayer_url.as_ref().map(|url| url.as_str()),
        Some("https://shared.example/")
    );
    assert_eq!(
        seventh.relayer_url.as_ref().map(|url| url.as_str()),
        Some("https://seventh.example/")
    );
    assert_eq!(original.token, None, "another pool's variable is not read");
    assert_eq!(seventh.token, Some(5));

    let error = super::apply_env_overrides(&mut seventh, |name| {
        (name == "HOPRD_CURVY_TOKEN_POOL_7").then(|| "not a number".to_owned())
    })
    .expect_err("an unreadable override must be refused");
    assert!(error.to_string().contains("HOPRD_CURVY_TOKEN_POOL_7"), "{error}");
    Ok(())
}

#[tokio::test]
async fn a_batch_is_one_allocation_call() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let first = pix_id(1);
    let second = pix_id(2);
    let deposits = vec![
        (
            first,
            *BjjKeypair::random().public(),
            ten(),
            pool.generate_deposit_data(&first).await?,
        ),
        (
            second,
            *BjjKeypair::random().public(),
            ten(),
            pool.generate_deposit_data(&second).await?,
        ),
        // Filed under the wrong allocation: refused individually, without failing the batch.
        (
            pix_id(3),
            *BjjKeypair::random().public(),
            ten(),
            pool.generate_deposit_data(&first).await?,
        ),
    ];

    let outcomes = pool.deposit_funds_to_multiple(&deposits).await?;
    assert_eq!(outcomes.len(), 3);
    assert!(matches!(outcomes[0], Ok((id, ())) if id == first));
    assert!(matches!(outcomes[1], Ok((id, ())) if id == second));
    assert!(outcomes[2].is_err());
    assert_eq!(harness.adapter.allocations.lock().len(), 2);
    assert!(
        harness.adapter.funded.lock().is_empty(),
        "a transfer from the funding never shields"
    );
    Ok(())
}

/// A Session closing mid-proof stops the whole chunk before submission, so every item moved nothing.
#[tokio::test]
async fn a_cancelled_batch_reports_every_item_fund_free() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    adapter
        .allocate_failures
        .lock()
        .push_back(RsSdkCurvyAdapterError::AllocationCancelled);
    let harness = harness(adapter, Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let (closed, open) = (pix_id(1), pix_id(2));
    let deposits = vec![
        (
            closed,
            *BjjKeypair::random().public(),
            ten(),
            pool.generate_deposit_data(&closed).await?,
        ),
        (
            open,
            *BjjKeypair::random().public(),
            ten(),
            pool.generate_deposit_data(&open).await?,
        ),
    ];

    let outcomes = pool.deposit_funds_to_multiple(&deposits).await?;
    for outcome in outcomes {
        let error = outcome.unwrap_err();
        assert!(error.moved_no_funds(), "{error}");
    }
    Ok(())
}

/// The journal keys its records by id, so an id more than once in a batch gets the whole failure,
/// whether the journal lists it as settled or as unsubmitted, while the other items keep their own
/// outcome.
#[tokio::test]
async fn a_repeated_id_in_a_partly_settled_batch_may_have_moved_funds() -> anyhow::Result<()> {
    let failures: [fn() -> RsSdkCurvyAdapterError; 4] = [
        || RsSdkCurvyAdapterError::InvalidValue("typed".to_owned()),
        || RsSdkCurvyAdapterError::NoFunding { required: 10 },
        || RsSdkCurvyAdapterError::BeforeSubmission {
            source: anyhow::anyhow!("refused"),
            out_of_funding: false,
        },
        || RsSdkCurvyAdapterError::AllocationCancelled,
    ];
    let (repeated, single) = (pix_id(1), pix_id(2));
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let data = pool.generate_deposit_data(&repeated).await?;
    let deposits = vec![
        (repeated, *BjjKeypair::random().public(), ten(), data.clone()),
        (repeated, *BjjKeypair::random().public(), ten(), data),
        (
            single,
            *BjjKeypair::random().public(),
            ten(),
            pool.generate_deposit_data(&single).await?,
        ),
    ];
    for failure in failures {
        for repeated_settled in [true, false] {
            let (settled, unsubmitted) = if repeated_settled {
                (vec![repeated], vec![single])
            } else {
                (vec![single], vec![repeated])
            };
            let case = format!("{:?}, repeated settled={repeated_settled}", failure());
            harness
                .adapter
                .allocate_failures
                .lock()
                .push_back(RsSdkCurvyAdapterError::WithProgress {
                    error: Box::new(failure()),
                    settled,
                    unsubmitted,
                });

            let outcomes = pool.deposit_funds_to_multiple(&deposits).await?;

            assert_eq!(outcomes.len(), 3);
            for outcome in &outcomes[..2] {
                let error = outcome.as_ref().unwrap_err();
                assert!(!error.moved_no_funds(), "{case}: {error}");
                assert_eq!(
                    super::is_out_of_funding(error),
                    matches!(failure(), RsSdkCurvyAdapterError::NoFunding { .. }),
                    "{case}: {error}"
                );
            }
            if repeated_settled {
                let error = outcomes[2].as_ref().unwrap_err();
                assert!(error.moved_no_funds(), "{case}: {error}");
            } else {
                assert!(matches!(outcomes[2], Ok((id, ())) if id == single), "{case}");
            }
        }
    }

    // Without progress nothing of the call has settled, so a repeated id moved nothing either.
    harness
        .adapter
        .allocate_failures
        .lock()
        .push_back(RsSdkCurvyAdapterError::NoFunding { required: 10 });
    let outcomes = pool.deposit_funds_to_multiple(&deposits).await?;
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome.as_ref().is_err_and(StrategyError::moved_no_funds)),
        "{outcomes:?}"
    );
    Ok(())
}

#[tokio::test]
async fn missing_notes_preserve_state_and_reconciliation_can_retry() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let fixture = owned_candidate(1)?;
    let detected = fixture
        .detector
        .detect_owned_note(
            &fixture.note,
            &[(fixture.id, fixture.address, fixture.scan_secret.clone())],
        )?
        .expect("detected");
    pool.state()
        .record_owned_candidate(&fixture.note_id, detected, &CurvyEventCursor::from(&position(1)))?;
    pool.state().store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    // An incomplete/rebuilt index is not evidence of another chain.
    *harness.index.known_notes.lock() = Some(HashSet::new());
    let first_id = pix_id(9);
    assert!(pool.generate_deposit_data(&first_id).await.is_err());
    assert_eq!(pool.state().owned_note_ids()?, vec![fixture.note_id.clone()]);
    assert!(pool.state().scan_secret(&fixture.id)?.is_some());
    assert_eq!(*harness.adapter.resets.lock(), 0);

    *harness.index.known_notes.lock() = Some(HashSet::from([fixture.note_id]));
    pool.generate_deposit_data(&first_id).await?;
    pool.generate_deposit_data(&pix_id(10)).await?;
    assert!(pool.state().scan_secret(&first_id)?.is_some());
    assert!(pool.state().scan_secret(&fixture.id)?.is_some());
    assert_eq!(*harness.adapter.resets.lock(), 0);
    Ok(())
}

/// Records `count` owned notes under distinct ids. The fixture's one detected note is stored
/// under made-up ids, because the fixtures derive the same note id whatever the block.
fn record_owned_notes(state: &impl CurvyDepositState, count: u64) -> anyhow::Result<Vec<String>> {
    let fixture = owned_candidate(1)?;
    let detected = fixture
        .detector
        .detect_owned_note(
            &fixture.note,
            &[(fixture.id, fixture.address, fixture.scan_secret.clone())],
        )?
        .expect("detected");
    let ids = (1..=count).map(|i| format!("0x{i:064x}")).collect::<Vec<_>>();
    for (block, id) in (1..).zip(&ids) {
        state.record_owned_candidate(id, detected.clone(), &CurvyEventCursor::from(&position(block)))?;
    }
    Ok(ids)
}

#[tokio::test(start_paused = true)]
async fn startup_reconciliation_takes_the_check_off_the_first_request() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    record_owned_notes(pool.state(), 5)?;

    pool.start_reconciliation();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !pool.reconciled.initialized() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("the startup reconciliation did not complete"))?;
    assert_eq!(harness.index.note_known_calls.load(Ordering::SeqCst), 5);

    harness.index.note_known_calls.store(0, Ordering::SeqCst);
    pool.generate_deposit_data(&pix_id(9)).await?;
    assert_eq!(harness.index.note_known_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn startup_reconciliation_retries_until_it_passes() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    *harness.index.head_failures.lock() = 3;

    harness.pool.start_reconciliation();
    // Attempts run at 0 s, 1 s, 3 s and 7 s: the waits double from one second.
    tokio::time::sleep(Duration::from_millis(6500)).await;
    assert!(!harness.pool.reconciled.initialized());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(harness.pool.reconciled.initialized());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn owned_notes_are_checked_in_parallel() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    record_owned_notes(harness.pool.state(), 16)?;
    *harness.index.note_known_delay.lock() = Some(Duration::from_secs(1));

    let started = tokio::time::Instant::now();
    harness.pool.ensure_reconciled().await?;

    // Sixteen notes, eight at a time, one second each: two rounds, not sixteen.
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(harness.index.note_known_calls.load(Ordering::SeqCst), 16);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_unknown_note_still_refuses_under_the_parallel_check() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let ids = record_owned_notes(harness.pool.state(), 16)?;
    // The state lists notes in key order, so the first one asked about is the unknown one.
    *harness.index.known_notes.lock() = Some(ids.iter().skip(1).cloned().collect());

    let error = harness.pool.ensure_reconciled().await.expect_err("one note is unknown");
    assert!(error.is_reconciliation_pending(), "{error}");
    assert!(
        harness.index.note_known_calls.load(Ordering::SeqCst) < 16,
        "the check stops at the first unknown note"
    );
    assert!(!harness.pool.reconciled.initialized());

    *harness.index.known_notes.lock() = None;
    harness.pool.ensure_reconciled().await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_request_during_startup_reconciliation_waits_for_it() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    record_owned_notes(harness.pool.state(), 5)?;
    *harness.index.note_known_delay.lock() = Some(Duration::from_secs(1));

    harness.pool.start_reconciliation();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!harness.pool.reconciled.initialized(), "the check is still running");

    tokio::time::timeout(Duration::from_secs(10), harness.pool.generate_deposit_data(&pix_id(9)))
        .await
        .map_err(|_| anyhow::anyhow!("the request did not complete"))??;
    // One pass served both: the request waited for the running attempt instead of starting its own.
    assert_eq!(harness.index.note_known_calls.load(Ordering::SeqCst), 5);
    assert!(harness.pool.reconciled.initialized());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn starting_the_reconciliation_twice_runs_one_task() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    *harness.index.head_failures.lock() = usize::MAX;
    harness.pool.start_reconciliation();
    harness.pool.start_reconciliation();
    tokio::time::sleep(Duration::from_secs(2)).await;
    // The pool's reference, the harness's own clone and the one task's; a second task would be a fourth.
    assert_eq!(Arc::strong_count(&harness.index), 3);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn dropping_the_pool_stops_the_startup_reconciliation() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    *harness.index.head_failures.lock() = usize::MAX;
    harness.pool.start_reconciliation();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(Arc::strong_count(&harness.index) > 1, "the task holds the index");

    drop(harness.pool);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(Arc::strong_count(&harness.index), 1);
    Ok(())
}

#[tokio::test]
async fn state_from_the_same_chain_is_kept() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let fixture = owned_candidate(1)?;
    let detected = fixture
        .detector
        .detect_owned_note(
            &fixture.note,
            &[(fixture.id, fixture.address, fixture.scan_secret.clone())],
        )?
        .expect("detected");
    pool.state()
        .record_owned_candidate(&fixture.note_id, detected, &CurvyEventCursor::from(&position(1)))?;
    *harness.index.known_notes.lock() = Some(HashSet::from([fixture.note_id.clone()]));

    let first_id = pix_id(9);
    pool.generate_deposit_data(&first_id).await?;

    assert_eq!(pool.state().owned_note_ids()?, vec![fixture.note_id]);
    assert_eq!(*harness.adapter.resets.lock(), 0);
    Ok(())
}

#[tokio::test]
async fn pool_transfer_from_a_deposit_is_not_supported() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let dst_id = pix_id(2);
    let data = harness.pool.generate_deposit_data(&dst_id).await?;
    let src_id = pix_id(1);
    let key = BjjKeypair::random();
    let result = harness
        .pool
        .pool_transfer(
            PoolTransferSource::Deposit { id: &src_id, key: &key },
            &dst_id,
            *BjjKeypair::random().public(),
            data,
            None,
        )
        .await;
    assert!(result.is_err());
    assert!(harness.adapter.allocations.lock().is_empty());
    Ok(())
}

/// A transfer from the funding is an allocation of the given amount; without one it is refused,
/// since an allocation is paid from one note plus fees and "all of it" is not such an amount.
#[tokio::test]
async fn pool_transfer_from_the_funding_allocates() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    pool.fund(HoprBalance::new_base(30)).await?;
    let dst_id = pix_id(2);
    let dst = *BjjKeypair::random().public();
    let data = pool.generate_deposit_data(&dst_id).await?;

    pool.pool_transfer(PoolTransferSource::Funding, &dst_id, dst, data.clone(), Some(ten()))
        .await?;
    let refused = pool
        .pool_transfer(PoolTransferSource::Funding, &dst_id, dst, data.clone(), None)
        .await;
    assert!(
        refused
            .as_ref()
            .is_err_and(|error| error.to_string().contains("needs an amount")),
        "{refused:?}"
    );

    assert_eq!(
        harness.adapter.allocations.lock().as_slice(),
        &[(dst_id, dst, *data.scan_key(), ten())]
    );
    assert_eq!(harness.adapter.funded.lock().len(), 1);
    Ok(())
}

/// A transfer is a batch of one: when its allocation fails behind progress, the journal places the deposit, and any
/// other failure comes back as it is, typed.
#[tokio::test]
async fn a_single_deposit_follows_the_progress_of_its_failed_allocation() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    pool.fund(HoprBalance::new_base(30)).await?;
    let dst_id = pix_id(2);
    let dst = *BjjKeypair::random().public();
    let data = pool.generate_deposit_data(&dst_id).await?;
    let transfer = || pool.pool_transfer(PoolTransferSource::Funding, &dst_id, dst, data.clone(), Some(ten()));
    let progress = |settled: Vec<PixAddressId>, unsubmitted: Vec<PixAddressId>| RsSdkCurvyAdapterError::WithProgress {
        error: Box::new(RsSdkCurvyAdapterError::NoFunding { required: 10 }),
        settled,
        unsubmitted,
    };

    // Settled by an earlier run: paid.
    harness
        .adapter
        .allocate_failures
        .lock()
        .push_back(progress(vec![dst_id], vec![]));
    transfer().await?;

    // Not carried by any aggregation: fund-free, with the failure's meaning.
    harness
        .adapter
        .allocate_failures
        .lock()
        .push_back(progress(vec![], vec![dst_id]));
    let error = transfer().await.unwrap_err();
    assert!(error.moved_no_funds(), "{error}");
    assert!(super::is_out_of_funding(&error), "{error}");

    // Any other failure is not rebuilt.
    harness
        .adapter
        .allocate_failures
        .lock()
        .push_back(RsSdkCurvyAdapterError::InvalidValue("typed".to_owned()));
    let error = transfer().await.unwrap_err();
    assert!(
        matches!(
            super::adapter_error(&error),
            Some(RsSdkCurvyAdapterError::InvalidValue(text)) if text == "typed"
        ),
        "{error:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Mode configuration
// ---------------------------------------------------------------------------

/// Funding waits out a pending finality within the pool's own budget, as a deposit does, rather
/// than handing the lag to whoever funds. A deposit never funds.
#[test_log::test(tokio::test)]
async fn funding_waits_out_a_pending_finality() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    *adapter.funding_finality_failures.lock() = 2;
    let harness = harness(adapter, Duration::from_secs(2)).await?;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let data = harness.pool.generate_deposit_data(&id).await?;

    harness.pool.fund(ten()).await?;
    assert_eq!(
        harness.adapter.funded.lock().len(),
        3,
        "two lagging attempts, then funded"
    );

    harness.pool.deposit_funds_to(&id, owner.public(), ten(), data).await?;
    assert_eq!(harness.adapter.funded.lock().len(), 3, "the deposit did not fund");
    assert_eq!(*harness.adapter.allocate_attempts.lock(), 1);
    assert_eq!(harness.adapter.allocations.lock().len(), 1);
    Ok(())
}

fn settling_shield() -> RsSdkCurvyAdapterError {
    RsSdkCurvyAdapterError::ShieldSettling {
        note: "0x01".into(),
        gross: 10,
        since: Some(1_700_000_000),
        resend_after: Some(grace_ending_in(3600)),
    }
}

/// A grace that ends `seconds` from now.
fn grace_ending_in(seconds: u64) -> u64 {
    super::sdk::unix_now().expect("a clock") + seconds
}

fn unindexed_shield() -> RsSdkCurvyAdapterError {
    RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
        note: "0x01".into(),
        gross: 10,
        tx: "0x02".into(),
        resend_after: Some(grace_ending_in(3600)),
    }
}

/// A shield whose grace ends inside one `fund` call is waited for only until the grace ends: past
/// it the next call may send the shield again, which a retry loop inside this one must not do or
/// a shield that is merely slow to index would be paid for twice in one funding.
#[test_log::test(tokio::test)]
async fn funding_stops_waiting_for_a_shield_when_its_grace_ends() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    adapter.fund_failures.lock().extend(
        std::iter::repeat_with(|| RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
            note: "0x01".into(),
            gross: 10,
            tx: "0x02".into(),
            resend_after: Some(grace_ending_in(1)),
        })
        .take(100),
    );
    let harness = harness_with_budgets(adapter, Duration::from_secs(30), Duration::from_secs(5)).await?;

    let started = tokio::time::Instant::now();
    let error = harness
        .pool
        .fund(ten())
        .await
        .expect_err("the grace ends before the funding budget");

    assert!(error.to_string().contains("has not shown yet"), "{error}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "it did not wait out the budget"
    );
    assert!(
        harness.adapter.funded.lock().len() <= 3,
        "a few reads, not a retry every poll"
    );

    // Without a time for the grace to end, there is nothing to wait for.
    let adapter = RecordingAdapter::consistent();
    adapter
        .fund_failures
        .lock()
        .extend([RsSdkCurvyAdapterError::ShieldConfirmedUnindexed {
            note: "0x01".into(),
            gross: 10,
            tx: "0x02".into(),
            resend_after: None,
        }]);
    let harness = harness_with_budgets(adapter, Duration::from_secs(30), Duration::from_secs(5)).await?;
    harness.pool.fund(ten()).await.expect_err("not retried");
    assert_eq!(harness.adapter.funded.lock().len(), 1);
    Ok(())
}

/// A direct shield that is settling, or confirmed but not yet indexed, is lag: `fund` keeps
/// asking within its own budget until the note is there, instead of failing the flush that asked
/// for the funding.
#[test_log::test(tokio::test)]
async fn funding_waits_out_a_settling_direct_shield() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    adapter
        .fund_failures
        .lock()
        .extend([settling_shield(), unindexed_shield()]);
    let harness = harness(adapter, Duration::from_secs(2)).await?;

    harness.pool.fund(ten()).await?;
    assert_eq!(
        harness.adapter.funded.lock().len(),
        3,
        "settling, then unindexed, then funded"
    );
    assert_eq!(harness.pool.available_balance().await?, ten());
    Ok(())
}

/// Only the first attempt of a funding may send a shield again whose grace is over; every retry
/// only looks. The grace is checked before the sleep, and a retry's own reads can carry it past
/// the grace, while lag that is not the shield's own — a transient chain read here — is retried
/// whatever the grace: either way a retry that could resend would pay for the shield twice.
#[test_log::test(tokio::test)]
async fn a_funding_sends_a_shield_again_only_on_its_first_attempt() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    adapter.fund_failures.lock().extend([
        settling_shield(),
        RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("RPC_ERROR: upstream unavailable")),
        unindexed_shield(),
    ]);
    let harness = harness(adapter, Duration::from_secs(2)).await?;

    harness.pool.fund(ten()).await?;
    assert_eq!(
        harness.adapter.resends.lock().as_slice(),
        &[
            ShieldResend::AfterGrace,
            ShieldResend::ObserveOnly,
            ShieldResend::ObserveOnly,
            ShieldResend::ObserveOnly,
        ],
        "only the first attempt may send again"
    );

    // The next funding is a first attempt again.
    harness.pool.fund(ten()).await?;
    assert_eq!(harness.adapter.resends.lock().last(), Some(&ShieldResend::AfterGrace));
    Ok(())
}

/// A refill the Safe cannot pay sends nothing: the shield would revert on chain, and the refill
/// would repeat it on every retry. The refusal is told apart from a failed funding, so that the
/// strategy keeps the refill owed without reporting an error.
#[test_log::test(tokio::test)]
async fn funding_is_not_sent_when_the_safe_cannot_pay_it() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let error = harness
        .pool
        .fund(HoprBalance::new_base(1_000_000))
        .await
        .expect_err("the Safe holds far less than a million wxHOPR");
    assert!(error.is_safe_balance_too_low(), "{error}");
    assert!(harness.adapter.funded.lock().is_empty(), "nothing was sent");

    harness.pool.fund(ten()).await?;
    assert_eq!(harness.adapter.funded.lock().len(), 1, "a Safe that can pay funds");
    Ok(())
}

/// A journalled shield in flight may already have been paid by the Safe, so a Safe below the
/// requested amount does not stop it from being resumed.
#[test_log::test(tokio::test)]
async fn a_journalled_shield_is_resumed_when_the_safe_is_below_the_amount() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    *adapter.shield_in_flight.lock() = true;
    let harness = harness(adapter, Duration::from_secs(5)).await?;
    harness.pool.fund(HoprBalance::new_base(1_000_000)).await?;
    assert_eq!(harness.adapter.funded.lock().len(), 1, "the resume reached the adapter");
    Ok(())
}

/// Funding's budget is [`CurvyDepositPoolConfig::max_funding_time`], not the deposit's, in both
/// directions: a deposit budget too short for a single retry does not make funding give up, and
/// a deposit budget long enough to wait out everything does not keep funding going past its own.
#[test_log::test(tokio::test)]
async fn funding_waits_on_its_own_budget() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    adapter
        .fund_failures
        .lock()
        .extend([settling_shield(), settling_shield()]);
    // The poll is a tenth of the budget but at least 50ms, so a 50ms budget has no room for a
    // retry: funding gets through only if it waits on its own two seconds.
    let harness = harness_with_budgets(adapter, Duration::from_millis(50), Duration::from_secs(2)).await?;
    harness.pool.fund(ten()).await?;
    assert_eq!(harness.adapter.funded.lock().len(), 3, "retried twice, then funded");

    let adapter = RecordingAdapter::consistent();
    adapter
        .fund_failures
        .lock()
        .extend(std::iter::repeat_with(settling_shield).take(100));
    let harness = harness_with_budgets(adapter, Duration::from_secs(30), Duration::from_secs(1)).await?;
    let started = std::time::Instant::now();
    let error = harness
        .pool
        .fund(ten())
        .await
        .expect_err("the funding budget runs out first");
    // Funding on the deposit's thirty seconds would also give up, after about ten attempts: only
    // the time it took tells the two budgets apart.
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "gave up on its own second, not the deposit's thirty: {:?}",
        started.elapsed()
    );
    assert!(
        error.to_string().contains("has not shown yet"),
        "the last lag is what is reported: {error}"
    );
    let attempts = harness.adapter.funded.lock().len();
    assert!(
        (2..=11).contains(&attempts),
        "a second's budget polled every tenth of it: {attempts} attempts"
    );
    Ok(())
}

#[test_log::test(tokio::test)]
async fn a_deposit_waits_for_the_committed_tree_instead_of_failing() -> anyhow::Result<()> {
    // The funding note is on chain but the SDK's tree does not have it yet: two early attempts,
    // then it is there. On a relayed deployment this is the normal shape of the first deposit.
    let adapter = RecordingAdapter::consistent();
    *adapter.tree_lag_failures.lock() = 2;
    let harness = harness(adapter, Duration::from_secs(2)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let data = pool.generate_deposit_data(&id).await?;
    let started = std::time::Instant::now();
    pool.deposit_funds_to(&id, owner.public(), ten(), data.clone()).await?;
    assert_eq!(
        *harness.adapter.allocate_attempts.lock(),
        3,
        "two waits, then the allocation"
    );
    assert_eq!(harness.adapter.allocations.lock().len(), 1);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "it waited between attempts"
    );
    Ok(())
}

#[test_log::test(tokio::test)]
async fn a_sweep_waits_for_the_index_to_catch_up_instead_of_failing() -> anyhow::Result<()> {
    // The allocation is committed and the key recovered, but the SDK's tree — a finalized
    // checkpoint when the notes come from Curvy's indexer — still trails the chain's note index
    // while the next batch settles: two attempts refuse to reconcile, then it is there. This is
    // what stranded a live sweep on Gnosis; a sweep is owed the same patience as a deposit.
    let adapter = RecordingAdapter::consistent();
    *adapter.sweep_lag_failures.lock() = 2;
    let harness = harness(adapter, Duration::from_secs(2)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let address = *owner.public();
    let data = pool.generate_deposit_data(&id).await?;
    pool.deposit_funds_to(&id, &address, ten(), data.clone()).await?;
    let (pending, note_id) = pending_note_for(data.scan_key(), &address, 10, 4, "11", 5)?;
    harness.index.pending.lock().push(pending);
    let notification = pool.notify_deposit(id, address, ten())?;
    harness.index.committed.lock().push(completion(&note_id, 6));
    notification.await?;

    let started = std::time::Instant::now();
    pool.withdraw_deposit(&id, &owner, Address::from(SAFE), None).await?;
    assert_eq!(
        *harness.adapter.withdraw_attempts.lock(),
        3,
        "two waits, then the sweep"
    );
    assert_eq!(
        harness.adapter.withdrawals.lock().as_slice(),
        &[(Address::from(SAFE), 1)]
    );
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "it waited between attempts"
    );
    assert!(pool.state().committed_notes(&id)?.is_empty());
    Ok(())
}

#[test_log::test(tokio::test)]
async fn a_tree_that_never_catches_up_fails_within_the_tracking_budget() -> anyhow::Result<()> {
    let adapter = RecordingAdapter::consistent();
    *adapter.tree_lag_failures.lock() = usize::MAX;
    let harness = harness(adapter, Duration::from_secs(1)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let owner = BjjKeypair::random();
    let data = pool.generate_deposit_data(&id).await?;
    let started = std::time::Instant::now();
    let error = pool
        .deposit_funds_to(&id, owner.public(), ten(), data)
        .await
        .expect_err("the budget runs out");
    assert!(error.to_string().contains("not found in committed tree"), "{error}");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "gave up after the budget, took {elapsed:?}"
    );
    assert!(
        *harness.adapter.allocate_attempts.lock() >= 3,
        "kept trying until the budget ran out"
    );
    assert!(harness.adapter.allocations.lock().is_empty());
    Ok(())
}

/// A `409` for a spend an older submission holds is waited out like any relayer lag, and a
/// batch item keeps its class.
#[tokio::test]
async fn a_relayer_spend_conflict_is_waited_out_and_pending() -> anyhow::Result<()> {
    use super::{
        relayer::{RelayClient, http_tests::Server},
        sdk::RsSdkCurvyAdapterError,
    };

    let server = Server::new(|_, _| {
        Some((
            409,
            serde_json::json!({"error":"ConflictError","message":"another proof generation is active"}),
        ))
    })
    .await;
    let client = RelayClient::new(server.url.clone(), Duration::from_secs(2))?;
    let error = client
        .submit(
            curvy_abi::RelayAction::Aggregation,
            100,
            2,
            super::relayer::http_tests::PIX_1,
            &super::relayer::http_tests::proof(),
            &[],
            "request",
            "spend",
            "intent",
        )
        .await
        .unwrap_err();
    let error = RsSdkCurvyAdapterError::from(error);
    assert!(super::is_retryable_lag(&error.to_string()), "{error}");
    let pool_error = super::CurvyDepositPoolError::Adapter(error.into());
    assert!(!pool_error.moved_no_funds(), "{pool_error}");
    let error: StrategyError = pool_error.into();
    assert!(error.is_reconciliation_pending(), "{error}");
    assert!(!error.moved_no_funds(), "{error}");
    let cloned = super::clone_error(&error);
    assert!(cloned.is_reconciliation_pending(), "{cloned}");
    assert!(!cloned.moved_no_funds(), "{cloned}");
    Ok(())
}

#[tokio::test]
async fn a_relayer_gateway_error_is_waited_out() -> anyhow::Result<()> {
    use super::{
        relayer::{RelayClient, http_tests::Server},
        sdk::RsSdkCurvyAdapterError,
    };

    // Through the real HTTP decoding boundary, so the classifier is checked against the text
    // the relayer client actually produces rather than a hand-written approximation.
    let server = Server::new(|_, _| Some((502, serde_json::json!({"error": "Bad Gateway"})))).await;
    let client = RelayClient::new(server.url.clone(), Duration::from_secs(2))?;
    let error = RsSdkCurvyAdapterError::from(client.paymaster(100).await.unwrap_err());
    assert!(super::is_retryable_lag(&error.to_string()), "{error}");

    // Nothing listening at all is the same outage seen from the socket.
    let unreachable = RelayClient::new("http://127.0.0.1:1/".parse()?, Duration::from_secs(2))?;
    let error = RsSdkCurvyAdapterError::from(unreachable.paymaster(100).await.unwrap_err());
    assert!(super::is_retryable_lag(&error.to_string()), "{error}");
    Ok(())
}

/// A flush blocked on an earlier operation's unknown outcome did not fail; it must not be
/// counted as a failed deposit, and the spend reservation stays because that operation may
/// have moved funds.
#[test]
fn only_a_reconciliation_block_is_a_pending_deposit() {
    use super::sdk::RsSdkCurvyAdapterError;

    for pending in [
        super::CurvyDepositPoolError::ReconciliationPending,
        super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::AmbiguousAllocation.into()),
        super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::RelayAttemptLimit.into()),
        super::CurvyDepositPoolError::Adapter(
            RsSdkCurvyAdapterError::Relay(super::relayer::RelayError::Conflict("HTTP 409 Conflict".into())).into(),
        ),
        super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::RelayFinalityPending.into()),
        super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::RelayFinalityUnavailable("rpc".into()).into()),
    ] {
        assert!(pending.is_reconciliation_pending(), "{pending}");
        // The class survives the conversion into `StrategyError`, which is what the flush sees.
        let error: StrategyError = pending.into();
        assert!(error.is_reconciliation_pending(), "{error}");
        assert!(!error.moved_no_funds(), "the earlier operation may have moved funds");
        // And it survives the per-item fan-out a failed batch uses, or the batch counts it as
        // failed rather than pending.
        assert!(
            super::clone_error(&error).is_reconciliation_pending(),
            "a pending chunk error must stay pending per item"
        );
    }

    // Everything that says this deposit itself went wrong is a failure, not a wait.
    for failed in [
        super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::NoFunding { required: 10 }.into()),
        super::CurvyDepositPoolError::Adapter(
            RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("submission rejected: nonce too low")).into(),
        ),
        super::CurvyDepositPoolError::Adapter(
            RsSdkCurvyAdapterError::AfterSubmission {
                source: anyhow::anyhow!("boom"),
                out_of_funding: false,
            }
            .into(),
        ),
        super::CurvyDepositPoolError::WatcherStopped,
    ] {
        assert!(!failed.is_reconciliation_pending(), "{failed}");
    }
    assert!(!StrategyError::CriteriaNotSatisfied.is_reconciliation_pending());
}

/// The strategy refunds a failed deposit's spend budget only on a fund-free class, so this
/// classifier has to be right in both directions.
#[test]
fn only_fund_free_failures_release_the_spend_budget() {
    // Nothing was allocated: the input notes could not cover the request.
    let no_funding = super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::NoFunding { required: 10 }.into());
    assert!(no_funding.moved_no_funds());

    // A batch item rejected for naming another allocation never joined `allocate`.
    let mismatched = super::CurvyDepositPoolError::MismatchedDepositData {
        expected: pix_id(1),
        actual: pix_id(2),
    };
    assert!(mismatched.moved_no_funds());

    // A funding transfer with no amount is refused before the adapter is touched.
    assert!(super::CurvyDepositPoolError::FundingTransferNeedsAmount.moved_no_funds());

    // The reported Curvy failure: local validation, refused before any proof was submitted.
    let fee_owner = super::CurvyDepositPoolError::Adapter(
        RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!(
            "fee-collector identity does not own the aggregator's feeNotePublicKey; the resulting fee note would \
             violate the circuit's owner constraint"
        ))
        .into(),
    );
    assert!(fee_owner.moved_no_funds());

    // A submitted aggregation may still land, so its failure stays counted.
    let ambiguous = super::CurvyDepositPoolError::Adapter(
        RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("submission rejected: nonce too low")).into(),
    );
    assert!(!ambiguous.moved_no_funds());

    // The class survives the conversion into `StrategyError`, which is what the flush sees.
    let error: StrategyError = no_funding.into();
    assert!(error.moved_no_funds(), "{error}");
    let error: StrategyError = super::CurvyDepositPoolError::WatcherStopped.into();
    assert!(!error.moved_no_funds(), "{error}");

    // The batch path fans one chunk error out to every item; it must reach each item with the
    // class intact rather than collapsed to a variant that always reads fund-free.
    let fan_out: StrategyError = super::CurvyDepositPoolError::Adapter(
        RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!("submission rejected: nonce too low")).into(),
    )
    .into();
    let per_item = super::clone_error(&fan_out);
    assert!(
        !per_item.moved_no_funds(),
        "an ambiguous chunk stays ambiguous per item"
    );

    // The other direction is what catches a `curvy_clone` that stringifies: a fund-free chunk
    // error must still be fund-free per item, or a batched drain never refunds.
    for fund_free in [
        super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::NoFunding { required: 10 }.into()),
        super::CurvyDepositPoolError::Adapter(
            RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!(
                "fee-collector identity does not own the aggregator's feeNotePublicKey"
            ))
            .into(),
        ),
    ] {
        let fan_out: StrategyError = fund_free.into();
        assert!(
            super::clone_error(&fan_out).moved_no_funds(),
            "a fund-free chunk error must stay fund-free per item"
        );
    }

    // `CriteriaNotSatisfied` is not fund-free for any pool: it is a generic refusal whose timing
    // is up to the pool.
    assert!(!StrategyError::CriteriaNotSatisfied.moved_no_funds());

    // A failure raised after an earlier chunk was submitted is tagged, so it is never fund-free
    // even when the underlying error is a pre-submission refusal.
    let after_submission: StrategyError = super::CurvyDepositPoolError::Adapter(
        RsSdkCurvyAdapterError::AfterSubmission {
            source: anyhow::anyhow!("the private pool has no committed note large enough to fund 10 wei"),
            out_of_funding: true,
        }
        .into(),
    )
    .into();
    assert!(
        !after_submission.moved_no_funds(),
        "an earlier chunk may have moved funds"
    );

    // The tag is applied only to errors that would otherwise look fund-free; an already
    // ambiguous error keeps its own variant.
    let tagged = super::sdk::tag_after_submission(RsSdkCurvyAdapterError::NoFunding { required: 1 });
    assert!(matches!(tagged, RsSdkCurvyAdapterError::AfterSubmission { .. }));
    // A rebuild inside the first chunk re-proves an aggregation that may already be POSTed, so
    // its SDK-side refusal must be tagged too.
    let rebuilt = super::sdk::tag_after_submission(RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!(
        "fee-collector identity does not own the aggregator's feeNotePublicKey"
    )));
    assert!(matches!(rebuilt, RsSdkCurvyAdapterError::AfterSubmission { .. }));
    assert!(!super::CurvyDepositPoolError::Adapter(rebuilt.into()).moved_no_funds());
    let untouched = super::sdk::tag_after_submission(RsSdkCurvyAdapterError::AmbiguousAllocation);
    assert!(matches!(untouched, RsSdkCurvyAdapterError::AmbiguousAllocation));
}

/// A drain that follows an earlier chunk stays detectable as exhaustion, even though the tag
/// makes it no longer refundable.
#[test]
fn a_tagged_drain_is_still_out_of_funding() {
    use super::sdk::RsSdkCurvyAdapterError;

    let tagged = super::sdk::tag_after_submission(RsSdkCurvyAdapterError::NoFunding { required: 10 });
    assert!(matches!(tagged, RsSdkCurvyAdapterError::AfterSubmission { .. }));
    let error: StrategyError = super::CurvyDepositPoolError::Adapter(tagged.into()).into();

    assert!(
        super::is_out_of_funding(&error),
        "a later-chunk drain is still exhaustion"
    );
    assert!(!error.moved_no_funds(), "but an earlier chunk may have moved funds");

    // The same tag on a fee-key refusal is not exhaustion.
    let not_drained = super::sdk::tag_after_submission(RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!(
        "fee-collector identity does not own the aggregator's feeNotePublicKey"
    )));
    let error: StrategyError = super::CurvyDepositPoolError::Adapter(not_drained.into()).into();
    assert!(!super::is_out_of_funding(&error));
}

/// A partly settled batch: the journal's split decides each item, and an item it does not place,
/// such as one an in-flight aggregation carries, stays ambiguous.
#[test]
fn a_partly_settled_batch_is_told_apart_per_item() {
    use super::sdk::RsSdkCurvyAdapterError;

    let (landed, unpaid, in_flight) = (pix_id(1), pix_id(2), pix_id(3));
    let error: StrategyError = super::CurvyDepositPoolError::Adapter(
        RsSdkCurvyAdapterError::WithProgress {
            error: Box::new(RsSdkCurvyAdapterError::AfterSubmission {
                source: anyhow::anyhow!("the private pool has no committed note large enough to fund 10 wei"),
                out_of_funding: true,
            }),
            settled: vec![landed],
            unsubmitted: vec![unpaid],
        }
        .into(),
    )
    .into();

    assert!(matches!(super::batch_item_outcome(&error, landed), Ok((id, ())) if id == landed));
    let unpaid = super::batch_item_outcome(&error, unpaid).unwrap_err();
    assert!(unpaid.moved_no_funds(), "{unpaid}");
    assert!(super::is_out_of_funding(&unpaid), "{unpaid}");
    let in_flight = super::batch_item_outcome(&error, in_flight).unwrap_err();
    assert!(!in_flight.moved_no_funds(), "{in_flight}");
}

/// A later chunk's failure that is not tagged, such as a pending finality, still reports the
/// batch progress, and the items the journal does not place keep the failure's class.
#[test]
fn an_untagged_later_chunk_failure_is_told_apart_per_item() {
    use super::sdk::RsSdkCurvyAdapterError;

    let (landed, unpaid, in_flight) = (pix_id(1), pix_id(2), pix_id(3));
    let error: StrategyError = super::CurvyDepositPoolError::Adapter(
        RsSdkCurvyAdapterError::WithProgress {
            error: Box::new(RsSdkCurvyAdapterError::RelayFinalityPending),
            settled: vec![landed],
            unsubmitted: vec![unpaid],
        }
        .into(),
    )
    .into();
    assert!(error.is_reconciliation_pending(), "{error}");
    assert!(!error.moved_no_funds(), "{error}");

    assert!(matches!(super::batch_item_outcome(&error, landed), Ok((id, ())) if id == landed));
    let unpaid = super::batch_item_outcome(&error, unpaid).unwrap_err();
    assert!(unpaid.moved_no_funds(), "{unpaid}");
    assert!(!super::is_out_of_funding(&unpaid), "{unpaid}");
    let in_flight = super::batch_item_outcome(&error, in_flight).unwrap_err();
    assert!(in_flight.is_reconciliation_pending(), "{in_flight}");
    assert!(!in_flight.moved_no_funds(), "{in_flight}");
}

/// Exhaustion is a narrower signal than "fund-free": a consumer must not read a fee-key
/// misconfiguration as a drained pool.
#[test]
fn only_no_funding_is_reported_as_out_of_funding() {
    use super::sdk::RsSdkCurvyAdapterError;

    let drained = super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::NoFunding { required: 10 }.into());
    assert!(drained.is_out_of_funding());
    assert!(super::is_out_of_funding(&StrategyError::other(
        super::CurvyDepositPoolError::Adapter(RsSdkCurvyAdapterError::NoFunding { required: 10 }.into())
    )));

    // Fund-free, but not exhaustion.
    let fee_key = super::CurvyDepositPoolError::Adapter(
        RsSdkCurvyAdapterError::Sdk(anyhow::anyhow!(
            "fee-collector identity does not own the aggregator's feeNotePublicKey"
        ))
        .into(),
    );
    assert!(fee_key.moved_no_funds());
    assert!(!fee_key.is_out_of_funding());
    assert!(!super::is_out_of_funding(&StrategyError::other(fee_key)));

    let payload = StrategyError::GeneralError(hopr_api::types::primitive::prelude::GeneralError::InvalidInput);
    assert!(payload.moved_no_funds());
    assert!(!super::is_out_of_funding(&payload));
}

#[test]
fn tree_lag_is_recognised_and_polled_at_a_tenth_of_the_budget() {
    use super::{relayer::RelayError, sdk::RsSdkCurvyAdapterError};

    assert!(super::is_retryable_lag(
        &RsSdkCurvyAdapterError::RelayFinalityPending.to_string()
    ));
    assert!(super::is_retryable_lag(
        &RelayError::RateLimited("429".into()).to_string()
    ));
    assert!(!super::is_retryable_lag(
        &RelayError::AccessDenied("401".into()).to_string()
    ));
    assert!(!super::is_retryable_lag(
        &RsSdkCurvyAdapterError::RelayFinalityUnavailable("no checkpoint".into()).to_string()
    ));
    assert!(super::is_tree_lag(TREE_LAG));
    assert!(super::is_tree_lag(
        "sync: index did not reconcile after retries: 1 indexed leaves ..."
    ));
    assert!(!super::is_tree_lag("no committed note large enough"));
    // A rate-limited or failed RPC read behind Blokli is waited out the same way.
    assert!(super::is_retryable_lag(
        "Curvy SDK operation failed: submission rejected: curvyVaultFees failed: RPC_ERROR RPC error during query \
         Curvy Vault fees: Max retries exceeded HTTP error 429 with body: 429 Too Many Requests"
    ));
    assert!(super::is_retryable_lag(
        "Curvy SDK operation failed: transport: reading the Curvy indexer's response to /sync/notes?chainId=100: \
         error decoding response body for url (https://api.curvy.dev/sync/notes?chainId=100)"
    ));
    assert!(!super::is_retryable_lag("no committed note large enough"));
    assert!(!super::is_retryable_lag(
        "aggregation carries a non-zero protocol fee but no fee-collector identity"
    ));
    assert_eq!(
        super::tree_lag_poll_interval(Duration::from_secs(600)),
        Duration::from_secs(5)
    );
    assert_eq!(
        super::tree_lag_poll_interval(Duration::from_secs(1)),
        Duration::from_millis(100)
    );
    assert_eq!(
        super::tree_lag_poll_interval(Duration::from_millis(100)),
        Duration::from_millis(50)
    );
}

#[test]
fn mode_defaults_are_direct_shielding_over_the_relayer() {
    let cfg = CurvyDepositPoolConfig::default();
    assert_eq!(cfg.shielding, CurvyShielding::Direct);
    assert_eq!(cfg.submission, CurvySubmission::Relayer);
    assert_eq!(cfg.relayer_url, None);
}

#[test]
fn mode_values_parse_case_insensitively_and_reject_anything_else() -> anyhow::Result<()> {
    assert_eq!("direct".parse::<CurvyShielding>()?, CurvyShielding::Direct);
    assert_eq!("  PORTAL ".parse::<CurvyShielding>()?, CurvyShielding::Portal);
    assert_eq!("Relayer".parse::<CurvySubmission>()?, CurvySubmission::Relayer);
    assert_eq!("operator".parse::<CurvySubmission>()?, CurvySubmission::Operator);

    assert!(matches!(
        "portals".parse::<CurvyShielding>(),
        Err(StrategyError::InvalidConfiguration(_))
    ));
    assert!(matches!(
        "".parse::<CurvySubmission>(),
        Err(StrategyError::InvalidConfiguration(_))
    ));
    Ok(())
}

#[test]
fn relaying_requires_a_relayer_url_and_self_submission_does_not() -> anyhow::Result<()> {
    // The rule is unchanged; where it runs is. It is no longer a `#[validate(schema(...))]` on
    // the config struct, because `hoprd` runs those as it parses the file — before the pool
    // applies its `HOPRD_CURVY_*` overrides. See `validate_mode_requirements`.
    let error = validate_mode_requirements(&CurvyDepositPoolConfig::default())
        .expect_err("the default is relayed and carries no URL");
    let message = error.to_string();
    // The message has to name both ways out; it is what an operator sees at startup.
    assert!(message.contains("relayer_url"), "{message}");
    assert!(message.contains("HOPRD_CURVY_SUBMISSION=operator"), "{message}");

    let relayed = CurvyDepositPoolConfig {
        relayer_url: Some("https://api.curvy.box".parse()?),
        ..Default::default()
    };
    validate_mode_requirements(&relayed)?;

    // What the localcluster runs: no off-chain infrastructure, so no URL is needed.
    let self_submitted = CurvyDepositPoolConfig {
        submission: CurvySubmission::Operator,
        shielding: CurvyShielding::Portal,
        ..Default::default()
    };
    validate_mode_requirements(&self_submitted)?;
    Ok(())
}

#[test]
fn a_file_an_override_can_fix_still_parses_and_validates() -> anyhow::Result<()> {
    // The localcluster's exact shape, and what killed all four nodes: no `submission` key (so it
    // defaults to `relayer`) and no `relayer_url`, with the mode supplied by
    // `HOPRD_CURVY_SUBMISSION` at startup. `hoprd` validates the file as it parses it, long
    // before the pool applies its overrides, so deserialising plus `Validate` must NOT reject
    // this. Enforcing the cross-field rule there is what made a valid deployment unstartable.
    let cfg: CurvyDepositPoolConfig = serde_json::from_str(r#"{"blokli_url":"http://127.0.0.1:8080/"}"#)?;
    assert_eq!(cfg.submission, CurvySubmission::Relayer, "the default is unchanged");
    assert!(cfg.relayer_url.is_none());
    StrategyError::validate_config(&cfg)
        .map_err(|error| anyhow::anyhow!("a file an override can fix must still validate: {error}"))?;
    Ok(())
}

#[test]
fn a_config_without_the_mode_keys_still_parses() -> anyhow::Result<()> {
    // The localcluster harness emits the *plain* pool's stanza, which knows nothing about these
    // keys; a Curvy node reading it must fall back to the defaults rather than refuse the file.
    let cfg: CurvyDepositPoolConfig = serde_json::from_str(
        r#"{"blokli_url":"http://127.0.0.1:8080/","max_deposit_tracking_time":"30s","gas_xdai_per_sweep":"1 xDai"}"#,
    )?;
    assert_eq!(cfg.shielding, CurvyShielding::Direct);
    assert_eq!(cfg.submission, CurvySubmission::Relayer);
    assert_eq!(cfg.max_deposit_tracking_time, Duration::from_secs(30));
    assert_eq!(
        cfg.max_funding_time,
        Duration::from_secs(300),
        "funding keeps its own budget when the file only sizes the deposit's"
    );
    Ok(())
}

#[test]
fn the_funding_budget_is_stated_apart_and_must_be_at_least_a_second() -> anyhow::Result<()> {
    let cfg: CurvyDepositPoolConfig = serde_json::from_str(r#"{"max_funding_time":"2m"}"#)?;
    assert_eq!(cfg.max_funding_time, Duration::from_secs(120));
    StrategyError::validate_config(&cfg)?;

    let zero: CurvyDepositPoolConfig = serde_json::from_str(r#"{"max_funding_time":"0s"}"#)?;
    let error = StrategyError::validate_config(&zero).expect_err("a budget of nothing is refused");
    assert!(error.to_string().contains("max_funding_time"), "{error}");
    Ok(())
}

#[test]
fn the_vault_token_is_unset_unless_the_file_states_it() -> anyhow::Result<()> {
    // Unset is what makes the pool resolve the id through Blokli; no number is right for both
    // Blokli's local chain and Gnosis, so there is no default to fall back to.
    assert_eq!(CurvyDepositPoolConfig::default().token, None);
    let unstated: CurvyDepositPoolConfig = serde_json::from_str(r#"{"blokli_url":"http://127.0.0.1:8080/"}"#)?;
    assert_eq!(unstated.token, None);
    StrategyError::validate_config(&unstated)?;

    // A file written for an earlier version, which had to state it, keeps meaning what it said.
    let stated: CurvyDepositPoolConfig = serde_json::from_str(r#"{"token":2}"#)?;
    assert_eq!(stated.token, Some(2));
    StrategyError::validate_config(&stated)?;
    assert_eq!(
        serde_json::from_str::<CurvyDepositPoolConfig>(&serde_json::to_string(&stated)?)?,
        stated
    );

    // Ids start at 1 (the vault's native currency), so 0 names nothing.
    let zero: CurvyDepositPoolConfig = serde_json::from_str(r#"{"token":0}"#)?;
    assert!(StrategyError::validate_config(&zero).is_err());
    Ok(())
}

#[test]
fn the_note_source_defaults_to_blokli_and_the_indexer_needs_its_url() -> anyhow::Result<()> {
    let cfg = CurvyDepositPoolConfig::default();
    assert_eq!(cfg.note_source, CurvyNoteSource::Blokli);
    assert!(cfg.curvy_indexer_url.is_none());
    StrategyError::validate_config(&cfg)?;

    // `submission: operator` so the relayer rule stays out of the way; it is checked first.
    let without_url = CurvyDepositPoolConfig {
        note_source: CurvyNoteSource::CurvyIndexer,
        submission: CurvySubmission::Operator,
        ..Default::default()
    };
    let error = super::validate_mode_requirements(&without_url).expect_err("an indexer needs a URL");
    assert!(error.to_string().contains("curvy_indexer_url"), "{error}");

    let with_url = CurvyDepositPoolConfig {
        note_source: CurvyNoteSource::CurvyIndexer,
        curvy_indexer_url: Some("https://api.curvy.dev".parse()?),
        submission: CurvySubmission::Operator,
        ..Default::default()
    };
    super::validate_mode_requirements(&with_url)?;

    // The YAML/JSON spelling and the environment spellings.
    let parsed: CurvyDepositPoolConfig =
        serde_json::from_str(r#"{"note_source":"curvy_indexer","curvy_indexer_url":"https://api.curvy.dev/"}"#)?;
    assert_eq!(parsed.note_source, CurvyNoteSource::CurvyIndexer);
    for spelling in ["curvy_indexer", "curvy-indexer", "CURVY_INDEXER", "indexer"] {
        assert_eq!(
            spelling.parse::<CurvyNoteSource>()?,
            CurvyNoteSource::CurvyIndexer,
            "{spelling}"
        );
    }
    assert_eq!("blokli".parse::<CurvyNoteSource>()?, CurvyNoteSource::Blokli);
    assert!("rpc".parse::<CurvyNoteSource>().is_err());
    Ok(())
}

/// The pool builds over a caller's HTTP client with both the relayer and the Curvy indexer in
/// use. That their requests then go through it is checked on `RelayClient` and `HttpSyncApi`.
#[tokio::test]
async fn the_pool_builds_over_an_injected_http_client() -> anyhow::Result<()> {
    let state = tempfile::tempdir()?;
    let cfg = CurvyDepositPoolConfig {
        relayer_url: Some("http://127.0.0.1:1/".parse()?),
        note_source: CurvyNoteSource::CurvyIndexer,
        curvy_indexer_url: Some("http://127.0.0.1:1/".parse()?),
        state_path: Some(state.path().join("curvy.redb")),
        token: Some(2),
        ..Default::default()
    };
    let pool = CurvyDepositPool::with_http_client(test_node().await?, cfg, TEST_PASSWORD, reqwest::Client::new())?;
    assert!(matches!(pool.index.as_ref(), super::NoteIndex::CurvyIndexer(_)));
    Ok(())
}

#[test]
fn the_blokli_dns_override_reads_a_socket_address() -> anyhow::Result<()> {
    let stated: CurvyDepositPoolConfig = serde_json::from_str(r#"{"blokli_dns_override":"[::1]:8545"}"#)?;
    assert_eq!(stated.blokli_dns_override, Some("[::1]:8545".parse()?));
    assert_eq!(
        serde_json::from_str::<CurvyDepositPoolConfig>("{}")?.blokli_dns_override,
        None
    );
    assert!(
        serde_json::from_str::<CurvyDepositPoolConfig>(r#"{"blokli_dns_override":"blokli.example:443"}"#).is_err(),
        "a hostname would need the DNS the override is there to avoid"
    );
    Ok(())
}

/// The override reaches both of the pool's Blokli clients, and only when set; port `0` leaves
/// the port to the URL.
#[tokio::test]
async fn the_blokli_dns_override_reaches_both_blokli_clients() -> anyhow::Result<()> {
    for (addr, port) in [
        (None, None),
        (Some("10.20.30.40:8545"), Some(8545)),
        (Some("10.20.30.40:0"), None),
    ] {
        let addr: Option<std::net::SocketAddr> = addr.map(str::parse).transpose()?;
        let state = tempfile::tempdir()?;
        let pool = CurvyDepositPool::new(
            test_node().await?,
            CurvyDepositPoolConfig {
                blokli_url: "https://blokli.example/".parse()?,
                blokli_dns_override: addr,
                relayer_url: Some("http://127.0.0.1:1/".parse()?),
                state_path: Some(state.path().join("curvy.redb")),
                token: Some(2),
                ..Default::default()
            },
            TEST_PASSWORD,
        )?;
        let super::NoteIndex::Blokli(index) = pool.index.as_ref() else {
            panic!("the default note source is Blokli");
        };
        assert_eq!(
            index.0.config().dns_override,
            addr.map(|addr| blokli_client::BlokliDnsOverride { ip: addr.ip(), port })
        );
    }
    Ok(())
}

/// The interface binds every client the pool builds itself: an unknown one fails each request
/// before it leaves, and without one the same requests reach the server.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn the_interface_reaches_every_client_the_pool_builds() -> anyhow::Result<()> {
    use blokli_client::api::BlokliQueryClient;

    use super::relayer::http_tests::Server;

    let server = Server::new(|path, _| {
        let blokli_asked = path.ends_with("graphql");
        let body = if blokli_asked {
            serde_json::json!({"data": {"version": "0.19.1"}})
        } else {
            serde_json::json!({"data": {"feeCollector": null}})
        };
        Some((200, body))
    })
    .await;
    let port = server.url.port().expect("a test server port");
    for interface in [None, Some("pix-test-none0")] {
        let state = tempfile::tempdir()?;
        let cfg: CurvyDepositPoolConfig = serde_json::from_value(serde_json::json!({
            "blokli_url": format!("http://blokli.invalid:{port}/"),
            "blokli_dns_override": "127.0.0.1:0",
            "interface": interface,
            "relayer_url": server.url.as_str(),
            "state_path": state.path().join("curvy.redb"),
            "token": 2,
        }))?;
        assert_eq!(cfg.interface.as_deref(), interface);
        let pool = CurvyDepositPool::new(test_node().await?, cfg, TEST_PASSWORD)?;
        let bound = interface.is_some();

        let super::NoteIndex::Blokli(index) = pool.index.as_ref() else {
            panic!("the default note source is Blokli");
        };
        let pool_blokli_sent = index.0.query_version().await;
        assert_eq!(
            pool_blokli_sent.is_err(),
            bound,
            "pool Blokli client, {interface:?}: {pool_blokli_sent:?}"
        );

        let blokli = pool
            .adapter
            .blokli_http
            .as_ref()
            .expect("the pool builds the chain's client");
        let blokli_sent = blokli.get(format!("http://blokli.invalid:{port}/")).send().await;
        assert_eq!(
            blokli_sent.is_err(),
            bound,
            "SDK Blokli chain, {interface:?}: {blokli_sent:?}"
        );

        let indexer = pool
            .adapter
            .indexer_http
            .as_ref()
            .expect("the pool builds the indexer's client");
        let indexer_sent = indexer.get(server.url.clone()).send().await;
        assert_eq!(
            indexer_sent.is_err(),
            bound,
            "Curvy indexer, {interface:?}: {indexer_sent:?}"
        );

        let relay = pool.adapter.relay.as_ref().expect("relayed submission is the default");
        let relay_sent = relay.protocol().await;
        assert_eq!(
            relay_sent.is_err(),
            bound,
            "Curvy relayer, {interface:?}: {relay_sent:?}"
        );
    }
    Ok(())
}

/// Against Curvy's staging indexer for Gnosis. Network; run by hand:
/// The whole pool over a demo run's Exit state against Curvy staging: registering the watch
/// must discover and complete the allocation's committed note.
#[test_log::test(tokio::test)]
#[ignore = "talks to https://api.curvy.dev and needs a demo state file"]
async fn replay_pool_watch_against_staging() -> anyhow::Result<()> {
    use super::indexer::{CurvyIndexerClient, CurvyIndexerSource, HttpSyncApi};
    let state_path = std::env::var("EXIT_STATE")?;
    let pseudonym = const_hex::decode(std::env::var("PIX_PSEUDONYM")?)?;
    let index: u32 = std::env::var("PIX_INDEX")?.parse()?;
    let owner_bytes = const_hex::decode(std::env::var("PIX_OWNER")?)?;
    let owner = BjjPublicKey::try_from(owner_bytes.as_slice())?;
    let bytes: [u8; 10] = pseudonym.as_slice().try_into()?;
    let id = PixAddressId::new(&HoprPseudonym::from(bytes), NonZeroU32::new(index).expect("non-zero"));
    let state = RedbCurvyDepositState::open(state_path, TEST_PASSWORD)?;
    let node = test_node().await?;
    let cfg = CurvyDepositPoolConfig {
        max_deposit_tracking_time: Duration::from_secs(30),
        token: Some(2),
        ..Default::default()
    };
    let api =
        HttpSyncApi::new("https://api.curvy.dev".parse()?, Duration::from_secs(30)).map_err(anyhow::Error::msg)?;
    let pool = CurvyDepositPool::with_parts(
        node,
        cfg,
        CurvyIndexerSource(CurvyIndexerClient::new(api, Arc::new(100u64))),
        RecordingAdapter::consistent(),
        RsCoreCurvyNoteDetector::for_token(2),
        state,
    );
    let amount: HoprBalance = "21.523968 wxHOPR".parse()?;
    let started = std::time::Instant::now();
    let notification = pool.notify_deposit(id, owner, amount)?;
    match tokio::time::timeout(Duration::from_secs(25), notification).await {
        Ok(Ok((confirmed_id, _, confirmed))) => {
            println!("COMPLETED {confirmed_id:?} {confirmed} after {:?}", started.elapsed())
        }
        Ok(Err(error)) => println!("NOTIFICATION ERROR {error}"),
        Err(_) => println!("TIMED OUT after {:?}", started.elapsed()),
    }
    println!(
        "cursors now: pending {:?} committed {:?}; committed amount {}",
        pool.state()
            .cursor(CurvyEventKind::Pending)?
            .map(|c| c.event_item_index.0.clone()),
        pool.state()
            .cursor(CurvyEventKind::Committed)?
            .map(|c| c.event_item_index.0.clone()),
        pool.state().committed_amount(&id)?
    );
    Ok(())
}

/// Replays detection for a real allocation from a demo run against Curvy staging's committed
/// rows: `EXIT_STATE=<redb> PIX_PSEUDONYM=<hex10> PIX_INDEX=<n> PIX_OWNER=<hex32>`.
#[tokio::test]
#[ignore = "talks to https://api.curvy.dev and needs a demo state file"]
async fn replay_detection_against_staging() -> anyhow::Result<()> {
    use super::indexer::{CurvyIndexerClient, CurvyIndexerSource, HttpSyncApi};
    let state_path = std::env::var("EXIT_STATE")?;
    let pseudonym = const_hex::decode(std::env::var("PIX_PSEUDONYM")?)?;
    let index: u32 = std::env::var("PIX_INDEX")?.parse()?;
    let owner_bytes = const_hex::decode(std::env::var("PIX_OWNER")?)?;
    let owner = BjjPublicKey::try_from(owner_bytes.as_slice())?;
    let bytes: [u8; 10] = pseudonym.as_slice().try_into()?;
    let id = PixAddressId::new(&HoprPseudonym::from(bytes), NonZeroU32::new(index).expect("non-zero"));
    let state = RedbCurvyDepositState::open(state_path, TEST_PASSWORD)?;
    println!(
        "state cursors: pending {:?} committed {:?}",
        state
            .cursor(CurvyEventKind::Pending)?
            .map(|c| (c.block.0.clone(), c.event_item_index.0.clone())),
        state
            .cursor(CurvyEventKind::Committed)?
            .map(|c| (c.block.0.clone(), c.event_item_index.0.clone()))
    );
    let secret = state
        .scan_secret(&id)?
        .expect("the state holds this allocation's scan secret");
    println!(
        "allocation {id:?} owner {owner} secret present; owned notes in state: {:?}",
        state.committed_notes(&id)?.len()
    );
    let detector = RsCoreCurvyNoteDetector::for_token(2);
    let api =
        HttpSyncApi::new("https://api.curvy.dev".parse()?, Duration::from_secs(30)).map_err(anyhow::Error::msg)?;
    let source = CurvyIndexerSource(CurvyIndexerClient::new(api, Arc::new(100u64)));
    let watched = vec![(id, owner, secret)];
    let candidates = source
        .committed_candidates(None, 1000)
        .await
        .map_err(anyhow::Error::msg)?;
    println!("{} committed candidates", candidates.len());
    for candidate in &candidates {
        match detector.detect_owned_note(candidate, &watched) {
            Ok(Some(note)) => println!(
                "  leaf {}: OWNED amount {:?}",
                candidate.position.event_item_index.0, note.deposit.amount
            ),
            Ok(None) => {}
            Err(error) => println!("  leaf {}: ERROR {error}", candidate.position.event_item_index.0),
        }
    }
    let pending = source
        .pending_notes(None, 1000)
        .await
        .map_err(anyhow::Error::msg)?
        .notes;
    println!("{} pending", pending.len());
    for candidate in &pending {
        if let Ok(Some(note)) = detector.detect_owned_note(candidate, &watched) {
            println!(
                "  pending {}: OWNED amount {:?}",
                candidate.note_id.0, note.deposit.amount
            );
        }
    }
    Ok(())
}

/// Runs the real watcher over Curvy staging's Gnosis rows for a few seconds with one watched
/// allocation, so a silent watcher shows up here rather than in a demo run.
/// `RUST_LOG=hopr_strategy=debug cargo test --all-features --lib staging_watcher -- --ignored --nocapture`.
#[test_log::test(tokio::test)]
#[ignore = "talks to https://api.curvy.dev"]
async fn staging_watcher_catches_up_on_gnosis() -> anyhow::Result<()> {
    use super::indexer::{CurvyIndexerClient, CurvyIndexerSource, HttpSyncApi};
    let dir = tempfile::tempdir()?;
    let state = RedbCurvyDepositState::open(dir.path().join("curvy-pix.redb"), TEST_PASSWORD)?;
    let node = test_node().await?;
    let cfg = CurvyDepositPoolConfig {
        max_deposit_tracking_time: Duration::from_secs(20),
        token: Some(2),
        ..Default::default()
    };
    let api =
        HttpSyncApi::new("https://api.curvy.dev".parse()?, Duration::from_secs(30)).map_err(anyhow::Error::msg)?;
    let pool = CurvyDepositPool::with_parts(
        node,
        cfg,
        CurvyIndexerSource(CurvyIndexerClient::new(api, Arc::new(100u64))),
        RecordingAdapter::consistent(),
        RsCoreCurvyNoteDetector::for_token(2),
        state,
    );
    let id = pix_id(1);
    let _data = pool.generate_deposit_data(&id).await?;
    // Watching starts with the Exit's wait, not with the identity.
    let notification = pool.notify_deposit(id, *BjjKeypair::random().public(), ten())?;
    let started = std::time::Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs(8), notification).await;
    println!(
        "watched for {:?}; pending cursor {:?}; committed cursor {:?}",
        started.elapsed(),
        pool.state().cursor(CurvyEventKind::Pending)?.map(|c| c.block.0.clone()),
        pool.state()
            .cursor(CurvyEventKind::Committed)?
            .map(|c| c.event_item_index.0.clone())
    );
    Ok(())
}

/// `cargo test --all-features --lib staging_indexer -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "talks to https://api.curvy.dev"]
async fn staging_indexer_serves_gnosis_notes() -> anyhow::Result<()> {
    use super::indexer::{CurvyIndexerClient, CurvyIndexerNotes, CurvyIndexerSource, HttpSyncApi};
    let api =
        HttpSyncApi::new("https://api.curvy.dev".parse()?, Duration::from_secs(30)).map_err(anyhow::Error::msg)?;
    let source = CurvyIndexerSource(CurvyIndexerClient::new(api, Arc::new(100u64)));
    let (head, finality) = source.indexed_head().await.map_err(anyhow::Error::msg)?;
    println!("gnosis finalized head {head}, finality {finality}");
    assert!(head > 48_060_257, "past the aggregator's deployment block");
    let pending = source.pending_notes(None, 10).await.map_err(anyhow::Error::msg)?.notes;
    let committed = source.committed_notes(None, 10).await.map_err(anyhow::Error::msg)?;
    println!("pending {} committed {}", pending.len(), committed.len());
    let candidates = source
        .committed_candidates(None, 10)
        .await
        .map_err(anyhow::Error::msg)?;
    println!("committed candidates {}", candidates.len());
    for candidate in candidates.iter().take(3) {
        println!(
            "  leaf {} view_tag {} amount {} token {} plaintext {} block {}",
            candidate.position.event_item_index.0,
            candidate.view_tag,
            candidate.amount.0,
            candidate.token_id.0,
            candidate.is_plaintext,
            candidate.position.block.0
        );
    }
    assert!(
        !source
            .nullifier_spent("0x01".to_owned())
            .await
            .map_err(anyhow::Error::msg)?
    );

    let api =
        HttpSyncApi::new("https://api.curvy.dev".parse()?, Duration::from_secs(30)).map_err(anyhow::Error::msg)?;
    let notes = CurvyIndexerNotes(CurvyIndexerClient::new(api, Arc::new(100u64)));
    let snapshot = curvy_chain_api::NoteIndexSource::notes_tree_snapshot(&notes)
        .await?
        .expect("a finalized checkpoint");
    println!(
        "snapshot {} with {} leaves, root {}",
        snapshot.checkpoint,
        snapshot.leaves.len(),
        snapshot.notes_root
    );
    Ok(())
}

#[test]
fn modes_round_trip_as_lowercase() -> anyhow::Result<()> {
    let cfg = CurvyDepositPoolConfig {
        shielding: CurvyShielding::Portal,
        submission: CurvySubmission::Operator,
        relayer_url: Some("https://api.curvy.dev/".parse()?),
        ..Default::default()
    };
    let encoded = serde_json::to_string(&cfg)?;
    assert!(encoded.contains(r#""shielding":"portal""#), "{encoded}");
    assert!(encoded.contains(r#""submission":"operator""#), "{encoded}");
    assert_eq!(serde_json::from_str::<CurvyDepositPoolConfig>(&encoded)?, cfg);
    Ok(())
}

#[tokio::test]
async fn an_index_behind_the_saved_cursor_preserves_recovery_state() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let pool = &harness.pool;
    let id = pix_id(1);
    let secret = scan_secret("03", "04")?;
    pool.state().store_scan_secret(&id, &secret)?;
    for kind in [CurvyEventKind::Pending, CurvyEventKind::Committed] {
        pool.state()
            .advance_cursor(kind, &CurvyEventCursor::from(&position(100)))?;
    }
    *harness.index.head.lock() = Some((99, 1));
    assert!(pool.generate_deposit_data(&id).await.is_err());
    assert_eq!(pool.state().scan_secret(&id)?.unwrap().public(), secret.public());
    assert_eq!(*harness.adapter.resets.lock(), 0);
    *harness.index.head.lock() = Some((100, 1));
    assert_eq!(*pool.generate_deposit_data(&id).await?.scan_key(), secret.public());
    Ok(())
}

#[tokio::test]
async fn unconfirmed_sdk_funding_never_resets_the_pool() -> anyhow::Result<()> {
    let harness = harness(RecordingAdapter::consistent(), Duration::from_secs(5)).await?;
    let id = pix_id(1);
    let secret = scan_secret("03", "04")?;
    harness.pool.state().store_scan_secret(&id, &secret)?;
    *harness.adapter.consistent.lock() = false;
    assert!(harness.pool.generate_deposit_data(&id).await.is_err());
    assert!(harness.pool.state().scan_secret(&id)?.is_some());
    assert_eq!(*harness.adapter.resets.lock(), 0);
    *harness.adapter.consistent.lock() = true;
    harness.pool.generate_deposit_data(&id).await?;
    Ok(())
}

#[test]
fn invalid_watch_owners_cannot_hide_valid_notes() -> anyhow::Result<()> {
    // Serde accepts these bytes even though the checked point conversion rejects them.
    let invalid: BjjPublicKey = serde_json::from_value(serde_json::json!(vec![255u8; 32]))?;
    assert!(super::detect::bjj_point(&invalid).is_err());
    let fixture = owned_candidate(1)?;
    let detected = fixture
        .detector
        .detect_owned_note(
            &fixture.note,
            &[
                (pix_id(2), invalid, fixture.scan_secret.clone()),
                (fixture.id, fixture.address, fixture.scan_secret.clone()),
            ],
        )?
        .expect("invalid local owner must not quarantine the valid public event");
    assert_eq!(detected.deposit.id, fixture.id);

    let dir = tempfile::tempdir()?;
    let state = Arc::new(RedbCurvyDepositState::open(
        dir.path().join("state.redb"),
        TEST_PASSWORD,
    )?);
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state);
    assert!(tracker.watch(pix_id(3), invalid, fixture.scan_secret, ten()).is_err());
    assert!(tracker.watched_allocations().is_empty());
    Ok(())
}

#[tokio::test]
async fn full_pending_snapshot_reaches_committed_notes() -> anyhow::Result<()> {
    for total in [1000, 1001] {
        let state = Arc::new(RedbCurvyDepositState::in_memory()?);
        let fixture = owned_candidate(2)?;
        state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
        let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
        let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret, ten())?;
        let index = ScriptedIndex {
            snapshot_pending: true,
            ..Default::default()
        };
        let mut unrelated = owned_candidate(1)?.note;
        unrelated.view_tag = -1;
        index.pending.lock().extend(std::iter::repeat_n(unrelated, total - 1));
        index.pending.lock().push(fixture.note);
        index.committed.lock().push(completion(&fixture.note_id, 3));
        tokio::time::timeout(
            Duration::from_secs(10),
            super::lifecycle::catch_up(&index, &tracker, Some(&ReplayFrom::default())),
        )
        .await?
        .map_err(anyhow::Error::msg)?;
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), receiver).await??, ten());
        assert_eq!(state.committed_amount(&fixture.id)?, ten());
    }
    Ok(())
}

#[tokio::test]
async fn blokli_head_needs_no_further_finality() -> anyhow::Result<()> {
    // The test client reports finality 3.
    let client = BlokliTestStateBuilder::default().build_static_client();
    let index = super::lifecycle::BlokliIndex(Arc::new(client));
    assert_eq!(index.indexed_head().await.map_err(anyhow::Error::msg)?, (1, 0));
    Ok(())
}

/// A committed note at exactly the indexed head is accepted.
#[tokio::test]
async fn a_committed_note_at_the_indexed_head_is_confirmed() -> anyhow::Result<()> {
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(2)?;
    state.store_scan_secret(&fixture.id, &fixture.scan_secret)?;
    let tracker = CurvyLifecycleTracker::new(Arc::new(fixture.detector), state.clone());
    let receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret, ten())?;
    let index = ScriptedIndex::default();
    index.pending.lock().push(fixture.note);
    index.committed.lock().push(completion(&fixture.note_id, 3));
    *index.head.lock() = Some((3, 0));
    tokio::time::timeout(
        Duration::from_secs(10),
        super::lifecycle::catch_up(&index, &tracker, None),
    )
    .await?
    .map_err(anyhow::Error::msg)?;
    assert_eq!(tokio::time::timeout(Duration::from_secs(1), receiver).await??, ten());
    assert_eq!(state.committed_amount(&fixture.id)?, ten());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn watcher_failures_back_off_and_success_resets_polling() -> anyhow::Result<()> {
    use std::sync::atomic::Ordering;
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(1)?;
    let tracker = Arc::new(CurvyLifecycleTracker::new(Arc::new(fixture.detector), state));
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret, ten())?;
    let index = Arc::new(ScriptedIndex::default());
    index.fail_pending.store(true, Ordering::SeqCst);
    let worker = tokio::spawn(super::lifecycle::run_watcher(
        index.clone(),
        tracker.clone(),
        Duration::from_secs(10),
    ));
    tokio::task::yield_now().await;
    assert_eq!(index.pending_calls.load(Ordering::SeqCst), 1);
    for (delay, count) in [(250, 2), (500, 3), (1000, 4), (1000, 5)] {
        tokio::time::advance(Duration::from_millis(delay - 1)).await;
        tokio::task::yield_now().await;
        assert_eq!(index.pending_calls.load(Ordering::SeqCst), count - 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(index.pending_calls.load(Ordering::SeqCst), count);
        assert!(tracker.replay.lock().is_some());
    }
    index.fail_pending.store(false, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(index.pending_calls.load(Ordering::SeqCst), 6);
    assert!(tracker.replay.lock().is_none());
    tokio::time::advance(Duration::from_millis(250)).await;
    tokio::task::yield_now().await;
    assert_eq!(index.pending_calls.load(Ordering::SeqCst), 7);
    worker.abort();
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn watcher_kept_replays_wait_the_normal_poll_delay() -> anyhow::Result<()> {
    use std::sync::atomic::Ordering;
    let state = Arc::new(RedbCurvyDepositState::in_memory()?);
    let fixture = owned_candidate(1)?;
    state.advance_cursor(CurvyEventKind::Pending, &CurvyEventCursor::from(&position(10)))?;
    let tracker = Arc::new(CurvyLifecycleTracker::new(Arc::new(fixture.detector), state));
    let _receiver = tracker.watch(fixture.id, fixture.address, fixture.scan_secret, ten())?;
    let index = Arc::new(ScriptedIndex::default());
    // The replica is behind the pending replay window, so every pass keeps that replay.
    *index.head.lock() = Some((8, 1));
    let worker = tokio::spawn(super::lifecycle::run_watcher(
        index.clone(),
        tracker.clone(),
        Duration::from_secs(10),
    ));
    tokio::task::yield_now().await;
    // Each pass queries pending once forward and once for the kept replay.
    assert_eq!(index.pending_calls.load(Ordering::SeqCst), 2);
    // A kept replay is retried after the normal poll delay, without doubling the delay.
    for pass in [2, 3, 4] {
        tokio::time::advance(Duration::from_millis(249)).await;
        tokio::task::yield_now().await;
        assert_eq!(index.pending_calls.load(Ordering::SeqCst), 2 * (pass - 1));
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(index.pending_calls.load(Ordering::SeqCst), 2 * pass);
        assert!(tracker.replay.lock().is_some());
    }
    worker.abort();
    Ok(())
}
