//! Blokli's Curvy notes index, keeping the tree between reads so each fetches only new leaves.

use std::{sync::Arc, time::Instant};

use async_trait::async_trait;
use blokli_client::api::{BlokliQueryClient, types::Uint64};
use curvy_chain_api::{ChainError, NoteIndexSource, Result as ChainResult};
use curvy_core::{
    field::{Fr, fr_to_dec, try_fr_from_dec},
    imt::{Imt, NOTES_TREE_DEPTH},
};
use curvy_types::{CommittedNotesEvent, CommittedNullifiersEvent, NotesTreeSnapshot, PendingNotesEvent};

use super::{indexer::hex_to_dec, sdk::off_runtime_workers};

/// The largest page Blokli serves.
const PAGE_SIZE: u32 = 1000;

/// Delegates everything to `inner` except the tree read, which it serves from its cache.
pub struct CachedBlokliNotes<C> {
    inner: Arc<dyn NoteIndexSource>,
    blokli: Arc<C>,
    cache: tokio::sync::Mutex<Option<CachedTree>>,
}

struct CachedTree {
    checkpoint: String,
    notes_root: String,
    leaves: Vec<String>,
    tree: Imt,
}

impl CachedTree {
    fn snapshot(&self) -> NotesTreeSnapshot {
        NotesTreeSnapshot {
            checkpoint: self.checkpoint.clone(),
            notes_root: self.notes_root.clone(),
            leaves: self.leaves.clone(),
        }
    }
}

impl<C: BlokliQueryClient + Send + Sync> CachedBlokliNotes<C> {
    /// `inner` serves the event reads and the whole-tree download; `blokli` serves the new leaves.
    pub fn new(inner: Arc<dyn NoteIndexSource>, blokli: Arc<C>) -> Self {
        Self {
            inner,
            blokli,
            cache: tokio::sync::Mutex::new(None),
        }
    }

    async fn download_whole_tree(
        &self,
        cache: &mut Option<CachedTree>,
        started: Instant,
    ) -> ChainResult<Option<NotesTreeSnapshot>> {
        let Some(snapshot) = self.inner.notes_tree_snapshot().await? else {
            return Ok(None);
        };
        let fields = parse_leaves(&snapshot.leaves)?;
        // A full rebuild is ~16 µs per leaf, too long for a runtime worker.
        let tree = off_runtime_workers(async { Imt::from_leaves(NOTES_TREE_DEPTH, &fields) }).await;
        let local_root = fr_to_dec(&tree.root());
        if local_root != snapshot.notes_root {
            return Err(ChainError::Decode(format!(
                "the downloaded Curvy notes tree ({} leaves) builds root {local_root}, but its checkpoint records {}",
                snapshot.leaves.len(),
                snapshot.notes_root
            )));
        }
        tracing::info!(
            mode = "full",
            fetched = snapshot.leaves.len(),
            leaves = snapshot.leaves.len(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "read the Curvy notes tree"
        );
        let cached = cache.insert(CachedTree {
            checkpoint: snapshot.checkpoint,
            notes_root: snapshot.notes_root,
            leaves: snapshot.leaves,
            tree,
        });
        Ok(Some(cached.snapshot()))
    }

    /// Appends the leaves added since the previous read; `None` when the cache no longer matches Blokli.
    async fn extend(&self, cached: &mut CachedTree) -> ChainResult<Option<usize>> {
        let checkpoint = self
            .blokli
            .query_curvy_sync_checkpoint(None)
            .await
            .map_err(|error| ChainError::Transport(format!("curvySyncCheckpoint: {error}")))?;
        let total = uint64(&checkpoint.note_count, "noteCount")?;
        let notes_root = hex_to_dec(&checkpoint.notes_root.0).map_err(ChainError::Decode)?;
        if total < cached.leaves.len() as u64 {
            tracing::warn!(
                cached = cached.leaves.len(),
                total,
                "the Curvy notes tree shrank below the cached one"
            );
            return Ok(None);
        }
        let new_leaves = self
            .fetch_leaves(&checkpoint.block_hash.0, cached.leaves.len(), total)
            .await?;
        let new_fields = parse_leaves(&new_leaves)?;

        // No await from here on, so a cancelled read leaves the cache untouched.
        for field in new_fields {
            cached.tree.insert(field);
        }
        cached.leaves.extend(new_leaves.iter().cloned());
        let local_root = fr_to_dec(&cached.tree.root());
        if local_root != notes_root {
            tracing::warn!(
                leaves = cached.leaves.len(),
                %local_root,
                checkpoint_root = %notes_root,
                "the cached Curvy notes tree disagrees with the checkpoint root"
            );
            return Ok(None);
        }
        cached.checkpoint = checkpoint.block_hash.0;
        cached.notes_root = notes_root;
        Ok(Some(new_leaves.len()))
    }

    /// The decimal note ids of leaves `from..total`, all read at `checkpoint`.
    async fn fetch_leaves(&self, checkpoint: &str, from: usize, total: u64) -> ChainResult<Vec<String>> {
        let mut leaves = Vec::new();
        while ((from + leaves.len()) as u64) < total {
            let page = self
                .blokli
                .query_curvy_sync_notes(checkpoint.to_owned(), Some((from + leaves.len()) as u64), PAGE_SIZE)
                .await
                .map_err(|error| ChainError::Transport(format!("curvySyncNotes: {error}")))?;
            if page.checkpoint.0 != checkpoint {
                return Err(ChainError::Decode(
                    "curvySyncNotes changed checkpoint mid-read".to_owned(),
                ));
            }
            if uint64(&page.total, "total")? != total {
                return Err(ChainError::Decode("curvySyncNotes changed total mid-read".to_owned()));
            }
            if page.notes.is_empty() {
                return Err(ChainError::Decode(format!(
                    "curvySyncNotes stalled at leaf {} of {total}",
                    from + leaves.len()
                )));
            }
            for note in &page.notes {
                let expected = (from + leaves.len()) as u64;
                let index = uint64(&note.leaf_index, "leafIndex")?;
                if index != expected || index >= total {
                    return Err(ChainError::Decode(format!(
                        "curvySyncNotes returned leaf {index} where {expected} of {total} was expected"
                    )));
                }
                leaves.push(hex_to_dec(&note.note_id.0).map_err(ChainError::Decode)?);
            }
        }
        Ok(leaves)
    }
}

#[async_trait]
impl<C: BlokliQueryClient + Send + Sync> NoteIndexSource for CachedBlokliNotes<C> {
    async fn pending_notes(&self, from_block: u64, to_block: u64) -> ChainResult<Vec<PendingNotesEvent>> {
        self.inner.pending_notes(from_block, to_block).await
    }

    async fn committed_notes(&self, from_block: u64, to_block: u64) -> ChainResult<Vec<CommittedNotesEvent>> {
        self.inner.committed_notes(from_block, to_block).await
    }

    async fn committed_nullifiers(&self, from_block: u64, to_block: u64) -> ChainResult<Vec<CommittedNullifiersEvent>> {
        self.inner.committed_nullifiers(from_block, to_block).await
    }

    async fn head_block(&self) -> ChainResult<u64> {
        self.inner.head_block().await
    }

    async fn notes_tree_snapshot(&self) -> ChainResult<Option<NotesTreeSnapshot>> {
        let started = Instant::now();
        // Held across the download, so a read that arrives meanwhile waits and then fetches only the new leaves.
        let mut cache = self.cache.lock().await;
        let Some(cached) = cache.as_mut() else {
            return self.download_whole_tree(&mut cache, started).await;
        };
        let Some(fetched) = self.extend(cached).await? else {
            // Cleared first: a cancelled download then leaves an empty cache, never a mismatched one.
            *cache = None;
            return self.download_whole_tree(&mut cache, started).await;
        };

        // Silent when nothing was fetched: `sync()` re-reads up to 20 times while the tree lags.
        if fetched > 0 {
            tracing::info!(
                mode = "delta",
                fetched,
                leaves = cached.leaves.len(),
                elapsed_ms = started.elapsed().as_millis() as u64,
                "read the Curvy notes tree"
            );
        }
        Ok(Some(cached.snapshot()))
    }
}

fn uint64(value: &Uint64, name: &str) -> ChainResult<u64> {
    value
        .0
        .parse()
        .map_err(|error| ChainError::Decode(format!("invalid {name} {:?}: {error}", value.0)))
}

fn parse_leaves(leaves: &[String]) -> ChainResult<Vec<Fr>> {
    leaves
        .iter()
        .map(|leaf| {
            try_fr_from_dec(leaf).map_err(|error| ChainError::Decode(format!("invalid note id {leaf:?}: {error}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use curvy_core::field::fr_to_biguint;

    use super::{super::relayer::http_tests::Server, *};

    /// What the fake Blokli serves, and which notes pages were asked of it.
    #[derive(Default)]
    struct FakeBlokli {
        leaves: Vec<u64>,
        wrong_root: bool,
        hold_new_leaves: bool,
        empty_new_leaf_pages: bool,
        whole_tree_reads: usize,
        new_leaf_reads_from: Vec<u64>,
    }

    fn hex32(value: impl std::fmt::LowerHex) -> String {
        format!("0x{value:064x}")
    }

    fn root_hex(leaves: &[u64]) -> String {
        let fields: Vec<Fr> = leaves.iter().map(|leaf| Fr::from(*leaf)).collect();
        let root = fr_to_biguint(&Imt::from_leaves(NOTES_TREE_DEPTH, &fields).root());
        format!("0x{:0>64}", root.to_str_radix(16))
    }

    fn root_dec(leaves: &[u64]) -> String {
        let fields: Vec<Fr> = leaves.iter().map(|leaf| Fr::from(*leaf)).collect();
        fr_to_dec(&Imt::from_leaves(NOTES_TREE_DEPTH, &fields).root())
    }

    fn checkpoint_response(state: &FakeBlokli) -> serde_json::Value {
        let checkpoint = hex32(state.leaves.len());
        let notes_root = if state.wrong_root {
            hex32(7u64)
        } else {
            root_hex(&state.leaves)
        };
        serde_json::json!({"data": {"curvySyncCheckpoint": {
            "__typename": "CurvySyncCheckpoint",
            "blockHash": checkpoint, "blockNumber": "100", "aggregatorAddress": "0x01",
            "treeVersion": 1, "treeDepth": 30, "shardHeight": 14, "shardSize": "16384",
            "noteCount": state.leaves.len().to_string(), "nullifierCount": "0", "shardCount": "0",
            "notesRoot": notes_root,
        }}})
    }

    fn notes_response(state: &FakeBlokli, from: usize, first: usize) -> serde_json::Value {
        let notes: Vec<serde_json::Value> = state
            .leaves
            .iter()
            .enumerate()
            .skip(from)
            .take(first)
            .map(|(index, leaf)| {
                serde_json::json!({
                    "leafIndex": index.to_string(), "noteId": hex32(*leaf), "batchIndex": hex32(0u64),
                    "announcement": null,
                    "commitPosition": {
                        "transactionHash": hex32(1u64), "blockHash": hex32(2u64), "block": "100",
                        "transactionIndex": "0", "logIndex": "0", "eventItemIndex": index.to_string(),
                    },
                })
            })
            .collect();
        serde_json::json!({"data": {"curvySyncNotes": {
            "__typename": "CurvySyncNotePage",
            "checkpoint": hex32(state.leaves.len()), "notes": notes,
            "nextIndex": (from + first).min(state.leaves.len()).to_string(),
            "total": state.leaves.len().to_string(),
        }}})
    }

    async fn fake_blokli(state: Arc<parking_lot::Mutex<FakeBlokli>>) -> Server {
        Server::concurrent(move |request| {
            let state = state.clone();
            async move {
                let query = request.body["query"].as_str().unwrap_or_default().to_owned();
                let variables = &request.body["variables"];
                if query.contains("curvySyncCheckpoint") {
                    return Some((200, checkpoint_response(&state.lock())));
                }
                assert!(query.contains("curvySyncNotes"), "unexpected query {query}");
                let from: usize = variables["fromIndex"].as_str().unwrap_or("0").parse().unwrap();
                let first = variables["first"].as_u64().unwrap() as usize;
                // Only blokli-client asks for commit positions; `curvy-chain-blokli` downloads the whole tree.
                let reads_new_leaves = query.contains("commitPosition");
                let hold = {
                    let mut state = state.lock();
                    if !reads_new_leaves && from == 0 {
                        state.whole_tree_reads += 1;
                    }
                    if reads_new_leaves {
                        state.new_leaf_reads_from.push(from as u64);
                    }
                    reads_new_leaves && state.hold_new_leaves
                };
                if hold {
                    std::future::pending::<()>().await;
                }
                let state = state.lock();
                let first = if reads_new_leaves && state.empty_new_leaf_pages {
                    0
                } else {
                    first
                };
                Some((200, notes_response(&state, from, first)))
            }
        })
        .await
    }

    fn cache_for(server: &Server) -> CachedBlokliNotes<blokli_client::BlokliClient> {
        let inner = Arc::new(curvy_chain_blokli::BlokliChain::new(
            server.url.as_str().trim_end_matches('/'),
        ));
        let blokli = Arc::new(blokli_client::BlokliClient::new(server.url.clone(), Default::default()));
        CachedBlokliNotes::new(inner, blokli)
    }

    async fn read(cache: &CachedBlokliNotes<blokli_client::BlokliClient>) -> NotesTreeSnapshot {
        cache.notes_tree_snapshot().await.unwrap().unwrap()
    }

    fn decimal_ids(leaves: &[u64]) -> Vec<String> {
        leaves.iter().map(|leaf| leaf.to_string()).collect()
    }

    #[tokio::test]
    async fn a_second_read_fetches_only_the_new_leaves() {
        let state = Arc::new(parking_lot::Mutex::new(FakeBlokli {
            leaves: vec![11, 12, 13],
            ..Default::default()
        }));
        let server = fake_blokli(state.clone()).await;
        let cache = cache_for(&server);

        read(&cache).await;
        state.lock().leaves.extend([14, 15]);
        let snapshot = read(&cache).await;

        assert_eq!(snapshot.leaves, decimal_ids(&[11, 12, 13, 14, 15]));
        assert_eq!(snapshot.notes_root, root_dec(&[11, 12, 13, 14, 15]));
        let state = state.lock();
        assert_eq!(state.whole_tree_reads, 1);
        assert_eq!(state.new_leaf_reads_from, vec![3]);
    }

    #[tokio::test]
    async fn an_unchanged_checkpoint_reads_no_notes_pages() {
        let state = Arc::new(parking_lot::Mutex::new(FakeBlokli {
            leaves: vec![11, 12, 13],
            ..Default::default()
        }));
        let server = fake_blokli(state.clone()).await;
        let cache = cache_for(&server);

        let first = read(&cache).await;
        let second = read(&cache).await;

        assert_eq!(second.leaves, first.leaves);
        assert_eq!(second.notes_root, first.notes_root);
        let state = state.lock();
        assert_eq!(state.whole_tree_reads, 1);
        assert!(state.new_leaf_reads_from.is_empty());
    }

    #[tokio::test]
    async fn a_rewritten_cached_leaf_downloads_the_whole_tree_once() {
        let state = Arc::new(parking_lot::Mutex::new(FakeBlokli {
            leaves: vec![11, 12, 13],
            ..Default::default()
        }));
        let server = fake_blokli(state.clone()).await;
        let cache = cache_for(&server);

        read(&cache).await;
        state.lock().leaves = vec![11, 22, 13, 14];
        let snapshot = read(&cache).await;

        assert_eq!(snapshot.leaves, decimal_ids(&[11, 22, 13, 14]));
        assert_eq!(state.lock().whole_tree_reads, 2);
    }

    #[tokio::test]
    async fn a_root_that_never_matches_fails_after_one_more_download() {
        let state = Arc::new(parking_lot::Mutex::new(FakeBlokli {
            leaves: vec![11, 12, 13],
            ..Default::default()
        }));
        let server = fake_blokli(state.clone()).await;
        let cache = cache_for(&server);

        read(&cache).await;
        state.lock().wrong_root = true;
        let result = cache.notes_tree_snapshot().await;

        assert!(matches!(result, Err(ChainError::Decode(_))), "{result:?}");
        assert_eq!(state.lock().whole_tree_reads, 2);
    }

    #[tokio::test]
    async fn a_shrunk_tree_downloads_the_whole_tree_once() {
        let state = Arc::new(parking_lot::Mutex::new(FakeBlokli {
            leaves: vec![11, 12, 13],
            ..Default::default()
        }));
        let server = fake_blokli(state.clone()).await;
        let cache = cache_for(&server);

        read(&cache).await;
        state.lock().leaves = vec![11, 12];
        let snapshot = read(&cache).await;

        assert_eq!(snapshot.leaves, decimal_ids(&[11, 12]));
        let state = state.lock();
        assert_eq!(state.whole_tree_reads, 2);
        assert!(state.new_leaf_reads_from.is_empty());
    }

    #[tokio::test]
    async fn an_empty_notes_page_fails_and_leaves_the_cache_as_it_was() {
        let state = Arc::new(parking_lot::Mutex::new(FakeBlokli {
            leaves: vec![11, 12, 13],
            ..Default::default()
        }));
        let server = fake_blokli(state.clone()).await;
        let cache = cache_for(&server);

        read(&cache).await;
        {
            let mut state = state.lock();
            state.leaves.push(14);
            state.empty_new_leaf_pages = true;
        }
        let stalled = cache.notes_tree_snapshot().await;
        assert!(matches!(stalled, Err(ChainError::Decode(_))), "{stalled:?}");
        state.lock().empty_new_leaf_pages = false;
        let snapshot = read(&cache).await;

        assert_eq!(snapshot.leaves, decimal_ids(&[11, 12, 13, 14]));
        assert_eq!(state.lock().whole_tree_reads, 1);
    }

    #[tokio::test]
    async fn a_cancelled_read_leaves_the_cache_as_it_was() {
        let state = Arc::new(parking_lot::Mutex::new(FakeBlokli {
            leaves: vec![11, 12, 13],
            ..Default::default()
        }));
        let server = fake_blokli(state.clone()).await;
        let cache = cache_for(&server);

        read(&cache).await;
        {
            let mut state = state.lock();
            state.leaves.push(14);
            state.hold_new_leaves = true;
        }
        let cancelled = tokio::time::timeout(Duration::from_millis(200), cache.notes_tree_snapshot()).await;
        assert!(cancelled.is_err(), "the held page should time the read out");
        state.lock().hold_new_leaves = false;
        let snapshot = read(&cache).await;

        assert_eq!(snapshot.leaves, decimal_ids(&[11, 12, 13, 14]));
        let state = state.lock();
        assert_eq!(state.whole_tree_reads, 1);
        assert_eq!(state.new_leaf_reads_from, vec![3, 3]);
    }
}
