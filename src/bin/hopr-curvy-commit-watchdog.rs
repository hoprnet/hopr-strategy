//! Standalone fallback committer for the Curvy shielded pool's pending notes.
//!
//! Under `CurvySubmission::Relayer` the deployment's shared batch prover commits every pending
//! note. This binary is the second, independent committer: it acts only on notes the primary
//! prover left pending past a grace age. See the
//! [`commit_watchdog`](hopr_strategy::pix::pools::curvy::commit_watchdog) module for the
//! behaviour and the README for the environment variables.
//!
//! Run it with a dedicated EVM key that holds gas money; it never touches the pool's funds.

use std::sync::Arc;

use blokli_client::{BlokliClient, BlokliClientConfig};
use hopr_strategy::pix::pools::curvy::commit_watchdog::{
    BlokliCommitSource, CommitWatchdog, CommitWatchdogConfig, CurvyCommitSubmitter,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let config = CommitWatchdogConfig::from_env()?;
    let blokli = Arc::new(BlokliClient::new(
        config.blokli_url.clone(),
        BlokliClientConfig::default(),
    ));
    let source = Arc::new(BlokliCommitSource::new(Arc::clone(&blokli)));
    let submitter = Arc::new(CurvyCommitSubmitter::from_env(
        Arc::clone(&blokli),
        config.blokli_url.to_string(),
        &config.signer_key_env,
    )?);
    let mut watchdog = CommitWatchdog::new(
        config,
        source.clone(),
        source.clone(),
        submitter.clone(),
        submitter.clone(),
    )?;
    watchdog.run().await;
    Ok(())
}
