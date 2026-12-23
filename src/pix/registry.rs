//! The deposit pool registry of the HOPR network (RFC-0012, Appendix 6): the deployment a pool id
//! names on each public network.
//!
//! Nothing in the protocol checks that both ends of a Session mean the same pool by an id, so each
//! party checks its own pool against this list when the pool first reaches its deployment.

use hopr_api::node::PixPoolId;

use crate::errors::StrategyError;

/// The deployment the registry pins for one pool on one public HOPR network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolDeployment {
    pub pool: PixPoolId,
    /// The network's name, as Blokli's chain info reports it.
    pub network: &'static str,
    pub chain_id: u64,
    /// Address of the pool's contract; for a Curvy pool, the aggregator.
    pub contract: &'static str,
}

/// Every pinned deployment. A network that is not listed, such as a local or test one, is not pinned.
pub const DEPLOYMENTS: &[PoolDeployment] = &[PoolDeployment {
    pool: PixPoolId::ORIGINAL,
    network: "piz-palu-prod",
    chain_id: 100,
    contract: "0x3f2b578c6844b8d65b67dba4107db61d51b9020c",
}];

/// Checks that `pool` on `network` is the deployment the registry lists for it.
///
/// A network the registry does not list passes. On a listed network the id must be assigned there,
/// with this chain id and contract address.
///
/// ```
/// use hopr_api::node::PixPoolId;
/// use hopr_strategy::pix::registry::verify_deployment;
///
/// let aggregator = "0x3F2B578C6844B8D65B67DBA4107DB61D51B9020C";
/// assert!(verify_deployment(PixPoolId::ORIGINAL, "piz-palu-prod", 100, aggregator).is_ok());
/// // Another contract under the same id, or an id the network has not assigned.
/// assert!(verify_deployment(PixPoolId::ORIGINAL, "piz-palu-prod", 100, "0x01").is_err());
/// assert!(verify_deployment(PixPoolId::new(7), "piz-palu-prod", 100, aggregator).is_err());
/// // A local network is not pinned.
/// assert!(verify_deployment(PixPoolId::new(7), "anvil-localhost", 31337, "0x01").is_ok());
/// ```
pub fn verify_deployment(pool: PixPoolId, network: &str, chain_id: u64, contract: &str) -> Result<(), StrategyError> {
    verify_against(DEPLOYMENTS, pool, network, chain_id, contract)
}

fn verify_against(
    deployments: &[PoolDeployment],
    pool: PixPoolId,
    network: &str,
    chain_id: u64,
    contract: &str,
) -> Result<(), StrategyError> {
    let mut on_network = deployments.iter().filter(|entry| entry.network == network).peekable();
    if on_network.peek().is_none() {
        return Ok(());
    }
    let Some(pinned) = on_network.find(|entry| entry.pool == pool) else {
        return Err(StrategyError::InvalidConfiguration(format!(
            "PIX pool id {pool} is not assigned on network `{network}`: use an id from the pool registry"
        )));
    };
    if pinned.chain_id != chain_id || !same_address(pinned.contract, contract) {
        return Err(StrategyError::InvalidConfiguration(format!(
            "PIX pool id {pool} on network `{network}` is registered as contract {} on chain {}, but this pool runs \
             on contract {contract} on chain {chain_id}: it must not use this id",
            pinned.contract, pinned.chain_id
        )));
    }
    Ok(())
}

/// Compares two hex addresses, ignoring case and an optional `0x`.
fn same_address(a: &str, b: &str) -> bool {
    fn digits(address: &str) -> &str {
        address
            .strip_prefix("0x")
            .or_else(|| address.strip_prefix("0X"))
            .unwrap_or(address)
    }
    digits(a).eq_ignore_ascii_case(digits(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTED: &[PoolDeployment] = &[
        PoolDeployment {
            pool: PixPoolId::ORIGINAL,
            network: "main",
            chain_id: 100,
            contract: "0xAAaa000000000000000000000000000000000001",
        },
        PoolDeployment {
            pool: PixPoolId::new(7),
            network: "main",
            chain_id: 100,
            contract: "0xaaaa000000000000000000000000000000000007",
        },
    ];

    #[test]
    fn a_listed_deployment_passes_whatever_the_case_of_its_address() {
        assert!(
            verify_against(
                LISTED,
                PixPoolId::ORIGINAL,
                "main",
                100,
                "aaaa000000000000000000000000000000000001"
            )
            .is_ok()
        );
        assert!(
            verify_against(
                LISTED,
                PixPoolId::new(7),
                "main",
                100,
                "0xAAAA000000000000000000000000000000000007"
            )
            .is_ok()
        );
    }

    #[test]
    fn a_pool_id_must_not_name_another_pools_contract_or_another_chain() {
        let of_pool_7 = "0xaaaa000000000000000000000000000000000007";
        let of_pool_0 = "0xaaaa000000000000000000000000000000000001";

        let error = verify_against(LISTED, PixPoolId::ORIGINAL, "main", 100, of_pool_7)
            .expect_err("pool 0 must not run on the contract of pool 7");
        assert!(error.to_string().contains("must not use this id"), "{error}");

        verify_against(LISTED, PixPoolId::ORIGINAL, "main", 10200, of_pool_0)
            .expect_err("the same address on another chain is another deployment");
    }

    #[test]
    fn an_id_that_a_listed_network_has_not_assigned_is_refused() {
        let error = verify_against(
            LISTED,
            PixPoolId::new(9),
            "main",
            100,
            "0xaaaa000000000000000000000000000000000009",
        )
        .expect_err("pool 9 is not in the registry");
        assert!(error.to_string().contains("not assigned"), "{error}");
    }

    #[test]
    fn a_network_that_is_not_listed_is_not_pinned() {
        assert!(verify_against(LISTED, PixPoolId::new(9), "local", 31337, "0x01").is_ok());
        assert!(verify_against(&[], PixPoolId::ORIGINAL, "main", 100, "0x01").is_ok());
    }

    #[test]
    fn the_original_pool_is_pinned_on_piz_palu() {
        let pinned = DEPLOYMENTS
            .iter()
            .find(|entry| entry.network == "piz-palu-prod" && entry.pool == PixPoolId::ORIGINAL)
            .expect("RFC-0012 lists pool 0 on Piz Palu");
        assert_eq!(pinned.chain_id, 100);
        assert_eq!(pinned.contract, "0x3f2b578c6844b8d65b67dba4107db61d51b9020c");
    }
}
