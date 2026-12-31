// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {PrivateAgentMandateVault} from "../src/PrivateAgentMandateVault.sol";

/// @notice Dry-run and broadcast deployment script for PrivateAgentMandateVault.
///         Requires EXPECTED_CHAIN_ID and ASP_PUBLISHER in the environment, and refuses
///         Ethereum mainnet (chain id 1) unless ALLOW_MAINNET=true is set explicitly.
///
/// Dry run (no broadcast):
///   EXPECTED_CHAIN_ID=11155111 ASP_PUBLISHER=0x... ASP_ROOT_MAX_AGE=86400 \
///     forge script script/DeployMandateVault.s.sol:DeployMandateVault --rpc-url $SEPOLIA_RPC
///
/// Live Sepolia broadcast (using a Foundry keystore):
///   EXPECTED_CHAIN_ID=11155111 ASP_PUBLISHER=0x... ASP_ROOT_MAX_AGE=86400 \
///     forge script script/DeployMandateVault.s.sol:DeployMandateVault --rpc-url $SEPOLIA_RPC \
///     --account ccip-sepolia-test --broadcast
contract DeployMandateVault is Script {
    error ChainIdMismatch(uint256 expected, uint256 actual);
    error MainnetBlocked();
    error InvalidAspPublisher();
    error InvalidAspRootMaxAge();

    function run() external returns (PrivateAgentMandateVault vault) {
        uint256 expectedChainId = vm.envUint("EXPECTED_CHAIN_ID");
        if (block.chainid != expectedChainId) {
            revert ChainIdMismatch(expectedChainId, block.chainid);
        }
        if (block.chainid == 1 && !vm.envOr("ALLOW_MAINNET", false)) {
            revert MainnetBlocked();
        }

        address aspPublisher = vm.envAddress("ASP_PUBLISHER");
        if (aspPublisher == address(0)) revert InvalidAspPublisher();

        uint256 aspRootMaxAge = vm.envOr("ASP_ROOT_MAX_AGE", uint256(86400));
        if (aspRootMaxAge == 0) revert InvalidAspRootMaxAge();

        vm.startBroadcast();
        vault = new PrivateAgentMandateVault(aspPublisher, aspRootMaxAge);
        vm.stopBroadcast();

        console2.log("chainId", block.chainid);
        console2.log("vault", address(vault));
        console2.logBytes32(address(vault).codehash);
        console2.log("aspPublisher", aspPublisher);
        console2.log("aspRootMaxAge", aspRootMaxAge);
    }
}
