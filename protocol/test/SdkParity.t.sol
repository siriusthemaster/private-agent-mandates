// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PrivateAgentMandateVault as V} from "../src/PrivateAgentMandateVault.sol";

/// @dev Cross-language parity: vectors produced by protocol/sdk/test/generate-fixtures.ts with
///      MANDATE_ID = computeMandateId(0x0AA1, 0). Agent key = 0x07..07, chain id 31337, vault 0x...1234.
contract SdkParityTest is Test {
    V internal vault;
    string internal json;
    address internal constant FIXTURE_VAULT = 0x0000000000000000000000000000000000001234;
    address internal constant OWNER = address(0x0AA1);
    bytes32 internal constant SALT_11 = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 internal constant SALT_22 = 0x2222222222222222222222222222222222222222222222222222222222222222;
    bytes32 internal constant SALT_66 = 0x6666666666666666666666666666666666666666666666666666666666666666;

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.chainId(31337);
        vault = new V(address(0xA5), 1 days);
        json = vm.readFile("sdk/test/fixtures/sdk-vectors.json");
    }

    function _b32(string memory key) internal view returns (bytes32) {
        return vm.parseJsonBytes32(json, string.concat(".", key));
    }

    function _arr(string memory key) internal view returns (bytes32[] memory) {
        return vm.parseJsonBytes32Array(json, string.concat(".", key));
    }

    function test_sdkPolicyCommitmentMatches() public view {
        V.PolicyOpening memory p = V.PolicyOpening({
            perTxCap: 1 ether,
            dailyCap: 2.5 ether,
            epochCap: 4 ether,
            allowlistRoot: _b32("allowlistRoot"),
            aspRoot: _b32("aspRoot"),
            expiry: uint64(vm.parseUint(vm.parseJsonString(json, ".expiry"))),
            salt: SALT_11
        });
        assertEq(vault.hashPolicy(p), _b32("policyCommitment"));
    }

    function test_sdkSpendAccumulatorMatches() public view {
        bytes32 id = vault.computeMandateId(OWNER, 0);
        V.SpendOpening memory s = V.SpendOpening(1, uint64(block.timestamp / 1 days), 0, 0, SALT_22);
        assertEq(vault.hashSpend(id, s), _b32("initialSpendAccumulator"));
        V.SpendOpening memory n = V.SpendOpening(1, uint64(block.timestamp / 1 days), 0.5 ether, 0.5 ether, SALT_66);
        assertEq(vault.hashSpend(id, n), _b32("nextAccumulator"));
    }

    function test_sdkMerkleProofsVerify() public view {
        bytes32[] memory ids = _arr("metaIds");
        uint256 ai = vm.parseJsonUint(json, ".allowlistIndex");
        uint256 si = vm.parseJsonUint(json, ".aspIndex");
        assertEq(ai, 1);
        assertTrue(vault.verifyMerkle(_b32("allowlistRoot"), vault.allowlistLeaf(ids[ai], vm.parseJsonAddress(json, ".recipient")), ai, _arr("allowlistProof")));
        assertTrue(vault.verifyMerkle(_b32("aspRoot"), vault.aspLeaf(ids[si]), si, _arr("aspProof")));
        // the payee is part of the leaf: the same proof does not verify for another address
        assertFalse(vault.verifyMerkle(_b32("allowlistRoot"), vault.allowlistLeaf(ids[ai], address(0x7E1F)), ai, _arr("allowlistProof")));
    }

    function test_sdkNullifierMatches() public view {
        bytes32 id = vault.computeMandateId(OWNER, 0);
        assertEq(vault.computeNullifier(id, 1, _b32("paymentNonce")), _b32("nullifier"));
    }

    /// @notice The witness signed by the TypeScript SDK executes on the vault at the fixture address.
    function test_sdkSignedWitnessExecutesOnVault() public {
        vm.etch(FIXTURE_VAULT, address(vault).code);
        // constructor state is not copied by etch: restore the reentrancy lock (slot 6) and the immutable publisher
        vm.store(FIXTURE_VAULT, bytes32(uint256(6)), bytes32(uint256(1)));
        V v = V(payable(FIXTURE_VAULT));
        vm.prank(address(0xA5));
        v.setAspRoot(_b32("aspRoot"));
        vm.deal(OWNER, 1 ether);
        vm.prank(OWNER);
        bytes32 id = v.registerMandate{value: 1 ether}(
            vm.parseJsonAddress(json, ".agent"),
            _b32("policyCommitment"),
            _b32("initialSpendAccumulator"),
            _b32("keystoreRoot")
        );
        assertEq(id, vault.computeMandateId(OWNER, 0));

        bytes32[] memory ids = _arr("metaIds");
        V.PaymentWitness memory w;
        w.policy = V.PolicyOpening({
            perTxCap: 1 ether,
            dailyCap: 2.5 ether,
            epochCap: 4 ether,
            allowlistRoot: _b32("allowlistRoot"),
            aspRoot: _b32("aspRoot"),
            expiry: uint64(vm.parseUint(vm.parseJsonString(json, ".expiry"))),
            salt: SALT_11
        });
        w.previousSpend = V.SpendOpening(1, uint64(block.timestamp / 1 days), 0, 0, SALT_22);
        w.nextSpendSalt = SALT_66;
        w.recipientMetaId = ids[1];
        w.allowlistProof = _arr("allowlistProof");
        w.allowlistIndex = vm.parseJsonUint(json, ".allowlistIndex");
        w.aspProof = _arr("aspProof");
        w.aspIndex = vm.parseJsonUint(json, ".aspIndex");
        w.recipient = payable(vm.parseJsonAddress(json, ".recipient"));
        w.amount = 0.5 ether;
        w.paymentNonce = _b32("paymentNonce");
        w.keystoreEpoch = 1;
        w.keystoreNonce = 0;
        w.keystoreRoot = _b32("keystoreRoot");
        w.agentSignature = vm.parseJsonBytes(json, ".signature");

        assertEq(v.paymentDigest(id, w, _b32("nullifier"), _b32("nextAccumulator")), _b32("digest"));
        bytes32 n = v.executeMandatePayment(id, w);
        assertEq(n, _b32("nullifier"));
        assertEq(w.recipient.balance, 0.5 ether);
        assertEq(v.getMandate(id).spendAccumulator, _b32("nextAccumulator"));
    }
}
