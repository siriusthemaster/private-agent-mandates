// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PrivateAgentMandateVault as V} from "../src/PrivateAgentMandateVault.sol";
import {TreeLib, MandateFixture} from "./PrivateAgentMandateVault.t.sol";

/// @dev Commit-SHA-seeded fuzz tests (run through scripts/fuzz-commit-seeded.sh).
contract MandateVaultFuzzTest is MandateFixture {
    function testFuzz_paymentWithinCapsSucceeds(uint256 amount, bytes32 nonce, bool useB) public {
        amount = bound(amount, 1, PER_TX);
        V.PaymentWitness memory w =
            useB ? _witness(META_B, 1, recipient2, amount, nonce) : _witness(META_A, 0, recipient, amount, nonce);
        address to = useB ? recipient2 : recipient;
        uint256 before = to.balance;
        _exec(w);
        assertEq(to.balance - before, amount);
        assertEq(vault.mandateBalance(mandateId), 10 ether - amount);
        assertEq(address(vault).balance, 10 ether - amount);
    }

    function testFuzz_overPerTxCapAlwaysReverts(uint256 amount) public {
        amount = bound(amount, PER_TX + 1, type(uint128).max);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, amount, "x");
        vm.expectRevert(V.OverPerTxCap.selector);
        vault.executeMandatePayment(mandateId, w);
        assertEq(vault.mandateBalance(mandateId), 10 ether);
    }

    function testFuzz_dailyCapNeverExceeded(uint96[6] memory amounts) public {
        uint256 spent;
        for (uint256 i = 0; i < amounts.length; i++) {
            uint256 a = bound(amounts[i], 1, PER_TX);
            V.PaymentWitness memory w = _witness(META_A, 0, recipient, a, bytes32(i + 1));
            if (spent + a > DAILY) {
                vm.expectRevert(V.OverDailyCap.selector);
                vault.executeMandatePayment(mandateId, w);
            } else {
                _exec(w);
                spent += a;
            }
        }
        assertEq(recipient.balance, spent);
        assertLe(spent, DAILY);
    }

    function testFuzz_unapprovedRecipientAlwaysReverts(bytes32 metaId, uint256 index) public {
        vm.assume(metaId != META_A && metaId != META_B);
        index = bound(index, 0, (1 << 16) - 1);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.1 ether, "x");
        w.recipientMetaId = metaId;
        w.allowlistIndex = index;
        w.aspIndex = index;
        w.agentSignature = _sign(AGENT_PK, mandateId, w);
        vm.expectRevert();
        vault.executeMandatePayment(mandateId, w);
        assertEq(vault.mandateBalance(mandateId), 10 ether);
    }

    /// @dev For an allowlisted meta id, any payee not paired with it in the allowlist reverts.
    function testFuzz_unlistedPayeeAlwaysReverts(address to, bool useB) public {
        vm.assume(to != address(0) && to != recipient && (useB ? to != recipient2 : true));
        V.PaymentWitness memory w = useB
            ? _witness(META_B, 1, payable(to), 0.1 ether, "x")
            : _witness(META_A, 0, payable(to), 0.1 ether, "x");
        vm.expectRevert(V.RecipientNotAllowed.selector);
        vault.executeMandatePayment(mandateId, w);
        assertEq(vault.mandateBalance(mandateId), 10 ether);
    }

    /// @dev A paused mandate never executes, whatever the amount or nonce.
    function testFuzz_pausedMandateNeverExecutes(uint256 amount, bytes32 nonce, address guardian) public {
        vm.assume(guardian != address(0) && guardian != owner);
        amount = bound(amount, 1, PER_TX);
        vm.prank(owner);
        vault.setGuardian(mandateId, guardian);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, amount, nonce);
        vm.prank(guardian);
        vault.pauseMandate(mandateId);
        vm.expectRevert(V.MandatePaused.selector);
        vault.executeMandatePayment(mandateId, w);
        assertEq(recipient.balance, 0);
    }

    function testFuzz_revokedMandateNeverExecutes(uint256 amount, bytes32 nonce, uint8 rotations) public {
        amount = bound(amount, 1, PER_TX);
        V.PaymentWitness memory before = _witness(META_A, 0, recipient, amount, nonce);
        vm.startPrank(owner);
        for (uint256 i = 0; i < rotations % 4; i++) {
            vault.rotateKeystoreRoot(mandateId, keccak256(abi.encode("rot", i)), address(0));
        }
        vault.revokeMandate(mandateId);
        vm.stopPrank();
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.executeMandatePayment(mandateId, before);
        V.PaymentWitness memory afterW = _witness(META_A, 0, recipient, amount, nonce);
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.executeMandatePayment(mandateId, afterW);
        assertEq(recipient.balance, 0);
    }

    function testFuzz_staleEpochWitnessNeverExecutes(uint8 rotations) public {
        rotations = uint8(bound(rotations, 1, 8));
        V.PaymentWitness memory old = _witness(META_A, 0, recipient, 0.1 ether, "x");
        vm.startPrank(owner);
        for (uint256 i = 0; i < rotations; i++) {
            vault.rotateKeystoreRoot(mandateId, keccak256(abi.encode("rot", i)), address(0));
        }
        vm.stopPrank();
        vm.expectRevert(V.StaleKeystoreEpoch.selector);
        vault.executeMandatePayment(mandateId, old);
    }

    function testFuzz_replayNeverSucceeds(uint256 amount, bytes32 nonce) public {
        amount = bound(amount, 1, PER_TX);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, amount, nonce);
        bytes32 n = _exec(w);
        V.PaymentWitness memory again = _witness(META_A, 0, recipient, amount, nonce);
        vm.expectRevert(V.NullifierUsed.selector);
        vault.executeMandatePayment(mandateId, again);
        vm.expectRevert(V.SpendAccumulatorMismatch.selector);
        vault.executeMandatePayment(mandateId, w);
        assertTrue(vault.nullifierUsed(n));
        assertEq(recipient.balance, amount);
    }

    function testFuzz_staleAspRootByAgeNeverExecutes(uint256 age) public {
        age = bound(age, 1 days + 1, 365 days);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.1 ether, "x");
        vm.warp(block.timestamp + age);
        vm.expectRevert();
        vault.executeMandatePayment(mandateId, w);
        assertEq(recipient.balance, 0);
    }

    function testFuzz_wrongSignerNeverExecutes(uint256 pk) public {
        pk = bound(pk, 1, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140);
        vm.assume(vm.addr(pk) != agent);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.1 ether, "x");
        w.agentSignature = _sign(pk, mandateId, w);
        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function testFuzz_merkleProofRoundTrip(bytes32[5] memory leaves, uint8 index) public {
        bytes32[] memory ls = new bytes32[](5);
        for (uint256 i = 0; i < 5; i++) ls[i] = leaves[i];
        uint256 idx = index % 5;
        assertTrue(vault.verifyMerkle(root(ls), ls[idx], idx, proof(ls, idx)));
        if (idx + 1 < 5 && ls[idx] != ls[idx + 1]) {
            assertFalse(vault.verifyMerkle(root(ls), ls[idx + 1], idx, proof(ls, idx)));
        }
    }

    function testFuzz_policyCommitmentBindsEveryField(uint256 a, uint256 b, bytes32 salt) public {
        V.PolicyOpening memory p = _policy(salt);
        bytes32 h = vault.hashPolicy(p);
        p.perTxCap = a;
        p.dailyCap = b;
        if (a != PER_TX || b != DAILY) assertTrue(vault.hashPolicy(p) != h);
    }
}
