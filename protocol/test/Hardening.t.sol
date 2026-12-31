// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {PrivateAgentMandateVault as V} from "../src/PrivateAgentMandateVault.sol";
import {MandateFixture} from "./PrivateAgentMandateVault.t.sol";

/// @dev Hardening regressions for EIP-191 0x00 intended-validator signing, strict canonical v in {27, 28},
///      WITHDRAW_ALL exit safety under front-run, concurrent registration index guard, and ASP expiry.
contract HardeningTest is MandateFixture {
    function test_personalSignOfDigestRejected() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "ps-1");
        bytes32 nullifier = vault.computeNullifier(mandateId, w.keystoreEpoch, w.paymentNonce);
        bytes32 digest = vault.paymentDigest(mandateId, w, nullifier, _nextAcc(mandateId, w));
        // Sign with legacy EIP-191 personal_sign (0x45) instead of signedPaymentHash (0x00)
        bytes32 personal = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PK, personal);
        w.agentSignature = abi.encodePacked(r, s, v);

        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_nonCanonicalVZeroAndOneRejected() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "v01-1");
        bytes memory sig = w.agentSignature;
        uint8 origV = uint8(sig[64]);
        assertTrue(origV == 27 || origV == 28);
        sig[64] = bytes1(origV - 27);
        w.agentSignature = sig;

        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function testFuzz_everyNonCanonicalVRejected(uint8 badV) public {
        vm.assume(badV != 27 && badV != 28);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "vbad");
        bytes memory sig = w.agentSignature;
        sig[64] = bytes1(badV);
        w.agentSignature = sig;

        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_withdrawAllSurvivesFrontRunPayment() public {
        // Agent payment lands before owner's exit
        _exec(_witness(META_A, 0, recipient, 1 ether, "fr-1"));
        uint256 remaining = vault.mandateBalance(mandateId);
        assertEq(remaining, 9 ether);

        uint256 ownerBefore = owner.balance;
        vm.startPrank(owner);
        vault.revokeMandate(mandateId);
        vault.withdrawMandate(mandateId, payable(owner), vault.WITHDRAW_ALL());
        vm.stopPrank();

        assertEq(vault.mandateBalance(mandateId), 0);
        assertEq(owner.balance - ownerBefore, 9 ether);
    }

    function test_withdrawAllOnEmptyMandateRevertsZeroValue() public {
        uint256 all = vault.WITHDRAW_ALL();
        vm.startPrank(owner);
        vault.withdrawMandate(mandateId, payable(owner), all);
        vm.expectRevert(V.ZeroValue.selector);
        vault.withdrawMandate(mandateId, payable(owner), all);
        vm.stopPrank();
    }

    function test_concurrentRegistrationReorderingRevertsCleanly() public {
        // Owner already has index 0 registered; next expected index is 1.
        // Suppose owner signs two registrations for index 1 and index 2, and index 2 lands first.
        V.PolicyOpening memory p = _policy(policySalt);
        bytes32 pc = vault.hashPolicy(p);
        bytes32 id2 = vault.computeMandateId(owner, 2);
        bytes32 sc2 = vault.hashSpend(id2, _initialSpend());

        vm.prank(owner);
        vm.expectRevert(V.UnexpectedMandateIndex.selector);
        vault.registerMandate{value: 1 ether}(agent, pc, sc2, keccak256("ks-2"), 2);

        // Index 1 succeeds cleanly, then index 2 succeeds cleanly in order.
        bytes32 id1 = vault.computeMandateId(owner, 1);
        bytes32 sc1 = vault.hashSpend(id1, _initialSpend());
        vm.startPrank(owner);
        assertEq(vault.registerMandate{value: 1 ether}(agent, pc, sc1, keccak256("ks-1"), 1), id1);
        assertEq(vault.registerMandate{value: 1 ether}(agent, pc, sc2, keccak256("ks-2"), 2), id2);
        vm.stopPrank();
    }

    function test_aspExpiryBlocksPaymentAndOwnerCanWithdrawAll() public {
        _syncLocal();
        vm.warp(block.timestamp + 1 days + 1);
        assertFalse(vault.aspRootValid(vault.currentAspRoot()));

        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "exp-1");
        vm.expectRevert(V.StaleAspRoot.selector);
        vault.executeMandatePayment(mandateId, w);

        uint256 all = vault.WITHDRAW_ALL();
        uint256 before = owner.balance;
        vm.prank(owner);
        vault.withdrawMandate(mandateId, payable(owner), all);
        assertEq(vault.mandateBalance(mandateId), 0);
        assertEq(owner.balance - before, 10 ether);
    }
}
