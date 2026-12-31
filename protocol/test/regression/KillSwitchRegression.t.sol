// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Kill-switch and spend-cap regression tests. Local only, disposable test keys, no RPC.
// The resume and policy-update tests fail when unpauseMandate bumps the epoch or updatePolicyCommitment
// leaves the nonce unchanged; the other tests pin kill-switch ordering, cap accounting and signer edge cases.
// Author: Sirius (@siriusthemaster)

import {MandateFixture} from "../PrivateAgentMandateVault.t.sol";
import {PrivateAgentMandateVault as V} from "../../src/PrivateAgentMandateVault.sol";

/// @dev Delegation target for an EIP-7702 agent EOA: answers ERC-1271 for any digest.
contract Erc1271Agent {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

/// @dev Code an EIP-7702 delegated recipient EOA could run: it tries to re-enter both value-moving
///      entry points while being paid, records the revert selectors, and accepts the payment.
contract ReentrantReceiver {
    bytes4 public execErr;
    bytes4 public withdrawErr;

    receive() external payable {
        V vault = V(msg.sender);
        V.PaymentWitness memory w;
        try vault.executeMandatePayment(bytes32(0), w) {} catch (bytes memory e) { execErr = bytes4(e); }
        try vault.withdrawMandate(bytes32(0), payable(address(this)), 1) {} catch (bytes memory e) {
            withdrawErr = bytes4(e);
        }
    }
}

contract ForceSend {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

contract KillSwitchRegressionTest is MandateFixture {
    address internal constant GUARDIAN = address(0x6A4D);
    uint256 internal constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function _execCall(bytes32 id, V.PaymentWitness memory w) internal returns (bool ok, bytes4 sel) {
        bytes memory ret;
        (ok, ret) = address(vault).call(abi.encodeCall(V.executeMandatePayment, (id, w)));
        if (ret.length >= 4) sel = bytes4(ret);
    }

    function _pauseResume() internal {
        vm.prank(owner);
        vault.setGuardian(mandateId, GUARDIAN);
        vm.prank(GUARDIAN);
        vault.pauseMandate(mandateId);
        vm.prank(owner);
        vault.unpauseMandate(mandateId);
    }

    function _nextDay() internal {
        vm.warp(block.timestamp + 1 days);
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
    }

    // ------------------------------------------------------------------ kill switch

    /// A guardian pause followed by an owner resume must not refresh the epoch spend budget of the
    /// same agent key; if the resume bumped the epoch, a suspected agent would get a fresh epochCap.
    function test_pauseResumeDoesNotRefreshEpochCap() public {
        // spend the whole 4 ETH epoch cap over two days (daily cap 2.5, per-tx 1)
        _exec(_witness(META_A, 0, recipient, 1 ether, "d1a"));
        _exec(_witness(META_A, 0, recipient, 1 ether, "d1b"));
        _nextDay();
        _exec(_witness(META_A, 0, recipient, 1 ether, "d2a"));
        _exec(_witness(META_A, 0, recipient, 1 ether, "d2b"));
        V.PaymentWitness memory pending = _witness(META_A, 0, recipient, 1 ether, "pending");

        uint64 epochBefore = vault.getMandate(mandateId).keystoreEpoch;
        uint64 nonceBefore = vault.getMandate(mandateId).keystoreNonce;
        _pauseResume();

        (bool ok, bytes4 sel) = _execCall(mandateId, pending);
        assertFalse(ok, "pre-resume witness stays dead");
        assertEq(sel, V.StaleKeystoreEpoch.selector);

        _nextDay();
        (ok, sel) = _execCall(mandateId, _witness(META_A, 0, recipient, 1 ether, "after"));
        assertFalse(ok, "epoch cap still binds after a pause and resume");
        assertEq(sel, V.OverEpochCap.selector);
        assertEq(recipient.balance, 4 ether);
        assertEq(vault.getMandate(mandateId).keystoreEpoch, epochBefore, "resume keeps the epoch");
        assertEq(vault.getMandate(mandateId).keystoreNonce, nonceBefore + 1, "resume bumps the nonce");
    }

    /// Repeated pause and resume cycles cannot multiply the epoch bound.
    function test_repeatedCyclesBoundedByEpochCap() public {
        for (uint256 i = 0; i < 6; i++) {
            if (recipient.balance + 1 ether <= EPOCH_CAP) {
                _exec(_witness(META_A, 0, recipient, 1 ether, bytes32(i + 1)));
            } else {
                (bool ok, bytes4 sel) = _execCall(mandateId, _witness(META_A, 0, recipient, 1 ether, bytes32(i + 1)));
                assertFalse(ok, "cycle must not refresh the epoch budget");
                assertEq(sel, V.OverEpochCap.selector);
            }
            vm.prank(owner);
            vault.pauseMandate(mandateId);
            vm.prank(owner);
            vault.unpauseMandate(mandateId);
            _nextDay();
        }
        assertLe(recipient.balance, EPOCH_CAP, "total spend in one keystore epoch <= epochCap");
        // a real rotation (new agent key) is what starts a new epoch budget
        vm.prank(owner);
        vault.rotateKeystoreRoot(mandateId, keccak256("root-2"), address(0));
        _exec(_witness(META_A, 0, recipient, 1 ether, "rotated"));
        assertEq(recipient.balance, EPOCH_CAP + 1 ether);
    }

    /// A witness signed before `updatePolicyCommitment` must not execute against the new policy.
    /// The agent digest does not bind the policy commitment, so without a nonce bump anyone holding the
    /// signed witness and the new opening could re-open it under the new policy.
    function test_policyUpdateInvalidatesPendingWitness() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 1 ether, "pre-update");
        // owner rotates the policy salt (same caps) to cut off anything signed so far
        policySalt = keccak256("policy-salt-v2");
        bytes32 pc2 = vault.hashPolicy(_policy(policySalt));
        uint64 nonceBefore = vault.getMandate(mandateId).keystoreNonce;
        uint64 epochBefore = vault.getMandate(mandateId).keystoreEpoch;
        vm.prank(owner);
        vault.updatePolicyCommitment(mandateId, pc2);

        // the old signed witness re-opened with the new policy (signature untouched)
        w.policy = _policy(policySalt);
        (bool ok, bytes4 sel) = _execCall(mandateId, w);
        assertFalse(ok, "pre-update signature must not survive a policy update");
        assertEq(sel, V.StaleKeystoreEpoch.selector);
        assertEq(recipient.balance, 0);
        assertEq(vault.getMandate(mandateId).keystoreNonce, nonceBefore + 1, "policy update bumps the nonce");
        assertEq(vault.getMandate(mandateId).keystoreEpoch, epochBefore, "policy update keeps the epoch");
        // a fresh witness for the new nonce works
        _exec(_witness(META_A, 0, recipient, 1 ether, "post-update"));
        assertEq(recipient.balance, 1 ether);
    }

    /// Kill-switch ordering: a payment ordered before revoke lands, every later one fails; a revoke
    /// after a pause still revokes; nothing un-revokes.
    function test_killSwitchOrdering() public {
        V.PaymentWitness memory w1 = _witness(META_A, 0, recipient, 0.5 ether, "k1");
        _exec(w1);
        V.PaymentWitness memory w2 = _witness(META_A, 0, recipient, 0.5 ether, "k2");
        vm.prank(owner);
        vault.pauseMandate(mandateId);
        vm.prank(owner);
        vault.revokeMandate(mandateId);
        (bool ok, bytes4 sel) = _execCall(mandateId, w2);
        assertFalse(ok);
        assertEq(sel, V.MandateIsRevoked.selector);
        vm.startPrank(owner);
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.unpauseMandate(mandateId);
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.rotateKeystoreRoot(mandateId, keccak256("r"), address(0));
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.updatePolicyCommitment(mandateId, keccak256("p"));
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.setGuardian(mandateId, GUARDIAN);
        // funds stay recoverable after the kill switch
        vault.withdrawMandate(mandateId, payable(owner), vault.mandateBalance(mandateId));
        vm.stopPrank();
        assertEq(vault.mandateBalance(mandateId), 0);
    }

    // ------------------------------------------------------------------ spend-cap accounting

    /// The daily cap is a UTC calendar-day bucket. Across midnight the agent can
    /// land 2 x dailyCap within seconds; the epoch cap is the real cumulative bound.
    function test_dailyBucketAcrossMidnightBoundedByEpochCap() public {
        uint256 midnight = (block.timestamp / 1 days + 1) * 1 days;
        vm.warp(midnight - 1);
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
        _exec(_witness(META_A, 0, recipient, 1 ether, "m1"));
        _exec(_witness(META_A, 0, recipient, 1 ether, "m2"));
        _exec(_witness(META_A, 0, recipient, 0.5 ether, "m3"));
        (bool ok, bytes4 sel) = _execCall(mandateId, _witness(META_A, 0, recipient, 1, "m4"));
        assertFalse(ok);
        assertEq(sel, V.OverDailyCap.selector);
        vm.warp(midnight);
        _exec(_witness(META_A, 0, recipient, 1 ether, "m5"));
        _exec(_witness(META_A, 0, recipient, 0.5 ether, "m6"));
        assertEq(recipient.balance, 4 ether, "4 ETH in 2 seconds with a 2.5 ETH daily cap");
        (ok, sel) = _execCall(mandateId, _witness(META_A, 0, recipient, 1, "m7"));
        assertFalse(ok);
        assertEq(sel, V.OverEpochCap.selector, "epoch cap binds the cross-midnight burst");
    }

    /// Multi-mandate accounting: two mandates with the same agent key and payees keep separate balances,
    /// accumulators and nullifiers; a witness for one never moves the other's funds.
    function test_multiMandateIsolation() public {
        address owner2 = address(0x0BB2);
        vm.deal(owner2, 10 ether);
        bytes32 id2 = vault.computeMandateId(owner2, 0);
        V.SpendOpening memory s0 = _initialSpend();
        bytes32 pc = vault.hashPolicy(_policy(policySalt));
        bytes32 sc = vault.hashSpend(id2, s0);
        vm.prank(owner2);
        vault.registerMandate{value: 3 ether}(agent, pc, sc, keccak256("ks2"), 0);

        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 1 ether, "same-nonce");
        // replaying mandate 1's witness on mandate 2 (same agent key, epoch, nonce and policy)
        (bool ok, bytes4 sel) = _execCall(id2, w);
        assertFalse(ok);
        assertEq(sel, V.KeystoreRootMismatch.selector);
        // with mandate 2's root the accumulator opening also matches (same initial opening), so only
        // the mandate id inside the agent digest stops the cross-mandate replay
        w.keystoreRoot = keccak256("ks2");
        (ok, sel) = _execCall(id2, w);
        assertFalse(ok);
        assertEq(sel, V.BadAgentSignature.selector);
        w.keystoreRoot = keccak256("keystore-root-1");
        _exec(_witness(META_A, 0, recipient, 1 ether, "same-nonce"));
        assertEq(vault.mandateBalance(mandateId), 9 ether);
        assertEq(vault.mandateBalance(id2), 3 ether);
        assertEq(address(vault).balance, 12 ether);
    }

    /// Native-ETH-only accounting: a plain transfer is refused, and forced ETH (selfdestruct) never
    /// credits a mandate, so mandate balances can only be under, never over, the vault balance.
    function test_forcedEthNeverCreditsAMandate() public {
        vm.deal(address(this), 2 ether);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertFalse(ok, "vault has no receive or fallback");
        new ForceSend{value: 1 ether}(payable(address(vault)));
        assertEq(address(vault).balance, 11 ether);
        assertEq(vault.mandateBalance(mandateId), 10 ether);
        // the owner can only withdraw what was credited to the mandate
        vm.prank(owner);
        vm.expectRevert(V.InsufficientMandateBalance.selector);
        vault.withdrawMandate(mandateId, payable(owner), 11 ether);
    }

    // ------------------------------------------------------------------ signer edge cases

    function _resign(V.PaymentWitness memory w, bytes memory sig) internal pure returns (V.PaymentWitness memory) {
        w.agentSignature = sig;
        return w;
    }

    function _parts(bytes memory sig) internal pure returns (bytes32 r, bytes32 s, uint8 v) {
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
    }

    /// ECDSA edge cases: only canonical v in {27, 28} is accepted; v in {0, 1}, v outside {27, 28},
    /// high s, a 64-byte EIP-2098 signature and r = s = 0 are all rejected.
    function test_signatureEncodings() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "sig");
        (bytes32 r, bytes32 s, uint8 v) = _parts(w.agentSignature);

        bytes4 bad = V.BadAgentSignature.selector;
        bool ok;
        bytes4 sel;
        (ok, sel) = _execCall(mandateId, _resign(w, abi.encodePacked(r, bytes32(N - uint256(s)), v == 27 ? uint8(28) : uint8(27))));
        assertFalse(ok, "high-s twin rejected");
        assertEq(sel, bad);
        (ok, sel) = _execCall(mandateId, _resign(w, abi.encodePacked(r, s, uint8(v + 2))));
        assertFalse(ok, "v = 29/30 rejected");
        assertEq(sel, bad);
        (ok, sel) = _execCall(mandateId, _resign(w, abi.encodePacked(r, s)));
        assertFalse(ok, "64-byte compact signature rejected");
        assertEq(sel, bad);
        (ok, sel) = _execCall(mandateId, _resign(w, abi.encodePacked(bytes32(0), bytes32(0), v)));
        assertFalse(ok, "zero signature rejected");
        assertEq(sel, bad);
        (ok, sel) = _execCall(mandateId, _resign(w, abi.encodePacked(r, s, v, uint8(0))));
        assertFalse(ok, "66-byte signature rejected");

        // v - 27 encoding is rejected (strict canonical v in {27, 28})
        bytes memory low = abi.encodePacked(r, s, uint8(v - 27));
        (ok, sel) = _execCall(mandateId, _resign(w, low));
        assertFalse(ok, "v = 0/1 rejected");
        assertEq(sel, bad);
        // canonical v in {27, 28} succeeds once and cannot replay
        _exec(_resign(w, abi.encodePacked(r, s, v)));
        assertEq(recipient.balance, 0.5 ether);
        (ok, sel) = _execCall(mandateId, _resign(w, abi.encodePacked(r, s, v)));
        assertFalse(ok);
        assertEq(sel, V.SpendAccumulatorMismatch.selector);
        assertTrue(vault.nullifierUsed(vault.computeNullifier(mandateId, 1, w.paymentNonce)));
    }

    /// EIP-7702: an agent EOA that has delegated its code still authorizes payments with its ECDSA key.
    function test_eip7702DelegatedAgentStillSigns() public {
        Erc1271Agent impl = new Erc1271Agent();
        vm.etch(agent, abi.encodePacked(hex"ef0100", address(impl)));
        assertEq(agent.code.length, 23, "delegation designator installed");
        _exec(_witness(META_A, 0, recipient, 0.5 ether, "7702"));
        assertEq(recipient.balance, 0.5 ether);
    }

    /// EIP-7702 recipient: an allowlisted payee EOA delegated to code that re-enters the vault while
    /// being paid hits the shared reentrancy lock on both value-moving entry points.
    function test_eip7702RecipientReentryBlocked() public {
        ReentrantReceiver impl = new ReentrantReceiver();
        vm.etch(recipient, abi.encodePacked(hex"ef0100", address(impl)));
        _exec(_witness(META_A, 0, recipient, 0.5 ether, "reenter"));
        assertEq(recipient.balance, 0.5 ether);
        assertEq(ReentrantReceiver(payable(recipient)).execErr(), V.Reentrant.selector);
        assertEq(ReentrantReceiver(payable(recipient)).withdrawErr(), V.Reentrant.selector);
        assertEq(vault.mandateBalance(mandateId), 9.5 ether);
    }

    /// Fuzz: any signature with s above n/2 is rejected whatever r and v are.
    function testFuzz_highSAlwaysRejected(bytes32 r, uint256 s, uint8 v) public {
        s = bound(s, HALF_N + 1, type(uint256).max);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "fz");
        (bool ok, bytes4 sel) = _execCall(mandateId, _resign(w, abi.encodePacked(r, bytes32(s), v)));
        assertFalse(ok);
        assertEq(sel, V.BadAgentSignature.selector);
    }

    /// Fuzz: any number of owner pause and resume cycles within one keystore epoch keeps total spend
    /// at or below epochCap.
    function testFuzz_pauseCyclesNeverExceedEpochCap(uint8 cycles, uint256 seed) public {
        cycles = uint8(bound(cycles, 1, 8));
        for (uint256 i = 0; i < cycles; i++) {
            uint256 amount = bound(uint256(keccak256(abi.encode(seed, i))), 1, PER_TX);
            V.PaymentWitness memory w = _witness(META_A, 0, recipient, amount, keccak256(abi.encode(seed, i)));
            (bool ok,) = _execCall(mandateId, w);
            if (ok) {
                // re-sync the local mirror (the call above already executed)
                uint64 today = uint64(block.timestamp / 1 days);
                V.Mandate memory m = vault.getMandate(mandateId);
                uint256 st = local.day == today ? local.spentToday : 0;
                uint256 se = local.epoch == m.keystoreEpoch ? local.spentEpoch : 0;
                local = Local(m.keystoreEpoch, today, st + amount, se + amount, w.nextSpendSalt);
            }
            vm.prank(owner);
            vault.pauseMandate(mandateId);
            vm.prank(owner);
            vault.unpauseMandate(mandateId);
            _nextDay();
        }
        assertLe(recipient.balance, EPOCH_CAP);
    }
}
