// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PrivateAgentMandateVault as V} from "../../src/PrivateAgentMandateVault.sol";
import {MandateFixture} from "../PrivateAgentMandateVault.t.sol";

/// @dev Drives the vault with valid payments, adversarial payments, kill-switch calls, time warps,
///      ASP root updates, funding and withdrawals, while keeping ghost accounting.
contract MandateHandler is MandateFixture {
    uint256 public ghostDeposited;
    uint256 public ghostPaidOut;
    uint256 public ghostWithdrawn;
    uint256 public ghostSuccesses;
    uint256 public ghostRevokedAttempts;
    uint256 public ghostRevokedSuccesses;
    uint256 public ghostReplayAttempts;
    uint256 public ghostReplaySuccesses;
    uint256 public ghostCapViolations;
    mapping(bytes32 => bool) public ghostSeenNullifier;
    mapping(uint64 => mapping(uint64 => uint256)) public ghostSpentByEpochDay;
    mapping(uint64 => uint256) public ghostSpentByEpoch;
    bytes32[] public usedNonces;
    uint256 public nonceCounter;
    bool public isRevoked;
    bytes4 public lastError;
    mapping(bytes4 => uint256) public errorCounts;

    constructor() {
        setUp();
        ghostDeposited = 10 ether;
    }

    function _tryPay(V.PaymentWitness memory w, bool adversarialRevoked) internal returns (bool ok, bytes32 n) {
        bool wasRevoked = vault.getMandate(mandateId).revoked;
        try vault.executeMandatePayment(mandateId, w) returns (bytes32 nn) {
            ok = true;
            n = nn;
        } catch (bytes memory err) {
            ok = false;
            if (err.length >= 4) { lastError = bytes4(err); errorCounts[bytes4(err)]++; }
        }
        if (wasRevoked) {
            ghostRevokedAttempts++;
            if (ok) ghostRevokedSuccesses++;
        }
        adversarialRevoked;
    }

    function payValid(uint256 amount, uint8 which) external {
        amount = bound(amount, 1, PER_TX + 0.2 ether);
        nonceCounter++;
        bytes32 nonce = bytes32(nonceCounter);
        V.PaymentWitness memory w = which % 2 == 0
            ? _witness(META_A, 0, recipient, amount, nonce)
            : _witness(META_B, 1, recipient2, amount, nonce);
        (bool ok, bytes32 n) = _tryPay(w, false);
        if (ok) _recordSuccess(w, n);
    }

    function payOverCap(uint256 amount) external {
        amount = bound(amount, PER_TX + 1, 50 ether);
        nonceCounter++;
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, amount, bytes32(nonceCounter));
        (bool ok, bytes32 n) = _tryPay(w, false);
        if (ok) _recordSuccess(w, n);
    }

    function payUnapproved() external {
        nonceCounter++;
        V.PaymentWitness memory w = _witness(META_EVIL, 2, recipient, 0.1 ether, bytes32(nonceCounter));
        (bool ok, bytes32 n) = _tryPay(w, false);
        if (ok) _recordSuccess(w, n);
    }

    function replay(uint256 seed) external {
        if (usedNonces.length == 0) return;
        bytes32 nonce = usedNonces[seed % usedNonces.length];
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.1 ether, nonce);
        ghostReplayAttempts++;
        (bool ok, bytes32 n) = _tryPay(w, false);
        // a replay across a keystore rotation is a new epoch-scoped nullifier and a new authorized payment
        if (ok) _recordSuccess(w, n);
    }

    function _recordSuccess(V.PaymentWitness memory w, bytes32 n) internal {
        _syncLocal();
        uint64 today = uint64(block.timestamp / 1 days);
        V.Mandate memory m = vault.getMandate(mandateId);
        uint256 st = local.day == today ? local.spentToday : 0;
        uint256 se = local.epoch == m.keystoreEpoch ? local.spentEpoch : 0;
        local = Local(m.keystoreEpoch, today, st + w.amount, se + w.amount, w.nextSpendSalt);
        if (ghostSeenNullifier[n]) ghostReplaySuccesses++;
        ghostSeenNullifier[n] = true;
        usedNonces.push(w.paymentNonce);
        ghostPaidOut += w.amount;
        ghostSuccesses++;
        ghostSpentByEpochDay[m.keystoreEpoch][today] += w.amount;
        ghostSpentByEpoch[m.keystoreEpoch] += w.amount;
        if (ghostSpentByEpochDay[m.keystoreEpoch][today] > DAILY || ghostSpentByEpoch[m.keystoreEpoch] > EPOCH_CAP) {
            ghostCapViolations++;
        }
    }

    function revoke() external {
        if (ghostSuccesses == 0) return;
        if (vault.getMandate(mandateId).revoked) return;
        vm.prank(owner);
        vault.revokeMandate(mandateId);
    }

    function rotate(bytes32 newRoot) external {
        if (vault.getMandate(mandateId).revoked || newRoot == bytes32(0)) return;
        vm.prank(owner);
        vault.rotateKeystoreRoot(mandateId, newRoot, address(0));
    }

    function warp(uint256 dt) external {
        dt = bound(dt, 1 hours, 12 hours);
        vm.warp(block.timestamp + dt);
    }

    function refreshAsp() external {
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
    }

    function fund(uint256 amount) external {
        amount = bound(amount, 1, 5 ether);
        vm.deal(address(this), address(this).balance + amount);
        vault.fundMandate{value: amount}(mandateId);
        ghostDeposited += amount;
    }

    function withdraw(uint256 amount) external {
        uint256 bal = vault.mandateBalance(mandateId);
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        vm.prank(owner);
        vault.withdrawMandate(mandateId, payable(owner), amount);
        ghostWithdrawn += amount;
    }

    receive() external payable {}
}

contract MandateInvariantTest is StdInvariant, Test {
    MandateHandler internal h;
    V internal vault;

    function setUp() public {
        h = new MandateHandler();
        vault = h.vault();
        targetContract(address(h));
        bytes4[] memory selectors = new bytes4[](10);
        selectors[0] = MandateHandler.payValid.selector;
        selectors[1] = MandateHandler.payOverCap.selector;
        selectors[2] = MandateHandler.payUnapproved.selector;
        selectors[3] = MandateHandler.replay.selector;
        selectors[4] = MandateHandler.revoke.selector;
        selectors[5] = MandateHandler.rotate.selector;
        selectors[6] = MandateHandler.warp.selector;
        selectors[7] = MandateHandler.refreshAsp.selector;
        selectors[8] = MandateHandler.fund.selector;
        selectors[9] = MandateHandler.withdraw.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: selectors}));
    }

    /// vault balance conservation: balance == deposits - payments - withdrawals == sum of mandate balances
    function invariant_balanceConservation() public view {
        assertEq(address(vault).balance, h.ghostDeposited() - h.ghostPaidOut() - h.ghostWithdrawn());
        assertEq(address(vault).balance, vault.mandateBalance(h.mandateId()));
    }

    /// cumulative epoch spend never exceeds the epoch cap, and daily spend never exceeds the daily cap
    function invariant_capsNeverExceeded() public view {
        assertEq(h.ghostCapViolations(), 0);
    }

    /// a revoked mandate never executes
    function invariant_revokedNeverExecutes() public view {
        assertEq(h.ghostRevokedSuccesses(), 0);
    }

    /// a nullifier is never reused
    function invariant_nullifierNeverReused() public view {
        assertEq(h.ghostReplaySuccesses(), 0);
    }

}

/// @dev Non-vacuity check: a scripted sequence lands payments, hits the revoked path and the replay path.
contract HandlerCoverageTest is Test {
    function test_handlerCoversSuccessRevokeAndReplayPaths() public {
        MandateHandler h = new MandateHandler();
        h.payValid(0.5 ether, 0);
        h.payValid(0.5 ether, 1);
        assertEq(h.ghostSuccesses(), 2);
        h.replay(0);
        assertEq(h.ghostReplayAttempts(), 1);
        assertEq(h.ghostReplaySuccesses(), 0);
        h.revoke();
        h.payValid(0.1 ether, 0);
        assertGt(h.ghostRevokedAttempts(), 0);
        assertEq(h.ghostRevokedSuccesses(), 0);
        assertEq(h.ghostSuccesses(), 2);
    }
}
