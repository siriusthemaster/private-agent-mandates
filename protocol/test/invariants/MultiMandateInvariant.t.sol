// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Stateful invariants over two mandates that share the agent key and payees, driven through
// payments, guardian pause, owner resume, policy updates, rotations, time warps and ASP republishes.
// Author: Sirius (@siriusthemaster)

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PrivateAgentMandateVault as V} from "../../src/PrivateAgentMandateVault.sol";
import {MandateFixture} from "../PrivateAgentMandateVault.t.sol";

contract MultiMandateHandler is MandateFixture {
    address internal constant GUARDIAN = address(0x6A4D);
    address internal constant OWNER2 = address(0x0BB2);

    bytes32[2] public ids;
    address[2] public owners;
    Local[2] internal locals;
    bytes32[2] internal salts;
    uint256[2] public deposited;
    uint256[2] public paid;
    uint256[2] public rotations;
    uint256 public pausedSuccesses;
    uint256 public capViolations;
    uint256 public successes;
    uint256 public pauseResumeCycles;
    uint256 internal nonceCounter;
    mapping(uint256 => mapping(uint256 => uint256)) internal spentSinceRotation; // which => rotation => wei
    mapping(uint256 => mapping(uint64 => uint256)) internal spentByDay; // which => day => wei

    constructor() {
        setUp();
        vm.deal(OWNER2, 10 ether);
        ids[0] = mandateId;
        owners[0] = owner;
        owners[1] = OWNER2;
        salts[0] = policySalt;
        salts[1] = policySalt;
        _syncLocal();
        locals[0] = local;
        bytes32 id2 = vault.computeMandateId(OWNER2, 0);
        V.SpendOpening memory s0 = _initialSpend();
        bytes32 pc = vault.hashPolicy(_policy(policySalt));
        bytes32 sc = vault.hashSpend(id2, s0);
        vm.prank(OWNER2);
        vault.registerMandate{value: 5 ether}(agent, pc, sc, keccak256("ks2"), 0);
        ids[1] = id2;
        locals[1] = Local(s0.epoch, s0.day, 0, 0, s0.salt);
        deposited[0] = 10 ether;
        deposited[1] = 5 ether;
        for (uint256 i = 0; i < 2; i++) {
            vm.prank(owners[i]);
            vault.setGuardian(ids[i], GUARDIAN);
        }
    }

    function _use(uint256 i) internal {
        mandateId = ids[i];
        local = locals[i];
        policySalt = salts[i];
    }

    function _save(uint256 i) internal {
        locals[i] = local;
        salts[i] = policySalt;
    }

    function pay(uint8 which, uint256 amount, bool metaB) external {
        uint256 i = which % 2;
        amount = bound(amount, 1, PER_TX + 0.5 ether);
        _use(i);
        nonceCounter++;
        V.PaymentWitness memory w = metaB
            ? _witness(META_B, 1, recipient2, amount, bytes32(nonceCounter))
            : _witness(META_A, 0, recipient, amount, bytes32(nonceCounter));
        bool wasPaused = vault.getMandate(ids[i]).paused;
        try vault.executeMandatePayment(ids[i], w) {
            if (wasPaused) pausedSuccesses++;
            uint64 today = uint64(block.timestamp / 1 days);
            V.Mandate memory m = vault.getMandate(ids[i]);
            uint256 st = local.day == today ? local.spentToday : 0;
            uint256 se = local.epoch == m.keystoreEpoch ? local.spentEpoch : 0;
            local = Local(m.keystoreEpoch, today, st + amount, se + amount, w.nextSpendSalt);
            paid[i] += amount;
            successes++;
            spentSinceRotation[i][rotations[i]] += amount;
            spentByDay[i][today] += amount;
            if (spentSinceRotation[i][rotations[i]] > EPOCH_CAP || spentByDay[i][today] > DAILY) capViolations++;
        } catch {}
        _save(i);
    }

    function guardianPause(uint8 which) external {
        uint256 i = which % 2;
        if (vault.getMandate(ids[i]).revoked) return;
        vm.prank(GUARDIAN);
        vault.pauseMandate(ids[i]);
    }

    function ownerResume(uint8 which) external {
        uint256 i = which % 2;
        V.Mandate memory m = vault.getMandate(ids[i]);
        if (!m.paused || m.revoked) return;
        vm.prank(owners[i]);
        vault.unpauseMandate(ids[i]);
        pauseResumeCycles++;
    }

    function updatePolicy(uint8 which, bytes32 salt) external {
        uint256 i = which % 2;
        if (salt == bytes32(0)) return;
        _use(i);
        policySalt = salt;
        bytes32 pc = vault.hashPolicy(_policy(salt));
        vm.prank(owners[i]);
        vault.updatePolicyCommitment(ids[i], pc);
        _save(i);
    }

    function rotate(uint8 which, bytes32 newRoot) external {
        uint256 i = which % 2;
        if (newRoot == bytes32(0)) return;
        vm.prank(owners[i]);
        vault.rotateKeystoreRoot(ids[i], newRoot, address(0));
        rotations[i]++;
    }

    function warp(uint256 dt) external {
        dt = bound(dt, 1 hours, 20 hours);
        vm.warp(block.timestamp + dt);
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
    }
}

contract MultiMandateInvariantTest is StdInvariant, Test {
    MultiMandateHandler internal h;
    V internal vault;

    function setUp() public {
        h = new MultiMandateHandler();
        vault = h.vault();
        targetContract(address(h));
        bytes4[] memory selectors = new bytes4[](7);
        selectors[0] = MultiMandateHandler.pay.selector;
        selectors[1] = MultiMandateHandler.pay.selector;
        selectors[2] = MultiMandateHandler.guardianPause.selector;
        selectors[3] = MultiMandateHandler.ownerResume.selector;
        selectors[4] = MultiMandateHandler.updatePolicy.selector;
        selectors[5] = MultiMandateHandler.rotate.selector;
        selectors[6] = MultiMandateHandler.warp.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: selectors}));
    }

    /// spend between two rotations of the agent key never exceeds epochCap, however many pause and
    /// resume cycles or policy updates happen in between; daily spend never exceeds dailyCap
    function invariant_epochCapHoldsAcrossPauseResume() public view {
        assertEq(h.capViolations(), 0);
    }

    /// a paused mandate never pays
    function invariant_pausedNeverPays() public view {
        assertEq(h.pausedSuccesses(), 0);
    }

    /// per-mandate balances are isolated and sum to the vault balance
    function invariant_multiMandateAccounting() public view {
        uint256 b0 = vault.mandateBalance(h.ids(0));
        uint256 b1 = vault.mandateBalance(h.ids(1));
        assertEq(b0, h.deposited(0) - h.paid(0));
        assertEq(b1, h.deposited(1) - h.paid(1));
        assertEq(address(vault).balance, b0 + b1);
    }
}

/// @dev Non-vacuity: a scripted run lands payments on both mandates and crosses a pause and resume.
contract MultiMandateHandlerCoverageTest is Test {
    function test_handlerReachesPaymentsAndCycles() public {
        MultiMandateHandler h = new MultiMandateHandler();
        h.pay(0, 1 ether, false);
        h.pay(1, 1 ether, true);
        h.guardianPause(0);
        h.pay(0, 0.5 ether, false);
        h.ownerResume(0);
        h.warp(20 hours);
        h.pay(0, 1 ether, false);
        h.updatePolicy(1, keccak256("s"));
        h.pay(1, 0.5 ether, false);
        assertEq(h.successes(), 4);
        assertEq(h.pausedSuccesses(), 0);
        assertEq(h.pauseResumeCycles(), 1);
        assertEq(h.paid(0), 2 ether);
        assertEq(h.paid(1), 1.5 ether);
    }
}
