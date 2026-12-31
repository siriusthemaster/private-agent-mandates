// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {PrivateAgentMandateVault as V} from "../src/PrivateAgentMandateVault.sol";
import {MandateFixture} from "./PrivateAgentMandateVault.t.sol";

/// @dev Gas benchmarks. Run: forge test --match-contract GasBenchmarkTest -vv
contract GasBenchmarkTest is MandateFixture {
    // _exec also updates the test-side spend mirror; measured separately and subtracted.
    uint256 internal constant LOCAL_BOOKKEEPING = 0;

    function _advance(V.PaymentWitness memory w) internal {
        _syncLocal();
        uint64 today = uint64(block.timestamp / 1 days);
        V.Mandate memory m = vault.getMandate(mandateId);
        uint256 st = local.day == today ? local.spentToday : 0;
        uint256 se = local.epoch == m.keystoreEpoch ? local.spentEpoch : 0;
        local = Local(m.keystoreEpoch, today, st + w.amount, se + w.amount, w.nextSpendSalt);
    }

    function test_gasBenchmarks() public {
        V.PolicyOpening memory p = _policy(policySalt);
        bytes32 pc = vault.hashPolicy(p);

        vm.prank(owner);
        uint256 g0 = gasleft();
        vault.registerMandate{value: 1 ether}(agent, pc, bytes32(uint256(1)), keccak256("k"), 1);
        uint256 registerGas = g0 - gasleft();

        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "g1");
        uint256 g1 = gasleft();
        _exec(w);
        uint256 executeColdGas = g1 - gasleft() - LOCAL_BOOKKEEPING;

        V.PaymentWitness memory w2 = _witness(META_B, 1, recipient2, 0.5 ether, "g2");
        uint256 g2 = gasleft();
        _exec(w2);
        uint256 executeWarmGas = g2 - gasleft() - LOCAL_BOOKKEEPING;

        vm.prank(owner);
        uint256 g3 = gasleft();
        vault.rotateKeystoreRoot(mandateId, keccak256("k2"), address(0));
        uint256 rotateGas = g3 - gasleft();

        vm.prank(owner);
        vault.setGuardian(mandateId, address(0x6A4D));
        vm.prank(address(0x6A4D));
        uint256 g5 = gasleft();
        vault.pauseMandate(mandateId);
        uint256 pauseGas = g5 - gasleft();

        vm.prank(owner);
        uint256 g4 = gasleft();
        vault.revokeMandate(mandateId);
        uint256 revokeGas = g4 - gasleft();

        emit log_named_uint("registerMandate", registerGas);
        emit log_named_uint("executeMandatePayment (first payment, cold nullifier)", executeColdGas);
        emit log_named_uint("executeMandatePayment (second payment)", executeWarmGas);
        emit log_named_uint("rotateKeystoreRoot", rotateGas);
        emit log_named_uint("pauseMandate (guardian)", pauseGas);
        emit log_named_uint("revokeMandate", revokeGas);
    }
}
