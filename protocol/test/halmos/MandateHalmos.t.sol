// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Halmos properties (symbolic, local only). Run: halmos --match-contract MandateHalmos
// Forge does not run `check_` functions; they are proven by Halmos over all inputs.
// Author: Sirius (@siriusthemaster)

import {Test} from "forge-std/Test.sol";
import {PrivateAgentMandateVault as V} from "../../src/PrivateAgentMandateVault.sol";

contract RecoverHarness is V {
    constructor() V(address(0xA5), 1 days) {}

    function recover(bytes32 digest, bytes calldata sig) external pure returns (address) {
        return _recover(digest, sig);
    }
}

contract MandateHalmos is Test {
    uint256 internal constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    address internal constant OWNER = address(0x0AA1);
    address internal constant AGENT = address(0xA6E7);
    address internal constant GUARDIAN = address(0x6A4D);

    RecoverHarness internal h;
    V internal vault;
    bytes32 internal id;

    function setUp() public {
        h = new RecoverHarness();
        vault = new V(address(0xA5), 1 days);
        vm.prank(OWNER);
        id = vault.registerMandate(AGENT, keccak256("pc"), keccak256("acc"), keccak256("root"), 0);
        vm.prank(OWNER);
        vault.setGuardian(id, GUARDIAN);
    }

    // ------------------------------------------------------------------ signer edge cases

    /// Any signature with s > n/2 recovers to address(0), whatever digest, r and v are.
    function check_recoverRejectsHighS(bytes32 digest, bytes32 r, uint256 s, uint8 v) public view {
        vm.assume(s > HALF_N);
        assert(h.recover(digest, abi.encodePacked(r, bytes32(s), v)) == address(0));
    }

    /// Any v outside {0, 1, 27, 28} recovers to address(0).
    function check_recoverRejectsBadV(bytes32 digest, bytes32 r, bytes32 s, uint8 v) public view {
        vm.assume(v != 0 && v != 1 && v != 27 && v != 28);
        assert(h.recover(digest, abi.encodePacked(r, s, v)) == address(0));
    }

    /// 64-byte (EIP-2098) and 66-byte signatures recover to address(0).
    function check_recoverRejectsBadLength(bytes32 digest, bytes32 r, bytes32 s, uint8 v, uint8 extra) public view {
        assert(h.recover(digest, abi.encodePacked(r, s)) == address(0));
        assert(h.recover(digest, abi.encodePacked(r, s, v, extra)) == address(0));
    }

    // ------------------------------------------------------------------ kill switch

    function _do(address caller, uint8 op, bytes32 a, address b) internal returns (bool ok) {
        bytes memory data;
        op = op % 7;
        if (op == 0) data = abi.encodeCall(V.revokeMandate, (id));
        else if (op == 1) data = abi.encodeCall(V.rotateKeystoreRoot, (id, a, b));
        else if (op == 2) data = abi.encodeCall(V.setGuardian, (id, b));
        else if (op == 3) data = abi.encodeCall(V.pauseMandate, (id));
        else if (op == 4) data = abi.encodeCall(V.unpauseMandate, (id));
        else if (op == 5) data = abi.encodeCall(V.updatePolicyCommitment, (id, a));
        else data = abi.encodeCall(V.withdrawMandate, (id, payable(b), uint256(a)));
        vm.prank(caller);
        (ok,) = address(vault).call(data);
    }

    /// Nobody but the owner can change the keystore state, the agent, the policy or the revoked flag.
    /// The guardian (and only the guardian, besides the owner) can set the paused flag, never clear it.
    function check_onlyOwnerControlsKeystore(address caller, uint8 op, bytes32 a, address b) public {
        vm.assume(caller != OWNER);
        V.Mandate memory m0 = vault.getMandate(id);
        _do(caller, op, a, b);
        V.Mandate memory m1 = vault.getMandate(id);
        assert(m1.keystoreEpoch == m0.keystoreEpoch);
        assert(m1.keystoreNonce == m0.keystoreNonce);
        assert(m1.keystoreRoot == m0.keystoreRoot);
        assert(m1.agent == m0.agent);
        assert(m1.policyCommitment == m0.policyCommitment);
        assert(m1.revoked == m0.revoked);
        assert(m1.guardian == m0.guardian);
        if (m1.paused != m0.paused) assert(caller == GUARDIAN && m1.paused);
    }

    /// For any two owner operations: epoch and nonce never decrease, revoked is sticky, resume and
    /// policy update bump the nonce and keep the epoch, rotate and revoke bump both.
    function check_ownerKillSwitchMonotone(uint8 op1, uint8 op2, bytes32 a1, bytes32 a2, address b1, address b2)
        public
    {
        _step(op1, a1, b1);
        _step(op2, a2, b2);
    }

    function _step(uint8 op, bytes32 a, address b) internal {
        V.Mandate memory m0 = vault.getMandate(id);
        bool ok = _do(OWNER, op, a, b);
        V.Mandate memory m1 = vault.getMandate(id);
        assert(m1.keystoreEpoch >= m0.keystoreEpoch);
        assert(m1.keystoreNonce >= m0.keystoreNonce);
        if (m0.revoked) assert(m1.revoked && m1.keystoreEpoch == m0.keystoreEpoch && m1.keystoreNonce == m0.keystoreNonce);
        if (!ok) return;
        op = op % 7;
        if (op == 4 || op == 5) {
            assert(m1.keystoreEpoch == m0.keystoreEpoch);
            assert(m1.keystoreNonce == m0.keystoreNonce + 1);
        }
        if (op == 0 || op == 1) {
            assert(m1.keystoreEpoch == m0.keystoreEpoch + 1);
            assert(m1.keystoreNonce == m0.keystoreNonce + 1);
        }
        if (op == 4) assert(!m1.paused);
        if (op == 0) assert(m1.revoked);
    }

    /// Once a mandate is revoked, executeMandatePayment always reverts MandateIsRevoked for any caller and witness.
    function check_noSpendAfterRevoke(address caller, uint256 amount, address payable recipient, bytes32 nonce) public {
        vm.prank(OWNER);
        vault.revokeMandate(id);

        V.PaymentWitness memory w;
        w.amount = amount;
        w.recipient = recipient;
        w.paymentNonce = nonce;
        w.keystoreEpoch = 1;
        w.keystoreNonce = 0;
        w.keystoreRoot = keccak256("root");

        vm.prank(caller);
        (bool ok, bytes memory ret) = address(vault).call(abi.encodeCall(V.executeMandatePayment, (id, w)));
        assert(!ok);
        assert(ret.length >= 4 && bytes4(ret) == V.MandateIsRevoked.selector);
    }

    /// WITHDRAW_ALL empties whatever balance remains on the mandate back to the owner.
    function check_withdrawAllEmptiesMandate(uint96 funded) public {
        vm.assume(funded > 0);
        uint256 all = vault.WITHDRAW_ALL();
        vm.deal(OWNER, uint256(funded));
        vm.prank(OWNER);
        vault.fundMandate{value: uint256(funded)}(id);

        vm.prank(OWNER);
        vault.withdrawMandate(id, payable(OWNER), all);
        assert(vault.mandateBalance(id) == 0);
    }
}
