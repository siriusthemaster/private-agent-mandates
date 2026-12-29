// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PrivateAgentMandateVault as V} from "../src/PrivateAgentMandateVault.sol";

/// @dev Sparse depth-16 Merkle tree builder shared by tests.
contract TreeLib {
    uint256 internal constant DEPTH = 16;

    function zeros() internal pure returns (bytes32[17] memory z) {
        z[0] = bytes32(0);
        for (uint256 i = 0; i < DEPTH; i++) {
            z[i + 1] = keccak256(abi.encodePacked(z[i], z[i]));
        }
    }

    function subtree(bytes32[] memory leaves, uint256 level, uint256 node, bytes32[17] memory z)
        internal
        pure
        returns (bytes32)
    {
        uint256 start = node << level;
        if (start >= leaves.length) return z[level];
        if (level == 0) return leaves[node];
        bytes32 l = subtree(leaves, level - 1, node * 2, z);
        bytes32 r = subtree(leaves, level - 1, node * 2 + 1, z);
        return keccak256(abi.encodePacked(l, r));
    }

    function root(bytes32[] memory leaves) internal pure returns (bytes32) {
        return subtree(leaves, DEPTH, 0, zeros());
    }

    function proof(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory p) {
        bytes32[17] memory z = zeros();
        p = new bytes32[](DEPTH);
        for (uint256 level = 0; level < DEPTH; level++) {
            p[level] = subtree(leaves, level, (index >> level) ^ 1, z);
        }
    }
}

contract MandateFixture is Test, TreeLib {
    V public vault;

    uint256 internal constant AGENT_PK = 0xA11CE;
    uint256 internal constant ROGUE_PK = 0xB0B;
    address internal agent;
    address internal owner = address(0x0AA1);
    address internal asp = address(0xA5);
    address payable internal recipient = payable(address(0xBEEF));
    address payable internal recipient2 = payable(address(0xCAFE));

    bytes32 internal constant META_A = keccak256("stealth-meta-address-A");
    bytes32 internal constant META_B = keccak256("stealth-meta-address-B");
    bytes32 internal constant META_EVIL = keccak256("stealth-meta-address-attacker");

    uint256 internal constant PER_TX = 1 ether;
    uint256 internal constant DAILY = 2.5 ether;
    uint256 internal constant EPOCH_CAP = 4 ether;

    bytes32[] internal allowLeaves;
    bytes32[] internal aspLeaves;
    bytes32 public mandateId;
    bytes32 internal policySalt = keccak256("policy-salt");
    bytes32 internal spendSalt0 = keccak256("spend-salt-0");
    uint64 internal expiry;

    function setUp() public {
        vm.warp(1_800_000_000);
        vm.deal(owner, 100 ether);
        agent = vm.addr(AGENT_PK);
        vault = new V(asp, 1 days);
        expiry = uint64(block.timestamp + 30 days);

        // allowlist leaves bind (meta id, payee address); META_B is listed with two payees
        allowLeaves.push(vault.allowlistLeaf(META_A, recipient));
        allowLeaves.push(vault.allowlistLeaf(META_B, recipient2));
        allowLeaves.push(vault.allowlistLeaf(META_B, recipient));
        aspLeaves.push(vault.aspLeaf(META_A));
        aspLeaves.push(vault.aspLeaf(META_B));
        aspLeaves.push(vault.aspLeaf(META_EVIL)); // innocent but not allowlisted

        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));

        V.PolicyOpening memory p = _policy(policySalt);
        V.SpendOpening memory s = _initialSpend();
        bytes32 pc = vault.hashPolicy(p);
        mandateId = vault.computeMandateId(owner, 0);
        bytes32 sc = vault.hashSpend(mandateId, s);
        vm.prank(owner);
        bytes32 id = vault.registerMandate{value: 10 ether}(agent, pc, sc, keccak256("keystore-root-1"));
        assertEq(id, mandateId);
    }

    // ------------------------------------------------------------ helpers
    function _policy(bytes32 salt) internal view returns (V.PolicyOpening memory) {
        return V.PolicyOpening({
            perTxCap: PER_TX,
            dailyCap: DAILY,
            epochCap: EPOCH_CAP,
            allowlistRoot: root(allowLeaves),
            aspRoot: vault.currentAspRoot(),
            expiry: expiry,
            salt: salt
        });
    }

    function _initialSpend() internal view returns (V.SpendOpening memory) {
        return V.SpendOpening({epoch: 1, day: uint64(block.timestamp / 1 days), spentToday: 0, spentEpoch: 0, salt: spendSalt0});
    }

    struct Local {
        uint64 epoch;
        uint64 day;
        uint256 spentToday;
        uint256 spentEpoch;
        bytes32 salt;
    }

    Local internal local;

    function _syncLocal() internal {
        if (local.salt == bytes32(0)) {
            V.SpendOpening memory s = _initialSpend();
            local = Local(s.epoch, s.day, 0, 0, s.salt);
        }
    }

    /// @dev Index of the (metaId, to) allowlist leaf, or `fallbackIndex` when the pair is not listed
    ///      (the proof for that index then belongs to another leaf, so the vault rejects it).
    function _allowIndex(bytes32 metaId, address to, uint256 fallbackIndex) internal view returns (uint256) {
        bytes32 leaf = vault.allowlistLeaf(metaId, to);
        for (uint256 i = 0; i < allowLeaves.length; i++) {
            if (allowLeaves[i] == leaf) return i;
        }
        return fallbackIndex;
    }

    /// @dev Builds a valid witness for the current local spend state. `metaIndex` is the ASP index of
    ///      `metaId`; the allowlist index is looked up from the (metaId, to) pair.
    function _witness(bytes32 metaId, uint256 metaIndex, address payable to, uint256 amount, bytes32 nonce)
        internal
        returns (V.PaymentWitness memory w)
    {
        _syncLocal();
        uint256 allowIndex = _allowIndex(metaId, to, metaIndex);
        V.Mandate memory m = vault.getMandate(mandateId);
        w.policy = _policy(policySalt);
        w.previousSpend = V.SpendOpening(local.epoch, local.day, local.spentToday, local.spentEpoch, local.salt);
        w.nextSpendSalt = keccak256(abi.encode("next", nonce));
        w.recipientMetaId = metaId;
        w.allowlistProof = allowIndex < allowLeaves.length ? proof(allowLeaves, allowIndex) : proof(allowLeaves, 0);
        w.allowlistIndex = allowIndex;
        w.aspProof = proof(aspLeaves, metaIndex);
        w.aspIndex = metaIndex;
        w.recipient = to;
        w.amount = amount;
        w.paymentNonce = nonce;
        w.keystoreEpoch = m.keystoreEpoch;
        w.keystoreNonce = m.keystoreNonce;
        w.keystoreRoot = m.keystoreRoot;
        w.agentSignature = _sign(AGENT_PK, mandateId, w);
    }

    function _nextAcc(bytes32 id, V.PaymentWitness memory w) internal view returns (bytes32) {
        V.Mandate memory m = vault.getMandate(id);
        uint64 today = uint64(block.timestamp / 1 days);
        uint256 st = w.previousSpend.day == today ? w.previousSpend.spentToday : 0;
        uint256 se = w.previousSpend.epoch == m.keystoreEpoch ? w.previousSpend.spentEpoch : 0;
        return vault.hashSpend(id, V.SpendOpening(m.keystoreEpoch, today, st + w.amount, se + w.amount, w.nextSpendSalt));
    }

    function _sign(uint256 pk, bytes32 id, V.PaymentWitness memory w) internal view returns (bytes memory) {
        bytes32 nullifier = vault.computeNullifier(id, w.keystoreEpoch, w.paymentNonce);
        bytes32 digest = keccak256(
            abi.encode(
                vault.PAYMENT_DOMAIN(),
                block.chainid,
                address(vault),
                id,
                w.recipient,
                w.recipientMetaId,
                w.amount,
                nullifier,
                _nextAcc(id, w),
                uint256(w.keystoreEpoch),
                uint256(w.keystoreNonce),
                w.keystoreRoot
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)));
        return abi.encodePacked(r, s, v);
    }

    function _exec(V.PaymentWitness memory w) internal returns (bytes32 n) {
        n = vault.executeMandatePayment(mandateId, w);
        // advance local mirror
        uint64 today = uint64(block.timestamp / 1 days);
        V.Mandate memory m = vault.getMandate(mandateId);
        uint256 st = local.day == today ? local.spentToday : 0;
        uint256 se = local.epoch == m.keystoreEpoch ? local.spentEpoch : 0;
        local = Local(m.keystoreEpoch, today, st + w.amount, se + w.amount, w.nextSpendSalt);
    }

    // ------------------------------------------------------------ unit
}

contract MandateVaultTest is MandateFixture {
    function test_registerStoresOnlyCommitments() public view {
        V.Mandate memory m = vault.getMandate(mandateId);
        assertEq(m.owner, owner);
        assertEq(m.agent, agent);
        assertEq(m.policyCommitment, vault.hashPolicy(_policy(policySalt)));
        assertEq(m.keystoreEpoch, 1);
        assertFalse(m.revoked);
        assertEq(vault.mandateBalance(mandateId), 10 ether);
    }

    function test_registerRejectsBadInputs() public {
        vm.startPrank(owner);
        vm.expectRevert(V.ZeroAddress.selector);
        vault.registerMandate(address(0), bytes32(uint256(1)), bytes32(uint256(1)), bytes32(uint256(1)));
        vm.expectRevert(V.BadCommitment.selector);
        vault.registerMandate(agent, bytes32(0), bytes32(uint256(1)), bytes32(uint256(1)));
        vm.stopPrank();
        vm.expectRevert(V.BadParameter.selector);
        new V(address(0), 1 days);
    }

    function test_happyPathPayment() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        uint256 before = recipient.balance;
        bytes32 n = _exec(w);
        assertEq(recipient.balance - before, 0.5 ether);
        assertTrue(vault.nullifierUsed(n));
        assertEq(vault.mandateBalance(mandateId), 9.5 ether);
        assertEq(vault.getMandate(mandateId).paymentCount, 1);
        assertEq(vault.getMandate(mandateId).spendAccumulator, _nextAcc(mandateId, w));
    }

    function test_secondAllowlistedRecipient() public {
        V.PaymentWitness memory w = _witness(META_B, 1, recipient2, 1 ether, "n1");
        _exec(w);
        assertEq(recipient2.balance, 1 ether);
    }

    // ---- adversarial: prompt-injected over-cap
    function test_adversarial_overPerTxCap() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 1 ether + 1, "n1");
        vm.expectRevert(V.OverPerTxCap.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_adversarial_overDailyCap() public {
        _exec(_witness(META_A, 0, recipient, 1 ether, "n1"));
        _exec(_witness(META_A, 0, recipient, 1 ether, "n2"));
        V.PaymentWitness memory w = _witness(META_B, 1, recipient, 0.6 ether, "n3");
        vm.expectRevert(V.OverDailyCap.selector);
        vault.executeMandatePayment(mandateId, w);
        // exactly the remaining daily budget is allowed
        _exec(_witness(META_B, 1, recipient, 0.5 ether, "n4"));
        assertEq(recipient.balance, 2.5 ether);
    }

    function test_dailyCapResetsNextDay() public {
        _exec(_witness(META_A, 0, recipient, 1 ether, "n1"));
        _exec(_witness(META_A, 0, recipient, 1 ether, "n2"));
        vm.warp(block.timestamp + 1 days);
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
        _exec(_witness(META_A, 0, recipient, 1 ether, "n3"));
        assertEq(recipient.balance, 3 ether);
    }

    function test_adversarial_tamperedPolicyOpening() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.policy.perTxCap = 100 ether; // injected agent tries to raise its own cap
        w.agentSignature = _sign(AGENT_PK, mandateId, w);
        vm.expectRevert(V.PolicyMismatch.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_adversarial_tamperedSpendOpening() public {
        _exec(_witness(META_A, 0, recipient, 1 ether, "n1"));
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 1 ether, "n2");
        w.previousSpend.spentToday = 0; // pretend nothing was spent
        w.agentSignature = _sign(AGENT_PK, mandateId, w);
        vm.expectRevert(V.SpendAccumulatorMismatch.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    // ---- adversarial: unapproved recipient
    function test_adversarial_unapprovedRecipient() public {
        V.PaymentWitness memory w = _witness(META_EVIL, 2, recipient, 0.5 ether, "n1");
        // attacker supplies a proof for an allowlisted index but a non-allowlisted leaf
        vm.expectRevert(V.RecipientNotAllowed.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_adversarial_innocentButNotAllowlistedWithForgedIndex() public {
        V.PaymentWitness memory w = _witness(META_EVIL, 0, recipient, 0.5 ether, "n1");
        vm.expectRevert(V.RecipientNotAllowed.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_adversarial_recipientRedirectAfterSigning() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.recipient = payable(address(0xBAD)); // relayer tries to redirect to an unlisted address
        vm.expectRevert(V.RecipientNotAllowed.selector);
        vault.executeMandatePayment(mandateId, w);
        // redirect to another listed payee of the same meta id, with a valid proof for it:
        // the agent signature still binds the recipient
        w = _witness(META_B, 1, recipient2, 0.5 ether, "n2");
        V.PaymentWitness memory other = _witness(META_B, 1, recipient, 0.5 ether, "n2");
        w.recipient = recipient;
        w.allowlistIndex = other.allowlistIndex;
        w.allowlistProof = other.allowlistProof;
        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    // ---- adversarial: revoked keystore epoch
    function test_adversarial_revokedMandate() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.prank(owner);
        vault.revokeMandate(mandateId);
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.executeMandatePayment(mandateId, w);
        V.Mandate memory m = vault.getMandate(mandateId);
        assertTrue(m.revoked);
        assertEq(m.keystoreEpoch, 2);
        assertEq(m.keystoreNonce, 1);
    }

    function test_adversarial_rotatedKeystoreEpoch() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.prank(owner);
        vault.rotateKeystoreRoot(mandateId, keccak256("keystore-root-2"), address(0));
        vm.expectRevert(V.StaleKeystoreEpoch.selector);
        vault.executeMandatePayment(mandateId, w);
        // re-signed under the new epoch it works, and epoch spend carries over
        _exec(_witness(META_A, 0, recipient, 0.5 ether, "n2"));
        assertEq(recipient.balance, 0.5 ether);
    }

    function test_rotationCanReplaceAgentKey() public {
        address newAgent = vm.addr(ROGUE_PK);
        vm.prank(owner);
        vault.rotateKeystoreRoot(mandateId, keccak256("keystore-root-2"), newAgent);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
        w.agentSignature = _sign(ROGUE_PK, mandateId, w);
        _exec(w);
    }

    function test_adversarial_wrongKeystoreRootSameEpoch() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.keystoreRoot = keccak256("other");
        vm.expectRevert(V.KeystoreRootMismatch.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_onlyOwnerKillSwitch() public {
        vm.expectRevert(V.NotOwner.selector);
        vault.revokeMandate(mandateId);
        vm.expectRevert(V.NotOwner.selector);
        vault.rotateKeystoreRoot(mandateId, bytes32(uint256(1)), address(0));
        vm.prank(owner);
        vault.revokeMandate(mandateId);
        vm.prank(owner);
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.revokeMandate(mandateId);
        vm.prank(owner);
        vm.expectRevert(V.MandateIsRevoked.selector);
        vault.rotateKeystoreRoot(mandateId, bytes32(uint256(1)), address(0));
    }

    // ---- adversarial: replay
    function test_adversarial_replay() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        bytes32 n = _exec(w);
        // exact replay
        vm.expectRevert(V.SpendAccumulatorMismatch.selector);
        vault.executeMandatePayment(mandateId, w);
        // replay with refreshed spend opening but the same payment nonce
        V.PaymentWitness memory w2 = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.expectRevert(V.NullifierUsed.selector);
        vault.executeMandatePayment(mandateId, w2);
        assertTrue(vault.nullifierUsed(n));
        assertEq(recipient.balance, 0.5 ether);
    }

    function test_nullifierCannotBeReusedAcrossRotation() public {
        _exec(_witness(META_A, 0, recipient, 0.5 ether, "n1"));
        vm.prank(owner);
        vault.rotateKeystoreRoot(mandateId, keccak256("keystore-root-2"), address(0));
        // same payment nonce in a new epoch gives a different nullifier (epoch-scoped), allowed
        _exec(_witness(META_A, 0, recipient, 0.5 ether, "n1"));
        assertEq(recipient.balance, 1 ether);
    }

    // ---- adversarial: stale ASP root
    function test_adversarial_staleAspRootByAge() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.warp(block.timestamp + 1 days + 1);
        vm.expectRevert(V.StaleAspRoot.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    /// @dev A republish no longer invalidates the pinned root at once; the pinned root
    ///      stays valid until ASP_ROOT_MAX_AGE after its own publication, then it is stale.
    function test_adversarial_staleAspRootAfterRepublish() public {
        uint256 published = block.timestamp;
        // ASP republishes a root that excludes META_A
        bytes32[] memory newAsp = new bytes32[](1);
        newAsp[0] = vault.aspLeaf(META_B);
        vm.warp(published + 12 hours);
        vm.prank(asp);
        vault.setAspRoot(root(newAsp));
        V.PaymentWitness memory w1 = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w1.policy.aspRoot = root(aspLeaves);
        w1.agentSignature = _sign(AGENT_PK, mandateId, w1);
        _exec(w1);
        // past the pinned root's max age it is stale, although the current root is still fresh
        vm.warp(published + 1 days + 1);
        assertTrue(vault.aspRootFresh());
        assertFalse(vault.aspRootValid(root(aspLeaves)));
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n2");
        w.policy.aspRoot = root(aspLeaves); // the root the stored policy is pinned to
        w.agentSignature = _sign(AGENT_PK, mandateId, w);
        vm.expectRevert(V.StaleAspRoot.selector);
        vault.executeMandatePayment(mandateId, w);
        assertEq(recipient.balance, 0.5 ether);
    }

    function test_aspRootUpdateOnlyPublisher() public {
        vm.expectRevert(V.NotAspPublisher.selector);
        vault.setAspRoot(bytes32(uint256(1)));
        vm.prank(asp);
        vm.expectRevert(V.BadCommitment.selector);
        vault.setAspRoot(bytes32(0));
    }

    function test_adversarial_recipientRemovedFromAsp() public {
        // policy is updated to the new root, but META_A is no longer innocent
        bytes32[] memory newAsp = new bytes32[](1);
        newAsp[0] = vault.aspLeaf(META_B);
        vm.prank(asp);
        vault.setAspRoot(root(newAsp));
        policySalt = keccak256("policy-salt-2");
        bytes32 pc2 = vault.hashPolicy(_policy(policySalt));
        vm.prank(owner);
        vault.updatePolicyCommitment(mandateId, pc2);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.aspProof = proof(newAsp, 0);
        w.aspIndex = 0;
        w.agentSignature = _sign(AGENT_PK, mandateId, w);
        vm.expectRevert(V.RecipientNotInnocent.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_expiredPolicy() public {
        vm.warp(uint256(expiry) + 1);
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.expectRevert(V.MandateExpired.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_rogueSignerRejected() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.agentSignature = _sign(ROGUE_PK, mandateId, w);
        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
        w.agentSignature = "";
        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_highSSignatureRejected() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        bytes32 r;
        bytes32 s;
        uint8 v;
        bytes memory sig = w.agentSignature;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory malleable = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        w.agentSignature = malleable;
        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_insufficientBalance() public {
        vm.prank(owner);
        vault.withdrawMandate(mandateId, payable(owner), 9.5 ether);
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 1 ether, "n1");
        vm.expectRevert(V.InsufficientMandateBalance.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_withdrawAndFund() public {
        vault.fundMandate{value: 1 ether}(mandateId);
        assertEq(vault.mandateBalance(mandateId), 11 ether);
        vm.prank(owner);
        vault.withdrawMandate(mandateId, payable(owner), 11 ether);
        assertEq(owner.balance, 101 ether);
        vm.expectRevert(V.UnknownMandate.selector);
        vault.fundMandate{value: 1}(bytes32(uint256(7)));
        vm.expectRevert();
        vault.fundMandate{value: 0}(mandateId);
        vm.prank(owner);
        vm.expectRevert(V.InsufficientMandateBalance.selector);
        vault.withdrawMandate(mandateId, payable(owner), 1);
        vm.expectRevert(V.NotOwner.selector);
        vault.withdrawMandate(mandateId, payable(owner), 0);
    }

    function test_updatePolicyOnlyOwnerAndActive() public {
        vm.expectRevert(V.NotOwner.selector);
        vault.updatePolicyCommitment(mandateId, bytes32(uint256(1)));
        vm.prank(owner);
        vm.expectRevert(V.BadCommitment.selector);
        vault.updatePolicyCommitment(mandateId, bytes32(0));
        vm.prank(owner);
        vault.updatePolicyCommitment(mandateId, bytes32(uint256(1)));
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.expectRevert(V.PolicyMismatch.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_unknownMandate() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.expectRevert(V.UnknownMandate.selector);
        vault.executeMandatePayment(bytes32(uint256(123)), w);
    }

    function test_zeroAmountAndRecipient() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0, "n1");
        vm.expectRevert(V.ZeroValue.selector);
        vault.executeMandatePayment(mandateId, w);
        w = _witness(META_A, 0, payable(address(0)), 1, "n1");
        vm.expectRevert(V.ZeroAddress.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_badProofLengths() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.allowlistProof = new bytes32[](3);
        vm.expectRevert(V.BadMerkleProof.selector);
        vault.executeMandatePayment(mandateId, w);
        w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.aspProof = new bytes32[](3);
        vm.expectRevert(V.BadMerkleProof.selector);
        vault.executeMandatePayment(mandateId, w);
        assertFalse(vault.verifyMerkle(bytes32(0), bytes32(0), 1 << 16, new bytes32[](16)));
    }

    function test_recipientRejectsEth() public {
        Rejector rej = new Rejector();
        allowLeaves.push(vault.allowlistLeaf(META_A, address(rej)));
        bytes32 pc = vault.hashPolicy(_policy(policySalt));
        vm.prank(owner);
        vault.updatePolicyCommitment(mandateId, pc);
        V.PaymentWitness memory w = _witness(META_A, 0, payable(address(rej)), 0.5 ether, "n1");
        vm.expectRevert(V.TransferFailed.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_crossChainOrVaultReplayRejected() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        vm.chainId(10);
        vm.expectRevert(V.BadAgentSignature.selector);
        vault.executeMandatePayment(mandateId, w);
    }

    function test_adversarial_overEpochCapAcrossDays() public {
        _exec(_witness(META_A, 0, recipient, 1 ether, "n1"));
        _exec(_witness(META_A, 0, recipient, 1 ether, "n2"));
        vm.warp(block.timestamp + 1 days);
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
        _exec(_witness(META_A, 0, recipient, 1 ether, "n3"));
        _exec(_witness(META_A, 0, recipient, 1 ether, "n4"));
        vm.warp(block.timestamp + 1 days);
        vm.prank(asp);
        vault.setAspRoot(root(aspLeaves));
        // daily budget is fresh, but the keystore-epoch budget (4 ETH) is exhausted
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.1 ether, "n5");
        vm.expectRevert(V.OverEpochCap.selector);
        vault.executeMandatePayment(mandateId, w);
        // owner rotation starts a new keystore epoch budget
        vm.prank(owner);
        vault.rotateKeystoreRoot(mandateId, keccak256("keystore-root-2"), address(0));
        _exec(_witness(META_A, 0, recipient, 0.1 ether, "n6"));
        assertEq(recipient.balance, 4.1 ether);
    }

    function test_epochCapOpeningTamperRejected() public {
        V.PaymentWitness memory w = _witness(META_A, 0, recipient, 0.5 ether, "n1");
        w.policy.epochCap = 1000 ether;
        w.agentSignature = _sign(AGENT_PK, mandateId, w);
        vm.expectRevert(V.PolicyMismatch.selector);
        vault.executeMandatePayment(mandateId, w);
    }
}

contract Rejector {
    receive() external payable {
        revert("no");
    }
}
