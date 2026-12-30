// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title PrivateAgentMandateVault
/// @notice Lets an owner fund an autonomous agent with a spending mandate whose policy stays private:
///         the vault stores only a `bytes32 policyCommitment`, never plaintext caps or recipient lists.
///         A payment executes only when a mandate witness proves all of:
///           (a) amount <= per-transaction cap, spend in the current UTC calendar day + amount <= daily cap
///               (a fixed day bucket, not a rolling 24 hour window: up to 2 x dailyCap can land within
///               seconds across midnight), and keystore-epoch spend + amount <= epoch cap,
///           (b) the pair (recipient stealth meta-address id, payee address) is a leaf of the private
///               Merkle allowlist, so the agent cannot choose the payee address,
///           (c) the recipient's association-set (ASP) Proof-of-Innocence membership is under the ASP
///               root committed in the policy, and that root was published by the ASP publisher no more
///               than ASP_ROOT_MAX_AGE ago (a later republish does not invalidate it),
///           (d) the mandate is active: not revoked, not paused, not expired, and the witness is bound to the
///               current keystore epoch and nonce (EIP-8571-style keystore versioning),
///           (e) the nullifier has never been used before.
///
/// @dev Privacy model of this reference implementation. The witness *opens* the policy commitment and
///      the spend-accumulator commitment in calldata, so caps, the recipient meta-address id and the
///      running spend are visible in the transaction data of each payment. They are never written to
///      storage, logs of the policy, or any getter. A production deployment replaces the openings with
///      a zero-knowledge proof of the same statement (same public inputs: mandate id, policy
///      commitment, old and new accumulator, nullifier, recipient stealth address, ASP root, epoch,
///      nonce) behind `executeMandatePayment`; the state machine and kill switch stay identical.
///
///      Kill switch. `revokeMandate` permanently disables a mandate and bumps its keystore epoch and
///      nonce. `rotateKeystoreRoot` bumps epoch and nonce and installs a new keystore root, which
///      invalidates every witness signed before the rotation. Both take effect in the block they land.
///      An optional guardian (set by the owner, independent of the agent) can `pauseMandate`; only the
///      owner can `unpauseMandate`, which bumps the keystore nonce so no pre-resume witness revives.
///      A resume keeps the keystore epoch, so the epoch spend budget is NOT refreshed by a pause and
///      resume cycle. `updatePolicyCommitment` also bumps the nonce, so a witness signed
///      before a policy change cannot be re-opened against the new policy.
///
///      Hashing. Every commitment is `keccak256(abi.encode(...))` over 32-byte words with a domain
///      tag as the first word, so the TypeScript SDK reproduces each hash byte for byte.
contract PrivateAgentMandateVault {
    // ------------------------------------------------------------------ domains
    bytes32 public constant POLICY_DOMAIN = keccak256("private-agent-mandate/policy/v1");
    bytes32 public constant SPEND_DOMAIN = keccak256("private-agent-mandate/spend/v1");
    bytes32 public constant ALLOWLIST_LEAF_DOMAIN = keccak256("private-agent-mandate/allowlist-leaf/v2");
    bytes32 public constant ASP_LEAF_DOMAIN = keccak256("private-agent-mandate/asp-leaf/v1");
    bytes32 public constant PAYMENT_DOMAIN = keccak256("private-agent-mandate/payment/v1");
    bytes32 public constant NULLIFIER_DOMAIN = keccak256("private-agent-mandate/nullifier/v1");
    bytes32 public constant MANDATE_ID_DOMAIN = keccak256("private-agent-mandate/id/v1");

    uint256 public constant TREE_DEPTH = 16;
    uint256 public constant DAY = 1 days;
    /// @notice Sentinel for `withdrawMandate`: withdraw the full remaining mandate balance.
    uint256 public constant WITHDRAW_ALL = type(uint256).max;
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ------------------------------------------------------------------ types
    struct Mandate {
        address owner;
        address agent;
        bytes32 policyCommitment;
        bytes32 spendAccumulator;
        bytes32 keystoreRoot;
        uint64 keystoreEpoch;
        uint64 keystoreNonce;
        uint64 paymentCount;
        bool revoked;
        bool exists;
        bool paused;
        address guardian;
    }

    /// @notice Opening of the private policy. Never stored.
    struct PolicyOpening {
        uint256 perTxCap;
        uint256 dailyCap;
        uint256 epochCap;
        bytes32 allowlistRoot;
        bytes32 aspRoot;
        uint64 expiry;
        bytes32 salt;
    }

    /// @notice Opening of the stored epoch spend accumulator. Never stored in plaintext.
    struct SpendOpening {
        uint64 epoch;
        uint64 day;
        uint256 spentToday;
        uint256 spentEpoch;
        bytes32 salt;
    }

    struct PaymentWitness {
        PolicyOpening policy;
        SpendOpening previousSpend;
        bytes32 nextSpendSalt;
        bytes32 recipientMetaId;
        bytes32[] allowlistProof;
        uint256 allowlistIndex;
        bytes32[] aspProof;
        uint256 aspIndex;
        address payable recipient;
        uint256 amount;
        bytes32 paymentNonce;
        uint64 keystoreEpoch;
        uint64 keystoreNonce;
        bytes32 keystoreRoot;
        bytes agentSignature;
    }

    // ------------------------------------------------------------------ storage
    address public immutable ASP_PUBLISHER;
    uint256 public immutable ASP_ROOT_MAX_AGE;

    bytes32 public currentAspRoot;
    uint64 public aspRootUpdatedAt;
    uint64 public aspRootVersion;

    mapping(bytes32 => Mandate) private _mandates;
    mapping(bytes32 => uint256) public mandateBalance;
    mapping(bytes32 => bool) public nullifierUsed;
    mapping(address => uint256) public ownerMandateCount;

    uint256 private _lock = 1;

    /// @notice Publication time of every root the ASP publisher has published (0 = never published).
    mapping(bytes32 => uint64) public aspRootPublishedAt;

    // ------------------------------------------------------------------ events
    event MandateRegistered(
        bytes32 indexed mandateId,
        address indexed owner,
        address indexed agent,
        bytes32 policyCommitment,
        bytes32 spendAccumulator,
        bytes32 keystoreRoot
    );
    event MandateFunded(bytes32 indexed mandateId, address indexed from, uint256 amount, uint256 balance);
    event AspRootUpdated(bytes32 indexed aspRoot, uint64 version, uint64 updatedAt);
    event PolicyCommitmentUpdated(bytes32 indexed mandateId, bytes32 policyCommitment);
    /// @dev amount is public anyway because the native transfer is public; caps and meta ids are not logged.
    event MandatePaymentExecuted(
        bytes32 indexed mandateId,
        bytes32 indexed nullifier,
        address indexed recipient,
        uint256 amount,
        bytes32 newSpendAccumulator,
        uint64 keystoreEpoch
    );
    event MandateRevoked(bytes32 indexed mandateId, uint64 keystoreEpoch, uint64 keystoreNonce);
    event KeystoreRootRotated(bytes32 indexed mandateId, bytes32 newKeystoreRoot, uint64 keystoreEpoch, uint64 keystoreNonce);
    event MandateWithdrawn(bytes32 indexed mandateId, address indexed to, uint256 amount);
    event GuardianSet(bytes32 indexed mandateId, address indexed guardian);
    event MandatePausedBy(bytes32 indexed mandateId, address indexed by);
    event MandateUnpaused(bytes32 indexed mandateId, uint64 keystoreEpoch, uint64 keystoreNonce);

    // ------------------------------------------------------------------ errors
    error NotOwner();
    error NotAspPublisher();
    error MandateExists();
    error UnknownMandate();
    error ZeroValue();
    error ZeroAddress();
    error BadCommitment();
    error MandateIsRevoked();
    error MandateExpired();
    error StaleKeystoreEpoch();
    error KeystoreRootMismatch();
    error BadAgentSignature();
    error PolicyMismatch();
    error SpendAccumulatorMismatch();
    error OverPerTxCap();
    error OverDailyCap();
    error OverEpochCap();
    error RecipientNotAllowed();
    error BadMerkleProof();
    error StaleAspRoot();
    error AspRootNotInPolicy();
    error RecipientNotInnocent();
    error NullifierUsed();
    error InsufficientMandateBalance();
    error TransferFailed();
    error Reentrant();
    error BadParameter();
    error NotOwnerOrGuardian();
    error MandatePaused();
    error NotPaused();
    error UnexpectedMandateIndex();

    constructor(address aspPublisher, uint256 aspRootMaxAge) {
        if (aspPublisher == address(0) || aspRootMaxAge == 0) revert BadParameter();
        ASP_PUBLISHER = aspPublisher;
        ASP_ROOT_MAX_AGE = aspRootMaxAge;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrant();
        _lock = 2;
        _;
        _lock = 1;
    }

    // ------------------------------------------------------------------ ASP root
    function setAspRoot(bytes32 aspRoot) external {
        if (msg.sender != ASP_PUBLISHER) revert NotAspPublisher();
        if (aspRoot == bytes32(0)) revert BadCommitment();
        currentAspRoot = aspRoot;
        aspRootUpdatedAt = uint64(block.timestamp);
        aspRootPublishedAt[aspRoot] = uint64(block.timestamp);
        aspRootVersion += 1;
        emit AspRootUpdated(aspRoot, aspRootVersion, uint64(block.timestamp));
    }

    function aspRootFresh() public view returns (bool) {
        return currentAspRoot != bytes32(0) && block.timestamp <= uint256(aspRootUpdatedAt) + ASP_ROOT_MAX_AGE;
    }

    /// @notice True if `aspRoot` was published by the ASP publisher no more than ASP_ROOT_MAX_AGE ago.
    ///         Every root published within the window is accepted, so a republish (or a burst of them)
    ///         cannot evict a recent root and halt mandates pinned to it.
    function aspRootValid(bytes32 aspRoot) public view returns (bool) {
        uint256 at = aspRootPublishedAt[aspRoot];
        return aspRoot != bytes32(0) && at != 0 && block.timestamp <= at + ASP_ROOT_MAX_AGE;
    }

    // ------------------------------------------------------------------ mandate lifecycle
    function computeMandateId(address owner, uint256 ownerIndex) public pure returns (bytes32) {
        return keccak256(abi.encode(MANDATE_ID_DOMAIN, owner, ownerIndex));
    }

    /// @notice Registers a mandate at `expectedIndex`. Only commitments are stored.
    ///         Checking `expectedIndex` prevents concurrent registrations from being reordered
    ///         into a different `mandateId` whose `initialSpendAccumulator` could never be opened.
    function registerMandate(
        address agent,
        bytes32 policyCommitment,
        bytes32 initialSpendAccumulator,
        bytes32 keystoreRoot,
        uint256 expectedIndex
    ) external payable returns (bytes32 mandateId) {
        if (agent == address(0)) revert ZeroAddress();
        if (policyCommitment == bytes32(0) || initialSpendAccumulator == bytes32(0) || keystoreRoot == bytes32(0)) {
            revert BadCommitment();
        }
        uint256 idx = ownerMandateCount[msg.sender];
        if (idx != expectedIndex) revert UnexpectedMandateIndex();
        ownerMandateCount[msg.sender] = idx + 1;
        mandateId = computeMandateId(msg.sender, idx);
        _mandates[mandateId] = Mandate({
            owner: msg.sender,
            agent: agent,
            policyCommitment: policyCommitment,
            spendAccumulator: initialSpendAccumulator,
            keystoreRoot: keystoreRoot,
            keystoreEpoch: 1,
            keystoreNonce: 0,
            paymentCount: 0,
            revoked: false,
            exists: true,
            paused: false,
            guardian: address(0)
        });
        mandateBalance[mandateId] = msg.value;
        emit MandateRegistered(mandateId, msg.sender, agent, policyCommitment, initialSpendAccumulator, keystoreRoot);
        if (msg.value != 0) emit MandateFunded(mandateId, msg.sender, msg.value, msg.value);
    }

    function fundMandate(bytes32 mandateId) external payable {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.value == 0) revert ZeroValue();
        uint256 bal = mandateBalance[mandateId] + msg.value;
        mandateBalance[mandateId] = bal;
        emit MandateFunded(mandateId, msg.sender, msg.value, bal);
    }

    /// @notice Owner replaces the private policy (for example after the ASP publishes a new root).
    ///         Bumps the keystore nonce (not the epoch): every witness signed before the update is
    ///         invalid, while the epoch spend budget carries over.
    function updatePolicyCommitment(bytes32 mandateId, bytes32 newPolicyCommitment) external {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.sender != m.owner) revert NotOwner();
        if (m.revoked) revert MandateIsRevoked();
        if (newPolicyCommitment == bytes32(0)) revert BadCommitment();
        m.policyCommitment = newPolicyCommitment;
        m.keystoreNonce += 1;
        emit PolicyCommitmentUpdated(mandateId, newPolicyCommitment);
    }

    /// @notice Instant kill switch: permanently revokes the mandate and bumps epoch and nonce.
    function revokeMandate(bytes32 mandateId) external {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.sender != m.owner) revert NotOwner();
        if (m.revoked) revert MandateIsRevoked();
        m.revoked = true;
        m.keystoreEpoch += 1;
        m.keystoreNonce += 1;
        emit MandateRevoked(mandateId, m.keystoreEpoch, m.keystoreNonce);
    }

    /// @notice Rotates the keystore root: bumps epoch and nonce so every earlier witness is invalid.
    ///         Optionally installs a new agent signing key (address(0) keeps the current one).
    function rotateKeystoreRoot(bytes32 mandateId, bytes32 newKeystoreRoot, address newAgent) external {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.sender != m.owner) revert NotOwner();
        if (m.revoked) revert MandateIsRevoked();
        if (newKeystoreRoot == bytes32(0)) revert BadCommitment();
        m.keystoreRoot = newKeystoreRoot;
        if (newAgent != address(0)) m.agent = newAgent;
        m.keystoreEpoch += 1;
        m.keystoreNonce += 1;
        emit KeystoreRootRotated(mandateId, newKeystoreRoot, m.keystoreEpoch, m.keystoreNonce);
    }

    /// @notice Owner sets (or clears with address(0)) a guardian that can only pause the mandate.
    ///         The guardian should be a key the agent never sees, for example a monitoring service.
    function setGuardian(bytes32 mandateId, address guardian) external {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.sender != m.owner) revert NotOwner();
        if (m.revoked) revert MandateIsRevoked();
        m.guardian = guardian;
        emit GuardianSet(mandateId, guardian);
    }

    /// @notice Owner or guardian pauses payments. A single flag write, so it is as cheap as possible
    ///         to land; it does not remove mempool ordering risk (see README).
    function pauseMandate(bytes32 mandateId) external {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.sender != m.owner && (msg.sender != m.guardian || m.guardian == address(0))) {
            revert NotOwnerOrGuardian();
        }
        if (m.revoked) revert MandateIsRevoked();
        m.paused = true;
        emit MandatePausedBy(mandateId, msg.sender);
    }

    /// @notice Owner resumes a paused mandate. Bumps the keystore nonce, so every witness signed before
    ///         the resume is invalid. The epoch is kept, so the epoch spend budget does not restart:
    ///         a pause and resume cycle never hands the same agent key a fresh epoch cap.
    function unpauseMandate(bytes32 mandateId) external {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.sender != m.owner) revert NotOwner();
        if (m.revoked) revert MandateIsRevoked();
        if (!m.paused) revert NotPaused();
        m.paused = false;
        m.keystoreNonce += 1;
        emit MandateUnpaused(mandateId, m.keystoreEpoch, m.keystoreNonce);
    }

    /// @notice Owner withdraws funds from a mandate (full exit after a kill switch, or partial).
    ///         Passing `WITHDRAW_ALL` withdraws whatever balance remains at execution time so an exit
    ///         submitted alongside a kill switch cannot revert due to a payment ordered before it.
    function withdrawMandate(bytes32 mandateId, address payable to, uint256 amount) external nonReentrant {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();
        if (msg.sender != m.owner) revert NotOwner();
        if (to == address(0)) revert ZeroAddress();
        uint256 bal = mandateBalance[mandateId];
        if (amount == WITHDRAW_ALL) amount = bal;
        if (amount == 0) revert ZeroValue();
        if (amount > bal) revert InsufficientMandateBalance();
        mandateBalance[mandateId] = bal - amount;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit MandateWithdrawn(mandateId, to, amount);
    }

    // ------------------------------------------------------------------ views
    function getMandate(bytes32 mandateId) external view returns (Mandate memory) {
        return _mandates[mandateId];
    }

    // ------------------------------------------------------------------ hashing helpers
    function hashPolicy(PolicyOpening memory p) public pure returns (bytes32) {
        return keccak256(
            abi.encode(POLICY_DOMAIN, p.perTxCap, p.dailyCap, p.epochCap, p.allowlistRoot, p.aspRoot, uint256(p.expiry), p.salt)
        );
    }

    function hashSpend(bytes32 mandateId, SpendOpening memory s) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                SPEND_DOMAIN,
                mandateId,
                uint256(s.epoch),
                uint256(s.day),
                s.spentToday,
                s.spentEpoch,
                s.salt
            )
        );
    }

    /// @notice Allowlist leaf over the pair (meta-address id, payee address). Binding the payee here is
    ///         what stops a rogue agent from naming an allowlisted meta id and paying any address.
    function allowlistLeaf(bytes32 recipientMetaId, address recipient) public pure returns (bytes32) {
        return keccak256(abi.encode(ALLOWLIST_LEAF_DOMAIN, recipientMetaId, recipient));
    }

    function aspLeaf(bytes32 recipientMetaId) public pure returns (bytes32) {
        return keccak256(abi.encode(ASP_LEAF_DOMAIN, recipientMetaId));
    }

    function computeNullifier(bytes32 mandateId, uint64 epoch, bytes32 paymentNonce) public pure returns (bytes32) {
        return keccak256(abi.encode(NULLIFIER_DOMAIN, mandateId, uint256(epoch), paymentNonce));
    }

    /// @notice Digest the agent authorizes. The agent signs `signedPaymentHash(digest)`, not the digest itself.
    function paymentDigest(
        bytes32 mandateId,
        PaymentWitness calldata w,
        bytes32 nullifier,
        bytes32 nextSpendAccumulator
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                PAYMENT_DOMAIN,
                block.chainid,
                address(this),
                mandateId,
                w.recipient,
                w.recipientMetaId,
                w.amount,
                nullifier,
                nextSpendAccumulator,
                uint256(w.keystoreEpoch),
                uint256(w.keystoreNonce),
                w.keystoreRoot
            )
        );
    }

    /// @notice Hash the agent key actually signs: EIP-191 version 0x00 ("data with intended validator"),
    ///         `keccak256(0x19 || 0x00 || address(this) || digest)`. A generic `personal_sign` (0x45)
    ///         or EIP-712 (0x01) signature from the same key can never match it.
    function signedPaymentHash(bytes32 digest) public view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), address(this), digest));
    }

    function verifyMerkle(bytes32 root, bytes32 leaf, uint256 index, bytes32[] calldata proof)
        public
        pure
        returns (bool)
    {
        if (proof.length != TREE_DEPTH) return false;
        if (index >= (1 << TREE_DEPTH)) return false;
        bytes32 computed = leaf;
        for (uint256 i = 0; i < TREE_DEPTH; i++) {
            bytes32 sibling = proof[i];
            if ((index >> i) & 1 == 0) {
                computed = keccak256(abi.encodePacked(computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(sibling, computed));
            }
        }
        return computed == root;
    }

    // ------------------------------------------------------------------ execution
    /// @notice Executes a private agent payment if the mandate witness satisfies (a)-(e).
    function executeMandatePayment(bytes32 mandateId, PaymentWitness calldata w)
        external
        nonReentrant
        returns (bytes32 nullifier)
    {
        Mandate storage m = _mandates[mandateId];
        if (!m.exists) revert UnknownMandate();

        // (d) active, non-revoked, current keystore epoch / nonce / root
        if (m.revoked) revert MandateIsRevoked();
        if (m.paused) revert MandatePaused();
        if (w.keystoreEpoch != m.keystoreEpoch || w.keystoreNonce != m.keystoreNonce) revert StaleKeystoreEpoch();
        if (w.keystoreRoot != m.keystoreRoot) revert KeystoreRootMismatch();
        if (w.amount == 0) revert ZeroValue();
        if (w.recipient == address(0)) revert ZeroAddress();

        // policy opening must match the stored commitment
        PolicyOpening calldata p = w.policy;
        if (hashPolicy(p) != m.policyCommitment) revert PolicyMismatch();
        if (block.timestamp > p.expiry) revert MandateExpired();

        // spend accumulator opening must match the stored commitment
        SpendOpening calldata prev = w.previousSpend;
        if (hashSpend(mandateId, prev) != m.spendAccumulator) revert SpendAccumulatorMismatch();

        // (a) caps
        if (w.amount > p.perTxCap) revert OverPerTxCap();
        uint64 today = uint64(block.timestamp / DAY);
        uint256 spentToday = prev.day == today ? prev.spentToday : 0;
        uint256 spentEpoch = prev.epoch == m.keystoreEpoch ? prev.spentEpoch : 0;
        if (spentToday + w.amount > p.dailyCap) revert OverDailyCap();
        if (spentEpoch + w.amount > p.epochCap) revert OverEpochCap();

        // (b) private allowlist membership
        if (w.allowlistProof.length != TREE_DEPTH) revert BadMerkleProof();
        if (!verifyMerkle(p.allowlistRoot, allowlistLeaf(w.recipientMetaId, w.recipient), w.allowlistIndex, w.allowlistProof)) {
            revert RecipientNotAllowed();
        }

        // (c) ASP Proof-of-Innocence root validity and membership
        if (!aspRootValid(p.aspRoot)) revert StaleAspRoot();
        if (w.aspProof.length != TREE_DEPTH) revert BadMerkleProof();
        if (!verifyMerkle(p.aspRoot, aspLeaf(w.recipientMetaId), w.aspIndex, w.aspProof)) {
            revert RecipientNotInnocent();
        }

        // (e) replay-proof nullifier
        nullifier = computeNullifier(mandateId, m.keystoreEpoch, w.paymentNonce);
        if (nullifierUsed[nullifier]) revert NullifierUsed();

        // new accumulator
        bytes32 nextAcc = hashSpend(
            mandateId,
            SpendOpening({
                epoch: m.keystoreEpoch,
                day: today,
                spentToday: spentToday + w.amount,
                spentEpoch: spentEpoch + w.amount,
                salt: w.nextSpendSalt
            })
        );

        // agent authorization, bound to chain, vault, epoch, nonce, root and the new accumulator
        bytes32 digest = paymentDigest(mandateId, w, nullifier, nextAcc);
        if (_recover(signedPaymentHash(digest), w.agentSignature) != m.agent) revert BadAgentSignature();

        uint256 bal = mandateBalance[mandateId];
        if (w.amount > bal) revert InsufficientMandateBalance();

        // effects
        nullifierUsed[nullifier] = true;
        m.spendAccumulator = nextAcc;
        m.paymentCount += 1;
        mandateBalance[mandateId] = bal - w.amount;

        // interaction
        // slither-disable-next-line arbitrary-send-eth -- recipient is a leaf of the owner-committed allowlist (b)
        (bool ok,) = w.recipient.call{value: w.amount}("");
        if (!ok) revert TransferFailed();

        emit MandatePaymentExecuted(mandateId, nullifier, w.recipient, w.amount, nextAcc, m.keystoreEpoch);
    }

    /// @dev Strict 65-byte r||s||v recovery over an already wrapped hash. Rejects high-s and every v other than 27 or 28.
    function _recover(bytes32 hash, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (uint256(s) > SECP256K1_HALF_N) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(hash, v, r, s);
    }
}
