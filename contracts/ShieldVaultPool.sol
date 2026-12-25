// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBEP20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/**
 * @title ShieldVaultPool
 * @notice Real BEP-20 custody pool for ShieldVault BNB v4.1 featuring:
 *         1. Real BEP-20 USDT deposit/withdrawal custody with balance-delta verification,
 *            onlyOperator batch deposits, duplicate-root rejection, and per-batch rootBalance cap.
 *         2. On-chain binary SHA-256 Merkle root computation (EVM precompile 0x02),
 *            identical byte-for-byte to TypeScript and Python (sha256(left || right)).
 *         3. On-chain Merkle inclusion proof + strict active Privacy Pools Association-Set root
 *            (updating associationSetRoot immediately revokes prior roots against sanction replay).
 *         4. On-chain EIP-712 claimAuthority signature verification bound directly to the
 *            shielded leaf (prevents permissionless nullifier griefing & recipient front-running).
 *         5. Strict ReentrancyGuard & onlyOperator receipt/deposit/association governance.
 *
 *         Honest cryptographic scope note:
 *         - Full secp256k1 64-bit Chaum-Pedersen range proofs, Schnorr balance conservation,
 *           and Anoma ARM Rust-WASM Resource/Ciphertext/ActionTree checks are executed
 *           off-chain (verified by TS === Python differential oracle).
 *         - On-chain payout amounts are bounded by both poolBalance and per-batch rootBalance[rootUsed],
 *           and authorized by EIP-712 claimAuthority bound inside each committed leaf
 *           (no Groth16/RISC0 verifier on-chain yet).
 */
contract ShieldVaultPool {
    error Unauthorized();
    error InvalidToken();
    error InvalidAmount();
    error InvalidLeaves();
    error InvalidMerkleRoot();
    error DuplicateMerkleRoot();
    error InvalidMerkleProof();
    error InvalidAssociationSet();
    error InvalidAssociationProof();
    error InvalidProofHash();
    error InvalidRecipient();
    error InvalidClaimSignature();
    error InsufficientPoolBalance();
    error InsufficientRootBalance();
    error NullifierAlreadySpent(bytes32 nullifier);
    error ReceiptAlreadyAnchored(bytes32 receiptHash);
    error TransferFailed();
    error Reentrancy();

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant CLAIM_NOTE_TYPEHASH =
        keccak256(
            "ClaimNote(bytes32 noteCommitment,bytes32 nullifier,address recipient,uint256 amount,bytes32 rootUsed,bytes32 assocRootUsed)"
        );
    bytes32 private constant SECP256K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    IBEP20Minimal public immutable token;
    address public immutable poolOperator;
    bytes32 public immutable domainSeparator;

    bytes32 public merkleRoot;
    bytes32 public associationSetRoot;
    bytes32 public latestBalanceProofHash;
    bytes32 public latestRangeProofsHash;
    bytes32 public latestArmActionTreeRoot;

    uint256 public noteCount;
    uint256 public poolBalance;
    uint256 public totalDeposited;
    uint256 public totalClaimed;

    uint256 private _locked = 1;

    mapping(bytes32 => bool) public knownRoots;
    mapping(bytes32 => uint256) public rootBalance;
    mapping(bytes32 => bool) public nullifiers;
    mapping(bytes32 => bool) public anchoredReceipts;
    mapping(bytes32 => bytes32) public rootToBalanceProofHash;
    mapping(bytes32 => bytes32) public rootToRangeProofsHash;
    mapping(bytes32 => bytes32) public rootToArmActionRoot;

    event BatchDeposited(
        bytes32 indexed merkleRoot,
        bytes32 indexed associationSetRoot,
        bytes32 indexed balanceProofHash,
        bytes32 rangeProofsHash,
        bytes32 armActionTreeRoot,
        uint256 leafCount,
        uint256 totalAmount
    );
    event AssociationSetUpdated(bytes32 indexed newAssociationSetRoot, string cleanSetId);
    event ShieldedNoteClaimed(
        bytes32 indexed nullifier,
        bytes32 indexed merkleRootUsed,
        bytes32 indexed associationRootUsed,
        address recipient,
        uint256 amount
    );
    event AuditReceiptAnchored(bytes32 indexed receiptHash, bytes32 indexed merkleRootRef);

    modifier onlyOperator() {
        if (msg.sender != poolOperator) revert Unauthorized();
        _;
    }

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(address tokenAddress) {
        if (tokenAddress == address(0)) revert InvalidToken();
        token = IBEP20Minimal(tokenAddress);
        poolOperator = msg.sender;
        domainSeparator = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("ShieldVaultPool")),
                keccak256(bytes("4")),
                block.chainid,
                address(this)
            )
        );
    }

    /// @notice Computes the exact binary SHA-256 Merkle root on-chain.
    ///         Odd nodes are duplicated symmetrically: sha256(abi.encodePacked(left, right)).
    function computeMerkleRoot(bytes32[] memory leaves) public pure returns (bytes32) {
        uint256 len = leaves.length;
        if (len == 0) revert InvalidLeaves();
        if (len == 1) return leaves[0];

        bytes32[] memory current = leaves;
        while (current.length > 1) {
            uint256 nextLen = (current.length + 1) / 2;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i = 0; i < current.length; i += 2) {
                bytes32 left = current[i];
                bytes32 right = (i + 1 < current.length) ? current[i + 1] : left;
                next[i / 2] = sha256(abi.encodePacked(left, right));
            }
            current = next;
        }
        return current[0];
    }

    /// @notice Verifies a binary SHA-256 Merkle inclusion proof using a leaf-index bitmask
    ///         (bit i == 1 means sibling is on the left; bit i == 0 means sibling is on the right).
    function verifyMerkleProof(
        bytes32 leaf,
        bytes32[] calldata proof,
        uint256 leafIndex,
        bytes32 expectedRoot
    ) public pure returns (bool) {
        bytes32 acc = leaf;
        uint256 idx = leafIndex;
        for (uint256 i = 0; i < proof.length; i++) {
            if ((idx & 1) == 1) {
                acc = sha256(abi.encodePacked(proof[i], acc));
            } else {
                acc = sha256(abi.encodePacked(acc, proof[i]));
            }
            idx >>= 1;
        }
        return acc == expectedRoot;
    }

    /// @notice Deposits REAL BEP-20 tokens into the shielded pool and computes the Merkle root on-chain.
    ///         Restricted to poolOperator to prevent permissionless root/ASP injection & pool draining.
    function depositBatch(
        bytes32[] calldata leaves,
        bytes32 newAssociationRoot,
        bytes32 balanceProofHash,
        bytes32 rangeProofsHash,
        bytes32 armActionTreeRoot,
        uint256 totalAmount
    ) external onlyOperator nonReentrant returns (bytes32 computedRoot) {
        if (leaves.length == 0 || leaves.length > 64) revert InvalidLeaves();
        if (totalAmount == 0 || totalAmount > type(uint64).max) revert InvalidAmount();
        if (newAssociationRoot == bytes32(0)) revert InvalidAssociationSet();
        if (balanceProofHash == bytes32(0) || rangeProofsHash == bytes32(0) || armActionTreeRoot == bytes32(0)) {
            revert InvalidProofHash();
        }

        for (uint256 i = 0; i < leaves.length; i++) {
            if (leaves[i] == bytes32(0)) revert InvalidLeaves();
        }

        // Compute root ON-CHAIN — never blindly trust an operator-supplied Merkle root!
        bytes32[] memory memLeaves = new bytes32[](leaves.length);
        for (uint256 i = 0; i < leaves.length; i++) {
            memLeaves[i] = leaves[i];
        }
        computedRoot = computeMerkleRoot(memLeaves);
        if (knownRoots[computedRoot]) revert DuplicateMerkleRoot();

        // Safe BEP-20 pull with exact balance-delta verification (rejects fee-on-transfer/fake returns)
        uint256 beforeBal = token.balanceOf(address(this));
        _safeTransferFrom(msg.sender, address(this), totalAmount);
        uint256 afterBal = token.balanceOf(address(this));
        if (afterBal < beforeBal || (afterBal - beforeBal) != totalAmount) revert TransferFailed();

        merkleRoot = computedRoot;
        associationSetRoot = newAssociationRoot;
        latestBalanceProofHash = balanceProofHash;
        latestRangeProofsHash = rangeProofsHash;
        latestArmActionTreeRoot = armActionTreeRoot;

        noteCount += leaves.length;
        poolBalance += totalAmount;
        totalDeposited += totalAmount;

        knownRoots[computedRoot] = true;
        rootBalance[computedRoot] = totalAmount;
        rootToBalanceProofHash[computedRoot] = balanceProofHash;
        rootToRangeProofsHash[computedRoot] = rangeProofsHash;
        rootToArmActionRoot[computedRoot] = armActionTreeRoot;

        emit BatchDeposited(
            computedRoot,
            newAssociationRoot,
            balanceProofHash,
            rangeProofsHash,
            armActionTreeRoot,
            leaves.length,
            totalAmount
        );
    }

    /// @notice Updates the active clean-provenance Privacy Pools association-set root.
    ///         Replaces the active root so prior pre-sanction roots cannot be replayed.
    function updateAssociationSetRoot(
        bytes32 newAssociationSetRoot,
        string calldata cleanSetId
    ) external onlyOperator {
        if (newAssociationSetRoot == bytes32(0)) revert InvalidAssociationSet();
        associationSetRoot = newAssociationSetRoot;
        emit AssociationSetUpdated(newAssociationSetRoot, cleanSetId);
    }

    /// @notice Claims REAL BEP-20 tokens with:
    ///         - leaf == sha256(abi.encodePacked(noteCommitment, claimAuthority))
    ///         - on-chain pool Merkle inclusion proof
    ///         - on-chain Privacy Pools association-set inclusion proof
    ///         - on-chain EIP-712 signature from claimAuthority (blocks griefing & front-running)
    ///         - strict nullifier replay protection
    function claimShieldedNote(
        bytes32 noteCommitment,
        bytes32 nullifier,
        address claimAuthority,
        address recipient,
        uint256 amount,
        bytes32 rootUsed,
        bytes32[] calldata merkleProof,
        uint256 leafIndex,
        bytes32 assocRootUsed,
        bytes32[] calldata assocProof,
        uint256 assocIndex,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        if (recipient == address(0)) revert InvalidRecipient();
        if (claimAuthority == address(0)) revert InvalidClaimSignature();
        if (nullifiers[nullifier]) revert NullifierAlreadySpent(nullifier);
        if (!knownRoots[rootUsed]) revert InvalidMerkleRoot();
        if (assocRootUsed != associationSetRoot) revert InvalidAssociationSet();
        if (amount == 0 || amount > poolBalance) revert InsufficientPoolBalance();
        if (amount > rootBalance[rootUsed]) revert InsufficientRootBalance();

        // Bind claimAuthority cryptographically inside the deposited leaf
        bytes32 boundLeaf = sha256(abi.encodePacked(noteCommitment, claimAuthority));
        if (!verifyMerkleProof(boundLeaf, merkleProof, leafIndex, rootUsed)) revert InvalidMerkleProof();
        if (!verifyMerkleProof(boundLeaf, assocProof, assocIndex, assocRootUsed)) revert InvalidAssociationProof();

        // Reject malleable high-s signatures & verify EIP-712 authorization from claimAuthority
        if (s > SECP256K1_HALF_N || (v != 27 && v != 28)) revert InvalidClaimSignature();
        bytes32 structHash = keccak256(
            abi.encode(
                CLAIM_NOTE_TYPEHASH,
                noteCommitment,
                nullifier,
                recipient,
                amount,
                rootUsed,
                assocRootUsed
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0) || signer != claimAuthority) revert InvalidClaimSignature();

        // Effects before interaction
        nullifiers[nullifier] = true;
        rootBalance[rootUsed] -= amount;
        poolBalance -= amount;
        totalClaimed += amount;

        _safeTransfer(recipient, amount);

        emit ShieldedNoteClaimed(nullifier, rootUsed, assocRootUsed, recipient, amount);
    }

    /// @notice Anchors an operator-signed selective-disclosure audit receipt hash.
    function anchorAuditReceipt(
        bytes32 receiptHash,
        bytes32 merkleRootRef
    ) external onlyOperator {
        if (!knownRoots[merkleRootRef]) revert InvalidMerkleRoot();
        if (anchoredReceipts[receiptHash]) revert ReceiptAlreadyAnchored(receiptHash);

        anchoredReceipts[receiptHash] = true;
        emit AuditReceiptAnchored(receiptHash, merkleRootRef);
    }

    function _safeTransfer(address to, uint256 amount) internal {
        (bool ok, bytes memory ret) = address(token).call(
            abi.encodeWithSelector(IBEP20Minimal.transfer.selector, to, amount)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    function _safeTransferFrom(address from, address to, uint256 amount) internal {
        (bool ok, bytes memory ret) = address(token).call(
            abi.encodeWithSelector(IBEP20Minimal.transferFrom.selector, from, to, amount)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
