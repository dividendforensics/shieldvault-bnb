// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title ShieldVaultPool
 * @notice Minimal on-chain anchor for ShieldVault BNB shielded payroll & Privacy Pools
 *         association-set proofs on BNB Smart Chain Testnet (Chain ID 97).
 *
 *         Privacy model:
 *         - On-chain observers see ONLY opaque note commitments, Merkle roots,
 *           association-set roots, and spent nullifiers.
 *         - Individual recipient identities, AnomaPay pay-addresses, and split
 *           amounts never touch chain storage or calldata.
 *         - Auditors verify single-recipient or aggregate payouts off-chain using
 *           selective-disclosure viewing keys anchored via anchorAuditReceipt().
 */
contract ShieldVaultPool {
    error Unauthorized();
    error InvalidCommitment();
    error InvalidMerkleRoot();
    error InvalidAssociationSet();
    error NullifierAlreadySpent(bytes32 nullifier);
    error ReceiptAlreadyAnchored(bytes32 receiptHash);

    address public immutable poolOperator;
    bytes32 public merkleRoot;
    bytes32 public associationSetRoot;
    uint256 public noteCount;

    mapping(bytes32 => bool) public knownRoots;
    mapping(bytes32 => bool) public knownAssociationRoots;
    mapping(bytes32 => bool) public nullifiers;
    mapping(bytes32 => bool) public anchoredReceipts;

    event CommitmentDeposited(
        bytes32 indexed commitment,
        uint256 indexed leafIndex,
        bytes32 newMerkleRoot
    );
    event AssociationSetUpdated(bytes32 indexed newAssociationSetRoot, string cleanSetId);
    event ShieldedNoteClaimed(
        bytes32 indexed nullifier,
        bytes32 indexed merkleRootUsed,
        bytes32 indexed associationRootUsed,
        address relayerRecipient
    );
    event AuditReceiptAnchored(bytes32 indexed receiptHash, bytes32 indexed merkleRootRef);

    modifier onlyOperator() {
        if (msg.sender != poolOperator) revert Unauthorized();
        _;
    }

    constructor(bytes32 initialMerkleRoot, bytes32 initialAssociationSetRoot) {
        poolOperator = msg.sender;
        merkleRoot = initialMerkleRoot;
        associationSetRoot = initialAssociationSetRoot;
        knownRoots[initialMerkleRoot] = true;
        knownAssociationRoots[initialAssociationSetRoot] = true;
    }

    /// @notice Registers a new opaque shielded note commitment and updates the pool root.
    function depositCommitment(
        bytes32 commitment,
        bytes32 newMerkleRoot
    ) external onlyOperator {
        if (commitment == bytes32(0)) revert InvalidCommitment();
        if (newMerkleRoot == bytes32(0)) revert InvalidMerkleRoot();

        uint256 idx = noteCount;
        noteCount = idx + 1;
        merkleRoot = newMerkleRoot;
        knownRoots[newMerkleRoot] = true;

        emit CommitmentDeposited(commitment, idx, newMerkleRoot);
    }

    /// @notice Publishes a new Privacy Pools clean-provenance association set root.
    function updateAssociationSetRoot(
        bytes32 newAssociationSetRoot,
        string calldata cleanSetId
    ) external onlyOperator {
        if (newAssociationSetRoot == bytes32(0)) revert InvalidAssociationSet();
        associationSetRoot = newAssociationSetRoot;
        knownAssociationRoots[newAssociationSetRoot] = true;
        emit AssociationSetUpdated(newAssociationSetRoot, cleanSetId);
    }

    /// @notice Consumes a unique nullifier after verifying pool and clean-set root membership.
    ///         Prevents double-spend replay attacks deterministically.
    function withdrawWithNullifier(
        bytes32 nullifier,
        bytes32 rootUsed,
        bytes32 assocRootUsed,
        address recipient
    ) external {
        if (!knownRoots[rootUsed]) revert InvalidMerkleRoot();
        if (!knownAssociationRoots[assocRootUsed]) revert InvalidAssociationSet();
        if (nullifiers[nullifier]) revert NullifierAlreadySpent(nullifier);

        nullifiers[nullifier] = true;

        emit ShieldedNoteClaimed(nullifier, rootUsed, assocRootUsed, recipient);
    }

    /// @notice Anchors a selective-disclosure viewing-key receipt hash without revealing salaries.
    function anchorAuditReceipt(
        bytes32 receiptHash,
        bytes32 merkleRootRef
    ) external {
        if (!knownRoots[merkleRootRef]) revert InvalidMerkleRoot();
        if (anchoredReceipts[receiptHash]) revert ReceiptAlreadyAnchored(receiptHash);

        anchoredReceipts[receiptHash] = true;
        emit AuditReceiptAnchored(receiptHash, merkleRootRef);
    }
}
