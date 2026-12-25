// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../MockBEP20USDT.sol";
import "../ShieldVaultPool.sol";

interface VmAudit {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
}

/**
 * AFTER-FIX regression suite for ShieldVaultPool v4.2.0.
 * Every previously reproducible P0/P1 exploit MUST now revert deterministically,
 * and multi-batch deposits MUST preserve prior batches' active association-set roots.
 */
contract AuditTest {
    VmAudit private constant vm = VmAudit(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant CLAIM_SK_0 = 0xA11CE;
    uint256 private constant CLAIM_SK_1 = 0xB0B;

    MockBEP20USDT private usdt;
    ShieldVaultPool private pool;
    address private auth0;
    address private auth1;
    address private recipient = address(0x123456);

    bytes32 private note0 = sha256("audit-note-0");
    bytes32 private note1 = sha256("audit-note-1");
    bytes32 private nf0 = sha256("audit-nf-0");
    bytes32 private nf1 = sha256("audit-nf-1");
    bytes32 private balProof = sha256("bal-proof");
    bytes32 private rangeProof = sha256("range-proof");
    bytes32 private armRoot = sha256("arm-root");

    uint256 private constant AMT_0 = 8_500_000_000;
    uint256 private constant AMT_1 = 6_500_000_000;

    function setUp() public {
        usdt = new MockBEP20USDT();
        pool = new ShieldVaultPool(address(usdt));
        auth0 = vm.addr(CLAIM_SK_0);
        auth1 = vm.addr(CLAIM_SK_1);
        usdt.mint(address(this), 100_000_000_000);
        usdt.approve(address(pool), type(uint256).max);
    }

    function _boundLeaf(bytes32 note, address auth, uint256 amt, bytes32 nf) internal pure returns (bytes32) {
        bytes32 nfHash = sha256(abi.encodePacked(nf));
        return sha256(abi.encodePacked(note, auth, amt, nfHash));
    }

    function _sign(
        uint256 sk,
        bytes32 noteCommitment,
        bytes32 nullifier,
        address to,
        uint256 amount,
        bytes32 rootUsed,
        bytes32 assocRootUsed
    ) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(
            abi.encode(pool.CLAIM_NOTE_TYPEHASH(), noteCommitment, nullifier, to, amount, rootUsed, assocRootUsed)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", pool.domainSeparator(), structHash));
        return vm.sign(sk, digest);
    }

    function _depositBatchA() internal returns (bytes32 rootA, bytes32 leaf0, bytes32 leaf1) {
        leaf0 = _boundLeaf(note0, auth0, AMT_0, nf0);
        leaf1 = _boundLeaf(note1, auth1, AMT_1, nf1);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = leaf0;
        leaves[1] = leaf1;
        rootA = pool.computeMerkleRoot(leaves);
        pool.depositBatch(leaves, rootA, balProof, rangeProof, armRoot, AMT_0 + AMT_1);
    }

    /// Attack 1 (was P0-1): Over-claim MUST revert with InvalidMerkleProof.
    function testAttack_1_OverClaimReverts() public {
        (bytes32 rootA, , bytes32 leaf1) = _depositBatchA();
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaf1;

        (uint8 vFull, bytes32 rFull, bytes32 sFull) = _sign(CLAIM_SK_0, note0, nf0, recipient, 15_000_000_000, rootA, rootA);
        vm.expectRevert(ShieldVaultPool.InvalidMerkleProof.selector);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, 15_000_000_000, rootA, proof, 0, rootA, proof, 0, vFull, rFull, sFull);

        (uint8 vPlus1, bytes32 rPlus1, bytes32 sPlus1) = _sign(CLAIM_SK_0, note0, nf0, recipient, AMT_0 + 1, rootA, rootA);
        vm.expectRevert(ShieldVaultPool.InvalidMerkleProof.selector);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, AMT_0 + 1, rootA, proof, 0, rootA, proof, 0, vPlus1, rPlus1, sPlus1);

        require(pool.poolBalance() == AMT_0 + AMT_1, "Pool balance altered on rejected over-claim");
    }

    /// Attack 2 (was P0-2): Arbitrary nullifier on unspent OR already-spent leaf MUST revert.
    function testAttack_2_ArbitraryNullifierDoubleSpendReverts() public {
        (bytes32 rootA, , bytes32 leaf1) = _depositBatchA();
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaf1;
        bytes32 nfFake = sha256("arbitrary-fake-nf");

        // Case A: unspent leaf with wrong nullifier -> InvalidMerkleProof
        (uint8 vBad, bytes32 rBad, bytes32 sBad) = _sign(CLAIM_SK_0, note0, nfFake, recipient, AMT_0, rootA, rootA);
        vm.expectRevert(ShieldVaultPool.InvalidMerkleProof.selector);
        pool.claimShieldedNote(note0, nfFake, auth0, recipient, AMT_0, rootA, proof, 0, rootA, proof, 0, vBad, rBad, sBad);

        // Legitimate claim succeeds once
        (uint8 vOk, bytes32 rOk, bytes32 sOk) = _sign(CLAIM_SK_0, note0, nf0, recipient, AMT_0, rootA, rootA);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, AMT_0, rootA, proof, 0, rootA, proof, 0, vOk, rOk, sOk);

        // Case B: already-spent leaf with different nullifier -> LeafAlreadyClaimed
        vm.expectRevert(abi.encodeWithSelector(ShieldVaultPool.LeafAlreadyClaimed.selector, rootA, 0));
        pool.claimShieldedNote(note0, nfFake, auth0, recipient, AMT_0, rootA, proof, 0, rootA, proof, 0, vBad, rBad, sBad);
        require(usdt.balanceOf(recipient) == AMT_0, "Recipient received more than committed AMT_0");
    }

    /// Attack 3 (was P1): Batch B deposit MUST NOT brick Batch A, while batch-specific ASP revocation works.
    function testAttack_3_MultiBatchDoesNotBrickPriorBatch() public {
        (bytes32 rootA, , bytes32 leaf1) = _depositBatchA();

        bytes32 noteB = sha256("audit-note-b");
        bytes32 nfB = sha256("audit-nf-b");
        bytes32 leafB = _boundLeaf(noteB, auth0, 1_000_000_000, nfB);
        bytes32[] memory leavesB = new bytes32[](1);
        leavesB[0] = leafB;
        pool.depositBatch(leavesB, leafB, balProof, rangeProof, armRoot, 1_000_000_000);

        // Batch A note0 MUST still claim cleanly using rootA's own associationSetRoot
        bytes32[] memory proofA = new bytes32[](1);
        proofA[0] = leaf1;
        (uint8 vA, bytes32 rA, bytes32 sA) = _sign(CLAIM_SK_0, note0, nf0, recipient, AMT_0, rootA, rootA);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, AMT_0, rootA, proofA, 0, rootA, proofA, 0, vA, rA, sA);
        require(usdt.balanceOf(recipient) == AMT_0, "Batch A claim failed after Batch B deposit");

        // Revoking Batch A's ASP root (keeping only leaf1) blocks stale rootA for note1
        pool.updateBatchAssociationSetRoot(rootA, leaf1, "ASP-POST-SANCTION-A");
        (uint8 v1, bytes32 r1, bytes32 s1) = _sign(CLAIM_SK_1, note1, nf1, recipient, AMT_1, rootA, rootA);
        vm.expectRevert(ShieldVaultPool.InvalidAssociationSet.selector);
        pool.claimShieldedNote(note1, nf1, auth1, recipient, AMT_1, rootA, proofA, 1, rootA, proofA, 1, v1, r1, s1);
    }
}
