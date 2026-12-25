// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../MockBEP20USDT.sol";
import "../ShieldVaultPool.sol";

interface Vm {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
}

contract ReentrantToken is MockBEP20USDT {
    ShieldVaultPool public target;
    bool public triedReenter;
    bytes4 public lastRevertSelector;

    bytes32 private rNote;
    bytes32 private rNf;
    address private rAuth;
    address private rTo;
    uint256 private rAmt;
    bytes32 private rRoot;
    uint8 private rV;
    bytes32 private rR;
    bytes32 private rS;

    function configureAttack(
        ShieldVaultPool pool,
        bytes32 note,
        bytes32 nf,
        address auth,
        address to,
        uint256 amt,
        bytes32 root,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        target = pool;
        rNote = note;
        rNf = nf;
        rAuth = auth;
        rTo = to;
        rAmt = amt;
        rRoot = root;
        rV = v;
        rR = r;
        rS = s;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        if (!triedReenter && address(target) != address(0)) {
            triedReenter = true;
            bytes32[] memory emptyProof = new bytes32[](0);
            try target.claimShieldedNote(rNote, rNf, rAuth, rTo, rAmt, rRoot, emptyProof, 0, rRoot, emptyProof, 0, rV, rR, rS) {
                revert("Reentrancy succeeded!");
            } catch (bytes memory reason) {
                if (reason.length >= 4) {
                    bytes4 sel;
                    assembly {
                        sel := mload(add(reason, 32))
                    }
                    lastRevertSelector = sel;
                }
            }
        }
        return _transfer(msg.sender, to, amount);
    }
}

contract ShieldVaultPoolTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant CLAIM_SK_0 = 0xA11CE;
    uint256 private constant CLAIM_SK_1 = 0xB0B;
    uint256 private constant ATTACKER_SK = 0xDEAD;

    MockBEP20USDT private usdt;
    ShieldVaultPool private pool;
    address private operator;
    address private auth0;
    address private auth1;
    address private recipient = address(0x123456);
    address private attacker = address(0xBADBEEF);

    bytes32 private note0 = sha256("note-0");
    bytes32 private note1 = sha256("note-1");
    bytes32 private nf0 = sha256("nf-0");
    bytes32 private nf1 = sha256("nf-1");
    bytes32 private balProof = sha256("bal-proof");
    bytes32 private rangeProof = sha256("range-proof");
    bytes32 private armRoot = sha256("arm-root");

    uint256 private constant AMT_0 = 8_500_000_000;
    uint256 private constant AMT_1 = 6_500_000_000;

    function _boundLeaf(bytes32 note, address auth, uint256 amt, bytes32 nf) internal pure returns (bytes32) {
        bytes32 nfHash = sha256(abi.encodePacked(nf));
        return sha256(abi.encodePacked(note, auth, amt, nfHash));
    }

    function setUp() public {
        operator = address(this);
        usdt = new MockBEP20USDT();
        pool = new ShieldVaultPool(address(usdt));
        auth0 = vm.addr(CLAIM_SK_0);
        auth1 = vm.addr(CLAIM_SK_1);
        usdt.mint(operator, 100_000_000_000); // 100,000 tUSDT
        usdt.approve(address(pool), type(uint256).max);
    }

    function _signClaim(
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

    function _depositTwo() internal returns (bytes32 root, bytes32 leaf0, bytes32 leaf1) {
        leaf0 = _boundLeaf(note0, auth0, AMT_0, nf0);
        leaf1 = _boundLeaf(note1, auth1, AMT_1, nf1);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = leaf0;
        leaves[1] = leaf1;
        // Clean association set contains BOTH leaf0 and leaf1
        bytes32 assocRoot = pool.computeMerkleRoot(leaves);
        root = pool.depositBatch(leaves, assocRoot, balProof, rangeProof, armRoot, AMT_0 + AMT_1);
        require(root == assocRoot, "Root mismatch");
    }

    function testDepositAndValidClaimMovesRealBEP20() public {
        (bytes32 root, , bytes32 leaf1) = _depositTwo();
        require(usdt.balanceOf(address(pool)) == 15_000_000_000, "Pool balance wrong");
        require(pool.poolBalance() == 15_000_000_000, "Tracked balance wrong");

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaf1;
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(CLAIM_SK_0, note0, nf0, recipient, 8_500_000_000, root, root);

        vm.prank(attacker); // Relayer/anyone may submit valid EIP-712 claim, funds ONLY go to signed recipient!
        pool.claimShieldedNote(note0, nf0, auth0, recipient, 8_500_000_000, root, proof, 0, root, proof, 0, v, r, s);

        require(usdt.balanceOf(recipient) == 8_500_000_000, "Recipient did not receive USDT");
        require(usdt.balanceOf(address(pool)) == 6_500_000_000, "Pool remaining balance wrong");
        require(pool.poolBalance() == 6_500_000_000, "Tracked remaining wrong");
        require(pool.totalDeposited() == pool.totalClaimed() + pool.poolBalance(), "Accounting broken");
    }

    function testDoubleSpendReverts() public {
        (bytes32 root, , bytes32 leaf1) = _depositTwo();
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaf1;
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(CLAIM_SK_0, note0, nf0, recipient, 8_500_000_000, root, root);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, 8_500_000_000, root, proof, 0, root, proof, 0, v, r, s);

        vm.expectRevert(abi.encodeWithSelector(ShieldVaultPool.NullifierAlreadySpent.selector, nf0));
        pool.claimShieldedNote(note0, nf0, auth0, recipient, 8_500_000_000, root, proof, 0, root, proof, 0, v, r, s);
    }

    function testFrontRunRecipientTamperReverts() public {
        (bytes32 root, , bytes32 leaf1) = _depositTwo();
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaf1;
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(CLAIM_SK_0, note0, nf0, recipient, 8_500_000_000, root, root);

        vm.expectRevert(ShieldVaultPool.InvalidClaimSignature.selector);
        pool.claimShieldedNote(note0, nf0, auth0, attacker, 8_500_000_000, root, proof, 0, root, proof, 0, v, r, s);
    }

    function testForgedAuthorityGriefingReverts() public {
        (bytes32 root, , bytes32 leaf1) = _depositTwo();
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaf1;
        address fakeAuth = vm.addr(ATTACKER_SK);
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(ATTACKER_SK, note0, nf0, attacker, 1_000_000, root, root);

        vm.expectRevert(ShieldVaultPool.InvalidMerkleProof.selector);
        pool.claimShieldedNote(note0, nf0, fakeAuth, attacker, 1_000_000, root, proof, 0, root, proof, 0, v, r, s);
    }

    function testSanctionedNoteBlockedByAssociationSet() public {
        bytes32 leaf0 = _boundLeaf(note0, auth0, AMT_0, nf0);
        bytes32 leaf1 = _boundLeaf(note1, auth1, AMT_1, nf1);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = leaf0;
        leaves[1] = leaf1;
        // Clean association set ONLY includes leaf1 (leaf0 is sanctioned!)
        bytes32[] memory cleanOnly = new bytes32[](1);
        cleanOnly[0] = leaf1;
        bytes32 cleanRoot = pool.computeMerkleRoot(cleanOnly);
        bytes32 root = pool.depositBatch(leaves, cleanRoot, balProof, rangeProof, armRoot, AMT_0 + AMT_1);

        bytes32[] memory merkleProof = new bytes32[](1);
        merkleProof[0] = leaf1;
        bytes32[] memory emptyAssoc = new bytes32[](0);
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(CLAIM_SK_0, note0, nf0, recipient, AMT_0, root, cleanRoot);

        vm.expectRevert(ShieldVaultPool.InvalidAssociationProof.selector);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, AMT_0, root, merkleProof, 0, cleanRoot, emptyAssoc, 0, v, r, s);
    }

    function testUnauthorizedAnchorAuditReceiptReverts() public {
        (bytes32 root, , ) = _depositTwo();
        bytes32 fakeReceipt = sha256("fake-receipt");
        bytes32 realReceipt = sha256("real-receipt");
        vm.prank(attacker);
        vm.expectRevert(ShieldVaultPool.Unauthorized.selector);
        pool.anchorAuditReceipt(fakeReceipt, root);

        pool.anchorAuditReceipt(realReceipt, root);
        require(pool.anchoredReceipts(realReceipt), "Receipt not anchored");
    }

    function testUnauthorizedDepositBatchReverts() public {
        bytes32 evilLeaf = sha256(abi.encodePacked(sha256("evil-note"), attacker));
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = evilLeaf;
        usdt.mint(attacker, 1);
        vm.prank(attacker);
        usdt.approve(address(pool), 1);

        vm.prank(attacker);
        vm.expectRevert(ShieldVaultPool.Unauthorized.selector);
        pool.depositBatch(leaves, evilLeaf, balProof, rangeProof, armRoot, 1);
    }

    function testCrossBatchRootBalanceIsolation() public {
        // Batch A: 15,000 tUSDT
        _depositTwo();

        // Batch B: 1,000 tUSDT with distinct leaf (leaf commits to 2,000 tUSDT so Merkle passes, rootBalance[rootB]=1,000 stops it!)
        bytes32 noteB = sha256("note-batch-b");
        bytes32 nfB = sha256("nf-batch-b");
        bytes32 leafB = _boundLeaf(noteB, auth0, 2_000_000_000, nfB);
        bytes32[] memory leavesB = new bytes32[](1);
        leavesB[0] = leafB;
        bytes32 rootB = pool.depositBatch(leavesB, leafB, balProof, rangeProof, armRoot, 1_000_000_000);

        bytes32[] memory emptyProof = new bytes32[](0);
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(CLAIM_SK_0, noteB, nfB, recipient, 2_000_000_000, rootB, rootB);
        vm.expectRevert(ShieldVaultPool.InsufficientRootBalance.selector);
        pool.claimShieldedNote(noteB, nfB, auth0, recipient, 2_000_000_000, rootB, emptyProof, 0, rootB, emptyProof, 0, v, r, s);
    }

    function testRevokedAssociationRootReverts() public {
        (bytes32 root, , bytes32 leaf1) = _depositTwo();

        // Operator sanctions leaf0 by publishing a new association root for batch root containing ONLY leaf1
        pool.updateBatchAssociationSetRoot(root, leaf1, "ASP-POST-SANCTION");

        bytes32[] memory merkleProof = new bytes32[](1);
        merkleProof[0] = leaf1;
        // Attacker attempts to replay the pre-sanction root as assocRootUsed
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(CLAIM_SK_0, note0, nf0, recipient, AMT_0, root, root);
        vm.expectRevert(ShieldVaultPool.InvalidAssociationSet.selector);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, AMT_0, root, merkleProof, 0, root, merkleProof, 0, v, r, s);
    }

    function testReentrancyGuardBlocksCallback() public {
        ReentrantToken rt = new ReentrantToken();
        ShieldVaultPool rPool = new ShieldVaultPool(address(rt));
        rt.mint(address(this), 10_000_000);
        rt.approve(address(rPool), type(uint256).max);

        bytes32 leaf0 = _boundLeaf(note0, auth0, 5_000_000, nf0);
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = leaf0;
        bytes32 root = rPool.depositBatch(leaves, leaf0, balProof, rangeProof, armRoot, 10_000_000);
        bytes32[] memory proof = new bytes32[](0);
        bytes32 structHash = keccak256(
            abi.encode(rPool.CLAIM_NOTE_TYPEHASH(), note0, nf0, recipient, 5_000_000, root, root)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", rPool.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CLAIM_SK_0, digest);
        rt.configureAttack(rPool, note0, nf0, auth0, recipient, 5_000_000, root, v, r, s);
        rPool.claimShieldedNote(note0, nf0, auth0, recipient, 5_000_000, root, proof, 0, root, proof, 0, v, r, s);
        require(rt.triedReenter(), "Reentrancy test did not trigger");
        require(rt.lastRevertSelector() == ShieldVaultPool.Reentrancy.selector, "Expected exact Reentrancy selector");
        require(rPool.poolBalance() == 5_000_000, "Reentrancy corrupted pool balance");
    }

    function testEighteenDecimalBscUsdtBatchDepositAndClaim() public {
        MockBEP20USDT18 usdt18 = new MockBEP20USDT18();
        require(usdt18.decimals() == 18, "Expected 18 decimals");
        ShieldVaultPool pool18 = new ShieldVaultPool(address(usdt18));

        uint256 depositTotal = 25_000 * 10**18; // > type(uint64).max (~18.44e18)
        require(depositTotal > type(uint64).max, "Test must exceed uint64 max");
        uint256 claim0 = 8_500 * 10**18;
        uint256 claim1 = 16_500 * 10**18;

        usdt18.mint(address(this), depositTotal);
        usdt18.approve(address(pool18), type(uint256).max);

        bytes32 leaf0 = _boundLeaf(note0, auth0, claim0, nf0);
        bytes32 leaf1 = _boundLeaf(note1, auth1, claim1, nf1);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = leaf0;
        leaves[1] = leaf1;
        bytes32 assocRoot = pool18.computeMerkleRoot(leaves);
        bytes32 root = pool18.depositBatch(leaves, assocRoot, balProof, rangeProof, armRoot, depositTotal);
        require(root == assocRoot, "Root mismatch");

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = leaf1;

        // Over-claim by 1 wei must fail Merkle boundLeaf check
        bytes32 overStruct = keccak256(
            abi.encode(pool18.CLAIM_NOTE_TYPEHASH(), note0, nf0, recipient, claim0 + 1, root, root)
        );
        bytes32 overDigest = keccak256(abi.encodePacked("\x19\x01", pool18.domainSeparator(), overStruct));
        (uint8 ov, bytes32 or_, bytes32 os) = vm.sign(CLAIM_SK_0, overDigest);
        vm.expectRevert(ShieldVaultPool.InvalidMerkleProof.selector);
        pool18.claimShieldedNote(note0, nf0, auth0, recipient, claim0 + 1, root, proof, 0, root, proof, 0, ov, or_, os);

        // Exact 18-decimal claim succeeds
        bytes32 structHash = keccak256(
            abi.encode(pool18.CLAIM_NOTE_TYPEHASH(), note0, nf0, recipient, claim0, root, root)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", pool18.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CLAIM_SK_0, digest);
        pool18.claimShieldedNote(note0, nf0, auth0, recipient, claim0, root, proof, 0, root, proof, 0, v, r, s);

        require(usdt18.balanceOf(recipient) == claim0, "18-dec recipient balance mismatch");
        require(usdt18.balanceOf(address(pool18)) == claim1, "18-dec pool balance mismatch");
        require(pool18.poolBalance() == claim1, "18-dec tracked balance mismatch");
    }

    function testFuzzDepositAndClaimConservation(uint128 depositAmt, uint128 claimAmt) public {
        if (depositAmt == 0) return;
        uint256 boundedClaim = uint256(claimAmt) % uint256(depositAmt);
        if (boundedClaim == 0) return;

        bytes32 leaf0 = _boundLeaf(note0, auth0, boundedClaim, nf0);
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = leaf0;

        MockBEP20USDT fuzzTok = new MockBEP20USDT();
        ShieldVaultPool fuzzPool = new ShieldVaultPool(address(fuzzTok));
        fuzzTok.mint(address(this), depositAmt);
        fuzzTok.approve(address(fuzzPool), type(uint256).max);

        bytes32 root = fuzzPool.depositBatch(leaves, leaf0, balProof, rangeProof, armRoot, depositAmt);
        bytes32[] memory emptyProof = new bytes32[](0);
        bytes32 structHash = keccak256(
            abi.encode(fuzzPool.CLAIM_NOTE_TYPEHASH(), note0, nf0, recipient, boundedClaim, root, root)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", fuzzPool.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CLAIM_SK_0, digest);
        fuzzPool.claimShieldedNote(note0, nf0, auth0, recipient, boundedClaim, root, emptyProof, 0, root, emptyProof, 0, v, r, s);

        require(fuzzTok.balanceOf(address(fuzzPool)) == fuzzPool.poolBalance(), "Pool balance invariant broken");
        require(fuzzPool.totalDeposited() == fuzzPool.totalClaimed() + fuzzPool.poolBalance(), "Conservation invariant broken");
        require(fuzzTok.balanceOf(recipient) == boundedClaim, "Recipient balance mismatch");
    }
}
