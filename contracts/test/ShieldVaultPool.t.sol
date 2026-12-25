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

    function setTarget(ShieldVaultPool pool) external {
        target = pool;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        if (!triedReenter && address(target) != address(0)) {
            triedReenter = true;
            // Attempt unauthorized reentrant call back into depositBatch
            bytes32[] memory dummy = new bytes32[](1);
            dummy[0] = bytes32(uint256(1));
            try target.depositBatch(dummy, bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4)), bytes32(uint256(5)), 1) {
                revert("Reentrancy succeeded!");
            } catch {}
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
        leaf0 = sha256(abi.encodePacked(note0, auth0));
        leaf1 = sha256(abi.encodePacked(note1, auth1));
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = leaf0;
        leaves[1] = leaf1;
        // Clean association set contains BOTH leaf0 and leaf1
        bytes32 assocRoot = pool.computeMerkleRoot(leaves);
        root = pool.depositBatch(leaves, assocRoot, balProof, rangeProof, armRoot, 15_000_000_000);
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
        bytes32 leaf0 = sha256(abi.encodePacked(note0, auth0));
        bytes32 leaf1 = sha256(abi.encodePacked(note1, auth1));
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = leaf0;
        leaves[1] = leaf1;
        // Clean association set ONLY includes leaf1 (leaf0 is sanctioned!)
        bytes32[] memory cleanOnly = new bytes32[](1);
        cleanOnly[0] = leaf1;
        bytes32 cleanRoot = pool.computeMerkleRoot(cleanOnly);
        bytes32 root = pool.depositBatch(leaves, cleanRoot, balProof, rangeProof, armRoot, 15_000_000_000);

        bytes32[] memory merkleProof = new bytes32[](1);
        merkleProof[0] = leaf1;
        bytes32[] memory emptyAssoc = new bytes32[](0);
        (uint8 v, bytes32 r, bytes32 s) = _signClaim(CLAIM_SK_0, note0, nf0, recipient, 8_500_000_000, root, cleanRoot);

        vm.expectRevert(ShieldVaultPool.InvalidAssociationProof.selector);
        pool.claimShieldedNote(note0, nf0, auth0, recipient, 8_500_000_000, root, merkleProof, 0, cleanRoot, emptyAssoc, 0, v, r, s);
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

    function testReentrancyGuardBlocksCallback() public {
        ReentrantToken rt = new ReentrantToken();
        ShieldVaultPool rPool = new ShieldVaultPool(address(rt));
        rt.setTarget(rPool);
        rt.mint(address(this), 10_000_000);
        rt.approve(address(rPool), type(uint256).max);

        bytes32 leaf0 = sha256(abi.encodePacked(note0, auth0));
        bytes32[] memory leaves = new bytes32[](1);
        leaves[0] = leaf0;
        bytes32 root = rPool.depositBatch(leaves, leaf0, balProof, rangeProof, armRoot, 10_000_000);
        bytes32[] memory proof = new bytes32[](0);
        bytes32 structHash = keccak256(
            abi.encode(rPool.CLAIM_NOTE_TYPEHASH(), note0, nf0, recipient, 5_000_000, root, root)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", rPool.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CLAIM_SK_0, digest);
        rPool.claimShieldedNote(note0, nf0, auth0, recipient, 5_000_000, root, proof, 0, root, proof, 0, v, r, s);
        require(rt.triedReenter(), "Reentrancy test did not trigger");
        require(rPool.poolBalance() == 5_000_000, "Reentrancy corrupted pool balance");
    }

    function testFuzzDepositAndClaimConservation(uint64 depositAmt, uint64 claimAmt) public {
        if (depositAmt == 0) return;
        uint256 boundedClaim = uint256(claimAmt) % uint256(depositAmt);
        if (boundedClaim == 0) return;

        bytes32 leaf0 = sha256(abi.encodePacked(note0, auth0));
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
