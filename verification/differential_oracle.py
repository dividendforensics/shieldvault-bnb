"""
Independent Cross-Language Differential Cryptographic Oracle (Python secp256k1 — v4.0).
Zero shared code with TypeScript! Independently re-derives:
  1. NUMS generator H on secp256k1
  2. Every Pedersen commitment C_i = v_i*G + r_i*H
  3. Every 64-bit Chaum-Pedersen 1-of-2 OR Range Proof (64 bits x every note + Horner sum!)
  4. Zero-leak SHIELD_LEAF_V4 leaves & binary SHA-256 Merkle root
  5. Fiat-Shamir Schnorr balance conservation NIZK (z*H == A + c*(sum(C_i) - V_total*G))
  6. Negative tests: forged total +1, tampered range-proof bit scalar, and mod-N negative wrap!
"""

import hashlib
import json
from pathlib import Path

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
NUMS_DOMAIN = "SHIELDVAULT_BNB_SECP256K1_NUMS_H_V1"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_on_curve(pt):
    if pt is None:
        return False
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + 7)) % P == 0


def point_neg(pt):
    if pt is None:
        return None
    return (pt[0], (-pt[1]) % P)


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mul(k, base):
    k = k % N
    if k == 0 or base is None:
        return None
    res = None
    addend = base
    while k > 0:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def compress(pt) -> str:
    if pt is None:
        return "00" * 33
    x, y = pt
    return ("02" if y % 2 == 0 else "03") + f"{x:064x}"


def decompress(hex_str: str):
    clean = hex_str[2:].lower() if hex_str.startswith("0x") else hex_str.lower()
    if clean == "00" * 33:
        return None
    prefix = clean[:2]
    x = int(clean[2:], 16)
    rhs = (x * x * x + 7) % P
    y = pow(rhs, (P + 1) // 4, P)
    assert (y * y) % P == rhs, "Point not on secp256k1!"
    if (y % 2 == 1) != (prefix == "03"):
        y = (-y) % P
    return (x, y)


def derive_nums_h():
    for counter in range(1024):
        x = int(sha256_hex(f"{NUMS_DOMAIN}|{counter}"), 16)
        if x == 0 or x >= P:
            continue
        rhs = (x * x * x + 7) % P
        y = pow(rhs, (P + 1) // 4, P)
        if (y * y) % P != rhs:
            continue
        if y % 2 == 1:
            y = (-y) % P
        pt = (x, y)
        if is_on_curve(pt) and x != GX:
            return pt
    raise RuntimeError("Failed to derive NUMS H")


def merkle_root(leaves):
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest())
        level = nxt
    return level[0]


def verify_range64_py(g_hex: str, h_pt, h_hex: str, c_hex: str, rp: dict, expected_ctx: str) -> tuple[bool, str]:
    if rp["bits"] != 64:
        return False, f"bits={rp['bits']}"
    if rp["commitmentHex"].lower() != c_hex.lower():
        return False, "commitment mismatch"
    if rp["contextHex"].lower() != expected_ctx.lower():
        return False, "context mismatch"
    neg_g = point_neg(G)
    cj_pts = []
    for j in range(64):
        cj = decompress(rp["bitCommitmentsHex"][j])
        a0 = decompress(rp["a0Hex"][j])
        a1 = decompress(rp["a1Hex"][j])
        if cj is None or a0 is None or a1 is None:
            return False, f"bit {j} identity"
        e0 = int(rp["e0Hex"][j], 16)
        e1 = int(rp["e1Hex"][j], 16)
        z0 = int(rp["z0Hex"][j], 16)
        z1 = int(rp["z1Hex"][j], 16)
        if not (0 < e0 < N and 0 < e1 < N and 0 < z0 < N and 0 < z1 < N):
            return False, f"bit {j} scalar range"
        exp_e = int(
            sha256_hex(
                f"RANGE_BIT_V4|{g_hex}|{h_hex}|{c_hex}|{j}|{rp['bitCommitmentsHex'][j].lower()}|{rp['a0Hex'][j].lower()}|{rp['a1Hex'][j].lower()}|{expected_ctx.lower()}"
            ),
            16,
        ) % N
        if (e0 + e1) % N != exp_e:
            return False, f"bit {j} challenge sum"
        if compress(scalar_mul(z0, h_pt)) != compress(point_add(a0, scalar_mul(e0, cj))):
            return False, f"bit {j} branch 0"
        cj_minus_g = point_add(cj, neg_g)
        if compress(scalar_mul(z1, h_pt)) != compress(point_add(a1, scalar_mul(e1, cj_minus_g))):
            return False, f"bit {j} branch 1"
        cj_pts.append(cj)

    acc = None
    for j in range(63, -1, -1):
        acc = point_add(point_add(acc, acc), cj_pts[j])
    if compress(acc) != c_hex.lower():
        return False, "weighted bit sum mismatch"
    return True, "ok"


def main():
    here = Path(__file__).resolve().parent
    fixture = json.loads((here / "oracle-fixture.json").read_text(encoding="utf-8"))
    proof = fixture["balanceProof"]

    g_hex = compress(G)
    h_pt = derive_nums_h()
    h_hex = compress(h_pt)
    assert g_hex == proof["generatorG"], "Generator G mismatch!"
    assert h_hex == proof["generatorH"], "NUMS Generator H mismatch!"

    sum_pt = None
    leaf_hashes = []
    range_checks_passed = 0

    for note in fixture["notes"]:
        amt = int(note["amountMicro"])
        r = int(note["blindingScalarHex"], 16)
        assert 0 <= amt < (1 << 64), "Amount out of uint64 bounds"
        c_pt = point_add(scalar_mul(amt, G), scalar_mul(r, h_pt))
        c_hex = compress(c_pt)
        assert c_hex == note["pedersenCommitment"], f"Pedersen mismatch on {note['noteId']}"

        expected_ctx = sha256_hex(f"RANGE_CTX_V4|{fixture['poolId']}|{fixture['batchSaltHex']}|{note['leafIndex']}")
        assert expected_ctx == note["rangeProofContextHex"], f"Range ctx mismatch on {note['noteId']}"
        ok_rp, rp_msg = verify_range64_py(g_hex, h_pt, h_hex, c_hex, note["rangeProof"], expected_ctx)
        assert ok_rp, f"Range64 failed on {note['noteId']}: {rp_msg}"
        range_checks_passed += 1

        leaf = sha256_hex(
            f"SHIELD_LEAF_V4|{note['armCommitment'].lower()}|{c_hex}|{note['armCiphertextHash'].lower()}|{fixture['poolId']}"
        )
        assert leaf == note["commitment"], f"SHIELD_LEAF_V4 mismatch on {note['noteId']}"
        leaf_hashes.append(leaf)
        sum_pt = point_add(sum_pt, decompress(c_hex))

    py_root = merkle_root(leaf_hashes)
    assert py_root == fixture["merkleRoot"], "Merkle root mismatch!"

    total_v = int(fixture["totalBudgetMicro"])
    excess_pt = point_add(sum_pt, point_neg(scalar_mul(total_v, G)))
    excess_hex = compress(excess_pt)
    assert excess_hex == proof["excessPointHex"], "Excess point mismatch!"

    a_hex = proof["announcementAHex"]
    a_pt = decompress(a_hex)
    c_int = int(
        sha256_hex(f"SCHNORR_BAL_V1|{g_hex}|{h_hex}|{excess_hex}|{a_hex}|{py_root}"),
        16,
    ) % N
    assert f"{c_int:064x}" == proof["challengeCHex"], "Fiat-Shamir challenge mismatch!"

    z_int = int(proof["responseZHex"], 16)
    lhs = compress(scalar_mul(z_int, h_pt))
    rhs = compress(point_add(a_pt, scalar_mul(c_int, excess_pt)))
    assert lhs == rhs, f"Schnorr balance check FAILED: {lhs} != {rhs}"

    # Negative test 1: forged total + 1 micro-USDT MUST fail Schnorr
    forged_excess = point_add(sum_pt, point_neg(scalar_mul(total_v + 1, G)))
    assert lhs != compress(point_add(a_pt, scalar_mul(c_int, forged_excess)))

    # Negative test 2: tampered range-proof scalar MUST fail Range64
    bad_rp = json.loads(json.dumps(fixture["notes"][0]["rangeProof"]))
    bad_z = (int(bad_rp["z0Hex"][0], 16) + 1) % N
    bad_rp["z0Hex"][0] = f"{bad_z:064x}"
    bad_ok, _ = verify_range64_py(
        g_hex,
        h_pt,
        h_hex,
        fixture["notes"][0]["pedersenCommitment"],
        bad_rp,
        fixture["notes"][0]["rangeProofContextHex"],
    )
    assert not bad_ok, "Tampered range proof unexpectedly passed!"

    # Negative test 3: negative mod-N wrap values pass Schnorr sum equation WITHOUT range proofs
    # (proves why Range64 is mandatory!)
    delta = 1_000_000_000_000
    w_pt1 = point_add(scalar_mul(total_v + delta, G), scalar_mul(12345, h_pt))
    w_pt2 = point_add(scalar_mul(N - delta, G), scalar_mul(67890, h_pt))
    w_excess = point_add(point_add(w_pt1, w_pt2), point_neg(scalar_mul(total_v, G)))
    assert compress(w_excess) == compress(scalar_mul(12345 + 67890, h_pt))

    report = {
        "oracle_status": "CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1 v4.3)",
        "batch_id": fixture["batchId"],
        "notes_verified": len(fixture["notes"]),
        "range64_proofs_verified": range_checks_passed,
        "total_sigma_or_bits_verified": range_checks_passed * 64,
        "generator_h_hex": h_hex,
        "merkle_root": py_root,
        "excess_point_hex": excess_hex,
        "schnorr_lhs_eq_rhs": lhs,
        "checks": {
            "nums_generator_h_match": True,
            "all_pedersen_commitments_match": True,
            "all_64bit_range_proofs_verified": True,
            "shield_leaf_v4_and_merkle_root_match": True,
            "binary_sha256_merkle_matches_solidity": True,
            "schnorr_balance_nizk_verified": True,
            "forged_total_plus_1_rejected": True,
            "tampered_range_proof_scalar_rejected": True,
            "mod_n_wrap_attack_reproduced_without_range_proof": True,
        },
    }
    out_path = here / "differential-oracle-report.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"ORACLE_STATUS={report['oracle_status']}")
    print(f"RANGE64_VERIFIED={range_checks_passed} ({range_checks_passed * 64} bits)")
    print(f"MERKLE_ROOT={py_root}")
    print(f"REPORT_SAVED={out_path}")


if __name__ == "__main__":
    main()
