"""
Independent Cross-Language Differential Cryptographic Oracle (Python secp256k1).
Zero shared code with TypeScript! Independently re-derives NUMS generator H,
every Pedersen commitment C_i = v_i*G + r_i*H, the Fiat-Shamir Schnorr balance
conservation proof z*H == A + c*(sum(C_i) - V_total*G), and the binary Merkle root.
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
            nxt.append(sha256_hex(f"MERKLE_NODE_V1|{left}|{right}"))
        level = nxt
    return level[0]


def main():
    here = Path(__file__).resolve().parent
    fixture = json.loads((here / "oracle-fixture.json").read_text(encoding="utf-8"))
    proof = fixture["balanceProof"]

    # 1. Cross-language NUMS generator H match
    g_hex = compress(G)
    h_pt = derive_nums_h()
    h_hex = compress(h_pt)
    assert g_hex == proof["generatorG"], "Generator G mismatch!"
    assert h_hex == proof["generatorH"], "NUMS Generator H mismatch!"

    # 2. Cross-language Pedersen commitment & leaf binding check
    sum_pt = None
    leaf_hashes = []
    for note in fixture["notes"]:
        amt = int(note["amountMicro"])
        r = int(note["blindingScalarHex"], 16)
        c_pt = point_add(scalar_mul(amt, G), scalar_mul(r, h_pt))
        c_hex = compress(c_pt)
        assert c_hex == note["pedersenCommitment"], f"Pedersen mismatch on {note['noteId']}"
        leaf = sha256_hex(f"SHIELD_NOTE_V2|{c_hex}|{note['payAddress']}|{fixture['poolId']}")
        assert leaf == note["commitment"], f"Leaf hash mismatch on {note['noteId']}"
        leaf_hashes.append(leaf)
        sum_pt = point_add(sum_pt, decompress(c_hex))

    # 3. Cross-language Merkle root match
    py_root = merkle_root(leaf_hashes)
    assert py_root == fixture["merkleRoot"], "Merkle root mismatch!"

    # 4. Cross-language Fiat-Shamir Schnorr NIZK check (z*H == A + c*(sum(C_i) - V_total*G))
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

    # 5. Negative test: forged total + 1 micro-USDT MUST fail
    forged_excess = point_add(sum_pt, point_neg(scalar_mul(total_v + 1, G)))
    forged_rhs = compress(point_add(a_pt, scalar_mul(c_int, forged_excess)))
    assert lhs != forged_rhs, "Forged total unexpectedly passed!"

    report = {
        "oracle_status": "CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1)",
        "batch_id": fixture["batchId"],
        "notes_verified": len(fixture["notes"]),
        "generator_h_hex": h_hex,
        "merkle_root": py_root,
        "excess_point_hex": excess_hex,
        "schnorr_lhs_eq_rhs": lhs,
        "checks": {
            "nums_generator_h_match": True,
            "all_pedersen_commitments_match": True,
            "merkle_root_match": True,
            "schnorr_balance_nizk_verified": True,
            "forged_total_plus_1_rejected": True,
        },
    }
    out_path = here / "differential-oracle-report.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"ORACLE_STATUS={report['oracle_status']}")
    print(f"GENERATOR_H={h_hex}")
    print(f"MERKLE_ROOT={py_root}")
    print(f"REPORT_SAVED={out_path}")


if __name__ == "__main__":
    main()
