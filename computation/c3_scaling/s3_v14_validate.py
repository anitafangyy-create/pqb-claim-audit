#!/usr/bin/env python3
# s3_v14_validate.py — S3 v1.4 实现核验（hashlib 独立复算）
# 用法：python s3_v14_validate.py <tag_prefix> <raw.jsonl> [window]
import json, sys, hashlib

PFX = sys.argv[1] if len(sys.argv) > 1 else "PQBC4A"
RAW = sys.argv[2] if len(sys.argv) > 2 else "results/s3a_v14_raw.jsonl"
W = int(sys.argv[3]) if len(sys.argv) > 3 else (1 << 22)
TGT = {16: bytes([0xfe,0xff]), 24: bytes([0xfe,0xff,0x1f]), 32: bytes([0xfe,0xff,0x1f,0xdf])}

def salt_stage(chain, stage, dig_prev=None):
    tag = ("%s%d%03X0" % (PFX, stage, chain)).encode()[:11]
    return tag + (b"\x00"*11 if dig_prev is None else dig_prev[:11])

def dig(nonce, salt, v):
    return hashlib.sha256(bytes([2]) + nonce.to_bytes(8, "little") + salt + bytes([v])).digest()

def first_hit(chain, stage, k, m, limit, dig_prev=None):
    salt = salt_stage(chain, stage, dig_prev); t = TGT[k]
    for n in range(limit):
        for v in range(m):
            d = dig(n, salt, v)
            if d[:len(t)] == t: return n, v, d
    return None

def main():
    A = [json.loads(l) for l in open(RAW)]
    rep = {"tag_prefix": PFX, "raw": RAW, "stage1_all_chains": {"checked": 0, "mismatch": []}}
    for r in A:
        c = r["chain"]; best = r["stage1_batches"] - 1
        salt = salt_stage(c, 1); t = TGT[16]; ok = True
        for n in range(best):
            for v in range(6):
                if dig(n, salt, v)[:2] == t: ok = False; break
            if not ok: break
        h = first_hit(c, 1, 16, 6, best+1)
        if not ok or h is None or h[0] != best:
            rep["stage1_all_chains"]["mismatch"].append({"chain": c, "clean_before": ok,
                                                          "hit": None if h is None else h[0], "best": best})
        rep["stage1_all_chains"]["checked"] += 1
    # 链0 全链
    r = A[0]; c = 0
    b1, b2, b3 = r["stage1_batches"], r["stage2_batches"], r["stage3_batches"]
    h1 = first_hit(c, 1, 16, 6, b1)
    h2 = first_hit(c, 2, 24, 12, b2, dig_prev=h1[2])
    rep["chain0"] = {"stage1": {"nonce": h1[0], "variant": h1[1], "report_batches": b1},
                     "stage2": None if h2 is None else {"nonce": h2[0], "variant": h2[1], "report_batches": b2},
                     "stage1_hashes_recomputed": h1[0]*6+h1[1]+1, "stage1_hashes_reported": r["stage1_hashes"]}
    if h2 is not None:
        rep["chain0"]["stage2_hashes_recomputed"] = h2[0]*12+h2[1]+1
        rep["chain0"]["stage2_hashes_reported"] = r["stage2_hashes"]
        salt3 = salt_stage(c, 3, dig_prev=h2[2]); t = TGT[32]
        best3 = b3 - 1; lo = max(0, best3 - W); clean = True
        for n in range(lo, best3):
            for v in range(4):
                if dig(n, salt3, v)[:4] == t: clean = False; break
            if not clean: break
        hits_at = [v for v in range(4) if dig(best3, salt3, v)[:4] == t]
        rep["chain0"]["stage3_window"] = {"best_nonce": best3, "window": [lo, best3],
                                          "clean_within_window": clean, "variants_hitting": hits_at,
                                          "reported_variant": r["stage3_variant"],
                                          "hashes_recomputed": best3*4+min(hits_at)+1 if hits_at else None,
                                          "hashes_reported": r["stage3_hashes"]}
    print(json.dumps(rep, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main()
