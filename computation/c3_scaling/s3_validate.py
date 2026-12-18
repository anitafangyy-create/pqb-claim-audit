#!/usr/bin/env python3
# s3_validate.py — S3 实现核验：阶段1 全链 Python 复算；链0 阶段2 全复算；链0 阶段3 用独立 kernel(s12_gate) 交叉验证
import json, hashlib, subprocess, sys

BASE = "/root/autodl-tmp/pqb-security-research/c3_scaling"
TGT = {16: bytes([0xfe,0xff]), 24: bytes([0xfe,0xff,0x1f]), 32: bytes([0xfe,0xff,0x1f,0xdf])}

def salt_stage(chain, stage, dig_prev=None):
    tag = ("PQBC3A%d%03X0" % (stage, chain)).encode()[:11]
    salt = tag + (b"\x00"*11 if dig_prev is None else dig_prev[:11])
    return salt

def digest(nonce, salt, v):
    msg = bytes([2]) + nonce.to_bytes(8, "little") + salt + bytes([v])
    return hashlib.sha256(msg).digest()

def first_hit(chain, stage, k, m, limit_nonce, dig_prev=None):
    salt = salt_stage(chain, stage, dig_prev); tgt = TGT[k]
    for nonce in range(limit_nonce):
        for v in range(m):
            d = digest(nonce, salt, v)
            if d[:len(tgt)] == tgt:
                return nonce, v, d
    return None

def main():
    A = [json.loads(l) for l in open(f"{BASE}/results/s3a_raw.jsonl")]
    rep = {"stage1_all_chains": {"checked": 0, "mismatch": []}}
    # 阶段1：全 100 链，确认 [0, best-1] 无命中、best 处命中
    for r in A:
        c = r["chain"]; b1 = r["stage1_batches"]; best = b1 - 1
        salt = salt_stage(c, 1); tgt = TGT[16]
        ok = True
        for nonce in range(best):
            for v in range(6):
                if digest(nonce, salt, v)[:1] == tgt:
                    ok = False; break
            if not ok: break
        hit = first_hit(c, 1, 16, 6, best+1)
        if not ok or hit is None or hit[0] != best:
            rep["stage1_all_chains"]["mismatch"].append({"chain": c, "clean_before": ok, "hit": None if hit is None else hit[0], "best": best})
        rep["stage1_all_chains"]["checked"] += 1
    # 阶段2/3 链0 全复算
    c = 0; r = A[0]
    b1, b2, b3 = r["stage1_batches"], r["stage2_batches"], r["stage3_batches"]
    h1 = first_hit(c, 1, 16, 6, b1); dig1 = h1[2]
    h2 = first_hit(c, 2, 24, 12, b2, dig_prev=dig1); dig2 = h2[2] if h2 else None
    rep["chain0"] = {"stage1": {"nonce": h1[0], "variant": h1[1], "expect_batches": b1},
                     "stage2": None if h2 is None else {"nonce": h2[0], "variant": h2[1], "expect_batches": b2},
                     "stage1_hashes_expect": h1[0]*6 + h1[1] + 1,
                     "stage2_hashes_expect": None if h2 is None else h2[0]*12 + h2[1] + 1}
    # 阶段3：独立 kernel 交叉验证
    if dig2 is not None:
        salt3 = salt_stage(c, 3, dig_prev=dig2)
        sh = salt3.hex()
        res = {}
        for nb in (b3-1, b3):
            p = subprocess.run([f"{BASE}/s12_gate", "32", str(nb), "0", "feff1fdf", "256", sh],
                               capture_output=True, text=True)
            res[nb] = json.loads(p.stdout.strip().splitlines()[-1])
        rep["chain0"]["stage3_cross_check"] = {"salt3_hex": sh, "n_batches_b3_minus_1": res[b3-1], "n_batches_b3": res[b3],
                                               "expect": {"b3-1": 0, "b3": 1}}
    print(json.dumps(rep, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main()
