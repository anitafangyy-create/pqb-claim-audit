#!/usr/bin/env python3
# s3_validate_stage3.py — 用 hashlib 独立复核 S3-A 链0 的阶段3 命中（k=32, m=4），窗口 [best-2^22, best]
import json, hashlib

BASE = "/root/autodl-tmp/pqb-security-research/c3_scaling"
TGT = {16: bytes([0xfe,0xff]), 24: bytes([0xfe,0xff,0x1f]), 32: bytes([0xfe,0xff,0x1f,0xdf])}

def salt_stage(chain, stage, dig_prev=None):
    tag = ("PQBC3A%d%03X0" % (stage, chain)).encode()[:11]
    return tag + (b"\x00"*11 if dig_prev is None else dig_prev[:11])

def dig(nonce, salt, v):
    return hashlib.sha256(bytes([2]) + nonce.to_bytes(8,"little") + salt + bytes([v])).digest()

def first_hit(chain, stage, k, m, limit, dig_prev=None):
    salt = salt_stage(chain, stage, dig_prev); t = TGT[k]
    for n in range(limit):
        for v in range(m):
            if dig(n, salt, v)[:len(t)] == t: return n, v, dig(n, salt, v)
    return None

A = [json.loads(l) for l in open(f"{BASE}/results/s3a_raw.jsonl")]
r = A[0]; c = 0
b1, b2, b3 = r["stage1_batches"], r["stage2_batches"], r["stage3_batches"]
dig1 = first_hit(c,1,16,6,b1)[2]
dig2 = first_hit(c,2,24,12,b2,dig_prev=dig1)[2]
best3 = b3 - 1
salt3 = salt_stage(c,3,dig_prev=dig2); t = TGT[32]
W = 1<<22
lo = max(0, best3 - W)
clean = True
for n in range(lo, best3):
    for v in range(4):
        if dig(n,salt3,v)[:4] == t: clean = False; break
    if not clean: break
hits_at = [v for v in range(4) if dig(best3,salt3,v)[:4] == t]
# 再往后 1000 批确认无第二命中（局部窗口）
post = [n for n in range(best3+1, best3+1001) if any(dig(n,salt3,v)[:4]==t for v in range(4))]
res = {"chain":0,"stage3_best_nonce":best3,"window":[lo,best3],"window_batches":best3-lo,
       "clean_within_window":clean,"variants_hitting_at_best":hits_at,
       "reported_stage3_variant":r["stage3_variant"],"stage3_hashes_reported":r["stage3_hashes"],
       "expected_hashes_from_best":best3*4+min(hits_at)+1 if hits_at else None,
       "second_hit_in_next_1000_batches":post,
       "salt3_hex":salt3.hex(),"digest2_hex":dig2.hex()}
print(json.dumps(res,indent=1))
