#!/usr/bin/env python3
"""CPU 独立全量复算 + 按 variant 命中直方图（用于 S1 验证与偏差诊断）"""
import sys, hashlib, struct, json
k=int(sys.argv[1]); nb=int(sys.argv[2]); tail=int(sys.argv[3]); tgt=bytes.fromhex(sys.argv[4]); out=sys.argv[5]
nbytes=k//8; import os
SALT=bytes.fromhex(os.environ["SALT_HEX"]) if os.environ.get("SALT_HEX") else b"PQB-C3-S1S5-2026"+b"\x00"*6
hist=[0]*12; hits=batch=multi=0
for i in range(nb):
    pre=b"\x02"+struct.pack("<Q",i)+SALT
    c=0
    for v in range(12):
        if hashlib.sha256(pre+bytes([v])).digest()[:nbytes]==tgt:
            hits+=1; c+=1; hist[v]+=1
    if c: batch+=1
    if c>1: multi+=1
c=0
for v in range(tail):
    if hashlib.sha256(b"\x02"+struct.pack("<Q",nb)+SALT+bytes([v])).digest()[:nbytes]==tgt:
        hits+=1; c+=1; hist[v]+=1
if c: batch+=1
if c>1: multi+=1
res=dict(k=k,n_batches=nb,tail=tail,hits_digest=hits,hits_batch=batch,multi_hit_batches=multi,per_variant=hist)
json.dump(res,open(out,"w"),indent=2); print(json.dumps(res))
