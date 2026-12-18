#!/usr/bin/env python3
"""S2b：命中间隔的离散 KS 精确检验 + 参数化 Monte Carlo 校准（2 万次，seed 20261202）"""
import hashlib, struct, json, random, math, sys
k=16; nb=1398101; tail=4; tgt=bytes.fromhex("feff"); nbytes=2
SALT=b"PQB-C3-S1S5-2026"+b"\x00"*6
pos=[]
for i in range(nb):
    pre=b"\x02"+struct.pack("<Q",i)+SALT
    for v in range(12):
        if hashlib.sha256(pre+bytes([v])).digest()[:nbytes]==tgt:
            pos.append(i*12+v+1)          # 1-based hash index
for v in range(tail):
    if hashlib.sha256(b"\x02"+struct.pack("<Q",nb)+SALT+bytes([v])).digest()[:nbytes]==tgt:
        pos.append(nb*12+v+1)
N=nb*12+tail
gaps=[pos[0]]+[pos[i]-pos[i-1] for i in range(1,len(pos))]+[N-pos[-1]]
p=2.0**(-k)
def Dstat(gs):
    gs=sorted(gs); d=0.0; i=0; n=len(gs)
    while i<n:
        g=gs[i]; j=i
        while j<n and gs[j]==g: j+=1
        Femp=j/n
        Fth=1-(1-p)**g
        d=max(d,abs(Femp-Fth),abs(Fth-(i/n)))
        i=j
    return d
Dobs=Dstat(gaps)
rng=random.Random(20261202)
log1mp=math.log1p(-p)
cnt=0; R=20000
for _ in range(R):
    sim=[1+int(math.log(rng.random())/log1mp) for _ in range(len(gaps))]
    if Dstat(sim)>=Dobs: cnt+=1
out=dict(k=k,n_hits=len(pos),n_hashes=N,gaps_sample=gaps[:20],
         mean_gap=statistics_mean if False else sum(gaps)/len(gaps),
         theory_mean=1/p,D_observed=Dobs,D_crit_mean=None,
         mc_p_value=cnt/R,mc_reps=R,seed=20261202,
         ks_method="exact discrete KS statistic on geometric null + parametric MC calibration",
         accepted=(cnt/R)>0.05)
json.dump(out,open("c3_scaling/results/s2b_ks.json","w"),indent=2)
print(json.dumps({k:out[k] for k in ("n_hits","mean_gap","theory_mean","D_observed","mc_p_value","accepted")},indent=1))
