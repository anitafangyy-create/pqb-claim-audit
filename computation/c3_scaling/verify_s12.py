#!/usr/bin/env python3
"""S1/S2 独立验证器（CPU hashlib，与 GPU 代码不共享常量表）

用法：
  python3 verify_s12.py --k 8 --m 12 --n-batches 1398101 --tail 4 --target <hex> --measured measured_k8.json --out s1_result.json
"""
import argparse, hashlib, json, math, struct

SALT = b"PQB-C3-S1S5-2026" + b"\x00" * 6   # 22B

def digest(nonce, variant):
    return hashlib.sha256(b"\x02" + struct.pack("<Q", nonce) + SALT + bytes([variant])).digest()

def recount(k, m, nb, tail, tgt):
    nbytes = k // 8
    hits = batch = multi = 0
    for i in range(nb):
        c = 0
        for v in range(m):
            if digest(i, v)[:nbytes] == tgt:
                hits += 1; c += 1
        if c: batch += 1
        if c > 1: multi += 1
    # 尾批：只跑 tail 个 variant
    c = 0
    for v in range(tail):
        if digest(nb, v)[:nbytes] == tgt:
            hits += 1; c += 1
    if c: batch += 1
    if c > 1: multi += 1
    return hits, batch, multi

def qm(k, m):
    p = 2.0 ** (-k)
    return 1 - (1 - p) ** m

def pois_pmf(lam, h):
    return math.exp(-lam + h * math.log(lam) - math.lgamma(h + 1))

def pois_two_sided_p(h, lam):
    """精确双侧 Poisson 检验：累加所有 pmf <= pmf(h) 的项"""
    if lam <= 0: return 1.0 if h == 0 else 0.0
    ph = pois_pmf(lam, h)
    tol = ph * (1 + 1e-9)
    tot = 0.0
    lo = max(0, int(lam - 12 * math.sqrt(lam) - 20))
    hi = int(lam + 12 * math.sqrt(lam) + 20 + h)
    for x in range(lo, hi + 1):
        p = pois_pmf(lam, x)
        if p <= tol: tot += p
    return min(1.0, tot)

def pois_ci(h, alpha=0.01):
    """精确 Poisson 置信区间：解 P(X>=h;lam)=alpha/2 与 P(X<=h;lam)=alpha/2"""
    def sf_ge(lam):
        s = 0.0
        for x in range(0, h + 1):
            s += pois_pmf(lam, x)
        return 1 - s                      # P(X >= h+? ) 近似用 1-CDF(h-1)
    def sf_ge2(lam):
        s = 0.0
        for x in range(0, h):
            s += pois_pmf(lam, x)
        return 1 - s                      # P(X >= h)
    def cdf_le(lam):
        s = 0.0
        for x in range(0, h + 1):
            s += pois_pmf(lam, x)
        return s
    a = alpha / 2
    lo_l, lo_r = 1e-9, float(max(h, 1))
    for _ in range(60):
        mid = math.sqrt(lo_l * lo_r) if lo_l > 0 else (lo_l + lo_r) / 2
        if sf_ge2(mid) < a: lo_l = mid
        else: lo_r = mid
    hi_l, hi_r = float(max(h, 1)), max(10.0, h * 3 + 50)
    for _ in range(60):
        mid = (hi_l + hi_r) / 2
        if cdf_le(mid) > 1 - a: hi_l = mid
        else: hi_r = mid
    return lo_l, hi_r

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, required=True)
    ap.add_argument("--m", type=int, default=12)
    ap.add_argument("--n-batches", type=int, required=True)
    ap.add_argument("--tail", type=int, required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--measured", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    tgt = bytes.fromhex(a.target)
    assert len(tgt) == a.k // 8

    h_cpu, b_cpu, m_cpu = recount(a.k, a.m, a.n_batches, a.tail, tgt)
    meas = json.load(open(a.measured))
    q12, q_tail = qm(a.k, 12), qm(a.k, a.tail)
    p = 2.0 ** (-a.k)
    e_batch = a.n_batches * q12 + q_tail
    e_batch_mp = a.n_batches * 12 * p + a.tail * p
    ci = pois_ci(b_cpu)
    res = dict(
        stage=("S1" if a.k == 8 else "S2b"), k=a.k, m=a.m,
        n_batches=a.n_batches, tail_hashes=a.tail, tail_q=q_tail,
        hashes=int(meas["hashes"]), wall_s=meas["wall_s"], ghs=meas["ghs"],
        hits_digest_gpu=meas["hits_digest"], hits_batch_gpu=meas["hits_batch"],
        multi_hit_batches_gpu=meas["multi_hit_batches"],
        hits_digest_cpu=h_cpu, hits_batch_cpu=b_cpu, multi_hit_batches_cpu=m_cpu,
        mismatch=(meas["hits_digest"] != h_cpu) or (meas["hits_batch"] != b_cpu)
                 or (meas["multi_hit_batches"] != m_cpu),
        q_exact=q12, lambda_approx=12 * p,
        expected_hits_digest=a.n_batches * 12 * p,
        expected_hits_batch=e_batch, expected_hits_batch_mp=e_batch_mp,
        p_value_exact_vs_q=pois_two_sided_p(b_cpu, e_batch),
        p_value_exact_vs_mp=pois_two_sided_p(b_cpu, e_batch_mp),
        ci99_batch=[ci[0], ci[1]],
        target_hex=a.target,
        verifier="CPU hashlib full recount (independent of CUDA code)",
    )
    json.dump(res, open(a.out, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({k: res[k] for k in ("stage","hits_digest_gpu","hits_digest_cpu",
          "hits_batch_gpu","hits_batch_cpu","mismatch","expected_hits_batch",
          "expected_hits_batch_mp","p_value_exact_vs_q","p_value_exact_vs_mp")}, indent=1))

if __name__ == "__main__":
    main()
