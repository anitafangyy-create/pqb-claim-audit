#!/usr/bin/env python3
"""s5_analyze_selftest.py — 判定规则与冻结链的单元测试（不涉及任何正式实验数据）

覆盖：
  1. 接受域边界：X=0, 26, 27, 45, 46 必须给出预期判定（Binomial 主判据）；
  2. 全扫 X=0..120：Binomial 单尾法 / Binomial 接受域 / Poisson 闭式 三者逐点一致；
  3. 冻结链：正确链通过；篡改被冻结文件、篡改 prereg、清单自引用 均须被拒；
  4. 严格模式须拒绝参数不匹配的输入（用 T6 冒烟产物：盐与预算都不同）；
  5. seal 不一致时 s5_analyze 必须以退出码 4 拒绝出结论。

用法: python3 s5_analyze_selftest.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import s5_equiv_lib as L

PRE = "results/s5_prereg.json"


def section(t):
    print(f"\n== {t} ==")


def main():
    pre = json.load(open(PRE))
    fp = pre["frozen_params"]
    k, m = fp["k"], fp["m"]
    n = fp["batches"]
    q0 = L.q_m(k, m)
    lam0 = fp.get("lambda_model", n * q0)
    delta, alpha = fp["delta_bits"], fp["alpha_one_sided"]
    ok = True

    section("1. 接受域边界")
    reg_b = L.binom_pass_range(n, q0, delta, alpha)
    reg_p = L.pass_range(lam0, delta, alpha)
    print(f"Binom 接受域 = {reg_b}   Poisson 交叉 = {reg_p}   identical={reg_b == reg_p}")
    ok &= (reg_b == reg_p)
    cases = [(0, False), (26, False), (27, True), (45, True), (46, False),
             (reg_b[0] - 1, False), (reg_b[1] + 1, False)]
    for x, want in cases:
        t = L.binom_tost(x, n, q0, delta, alpha)
        got = t["equivalence_declared"]
        flag = "OK" if got == want else "FAIL"
        ok &= (got == want)
        print(f"  X={x:<4} expect={'PASS' if want else 'FAIL'} got={'PASS' if got else 'FAIL'}  "
              f"p_hi={t['p_high_side']:.3e} p_lo={t['p_low_side']:.3e}  {flag}")

    section("2. 全扫一致性（X=0..120）")
    bad = []
    for x in range(0, 121):
        a = L.binom_tost(x, n, q0, delta, alpha)["equivalence_declared"]
        b = (reg_b[0] <= x <= reg_b[1])
        c = L.decide(x, lam0, delta, alpha)["equivalence_declared"]
        if not (a == b == c):
            bad.append((x, a, b, c))
    print("  三者一致" if not bad else f"  FAIL: {bad}")
    ok &= not bad

    section("3. 冻结链（合成用例，不触碰正式材料）")
    tmp = tempfile.mkdtemp(prefix="s5seal_")
    try:
        os.makedirs(os.path.join(tmp, "results"))
        a = os.path.join(tmp, "data.txt")
        open(a, "w").write("frozen payload\n")
        pr = os.path.join(tmp, "results", "s5_prereg.json")
        open(pr, "w").write('{"toy": true}\n')
        man = os.path.join(tmp, "results", "s5_freeze_manifest.sha256")
        with open(man, "w") as f:
            f.write(f"{L.sha256_file(a)}  data.txt\n")
            f.write(f"{L.sha256_file(pr)}  results/s5_prereg.json\n")
        seal = os.path.join(tmp, "results", "s5_SEAL.json")
        json.dump({"sequence": 1, "frozen_at_utc": "2026-12-07T00:00:00Z",
                   "prereg_sha256": L.sha256_file(pr),
                   "manifest_sha256": L.sha256_file(man)}, open(seal, "w"))

        r = L.verify_seal(pr, man, seal)
        print(f"  真链: ok={r['ok']} entries={r['details'].get('manifest_entries')}")
        ok &= r["ok"]

        open(a, "w").write("tampered\n")
        r = L.verify_seal(pr, man, seal)
        caught = (not r["ok"]) and any("哈希不符" in s for s in r["reasons"])
        print(f"  篡改被冻结文件: 捕获={caught} reasons={r['reasons']}")
        ok &= caught

        open(a, "w").write("frozen payload\n")
        open(pr, "a").write(" ")
        r = L.verify_seal(pr, man, seal)
        caught = (not r["ok"]) and any("prereg 哈希" in s for s in r["reasons"])
        print(f"  篡改 prereg: 捕获={caught} reasons={r['reasons']}")
        ok &= caught

        with open(man, "a") as f:
            f.write(f"{'0' * 64}  results/s5_SEAL.json\n")
        json.dump({"sequence": 1, "prereg_sha256": L.sha256_file(pr),
                   "manifest_sha256": L.sha256_file(man)}, open(seal, "w"))
        r = L.verify_seal(pr, man, seal)
        caught = (not r["ok"]) and any("自引用" in s for s in r["reasons"])
        print(f"  清单自引用 SEAL: 捕获={caught} reasons={r['reasons']}")
        ok &= caught
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    section("4. 严格模式须拒绝参数不匹配的输入")
    tmo = tempfile.mkdtemp(prefix="s5out_")
    try:
        outp = os.path.join(tmo, "refuse.json")
        r = subprocess.run([sys.executable, "s5_analyze.py",
                            "results/s5_smoke_k40_frozenTgt_lambda3.json", PRE,
                            "--skip-seal", "--out", outp],
                           capture_output=True, text=True)
        expect = r.returncode == 3
        print(f"  exit={r.returncode} expect=3  {'OK' if expect else 'FAIL'}")
        print("  " + (r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""))
        ok &= expect

        section("5. seal 不一致须以退出码 4 拒绝")
        badseal = os.path.join(tmo, "seal_bad.json")
        json.dump({"sequence": 999, "prereg_sha256": "0" * 64,
                   "manifest_sha256": "0" * 64}, open(badseal, "w"))
        r = subprocess.run([sys.executable, "s5_analyze.py",
                            "results/s5_smoke_k40_frozenTgt_lambda3.json", PRE,
                            "--seal", badseal, "--out", os.path.join(tmo, "refuse2.json")],
                           capture_output=True, text=True)
        expect = r.returncode == 4
        print(f"  exit={r.returncode} expect=4  {'OK' if expect else 'FAIL'}")
        ok &= expect
    finally:
        shutil.rmtree(tmo, ignore_errors=True)

    # 官方结果路径不得留下测试占位
    if os.path.exists("results/s5_result.json"):
        os.replace("results/s5_result.json", "results/s5_result.selftest_refused.json")
        print("\n  refused record archived to results/s5_result.selftest_refused.json")

    section("6. 端到端通路（合成输入，输出写临时目录，不产生正式结果）")
    tmo2 = tempfile.mkdtemp(prefix="s5e2e_")
    try:
        for x, want in ((32, "EQUIVALENCE_DECLARED"), (27, "EQUIVALENCE_DECLARED"),
                        (26, "EQUIVALENCE_NOT_DECLARED"), (46, "EQUIVALENCE_NOT_DECLARED")):
            syn = {"k": k, "m": m, "nbytes": fp["nbytes"],
                   "target_hex": fp["target_hex"], "salt_hex": fp["salt_hex"],
                   "n": n, "hashes": n * m,
                   "count": x, "indices": list(range(x)), "waves_overflow": 0,
                   "note": "SYNTHETIC INPUT — 仅用于判定器通路测试，不是实验数据"}
            rp = os.path.join(tmo2, f"synth_x{x}.json")
            json.dump(syn, open(rp, "w"))
            op = os.path.join(tmo2, f"out_x{x}.json")
            r = subprocess.run([sys.executable, "s5_analyze.py", rp, PRE, "--out", op],
                               capture_output=True, text=True)
            got = None
            if os.path.exists(op):
                got = json.load(open(op)).get("decision")
            good = (r.returncode == 0 and got == want)
            ok &= good
            print(f"  X={x:<3} exit={r.returncode} decision={got} expect={want}  "
                  f"{'OK' if good else 'FAIL'}")
    finally:
        shutil.rmtree(tmo2, ignore_errors=True)

    print("\nSELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())