#!/usr/bin/env python3
"""s5_analyze_selftest.py — 判定规则的边界单元测试（不涉及任何实验数据）

只用冻结参数构造合成计数 X，检查 Xi 在接受域边界上是否给出预期判定，
以及严格模式是否拒绝不匹配的输入。用于在执行前证明判定代码可运行且方向正确。

用法: python3 s5_analyze_selftest.py
"""
import json
import subprocess
import sys

import s5_equiv_lib as L

PRE = "results/s5_prereg.json"


def main():
    pre = json.load(open(PRE))
    fp = pre["frozen_params"]
    lam0, delta, alpha = fp["lambda_model"], fp["delta_bits"], fp["alpha_one_sided"]
    pr = L.pass_range(lam0, delta, alpha)
    lo, hi = pr
    print(f"acceptance region = [{lo}, {hi}]  (lambda0={lam0:.6f}, delta={delta}, alpha={alpha})")

    cases = [(lo - 1, False), (lo, True), (hi, True), (hi + 1, False), (0, False)]
    ok = True
    for x, want in cases:
        got = L.decide(x, lam0, delta, alpha)["equivalence_declared"]
        flag = "OK" if got == want else "FAIL"
        ok &= got == want
        print(f"  X={x:<4} expect={'PASS' if want else 'FAIL'} got={'PASS' if got else 'FAIL'}  {flag}")

    # 接受域与 TOST 两侧比较必须一致（两种写法不得漂移）
    for x in range(0, 120):
        a = L.decide(x, lam0, delta, alpha)["equivalence_declared"]
        b = (lo <= x <= hi)
        if a != b:
            print(f"  FAIL: X={x} 区域法与 TOST 法不一致")
            ok = False
    print("  region-vs-TOST consistency: OK" if ok else "  region-vs-TOST consistency: FAIL")

    # 严格模式必须拒绝参数不匹配的输入（用 T6 冒烟产物：盐与预算都不同）
    r = subprocess.run([sys.executable, "s5_analyze.py",
                        "results/s5_smoke_k40_frozenTgt_lambda3.json", PRE],
                       capture_output=True, text=True)
    expect_refuse = r.returncode == 3
    print(f"  strict-mode refusal on mismatched input: "
          f"{'OK' if expect_refuse else 'FAIL'} (exit={r.returncode})")
    ok &= expect_refuse

    # 拒绝记录不留占位：官方结果路径必须保持空，避免被误读为正式判定
    import os
    if os.path.exists("results/s5_result.json"):
        os.replace("results/s5_result.json", "results/s5_result.selftest_refused.json")
        print("  refused record archived to results/s5_result.selftest_refused.json")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())