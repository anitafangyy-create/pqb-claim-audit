#!/usr/bin/env python3
"""s5_analyze_v2r2_1.py — S5 判定器（R2.2.1，配合 s5_budget_v2r2_1 输出）

与 s5_analyze_v2.py 的差别（全部由审核意见 A-002…A-005 驱动，统计口径不变）：
  A-002 严格类型/范围校验：所有计数必须是非负整数且不接受 bool；indices / first_hit_variant
        必须是数组且元素为整数；时间必须是有限正数；不合规一律 exit=3，不抛 Python 异常
  A-003 校验 start == 0（索引范围检查依赖扫描起点为零）
  A-004 路径保护加强：输出路径规范化后不得与 run/prereg/manifest/SEAL 任一相同，
        且保护名单含序号 3 的拟用文件名与草案文件名
  A-005 增加 q_m 与 (k,m) 的一致性断言：|q_m - (1-(1-2^-k)^m)| <= 1e-9 * q_m
  K-002 吞吐量改用 kernel_elapsed_s（纯 kernel 时间），另报 scan_wall_elapsed_s

R2.2（审核意见 A-006…A-008，统计口径不变）：
  A-006 输出保护扩展到序号 2/3 全部冻结材料 + 分析器自身 + 统计库 + 审计日志，
        并对 manifest 中列出的每个文件按 realpath 比较；任何 --out 指向这些文件即 exit=3
  A-007 q_m 改为 prereg 必需字段（缺失即拒收，不再退回自算路径），
        并核对运行输出里的 q_m 与 prereg 一致
  A-008 _is_num 对超大整数 float() 溢出做显式处理，畸形 JSON 统一走 REFUSED_INPUT_INVALID
  K-005 wall_elapsed_s 更名 scan_wall_elapsed_s（仅覆盖扫描主循环）

R2.2.1（审核意见，统计口径不变）：
  A-007b run.q_m 改为必需字段（缺失即拒收）；prereg q_m 非数值也拒收，不做 float() 硬转
  A-006b manifest 解析改为 fail-closed：正式模式（非 --skip-seal）下 manifest 不可读、
         空文件或任一行不是"64 位十六进制 + 路径"即 exit=3；损坏的行不再被静默忽略

统计判定仍全部走冻结的 s5_equiv_lib：精确 Binomial TOST 主判据 + Poisson 交叉 + 接受域同判。

用法：
  python3 s5_analyze_v2r2_1.py results/s5_run_v2r2_1.json results/s5_prereg.json
  ... --dry-run | --skip-seal
退出码：0 出结论；3 输入无效；4 冻结链不一致。
"""
import json
import math
import os
import re
import sys

import s5_equiv_lib as L

PROTECTED = (
    # 序号 1/2 已冻结材料
    "s5_prereg.json", "s5_freeze_manifest.sha256", "s5_SEAL.json",
    # 序号 3 草案与拟用文件名
    "s5_prereg_v3_draft.json", "s5_prereg_v3.json",
    "s5_freeze_manifest_v3.sha256", "s5_SEAL_v3.json",
    # A-006：冻结代码、统计库、判定器本体、审计日志一律不得被 --out 覆盖
    "s5_budget.cu", "s5_budget_v2.cu", "s5_budget_v2r1.cu", "s5_budget_v2r2.cu",
    "s5_budget_v2r2_1.cu",
    "s5_analyze.py", "s5_analyze_v2.py", "s5_analyze_v2r1.py", "s5_analyze_v2r2.py",
    "s5_analyze_v2r2_1.py",
    "s5_equiv_lib.py", "s5_seal_check.py", "s5_binom_check.py", "s5_prereg_final.py",
    "s5_freeze.py", "s5_power_equiv.py", "s5_sampler_bias.py", "s5_code_hash.sh",
    "s5_analyze_selftest.py", "s5_analyze_v2_selftest.py", "s5_analyze_v2r1_selftest.py",
    "s5_analyze_v2r2_selftest.py", "s5_analyze_v2r2_1_selftest.py",
    "s5_prereg_v3_draft.py", "s5_prereg_v3_draft_v2r2.py", "s5_prereg_v3_draft_v2r2_1.py",
    "s5_independent_recheck.py", "s5_code_hashes.json",
    # 审计日志与执行记录（只追加，不得被覆盖）
    "S5 预注册审计日志.md", "S5 审核卷宗勘误（D-001）.md",
    "S5 kernel 逐行核查（P0-A P0-B）.md", "S5 break 节省量复算.txt",
    "S5 独立复算输出.txt", "S5 正式路径密封校验演示.txt",
    "S5 预注册提交说明（最终 v1.2）.md",
    "S5 R2.1 测试与自检输出.txt", "S5 R2.2 测试与自检输出.txt",
    "S5 R2.2.1 测试与自检输出.txt",
    "S5 kernel v2r1 测试输出.txt", "S5 判定器 v2r1 自检输出.txt",
    "S5 kernel 修订版 v2 差异审计表.md", "S5 v2 源码审核应答（R2-3）.md",
    "S5 判定器 v2 与两处命名问题（R2-2）.md", "S5 判定器 v2 自检输出.txt",
)


def _get_arg(name, default):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _is_num(x):
    # A-008：超大整数 float() 会抛 OverflowError，必须归为"非数值"，不能冒泡成 traceback
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    try:
        return math.isfinite(float(x))
    except (OverflowError, ValueError):
        return False


def check_types(run, fp):
    """A-002/A-003：类型与范围校验。返回问题列表。"""
    p = []
    if not isinstance(run, dict):
        return ["run 不是 JSON 对象"]
    for key in ("k", "m", "nbytes", "n", "start",
                "hits_total", "hits_saved", "hits_dropped",
                "hashes_nominal", "hashes_actual", "hashes_saved"):
        v = run.get(key)
        if not _is_int(v):
            p.append(f"{key} 不是整数（得到 {type(v).__name__}: {v!r}）")
        elif v < 0:
            p.append(f"{key} 为负: {v}")
    for key in ("target_hex", "salt_hex"):
        v = run.get(key)
        if not isinstance(v, str):
            p.append(f"{key} 不是字符串")
    for key in ("indices", "first_hit_variant"):
        v = run.get(key)
        if not isinstance(v, list):
            p.append(f"{key} 不是数组")
        elif any(not _is_int(x) for x in v):
            p.append(f"{key} 含非整数元素")
    for key in ("kernel_elapsed_s", "scan_wall_elapsed_s"):
        if key in run:
            v = run[key]
            if not _is_num(v) or float(v) <= 0:
                p.append(f"{key} 不是有限正数: {v!r}")
    if "kernel_elapsed_s" not in run:
        p.append("缺少 kernel_elapsed_s（R2.1 起输出必填）")
    # K-005：旧字段名不再接受，避免把含义含混的 wall 值混进记录
    if "wall_elapsed_s" in run:
        p.append("出现已废弃字段 wall_elapsed_s（R2.2 起为 scan_wall_elapsed_s）")
    # A-007b：run.q_m 是必需字段，缺失或非数值一律拒收
    if "q_m" not in run:
        p.append("缺少 run.q_m（R2.2.1 起为必需字段）")
    elif not _is_num(run["q_m"]):
        p.append(f"run.q_m 不是有限数值: {run['q_m']!r}")
    if not p:
        if run["m"] < 1 or run["m"] > 256:
            p.append(f"m 越界: {run['m']}")
        if run["nbytes"] < 1 or run["nbytes"] > 8:
            p.append(f"nbytes 越界: {run['nbytes']}")
        if run["nbytes"] * 8 != run["k"]:
            p.append(f"nbytes*8={run['nbytes'] * 8} != k={run['k']}")
        if len(run["target_hex"]) != 2 * run["nbytes"]:
            p.append(f"target_hex 长度 {len(run['target_hex'])} != 2*nbytes")
        if len(run["salt_hex"]) != 44:
            p.append(f"salt_hex 长度 {len(run['salt_hex'])} != 44")
        if run["start"] != 0:
            p.append(f"start={run['start']}，本预注册只接受 start=0")
    return p


def check_relations(run, fp, dry):
    """原有六项计数自洽检查 + 名义/实测/节省恒等式。"""
    M = fp["m"]
    p = []
    for key, want in (("k", fp["k"]), ("m", M), ("nbytes", fp["nbytes"]),
                      ("target_hex", fp["target_hex"]), ("salt_hex", fp["salt_hex"])):
        if run.get(key) != want:
            p.append(f"{key}: run={run.get(key)!r} frozen={want!r}")
    if not dry and run.get("n") != fp["batches"]:
        p.append(f"n: run={run.get('n')} frozen={fp['batches']}")

    idx, vs = run["indices"], run["first_hit_variant"]
    tot, saved, dropped = run["hits_total"], run["hits_saved"], run["hits_dropped"]
    if dropped != 0:
        p.append(f"hits_dropped={dropped}（命中缓冲被截断，命中计数不完整）")
    if tot != saved + dropped:
        p.append(f"hits_total={tot} != hits_saved+dropped={saved + dropped}")
    if saved != len(idx):
        p.append(f"hits_saved={saved} 与 len(indices)={len(idx)} 不符")
    if len(vs) != len(idx):
        p.append(f"first_hit_variant 长度 {len(vs)} 与 indices {len(idx)} 不符")
    if idx and any(idx[i] >= idx[i + 1] for i in range(len(idx) - 1)):
        p.append("indices 非严格递增")
    if any((x < 0 or x >= run["n"]) for x in idx):
        p.append("存在越界索引")
    if any(not (0 <= v < M) for v in vs):
        p.append("first_hit_variant 存在越界值")

    nom, act, sv = run["hashes_nominal"], run["hashes_actual"], run["hashes_saved"]
    if nom != run["n"] * M:
        p.append(f"hashes_nominal={nom} != n*m={run['n'] * M}")
    if act + sv != nom:
        p.append(f"hashes_actual+saved={act + sv} != nominal={nom}")
    recon = sum(M - 1 - v for v in vs)
    if sv != recon:
        p.append(f"hashes_saved={sv} 与 Σ(m-1-v_first)={recon} 不符")
    return p


def q_m_stable(k, m):
    """批次命中概率 1-(1-2^-k)^m 的数值稳定求值（numerically stable evaluation）。

    朴素写法 1-(1-2^-k)**m 在 double 下会把二阶项（约 m(m-1)/2 * 2^-2k）舍掉：
    k=40,m=12 时朴素式返回 1.0913936421275139e-11，与一阶近似 m*2^-k 逐位相同，
    因此它无法分辨 5.0e-12 量级的近似误差。用 -expm1(m*log1p(-2^-k)) 才能给出
    1.0913936421220545e-11 这一正确值。
    """
    return -math.expm1(m * math.log1p(-2.0 ** (-k)))


QM_DIAG = {}


def check_qm(fp, run):
    """A-005 / A-007：q_m 是必需字段，须与 (k,m) 自洽，并与运行输出一致。"""
    if "q_m" not in fp:
        return ["prereg 缺少 q_m：序号 3 起 q_m 为必需字段，缺失即拒收（不得由判定器自行回退计算）"]
    if not _is_num(fp["q_m"]):
        return [f"prereg q_m 不是有限数值: {fp['q_m']!r}"]
    p = []
    q_decl = float(fp["q_m"])
    # q_m<=0 会让后面的相对差失去意义（run 侧还要除以 q_decl），必须在除法之前拒绝
    if not (q_decl > 0.0):
        return [f"prereg q_m 必须为正: {fp['q_m']!r}（零或负值使相对容差比较无定义）"]
    q_exact = q_m_stable(fp["k"], fp["m"])          # 稳定式，用于真正的近似误差检查
    if not (math.isfinite(q_exact) and q_exact > 0.0):
        return [f"q_m 精确式在 (k={fp['k']!r}, m={fp['m']!r}) 下不可计算: {q_exact!r}"]
    q_naive = L.q_m(fp["k"], fp["m"])                # 冻结库的朴素式，仅作对照记录
    rel = abs(q_decl - q_exact) / q_exact
    QM_DIAG.clear()
    QM_DIAG.update({"q_m_declared_prereg": q_decl, "q_m_exact_stable": q_exact,
                    "q_m_naive_equiv_lib": q_naive,
                    "rel_diff_declared_vs_exact": rel,
                    "rel_diff_naive_vs_exact": abs(q_naive - q_exact) / q_exact,
                    "tolerance": 1e-9,
                    "note": "冻结库 s5_equiv_lib.q_m 用朴素式，在 double 下与一阶近似逐位相同，不能用于声称\"精确校验\"；"
                            "本判定器改用 numerically stable evaluation（-expm1(m*log1p(-2^-k))）求该概率，并把两式差异一并记录"})
    if rel > 1e-9:
        p.append(f"q_m 与 (k={fp['k']},m={fp['m']}) 不自洽: prereg={q_decl:.17e} "
                 f"exact={q_exact:.17e} 相对差={rel:.3e}")
    # run.q_m 的存在性/类型已由 check_types 保证；此处只做数值一致性比较
    if not _is_num(run.get("q_m")):
        p.append(f"run.q_m 缺失或非数值: {run.get('q_m')!r}")
        return p
    rel_run = abs(float(run["q_m"]) - q_decl) / q_decl
    if rel_run > 1e-9:
        p.append(f"run.q_m={float(run['q_m']):.17e} 与 prereg q_m={q_decl:.17e} 不一致"
                 f"（相对差 {rel_run:.3e}）")
    return p


MANIFEST_LINE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?(\S.*)$")


def collect_protected(manifest_path, require):
    """A-006 / A-006b：保护名单 = 内置名单 ∪ manifest 列出的全部文件，另加判定器自身与统计库。

    fail-closed（R2.2.1）：require=True（正式模式）时，manifest 不可读、为空、或任一行
    不是"64 位十六进制 + 路径"，一律作为错误返回，不再静默跳过。
    注意：这里只负责"输出不得覆盖"，清单文件的完整性校验由 s5_equiv_lib.verify_seal 负责，
    两者不互相替代。
    """
    names = set(PROTECTED)
    names.add(os.path.basename(os.path.realpath(__file__)))
    names.add("s5_equiv_lib.py")
    errs = []
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            raw = f.read().splitlines()
    except OSError as e:
        if require:
            errs.append(f"manifest 不可读（{e.__class__.__name__}）: {manifest_path}")
        return names, errs
    if require and all(not line.strip() for line in raw):
        errs.append(f"manifest 为空: {manifest_path}")
    for ln, line in enumerate(raw, 1):
        if not line.strip():
            continue
        m = MANIFEST_LINE.match(line)
        if not m:
            if require:
                errs.append(f"manifest 第 {ln} 行格式不合法（应为 64 位十六进制 + 路径）: {line[:60]!r}")
            continue
        names.add(os.path.basename(m.group(2).strip()))
    return names, errs


def guard_paths(out_path, run_path, prereg_path, manifest_path, seal_path, require_manifest):
    """A-004 / A-006：输出不得覆盖任何输入，也不得落在保护名单上（按规范化真实路径比较）。"""
    out_real = os.path.realpath(out_path)
    names, errs = collect_protected(manifest_path, require_manifest)
    if errs:
        return "; ".join(errs)
    if os.path.basename(out_real) in names:
        return f"输出路径命中保护名单: {os.path.basename(out_real)}"
    here = os.path.dirname(os.path.realpath(__file__))
    for name in names:
        if os.path.realpath(os.path.join(here, name)) == out_real:
            return f"输出路径与保护文件是同一真实文件: {name}"
    for p in (run_path, prereg_path, manifest_path, seal_path):
        if os.path.realpath(p) == out_real:
            return f"输出路径与输入文件相同: {p}"
    return None


def main():
    run_path, prereg_path = sys.argv[1], sys.argv[2]
    rest = sys.argv[3:]
    dry = "--dry-run" in rest
    skip_seal = "--skip-seal" in rest
    manifest_path = _get_arg("--manifest", "results/s5_freeze_manifest.sha256")
    seal_path = _get_arg("--seal", "results/s5_SEAL.json")
    out_path = _get_arg("--out", "results/s5_result_v2r2_1.json")

    why = guard_paths(out_path, run_path, prereg_path, manifest_path, seal_path,
                     require_manifest=not skip_seal)
    if why:
        print("REFUSED:", why)
        return 3

    if skip_seal:
        seal_rec = {"ok": None, "skipped": True,
                    "reasons": ["--skip-seal：未校验冻结链，本记录不可作为正式结论"]}
    else:
        seal_rec = L.verify_seal(prereg_path, manifest_path, seal_path)
        seal_rec["manifest"] = manifest_path
        seal_rec["seal"] = seal_path
        if not seal_rec["ok"]:
            json.dump({"status": "REFUSED_SEAL_MISMATCH", "reasons": seal_rec["reasons"],
                       "seal_check": seal_rec,
                       "run_sha256": L.sha256_file(run_path),
                       "prereg_sha256": L.sha256_file(prereg_path)},
                      open(out_path, "w"), indent=2, ensure_ascii=False)
            print("REFUSED (seal):", seal_rec["reasons"])
            return 4

    run = json.load(open(run_path))
    pre = json.load(open(prereg_path))
    fp = pre["frozen_params"]
    K, M = fp["k"], fp["m"]
    delta, alpha = fp["delta_bits"], fp["alpha_one_sided"]

    problems = check_types(run, fp)
    if not problems:
        problems = check_relations(run, fp, dry)
    if not problems:
        problems = check_qm(fp, run)
    if problems:
        json.dump({"status": "REFUSED_INPUT_INVALID", "reasons": problems,
                   "run": os.path.basename(run_path),
                   "run_sha256": L.sha256_file(run_path),
                   "seal_check": seal_rec},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED:", problems)
        return 3

    n = run["n"]
    X = run["hits_total"]
    q0 = float(fp["q_m"])   # A-007：已由 check_qm 保证存在且自洽
    lam0 = n * q0

    reg_b = L.binom_pass_range(n, q0, delta, alpha)
    # 接受域必须最先确认存在：否则 reg_b=None 时后面的 tost/pois 一致性检查会抢先返回
    # REFUSED_IMPLEMENTATION_DRIFT / REFUSED_MODEL_DISAGREEMENT，状态不确定（审核方第 1 条）
    if reg_b is None:
        json.dump({"status": "REFUSED_REGION_UNDEFINED", "x": X,
                   "n": n, "q_m": q0, "lambda": lam0,
                   "reason": "按本 prereg 的 (n, q_m, delta, alpha) 无法构造接受域"
                             "（binom_pass_range 返回 None），不得在本运行上作判定"},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED: 接受域不存在（n 与 q_m 组合不在本 prereg 的适用范围内）")
        return 3
    reg_p = L.pass_range(lam0, delta, alpha)
    tost = L.binom_tost(X, n, q0, delta, alpha)
    pois = L.decide(X, lam0, delta, alpha)
    region_verdict = bool(reg_b[0] <= X <= reg_b[1])
    if tost["equivalence_declared"] != region_verdict:
        json.dump({"status": "REFUSED_IMPLEMENTATION_DRIFT", "x": X,
                   "tost": tost, "region": reg_b},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED: 单尾检验与接受域判定不一致")
        return 3
    if pois["equivalence_declared"] != tost["equivalence_declared"]:
        json.dump({"status": "REFUSED_MODEL_DISAGREEMENT", "x": X,
                   "binom": tost, "poisson": pois},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED: Binomial 与 Poisson 判定不一致")
        return 3
    decl = pre.get("acceptance_region") or {}
    if decl.get("x_min") != reg_b[0] or decl.get("x_max") != reg_b[1]:
        json.dump({"status": "REFUSED_PREREG_REGION_MISMATCH",
                   "declared": decl, "computed": {"x_min": reg_b[0], "x_max": reg_b[1]}},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED: 预注册接受域与实际不符")
        return 3

    dci = L.binom_delta_ci(X, n, q0, alpha)
    d_hat = L.delta_of_x(X, lam0) if X > 0 else None
    not_a_result = bool(dry or skip_seal)

    kel = float(run["kernel_elapsed_s"])
    meas = {
        "x": X, "hits_total": X, "hits_saved": run["hits_saved"],
        "hits_dropped": run["hits_dropped"],
        "hashes_nominal": run["hashes_nominal"], "hashes_actual": run["hashes_actual"],
        "hashes_saved_reported": run["hashes_saved"],
        "saved_reconstructed": sum(M - 1 - v for v in run["first_hit_variant"]),
        "kernel_elapsed_s": kel,
        "scan_wall_elapsed_s": run.get("scan_wall_elapsed_s"),
        "ghs_kernel_actual": run["hashes_actual"] / kel / 1e9,
        "ghs_if_nominal_used_wrongly": run["hashes_nominal"] / kel / 1e9,
        "saved_fraction": run["hashes_saved"] / run["hashes_nominal"],
        "mean_saved_per_hit": (run["hashes_saved"] / X) if X else None,
    }

    out = {
        "schema": 3,
        "dry_run": dry,
        "not_a_result": not_a_result,
        "status": "OK",
        "inputs": {
            "run": {"file": os.path.basename(run_path), "sha256": L.sha256_file(run_path)},
            "prereg": {"file": os.path.basename(prereg_path), "sha256": L.sha256_file(prereg_path)},
            "manifest": {"file": os.path.basename(manifest_path),
                         "sha256": L.sha256_file(manifest_path)} if os.path.exists(manifest_path) else None,
            "seal": {"file": os.path.basename(seal_path),
                     "sha256": L.sha256_file(seal_path)} if os.path.exists(seal_path) else None,
        },
        "code": {
            "analyzer": {"file": os.path.basename(os.path.realpath(__file__)), "sha256": L.sha256_file(__file__)},
            "equiv_lib": {"file": "s5_equiv_lib.py", "sha256": L.sha256_file("s5_equiv_lib.py")},
        },
        "seal_check": seal_rec,
        "frozen": {"k": K, "m": M, "nbytes": fp["nbytes"], "n_batches": n, "q_m": q0,
                   "lambda_model": lam0, "delta_bits": delta, "alpha_one_sided": alpha},
        "q_m_model": dict(QM_DIAG),
        "observed": {"x": X, "hit_indices": run["indices"],
                     "first_hit_variant": run["first_hit_variant"]},
        "execution_measurement": meas,
        "primary_test_binomial": {
            "method": "精确 Binomial 两侧单尾（TOST）",
            "p_high_side": tost["p_high_side"], "p_low_side": tost["p_low_side"],
            "alpha": alpha,
            "reject_H0_high": tost["reject_H0_high"],
            "reject_H0_low": tost["reject_H0_low"],
            "equivalence_declared": tost["equivalence_declared"],
            "acceptance_region": {"x_min": reg_b[0], "x_max": reg_b[1]},
        },
        "cross_check_poisson": {
            "method": "同构的两侧单尾（闭式），仅在实际观测 X 上比对判定",
            "acceptance_region": {"x_min": reg_p[0], "x_max": reg_p[1]},
            "delta_ci_from_ci_inversion": pois["delta_ci"],
            "equivalence_declared": pois["equivalence_declared"],
            "agrees_with_primary": True,
            "scope_note": ("本交叉校验比较的是 X 处的一次判定结果，"
                           "不是要求 Binomial 与 Poisson 的整个接受域逐点相同；"
                           "两法接受域相同是已单独验证的性质，属另一次检查。"),
        },
        "estimator_readout": {
            "delta_hat_bits": d_hat,
            "delta_ci_binom": dci["delta_ci"],
            "lambda_ci_binom": dci["lam_ci"],
            "note": ("Delta_hat 与区间只作读数：判定走计数 X 的单尾概率比较，"
                     "不经 Delta_hat 的近似；Jensen 偏倚不影响 size。"),
        },
        "decision": ("EQUIVALENCE_DECLARED" if tost["equivalence_declared"]
                     else "EQUIVALENCE_NOT_DECLARED"),
        "wording": (
            "本次判定只针对合成前缀谓词（k=40、固定盐、固定目标）下的随机搜索命中计数，"
            "不构成真实 PQB DER 谓词的安全性结论；吞吐量取自 hashes_actual / kernel_elapsed_s，"
            "不是名义值。"
        ),
    }
    if not_a_result:
        out["decision"] = "DRY_RUN_ONLY" if dry else "NOT_A_RESULT_SEAL_SKIPPED"
    json.dump(out, open(out_path, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({"decision": out["decision"], "x": X,
                      "acceptance_region": out["primary_test_binomial"]["acceptance_region"],
                      "ghs_kernel_actual": meas["ghs_kernel_actual"]},
                     indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())