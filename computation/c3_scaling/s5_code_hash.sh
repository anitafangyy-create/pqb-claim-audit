#!/usr/bin/env bash
# 采集 S5 相关代码与产物的 SHA-256，供预注册绑定的 code_binding 段读取。
# 输出 results/s5_code_hashes.json（机器生成，不含手写值）。
set -euo pipefail
cd /root/autodl-tmp/pqb-security-research/c3_scaling
PY=/root/miniconda3/bin/python

$PY - <<'PYEOF'
import hashlib, json, os

FILES = [
    ("kernel_source", "s5_budget.cu"),
    ("kernel_binary", "s5_budget"),
    ("cpu_verifier_source", "s4_cpu_verify.c"),
    ("cpu_verifier_binary", "s4_cpu_verify"),
    ("power_sim_source", "s5_power_sim.py"),
    ("power_sim_output", "results/s5_power_sim.json"),
    ("prereg_builder", "s5_prereg_build.py"),
    ("window_verifier", "s5_verify_windows.py"),
    ("smoke_script", "s5_smoke.sh"),
    ("frozen_params", "s1_s5_params_v1.3.json"),
    ("equiv_lib", "s5_equiv_lib.py"),
    ("binom_check_source", "s5_binom_check.py"),
    ("binom_check_output", "results/s5_binom_vs_poisson.json"),
    ("seal_check", "s5_seal_check.py"),
    ("sampler_bias_source", "s5_sampler_bias.py"),
    ("sampler_bias_output", "results/s5_sampler_bias.json"),
    ("power_equiv_source", "s5_power_equiv.py"),
    ("power_equiv_output", "results/s5_power_equiv.json"),
    ("analyzer", "s5_analyze.py"),
    ("analyzer_selftest", "s5_analyze_selftest.py"),
    ("prereg_final_builder", "s5_prereg_final.py"),
    ("freeze_builder", "s5_freeze.py"),
]

out = {"collected_on": "autodl RTX 4080 SUPER container", "files": {}}
for key, path in FILES:
    if not os.path.exists(path):
        out["files"][key] = {"file": path, "sha256": None, "note": "missing"}
        continue
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    out["files"][key] = {"file": path, "sha256": h.hexdigest(), "bytes": os.path.getsize(path)}

out["compile_command"] = (
    "/usr/local/cuda/bin/nvcc -O3 -std=c++17 -gencode arch=compute_89,code=sm_89 "
    "-o s5_budget s5_budget.cu"
)
out["cpu_compile_command"] = "gcc -O3 -fopenmp -o s4_cpu_verify s4_cpu_verify.c"
json.dump(out, open("results/s5_code_hashes.json", "w"), indent=2, ensure_ascii=False)
print(json.dumps(out["files"], indent=2, ensure_ascii=False))
PYEOF
