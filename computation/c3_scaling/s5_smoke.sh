#!/usr/bin/env bash
# S5 冒烟测试：验证固定预算 kernel 的命中捕获、无命中路径与参数校验。
# 盐与 target 全部由脚本从冻结参数生成（禁止手写十六进制）。
# 本脚本不产生任何 S5 正式数据。
#   bash s5_smoke.sh          # T2–T5
#   bash s5_smoke.sh --hit    # 追加 T6：k=40、N=2^38、λ=3 的命中路径（约 530 s）
set -euo pipefail
cd /root/autodl-tmp/pqb-security-research/c3_scaling
PY=/root/miniconda3/bin/python

SALT=$($PY -c "print(('S5SMOKE001'+'\x00'*12).encode().hex())")
TARGET=$($PY -c "import json;d=json.load(open('s1_s5_params_v1.3.json'));print(d['predicate']['target_hex']['40'])")
echo "salt=$SALT  (len=${#SALT} hex chars, expect 44)"
echo "target=$TARGET (frozen, from s1_s5_params_v1.3.json)"

echo "--- T2: k=40, N=1048576  (lambda≈0.0114, 期望 0 命中) ---"
./s5_budget 40 12 5 "$TARGET" "$SALT" 1048576 4294967296 4096

echo "--- T3: k=40, N=104857600 (lambda≈1.14, 命中路径) ---"
./s5_budget 40 12 5 "$TARGET" "$SALT" 104857600 4294967296 4096 | head -c 500
echo

echo "--- T4: nbytes*8 != k 必须被拒绝 ---"
if ./s5_budget 40 12 4 "${TARGET:0:8}" "$SALT" 1024 2>/dev/null; then
  echo "FAIL: 未拒绝不一致的 nbytes"
else
  echo "OK: 已拒绝"
fi

echo "--- T5: 与 CPU 复算对拍 (k=40, N=104857600) ---"
./s5_budget 40 12 5 "$TARGET" "$SALT" 104857600 4294967296 4096 > /tmp/s5_gpu_smoke.json
./s4_cpu_verify 40 12 5 "$TARGET" "$SALT" 0 104857600 4096 > /tmp/s5_cpu_smoke.json
$PY - <<'PYEOF'
import json
g=json.load(open('/tmp/s5_gpu_smoke.json'))
c=json.load(open('/tmp/s5_cpu_smoke.json'))
print('gpu count',g['count'],'indices',g['indices'])
print('cpu count',c['count'],'indices',c['indices'])
print('match:', g['indices']==c['indices'])
print('gpu wall_s',g['wall_s'],'hashes',g['hashes'],'-> GH/s',round(g['hashes']/g['wall_s']/1e9,3))
PYEOF

if [ "${1:-}" = "--hit" ]; then
  echo "--- T6: k=40, N=2^38=274877906944 (lambda=3, 命中路径, 约530s) ---"
  ./s5_budget 40 12 5 "$TARGET" "$SALT" 274877906944 4294967296 4096 \
    > results/s5_smoke_k40_frozenTgt_lambda3.json \
    2> results/s5_smoke_k40_frozenTgt_lambda3.log
  cat results/s5_smoke_k40_frozenTgt_lambda3.json
  $PY s5_verify_windows.py results/s5_smoke_k40_frozenTgt_lambda3.json
fi
