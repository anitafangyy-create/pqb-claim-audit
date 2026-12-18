# 预注册口径说明（执行前冻结的准确表述）

## 本对照实际做到的事

**Pre-specified evaluation criteria with a pre-evaluation digest freeze.**
即：判定规则、统计判据与期望结果在**首次评价运行之前**已写定并冻结摘要；冻结发生在合成材料
生成之后、首次 `run_controls.py` 执行之前。

## 因此可以主张与不可以主张

| 可以主张 | 不可以主张 |
|---|---|
| 规则与期望先于评价固定 | 全部实验（含数据生成）在任何观察之前完成预注册 |
| 冻结范围是 7 份文件的 SHA-256 | 冻结覆盖全部 2052 件材料 |
| 冻结时间戳来自本机系统时钟（2026-12-17T13:44:51+08:00） | 时间戳经第三方时间戳服务认证 |

## 冻结范围（7 份，摘要见 PRE_REGISTRATION.txt）

1. `expected_outcomes.csv` —— 预注册期望
2. `generate_data.py` —— 材料生成器
3. `evaluate.py` —— 判定程序
4. `theory_reference.py` —— 模型期望计算
5. `stats_core.py` —— 精确二项基元
6. `../framework/decision_matrix.csv` —— 规则表（rev1）
7. `../framework/decide.py` —— 规则实现（rev1）

## 已核实

- 冻结后至本轮复核，上述 7 份文件的摘要 **7/7 一致**（见报告与 manifest）。
- 生成顺序：材料 → 模型期望（不读数据）→ 写期望 → 冻结 → 首次评价。
- 修订版（rev2）不修改上述任何文件，另存新文件并单独验证（见 `../framework/RULE_REVISION.md`）。

## 环境依赖

需要 Python 3.12 与 SciPy（`scipy.stats.beta` 用于 Clopper-Pearson 区间）。缺少 SciPy 的环境
会在 `stats_core.py` 导入处失败；复现材料给出 `requirements.txt`。
