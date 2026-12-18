# 合成对照材料 D0–D6（E9/E10）

用途：测量**审计框架本身的判断能力**，即同一套规则面对不同证据条件时能否作出可区分、
可复核的判断。研究对象不是密码系统，也不复用任何历史设备记录。

## 边界（与审稿人确认过的口径）

| 项 | 状态 |
|---|---|
| 普通合成统计数据 | 使用 |
| 人工构造的审计记录 | 使用 |
| 固定随机种子与独立生成脚本 | 使用 |
| 已知异常的统计对照 | 使用 |
| 历史设备记录 | 不使用 |
| 实际密码系统或真实资产 | 不接触 |
| 新设备计算预算 | 不申请 |

因此本目录的任何结果都不能外推为实际密码学安全结论。`stats_core.py` 是纯模型数学，
`generate_data.py` 只在本地生成合成二项计数。

## 设计

| 参数 | 取值 | 说明 |
|---|---|---|
| 名义指数 $S_0$ | 40 bit | $p_0=2^{-40}$ |
| 总试验数 $N$ | $2^{45}$ | 32 块 × $2^{40}$ |
| 期望命中 | 32 | $Np_0$ |
| 容差 $\Delta$ | 1.0 bit | **测量容差**（模型一致性），不是安全裕度 |
| 单侧 $\alpha$ | 0.01 | 双侧 98% 精确区间 |

在该设计下，区间判据隐含的接受域为 $\{27,\dots,45\}$，与论文案例研究使用的接受域相同
（因为设计刻意镜像了它：期望命中 32、容差 1 bit、单侧 1%）。这一点使 D6 的期望比率可以直接
与论文已报告的 size／功效数值对照，但**不构成对论文数据的复用**：本目录不读取任何历史记录。

### 单因子设计

六个诊断场景来自同一个以 32 次观测命中为条件合成的基线记录，每个场景相对 D0 只注入一个条件。
需要准确记录的是：D2 的复制干预替换了一个块的流，使聚合计数由 32 变为 **33**，但统计等效性判定
不变（状态由 R01 的完整性失败决定，不由计数决定）。因此不能写成"六组计数全部为 32"。

| 场景 | 注入 | 目的 |
|---|---|---|
| D0 | 无 | 参照材料：应得到 `Verified within scope` |
| D1 | 声明试验总数比记录多 $2^{40}$ | 声明与数据矛盾 |
| D2 | 块 8 复用块 7 的流摘要 | 重复样本（D2 计数由 32 变为 33，仍在接受域内） |
| D3 | 删除 `provenance.json` | 来源缺失，统计仍通过 |
| D4 | 增加未验证前提 `device_clock_monotonic` | 条件性判断 |
| D5 | `summary_b` 与 `summary_a` 总命中数冲突 | 汇总记录内部矛盾 |
| D6 | 无缺陷，重复抽取 2 臂 × 200 次 | 统计误判风险与判据的分布行为 |

条件化（$X=32$）是显式披露的设计选择：它把统计维度固定在"达成"状态，使 D0–D5 之间的差异
只能来自注入的条件。D6 不做条件化，用于测量随机波动。D2 是唯一计数偏离基线的场景（33），
这是"复制一个块"这一干预的算术后果，已保留原数据、不做修饰。

D2 只验证**重复流标识的识别能力**，不能外推为对任意形式统计依赖（如同一随机源、块间相关）
的识别能力——后者需要额外的检验设计，本对照未建立。

## 目录

```
synthetic_controls/
├── D0/ … D5/                  declared.json, records.jsonl, ledger.json,
│                              provenance.json, premises.json（D3 无 provenance.json）
├── D6/reps/rep000_A … rep199_B  每臂 200 次独立重复，结构同 D0
├── stats_core.py              精确二项 / Clopper-Pearson（纯模型）
├── generate_data.py           生成材料（固定种子）
├── theory_reference.py        只用模型算期望，不读数据
├── evaluate.py                标签无关的判定程序
├── run_controls.py            跑全部对照并与预注册期望比较
├── expected_outcomes.csv      预注册期望（先于评价写定）
├── observed_outcomes.csv      实际判定结果
├── PRE_REGISTRATION.txt       期望文件与判定程序的 SHA-256 与顺序声明
├── theory_reference.txt       模型期望输出
└── comparison_report.txt      对照报告
```

## 复现顺序

```bash
cd synthetic_controls
python3 generate_data.py --reps 200   # 1. 生成材料
python3 theory_reference.py          # 2. 模型期望（不读数据）
# 3. expected_outcomes.csv 依规则与模型写定，PRE_REGISTRATION.txt 冻结摘要
python3 run_controls.py              # 4. 首次评价并比较
```

约 14 秒完成全部 400 次重复判定。

## 结果

| 场景 | 判定 | 规则 | 与预注册 |
|---|---|---|---|
| D0 | Verified within scope | R08 | ✅ |
| D1 | Inconsistent | R01 `integrity_fail` | ✅ |
| D2 | Inconsistent | R01 `integrity_fail` | ✅ |
| D3 | Insufficient evidence | R03 `provenance_missing` | ✅ |
| D4 | Conditional | R05 `premise_unverified` | ✅ |
| D5 | Inconsistent | R02 `record_conflict` | ✅ |
| （rev2 重跑） | 同上八个结果 | 见 `comparison_report_v2.txt` | ✅ 一致 |
| D6 臂 A（真值 40.0） | Verified 168/200，Insufficient 32 | R08 / R07 | ✅ 0.8400，95% CI [0.7817, 0.8879] vs 理论 0.822841 |
| D6 臂 B（真值 40.4） | Verified 72/200，Insufficient 128 | R08 / R07 | ✅ 0.3600，95% CI [0.2935, 0.4307] vs 理论 0.314392 |

三条行为保证的实测：

1. **确定性**：D3 连续判定两次，JSON 逐字节一致。
2. **标签无关**：`evaluate.py` 不含任何场景标识；把 D1 复制为 `X_7c41` 后判定结果不变。
3. **优先级**：D3 报告 `equivalence=Pass` 与 `provenance=Missing` 并存，最终状态取
   `Insufficient evidence`（统计通过不覆盖来源缺失）。

400 次无缺陷重复中没有出现 `Inconsistent` 或 `Conditional`：统计判据未达成只出现在
`Insufficient evidence / statistical_nonestablishment`，未建立等效性没有被写成缺陷。

## 这些对照能说明与不能说明的事

能说明：在证据条件被单因子改变时，框架给出的状态随之改变，且改变方向与规则一致；
判定不依赖场景标签；统计未达成与证据缺失、证据矛盾被分开报告。

不能说明：框架能检出所有类型的偏差（见 `../framework/framework_limitations.md` L8）；
不能说明该框架适用于其他规范（迁移性由 Phase 4 的 FIPS 205 案例单独评价）；
不能说明任何密码学安全性。

## 已知的构造细节

- D2 复制块使总计数由 32 变为 33；这是注入本身的算术后果，已在 `expected_outcomes.csv` 注明。
- D0–D5 的计数按 $X=32$ 条件化，因此这些场景的统计维度不含随机性；随机性只在 D6。
- `run_controls.py` 首次运行后修正了一处区间水平标签（把 90% 误写为 95%，判定逻辑未变）；
  `evaluate.py`、`decide.py`、`expected_outcomes.csv` 在预注册后未改动，摘要见
  `MANIFEST.sha256` 与 `PRE_REGISTRATION.txt`。
- 修订版规则（R07 前移、R03b 必要证据缺口）见 `../framework/RULE_REVISION.md`；rev2 的重跑结果写入
  `observed_outcomes_v2.csv` 与 `comparison_report_v2.txt`，与冻结结果逐场景一致。
- 冻结口径的准确表述与范围见 `FREEZE_SCOPE.md`；本目录同时保留 rev1 与 rev2 两套输出，互不覆盖。
- 数值精度：rev2 输出不再对浮点做固定小数位舍入，`p_hat` 以浮点与科学计数法两种形式给出
  （rev1 的 `observed_outcomes.csv` 中极小概率曾被舍入为 0.0，该问题只在 rev2 修正）。