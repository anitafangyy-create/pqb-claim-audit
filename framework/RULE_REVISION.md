# 规则修订记录 R2（优先级调整与必要证据缺口）

依据 2026-12-17 的方法有效性评审裁定。原始版本 `decide.py` / `decision_matrix.csv`
及其输出（`observed_outcomes.csv`、`comparison_report.txt`、七项预注册摘要）**保持原样**，
作为首次评价的冻结记录。本文件描述修订版，修订版另存、另行验证、不追溯改写已冻结结果。

---

## 1. 改了什么

| 项 | 原版（rev1） | 修订版（rev2） |
|---|---|---|
| R07 位置 | 优先级 70，在 R05/R06 之后 | 优先级 50，在 R05/R06 **之前** |
| 必要证据缺口 | 无此维度，部分来源一律 `Conditional` | 新增 R03b（优先级 45）：缺口落在必要环节 → `Insufficient` |
| 输出字段 | `reason_code` + `basis` | 增加 `primary_reason` / `secondary_reasons`，`reason_code` 保留 |
| 规则编号 | R01–R09、R99 | 不变，仅新增 R03b |

理由（审稿人裁定，采纳）：一条声称"统计等效性成立"的主张，即便假定全部理论前提成立，
观测数据本身仍可能没有建立等效性。此时报 `Conditional` 会被读成"补足前提即可成立"，
掩盖了"数据不支持该主张"这一独立事实。因此把统计未建立提到条件性判断之前。

与之配套：`Conditional` 现在只用于**缺口不涉及必要环节**的情形（R06）。若缺口落在该主张
的必要环节（例如用归档时序去支撑"冻结先于执行"），属于缺失必要证据，归 `Insufficient`（R03b）。

## 2. 修订后的优先级

| 优先级 | 规则 | 条件 | 状态 |
|---|---|---|---|
| 10 | R01 | 完整性失败 | Inconsistent |
| 20 | R02 | 汇总冲突 | Inconsistent |
| 30 | R03 | 来源缺失 | Insufficient |
| 40 | R04 | 完整性未知 | Insufficient |
| 45 | R03b | 部分来源缺口涉及必要环节 | Insufficient |
| 50 | R07 | 主张要求的统计等效性未建立 | Insufficient |
| 60 | R05 | 前提未验证 | Conditional |
| 70 | R06 | 部分来源缺口不涉及必要环节 | Conditional |
| 80 | R08 | 必要条件满足（统计主张） | Verified within scope |
| 81 | R09 | 必要条件满足（非统计主张） | Verified within scope |
| 99 | R99 | 兜底（不应触发） | Insufficient |

## 3. 穷尽重枚举结果

| 检查 | 结果 |
|---|---|
| 组合数（含必要缺口布尔维） | 216 / 216 |
| 代码与规则表一致 | 通过 |
| R99 触发 | 0 |
| 规则覆盖 | R01=72, R02=72, R03=24, R03b=6, R04=24, R07=6, R05=6, R06=2, R08=2, R09=2 |
| 五项硬约束 | 通过（新增：必要缺口不得报 Conditional） |
| 确定性 | 通过 |

### 3.1 与 rev1 的差异（限于 rev1 可表达的 108 组合平面）

只有 3 个组合改变状态，全部是 R07 前移的直接后果：

| 组合 | rev1 | rev2 |
|---|---|---|
| NotEstablished / Pass / Verified / **Unverified** / Consistent | Conditional (R05) | Insufficient (R07) |
| NotEstablished / Pass / **Partial** / Verified / Consistent | Conditional (R06) | Insufficient (R07) |
| NotEstablished / Pass / **Partial** / Unverified / Consistent | Conditional (R05) | Insufficient (R07) |

无其他变化，说明修订没有溢出到设计意图之外。

### 3.2 主张矩阵的变化

17 条真实主张中只有 1 条改变：

| 主张 | rev1 | rev2 | 原因 |
|---|---|---|---|
| C11「冻结先于执行」 | Conditional（provenance_partial） | **Insufficient（essential_evidence_missing）** | 该主张讲的就是先后关系，归档时序是它唯一的证据且不足以建立先后关系——缺口落在必要环节 |

C08（吞吐）保持 `Conditional`：主张讲的是"该次运行记录的吞吐"，归档日志在限定范围内足以支撑，
缺的是独立重测（范围限制），不是必要证据缺口。这个区分写在 `claim_audit_matrix_v2.csv` 的
`provenance_gap_essential` 列里，可逐条复核。

修订后分布：`Verified within scope` 10、`Conditional` 5、`Insufficient evidence` 2、`Inconsistent` 0。

## 4. 对照实验结果是否改变

D0–D6 在 rev2 下的重跑结果与冻结结果逐场景一致（`observed_outcomes_v2.csv`、
`comparison_report_v2.txt`）：D0 Verified、D1/D2/D5 Inconsistent、D3 Insufficient、D4 Conditional，
D6-A 168/200 = 0.8400（95% CI [0.7817, 0.8879]，理论 0.822841）、
D6-B 72/200 = 0.3600（95% CI [0.2935, 0.4307]，理论 0.314392）。

原因：六个诊断场景中没有一个同时满足"统计未建立 + 其余维度可判"，因此 R07 前移不影响它们。
这也说明修订的必要性来自**规则逻辑**，而不是被某一组实验数据逼出来的。

## 5. 如何验证

```bash
cd framework && python3 check_consistency_v2.py
cd ../synthetic_controls && python3 run_controls_v2.py
```

两个脚本退出码 0 表示通过；任一不符会打印 `FAILURES` 并返回 1。

## 6. 未改动的内容

- `decide.py`、`decision_matrix.csv`、`claim_audit_matrix.csv`（rev1 文件）
- `expected_outcomes.csv`、`PRE_REGISTRATION.txt`、七项冻结摘要
- `observed_outcomes.csv`、`comparison_report.txt`（rev1 输出）
- D0–D6 全部合成材料（2037 个文件）

rev2 只新增文件：`decide_v2.py`、`decision_matrix_v2.csv`、`claim_audit_matrix_v2.csv`、
`check_consistency_v2.py`、`evaluate_v2.py`、`run_controls_v2.py`、本文件。