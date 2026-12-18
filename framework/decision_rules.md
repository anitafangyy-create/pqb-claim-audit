# 判定规则（E7）

五步判断 + 一张优先级表。规则全部可执行：实现见 `decide.py`，声明式表述见
`decision_matrix.csv`，二者的穷尽一致性由 `check_consistency.py` 验证。

---

## 1. 五步判断

| 步 | 名称 | 输入 | 动作 | 输出 |
|---|---|---|---|---|
| 1 | Claim identification | 规范文档 | 抽出可判定命题，记录出处与原文引用；剔除无法判定的营销式表述 | $S_i$ + `claim_id` |
| 2 | Assumption extraction | 声明所依赖的数学/测量/执行前提 | 逐条列出并标注明示性；隐含前提必须显式写出 | $A_i$（含状态） |
| 3 | Evidence matching | 证据清单 | 每条证据标注层级并映射到它实际覆盖的前提；未覆盖的前提保持 `Unverified` | $E_i$ + 覆盖矩阵 |
| 4 | Consistency assessment | $S_i,A_i,M_i,E_i$ | 四项检查：声明参数 vs 记录参数、记录内部恒等式、重复/编号、多份汇总是否互斥 | `integrity` + `summaries` |
| 5 | Scope determination | 上述四步 + $B_i$ | 依据优先级表定状态，并检查结论是否越过 $B_i$ 允许的推断 | 最终状态 + 依据链 |

第 3 步是唯一允许"部分覆盖"的步骤：一条证据覆盖三条前提中的两条时，
第三条必须留在 `Unverified`，不得因"整体可信"而默认成立。

---

## 2. 一致性检查的四项子规则

| 子规则 | 检查 | 失败含义 |
|---|---|---|
| C-param | 声明中的参数（试验数、目标前缀、阈值）与记录逐项一致 | 声明与数据不是同一对象 ⇒ 反面证据 |
| C-ident | 记录内部恒等式成立（如记账恒等式、计数与字节数一致） | 记录自相矛盾 ⇒ 反面证据 |
| C-dup | 无一模一样的记录条目重复出现 | 样本独立性受损 ⇒ 反面证据 |
| C-index | 块编号连续、块数等于声明块数 | 记录不完整或被改写 ⇒ 反面证据 |

四项任一失败即 `integrity=Fail`。四项无法计算（记录缺失、不可解析）为 `Unknown`，不是 `Fail`。

---

## 3. 优先级表

| 优先级 | 规则 | 触发条件 | 状态 | 理由码 |
|---|---|---|---|---|
| 10 | R01 | `integrity=Fail` | Inconsistent | `integrity_fail` |
| 20 | R02 | `summaries=Conflict` | Inconsistent | `record_conflict` |
| 30 | R03 | `provenance=Missing` | Insufficient | `provenance_missing` |
| 40 | R04 | `integrity=Unknown` | Insufficient | `integrity_unknown` |
| 50 | R05 | `premises=Unverified` | Conditional | `premise_unverified` |
| 60 | R06 | `provenance=Partial` | Conditional | `provenance_partial` |
| 70 | R07 | `equivalence=NotEstablished` | Insufficient | `statistical_nonestablishment` |
| 80 | R08 | 其余维度干净且 `equivalence=Pass` | Verified within scope | `all_dimensions_clean` |
| 81 | R09 | 其余维度干净且 `equivalence=NotApplicable` | Verified within scope | `all_dimensions_clean_nonstatistical` |
| 99 | R99 | 兜底（不应触发） | Insufficient | `unclassified` |

R99 存在的目的不是兜底，而是**可证伪**：若穷尽枚举中出现 R99，说明优先级表不完备。

### 3.1 为什么 R03 排在 R05 之前

来源缺失时，"前提是否成立"本身无法判断，先说"条件成立"会把缺失误读为已知条件。
同理 R03 排在 R07 之前：来源缺失的统计通过不能当作证据不足的统计未通过来处理，
两者理由码不同，报告时必须分开。

### 3.2 为什么 R07 排在 R05/R06 之后

若前提未验证（R05）或来源部分核验（R06），结论已经明确为条件性；
此时统计未达成是叠加信息，由 `basis` 字段保留，不改变状态。
反过来，若其他维度全干净而统计未达成（R07），结论是证据不足而非条件成立——
因为没有"依赖的前提"这一层，只是数据没有建立等效性。

---

## 4. 两个对照例子

**例 1（D3：统计通过、来源缺失）**
`equivalence=Pass, integrity=Pass, provenance=Missing, premises=Verified, summaries=Consistent`
→ 命中 R03 ⇒ `Insufficient evidence / provenance_missing`。
统计通过不参与决策。这是"统计通过不覆盖其他维度"的最小反例。

**例 2（D1：声明参数与记录不一致）**
`equivalence=Pass, integrity=Fail, provenance=Verified, premises=Verified, summaries=Consistent`
→ 命中 R01 ⇒ `Inconsistent / integrity_fail`。等效性判定即使是 Pass 也保留在
`basis` 中作为叠加信息，但状态由矛盾决定。

两例的差别是**证据性质**的差别（缺失 vs 反面），不是证据数量的差别。

---

## 5. 确定性要求

同一组输入必须得到逐字节相同的输出。实现要求：

1. 判定函数不得读取场景标签、文件名或目录名；
2. 不得依赖集合／字典的迭代顺序做决策；
3. 输出字段顺序固定；
4. 同一输入重复运行两次，输出摘要必须一致（`check_consistency.py` 与
   `synthetic_controls/run_controls.py` 均对此断言）。

---

## 6. 状态与范围的独立约束

最终状态不表达范围。`Verified within scope` 中的 "within scope" 必须由 $B_i$ 具体化，
例如"仅对固定目标前缀、固定参数成立，不外推到其他曲线或参数"。
范围声明缺失时按定义第 1 节降为 `Conditional`，与证据质量无关。
---

## 7. 修订说明（rev2，2026-12-17）

本节之后的优先级以修订版为准：R07（统计未建立）前移至优先级 50，位于 R05/R06 之前；
新增 R03b（必要证据缺口 → Insufficient）。rev1 的规则表与原冻结输出保留不动，
完整说明、108 组合差异与主张矩阵变化见 `RULE_REVISION.md`，
声明式规则见 `decision_matrix_v2.csv`，实现见 `decide_v2.py`，校验见 `check_consistency_v2.py`。
