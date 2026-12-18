# S4 CPU 复算总量核对记录（R25）

**触发**：用户复核发现 `results/s4_validation.json` 的 `total_cpu_hashes_verified = 1,673,243,812` 无法由逐档记录复算；按各次调用输出求和应为 1,672,243,320，差 **1,000,492**。
**处理时间**：2026-12-02 17:5x CST
**原则**：原始文件保留，不覆盖；修正值以新版本文件承载。

---

## 一、逐次调用台账（唯一权威口径）

每次复算都以 `s4_cpu_verify <k> <m> <nbytes> <target_hex> <salt22_hex> <start> <n> <cap>` 调用，哈希量 = `n × m`，`m` 恒为 12。

| # | 输出文件 | 档 | 范围 | start | 批数 n | m | 命中 | 哈希 |
|---|---|---|---|---|---|---|---|---|
| 1 | `s4_verify_k08.json` | k=8 | full \([0,B_1+64)\) | 0 | 22,718 | 12 | 1005 | 272,616 |
| 2 | `s4_verify_k16.json` | k=16 | full \([0,B_2+64)\) | 0 | 5,112,908 | 12 | 1000 | 61,354,896 |
| 3 | `s4_verify_k24_prefix.json` | k=24 | prefix \([0,2^{27})\) | 0 | 134,217,728 | 12 | 87 | 1,610,612,736 |
| 4 | `s4_verify_k24_window.json` | k=24 | 终点窗 \([B_3-64,B_3+64)\) | 1,403,331,585 | 128 | 12 | 1 | 1,536 |
| 5 | `s4_verify_k32_window.json` | k=32 | 终点窗 \([B_4-64,B_4+64)\) | 138,817,042,524 | 128 | 12 | 1 | 1,536 |
| | | | | | | | **合计** | **1,672,243,320** |

与原文件的差：

\[
1{,}673{,}243{,}812 - 1{,}672{,}243{,}320 = 1{,}000{,}492
\]

覆盖比例：\(1{,}672{,}243{,}320 / 1{,}682{,}706{,}116{,}820 = 0.099378\%\)，与旧值四舍五入到三位都显示 0.099%，所以比例表述不受影响，但总量字段本身必须能被逐项复算。

---

## 二、差额定位结论

1. **逐档字段本来就是对的**。旧文件里 `s4_verify_k08` 行的 `hashes_scanned = 272,616`、`s4_verify_k16` 行的 `61,354,896` 都与 `n × m` 一致。
2. **k=24 / k=32 两行没有显式哈希字段**，只写了范围字符串——这正是手工汇总容易出错的位置。
3. **没有任何计数器能产生 1,000,492**。五次调用的 `n`、`m`、命中数都记录在案，`n × m` 求和只有 1,672,243,320；差额不对应任何一次调用的任何字段，也不对应任何批数（1,000,492 不是 12 的整数倍，也不等于任何 `n` 或 `n×12`）。
4. **结论**：旧总量字段是我在写 JSON 时手工填入的汇总值，属于错误的手工汇总，不是未记录的额外计算。`discrepancy_explained = false` 的含义是"无法归因到某个具体计数器"，而不是"还有一批未入账的复算"。

因此不涉及对原始输出、hit 索引或 mismatch 结论的任何改动——被修正的只有汇总字段。

---

## 三、修正产物

| 文件 | 说明 |
|---|---|
| `results/s4_validation.json` | 原始，保留不动（含错误总量字段） |
| `results/s4_validation_v2.json` | 修正版：`hash_ledger` 逐项台账 + 机器求和总量 1,672,243,320 + 差额说明 |
| `s4_build_validation.py` | 汇总生成器：从五份 verifier 输出读取 `start/n/m/count` 求和，内含 `assert total == 1672243320` 断言，禁止再出现手工总量 |

这也补齐了一个此前未落盘的缺口：k=24 与 k=32 的终点窗口扫描原先只把结果打到终端，没有存文件；本轮已重跑并保存为 `s4_verify_k24_window.json`、`s4_verify_k32_window.json`（各 128 批、命中各 1，位置分别为 1,403,331,648 与 138,817,042,587）。

---

## 四、顺带修正的一处表述（权重口径）

冻结权重 \(w_j = H_j(\ln 2)^2\) 是小 \(q_j\) 近似，不是严格逆方差。按负二项方差与一阶 Delta method：

\[
\operatorname{Var}(y_j)\approx \frac{1-q_j}{H_j(\ln 2)^2},\qquad
w_j^{*}=\frac{H_j(\ln 2)^2}{1-q_j}
\]

用精确权重重算：\(SE_b^{*}=0.0030552\)（冻结值 0.0030874），CI99 \(=[0.987919,\ 1.003658]\)，仍整体落入 \([0.95,1.05]\)，Gate B 结论不变；冻结区间略保守（宽约 1%）。

论文表述固定为："model-derived weights under the small-q approximation (exact inverse-variance weights give SE = 0.003055)"，不得称其为精确模型方差权重。

---

## 五、权重口径：新旧斜率完整对照

改变权重不仅改变标准误，也改变斜率估计本身。两套权重的完整结果：

| 口径 | 权重 | 斜率 b | SE | 99% CI | 判定 |
|---|---|---|---|---|---|
| 冻结（小 q 近似） | \(w_j=H_j(\ln2)^2\) | 0.9958981830 | 0.0030874150 | [0.9879455288, 1.0038508371] | 通过 |
| 精确（一阶逆方差） | \(w_j^{*}=H_j(\ln2)^2/(1-q_j)\) | **0.9957884958** | **0.0030551844** | [0.9879188623, 1.0036581292] | 通过 |

差异：\(\Delta b = b^{*}-b = -1.097\times10^{-4}\)（−0.011%），\(\Delta SE = -3.22\times10^{-5}\)。两套区间都完整落在 \([0.95,1.05]\)，Gate B 结论与权重口径无关；冻结区间略宽约 1%，属保守侧。

论文固定表述：Model-derived weights under the small-\(q\) approximation（精确逆方差权重给出 \(SE=0.003055\)）。不得称为精确模型方差权重。

---

## 六、台账字段语义（新增三标志）

为避免 `discrepancy_explained: false` 被误读成"还有未入账的计算"，v2 中拆成三个独立布尔量：

| 字段 | 值 | 含义 |
|---|---|---|
| `ledger_reconciled` | true | 现有五次调用台账求和闭合，1,672,243,320 |
| `historical_aggregate_error` | true | 旧总量字段是手工汇总错误 |
| `counter_attribution_available` | false | 无法把差额 1,000,492 归因到某一次调用或某个计数器 |

---

## 七、状态

```
S4_NUMERICAL_REVIEW: PASS
S4_CPU_HASH_TOTAL: RECONCILED            (1,672,243,320)
S4_HISTORICAL_AGGREGATE_ERROR: CONFIRMED
S4_IMPLEMENTATION_VALIDATION: PASS_WITH_SCOPE_LIMITS
S4_K24_FULL_RECOUNT: RUNNING             ([0,B3+64), 1,403,331,713 batches, 1.684e10 hashes)
S4_K32_FULL_RECOUNT: NOT_PERFORMED
S4_PREREGISTRATION_TIMING: DISCLOSED
S4_INVALID_INITIAL_RUN: RETAINED_EXCLUDED
S4_REAL_DER_VALIDATION: NOT_ESTABLISHED
S5: LOCKED_PENDING_FINAL_S4_REVIEW
S5_EXECUTION_APPROVED: NOT ISSUED
```

台账细节（防止重复计数）：k=24 全量复算覆盖了原第 3、4 项（前缀 + 终点窗口）的全部批次，完成后应作为**替代**记录列示，其哈希量不得叠加到 1,672,243,320 上；旧两项保留以示历史，合计仍按原台账计。
