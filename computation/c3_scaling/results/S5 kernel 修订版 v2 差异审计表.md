# S5 kernel 修订版 v2 差异审计表（修订序列 R2）

定位：本文档处理审核方对 `s5_budget.cu`（v1，sha256 `5b7ec9f69ea4231c6c20056335800e6921d2fad80adb4b236f9544144445f6e6`）提出的四项缺陷。
按要求**不重建、不修改**已冻结的卷宗：v1 源码、`results/s5_prereg.json`、`s5_freeze_manifest.sha256`（26 项）、`s5_SEAL.json`（sequence 2）、审计日志、`deliverables/S5_预注册文件包_20261207_v12.zip` 全部保持原状。
v2 是独立新增文件，尚未纳入冻结链，是否进入 SEAL sequence 3 由审核方裁定。

修订版文件：`c3_scaling/s5_budget_v2.cu`，sha256 `a76d74cc5c642a58411e06f5bef125991b6f273ded092424dc9b8d87d79c0554`；
二进制（sm_89，`nvcc -O3 -std=c++17`）`4f29240ae628890e5e5d236b7422ecafd91376fe617d00c472ad7f03117cc0a1`。

---

## 1. 逐项差异

| 审核项 | 审核方判断 | v1 位置 | v2 改动 | 验证方式与结果 | 结论 |
|---|---|---|---|---|---|
| 实际 SHA-256 执行次数 | 不通过（P0） | L80–83 循环 + L168–174 输出 | 每线程寄存器累加 `local++`；kernel 末尾块内 shared 规约，每块一次 `atomicAdd`；host 输出 `hashes_actual` | k=8 探针：nominal 786,432、actual 770,142、saved 16,290；`actual == nominal − Σ(11−v_first)` 成立 | 已修正 |
| 首次命中 variant 不可还原 | 不通过（P0） | 只保存 batch 索引 | 新增 `first_hit_variant[]`，与 `indices[]` 一一对应 | hashlib 逐条复算 2,992 条，不一致 0 条 | 已修正 |
| 跨 wave 累计截断静默 | 有条件（P1） | L148–155 只按单 wave `cnt>CAP` | 每 wave 读回 `cnt` 计入 `hits_total`，实际写入数计入 `hits_saved`，差值输出 `hits_dropped`；wave 间 `cnt` 清零，位置与累计不混用 | cap=8 单 wave：total 2,992 / saved 8 / dropped 2,984；cap=8 拆 4 个 wave：结果完全相同 | 已修正 |
| 参数输入检查 | 不通过（P1） | `atoi`/`strtoull` 无尾随检查；`parse_hex` 用 `strlen/2` | `parse_u64_strict`（errno + endptr + 区间）；`parse_hex_strict`（必须偶数长度、字节数精确、逐字符校验）；`WAVE≥1`、`1≤M≤256`、`nbytes*8==k`、`CAP≥1` | wave=0 / m=300 / 奇数 hex / `12x` 四种输入均 exit=2 且不产出 JSON | 已修正 |
| CUDA 返回值 | 需要加强（P2） | L127–130、L135 未检查 | `CUDA_CHECK` 宏覆盖 malloc/memcpy/memset/event/kernel launch/同步/回读，失败打印错误码并 exit 1 | 编译后全部路径经该宏；正常路径无告警 | 已修正 |
| `lambda_expected` 口径 | 名称与含义错位 | L170–173 实为 `B·M·2^-K` | 拆成 `lambda_model = B·q_m`（批次级）与 `lambda_variant_level = B·M·2^-K`（对照） | 正式参数：B·q_m = 31.999999999832653，B·M·2^-K = 31.999999999992724，相对差 5.002e-12；k=8 探针下二者为 3,006.85 vs 3,072.00（差 2.1%） | 已修正 |
| SHA-256 正确性 | 静态通过、待测试向量 | L34–56 | 新增 `--selftest`，对两条固定 32 字节消息在 GPU 上出摘要 | msgA `630dcd29…710dd`、msgB `a5e09433…a1ecf`，与 Python hashlib 逐位一致 | 已补测试 |
| 语义与 v1 一致 | — | — | 未改变：12 variant、首次命中 break、外层不提前结束 | 同一 k=8 探针，v1 `count`=2,992 与 v2 `hits_total`=2,992，索引列表完全相同 | 无回归 |

---

## 2. 新增输出字段

`nominal_hashes`（= n×m）、`hashes_actual`、`hashes_saved`、`hits_total`、`hits_saved`、`hits_dropped`、`first_hit_variant[]`、`lambda_model`、`lambda_variant_level`、`waves`、`cap`、`wall_s`。
v1 的 `hashes` 字段不再出现，避免把名义值当实测吞吐量引用。

---

## 3. 计数器开销

k=40、n=2^30（12,884,901,888 次哈希），v1/v2 交替各 3 次：

| | 第 1 次 | 第 2 次 | 第 3 次 | 均值 |
|---|---|---|---|---|
| v1 wall | 2.029 s | 2.037 s | 2.041 s | 2.036 s |
| v2 wall | 2.059 s | 2.067 s | 2.074 s | 2.067 s |

**开销约 +1.5%**，来源是每块一次规约与原子加（每块摊到约 768 次哈希上）。
含义：v2 的 `hashes_actual / wall_s` 会比 v1 的名义吞吐量低约 1.5%，这部分差异属于测量本身，不能剔除后与 v1 的 6.2 GH/s 直接比较。若审核方要求把开销压到更低，可改为 warp 级规约，预计可降到 0.5% 以内。

---

## 4. 测试过程中发现并修掉的自身缺陷（须记录）

第一版 v2 用 `qsort` 只排序索引数组，`first_hit_variant` 数组未参与排序，导致两数组错位。
该错误被"hashlib 逐条复核 first_hit_variant"这一项检查直接抓出（当时 2,992 条全部不一致）。
修正为记录结构体 `{idx, v}` 成对排序后复测，不一致 0 条。
这说明该项检查不是形式检查；同时也说明 v2 的 `first_hit_variant` 在修正前不可用于任何推断。

---

## 5. 仍未覆盖 / 需审核方裁定的事项

- v2 **尚未**纳入 manifest 与 SEAL；是否进 sequence 3、是否需要用 v2 重跑 k=8 探针以外的历史证据，属审核方裁定范围。
- 正式参数（2^45 预算）尚未运行，`hashes_actual` 与真实 GH/s 只有到运行时才有值；本文档中的 176 次节省量仍是数学期望。
- 计数器的 +1.5% 开销只在 2^30 规模上测过，2^45 全量下比例应相近但未实测。
- 未做 SASS 级审计、未在第二块 GPU 上复跑；`CAP` 上限已收紧到 2^24，仍保留 `hits_dropped` 作为兜底。
- batch 覆盖的上限：grid 封顶 262,144 块，靠 grid-stride 走完 wave；这一点与 v1 相同，未改。