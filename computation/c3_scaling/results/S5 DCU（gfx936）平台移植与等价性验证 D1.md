# S5 DCU（gfx936）平台移植与等价性验证（D1）

生成时间：2026-12-09（本地 UTC+8）
性质：**替代平台 / 旁证序列**。本文件记录在非 NVIDIA 硬件上对 R2.2.1a 源码的可执行性验证，
**不构成 sm_89 编译产物**，不替代 R2.2.1a 的 CUDA 编译与二进制哈希。

## 1. 环境

| 项 | 实测 |
|---|---|
| 入口 | `<account>@<scnet-host>`（端口与地址在公开版中略去） |
| 主机 | `<container-id>`，`root` |
| 加速卡 | 曙光 DCU，`hy-smi` 报 HCU0，51°C / 816 W / 上限 1000 W；`rocminfo` ISA `gfx936`，80 CU |
| 软件栈 | `/opt/dtk` + `/opt/dtk-26.04`，`hipcc`（HIP 6.3.26113），`hipify`，`rocminfo`，`hy-smi` |
| 缺失 | 无 `nvidia-smi`、无 `/dev/nvidia*`、无 `/usr/local/cuda`、无 `nvcc`、无 `/usr/bin/time` |
| CPU/内存 | 128 核，MemTotal 528,095,244 kB；根分区 1.8 T（已用 51%） |
| Python | 3.11.9 |

## 2. 移植方式（纯机械重命名）

    hipify-perl s5_budget_v2r2_1.cu > s5_budget_v2r2_1_hip.cpp

差异审计：把 hip 源做归一化（`hip/hip_runtime.h`→`cuda_runtime.h`，`hip[A-Z]`→`cuda[A-Z]`，删掉 hipify 追加的
重复 include）后与原 `.cu` 逐行 `diff`，**输出为空（rc=0）**，即：

- 设备端源码（`sha256_32`、S5 主 kernel、`selftest_kernel`、`hitrec`/`cmprec`）一个字符都没变；
- 全部 75 处改动都是 `cuda*` → `hip*` 的 API 名替换与一处 include；
- kernel 启动语法 `<<<>>>` 原样保留（2 处）。

这是本次等价性论证的关键前提：DCU 上跑的是**同一份设备端逻辑**，不是重写的实现。

## 3. 编译

    hipcc -O3 --offload-arch=gfx936 -o s5_budget_v2r2_1_dcu s5_budget_v2r2_1_hip.cpp

- 返回码 0，产物 42,656 字节。
- 4 条 warning：`void function is missing a return statement`（hip 源第 95/145/150/188 行，均为以 `if` 结尾的
  `__device__` void 函数）。属编译期风格告警，不影响返回值语义；nvcc 侧是否同样告警未观测（本机无 nvcc）。

## 4. 设备端 SHA-256 正确性（--selftest）

| 消息 | 设备输出 | Python hashlib | 一致 |
|---|---|---|---|
| A = 00..1f（32 B） | `630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd` | 同左 | 是 |
| B = 02‖nonce(8)‖盐(22)‖variant(1) | `a5e09433489eef6ef8ff2d54856e25f1561973db948f52da10bf19bbb14a1ecf` | 同左 | 是 |

说明：DCU 上 32 字节单块 SHA-256 与标准实现逐位一致，字节序（大端输出）无误。

## 5. CLI 参数矩阵（审核意见 6b，真实二进制）

`SALT=50514243533542323830000000000000000000000000`

| 用例 | argc | 期望 | 实测 rc | 输出 |
|---|---|---|---|---|
| 基线 | 7 | 0 | 0 | 正常跑完 |
| 指定 wave | 8 | 0 | 0 | 正常跑完 |
| wave+cap | 9 | 0 | 0 | 正常跑完 |
| 多余 1 个参数 | 10 | 2 | 2 | `argc=10 not accepted (expect 7, 8 or 9)` |
| 多余 2 个参数 | 11 | 2 | 2 | `argc=11 not accepted` |
| 缺 n_batches | 6 | 2 | 2 | `argc=6 not accepted` |
| wave=0 | 9 | 2 | 2 | `integer 0 out of range [1,18446744073709551615]` |
| cap=0 | 9 | 2 | 2 | `integer 0 out of range [1,16777216]` |
| k 非 8 倍数 | 7 | 2 | 2 | `nbytes*8 (40) != k (41)` |
| target 非十六进制 | 7 | 2 | 2 | `bad hex char at 0` |
| `--selftest` | 2 | 0 | 0 | 两条摘要输出 |

**这是 6b 第一次在真实编译产物上执行**（此前仅 host 副本）。argc 上限检查位于 `cudaSetDevice`/`hipSetDevice`
之前，因此 6b 的全部拒绝分支都不依赖设备，这也解释了为什么它能在此平台完整通过。

## 6. 与 CUDA（sm_89）运行结果逐字段对照

### 6.1 k=8 探针（65536 批、M=12、cap=4096）

| 字段 | CUDA R2.2.1 | DCU D1 | 一致 |
|---|---|---|---|
| hits_total | 2992 | 2992 | 是 |
| hashes_nominal | 786,432 | 786,432 | 是 |
| hashes_actual | 770,142 | 770,142 | 是 |
| hashes_saved | 16,290 | 16,290 | 是 |
| q_m | 0.04588091840961 | 0.04588091840961 | 是 |
| lambda_model | 3006.851869 | 3006.851869 | 是 |
| indices（2992 项） | — | — | **逐项相同，差异 0 条** |
| first_hit_variant（2992 项） | — | — | **逐项相同** |

索引与 variant 两个向量逐元素相同，意味着"首次命中提前退出 + 成对排序 + 丢弃计数"这条最容易出错的链路在
两种硬件上给出完全相同的记录集，不只是总数相同。

### 6.2 其余用例

| 用例 | CUDA | DCU | 一致 |
|---|---|---|---|
| cap=8 单 wave | saved 8 / dropped 2984 / actual 770,142 | 同左 | 是 |
| cap=8 4 wave | saved 8 / dropped 2984 / actual 770,142 | 同左 | 是 |
| M=1 单 wave n=2^24 | nominal==actual==16,777,216；hits 65,817；saved 4,096；dropped 61,721 | 同左 | 是 |
| M=1 16 wave n=2^24 | 同上 | 同上 | 是 |
| M=1 n=2^16 | hits 245 | hits 245 | 是 |
| k=40 n=2^30 | actual 12,884,901,888；hits 0；2.047 s / 6.293 GH/s | actual 12,884,901,888；hits 0；6.008 s / 2.144 GH/s | 计数一致，**性能不可比** |

k=40 的 6.008 s 与 2.144 GH/s 仅作环境记录：DCU 与 4080 SUPER 架构、编译路径、内存带宽全不同，
不得用于 S5 预算外推，也不进入任何判据。

## 7. 产物哈希

    s5_budget_v2r2_1.cu             97079586b56e39a6b4c6c9c515bb91d110a38a03a1ebd40e04e578fa538097ea
    s5_budget_v2r2_1_hip.cpp        7c73570ab142fe8f8551530def659977fd4089caa0a08d2d995ee4243cdb294f
    s5_budget_v2r2_1_dcu（二进制）   90876a53d1b61803e91b563087537b34569b00306ca63dc987087d23f28f2557

原始输出：`results/dcu_gfx936/{dcu_probe_k8,c8a,c8b,m1a,m1b,m1c,k40}.json` 与 `s5_budget_v2r2_1_hip.cpp`。

## 8. 结论与边界

**已获得：**
1. R2.2.1a 的 CLI 修复在真实 GCC/HIP 构建的二进制上按预期拒收多余参数（6b 全部用例通过）。
2. 设备端 SHA-256 与标准实现逐位一致。
3. 命中记录链路（索引、variant、丢弃计数、跨 wave 累计）在两种硬件上给出逐元素相同的结果。

**未获得、不得声称：**
1. 没有 `nvcc` 编译，没有 sm_89 二进制，`results/s5_binary_v2r2_1.sha256` 与草案
   `code_binding_r2_2_1.binary_sha256_remote_sm89` 仍为 `PENDING_RECOMPILE`。
2. DCU 的 42,656 字节产物是**旁证**，不能写进 sm_89 字段，也不代表 R2.2.1a 在冻结环境上通过。
3. 性能数字不可迁移（第 6.2 节末）。

**平台变更的审计含义：** 若今后把 S5 正式执行放到 DCU，则 pre-registration 中的执行平台、编译命令、
性能基准三处都要改写，属于序号 3 草案的内容变更，需审核方单独裁定；本轮不擅自改动草案任何统计字段与平台声明。