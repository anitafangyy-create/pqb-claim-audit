# v33_audit — v3.3 冻结工具的合成验证夹具

用途：把此前分散在临时目录里的反例夹具固化到项目内，使 v3.3 的验证可以一条命令复现。

运行：

```
cd pqb-security-research/c3_scaling/v33_audit
python3 run_all.py
```

产物：`logs/<套件>.log` 六份原始输出，以及末尾汇总表。退出码 0 表示六个套件全部通过。

## 套件清单

| 脚本 | 档数 | 覆盖对象 |
|---|---|---|
| `../s5_freeze_v3_3_selftest.py` | 36 | 参数与退出码、日志读侧自洽、路径与锁、绑定写侧、锚定行写侧、状态判定、序号 2 基准 |
| `h.py` | 20 | §12 状态反例 C1–C19 |
| `e2e.py` | 5 | abandon 写路径 E1–E5 |
| `t2.py` | 11 | 终态 schema D1–D11 |
| `t3.py` | 9 | 候选绑定 B1–B9 |
| `t4.py` | 18 | 绑定/锚定/时间专项 E1–E18 |

## 约束

- 每个夹具都在 `tempfile.mkdtemp()` 下自建工作根，只在其中写 `results/`，不触碰项目 `results/`。
- 不执行真实 `freeze` / `bind-seal` / `commit` / `abandon`；涉及这些入口的用例只走拒绝分支。
- 夹具按源码绝对定位 `../s5_freeze_v3_3.py`，换版本时必须重新核对，不能沿用旧的通过结论。
- 这些结果只说明"在明确违规的输入上稳定拒绝、在合法输入上给出预期状态"，不等于真实崩溃恢复验证，也不等于实现通过。

## 2026-12-09 补测：崩溃注入与端到端全链

新增三个脚本，套件从 6 个扩到 8 个：

| 套件 | 脚本 | 断言 | 说明 |
|---|---|---|---|
| e2e_full | `e2e_full.py` | 36 | freeze→bind-seal→commit 全链、INTENT_ONLY/AFTER_MANIFEST 残局 abandon、已提交目录重复操作 |
| crash | `crash.py` | 21 | 三个写入点 SIGKILL：after_seal / after_anchor / after_terminal |

支撑文件：

- `e2e_common.py`：临时副本构造（copytree）、伪造 prereg v3 与 lifecycle 证据、统一调用入口；
- `crash_probe.py`：崩溃探针，包装写入函数后 `SIGKILL` 自身，不修改被审源码。

运行 `python3 run_all.py` 即为 8 套件一次跑完。注意 `e2e_full.py` 当前会以 **DEFECT** 退出 1：
已定位源码缺陷 P0-1（被拒绝的 `freeze` 在拒绝前已写入 intent，使已完成事务的目录转为
INCONSISTENT），详见 `deliverables/S5 v3_3 崩溃与端到端验证报告（20261209）.md`。
补丁落地后该档会自动翻为 PASS，无需改测试。

## 2026-12-09 v3.4：P0-1 修复与 A/B 用法

`freeze` 新增存在性前置闸门（manifest / SEAL / 锚定日志已存在，或终端日志已有
`COMMITTED` → 拒绝且零写入）。修复前该拒绝发生在 `append_intent` 之后，会把已完成
事务的目录打成 `INCONSISTENT`。

夹具通过环境变量 `S5_TOOL_SRC` 选择被审源码，默认指向 `../s5_freeze_v3_3.py`：

```
S5_TOOL_SRC="$PWD/../s5_freeze_v3_4.py" python3 run_all.py   # v3.4：8 套件全绿
python3 run_all.py                                          # v3.3：e2e_full 记 DEFECT 1
```

`selftest` 项随之切换为与被审源码同名的 `*_selftest.py`（v3_4 → `s5_freeze_v3_4_selftest.py`）。

## 2026-12-10 增补：t5（§13/§14 逐条核）

`t5.py` 补上两段此前只有"看着对"、没有用例的部位：

- §13：逐项篡改 SEAL（gate 改值/多键/少键、顶层多键/少键、tool 哈希、supersedes、
  optional_binaries 第三态、rehearsal、sequence、manifest 条目数），每项都要求
  commit 拒绝且零写入——验证 11 键 gate 是**全等**而非子集。
- §14：C1 状态、C2/C3 外部哈希、C4 意图分叉（朴素改写与重算 txn_id 两种）、
  C7 绑定候选、SEAL 缺失，逐条要求拒绝且不新增锚定行/终态。

套件数现为 9 个（selftest / h / e2e / t2 / t3 / t4 / e2e_full / crash / t5），
合计 201 项断言。未覆盖 C8–C13 的"写后读回不一致"路径。
