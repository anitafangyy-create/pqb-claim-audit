# PQB claim audit — framework, records and verification scripts

### PQB 主张审计：框架、记录与校验脚本

> English first, 中文 follows, in every section. Tables are merged so the two languages sit
> side by side. 每节先英文后中文，表格左右对照。

Archived release:
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25376253.svg)](https://doi.org/10.5281/zenodo.25376253)
— 归档版本 v1.0.0 的 DOI 见左侧徽标，引用该 DOI 即指向本仓库的 v1.0.0 快照。

Code and data behind a specification-driven audit of the post-quantum security claims made for
**PQB** (post-quantum Bitcoin), and behind the audit framework that produced it.

这是对 **PQB**（后量子比特币）后量子安全声明所做规范驱动审计的代码与数据，以及完成该审计的
框架本身。

Companion to *A Specification-Driven Framework for Auditing Post-Quantum Security Claims:
Evidence and Limitations from a Bitcoin Case Study* (manuscript under review). The manuscript,
the compiled PDFs and the submission package are **not** part of this repository.

配套论文为 *A Specification-Driven Framework for Auditing Post-Quantum Security Claims:
Evidence and Limitations from a Bitcoin Case Study*（审稿中）。**稿件正文、编译后的 PDF 与投稿包
均不在本仓库内。**

The point of the repository is narrow: every classification reported in the paper can be
**recomputed from the shipped records** rather than trusted. If a number in the paper is wrong, a
script here should disagree with it.

本仓库的定位很窄：论文报告的每一条分类都可以**从随附记录复算**，而不必依赖信任。如果论文里某个
数字有误，这里的脚本应当与它相矛盾。

## Quick start / 快速开始

```bash
python3 -m pip install -r requirements.txt
bash verify_all.sh
```

`verify_all.sh` runs four independent suites and prints one result per suite:

`verify_all.sh` 跑四套互相独立的校验，每套打一行结论：

| suite / 套件 | establishes / 它确立什么 | expected / 预期 |
|---|---|---|
| `measurement/04_checks/run_all_checks.sh` | every reported quantity recomputed from the raw run records<br>论文报告的每个量都从原始运行记录重算 | `23/23 checks passed` |
| `framework/check_consistency_v3.py` | the rule table is total, deterministic and agrees with its own enumeration<br>规则表完备、确定，且与自身穷举结果一致 | `216/216`, `ALL CHECKS PASSED` |
| `transferability/verify_case.py` | the second case's 13 claims classified by the same engine, unmodified<br>第二案例 13 条主张由同一引擎、未经修改地分类 | `13 claims, all states reproduced` |
| `synthetic_controls/evaluate_v2.py` | a control scenario re-classified from its material<br>一个对照场景从其材料重新分类 | a state JSON on stdout |

No network access, no writes outside the package. Python 3.12 with numpy, scipy and matplotlib.

不联网，除包内目录外不写任何文件。需要 Python 3.12 与 numpy、scipy、matplotlib。

## What is where / 目录结构

| path / 路径 | contents | 内容 |
|---|---|---|
| `framework/` | five-dimension evidence schema, priority-ordered rule table, the 18-claim matrix for the Bitcoin case, and the exhaustive consistency check (108 populated tuples, each evaluated once with the essential-gap flag set and once cleared = 216). Revisions 1 and 2 are kept beside revision 3 as the rule-revision trail.<br>五维证据结构、按优先级排序的规则表、比特币案例的 18 条主张矩阵，以及穷举一致性核对（108 个已填元组，每个在 essential-gap 标志置位与清位下各判一次，共 216）。修订 1、2 与修订 3 并列保留，作为规则修订轨迹。 | `check_consistency_v3.py`, `decide_v2.py` |
| `measurement/` | the fixed-budget run records: hit files, terminal checkpoints, per-segment logs, interruption and recovery traces with their sampling series; the archive's own result JSON; the pre-registered recomputation script.<br>定预算运行记录：命中文件、终止检查点、分段日志、中断与恢复轨迹及其采样序列；归档自带的结果 JSON；预注册的复算脚本。 | `04_checks/run_all_checks.sh` |
| `synthetic_controls/` | designed-failure programme with seven control scenarios (D0–D6): a normal-material baseline, five single-dimension interventions, and one repeated-sampling scenario with two arms of 200 repetitions each. Pre-registration digests and frozen expected outcomes are included.<br>设计性失效实验，七个对照场景（D0–D6）：正常材料基线、五个单维干预、一个重复采样场景（两臂各 200 次）。附预注册摘要与冻结的预期结果。 | `evaluate_v2.py <run_dir>` |
| `transferability/` | second case, at document level: 13 claims extracted from FIPS 205 and classified by the same rules, with a source register.<br>文件层第二案例：从 FIPS 205 抽取 13 条主张，用同一套规则分类，附来源登记表。 | `verify_case.py` |
| `computation/` | specification-level arithmetic and probe experiments behind the case study: pin-multiplicity and budget accounting, sampler-bias and sensitivity analyses, a DER-constrained reference implementation, a secp256k1 multiplicity audit, attack-inspired recoverability probes, and one recorded remote baseline.<br>案例研究背后的规范层算术与探针实验：销定重数与预算记账、采样偏差与敏感性分析、DER 约束的参考实现、secp256k1 重数审计、受攻击启发的可恢复性探针，以及一次留档的远程基线。 | see `computation/README.md` |
| `audited-artifact/` | a pin (commit, tree and file hashes) for the audited repository, plus a script that fetches exactly that revision. The audited project is **not** redistributed here.<br>审计对象的 pin（提交、tree 与文件哈希），以及精确拉取该版本的脚本。被审计项目**不**在本仓库再分发。 | `fetch.sh` |

## Reproducing specific numbers / 复现具体数值

| paper quantity | 论文中的量 | script / 脚本 | where the value appears / 值出现在 |
|---|---|---|---|
| 216 rule evaluations, coverage per rule | 216 次规则判定，逐规则覆盖数 | `framework/check_consistency_v3.py` | stdout, sections `[1]`–`[6]` |
| X = 29 hits against E[X] = 32.0; Σv = 176; 11X − Σv = 143; accepted over [27, 45] | X = 29 次命中、期望 32.0；Σv = 176；11X − Σv = 143；接受域 [27, 45] | `measurement/03_scripts/verify_from_raw.py` | `measurement/04_checks/INDEX.csv` |
| L̂ = 40.142, 98% interval [39.534, 40.834] over (39, 41) | L̂ = 40.142，98% 区间 [39.534, 40.834]，判据域 (39, 41) | `measurement/03_scripts/recompute_tost_20261216.py` | same |
| size 0.00780465, peak power at the true rate | 检验规模 0.00780465，真实率处的峰值功效 | `measurement/03_scripts/recompute_tost_20261216.py` | same |
| five power values at the nominal and shifted rates | 名义率与偏移率下的五个功效值 | `measurement/03_scripts/verify_from_raw.py` (tier `recomputed-script`) | same |
| 288 = 6 · 12 · 4 pinning multiplicity; 2^47.198 in the specification's own accounting | 288 = 6·12·4 的销定重数；规范自身记账中的 2^47.198 | `computation/c3_scaling/` | `results/`, `deliverables/` |
| D6 arms: 168/200 and 72/200 | D6 两臂：168/200 与 72/200 | `synthetic_controls/observed_outcomes_v2.csv`, regenerable with `run_controls_v2.py` | `comparison_report_v2.txt` |

Each quantity is tagged with the tier at which it can be checked — `recomputed-raw`,
`recomputed-param`, `recomputed-script`, `regenerated` or `archived-only` — because those are not
equivalent claims and the paper does not treat them as equivalent.

每个量都标注了它可被核对的层级——`recomputed-raw`、`recomputed-param`、`recomputed-script`、
`regenerated` 或 `archived-only`——因为这几种说法并不等价，论文也没有把它们当作等价。

## Data protection / 数据保护

The raw records are released with exactly two fields masked, `device_uuid` and `device_arch`,
replaced by `REDACTED`. `measurement/REDACTION_LOG.md` records every substitution with before and
after digests. No other byte was changed, and that claim is not left to be trusted either: the
full check suite passes **23/23 on the masked copy**, which is what it would fail if anything else
had moved.

原始记录在发布时只遮掉两个字段：`device_uuid` 与 `device_arch`，替换为 `REDACTED`。
`measurement/REDACTION_LOG.md` 逐条记录每次替换及其前后摘要。其余字节未改；这句话也不靠信任——
完整校验套件在**脱敏副本上 23/23 通过**，只要别处动过一个字节，它就会失败。

Infrastructure identifiers — a platform account, an SSH endpoint and address, two container IDs,
one rented-instance endpoint — were replaced with placeholders before publication; the list is in
`computation/REDACTION.md`. Code covered by the pre-registration hash set was **not** edited: a
cosmetic path is not worth breaking a recorded digest.

基础设施标识——一个平台账号、一个 SSH 端点与地址、两个容器号、一个租用实例端点——在发布前已替换
为占位符，清单见 `computation/REDACTION.md`。被预注册哈希集覆盖的代码**未**改动：为一条路径好看
而破坏已记录的摘要，不值。

## What this repository cannot show / 本仓库不能证明什么

Stated here for the same reason the paper states it in the body rather than in a closing
paragraph. / 放在这里，理由与论文把限制写在正文而非结尾段落相同。

- **No source for the audited binary.** The executable that produced the run records is archived
  as a build digest only; the audit cannot rebuild it. <br>**被审计二进制没有源码。** 产生运行记录的可执行文件只以构建摘要留档，审计无法重建它。
- **Input uniqueness is not settled.** Whether the measured input population is the one the
  specification intends cannot be checked from inside the run. <br>**输入唯一性未定。** 被测输入总体是否就是规范意图的那一个，无法从运行内部判定。
- **Records are not re-executed.** The package recomputes quantities from stored records; it does
  not re-run a scan, and it has no device. <br>**记录不重跑。** 本包只从存档记录复算，不重跑扫描，也没有设备。
- **One coder.** Dimension assignment is researcher judgement. A protocol for a second,
  independent coding of a subset exists and is frozen, but no second coder has completed it, so
  no inter-rater figure is reported anywhere. <br>**单一编码者。** 维度赋值属研究者判断。子集的第二人独立编码方案已存在并冻结，但尚无第二人完成，因此全文不报告任何信度系数。
- **Designed defects only.** The synthetic controls show that the rules detect the failure modes
  they were built to contain. They say nothing about unknown ones. <br>**只覆盖设计性缺陷。** 合成对照证明规则能检出为其构造的失效模式，对未知缺陷不作任何断言。
- **Document-level transfer.** The FIPS 205 case exercises three of the four states and supports
  transferability at the level of documents, not of implementations. <br>**仅文件层迁移。** FIPS 205 案例只行使四种状态中的三种，支持的是文件层面的可迁移性，不是实现层面。
- **One construction.** The case study is a single system, audited by the authors of the framework.
  <br>**单一构造。** 案例研究只有一个系统，且由框架作者自审。

## Environment / 环境

Python 3.12.1; numpy 2.4.4, scipy 1.17.1, matplotlib 3.10.8 at the time of release. The
verification suites need only the standard library plus scipy; matplotlib is needed to regenerate
figures. Device-side code (`*.cu`, `recount_mt.c`) is included for reference and is not built by any
script here.

发布时环境为 Python 3.12.1、numpy 2.4.4、scipy 1.17.1、matplotlib 3.10.8。校验套件只需标准库
加 scipy；重绘图形才需要 matplotlib。设备端代码（`*.cu`、`recount_mt.c`）仅为留档，本仓库任何
脚本都不编译它们。

## Licence and citation / 许可与引用

Code under MIT (`LICENSE`); data and documentation under CC BY 4.0 (`LICENSE-DATA`). Citation
metadata in `CITATION.cff`.

代码采用 MIT（`LICENSE`）；数据与文档采用 CC BY 4.0（`LICENSE-DATA`）。引用信息见
`CITATION.cff`。