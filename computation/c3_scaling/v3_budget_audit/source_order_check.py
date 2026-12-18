#!/usr/bin/env python3
"""扫描器源码的顺序与结构静态断言（本机可跑；不替代编译与设备运行）。

起因：R-23 要求"陈旧 progress.json 只能在全部只读校验通过后归档"，而早期实现把
unlink 放在取得锁之后、ckpt_load 之前，导致参数/绑定/检查点损坏被拒时目录已被改。
该顺序无法在本机通过运行验证（源码未编译），因此用源码级断言固定：

  O-1 取得锁之后到 ckpt_load 之前，不得出现任何删除/改名 progress.json 的调用；
  O-2 archive_stale_progress 的调用必须晚于 ckpt_load、晚于恢复日志统计；
  O-3 归档函数必须用 rename（保留证据）并做两次目录 fsync，且失败返回非 0；
  O-4 progress_store 必须 fsync 临时文件、rename、fsync 目录，且字段集固定；
  O-5 段提交处必须先 unlink progress.json 再写检查点（提交与"未提交"状态不共存）。

用法：source_order_check.py [path/to/s5_budget_v3.cu]
退出码：0 全部通过；1 有不满足项。
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.abspath(os.path.join(HERE, "..", "s5_budget_v3.cu"))

checks = 0
failed = 0
bad = []


def ck(cond, label):
    global checks, failed
    checks += 1
    if not cond:
        failed += 1
        bad.append(label)
    print("  %s %s" % ("ok  " if cond else "FAIL", label))


def main(path):
    src = open(path, encoding="utf-8").read()
    print("[source] %s" % path)

    i_lock = src.find("flock(lockfd,LOCK_EX|LOCK_NB)")
    i_load = src.find("ckpt_load(ckpt_dir,P,&C")
    i_evt = src.find('scan_event_log(ckpt_dir+"/recovery.log"')
    i_arch_def = src.find("static int archive_stale_progress")
    i_arch_call = src.find("archive_stale_progress(ckpt_dir,&why)")
    ck(i_lock > 0 and i_load > i_lock and i_evt > i_load and i_arch_def > 0 and i_arch_call > 0,
       "关键位置全部定位成功（flock < ckpt_load < 恢复日志统计 < 归档调用）")

    between = src[i_lock:i_load]
    hits = []
    for pat in ('unlink((ckpt_dir+"/progress.json")', 'unlink((ckpt_dir+"/progress.json.tmp")',
                'rename((ckpt_dir+"/progress.json")'):
        if pat in between:
            hits.append(pat)
    ck(not hits, "O-1 取锁后到 ckpt_load 之间没有任何删除/改名 progress.json（发现 %r）" % (hits,))

    ck(i_arch_call > i_evt, "O-2 归档调用晚于全部只读校验（含恢复日志统计）")

    arch = src[i_arch_def:src.find("// --- R-10", i_arch_def)]
    # 锚点更新（v47-C05）：归档函数内的目标变量名早已由 dst 改为 dstp/dstt，
    # 旧锚点 "rename(p.c_str(),dst.c_str())" 因此恒假——这项检查长期处于"永远失败"状态，
    # 既没通过过，也没人注意到它其实没在检查任何东西。改为匹配 dst 前缀。
    ck(re.search(r"rename\(p\.c_str\(\),dst\w*\.c_str\(\)\)", arch) is not None,
       "O-3a 归档用 rename 保留证据")
    ck(arch.count("fsync_dir(") >= 2, "O-3b 归档做目录 fsync（quarantine 与父目录）")
    ck("return -1" in arch and "REFUSED_STALE_PROGRESS_ARCHIVE" in src,
       "O-3c 归档失败向上拒绝，不静默忽略")

    ps = src[src.find("static int progress_store"):i_arch_def]
    ck("write_all_fsync(tmp,body,false)" in ps and "rename(tmp.c_str()" in ps
       and "fsync_dir(dir)" in ps, "O-4a 进度事件：fsync 临时文件 → rename → fsync 目录")
    for f in (r'\"schema\":\"pqb-s5-progress/1\"', r'\"pid\":', r'\"seg_start\":', r'\"seg_end\":',
              r'\"batches_done\":', r'\"waves_done\":', r'\"phase\":\"scanning\"',
              r'\"note\":\"uncommitted\"'):
        ck(f in ps, "O-4b 进度事件字段 %s" % f.replace('\\"', '"'))

    i_unlink = src.find('unlink((ckpt_dir+"/progress.json").c_str());   // 该段已提交')
    i_store = src.find("C.phase=\"idle\";", i_unlink) if i_unlink > 0 else -1
    ck(0 < i_unlink < i_store, "O-5 段提交：先 unlink 进度事件、再落已提交检查点")

    ck(re.search(r'if\(c->spent_lb>1\)', src) is not None,
       "O-6 检查点加载拒绝 spent_lower_bound 越界（只允许 0/1）")

    # ---- R-24 / Q3：三阶段边界的文本锚点校验 ----
    # 说明：这些断言只校验"代码文本里的先后与所属区域"，不能证明运行期行为；
    # 运行期证据由 v3_budget_audit/r24_phase_order_probe.sh 在设备侧给出。
    i_p0 = src.find('[phase0] lock acquired dir_created=%d lock_created=%d')
    i_p1 = src.find('[phase1] validation ok has_ckpt=%d tail_pending=%d')
    i_p2 = src.find('[phase2] recovery writes done q_events=%llu')
    i_qt = src.find("quarantine_tail(ckpt_dir,C.hp_bytes,hits_size")
    i_ck0 = max(src.find('cannot write initial ckpt'),
                src.find('REFUSED_CKPT_INIT_WRITE_FAILED'))
    i_persist = src.find("REFUSED_RECOVERY_STATE_PERSIST")
    # A-1：锚点存在性自检。锚点找不到时，下游检查会因为 i_* == -1 而恒假，
    # 但表现形式只是"某一项一直失败"或"某一项一直通过"，容易被当成已知噪音忽略。
    # 本批就发现了三处这种静默失效（O-3a / R-24 / O-9）。先单独断言锚点齐全。
    anchor_map = {
        "phase0_log": i_p0, "phase1_log": i_p1, "phase2_log": i_p2,
        "quarantine_tail_call": i_qt, "initial_ckpt_write": i_ck0,
        "recovery_state_persist": i_persist,
    }
    miss = sorted(k for k, v in anchor_map.items() if v < 0)
    ck(not miss, "A-1 文本锚点全部可定位（缺失会使对应检查恒假）%s"
       % ("" if not miss else "：缺失 " + ",".join(miss)))
    ck(i_p0 > 0 and i_p1 > i_p0 and i_p2 > i_p1 and i_qt > 0 and i_ck0 > 0 and i_persist > 0,
       "R-24 三个阶段的日志锚点与 Phase 2 写入点全部定位成功")
    ck(i_lock > 0 and i_p0 > i_lock and i_p1 > i_p0,
       "O-7 取锁后的第一件事是打印 phase0 事实日志，Phase 1 校验在其后")
    ck(i_p1 < i_arch_call < i_p2 and i_p1 < i_qt < i_p2,
       "O-8 归档陈旧进度与隔离未提交尾部都只在 Phase 2 内调用（晚于 Phase 1 通过标记）")
    i_repair_p1 = src.find('scan_repair_log(ckpt_dir+"/recovery_repairs.log",&reps,&rerr)')
    ck(i_repair_p1 > 0 and i_ck0 > i_repair_p1 and i_ck0 > i_p1,
       "O-9 新目录的初始检查点只能在 Phase 1 修复日志校验之后写入")
    ck(src.count("quarantine_tail(ckpt_dir,C.hp_bytes,hits_size") == 1,
       "O-10 隔离未提交尾部只有唯一调用点（不存在 Phase 1 内的第二处写入）")
    ck(i_persist > i_qt,
       "O-11 隔离结果在 quarantine_tail 之后立即持久化到检查点（不再只写 recovery.log）")
    # 只校验"是否如实登记"，不去追查措辞否定式：源码里出现该短语仅作为免责说明时也会命中，
    # 因此改查两个事实变量是否真的在取锁前被采集并打印。
    ck('dir_preexisted' in src and 'lock_preexisted' in src
       and 'dir_created=%d lock_created=%d' in src,
       "O-12 源码在取锁前采集目录/.lock 是否已存在，并打印 dir_created/lock_created")

    print("\n[source order] checks=%d failed=%d" % (checks, failed))
    for b in bad:
        print("  - %s" % b)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT))