#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""device_identity_host —— 在无 GPU 机器上核对扫描器与启动器的 UUID 规范化规则一致。

做法：从 s5_budget_v3.cu 的 DEVICE_IDENTITY_BEGIN/END 之间抽出纯 C++ 函数原文，
用 clang++ 编成小程序，逐条喂用例；同一批用例喂 Python 侧 canon_uuid_hsa()，
两边结果必须逐条一致。设备 API（hipDeviceGetUuid / hipGetDeviceProperties）不在本测试覆盖内。
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
C3 = os.path.dirname(HERE)
CU = os.path.join(C3, "s5_budget_v3.cu")
LAUNCHER = os.path.join(C3, "s5_launcher.py")

U = "3f2a9c110d4b4e6a9f102b7c5d8e1a44"
CASES = [
    ("GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44", U),
    (U, U),
    (U.upper(), None),
    ("  GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44  ", U),
    ("", None),
    ("0" * 32, None),
    ("GPU-00000000-0000-0000-0000-000000000000", None),
    (U[:-1], None),
    (U + "0", None),
    ("GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a4", None),
    ("GPU-3f2a9c110d4b4e6a9f102b7c5d8e1a44", None),
    ("UUID-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44", None),
    ("3g2a9c110d4b4e6a9f102b7c5d8e1a44", None),
    ("GPU-3F2A9C11-0D4B-4E6A-9F10-2B7C5D8E1A44", U),
    ("GPU-3f2a9c11-0d4b-4e6a9f10-2b7c5d8e1a44", None),
]

CPP = r'''
#include <cstdio>
#include <string>
#include <vector>
int main(){
  std::vector<std::string> in;
  std::string line;
  while(std::getline(std::cin, line)) in.push_back(line);
  for(size_t i=0;i<in.size();i++){
    std::string out; bool ok=false;
    // 按形式分派：40 字符走 HSA 解析，32 字符走 HIP hex 校验（与 Python 侧同构）
    std::string t=in[i];
    size_t b=0; while(b<t.size() && (t[b]==' '||t[b]=='\t')) b++;
    size_t e=t.size(); while(e>b && (t[e-1]==' '||t[e-1]=='\t')) e--;
    t=t.substr(b,e-b);
    if(t.size()==40){ ok=di_uuid_from_hsa(t,&out); }
    else if(t.size()==32 && di_is_canon32(t)){ ok=true; out=t; }
    printf("%d %s\n", ok?1:0, ok? out.c_str() : "-");
  }
  return 0;
}
'''


def extract():
    src = open(CU, encoding="utf-8").read()
    b = src.index("// ==== DEVICE_IDENTITY_BEGIN ====")
    e = src.index("// ==== DEVICE_IDENTITY_END ====")
    return src[b:e]


def main():
    n = fail = 0
    body = extract()
    with tempfile.TemporaryDirectory() as td:
        cp = os.path.join(td, "di.cpp")
        exe = os.path.join(td, "di")
        open(cp, "w", encoding="utf-8").write(
            "#include <cstdio>\n#include <cstdlib>\n#include <iostream>\n"
            "#include <string>\n#include <vector>\n" + body + CPP)
        # 本机 libc++ 动态库架构不匹配：静态链 SDK 里的 libc++.tbd
        sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True,
                             text=True).stdout.strip()
        cmd = ["clang++", "-std=c++17", "-O1", "-nostdlib++",
               os.path.join(sdk, "usr/lib/libc++.tbd"), "-o", exe, cp]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print("  FAIL compile:\n%s" % r.stderr[:2000])
            print("[device identity host] checks=1 failed=1")
            return 1
        n += 1
        print("  ok   extracted helpers compile (clang++ -std=c++17)")

        payload = "\n".join(c[0] for c in CASES) + "\n"
        res = subprocess.run([exe], input=payload, capture_output=True, text=True)
        lines = res.stdout.strip().splitlines()
        if len(lines) != len(CASES):
            print("  FAIL case count %d != %d" % (len(lines), len(CASES)))
            fail += 1

        spec = importlib.util.spec_from_file_location("L", LAUNCHER)
        L = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(L)

        for (raw, want), line in zip(CASES, lines):
            parts = line.split(" ", 1)
            ok = parts[0] == "1"
            got = parts[1] if ok else None
            py = L.canon_uuid_hsa(raw) if len(raw.strip()) == 40 else L.canon_uuid_hex(raw)
            n += 1
            if got != want or py != want:
                fail += 1
                print("  FAIL %r -> cpp=%r py=%r want=%r" % (raw, got, py, want))
            else:
                print("  ok   %r -> %r" % (raw[:24], want))

    print("[device identity host] checks=%d failed=%d" % (n, fail))
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())