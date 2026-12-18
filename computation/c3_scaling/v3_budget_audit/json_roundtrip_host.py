#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""json_roundtrip_host —— 在本机（无 GPU）验证 s5_budget_v3.cu 里 JSON 字符串的写读往返。

做法：从 .cu 源码里按函数签名抽取 j_quote / j_ws / j_string 三个函数原文，
拼成独立 .cpp 编译运行；不复制、不改写函数体，避免与设备端实现分叉。
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "s5_budget_v3.cu")


def extract(text, signature):
    i = text.index(signature)
    j = text.index("{", i)
    depth = 0
    k = j
    while k < len(text):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[i:k + 1]
        k += 1
    raise RuntimeError("unbalanced braces for " + signature)


HARNESS = r"""
#include <cstdio>
#include <cstring>
#include <string>

%(code)s

static int fails = 0, checks = 0;

static void roundtrip(const std::string &s, const char *label){
  checks++;
  std::string q = j_quote(s);
  std::string inner = q.substr(1, q.size() - 2);
  size_t idx = 0; std::string out, err;
  std::string wrapped = "\"" + inner + "\"";
  if(!j_string(wrapped, idx, &out, &err)){ fails++; printf("  FAIL %%s: parse error %%s\n", label, err.c_str()); return; }
  if(idx != wrapped.size()){ fails++; printf("  FAIL %%s: trailing bytes\n", label); return; }
  if(out != s){ fails++; printf("  FAIL %%s: roundtrip differs (len %%zu vs %%zu)\n", label, out.size(), s.size()); return; }
}

static void decode(const std::string &escaped, const std::string &want, const char *label, bool expect_ok){
  checks++;
  size_t idx = 0; std::string out, err;
  bool ok = j_string(escaped, idx, &out, &err);
  if(expect_ok){
    if(!ok || out != want){ fails++; printf("  FAIL %%s: got ok=%%d\n", label, (int)ok); }
  } else {
    if(ok){ fails++; printf("  FAIL %%s: should be rejected\n", label); }
  }
}

int main(){
  std::string ctl;
  for(int c = 1; c < 0x20; c++){ ctl.push_back((char)c); }
  roundtrip("plain/path/hits.jsonl", "plain ascii");
  roundtrip("dir with \"quotes\"/f.jsonl", "double quote");
  roundtrip("dir\\with\\backslash/f.jsonl", "backslash");
  roundtrip(std::string("tab\there\nnewline\rret"), "tab/nl/cr");
  roundtrip(ctl, "all control chars 0x01-0x1f");
  roundtrip(std::string("/tmp/\xe5\x85\xb1\xe4\xba\xab\xe6\xa1\xa3/f.jsonl"), "utf8 chinese");
  roundtrip(std::string("/tmp/\xf0\x9f\x98\x80/f.jsonl"), "utf8 emoji");
  roundtrip(std::string(600, 'x'), "long 600 bytes");
  decode("\"\\u0001\"", std::string(1, (char)1), "\\u0001", true);
  decode("\"\\u001f\"", std::string(1, (char)0x1f), "\\u001f", true);
  decode("\"\\u3042\"", std::string("\xe3\x81\x82"), "\\u3042 -> utf8", true);
  decode("\"\\ud83d\\ude00\"", std::string("\xf0\x9f\x98\x80"), "surrogate pair", true);
  decode("\"\\ud83d\"", "", "lone high surrogate", false);
  decode("\"\\ude00\"", "", "lone low surrogate", false);
  decode("\"\\u00\"", "", "truncated \\u", false);
  decode("\"\\u00zz\"", "", "bad hex", false);
  printf("[roundtrip] checks=%%d failed=%%d\n", checks, fails);
  return fails == 0 ? 0 : 1;
}
"""


def main():
    text = open(SRC, encoding="utf-8").read()
    code = "\n\n".join([
        extract(text, "static std::string j_quote"),
        extract(text, "static void j_ws"),
        extract(text, "static bool j_string"),
    ])
    src = HARNESS % {"code": code}
    with tempfile.TemporaryDirectory() as td:
        cpp = os.path.join(td, "t.cpp")
        exe = os.path.join(td, "t")
        open(cpp, "w", encoding="utf-8").write(src)
        cmd = ["clang++", "-std=c++17", "-O1", "-o", exe, cpp]
        if sys.platform == "darwin":
            # 本机 /usr/local/lib/libc++.dylib 是 x86_64，会遮蔽系统 libc++；
            # 显式用 SDK 的 tbd 链接，避免无关的架构不匹配失败。
            sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True).stdout.strip()
            cmd = ["clang++", "-std=c++17", "-nostdlib++", "-O1", "-o", exe, cpp,
                   os.path.join(sdk, "usr", "lib", "libc++.tbd")]
        cc = subprocess.run(cmd, capture_output=True, text=True)
        if cc.returncode != 0:
            print(cc.stderr)
            return 2
        r = subprocess.run([exe])
        return r.returncode


if __name__ == "__main__":
    sys.exit(main())