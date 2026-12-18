/*
 * e1_der/core_der_port.c — 第三方差分实现
 *
 * IsValidSignatureEncoding 逐行移植自 Bitcoin Core v27.0
 * src/script/interpreter.cpp:107（见 baseline/upstream_refs/interpreter.cpp）。
 * 用 C 实现的目的不是替换 Core，而是引入一条与 Python 完全独立的代码路径：
 * 无符号整型宽度、边界比较、字节序处理都与 Python 不同，可暴露移植偏差。
 *
 * 输入（stdin，每行一个 32 字节 digest 的 hex）：
 *   <64 hex chars>
 * 输出（stdout）：
 *   "1 <r_decimal> <s_decimal>"  合法
 *   "0 REASON"                   非法
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Core 原函数逻辑，n 对应 sig.size() */
static int is_valid_signature_encoding(const unsigned char *sig, unsigned int n,
                                       const char **reason) {
    unsigned int lenR, lenS;

    if (n < 9) { *reason = "SHORT"; return 0; }
    if (n > 73) { *reason = "LONG"; return 0; }

    if (sig[0] != 0x30) { *reason = "SEQ_TAG"; return 0; }
    if (sig[1] != n - 3) { *reason = "SEQ_LEN"; return 0; }

    lenR = sig[3];
    if (5 + lenR >= n) { *reason = "OVERFLOW_R"; return 0; }

    lenS = sig[5 + lenR];
    if ((unsigned int)(lenR + lenS + 7) != n) { *reason = "LENGTH_MISMATCH"; return 0; }

    if (sig[2] != 0x02) { *reason = "R_TAG"; return 0; }
    if (lenR == 0) { *reason = "ZERO_LEN_R"; return 0; }
    if (sig[4] & 0x80) { *reason = "NEGATIVE_R"; return 0; }
    if (lenR > 1 && sig[4] == 0x00 && !(sig[5] & 0x80)) { *reason = "NON_MINIMAL_R"; return 0; }

    if (sig[lenR + 4] != 0x02) { *reason = "S_TAG"; return 0; }
    if (lenS == 0) { *reason = "ZERO_LEN_S"; return 0; }
    if (sig[lenR + 6] & 0x80) { *reason = "NEGATIVE_S"; return 0; }
    if (lenS > 1 && sig[lenR + 6] == 0x00 && !(sig[lenR + 7] & 0x80)) {
        *reason = "NON_MINIMAL_S"; return 0;
    }
    *reason = "OK";
    return 1;
}

static void print_dec(const unsigned char *p, unsigned int len) {
    /* 小端十进制累加，避免大整数库依赖 */
    unsigned int digits[80];
    unsigned int nd = 1, i, j, carry;
    digits[0] = 0;
    for (i = 0; i < len; i++) {
        carry = p[i];
        for (j = 0; j < nd; j++) {
            unsigned int v = digits[j] * 256 + carry;
            digits[j] = v % 10;
            carry = v / 10;
        }
        while (carry) { digits[nd++] = carry % 10; carry /= 10; }
    }
    for (i = nd; i > 0; i--) putchar('0' + (char)digits[i - 1]);
}

int main(void) {
    char line[256];
    unsigned char sig[32];
    while (fgets(line, sizeof line, stdin)) {
        size_t L = strlen(line);
        while (L && (line[L - 1] == '\n' || line[L - 1] == '\r')) line[--L] = 0;
        if (L == 0) continue;
        if (L != 64) { printf("0 BAD_HEX_LEN\n"); continue; }
        for (size_t i = 0; i < 32; i++) {
            int hi = hexval((unsigned char)line[2 * i]);
            int lo = hexval((unsigned char)line[2 * i + 1]);
            if (hi < 0 || lo < 0) { printf("0 BAD_HEX\n"); break; }
            sig[i] = (unsigned char)((hi << 4) | lo);
            if (i == 31) {
                const char *reason = NULL;
                int ok = is_valid_signature_encoding(sig, 32, &reason);
                if (ok) {
                    unsigned int lenR = sig[3], lenS = sig[5 + lenR];
                    printf("1 ");
                    print_dec(sig + 4, lenR);
                    putchar(' ');
                    print_dec(sig + 6 + lenR, lenS);
                    putchar('\n');
                } else {
                    printf("0 %s\n", reason);
                }
            }
        }
    }
    return 0;
}
