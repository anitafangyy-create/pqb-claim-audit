/*
 * e2_attacks/gpu_baseline/gate_scan.cu — GPU 正确性基线 v0
 *
 * 目的（不是攻击，是仪器校准）：
 *   1. 确认 CUDA 单块 SHA-256 实现与 CPU 逐位一致；
 *   2. 用大样本实测 PQB 的 gate 命中率是否等于理论 2^-24
 *      （gate = digest 前三字节恰为 30 1D 02，即 DER 骨架）；
 *   3. 给出本卡的单次 SHA-256 吞吐（hashes/s），把"2^45.4 次搜索"换算成卡-小时。
 *
 * 该内核只做 gate，不判完整 DER、不做 EC 恢复 —— 那是 E2 正式实验的事。
 * 所有命中都回传 CPU，由 Python hashlib 复算，防止"GPU 自说自话"。
 *
 * 编译： nvcc -O3 -std=c++17 -gencode arch=compute_89,code=sm_89 -o gate_scan gate_scan.cu
 * 运行： ./gate_scan <total_hashes> <dump_limit>
 */
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <vector>
#include <cuda_runtime.h>

#define CK(x) do { cudaError_t e_ = (x); if (e_ != cudaSuccess) { \
    fprintf(stderr, "CUDA %s:%d %s\n", __FILE__, __LINE__, cudaGetErrorString(e_)); exit(1);} } while (0)

__device__ __forceinline__ uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

__constant__ uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

/* 单块 SHA-256：输入固定 33 字节，输出 32 字节。 */
__device__ void sha256_33(const uint8_t *msg, uint32_t *out) {
    uint32_t w[64];
    uint8_t blk[64];
    for (int i = 0; i < 33; i++) blk[i] = msg[i];
    blk[33] = 0x80;
    for (int i = 34; i < 56; i++) blk[i] = 0;
    /* 长度：33 * 8 = 264 bit = 0x108，大端写在最后 8 字节的前 4 字节 */
    blk[56] = 0; blk[57] = 0; blk[58] = 0; blk[59] = 0;
    blk[60] = 0; blk[61] = 0; blk[62] = 0x01; blk[63] = 0x08;

    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a;
    uint32_t e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;

    #pragma unroll 2
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    out[0] = 0x6a09e667 + a; out[1] = 0xbb67ae85 + b;
    out[2] = 0x3c6ef372 + c; out[3] = 0xa54ff53a + d;
    out[4] = 0x510e527f + e; out[5] = 0x9b05688c + f;
    out[6] = 0x1f83d9ab + g; out[7] = 0x5be0cd19 + h;
}

__global__ void gate_scan_kernel(uint64_t start, uint64_t span, const uint8_t *salt,
                                 uint64_t *hits, uint64_t *hit_nonce, uint32_t *hit_digest,
                                 uint64_t dump_limit, uint64_t *gate_count) {
    uint64_t idx = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    uint8_t msg[33];
    uint32_t d[8];
    msg[0] = 0x02;
    for (int i = 0; i < 24; i++) msg[9 + i] = salt[i];

    uint64_t local_gate = 0;
    for (uint64_t i = idx; i < span; i += stride) {
        uint64_t n = start + i;
        for (int k = 0; k < 8; k++) msg[1 + k] = (uint8_t)(n >> (8 * k));
        sha256_33(msg, d);
        uint8_t b0 = (uint8_t)(d[0] >> 24), b1 = (uint8_t)(d[0] >> 16), b2 = (uint8_t)(d[0] >> 8);
        if (b0 == 0x30 && b1 == 0x1D && b2 == 0x02) {
            local_gate++;
            uint64_t slot = atomicAdd((unsigned long long *)hits, 1ULL);
            if (slot < dump_limit) {
                hit_nonce[slot] = n;
                for (int k = 0; k < 8; k++) hit_digest[slot * 8 + k] = d[k];
            }
        }
    }
    atomicAdd((unsigned long long *)gate_count, (unsigned long long)local_gate);
}

int main(int argc, char **argv) {
    uint64_t total = (argc > 1) ? strtoull(argv[1], NULL, 0) : (1ULL << 33);
    uint64_t dump_limit = (argc > 2) ? strtoull(argv[2], NULL, 0) : 2048;

    uint8_t salt[24] = {0};
    const char *s = "PQB-E1-E2-baseline-2026";
    memcpy(salt, s, 22);

    uint64_t *d_hits, *d_gate, *d_nonce;
    uint32_t *d_digest;
    CK(cudaMalloc(&d_hits, sizeof(uint64_t)));
    CK(cudaMalloc(&d_gate, sizeof(uint64_t)));
    CK(cudaMalloc(&d_nonce, dump_limit * sizeof(uint64_t)));
    CK(cudaMalloc(&d_digest, dump_limit * 8 * sizeof(uint32_t)));
    CK(cudaMemset(d_hits, 0, sizeof(uint64_t)));
    CK(cudaMemset(d_gate, 0, sizeof(uint64_t)));

    uint8_t *d_salt;
    CK(cudaMalloc(&d_salt, 24));
    CK(cudaMemcpy(d_salt, salt, 24, cudaMemcpyHostToDevice));

    int dev = 0; cudaDeviceProp prop; CK(cudaGetDeviceProperties(&prop, dev));
    printf("gpu=%s sm=%d.%d SMs=%d\n", prop.name, prop.major, prop.minor,
           prop.multiProcessorCount);

    int block = 256;
    int grid = prop.multiProcessorCount * 16;

    /* 预热 */
    gate_scan_kernel<<<grid, block>>>(0, 1ULL << 24, d_salt, d_hits, d_nonce, d_digest, dump_limit, d_gate);
    CK(cudaDeviceSynchronize());

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    gate_scan_kernel<<<grid, block>>>(0, total, d_salt, d_hits, d_nonce, d_digest, dump_limit, d_gate);
    CK(cudaDeviceSynchronize());
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double sec = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;

    uint64_t hits = 0, gate = 0;
    CK(cudaMemcpy(&hits, d_hits, sizeof(uint64_t), cudaMemcpyDeviceToHost));
    CK(cudaMemcpy(&gate, d_gate, sizeof(uint64_t), cudaMemcpyDeviceToHost));
    uint64_t dump = hits < dump_limit ? hits : dump_limit;
    std::vector<uint64_t> hn(dump);
    std::vector<uint32_t> hd(dump * 8);
    CK(cudaMemcpy(hn.data(), d_nonce, dump * sizeof(uint64_t), cudaMemcpyDeviceToHost));
    CK(cudaMemcpy(hd.data(), d_digest, dump * 8 * sizeof(uint32_t), cudaMemcpyDeviceToHost));

    double rate = total / sec;
    printf("hashes=%llu sec=%.3f rate=%.4f GH/s\n", (unsigned long long)total, sec, rate / 1e9);
    printf("gate_hits=%llu expected=%.1f observed_rate=%.4e theory=%.4e\n",
           (unsigned long long)gate, (double)total / 16777216.0, (double)gate / total, 1.0 / 16777216.0);
    printf("dumped=%llu (cap %llu)\n", (unsigned long long)dump, (unsigned long long)dump_limit);
    for (uint64_t i = 0; i < dump; i++) {
        printf("HIT %llu ", (unsigned long long)hn[i]);
        for (int k = 0; k < 8; k++) printf("%08x", hd[i * 8 + k]);
        printf("\n");
    }
    return 0;
}
