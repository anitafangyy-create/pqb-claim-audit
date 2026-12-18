/* Independent CPU recount for the C3 S1/S2 kernels (OpenMP, single-block SHA-256).
 * Message layout: 02 | nonce_le8 | salt22 | variant1  (32 bytes -> exactly one block).
 * Counts hits_digest, hits_batch, multi_hit_batches with the same batch semantics
 * as s12_gate: one nonce carries m=12 variants, a batch hits if any variant hits.
 * Usage: recount_mt <k> <n_batches> <tail> <target_hex> <salt_hex22>
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <omp.h>

static const uint32_t K[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))

static void sha256_block(const uint8_t *p, uint32_t *h)
{
    uint32_t w[64], a,b,c,d,e,f,g,hh, t1, t2, i;
    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4*i]<<24 | (uint32_t)p[4*i+1]<<16 | (uint32_t)p[4*i+2]<<8 | (uint32_t)p[4*i+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15]>>3);
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=h[0];b=h[1];c=h[2];d=h[3];e=h[4];f=h[5];g=h[6];hh=h[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1_ = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        t1 = t1_; t2 = S0 + mj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
}

/* hash a 32-byte message (single block including padding) */
static void sha256_32(const uint8_t in[32], uint8_t out[32])
{
    uint8_t blk[64];
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(blk, in, 32);
    blk[32] = 0x80;
    memset(blk + 33, 0, 64 - 33);
    blk[62] = 0x01; blk[63] = 0x00;   /* length = 32 bytes = 0x0100 bits */
    sha256_block(blk, h);
    for (int i = 0; i < 8; i++) {
        out[4*i]   = (uint8_t)(h[i] >> 24);
        out[4*i+1] = (uint8_t)(h[i] >> 16);
        out[4*i+2] = (uint8_t)(h[i] >> 8);
        out[4*i+3] = (uint8_t)(h[i]);
    }
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, uint8_t *out, int nbytes)
{
    if ((int)strlen(s) != 2 * nbytes) return -1;
    for (int i = 0; i < nbytes; i++) {
        int hi = hexval(s[2*i]), lo = hexval(s[2*i+1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 6) { fprintf(stderr, "usage: %s k n_batches tail target_hex salt_hex22\n", argv[0]); return 2; }
    int k = atoi(argv[1]);
    long long nb = atoll(argv[2]);
    int tail = atoi(argv[3]);
    uint8_t tgt[8] = {0}, salt[22] = {0};
    if (parse_hex(argv[4], tgt, k / 8) != 0) { fprintf(stderr, "bad target\n"); return 2; }
    if (parse_hex(argv[5], salt, 22) != 0) { fprintf(stderr, "bad salt\n"); return 2; }
    long long nbytes = k / 8;
    long long hd = 0, hb = 0, mh = 0;
    long long hist[12] = {0};

    #pragma omp parallel reduction(+:hd,hb,mh)
    {
        long long lhd = 0, lhb = 0, lmh = 0, lhist[12] = {0};
        uint8_t msg[32], dg[32];
        memcpy(msg + 9, salt, 22);
        #pragma omp for schedule(static)
        for (long long i = 0; i < nb; i++) {
            msg[0] = 0x02;
            msg[1] = (uint8_t)(i);       msg[2] = (uint8_t)(i >> 8);
            msg[3] = (uint8_t)(i >> 16); msg[4] = (uint8_t)(i >> 24);
            msg[5] = (uint8_t)(i >> 32); msg[6] = (uint8_t)(i >> 40);
            msg[7] = (uint8_t)(i >> 48); msg[8] = (uint8_t)(i >> 56);
            int c = 0;
            for (int v = 0; v < 12; v++) {
                msg[31] = (uint8_t)v;
                sha256_32(msg, dg);
                if (memcmp(dg, tgt, (size_t)nbytes) == 0) { lhd++; c++; lhist[v]++; }
            }
            if (c) lhb++;
            if (c > 1) lmh++;
        }
        hd += lhd; hb += lhb; mh += lmh;
        for (int v = 0; v < 12; v++) hist[v] += lhist[v];
    }

    if (tail > 0) {
        uint8_t msg[32], dg[32];
        msg[0] = 0x02;
        msg[1] = (uint8_t)(nb);       msg[2] = (uint8_t)(nb >> 8);
        msg[3] = (uint8_t)(nb >> 16); msg[4] = (uint8_t)(nb >> 24);
        msg[5] = (uint8_t)(nb >> 32); msg[6] = (uint8_t)(nb >> 40);
        msg[7] = (uint8_t)(nb >> 48); msg[8] = (uint8_t)(nb >> 56);
        memcpy(msg + 9, salt, 22);
        int c = 0;
        for (int v = 0; v < tail; v++) {
            msg[31] = (uint8_t)v;
            sha256_32(msg, dg);
            if (memcmp(dg, tgt, (size_t)nbytes) == 0) { hd++; c++; hist[v]++; }
        }
        if (c) hb++;
        if (c > 1) mh++;
    }

    printf("{\"k\":%d,\"n_batches\":%lld,\"tail\":%d,\"hits_digest\":%lld,\"hits_batch\":%lld,\"multi_hit_batches\":%lld,\"per_variant\":[",
           k, nb, tail, hd, hb, mh);
    for (int v = 0; v < 12; v++) printf("%s%lld", v ? "," : "", hist[v]);
    printf("]}\n");
    return 0;
}
