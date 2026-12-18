// s3_stages.cu — PQB C3 S3-A / S3-B synthetic three-stage chain
// 语义：digest = SHA256(0x02 | nonce_le8 | salt22 | variant1)，32B 单块
// S3-A：100 条链，逐阶段串行扫描（k=16/m=6 → k=24/m=12 → k=32/m=4），
//        每阶段扫到首个命中为止，记录执行到该批次的哈希数（串行等价口径）。
// S3-B：8 个桶 = 阶段1 解 digest 的低 3 位；每桶先取一个该类解，再用其 digest
//        派生阶段2 salt，在固定预算 100*2^24 次哈希内统计 k=24/m=12 的批次命中数。
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cuda_runtime.h>

__device__ __constant__ uint32_t KC[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

__device__ __forceinline__ uint32_t rotr32(uint32_t x, int n){ return (x>>n)|(x<<(32-n)); }

__device__ void sha256_32(const uint8_t *msg, uint32_t *out){
  uint32_t w[64];
  for(int i=0;i<8;i++)
    w[i]=(uint32_t)msg[4*i]<<24 | (uint32_t)msg[4*i+1]<<16 | (uint32_t)msg[4*i+2]<<8 | (uint32_t)msg[4*i+3];
  w[8]=0x80000000u;
  for(int i=9;i<15;i++) w[i]=0u;
  w[15]=256u;
  for(int i=16;i<64;i++){
    uint32_t s0=rotr32(w[i-15],7)^rotr32(w[i-15],18)^(w[i-15]>>3);
    uint32_t s1=rotr32(w[i-2],17)^rotr32(w[i-2],19)^(w[i-2]>>10);
    w[i]=w[i-16]+s0+w[i-7]+s1;
  }
  uint32_t a=0x6a09e667,b=0xbb67ae85,c=0x3c6ef372,d=0xa54ff53a,
           e=0x510e527f,f=0x9b05688c,g=0x1f83d9ab,h=0x5be0cd19;
  for(int i=0;i<64;i++){
    uint32_t S1=rotr32(e,6)^rotr32(e,11)^rotr32(e,25);
    uint32_t ch=(e&f)^((~e)&g);
    uint32_t t1=h+S1+ch+KC[i]+w[i];
    uint32_t S0=rotr32(a,2)^rotr32(a,13)^rotr32(a,22);
    uint32_t mj=(a&b)^(a&c)^(b&c);
    uint32_t t2=S0+mj;
    h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
  }
  out[0]=0x6a09e667+a; out[1]=0xbb67ae85+b; out[2]=0x3c6ef372+c; out[3]=0xa54ff53a+d;
  out[4]=0x510e527f+e; out[5]=0x9b05688c+f; out[6]=0x1f83d9ab+g; out[7]=0x5be0cd19+h;
}

__device__ __forceinline__ int gate_match(const uint32_t *h, const uint8_t *tgt, int nbytes){
  for(int i=0;i<nbytes;i++){
    uint8_t byte=(uint8_t)((h[i>>2]>>(24-8*(i&3)))&0xff);
    if(byte!=tgt[i]) return 0;
  }
  return 1;
}

// 找到该波内首个（全局批次号最小）命中批次；low3<0 表示不筛桶
__global__ void scan_min(uint64_t batch0, int nb, int m, int nbytes,
                         const uint8_t *__restrict__ tgt,
                         const uint8_t *__restrict__ salt,
                         int low3,
                         unsigned long long *best){
  size_t idx=blockIdx.x*(size_t)blockDim.x+threadIdx.x;
  if(idx>=(size_t)nb) return;
  uint64_t nonce=batch0+(uint64_t)idx;
  uint8_t base[32];
  uint32_t h[8];
  base[0]=0x02;
  for(int i=0;i<8;i++) base[1+i]=(uint8_t)((nonce>>(8*i))&0xff);
  for(int i=0;i<22;i++) base[9+i]=salt[i];
  for(int v=0;v<m;v++){
    base[31]=(uint8_t)v;
    sha256_32(base,h);
    if(gate_match(h,tgt,nbytes)){
      if(low3>=0 && (int)(h[7]&7)!=(low3)) continue;
      atomicMin((unsigned long long*)best,(unsigned long long)(batch0+(uint64_t)idx));
      break;
    }
  }
}

__global__ void count_hits(uint64_t batch0, int nb, int m, int nbytes,
                           const uint8_t *__restrict__ tgt,
                           const uint8_t *__restrict__ salt,
                           unsigned long long *hits){
  size_t idx=blockIdx.x*(size_t)blockDim.x+threadIdx.x;
  if(idx>=(size_t)nb) return;
  uint64_t nonce=batch0+(uint64_t)idx;
  uint8_t base[32];
  uint32_t h[8];
  base[0]=0x02;
  for(int i=0;i<8;i++) base[1+i]=(uint8_t)((nonce>>(8*i))&0xff);
  for(int i=0;i<22;i++) base[9+i]=salt[i];
  int local=0;
  for(int v=0;v<m;v++){
    base[31]=(uint8_t)v;
    sha256_32(base,h);
    if(gate_match(h,tgt,nbytes)) local++;
  }
  if(local>0) atomicAdd(hits,1ull);
}

static inline int hexval(char c){ return c>='0'&&c<='9'?c-'0':(c>='a'&&c<='f'?c-'a'+10:(c>='A'&&c<='F'?c-'A'+10:-1)); }

static inline uint32_t h_rotr(uint32_t x,int n){ return (x>>n)|(x<<(32-n)); }
static const uint32_t HK[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

// ---------- host SHA-256（与 device 同实现，用于重算命中批的 digest）----------
static void h_sha256_32(const uint8_t *msg, uint8_t *out){
  uint32_t w[64];
  for(int i=0;i<8;i++) w[i]=(uint32_t)msg[4*i]<<24 | (uint32_t)msg[4*i+1]<<16 | (uint32_t)msg[4*i+2]<<8 | (uint32_t)msg[4*i+3];
  w[8]=0x80000000u; for(int i=9;i<15;i++) w[i]=0u; w[15]=256u;
  for(int i=16;i<64;i++){
    uint32_t s0=(h_rotr(w[i-15],7)^h_rotr(w[i-15],18)^(w[i-15]>>3));
    uint32_t s1=(h_rotr(w[i-2],17)^h_rotr(w[i-2],19)^(w[i-2]>>10));
    w[i]=w[i-16]+s0+w[i-7]+s1;
  }
  uint32_t a=0x6a09e667,b=0xbb67ae85,c=0x3c6ef372,d=0xa54ff53a,
           e=0x510e527f,f=0x9b05688c,g=0x1f83d9ab,hh=0x5be0cd19;
  for(int i=0;i<64;i++){
    uint32_t S1=h_rotr(e,6)^h_rotr(e,11)^h_rotr(e,25);
    uint32_t ch=(e&f)^((~e)&g);
    uint32_t t1=hh+S1+ch+HK[i]+w[i];
    uint32_t S0=h_rotr(a,2)^h_rotr(a,13)^h_rotr(a,22);
    uint32_t mj=(a&b)^(a&c)^(b&c);
    uint32_t t2=S0+mj;
    hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
  }
  uint32_t r[8]={0x6a09e667+a,0xbb67ae85+b,0x3c6ef372+c,0xa54ff53a+d,
                 0x510e527f+e,0x9b05688c+f,0x1f83d9ab+g,0x5be0cd19+hh};
  for(int i=0;i<8;i++){ out[4*i]=(uint8_t)(r[i]>>24); out[4*i+1]=(uint8_t)(r[i]>>16);
                        out[4*i+2]=(uint8_t)(r[i]>>8); out[4*i+3]=(uint8_t)r[i]; }
}

static void build_msg(uint64_t nonce, const uint8_t salt[22], uint8_t v, uint8_t *msg){
  msg[0]=0x02;
  for(int i=0;i<8;i++) msg[1+i]=(uint8_t)((nonce>>(8*i))&0xff);
  memcpy(msg+9,salt,22);
  msg[31]=v;
}

// 给定命中批次，找首个命中变体并返回其 digest
static int resolve(uint64_t batch, int m, int nbytes, const uint8_t *tgt,
                   const uint8_t salt[22], uint8_t dig[32], int *variant){
  uint8_t msg[32], d[32];
  for(int v=0;v<m;v++){
    build_msg(batch,salt,(uint8_t)v,msg);
    h_sha256_32(msg,d);
    int ok=1;
    for(int i=0;i<nbytes;i++) if(d[i]!=tgt[i]) { ok=0; break; }
    if(ok){ memcpy(dig,d,32); if(variant) *variant=v; return 1; }
  }
  return 0;
}

int main(int argc,char**argv){
  int mode = argc>1?atoi(argv[1]):0;      // 0 = S3-A, 1 = S3-B
  const char *pfx = argc>2?argv[2]:(mode==0?"PQBC3A":"PQBC3B");   // 6 字符域标签前缀（v1.4 用 PQBC4A/PQBC4B）
  int budget_factor = argc>3?atoi(argv[3]):100; // 仅 mode=1 使用（v1.4 = 225）
  int block = 256;
  cudaEvent_t t0,t1; cudaEventCreate(&t0); cudaEventCreate(&t1);
  cudaEventRecord(t0);

  if(mode==0){
    const int NCHAIN=100;
    const int K[3]={16,24,32}, M[3]={6,12,4};
    const char *TGT[3]={"feff","feff1f","feff1fdf"};
    const int NB[3]={2,3,4};
    unsigned long long H[3]={(1ull<<20),(1ull<<20),(1ull<<23)};   // 每波批数
    for(int c=0;c<NCHAIN;c++){
      uint8_t salt[22]; uint8_t tgt[8]; uint8_t dig[32];
      long long b[3]={0}, hs[3]={0};
      int lastvar=0; char buf[16];
      for(int s=0;s<3;s++){
        memset(salt,0,22);
        if(s==0){
          snprintf(buf,sizeof(buf),"%s1%03X0",pfx,c);
          memcpy(salt,buf,11);
        } else {
          snprintf(buf,sizeof(buf),"%s%d%03X0",pfx,s+1,c);
          memcpy(salt,buf,11);
          memcpy(salt+11,dig,11);          // 阶段链：用上一阶段解的 digest 前 11 字节
        }
        memset(tgt,0,8);
        for(int i=0;i<NB[s];i++) tgt[i]=(uint8_t)((hexval(TGT[s][2*i])<<4)|hexval(TGT[s][2*i+1]));
        int nbytes=NB[s];
        uint8_t *d_salt,*d_tgt; unsigned long long *d_best;
        cudaMalloc(&d_salt,22); cudaMalloc(&d_tgt,8); cudaMalloc(&d_best,8);
        cudaMemcpy(d_salt,salt,22,cudaMemcpyHostToDevice);
        cudaMemcpy(d_tgt,tgt,8,cudaMemcpyHostToDevice);
        unsigned long long best=~0ull; int found=0; uint64_t start=0; long long waves=0;
        while(!found && waves<200000){
          cudaMemset(d_best,0xff,8);
          uint64_t nb=(uint64_t)H[s];
          scan_min<<<(int)((nb+block-1)/block),block>>>(start,(int)nb,M[s],nbytes,d_tgt,d_salt,-1,d_best);
          cudaDeviceSynchronize();
          unsigned long long bb; cudaMemcpy(&bb,d_best,8,cudaMemcpyDeviceToHost);
          if(bb!=~0ull){ best=bb; found=1; }
          else start+=(uint64_t)nb;
          waves++;
        }
        if(!found){ printf("{\"error\":\"no hit\",\"chain\":%d,\"stage\":%d}\n",c,s+1); return 3; }
        // 串行等价哈希数：命中批次号*m + 首个命中变体序号+1
        int var=0;
        if(!resolve(best,M[s],nbytes,tgt,salt,dig,&var)){ printf("{\"error\":\"resolve\",\"chain\":%d}\n",c); return 4; }
        hs[s]=(long long)best*M[s]+var+1;
        b[s]=(long long)best+1;
        lastvar=var;
      }
      printf("{\"chain\":%d,\"stage1_batches\":%lld,\"stage2_batches\":%lld,\"stage3_batches\":%lld,"
             "\"stage1_hashes\":%lld,\"stage2_hashes\":%lld,\"stage3_hashes\":%lld,\"total_hashes\":%lld,"
             "\"low3\":%d,\"stage3_variant\":%d}\n",
             c,b[0],b[1],b[2],hs[0],hs[1],hs[2],hs[0]+hs[1]+hs[2],(int)(dig[31]&7),lastvar);
      fflush(stdout);
    }
  } else {
    const int NCHAIN=8;
    const uint64_t BUDGET_HASHES = (uint64_t)budget_factor*(1ull<<24);   // 每桶预算
    int m=12, nbytes=3;
    uint8_t tgt[8]={0};
    const char *T3="feff1f";
    for(int i=0;i<3;i++) tgt[i]=(uint8_t)((hexval(T3[2*i])<<4)|hexval(T3[2*i+1]));
    for(int bk=0;bk<8;bk++){
      // 阶段1：找首个 low3 == bk 的 k=16/m=6 解
      uint8_t s1[22], t1[8]={0xfe,0xff,0,0,0,0,0,0}, dig[32];
      memset(s1,0,22); char buf[16];
      snprintf(buf,sizeof(buf),"%s%d0000",pfx,bk); memcpy(s1,buf,11);
      uint8_t *d_s,*d_t; unsigned long long *d_b;
      cudaMalloc(&d_s,22); cudaMalloc(&d_t,8); cudaMalloc(&d_b,8);
      cudaMemcpy(d_s,s1,22,cudaMemcpyHostToDevice);
      cudaMemcpy(d_t,t1,8,cudaMemcpyHostToDevice);
      unsigned long long best=~0ull; uint64_t start=0; int found=0;
      while(!found){
        cudaMemset(d_b,0xff,8);
        scan_min<<<4096,block>>>(start,1<<20,6,2,d_t,d_s,bk,d_b);
        cudaDeviceSynchronize();
        unsigned long long bb; cudaMemcpy(&bb,d_b,8,cudaMemcpyDeviceToHost);
        if(bb!=~0ull){ best=bb; found=1; } else start+=(1ull<<20);
      }
      int var; resolve(best,6,2,t1,s1,dig,&var);
      // 阶段2：固定预算内统计命中
      uint8_t s2[22]; memset(s2,0,22); snprintf(buf,sizeof(buf),"%s%d0001",pfx,bk); memcpy(s2,buf,11); memcpy(s2+11,dig,11);
      uint64_t nb = BUDGET_HASHES/(uint64_t)m;
      uint8_t *d_s2,*d_t2; unsigned long long *d_hits;
      cudaMalloc(&d_s2,22); cudaMalloc(&d_t2,8); cudaMalloc(&d_hits,8);
      cudaMemcpy(d_s2,s2,22,cudaMemcpyHostToDevice);
      cudaMemcpy(d_t2,tgt,8,cudaMemcpyHostToDevice);
      cudaMemset(d_hits,0,8);
      count_hits<<<(int)((nb+block-1)/block),block>>>(0,(int)nb,m,nbytes,d_t2,d_s2,d_hits);
      cudaDeviceSynchronize();
      unsigned long long hits; cudaMemcpy(&hits,d_hits,8,cudaMemcpyDeviceToHost);
      printf("{\"bucket\":%d,\"stage1_batch\":%llu,\"stage1_low3\":%d,\"budget_hashes\":%llu,"
             "\"expected_hits\":100,\"hits\":%llu}\n",bk,best,(int)(dig[31]&7),BUDGET_HASHES,hits);
      fflush(stdout);
      cudaFree(d_s); cudaFree(d_t); cudaFree(d_b); cudaFree(d_s2); cudaFree(d_t2); cudaFree(d_hits);
    }
  }
  cudaEventRecord(t1); cudaEventSynchronize(t1);
  float ms=0; cudaEventElapsedTime(&ms,t0,t1);
  fprintf(stderr,"wall_s %.3f\n",ms/1000.0);
  cudaError_t e=cudaGetLastError();
  if(e!=cudaSuccess){ fprintf(stderr,"cuda error: %s\n",cudaGetErrorString(e)); return 1; }
  return 0;
}
