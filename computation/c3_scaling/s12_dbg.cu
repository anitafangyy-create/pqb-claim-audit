// s12_gate.cu — PQB C3 S1/S2 synthetic gate scanner
// 语义冻结见 PQB C3 S1-S5 实验冻结规范 v1.2 §3.1-3.2
// digest = SHA256(0x02 | nonce_le8 | salt22 | variant1) ，32B 单块
// 计数：hits_digest / hits_batch / multi_hit_batches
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

// 单块 SHA-256（消息恰好 32 字节，已填充）
__device__ void sha256_32(const uint8_t *msg, uint32_t *out){
  uint32_t w[64];
  for(int i=0;i<8;i++)
    w[i]=(uint32_t)msg[4*i]<<24 | (uint32_t)msg[4*i+1]<<16 | (uint32_t)msg[4*i+2]<<8 | (uint32_t)msg[4*i+3];
  w[8]=0x80000000u;
  for(int i=9;i<15;i++) w[i]=0u;
  w[15]=256u;                       // 32 字节 = 256 bit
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

__global__ void scan(const uint64_t nonce0, int nb, int m, int nbytes,
                     const uint8_t *__restrict__ tgt,
                     const uint8_t *__restrict__ salt,
                     unsigned long long *hits_digest,
                     unsigned long long *hits_batch,
                     unsigned long long *multi){
  size_t idx=blockIdx.x*(size_t)blockDim.x+threadIdx.x;
  if(idx>=(size_t)nb) return;
  uint64_t nonce=nonce0+(uint64_t)idx;
  uint8_t base[32];
  uint32_t h[8];
  base[0]=0x02;
  for(int i=0;i<8;i++) base[1+i]=(uint8_t)((nonce>>(8*i))&0xff);  // LE
  for(int i=0;i<22;i++) base[9+i]=salt[i];                          // 22B salt（运行时参数）
  int local=0;
  for(int v=0;v<m;v++){
    base[31]=(uint8_t)v;
    sha256_32(base,h);
    if(gate_match(h,tgt,nbytes)){
      atomicAdd(hits_digest,1ull); local++;
    }
  }
  if(local>0) atomicAdd(hits_batch,1ull);
  if(local>1) atomicAdd(multi,1ull);
}

static inline int hexval(char c){ return c>='0'&&c<='9'?c-'0':(c>='a'&&c<='f'?c-'a'+10:(c>='A'&&c<='F'?c-'A'+10:-1)); }
int main(int argc,char**argv){
  if(argc<6){ fprintf(stderr,"usage: %s k n_batches tail target_hex [block] [salt22_hex]\n",argv[0]); return 2; }
  int k=atoi(argv[1]), nb=atoi(argv[2]), tail=atoi(argv[3]);
  int m=12, nbytes=k/8, block=argc>6?atoi(argv[6]):256;
  uint8_t tgt[8]={0}; for(int i=0;i<nbytes;i++) tgt[i]=(uint8_t)((hexval(argv[4][2*i])<<4)|hexval(argv[4][2*i+1]));
  uint8_t salt[22];
  const char *defsalt="PQB-C3-S1S5-2026";                            // 默认：v1.2 主 salt（16B+6B0）
  for(int i=0;i<16;i++) salt[i]=(uint8_t)defsalt[i];
  for(int i=16;i<22;i++) salt[i]=0;
  if(argc>7){                                                        // 可选：44 hex 字符的 22B salt（复核用）
    for(int i=0;i<22;i++) salt[i]=(uint8_t)((hexval(argv[7][2*i])<<4)|hexval(argv[7][2*i+1]));
  }
  uint8_t *d_salt; cudaError_t e1=cudaMalloc(&d_salt,22); cudaError_t e2=cudaMemcpy(d_salt,salt,22,cudaMemcpyHostToDevice);
  fprintf(stderr,"dbg argc=%d block=%d salt=",argc,block); for(int i=0;i<22;i++) fprintf(stderr,"%02x",salt[i]);
  fprintf(stderr," alloc=%s copy=%s\n",cudaGetErrorString(e1),cudaGetErrorString(e2));
  unsigned long long *d_hits,*d_batch,*d_multi;
  cudaMalloc(&d_hits,8); cudaMalloc(&d_batch,8); cudaMalloc(&d_multi,8);
  cudaMemset(d_hits,0,8); cudaMemset(d_batch,0,8); cudaMemset(d_multi,0,8);
  uint8_t *d_tgt; cudaMalloc(&d_tgt,8); cudaMemcpy(d_tgt,tgt,8,cudaMemcpyHostToDevice);

  cudaEvent_t t0,t1; cudaEventCreate(&t0); cudaEventCreate(&t1);
  cudaEventRecord(t0);
  scan<<<(nb+block-1)/block,block>>>((uint64_t)0,nb,m,nbytes,d_tgt,d_salt,d_hits,d_batch,d_multi);
  if(tail>0) scan<<<1,32>>>((uint64_t)nb,1,tail,nbytes,d_tgt,d_salt,d_hits,d_batch,d_multi);
  cudaEventRecord(t1); cudaEventSynchronize(t1);
  float ms=0; cudaEventElapsedTime(&ms,t0,t1);

  unsigned long long hh,bb,mm;
  cudaMemcpy(&hh,d_hits,8,cudaMemcpyDeviceToHost);
  cudaMemcpy(&bb,d_batch,8,cudaMemcpyDeviceToHost);
  cudaMemcpy(&mm,d_multi,8,cudaMemcpyDeviceToHost);
  unsigned long long total=(unsigned long long)nb*(unsigned long long)m+(unsigned long long)tail;
  printf("{\"k\":%d,\"m\":%d,\"n_batches\":%d,\"tail\":%d,\"hashes\":%llu,"
         "\"hits_digest\":%llu,\"hits_batch\":%llu,\"multi_hit_batches\":%llu,"
         "\"wall_s\":%.6f,\"ghs\":%.4f}\n",
         k,m,nb,tail,total,hh,bb,mm,ms/1000.0,(double)total/(ms/1000.0)/1e9);
  cudaError_t e=cudaGetLastError();
  if(e!=cudaSuccess){ fprintf(stderr,"cuda error: %s\n",cudaGetErrorString(e)); return 1; }
  return 0;
}
