// s5_budget.cu — PQB C3 S5：固定预算扫描（按批计数，无命中停止规则）
//
// 与 s4_bands.cu 的区别：S4 是"跑到 H_j 个命中停止"，S5 是"跑满 N 批即停"，
// 因此命中数是随机变量、批次总数是常数。停止点不可提前、不可延长、不可看结果追加。
//
// 约定（与 S4 一致）：
//   msg[0]    = 0x02
//   msg[1..8] = nonce（8 字节小端，batch 索引）
//   msg[9..30]= 22 字节盐（10 字符标签 + 12 个 0x00）
//   msg[31]   = variant（0..m-1）
// 每批 m 次哈希；命中 = SHA-256 摘要前 nbytes 字节等于 target。
//
// usage: s5_budget <k> <m> <nbytes> <target_hex> <salt_hex22> <n_batches> [wave] [cap]
//   例：./s5_budget 40 12 5 feff1fdfa1 <44 hex> 2932031007402 4294967296 4096
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cmath>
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
  w[8]=0x80000000u; for(int i=9;i<15;i++) w[i]=0u; w[15]=256u;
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

__global__ void scan_wave(uint64_t batch0, uint64_t nb, int m, int nbytes,
                          const uint8_t *__restrict__ tgt,
                          const uint8_t *__restrict__ salt,
                          unsigned long long *idx_buf,
                          unsigned int *cnt, int cap){
  uint64_t stride=(uint64_t)gridDim.x*blockDim.x;
  for(uint64_t i=(uint64_t)blockIdx.x*blockDim.x+threadIdx.x; i<nb; i+=stride){
    uint64_t nonce=batch0+i;
    uint8_t base[32]; uint32_t h[8];
    base[0]=0x02;
    for(int q=0;q<8;q++) base[1+q]=(uint8_t)((nonce>>(8*q))&0xff);
    for(int q=0;q<22;q++) base[9+q]=salt[q];
    int hit=0;
    for(int v=0;v<m;v++){
      base[31]=(uint8_t)v;
      sha256_32(base,h);
      if(gate_match(h,tgt,nbytes)){ hit=1; break; }
    }
    if(hit){
      unsigned int pos=atomicAdd(cnt,1u);
      if((int)pos<cap) idx_buf[pos]=(unsigned long long)(batch0+i);
    }
  }
}

static inline int hexval(char c){ return c>='0'&&c<='9'?c-'0':(c>='a'&&c<='f'?c-'a'+10:(c>='A'&&c<='F'?c-'A'+10:-1)); }

static int parse_hex(const char *s,uint8_t *out,int maxn){
  int n=strlen(s)/2; if(n>maxn) return -1;
  for(int i=0;i<n;i++){
    int hi=hexval(s[2*i]), lo=hexval(s[2*i+1]);
    if(hi<0||lo<0) return -2;
    out[i]=(uint8_t)((hi<<4)|lo);
  }
  return n;
}

static int cmpull(const void *a,const void *b){
  unsigned long long x=*(const unsigned long long*)a, y=*(const unsigned long long*)b;
  return x<y?-1:(x>y?1:0);
}

int main(int argc,char**argv){
  if(argc<7){
    fprintf(stderr,"usage: %s <k> <m> <nbytes> <target_hex> <salt_hex22> <n_batches> [wave] [cap]\n",argv[0]);
    return 2;
  }
  const int K=atoi(argv[1]), M=atoi(argv[2]), NB=atoi(argv[3]);
  // k 与 target 字节数必须严格一致（S3 曾因 "fe" 配 2 字节出过 fe00 事故）
  if(NB*8!=K){ fprintf(stderr,"nbytes*8 (%d) != k (%d)\n",NB*8,K); return 2; }
  uint8_t tgt[8]={0}, salt[22]={0};
  if(parse_hex(argv[4],tgt,8)!=NB){ fprintf(stderr,"target hex length != nbytes\n"); return 2; }
  if(parse_hex(argv[5],salt,22)!=22){ fprintf(stderr,"salt hex must be 22 bytes\n"); return 2; }
  const uint64_t NBATCH=strtoull(argv[6],NULL,10);
  uint64_t WAVE = argc>7?strtoull(argv[7],NULL,10):(1ull<<32);
  const int CAP=argc>8?atoi(argv[8]):4096;
  const int block=256;
  if(NBATCH==0){ fprintf(stderr,"n_batches must be > 0\n"); return 2; }

  uint8_t *d_salt,*d_tgt; unsigned long long *d_buf; unsigned int *d_cnt;
  cudaMalloc(&d_salt,22); cudaMalloc(&d_tgt,8);
  cudaMalloc(&d_buf,(size_t)CAP*sizeof(unsigned long long)); cudaMalloc(&d_cnt,4);
  cudaMemcpy(d_salt,salt,22,cudaMemcpyHostToDevice);
  cudaMemcpy(d_tgt,tgt,8,cudaMemcpyHostToDevice);

  unsigned long long *hits=(unsigned long long*)malloc((size_t)CAP*sizeof(unsigned long long));
  unsigned long long total_hits=0, overflowed=0;
  uint64_t batch0=0; double elapsed=0; long long waves=0;
  cudaEvent_t t0,t1; cudaEventCreate(&t0); cudaEventCreate(&t1);
  int last_decile=-1;

  while(batch0<NBATCH){
    uint64_t W=NBATCH-batch0; if(W>WAVE) W=WAVE;
    cudaMemset(d_cnt,0,4);
    uint64_t grid64=(W+block-1)/block; int grid=(int)(grid64>262144?262144:grid64);
    cudaEventRecord(t0);
    scan_wave<<<grid,block>>>(batch0,W,M,NB,d_tgt,d_salt,d_buf,d_cnt,CAP);
    cudaEventRecord(t1); cudaEventSynchronize(t1);
    float ms=0; cudaEventElapsedTime(&ms,t0,t1); elapsed+=ms/1000.0;
    cudaError_t e=cudaGetLastError();
    if(e!=cudaSuccess){ fprintf(stderr,"cuda error at wave %lld: %s\n",waves,cudaGetErrorString(e)); return 1; }
    unsigned int cnt; cudaMemcpy(&cnt,d_cnt,4,cudaMemcpyDeviceToHost);
    if((int)cnt>CAP){ overflowed++; cnt=CAP; }
    if(cnt>0){
      size_t room=(size_t)CAP-total_hits;
      size_t take=cnt<room?cnt:room;
      cudaMemcpy(hits+total_hits,d_buf,take*sizeof(unsigned long long),cudaMemcpyDeviceToHost);
      total_hits+=take;
    }
    batch0+=W; waves++;
    if(NBATCH>=100){
      int dec=(int)((double)batch0/NBATCH*10);
      if(dec>last_decile&&dec<10){ last_decile=dec;
        fprintf(stderr,"[progress] %d%% batches=%llu hits=%llu wall=%.1fs\n",
                dec*10,(unsigned long long)batch0,total_hits,elapsed); }
    }
  }
  qsort(hits,total_hits,sizeof(unsigned long long),cmpull);

  double q=1.0-pow(1.0-pow(2.0,-K),M);
  // 输出必须自描述：target 与 salt 原样回写，避免产物无法独立复核（S5 冒烟曾出现盐未记录）
  printf("{\"k\":%d,\"m\":%d,\"nbytes\":%d,\"start\":0,\"n\":%llu,\"count\":%llu,"
         "\"cap\":%d,\"waves\":%lld,\"hashes\":%llu,\"wall_s\":%.3f,\"waves_overflow\":%llu,"
         "\"q_m\":%.12e,\"lambda_expected\":%.6f,"
         "\"target_hex\":\"%s\",\"salt_hex\":\"%s\",\n\"indices\":[",
         K,M,NB,(unsigned long long)NBATCH,total_hits,CAP,waves,
         (unsigned long long)(NBATCH*(uint64_t)M),elapsed,overflowed,q,(double)(NBATCH*(uint64_t)M)/pow(2.0,K),
         argv[4],argv[5]);
  for(unsigned long long i=0;i<total_hits;i++) printf("%s%llu",i?",":"",hits[i]);
  printf("]}\n"); fflush(stdout);

  cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_cnt); free(hits);
  return 0;
}
