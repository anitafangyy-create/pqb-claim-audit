// s4_bands.cu — PQB C3 S4：四档 (k=8/16/24/32, m=12) 命中停止扫描
// 停止规则（冻结）：按完整批次计数，跑到累计 H_j 个批次命中为止；不设尾批。
// 输出 B_j = 第 H_j 个命中批次的 0-based 索引 + 1（即该命中发生时的累计批数）。
// 判定：Gate A 整体卡方（df=4）与 Gate B WLS 斜率 99% CI 分别判定。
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

static int cmpull(const void *a,const void *b){
  unsigned long long x=*(const unsigned long long*)a, y=*(const unsigned long long*)b;
  return x<y?-1:(x>y?1:0);
}

int main(int argc,char**argv){
  // usage: s4_bands [tag_prefix] [block]
  const char *pfx = argc>1?argv[1]:"PQBCS4B";
  int block = argc>2?atoi(argv[2]):256;
  const int K[4]={8,16,24,32}, M[4]={12,12,12,12};
  const long long H[4]={1000,1000,1000,400};
  const char *TGT[4]={"fe","feff","feff1f","feff1fdf"};
  const int NB[4]={1,2,3,4};
  const int CAP=4096;
  cudaEvent_t t0,t1; cudaEventCreate(&t0); cudaEventCreate(&t1);
  for(int j=0;j<4;j++){
    uint8_t salt[22]; char buf[16]; uint8_t tgt[8]={0};
    memset(salt,0,22); memset(buf,0,sizeof(buf));
    snprintf(buf,sizeof(buf),"%s%02X0",pfx,K[j]); memcpy(salt,buf,11);
    for(int i=0;i<NB[j];i++) tgt[i]=(uint8_t)((hexval(TGT[j][2*i])<<4)|hexval(TGT[j][2*i+1]));
    uint8_t *d_salt,*d_tgt; unsigned long long *d_buf; unsigned int *d_cnt;
    cudaMalloc(&d_salt,22); cudaMalloc(&d_tgt,8);
    cudaMalloc(&d_buf,CAP*sizeof(unsigned long long)); cudaMalloc(&d_cnt,4);
    cudaMemcpy(d_salt,salt,22,cudaMemcpyHostToDevice);
    cudaMemcpy(d_tgt,tgt,8,cudaMemcpyHostToDevice);
    double q=1.0-pow(1.0-pow(2.0,-K[j]),M[j]);
    long long remaining=H[j]; uint64_t batch0=0; double elapsed=0; long long B=-1;
    int waves=0;
    while(remaining>0){
      double est=(double)remaining/q;
      uint64_t W=(uint64_t)fmax(1024.0,est/2.0);
      uint64_t wcap=(uint64_t)(CAP/q);        // 单波命中不超过缓冲区
      if(W>wcap) W=wcap;
      if(W<1) W=1;
      cudaMemset(d_cnt,0,4);
      int grid=(int)((W+block-1)/block);
      if(grid>262144) grid=262144;
      cudaEventRecord(t0);
      scan_wave<<<grid,block>>>(batch0,W,M[j],NB[j],d_tgt,d_salt,d_buf,d_cnt,CAP);
      cudaEventRecord(t1); cudaEventSynchronize(t1);
      float ms=0; cudaEventElapsedTime(&ms,t0,t1); elapsed+=ms/1000.0;
      unsigned int cnt; cudaMemcpy(&cnt,d_cnt,4,cudaMemcpyDeviceToHost);
      if((int)cnt>CAP) cnt=CAP;                 // 溢出则本波只保留 CAP 个（不会发生，wcap 已限制）
      unsigned long long *hbuf=(unsigned long long*)malloc(cnt*8);
      cudaMemcpy(hbuf,d_buf,cnt*8,cudaMemcpyDeviceToHost);
      qsort(hbuf,cnt,sizeof(unsigned long long),cmpull);
      if((long long)cnt>=remaining){
        B=(long long)hbuf[remaining-1]+1;
        remaining=0;
      } else {
        batch0+=W; remaining-=(long long)cnt;
      }
      free(hbuf); waves++;
      cudaError_t e=cudaGetLastError();
      if(e!=cudaSuccess){ fprintf(stderr,"cuda error: %s\n",cudaGetErrorString(e)); return 1; }
    }
    unsigned long long E=(unsigned long long)((double)H[j]/q);
    printf("{\"k\":%d,\"m\":%d,\"H\":%lld,\"q_m\":%.12e,\"B\":%lld,\"E_B\":%llu,"
           "\"hashes\":%llu,\"waves\":%d,\"wall_s\":%.3f}\n",
           K[j],M[j],H[j],q,B,E,(unsigned long long)((double)B*M[j]),waves,elapsed);
    fflush(stdout);
    cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_cnt);
  }
  return 0;
}
