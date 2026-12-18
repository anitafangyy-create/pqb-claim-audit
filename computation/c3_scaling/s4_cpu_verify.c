// s4_cpu_verify.c — S4 独立复算（CPU/OpenMP，与 CUDA kernel 无共享代码）
// 用法: s4_cpu_verify <k> <m> <nbytes> <target_hex> <salt22_hex> <start_batch> <n_batches> [cap]
// 语义与 kernel 完全一致：batch -> nonce 小端 8B；msg[0]=0x02；msg[1..8]=nonce；msg[9..30]=salt；msg[31]=variant
// 命中：digest 前 nbytes 字节等于 target。
// 输出: JSON {"count":N,"indices":[...最多cap个],"first":..,"last":..}
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <omp.h>

static const uint32_t KC[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

static inline uint32_t rotr32(uint32_t x,int n){ return (x>>n)|(x<<(32-n)); }

static void sha256_32(const uint8_t *msg, uint32_t *out){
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

static int hexval(char c){ return c>='0'&&c<='9'?c-'0':(c>='a'&&c<='f'?c-'a'+10:(c>='A'&&c<='F'?c-'A'+10:-1)); }

static int cmpull(const void*a,const void*b){
  unsigned long long x=*(const unsigned long long*)a,y=*(const unsigned long long*)b;
  return x<y?-1:(x>y?1:0);
}

int main(int argc,char**argv){
  if(argc<8){ fprintf(stderr,"usage: %s k m nbytes target_hex salt22_hex start n [cap]\n",argv[0]); return 2; }
  int k=atoi(argv[1]), m=atoi(argv[2]), nbytes=atoi(argv[3]);
  uint8_t tgt[8]={0}, salt[22]; memset(salt,0,22);
  for(int i=0;i<nbytes;i++) tgt[i]=(uint8_t)((hexval(argv[4][2*i])<<4)|hexval(argv[4][2*i+1]));
  if(strlen(argv[5])!=44){ fprintf(stderr,"salt must be 44 hex chars\n"); return 2; }
  for(int i=0;i<22;i++) salt[i]=(uint8_t)((hexval(argv[5][2*i])<<4)|hexval(argv[5][2*i+1]));
  unsigned long long start=strtoull(argv[6],NULL,10), n=strtoull(argv[7],NULL,10);
  long long cap=argc>8?atoll(argv[8]):8192;
  unsigned long long *idx=(unsigned long long*)malloc(sizeof(unsigned long long)*(size_t)(cap>0?cap:1));
  long long cnt=0;
  #pragma omp parallel
  {
    long long lc=0;
    #pragma omp for schedule(static)
    for(long long i=0;i<(long long)n;i++){
      unsigned long long nonce=start+(unsigned long long)i;
      uint8_t base[32]; uint32_t h[8];
      base[0]=0x02;
      for(int q=0;q<8;q++) base[1+q]=(uint8_t)((nonce>>(8*q))&0xff);
      for(int q=0;q<22;q++) base[9+q]=salt[q];
      int hit=0;
      for(int v=0;v<m;v++){
        base[31]=(uint8_t)v;
        sha256_32(base,h);
        int ok=1;
        for(int b=0;b<nbytes;b++){
          uint8_t byte=(uint8_t)((h[b>>2]>>(24-8*(b&3)))&0xff);
          if(byte!=tgt[b]){ ok=0; break; }
        }
        if(ok){ hit=1; break; }
      }
      if(hit){
        lc++;
        #pragma omp critical
        { if(cnt<cap) idx[cnt]=nonce; cnt++; }
      }
    }
  }
  long long stored=cnt<cap?cnt:cap;
  qsort(idx,(size_t)stored,sizeof(unsigned long long),cmpull);
  printf("{\"k\":%d,\"m\":%d,\"nbytes\":%d,\"start\":%llu,\"n\":%llu,\"count\":%lld,\"cap\":%lld,",
         k,m,nbytes,start,n,cnt,cap);
  printf("\"indices\":[");
  for(long long i=0;i<stored;i++) printf("%s%llu",i?",":"",idx[i]);
  printf("],\"first\":%s,\"last\":%s}\n",
         stored>0?"\"yes\"":"null", stored>0?"\"yes\"":"null");
  return 0;
}
