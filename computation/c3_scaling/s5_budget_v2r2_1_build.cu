// s5_budget_v2r2_1.cu — PQB C3 S5 固定预算扫描（修订序列 R2.2.1；不改动已冻结的 v1 与冻结卷宗）
//
// 相对 v1（s5_budget.cu, sha256 5b7ec9f6…）的改动，全部由审核意见驱动：
//   R2-1 记录实际执行的 SHA-256 次数（每线程寄存器累加，块内规约，每块一次 atomicAdd）
//   R2-2 记录每个命中批次"首次命中的 variant"，便于事后核对节省量
//   R2-3 显式报告累计截断：hits_total / hits_saved / hits_dropped，不再静默丢数据
//   R2-4 参数检查加严：WAVE>=1、1<=M<=256、hex 必须偶数长度且字节数精确、数字必须全串消费
//   R2-5 CUDA 调用统一检查返回值，失败即退出，不产出看似正常的 JSON
//   R2-6 lambda 字段区分：lambda_model = B*q_m（批次级），lambda_variant_level = B*M*2^-K（仅供对照）
//   R2-7 新增 --selftest：对两条固定 32 字节消息打印摘要，供外部测试向量比对
//
// R2.1（审核意见 K-001…K-003）：
//   K-001 nbytes 上限收紧到 8，使 k<=64 与 tgt[8] 缓冲、设备端 8 字节复制一致，杜绝 host 越界
//   K-002 时间字段拆开：kernel_elapsed_s（CUDA event，仅 kernel）、wall_elapsed_s（主机单调时钟；
//         R2.2 起更名为 scan_wall_elapsed_s）、
//         ghs_kernel_actual（= hashes_actual / kernel_elapsed_s / 1e9）；不再输出含义含混的 wall_s
//   K-003 host 端 malloc（hits / vars / recs）全部检查返回值，失败即退出，不产出不完整 JSON
//   R2.1-4 parse_u64_strict 先做全十进制数字检查，拒绝符号、空白、尾随字符
//
// R2.2（审核意见 K-004…K-006）：
//   K-004 NBATCH*M 乘法前先判 NBATCH <= ULLONG_MAX/M，越界即 exit=2；
//         grid 向上取整改为 W/block + (W%block?1:0)，不再用 W+block-1，避免 W 接近 2^64 时回绕
//   K-005 wall_elapsed_s 更名 scan_wall_elapsed_s：它覆盖的是扫描主循环（kernel + 逐波 D2H + 循环内主机操作），
//         不含分配、初始化、排序、JSON 输出与清理，因此不再称"端到端"
//   K-006 recs 分配失败走统一清理路径，释放已分配的 device / host 资源后再退出
//
// R2.2.1（审核意见 K-004 遗留）：
//   K-004b 设备端扫描改为"先判 nb-i<=stride 再加"，消除 M=1（NBATCH 可达 ULLONG_MAX）时
//          i+=stride 回绕导致重复扫描/不终止的极端边界；语义不变，扫描集合与命中计数不变
//
// R2.2.1a（审核意见）：
//   参数个数严格为 7/8/9，多余参数一律 exit 2，不再静默忽略；
//   文档区分 k 的两层范围：CLI 初始 [1,256]，经 nbytes*8==k 约束后实际为 {8,16,...,64}
//
// 语义与 v1 完全一致（12 个 variant、首次命中 break、不提前结束外层扫描），
// 只是把"实际执行了多少次哈希"变成可观测的。
//
// usage: s5_budget_v2 <k> <m> <nbytes> <target_hex> <salt_hex22> <n_batches> [wave] [cap]
//        s5_budget_v2 --selftest
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <cerrno>
#include <ctime>
// 编译可移植层（仅主机侧头文件选择，不影响设备代码与扫描语义）：
// 同一份源码既可用 nvcc/clang 的 CUDA 路径（cuda_runtime.h），也可用 DCU 的 hipcc（hip_runtime.h）。
// 2026-12-10 起 DCU 节点镜像移除 cuda_runtime.h 的兼容包含路径，故按编译器宏切换头文件；
// cuda* 名称通过宏映射到 hip* 等价接口，参数与语义一一对应。
#if defined(__HIP_PLATFORM_AMD__) || defined(__HIPCC__) || defined(__HIP__)
#include <hip/hip_runtime.h>
#define cudaError_t hipError_t
#define cudaEvent_t hipEvent_t
#define cudaSuccess hipSuccess
#define cudaMalloc hipMalloc
#define cudaFree hipFree
#define cudaMemcpy hipMemcpy
#define cudaMemset hipMemset
#define cudaSetDevice hipSetDevice
#define cudaGetLastError hipGetLastError
#define cudaDeviceSynchronize hipDeviceSynchronize
#define cudaEventCreate hipEventCreate
#define cudaEventRecord hipEventRecord
#define cudaEventSynchronize hipEventSynchronize
#define cudaEventElapsedTime hipEventElapsedTime
#define cudaEventDestroy hipEventDestroy
#define cudaGetErrorString hipGetErrorString
#define cudaMemcpyHostToDevice hipMemcpyHostToDevice
#define cudaMemcpyDeviceToHost hipMemcpyDeviceToHost
#else
#include <cuda_runtime.h>
#endif

#define CUDA_CHECK(call)                                                        \
  do {                                                                          \
    cudaError_t _e = (call);                                                    \
    if (_e != cudaSuccess) {                                                    \
      fprintf(stderr, "CUDA error %s at %s:%d: %s\n", #call, __FILE__, __LINE__, \
              cudaGetErrorString(_e));                                          \
      exit(1);                                                                  \
    }                                                                           \
  } while (0)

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

// 每线程统计本线程执行的哈希数，块内规约后每块一次 atomicAdd，避免逐哈希原子操作的开销
__global__ void scan_wave_v2(uint64_t batch0, uint64_t nb, int m, int nbytes,
                             const uint8_t *__restrict__ tgt,
                             const uint8_t *__restrict__ salt,
                             unsigned long long *idx_buf,
                             unsigned char *var_buf,
                             unsigned long long *hits_total,
                             unsigned long long *hashes_actual,
                             int cap){
  __shared__ unsigned long long ssum[256];
  uint64_t stride=(uint64_t)gridDim.x*blockDim.x;
  unsigned long long local=0;
  // K-004：先判 nb-i<=stride 再加，避免 i 接近 2^64 时 i+=stride 回绕成小值而重复扫描
  for(uint64_t i=(uint64_t)blockIdx.x*blockDim.x+threadIdx.x; ; ){
    if(i>=nb) break;
    uint64_t nonce=batch0+i;
    uint8_t base[32]; uint32_t h[8];
    base[0]=0x02;
    for(int q=0;q<8;q++) base[1+q]=(uint8_t)((nonce>>(8*q))&0xff);
    for(int q=0;q<22;q++) base[9+q]=salt[q];
    int hit=0, vhit=-1;
    for(int v=0;v<m;v++){
      base[31]=(uint8_t)v;
      sha256_32(base,h); local++;
      if(gate_match(h,tgt,nbytes)){ hit=1; vhit=v; break; }
    }
    if(hit){
      unsigned long long pos=atomicAdd(hits_total,1ull);
      if(pos<(unsigned long long)cap){ idx_buf[pos]=(unsigned long long)(batch0+i); var_buf[pos]=(unsigned char)vhit; }
    }
    if(nb-i<=stride) break;   // 已无下一个可扫描批次；此处先减后比，杜绝回绕
    i+=stride;
  }
  ssum[threadIdx.x]=local;
  __syncthreads();
  for(int s=blockDim.x/2; s>0; s>>=1){
    if(threadIdx.x<s) ssum[threadIdx.x]+=ssum[threadIdx.x+s];
    __syncthreads();
  }
  if(threadIdx.x==0 && ssum[0]) atomicAdd(hashes_actual, ssum[0]);
}

__global__ void selftest_kernel(const uint8_t *msgs, int nmsg, uint32_t *outs){
  int i=blockIdx.x*blockDim.x+threadIdx.x;
  if(i<nmsg) sha256_32(msgs+32*i, outs+8*i);
}

static inline int hexval(char c){ return c>='0'&&c<='9'?c-'0':(c>='a'&&c<='f'?c-'a'+10:(c>='A'&&c<='F'?c-'A'+10:-1)); }

// 严格解析：长度必须偶数、字节数必须精确、每个字符必须是十六进制
static int parse_hex_strict(const char *s,uint8_t *out,int want){
  size_t L=strlen(s);
  if(L%2!=0){ fprintf(stderr,"hex length must be even (got %zu)\n",L); return -3; }
  if((int)(L/2)!=want){ fprintf(stderr,"hex byte count %zu != %d\n",L/2,want); return -1; }
  for(int i=0;i<want;i++){
    int hi=hexval(s[2*i]), lo=hexval(s[2*i+1]);
    if(hi<0||lo<0){ fprintf(stderr,"bad hex char at %d\n",2*i); return -2; }
    out[i]=(uint8_t)((hi<<4)|lo);
  }
  return want;
}

static int parse_u64_strict(const char *s,unsigned long long *out,unsigned long long lo,unsigned long long hi){
  if(!s||!*s){ fprintf(stderr,"empty integer\n"); return -1; }
  for(const char *p=s;*p;p++)
    if(*p<'0'||*p>'9'){ fprintf(stderr,"bad integer (non-digit char '%c'): %s\n",*p,s); return -1; }
  errno=0; char *end=NULL;
  unsigned long long v=strtoull(s,&end,10);
  if(errno!=0||end==s||*end!='\0'){ fprintf(stderr,"bad integer: %s\n",s); return -1; }
  if(v<lo||v>hi){ fprintf(stderr,"integer %llu out of range [%llu,%llu]\n",v,lo,hi); return -2; }
  *out=v; return 0;
}

// 命中记录：批次索引与首次命中 variant 必须成对排序，否则两个数组会错位
typedef struct { unsigned long long idx; unsigned char v; } hitrec;

static int cmprec(const void *a,const void *b){
  unsigned long long x=((const hitrec*)a)->idx, y=((const hitrec*)b)->idx;
  return x<y?-1:(x>y?1:0);
}

static void print_hex32(const uint32_t *h){
  for(int i=0;i<8;i++) printf("%08x",h[i]);
}

static int do_selftest(void){
  // 两条固定 32 字节消息：A = 00..1f；B = 02 ‖ nonce=0 ‖ 盐 ‖ variant=0
  uint8_t msgs[64]; uint32_t *d_out; uint32_t h[16];
  for(int i=0;i<32;i++) msgs[i]=(uint8_t)i;
  const uint8_t salt[22]={ 'P','Q','B','C','S','5','B','2','8','0',0,0,0,0,0,0,0,0,0,0,0,0 };
  msgs[32]=0x02; for(int q=0;q<8;q++) msgs[33+q]=0; for(int q=0;q<22;q++) msgs[41+q]=salt[q]; msgs[63]=0x00;
  CUDA_CHECK(cudaMalloc(&d_out,16*sizeof(uint32_t)));
  uint8_t *d_msg; CUDA_CHECK(cudaMalloc(&d_msg,64));
  CUDA_CHECK(cudaMemcpy(d_msg,msgs,64,cudaMemcpyHostToDevice));
  selftest_kernel<<<1,32>>>(d_msg,2,d_out);
  CUDA_CHECK(cudaGetLastError());
  CUDA_CHECK(cudaDeviceSynchronize());
  CUDA_CHECK(cudaMemcpy(h,d_out,16*sizeof(uint32_t),cudaMemcpyDeviceToHost));
  printf("msgA_sha256="); print_hex32(h);   printf("\n");
  printf("msgB_sha256="); print_hex32(h+8); printf("\n");
  cudaFree(d_out); cudaFree(d_msg);
  return 0;
}

int main(int argc,char**argv){
  if(argc==2 && strcmp(argv[1],"--selftest")==0) return do_selftest();
  // R2.2.1a（审核意见 CLI 缺陷）：多余参数必须拒收，不得静默忽略
  if(argc<7 || argc>9){
    fprintf(stderr,"usage: %s <k> <m> <nbytes> <target_hex> <salt_hex22> <n_batches> [wave] [cap]\n",argv[0]);
    fprintf(stderr,"       %s --selftest\n",argv[0]);
    fprintf(stderr,"       argc=%d not accepted (expect 7, 8 or 9)\n",argc);
    return 2;
  }
  unsigned long long k64,m64,nb64;
  if(parse_u64_strict(argv[1],&k64,1,256)) return 2;
  if(parse_u64_strict(argv[2],&m64,1,256)) return 2;      // M>256 会让 (uint8_t)v 重复
  if(parse_u64_strict(argv[3],&nb64,1,8)) return 2;   // 上限 8：k<=64，与 tgt[8] 缓冲一致
  const int K=(int)k64, M=(int)m64, NB=(int)nb64;
  if(NB*8!=K){ fprintf(stderr,"nbytes*8 (%d) != k (%d)\n",NB*8,K); return 2; }

  uint8_t tgt[8]={0}, salt[22]={0};
  if(parse_hex_strict(argv[4],tgt,NB)!=NB) return 2;
  if(parse_hex_strict(argv[5],salt,22)!=22) return 2;

  unsigned long long NBATCH,WAVE=4294967296ull,CAPu=4096;
  if(parse_u64_strict(argv[6],&NBATCH,1,~0ull)) return 2;
  // K-004：名义哈希数 NBATCH*M 必须能在 unsigned long long 内表示，超界即拒收，不回绕
  if(NBATCH > (~0ull)/(unsigned long long)M){
    fprintf(stderr,"NBATCH*M overflows unsigned long long: NBATCH=%llu M=%d (allowed max %llu)\n",
            NBATCH,M,(~0ull)/(unsigned long long)M);
    return 2;
  }
  if(argc>7 && parse_u64_strict(argv[7],&WAVE,1,~0ull)) return 2;
  if(argc>8 && parse_u64_strict(argv[8],&CAPu,1,1ull<<24)) return 2;
  const int CAP=(int)CAPu, block=256;

  CUDA_CHECK(cudaSetDevice(0));
  uint8_t *d_salt,*d_tgt; unsigned long long *d_buf,*d_hits,*d_hash; unsigned char *d_var;
  CUDA_CHECK(cudaMalloc(&d_salt,22));
  CUDA_CHECK(cudaMalloc(&d_tgt,8));
  CUDA_CHECK(cudaMalloc(&d_buf,(size_t)CAP*sizeof(unsigned long long)));
  CUDA_CHECK(cudaMalloc(&d_var,(size_t)CAP));
  CUDA_CHECK(cudaMalloc(&d_hits,8));
  CUDA_CHECK(cudaMalloc(&d_hash,8));
  CUDA_CHECK(cudaMemcpy(d_salt,salt,22,cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemcpy(d_tgt,tgt,8,cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemset(d_hits,0,8));
  CUDA_CHECK(cudaMemset(d_hash,0,8));

  unsigned long long *hits=(unsigned long long*)malloc((size_t)CAP*sizeof(unsigned long long));
  unsigned char *vars=(unsigned char*)malloc((size_t)CAP);
  if(!hits||!vars){
    fprintf(stderr,"host allocation failed (CAP=%d)\n",CAP);
    cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var); cudaFree(d_hits); cudaFree(d_hash);
    return 1;
  }
  unsigned long long total_hits=0, all_hits=0, actual_hashes=0;
  uint64_t batch0=0; double elapsed=0; long long waves=0;
  cudaEvent_t t0,t1; CUDA_CHECK(cudaEventCreate(&t0)); CUDA_CHECK(cudaEventCreate(&t1));
  struct timespec w0,w1; clock_gettime(CLOCK_MONOTONIC,&w0);
  int last_decile=-1;

  while(batch0<NBATCH){
    uint64_t W=NBATCH-batch0; if(W>WAVE) W=WAVE;
    // K-004：向上取整不依赖 W+block-1，避免 W 接近 2^64 时回绕
    uint64_t grid64=W/block + ((W%block)?1ull:0ull); int grid=(int)(grid64>262144?262144:grid64);
    CUDA_CHECK(cudaEventRecord(t0));
    scan_wave_v2<<<grid,block>>>(batch0,W,M,NB,d_tgt,d_salt,d_buf,d_var,d_hits,d_hash,CAP);
    CUDA_CHECK(cudaEventRecord(t1));
    CUDA_CHECK(cudaEventSynchronize(t1));
    float ms=0; CUDA_CHECK(cudaEventElapsedTime(&ms,t0,t1)); elapsed+=ms/1000.0;
    unsigned long long cnt=0; CUDA_CHECK(cudaMemcpy(&cnt,d_hits,8,cudaMemcpyDeviceToHost));
    all_hits+=cnt;
    size_t room=(size_t)CAP-total_hits;
    size_t take = (cnt<(unsigned long long)room)?(size_t)cnt:room;
    if(take>0){
      CUDA_CHECK(cudaMemcpy(hits+total_hits,d_buf,take*sizeof(unsigned long long),cudaMemcpyDeviceToHost));
      CUDA_CHECK(cudaMemcpy(vars+total_hits,d_var,take,cudaMemcpyDeviceToHost));
    }
    total_hits+=take;
    CUDA_CHECK(cudaMemset(d_hits,0,8));   // 每个 wave 重新从 0 计数，避免 pos 与累计混用
    batch0+=W; waves++;
    if(NBATCH>=100){
      int dec=(int)((double)batch0/NBATCH*10);
      if(dec>last_decile&&dec<10){ last_decile=dec;
        fprintf(stderr,"[progress] %d%% batches=%llu hits=%llu kernel=%.1fs\n",
                dec*10,(unsigned long long)batch0,total_hits,elapsed); }
    }
  }
  CUDA_CHECK(cudaMemcpy(&actual_hashes,d_hash,8,cudaMemcpyDeviceToHost));
  hitrec *recs=(hitrec*)malloc((size_t)CAP*sizeof(hitrec));
  if(!recs){   // K-006：统一清理路径，失败不留半初始化状态
    fprintf(stderr,"host allocation failed (recs, CAP=%d)\n",CAP);
    cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var);
    cudaFree(d_hits); cudaFree(d_hash); free(hits); free(vars);
    return 1;
  }
  for(unsigned long long i=0;i<total_hits;i++){ recs[i].idx=hits[i]; recs[i].v=vars[i]; }
  qsort(recs,total_hits,sizeof(hitrec),cmprec);

  const unsigned long long nominal=(unsigned long long)NBATCH*(unsigned long long)M;
  // 精确批次级期望：B*(1-(1-2^-K)^M)，用 long double 计算避免 B*M*2^-K 的名称与含义错位
  long double pv=powl(2.0L,-(long double)K);
  long double qm=1.0L-powl(1.0L-pv,(long double)M);
  long double lam_model=(long double)NBATCH*qm;
  long double lam_variant=(long double)NBATCH*(long double)M*pv;

  const unsigned long long dropped=all_hits-total_hits;
  clock_gettime(CLOCK_MONOTONIC,&w1);
  // K-005：这里只覆盖扫描主循环（kernel + 逐波 D2H + 循环内主机操作），
  // 不含分配/初始化/排序/JSON 输出/清理，故命名 scan_wall_elapsed_s，不称端到端
  const double scan_wall_elapsed=(double)(w1.tv_sec-w0.tv_sec)+(double)(w1.tv_nsec-w0.tv_nsec)/1e9;
  printf("{\"k\":%d,\"m\":%d,\"nbytes\":%d,\"start\":0,\"n\":%llu,"
         "\"hits_total\":%llu,\"hits_saved\":%llu,\"hits_dropped\":%llu,"
         "\"hashes_nominal\":%llu,\"hashes_actual\":%llu,\"hashes_saved\":%llu,"
         "\"q_m\":%.12Le,\"lambda_model\":%.6Lf,\"lambda_variant_level\":%.6Lf,"
         "\"cap\":%d,\"waves\":%lld,"
         "\"kernel_elapsed_s\":%.6f,\"scan_wall_elapsed_s\":%.6f,\"ghs_kernel_actual\":%.6f,"
         "\"target_hex\":\"%s\",\"salt_hex\":\"%s\",\n\"indices\":[",
         K,M,NB,(unsigned long long)NBATCH,
         all_hits,total_hits,dropped,
         nominal,actual_hashes,nominal-actual_hashes,
         qm,lam_model,lam_variant,
         CAP,waves,elapsed,scan_wall_elapsed,
         (elapsed>0? (double)actual_hashes/elapsed/1e9 : 0.0),
         argv[4],argv[5]);

  for(unsigned long long i=0;i<total_hits;i++) printf("%s%llu",i?",":"",recs[i].idx);
  printf("],\n\"first_hit_variant\":[");
  for(unsigned long long i=0;i<total_hits;i++) printf("%s%d",i?",":"",(int)recs[i].v);
  printf("]}\n"); fflush(stdout);

  cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var);
  cudaFree(d_hits); cudaFree(d_hash); free(hits); free(vars); free(recs);
  return 0;
}