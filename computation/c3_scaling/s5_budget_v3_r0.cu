// s5_budget_v3.cu — PQB C3 S5 固定预算扫描（v3：分段可恢复；v2 保留为对照，不替换）
//
// 定位
//   v2（s5_budget_v2r2_1.cu，338 行）作为对照物原样保留，本文档是新文件。
//   设备函数 scan_wave_v2 / sha256_32 / gate_match / selftest_kernel 与 v2 逐字相同，
//   全部改动都在 host 侧：参数解析、分段推进、落盘顺序、恢复校验、输出字段。
//
// 相对 v2 的改动（K-007…K-012），全部由审核意见驱动：
//   K-007 分段执行：区间 [0,NBATCH) 按 seg_len 切段，末段 = start + min(seg_len, NBATCH-start)；
//         段长必须是 wave 的整数倍（末段可不足整 wave），避免段边界与 wave 边界错位。
//   K-008 CAP 改为全局已提交命中上限；溢出判定用设备返回的真实命中计数
//         （atomicAdd 的累计值），不看已截断的 host 缓冲；溢出即 REFUSED_HITS_CAP 并零写入。
//   K-009 命中落盘与检查点绑定：hits.jsonl 只追加，检查点记录已提交前缀的
//         字节数、记录数与 SHA-256；恢复时验证"新文件的旧长度前缀仍匹配旧摘要"，
//         不做"摘要变化即拒绝"（有新增命中时整段摘要必然变化）。
//   K-010 尾部隔离：崩溃可能留下未提交的完整行或半行。隔离时先复制到 quarantine/ 并 fsync，
//         再写 recovery.log 并 fsync，最后才截断主文件；同一尾部重复进入时按尾部摘要幂等跳过。
//   K-011 计数语义：batches_valid 为已提交批次数（含重扫段），hashes_actual_valid_nominal = batches_valid*M；
//         hashes_actual_spent 跨运行累计，发生过恢复即标记为下界；rescanned_batches 为重扫批次（已知精确值）。
//         已提交区间不允许重复：出现重复视为 REFUSED_HITS_DUPLICATE，不做静默去重。
//   K-012 输出区分"完整区间"与"本次启动"：range_* 描述 [0,NBATCH)，run_* 描述本次进程；
//         不完全时 range_complete=0，命中集合的作用域由 covered_end 明确标注。
//
// 与 v2 的输出兼容：保留 k,m,nbytes,n,hits_total,hits_saved,hits_dropped,hashes_nominal,
//   hashes_actual,hashes_saved,q_m,lambda_model,lambda_variant_level,cap,waves,
//   kernel_elapsed_s,scan_wall_elapsed_s,ghs_kernel_actual,target_hex,salt_hex,indices,first_hit_variant。
//   其中 hashes_actual 在"单进程跑满整区间"时与 v2 同义（本次实际执行的 SHA-256 次数）；
//   分段或恢复运行后它与 hashes_actual_spent 不同，字段含义见输出说明。
//
// 退出码：0 完成；2 用法/参数；3 IO 或校验无法进行；4 状态类拒绝（含并发、参数不符、前缀不符）；
//         5 命中数超过 CAP（拒收，零写入）；6 未跑满（被 --max-segments 截断，状态已提交）
//
// usage: s5_budget_v3 --k 40 --m 12 --nbytes 5 --target <hex> --salt <hex22>
//                      --n-batches <N> --seg-len <L> --ckpt <dir>
//                      [--wave W] [--cap C] [--start S] [--max-segments K]
//                      [--expect-binary-sha256 <hex64>]
//        s5_budget_v3 --selftest
//        s5_budget_v3 --binary-sha256-only
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <cerrno>
#include <cstdarg>
#include <cctype>
#include <ctime>
#include <string>
#include <vector>
#include <algorithm>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/file.h>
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

// ---------------------------------------------------------------- host SHA-256
// 只用于文件/检查点摘要，与设备端扫描路径无关；常量与设备端同值。
static const uint32_t KCH[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

struct Sha256Ctx { uint32_t h[8]; uint64_t total; uint8_t buf[64]; size_t buflen; };

static inline uint32_t rotrh(uint32_t x,int n){ return (x>>n)|(x<<(32-n)); }

static void sha256_block(Sha256Ctx *c, const uint8_t *p){
  uint32_t w[64];
  for(int i=0;i<16;i++)
    w[i]=(uint32_t)p[4*i]<<24|(uint32_t)p[4*i+1]<<16|(uint32_t)p[4*i+2]<<8|(uint32_t)p[4*i+3];
  for(int i=16;i<64;i++){
    uint32_t s0=rotrh(w[i-15],7)^rotrh(w[i-15],18)^(w[i-15]>>3);
    uint32_t s1=rotrh(w[i-2],17)^rotrh(w[i-2],19)^(w[i-2]>>10);
    w[i]=w[i-16]+s0+w[i-7]+s1;
  }
  uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
  for(int i=0;i<64;i++){
    uint32_t S1=rotrh(e,6)^rotrh(e,11)^rotrh(e,25);
    uint32_t ch=(e&f)^((~e)&g);
    uint32_t t1=h+S1+ch+KCH[i]+w[i];
    uint32_t S0=rotrh(a,2)^rotrh(a,13)^rotrh(a,22);
    uint32_t mj=(a&b)^(a&cc)^(b&cc);
    uint32_t t2=S0+mj;
    h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
  }
  c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
  c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

static void sha256_init(Sha256Ctx *c){
  c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372; c->h[3]=0xa54ff53a;
  c->h[4]=0x510e527f; c->h[5]=0x9b05688c; c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
  c->total=0; c->buflen=0;
}

static void sha256_update(Sha256Ctx *c, const void *data, size_t n){
  const uint8_t *p=(const uint8_t*)data;
  c->total += (uint64_t)n;
  if(c->buflen){
    size_t need=64-c->buflen;
    size_t take = n<need? n : need;
    memcpy(c->buf+c->buflen,p,take);
    c->buflen+=take; p+=take; n-=take;
    if(c->buflen==64){ sha256_block(c,c->buf); c->buflen=0; }
  }
  while(n>=64){ sha256_block(c,p); p+=64; n-=64; }
  if(n){ memcpy(c->buf,p,n); c->buflen=n; }
}

static void sha256_final(Sha256Ctx *c, uint8_t out[32]){
  uint64_t bits=c->total*8ull;
  uint8_t pad[72]; size_t padlen= (c->buflen<56)? (56-c->buflen) : (120-c->buflen);
  memset(pad,0,sizeof(pad)); pad[0]=0x80;
  for(int i=0;i<8;i++) pad[padlen+i]=(uint8_t)((bits>>(56-8*i))&0xff);
  sha256_update(c,pad,padlen+8);
  for(int i=0;i<8;i++){
    out[4*i]=(uint8_t)((c->h[i]>>24)&0xff); out[4*i+1]=(uint8_t)((c->h[i]>>16)&0xff);
    out[4*i+2]=(uint8_t)((c->h[i]>>8)&0xff); out[4*i+3]=(uint8_t)(c->h[i]&0xff);
  }
}

static std::string tohex(const uint8_t *b, size_t n){
  static const char *x="0123456789abcdef";
  std::string s; s.reserve(n*2);
  for(size_t i=0;i<n;i++){ s.push_back(x[b[i]>>4]); s.push_back(x[b[i]&15]); }
  return s;
}

static std::string sha256_bytes(const void *p, size_t n){
  Sha256Ctx c; sha256_init(&c); sha256_update(&c,p,n); uint8_t d[32]; sha256_final(&c,d); return tohex(d,32);
}

// 只哈希文件前 limit 字节；limit 为 (uint64_t)-1 表示整个文件
static int sha256_file_prefix(const std::string &path, uint64_t limit, std::string *out, uint64_t *got){
  int fd=open(path.c_str(),O_RDONLY);
  if(fd<0) return -1;
  Sha256Ctx c; sha256_init(&c);
  std::vector<uint8_t> buf(1<<16);
  uint64_t left=limit, tot=0;
  for(;;){
    if(left==0) break;
    size_t want=buf.size();
    if(limit!=(uint64_t)-1 && left<(uint64_t)want) want=(size_t)left;
    ssize_t r=read(fd,buf.data(),want);
    if(r<0){ if(errno==EINTR) continue; close(fd); return -1; }
    if(r==0) break;
    sha256_update(&c,buf.data(),(size_t)r);
    tot+=(uint64_t)r;
    if(limit!=(uint64_t)-1) left-=(uint64_t)r;
  }
  close(fd);
  uint8_t d[32]; sha256_final(&c,d); if(out)*out=tohex(d,32);
  if(got)*got=tot;
  if(limit!=(uint64_t)-1 && tot<limit) return -2;   // 文件比要求的前缀短
  return 0;
}

static std::string read_self_sha(void){
  std::string sha;
  if(sha256_file_prefix("/proc/self/exe",(uint64_t)-1,&sha,NULL)!=0) return std::string();
  return sha;
}

// ---------------------------------------------------------------- 参数与解析
static inline int hexval(char c){ return c>='0'&&c<='9'?c-'0':(c>='a'&&c<='f'?c-'a'+10:(c>='A'&&c<='F'?c-'A'+10:-1)); }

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

typedef struct { unsigned long long idx; unsigned char v; } hitrec;

static void print_hex32(const uint32_t *h){
  for(int i=0;i<8;i++) printf("%08x",h[i]);
}

static int do_selftest(void){
  // 与 v2 完全相同的两条 32 字节消息向量，供外部比对 v2/v3 摘要一致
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

// ---------------------------------------------------------------- IO 工具
static std::string fmt(const char *f, ...){
  char buf[512]; va_list ap; va_start(ap,f); vsnprintf(buf,sizeof(buf),f,ap); va_end(ap);
  return std::string(buf);
}

static bool path_exists(const std::string &p){ struct stat st; return stat(p.c_str(),&st)==0; }

static long long file_size(const std::string &p){
  struct stat st; if(stat(p.c_str(),&st)!=0) return -1; return (long long)st.st_size;
}

static std::string utc_now(void){
  time_t t=time(NULL); struct tm tmv; gmtime_r(&t,&tmv);
  char b[32]; strftime(b,sizeof(b),"%Y-%m-%dT%H:%M:%SZ",&tmv); return std::string(b);
}

static int fsync_dir(const std::string &d){
  int fd=open(d.c_str(),O_RDONLY|O_DIRECTORY);
  if(fd<0) return -1;
  int r=fsync(fd); close(fd); return r;
}

static int mkdir_p(const std::string &d){
  if(d.empty()) return -1;
  std::string cur;
  for(size_t i=0;i<d.size();i++){
    cur.push_back(d[i]);
    if(d[i]=='/'||i+1==d.size()){
      if(cur=="/") continue;
      std::string q=cur; if(q.size()>1&&q[q.size()-1]=='/') q.erase(q.size()-1);
      if(mkdir(q.c_str(),0755)!=0 && errno!=EEXIST) return -1;
    }
  }
  return 0;
}

static int write_all_fsync(const std::string &path, const std::string &data, bool append){
  int flags=O_WRONLY|O_CREAT|(append?O_APPEND:O_TRUNC);
  int fd=open(path.c_str(),flags,0644);
  if(fd<0) return -1;
  const char *p=data.data(); size_t left=data.size();
  while(left){
    ssize_t r=write(fd,p,left);
    if(r<0){ if(errno==EINTR) continue; close(fd); return -1; }
    p+=r; left-=(size_t)r;
  }
  if(fsync(fd)!=0){ close(fd); return -1; }
  close(fd);
  return 0;
}

static int read_text_file(const std::string &path, std::string &out){
  int fd=open(path.c_str(),O_RDONLY);
  if(fd<0) return -1;
  out.clear(); char buf[4096];
  for(;;){
    ssize_t r=read(fd,buf,sizeof(buf));
    if(r<0){ if(errno==EINTR) continue; close(fd); return -1; }
    if(r==0) break;
    out.append(buf,(size_t)r);
  }
  close(fd); return 0;
}

// ---------------------------------------------------------------- 参数结构
struct Params {
  int K,M,NB; uint8_t tgt[8]; uint8_t salt[22];
  uint64_t NBATCH, SEGLEN, WAVE; int CAP;
  std::string target_hex, salt_hex, bin_sha;
};

static std::string params_json(const Params &p){
  return fmt("{\"k\":%d,\"m\":%d,\"nbytes\":%d,\"target_hex\":\"%s\",\"salt_hex\":\"%s\","
             "\"n_batches\":%llu,\"seg_len\":%llu,\"wave\":%llu,\"cap\":%d,\"binary_sha256\":\"%s\"}",
             p.K,p.M,p.NB,p.target_hex.c_str(),p.salt_hex.c_str(),
             (unsigned long long)p.NBATCH,(unsigned long long)p.SEGLEN,
             (unsigned long long)p.WAVE,p.CAP,p.bin_sha.c_str());
}

static uint64_t planned_segments(const Params &p){
  return (p.NBATCH + p.SEGLEN - 1)/p.SEGLEN;
}

static uint64_t seg_end_of(const Params &p, uint64_t start){
  uint64_t remain=p.NBATCH-start;
  uint64_t len = p.SEGLEN<remain? p.SEGLEN : remain;
  return start+len;
}

// ---------------------------------------------------------------- 检查点
struct Ckpt {
  uint64_t planned, seg_count;
  std::vector<uint64_t> st,en,spent,resc;
  uint64_t batches_valid, hashes_spent, spent_lb, rescanned, q_events, ignored;
  uint64_t hp_bytes, hp_records;
  std::string hp_sha;
  std::string phase;          // "idle" | "scanning"：段级事务标记，用于识别"崩在段中"
  uint64_t phase_start;
};

static std::string join_u64(const std::vector<uint64_t> &v){
  std::string s;
  for(size_t i=0;i<v.size();i++){ if(i) s.push_back(','); s+=fmt("%llu",(unsigned long long)v[i]); }
  return s;
}

static std::string ckpt_body(const Params &p, const Ckpt &c){
  return
    std::string("{\"schema\":\"pqb-s5-ckpt/v1\",\"tool\":\"s5_budget_v3\",\n")+
    "\"params\":"+params_json(p)+",\n"+
    fmt("\"segments_planned\":%llu,\"seg_count\":%llu,\n",(unsigned long long)c.planned,(unsigned long long)c.seg_count)+
    "\"seg_starts\":["+join_u64(c.st)+"],\n"+
    "\"seg_ends\":["+join_u64(c.en)+"],\n"+
    "\"seg_spent\":["+join_u64(c.spent)+"],\n"+
    "\"seg_rescanned\":["+join_u64(c.resc)+"],\n"+
    fmt("\"batches_valid\":%llu,\"hashes_spent\":%llu,\"spent_lower_bound\":%llu,\n",
        (unsigned long long)c.batches_valid,(unsigned long long)c.hashes_spent,(unsigned long long)c.spent_lb)+
    fmt("\"rescanned_batches\":%llu,\"quarantine_events\":%llu,\"ignored_uncommitted_records\":%llu,\n",
        (unsigned long long)c.rescanned,(unsigned long long)c.q_events,(unsigned long long)c.ignored)+
    fmt("\"hits_prefix_bytes\":%llu,\"hits_prefix_records\":%llu,\"hits_prefix_sha256\":\"%s\",\n",
        (unsigned long long)c.hp_bytes,(unsigned long long)c.hp_records,c.hp_sha.c_str())+
    fmt("\"phase\":\"%s\",\"phase_seg_start\":%llu,\n",c.phase.c_str(),(unsigned long long)c.phase_start)+
    "\"updated_utc\":\""+utc_now()+"\"\n}";
}

static int ckpt_store(const std::string &dir, const Params &p, const Ckpt &c, std::string *why){
  std::string body=ckpt_body(p,c);
  std::string sha=sha256_bytes(body.data(),body.size());
  std::string text=body.substr(0,body.size()-1);   // 去掉结尾 '}'
  text += ",\"self_sha256\":\""+sha+"\"}\n";
  std::string tmp=dir+"/ckpt.json.tmp";
  if(write_all_fsync(tmp,text,false)!=0){ if(why)*why="write ckpt.tmp failed"; return -1; }
  if(rename(tmp.c_str(),(dir+"/ckpt.json").c_str())!=0){ if(why)*why="rename ckpt failed"; return -1; }
  if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after rename failed"; return -1; }
  return 0;
}

// --- 极简 JSON 取值：本程序写出的检查点格式固定，无嵌套对象，故按键定位即可
static bool find_key(const std::string &t, const std::string &k, size_t *pos){
  std::string pat="\""+k+"\":";
  size_t p=t.find(pat);
  if(p==std::string::npos) return false;
  *pos=p+pat.size();
  return true;
}

static bool get_u64(const std::string &t,const std::string &k,uint64_t *out){
  size_t p; if(!find_key(t,k,&p)) return false;
  uint64_t v=0; size_t i=p; bool any=false;
  while(i<t.size() && t[i]>='0'&&t[i]<='9'){ v=v*10+(uint64_t)(t[i]-'0'); i++; any=true; }
  if(!any) return false; *out=v; return true;
}

static bool get_str(const std::string &t,const std::string &k,std::string *out){
  size_t p; if(!find_key(t,k,&p)) return false;
  if(p>=t.size()||t[p]!='"') return false;
  size_t e=t.find('"',p+1);
  if(e==std::string::npos) return false;
  *out=t.substr(p+1,e-p-1); return true;
}

static bool get_arr(const std::string &t,const std::string &k,std::vector<uint64_t> *out){
  size_t p; if(!find_key(t,k,&p)) return false;
  if(p>=t.size()||t[p]!='[') return false;
  size_t e=t.find(']',p);
  if(e==std::string::npos) return false;
  out->clear();
  size_t i=p+1;
  while(i<e){
    while(i<e && (t[i]==','||t[i]==' '||t[i]=='\n'||t[i]=='\t')) i++;
    if(i>=e) break;
    uint64_t v=0; bool any=false;
    while(i<e && t[i]>='0'&&t[i]<='9'){ v=v*10+(uint64_t)(t[i]-'0'); i++; any=true; }
    if(!any) return false;
    out->push_back(v);
  }
  return true;
}

// 取对象子串（本格式里 params 无嵌套），供与 params_json 逐字节比较
static bool get_obj(const std::string &t,const std::string &k,std::string *out){
  size_t p; if(!find_key(t,k,&p)) return false;
  if(p>=t.size()||t[p]!='{') return false;
  int depth=0; size_t i=p;
  for(;i<t.size();i++){
    if(t[i]=='{') depth++;
    else if(t[i]=='}'){ depth--; if(depth==0){ *out=t.substr(p,i-p+1); return true; } }
  }
  return false;
}

// 校验 self_sha256：它固定是最后一个字段，正文 = 去掉该字段后补回 '}'
static int verify_self_sha(const std::string &text, std::string *body, std::string *why){
  size_t p=text.rfind(",\"self_sha256\":\"");
  if(p==std::string::npos){ if(why)*why="self_sha256 field missing"; return -1; }
  size_t v=p+16;
  if(v+64+2>text.size()){ if(why)*why="self_sha256 truncated"; return -1; }
  std::string hex=text.substr(v,64);
  if(text.compare(v+64,2,"\"}")!=0){ if(why)*why="self_sha256 not last field"; return -1; }
  *body=text.substr(0,p)+"}";
  std::string calc=sha256_bytes(body->data(),body->size());
  if(calc!=hex){ if(why)*why="self_sha256 mismatch"; return -1; }
  return 0;
}

// 恢复日志计数（每次启动从日志重算，避免"先改计数后截断"崩溃导致重复计数）
static int scan_recovery_log(const std::string &path, uint64_t *events, uint64_t *ignored, bool *has_entry_sha,
                             const std::string &tail_sha){
  *events=0; *ignored=0; if(has_entry_sha)*has_entry_sha=false;
  std::string t;
  if(read_text_file(path,t)!=0) return 0;      // 不存在视为 0
  size_t pos=0;
  while(pos<t.size()){
    size_t e=t.find('\n',pos);
    std::string line = (e==std::string::npos)? t.substr(pos) : t.substr(pos,e-pos);
    pos = (e==std::string::npos)? t.size() : e+1;
    if(line.empty()) continue;
    (*events)++;
    uint64_t k=0;
    if(get_u64(line,"complete_records",&k)) *ignored += k;
    if(has_entry_sha && !tail_sha.empty() && line.find(tail_sha)!=std::string::npos) *has_entry_sha=true;
  }
  return 0;
}

// 尾部隔离：复制 → fsync → 记日志 → fsync → 截断。按尾部摘要幂等。
static int quarantine_tail(const std::string &dir, uint64_t prefix_bytes, uint64_t total_bytes,
                           uint64_t *ignored_records, std::string *why){
  uint64_t tail=total_bytes-prefix_bytes;
  if(tail==0) return 0;
  int fd=open((dir+"/hits.jsonl").c_str(),O_RDONLY);
  if(fd<0){ if(why)*why="open hits.jsonl failed"; return -1; }
  if(lseek(fd,(off_t)prefix_bytes,SEEK_SET)<0){ close(fd); if(why)*why="seek failed"; return -1; }
  std::string buf; buf.resize((size_t)tail);
  size_t got=0;
  while(got<buf.size()){
    ssize_t r=read(fd,&buf[0]+got,buf.size()-got);
    if(r<0){ if(errno==EINTR) continue; close(fd); if(why)*why="read tail failed"; return -1; }
    if(r==0) break;
    got+=(size_t)r;
  }
  close(fd);
  if(got!=buf.size()){ if(why)*why="short read of tail"; return -1; }
  std::string tail_sha=sha256_bytes(buf.data(),buf.size());
  uint64_t complete=0; bool truncated=false;
  size_t s=0;
  while(s<buf.size()){
    size_t e=buf.find('\n',s);
    if(e==std::string::npos){ truncated=true; break; }
    if(e>s) complete++;
    s=e+1;
  }
  if(mkdir_p(dir+"/quarantine")!=0){ if(why)*why="mkdir quarantine failed"; return -1; }
  std::string qname=dir+"/quarantine/"+fmt("tail_%llu_%llu_%s.jsonl",
        (unsigned long long)prefix_bytes,(unsigned long long)tail,tail_sha.substr(0,12).c_str());
  bool need_write=true;
  if(path_exists(qname)){
    std::string h; uint64_t sz=0;
    if(sha256_file_prefix(qname,(uint64_t)-1,&h,&sz)==0 && h==tail_sha) need_write=false;
    else { if(why)*why="existing quarantine file differs from tail"; return -1; }
  }
  if(need_write){
    if(write_all_fsync(qname,buf,false)!=0){ if(why)*why="write quarantine failed"; return -1; }
    if(fsync_dir(dir+"/quarantine")!=0){ if(why)*why="fsync quarantine dir failed"; return -1; }
  }
  bool seen=false;
  uint64_t ev=0,ig=0;
  scan_recovery_log(dir+"/recovery.log",&ev,&ig,&seen,tail_sha);
  if(!seen){
    std::string line=fmt("{\"utc\":\"%s\",\"event\":\"quarantine_tail\",\"prefix_bytes\":%llu,"
                         "\"tail_bytes\":%llu,\"tail_sha256\":\"%s\",\"complete_records\":%llu,"
                         "\"truncated_line\":%d}\n",
                         utc_now().c_str(),(unsigned long long)prefix_bytes,(unsigned long long)tail,
                         tail_sha.c_str(),(unsigned long long)complete,truncated?1:0);
    if(write_all_fsync(dir+"/recovery.log",line,true)!=0){ if(why)*why="append recovery.log failed"; return -1; }
  }
  int hfd=open((dir+"/hits.jsonl").c_str(),O_WRONLY);
  if(hfd<0){ if(why)*why="open hits.jsonl for truncate failed"; return -1; }
  if(ftruncate(hfd,(off_t)prefix_bytes)!=0){ close(hfd); if(why)*why="ftruncate failed"; return -1; }
  if(fsync(hfd)!=0){ close(hfd); if(why)*why="fsync after truncate failed"; return -1; }
  close(hfd);
  if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after truncate failed"; return -1; }
  *ignored_records=complete;
  return 0;
}

static int ckpt_load(const std::string &dir, const Params &p, Ckpt *c, std::string *why){
  std::string text;
  if(read_text_file(dir+"/ckpt.json",text)!=0){ if(why)*why="ckpt.json unreadable"; return -1; }
  std::string body;
  if(verify_self_sha(text,&body,why)!=0) return -1;
  std::string pj;
  if(!get_obj(text,"params",&pj)){ if(why)*why="params missing"; return -1; }
  if(pj!=params_json(p)){ if(why)*why="params differ from this invocation: "+pj; return -2; }
  if(!get_u64(text,"segments_planned",&c->planned)||!get_u64(text,"seg_count",&c->seg_count)){ if(why)*why="segment counters missing"; return -1; }
  if(!get_arr(text,"seg_starts",&c->st)||!get_arr(text,"seg_ends",&c->en)||
     !get_arr(text,"seg_spent",&c->spent)||!get_arr(text,"seg_rescanned",&c->resc)){ if(why)*why="segment arrays missing"; return -1; }
  if(!get_u64(text,"batches_valid",&c->batches_valid)||!get_u64(text,"hashes_spent",&c->hashes_spent)||
     !get_u64(text,"spent_lower_bound",&c->spent_lb)||!get_u64(text,"rescanned_batches",&c->rescanned)||
     !get_u64(text,"quarantine_events",&c->q_events)||!get_u64(text,"ignored_uncommitted_records",&c->ignored)||
     !get_u64(text,"hits_prefix_bytes",&c->hp_bytes)||!get_u64(text,"hits_prefix_records",&c->hp_records)){ if(why)*why="counters missing"; return -1; }
  if(!get_str(text,"hits_prefix_sha256",&c->hp_sha)){ if(why)*why="hits prefix sha missing"; return -1; }
  if(!get_str(text,"phase",&c->phase)){ if(why)*why="phase missing"; return -1; }
  if(!get_u64(text,"phase_seg_start",&c->phase_start)){ if(why)*why="phase_seg_start missing"; return -1; }
  if(c->phase!="idle" && c->phase!="scanning"){ if(why)*why="phase value invalid: "+c->phase; return -1; }
  if(c->st.size()!=c->seg_count||c->en.size()!=c->seg_count||c->spent.size()!=c->seg_count||c->resc.size()!=c->seg_count){
    if(why)*why="segment array length mismatch"; return -1;
  }
  if(c->planned!=planned_segments(p)){ if(why)*why="planned segment count mismatch"; return -1; }
  // 结构：首端 0、相邻严格相接、每段长度 = start+min(seg_len,NBATCH-start)、末端不过界
  uint64_t prev=0;
  for(uint64_t i=0;i<c->seg_count;i++){
    if(c->st[i]!=prev){ if(why)*why=fmt("segment %llu start %llu != expected %llu",(unsigned long long)i,(unsigned long long)c->st[i],(unsigned long long)prev); return -1; }
    if(c->en[i]!=seg_end_of(p,c->st[i])){ if(why)*why=fmt("segment %llu end %llu inconsistent with seg_len",(unsigned long long)i,(unsigned long long)c->en[i]); return -1; }
    if(c->en[i]<=c->st[i]||c->en[i]>p.NBATCH){ if(why)*why=fmt("segment %llu out of bounds",(unsigned long long)i); return -1; }
    prev=c->en[i];
  }
  if(c->seg_count<c->planned && c->seg_count>0 && c->en[c->seg_count-1]>=p.NBATCH){
    if(why)*why="segment incomplete but last end reached NBATCH"; return -1;
  }
  if(c->seg_count==c->planned && (c->seg_count>0) && c->en[c->seg_count-1]!=p.NBATCH){
    if(why)*why="all segments recorded but last end != NBATCH"; return -1;
  }
  // 计数与段数组一致
  uint64_t bv=0,hs=0,rs=0;
  for(uint64_t i=0;i<c->seg_count;i++){
    bv += c->en[i]-c->st[i]; hs += c->spent[i]; rs += c->resc[i];
  }
  if(bv!=c->batches_valid){ if(why)*why="batches_valid inconsistent with segments"; return -1; }
  if(hs!=c->hashes_spent){ if(why)*why="hashes_spent inconsistent with segments"; return -1; }
  if(rs!=c->rescanned){ if(why)*why="rescanned inconsistent with segments"; return -1; }
  return 0;
}

// ---------------------------------------------------------------- 命中文件
static int hits_append(const std::string &dir, const std::vector<hitrec> &recs){
  if(recs.empty()){
    // 零命中段也必须让 hits.jsonl 存在，否则后续前缀摘要无从计算
    std::string path=dir+"/hits.jsonl";
    if(!path_exists(path)){
      int fd=open(path.c_str(),O_WRONLY|O_CREAT,0644);
      if(fd<0) return -1;
      if(fsync(fd)!=0){ close(fd); return -1; }
      close(fd);
      if(fsync_dir(dir)!=0) return -1;
    }
    return 0;
  }
  std::string s; s.reserve(recs.size()*24);
  for(size_t i=0;i<recs.size();i++)
    s += fmt("{\"idx\":%llu,\"v\":%u}\n",(unsigned long long)recs[i].idx,(unsigned)recs[i].v);
  if(write_all_fsync(dir+"/hits.jsonl",s,true)!=0) return -1;
  if(fsync_dir(dir)!=0) return -1;
  return 0;
}

// 读取已提交前缀内的命中记录；出现重复或乱序即报错（不静默去重）
static int hits_read_prefix(const std::string &dir, uint64_t prefix_bytes,
                            std::vector<hitrec> *out, std::string *why){
  out->clear();
  if(prefix_bytes==0) return 0;
  int fd=open((dir+"/hits.jsonl").c_str(),O_RDONLY);
  if(fd<0){ if(why)*why="open hits.jsonl failed"; return -1; }
  std::string buf; buf.resize((size_t)prefix_bytes);
  size_t got=0;
  while(got<buf.size()){
    ssize_t r=read(fd,&buf[0]+got,buf.size()-got);
    if(r<0){ if(errno==EINTR) continue; close(fd); if(why)*why="read hits failed"; return -1; }
    if(r==0) break;
    got+=(size_t)r;
  }
  close(fd);
  if(got!=buf.size()){ if(why)*why="hits prefix shorter than recorded"; return -1; }
  size_t pos=0; unsigned long long last=0; bool first=true;
  while(pos<buf.size()){
    size_t e=buf.find('\n',pos);
    if(e==std::string::npos){ if(why)*why="hits prefix does not end on a line boundary"; return -1; }
    std::string line=buf.substr(pos,e-pos);
    pos=e+1;
    if(line.empty()) continue;
    uint64_t idx=0,v=0;
    if(!get_u64(line,"idx",&idx)||!get_u64(line,"v",&v)){ if(why)*why="malformed hit line"; return -1; }
    if(!first && idx<=last){ if(why)*why=fmt("hit records not strictly increasing (%llu then %llu)",last,(unsigned long long)idx); return -1; }
    last=idx; first=false;
    hitrec r; r.idx=(unsigned long long)idx; r.v=(unsigned char)v; out->push_back(r);
  }
  return 0;
}

// ---------------------------------------------------------------- main
int main(int argc,char**argv){
  if(argc==2 && strcmp(argv[1],"--selftest")==0) return do_selftest();
  if(argc==2 && strcmp(argv[1],"--binary-sha256-only")==0){
    std::string s=read_self_sha();
    if(s.empty()){ fprintf(stderr,"REFUSED_SELF_HASH_UNREADABLE\n"); return 3; }
    printf("%s\n",s.c_str()); return 0;
  }

  Params P; memset(&P,0,sizeof(P));
  std::string ckpt_dir, expect_sha, start_arg, target_hex, salt_hex;
  uint64_t max_segments=(uint64_t)-1;
  bool seen_k=false,seen_m=false,seen_nb=false,seen_t=false,seen_s=false,seen_n=false,
       seen_seg=false,seen_ck=false,seen_wave=false,seen_cap=false,seen_start=false,seen_max=false,seen_expect=false;

  for(int i=1;i<argc;i++){
    std::string a=argv[i];
    if(a.size()<3||a[0]!='-'||a[1]!='-'||a[2]=='-'){ fprintf(stderr,"unexpected argument: %s\n",argv[i]); return 2; }
    std::string name=a.substr(2);
    if(name.empty()||i+1>=argc){ fprintf(stderr,"missing value for --%s\n",name.c_str()); return 2; }
    const char *v=argv[++i];
    unsigned long long tmp=0;

    if(name=="k"){ if(seen_k){ fprintf(stderr,"duplicate --k\n"); return 2; } seen_k=true;
      if(parse_u64_strict(v,&tmp,1,256)) return 2; P.K=(int)tmp; continue; }
    if(name=="m"){ if(seen_m){ fprintf(stderr,"duplicate --m\n"); return 2; } seen_m=true;
      if(parse_u64_strict(v,&tmp,1,256)) return 2; P.M=(int)tmp; continue; }
    if(name=="nbytes"){ if(seen_nb){ fprintf(stderr,"duplicate --nbytes\n"); return 2; } seen_nb=true;
      if(parse_u64_strict(v,&tmp,1,8)) return 2; P.NB=(int)tmp; continue; }
    if(name=="n-batches"){ if(seen_n){ fprintf(stderr,"duplicate --n-batches\n"); return 2; } seen_n=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return 2; P.NBATCH=tmp; continue; }
    if(name=="seg-len"){ if(seen_seg){ fprintf(stderr,"duplicate --seg-len\n"); return 2; } seen_seg=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return 2; P.SEGLEN=tmp; continue; }
    if(name=="wave"){ if(seen_wave){ fprintf(stderr,"duplicate --wave\n"); return 2; } seen_wave=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return 2; P.WAVE=tmp; continue; }
    if(name=="cap"){ if(seen_cap){ fprintf(stderr,"duplicate --cap\n"); return 2; } seen_cap=true;
      if(parse_u64_strict(v,&tmp,1,1ull<<24)) return 2; P.CAP=(int)tmp; continue; }
    if(name=="start"){ if(seen_start){ fprintf(stderr,"duplicate --start\n"); return 2; } seen_start=true;
      if(parse_u64_strict(v,&tmp,0,~0ull)) return 2; start_arg=v; continue; }
    if(name=="max-segments"){ if(seen_max){ fprintf(stderr,"duplicate --max-segments\n"); return 2; } seen_max=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return 2; max_segments=tmp; continue; }
    if(name=="target"){ if(seen_t){ fprintf(stderr,"duplicate --target\n"); return 2; } seen_t=true;
      target_hex=v; continue; }
    if(name=="salt"){ if(seen_s){ fprintf(stderr,"duplicate --salt\n"); return 2; } seen_s=true;
      salt_hex=v; continue; }
    if(name=="ckpt"){ if(seen_ck){ fprintf(stderr,"duplicate --ckpt\n"); return 2; } seen_ck=true;
      ckpt_dir=v; continue; }
    if(name=="expect-binary-sha256"){ if(seen_expect){ fprintf(stderr,"duplicate --expect-binary-sha256\n"); return 2; } seen_expect=true;
      expect_sha=v; continue; }
    fprintf(stderr,"unknown option --%s\n",name.c_str()); return 2;
  }
  if(P.WAVE==0) P.WAVE=4294967296ull;
  if(P.CAP==0) P.CAP=4096;

  if(!seen_k||!seen_m||!seen_nb||!seen_n||!seen_seg||!seen_ck||!seen_t||!seen_s){
    fprintf(stderr,"usage: %s --k K --m M --nbytes NB --target hex --salt hex22 --n-batches N --seg-len L --ckpt DIR\n"
                   "          [--wave W] [--cap C] [--start S] [--max-segments K] [--expect-binary-sha256 HEX64]\n"
                   "       %s --selftest | --binary-sha256-only\n",argv[0],argv[0]);
    return 2;
  }
  P.target_hex=target_hex; P.salt_hex=salt_hex;
  if(P.NB*8!=P.K){ fprintf(stderr,"nbytes*8 (%d) != k (%d)\n",P.NB*8,P.K); return 2; }
  if(P.NB*8!=P.K){ fprintf(stderr,"nbytes*8 (%d) != k (%d)\n",P.NB*8,P.K); return 2; }
  if(parse_hex_strict(P.target_hex.c_str(),P.tgt,P.NB)!=P.NB) return 2;
  if(parse_hex_strict(P.salt_hex.c_str(),P.salt,22)!=22) return 2;
  if(P.WAVE==0||P.SEGLEN==0){ fprintf(stderr,"wave/seg-len must be >= 1\n"); return 2; }
  if(P.SEGLEN % P.WAVE != 0){
    fprintf(stderr,"seg-len (%llu) must be a multiple of wave (%llu); tail segment may be shorter\n",
            (unsigned long long)P.SEGLEN,(unsigned long long)P.WAVE);
    return 2;
  }
  if(P.NBATCH==0){ fprintf(stderr,"n-batches must be >= 1\n"); return 2; }
  if(P.NBATCH > (~0ull)/(unsigned long long)P.M){
    fprintf(stderr,"NBATCH*M overflows unsigned long long: NBATCH=%llu M=%d\n",
            (unsigned long long)P.NBATCH,P.M);
    return 2;
  }

  // K-008/绑定：自算二进制哈希（/proc/self/exe），读失败即拒绝；与预期值比较才算绑定
  P.bin_sha=read_self_sha();
  if(P.bin_sha.empty()){ fprintf(stderr,"REFUSED_SELF_HASH_UNREADABLE\n"); return 3; }
  if(seen_expect){
    std::string e=expect_sha;
    for(size_t i=0;i<e.size();i++) e[i]=(char)tolower((unsigned char)e[i]);
    if(e!=P.bin_sha){ fprintf(stderr,"REFUSED_BINARY_MISMATCH expected=%s actual=%s\n",e.c_str(),P.bin_sha.c_str()); return 4; }
  }

  if(mkdir_p(ckpt_dir)!=0){ fprintf(stderr,"cannot create ckpt dir %s: %s\n",ckpt_dir.c_str(),strerror(errno)); return 3; }
  // 单写者互斥
  int lockfd=open((ckpt_dir+"/.lock").c_str(),O_WRONLY|O_CREAT,0600);
  if(lockfd<0){ fprintf(stderr,"cannot open lock file: %s\n",strerror(errno)); return 3; }
  if(flock(lockfd,LOCK_EX|LOCK_NB)!=0){ fprintf(stderr,"REFUSED_CONCURRENT another writer holds %s/.lock\n",ckpt_dir.c_str()); return 4; }

  Ckpt C; memset(&C,0,sizeof(C));
  C.hp_bytes=0; C.hp_records=0; C.hp_sha=sha256_bytes("",0);
  C.planned=planned_segments(P);
  C.phase="idle"; C.phase_start=0;
  uint64_t ignored_uncommitted=0;

  bool has_ckpt=path_exists(ckpt_dir+"/ckpt.json");
  if(!has_ckpt){
    long long hs=file_size(ckpt_dir+"/hits.jsonl");
    if(hs>0){ fprintf(stderr,"REFUSED_ORPHAN_HITS hits.jsonl exists without ckpt.json\n"); return 4; }
    if(seen_start && start_arg!="0"){
      fprintf(stderr,"REFUSED_START_WITHOUT_CKPT --start %s requires an existing checkpoint\n",start_arg.c_str());
      return 4;
    }
    std::string why;
    if(ckpt_store(ckpt_dir,P,C,&why)!=0){ fprintf(stderr,"cannot write initial ckpt: %s\n",why.c_str()); return 3; }
  }else{
    std::string why;
    int lr=ckpt_load(ckpt_dir,P,&C,&why);
    if(lr==-2){ fprintf(stderr,"REFUSED_PARAM_MISMATCH %s\n",why.c_str()); return 4; }
    if(lr!=0){ fprintf(stderr,"REFUSED_CKPT_CORRUPT %s\n",why.c_str()); return 4; }
    if(seen_start){
      unsigned long long s_ull=0;
      if(parse_u64_strict(start_arg.c_str(),&s_ull,0,~0ull)) return 2;
      uint64_t s=(uint64_t)s_ull;
      if(s!=0 && (!C.seg_count || s!=C.en[C.seg_count-1])){
        fprintf(stderr,"REFUSED_START_MISMATCH --start %llu does not equal checkpoint end\n",(unsigned long long)s);
        return 4;
      }
    }
  }

  // 命中前缀校验 + 尾部隔离
  {
    long long sz=file_size(ckpt_dir+"/hits.jsonl");
    if(sz<0) sz=0;
    if((uint64_t)sz < C.hp_bytes){
      fprintf(stderr,"REFUSED_PREFIX_SHORT file=%lld recorded=%llu\n",sz,(unsigned long long)C.hp_bytes);
      return 4;
    }
    if(C.hp_bytes>0){
      std::string h;
      if(sha256_file_prefix(ckpt_dir+"/hits.jsonl",C.hp_bytes,&h,NULL)!=0){
        fprintf(stderr,"REFUSED_PREFIX_UNREADABLE\n"); return 3;
      }
      if(h!=C.hp_sha){
        fprintf(stderr,"REFUSED_PREFIX_MISMATCH recorded=%s actual=%s\n",C.hp_sha.c_str(),h.c_str());
        return 4;
      }
    }
    if((uint64_t)sz > C.hp_bytes){
      std::string why;
      if(quarantine_tail(ckpt_dir,C.hp_bytes,(uint64_t)sz,&ignored_uncommitted,&why)!=0){
        fprintf(stderr,"REFUSED_QUARANTINE_FAILED %s\n",why.c_str()); return 3;
      }
      fprintf(stderr,"[recovery] quarantined %llu tail bytes, %llu complete records ignored\n",
              (unsigned long long)((uint64_t)sz-C.hp_bytes),(unsigned long long)ignored_uncommitted);
    }
  }
  // 恢复日志统计（每次启动重算，替代持久化计数）
  {
    uint64_t ev=0,ig=0;
    scan_recovery_log(ckpt_dir+"/recovery.log",&ev,&ig,NULL,std::string());
    C.q_events=ev; C.ignored=ig;
  }

  uint64_t run_start = (C.seg_count>0)? C.en[C.seg_count-1] : 0;
  const bool interrupted_at_load = (C.phase=="scanning");
  if(interrupted_at_load){
    fprintf(stderr,"[recovery] previous run died inside segment starting at %llu\n",
            (unsigned long long)C.phase_start);
  }
  bool lower_bound = interrupted_at_load || (ignored_uncommitted>0);
  if(lower_bound) C.spent_lb=1;

  // 设备与 host 缓冲
  const int CAP=P.CAP, block=256;
  CUDA_CHECK(cudaSetDevice(0));
  uint8_t *d_salt,*d_tgt; unsigned long long *d_buf,*d_hits,*d_hash; unsigned char *d_var;
  CUDA_CHECK(cudaMalloc(&d_salt,22));
  CUDA_CHECK(cudaMalloc(&d_tgt,8));
  CUDA_CHECK(cudaMalloc(&d_buf,(size_t)CAP*sizeof(unsigned long long)));
  CUDA_CHECK(cudaMalloc(&d_var,(size_t)CAP));
  CUDA_CHECK(cudaMalloc(&d_hits,8));
  CUDA_CHECK(cudaMalloc(&d_hash,8));
  CUDA_CHECK(cudaMemcpy(d_salt,P.salt,22,cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemcpy(d_tgt,P.tgt,8,cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemset(d_hits,0,8));
  CUDA_CHECK(cudaMemset(d_hash,0,8));

  unsigned long long *hits=(unsigned long long*)malloc((size_t)CAP*sizeof(unsigned long long));
  unsigned char *vars=(unsigned char*)malloc((size_t)CAP);
  if(!hits||!vars){
    fprintf(stderr,"host allocation failed (CAP=%d)\n",CAP);
    cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var); cudaFree(d_hits); cudaFree(d_hash);
    return 1;
  }

  cudaEvent_t t0,t1; CUDA_CHECK(cudaEventCreate(&t0)); CUDA_CHECK(cudaEventCreate(&t1));
  struct timespec w0,w1; clock_gettime(CLOCK_MONOTONIC,&w0);
  double elapsed=0.0; long long waves=0;
  unsigned long long executed_total=0, prev_hits=0, prev_hashes=0;
  uint64_t seg_start=run_start, segs_this_run=0;
  bool first_seg_of_resume=true;

  while(seg_start<P.NBATCH){
    if(segs_this_run>=max_segments) break;
    uint64_t seg_end=seg_end_of(P,seg_start);
    C.phase="scanning"; C.phase_start=seg_start;
    { std::string w2;
      if(ckpt_store(ckpt_dir,P,C,&w2)!=0){ fprintf(stderr,"ckpt(scanning) store failed: %s\n",w2.c_str()); return 3; } }
    uint64_t batch0=seg_start;
    while(batch0<seg_end){
      uint64_t W=seg_end-batch0; if(W>P.WAVE) W=P.WAVE;
      uint64_t grid64=W/block + ((W%block)?1ull:0ull);
      int grid=(int)(grid64>262144?262144:grid64);
      CUDA_CHECK(cudaEventRecord(t0));
      scan_wave_v2<<<grid,block>>>(batch0,W,P.M,P.NB,d_tgt,d_salt,d_buf,d_var,d_hits,d_hash,CAP);
      CUDA_CHECK(cudaGetLastError());
      CUDA_CHECK(cudaEventRecord(t1));
      CUDA_CHECK(cudaEventSynchronize(t1));
      float ms=0.f; CUDA_CHECK(cudaEventElapsedTime(&ms,t0,t1));
      elapsed += (double)ms/1000.0;
      waves++;
      batch0+=W;
    }
    unsigned long long H=0,Hh=0;
    CUDA_CHECK(cudaMemcpy(&H,d_hits,8,cudaMemcpyDeviceToHost));
    CUDA_CHECK(cudaMemcpy(&Hh,d_hash,8,cudaMemcpyDeviceToHost));
    if(H>(unsigned long long)CAP || C.hp_records+(uint64_t)H>(uint64_t)CAP){
      fprintf(stderr,"REFUSED_HITS_CAP device_hits_total=%llu committed=%llu cap=%d (segment [%llu,%llu))\n",
              H,(unsigned long long)C.hp_records,CAP,
              (unsigned long long)seg_start,(unsigned long long)seg_end);
      C.phase="idle";
      { std::string w3; ckpt_store(ckpt_dir,P,C,&w3); }
      cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var); cudaFree(d_hits); cudaFree(d_hash);
      free(hits); free(vars); close(lockfd);
      return 5;
    }
    unsigned long long delta=H-prev_hits;
    std::vector<hitrec> seg;
    seg.reserve((size_t)delta);
    if(delta){
      CUDA_CHECK(cudaMemcpy(hits+prev_hits,d_buf+prev_hits,(size_t)delta*sizeof(unsigned long long),cudaMemcpyDeviceToHost));
      CUDA_CHECK(cudaMemcpy(vars+prev_hits,d_var+prev_hits,(size_t)delta,cudaMemcpyDeviceToHost));
    }
    for(unsigned long long i=prev_hits;i<H;i++){ hitrec r; r.idx=hits[i]; r.v=vars[i]; seg.push_back(r); }
    std::sort(seg.begin(),seg.end(),[](const hitrec&a,const hitrec&b){ return a.idx<b.idx; });

    uint64_t executed_delta=(uint64_t)(Hh-prev_hashes);
    uint64_t old_bytes=C.hp_bytes, old_records=C.hp_records;
    if(hits_append(ckpt_dir,seg)!=0){ fprintf(stderr,"append hits failed: %s\n",strerror(errno)); return 3; }
    // K-009：新文件的旧长度前缀必须仍匹配旧摘要（只追加，不重写）
    if(old_bytes>0){
      std::string h;
      if(sha256_file_prefix(ckpt_dir+"/hits.jsonl",old_bytes,&h,NULL)!=0){ fprintf(stderr,"prefix recheck unreadable\n"); return 3; }
      if(h!=C.hp_sha){ fprintf(stderr,"REFUSED_PREFIX_REWIND old prefix changed\n"); return 4; }
    }
    {
      std::string h; uint64_t sz=0;
      if(sha256_file_prefix(ckpt_dir+"/hits.jsonl",(uint64_t)-1,&h,&sz)!=0){ fprintf(stderr,"hits hash failed\n"); return 3; }
      C.hp_sha=h; C.hp_bytes=sz; C.hp_records=old_records+delta;
    }
    C.st.push_back(seg_start); C.en.push_back(seg_end);
    C.spent.push_back(executed_delta);
    uint64_t resc=0;
    if(first_seg_of_resume && lower_bound && run_start>0){
      resc=seg_end-seg_start;
    }
    first_seg_of_resume=false;
    C.resc.push_back(resc);
    C.seg_count++;
    C.batches_valid += seg_end-seg_start;
    C.hashes_spent += executed_delta;
    C.rescanned += resc;
    C.phase="idle";
    if(ckpt_store(ckpt_dir,P,C,NULL)!=0){ fprintf(stderr,"ckpt store failed\n"); return 3; }
    fprintf(stderr,"[seg] %llu/%llu [%llu,%llu) hits+=%llu executed=%llu committed_records=%llu\n",
            (unsigned long long)C.seg_count,(unsigned long long)C.planned,
            (unsigned long long)seg_start,(unsigned long long)seg_end,
            (unsigned long long)delta,(unsigned long long)executed_delta,
            (unsigned long long)C.hp_records);
    prev_hits=H; prev_hashes=Hh;
    executed_total += executed_delta;
    segs_this_run++;
    seg_start=seg_end;
  }

  clock_gettime(CLOCK_MONOTONIC,&w1);
  double scan_wall=(double)(w1.tv_sec-w0.tv_sec)+(double)(w1.tv_nsec-w0.tv_nsec)/1e9;

  std::vector<hitrec> all;
  std::string why;
  if(hits_read_prefix(ckpt_dir,C.hp_bytes,&all,&why)!=0){
    fprintf(stderr,"REFUSED_HITS_DUPLICATE %s\n",why.c_str());
    cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var); cudaFree(d_hits); cudaFree(d_hash);
    free(hits); free(vars); close(lockfd);
    return 4;
  }
  if(all.size()!=C.hp_records){
    fprintf(stderr,"REFUSED_HITS_RECORD_COUNT recorded=%llu found=%zu\n",
            (unsigned long long)C.hp_records,all.size());
    return 4;
  }

  const unsigned long long nominal=C.batches_valid*(unsigned long long)P.M;
  long double pv=powl(2.0L,-(long double)P.K);
  long double qm=1.0L-powl(1.0L-pv,(long double)P.M);
  long double lam_model=(long double)C.batches_valid*qm;
  long double lam_variant=(long double)C.batches_valid*(long double)P.M*pv;
  const unsigned long long executed_this_run=executed_total;
  const bool complete = (seg_start>=P.NBATCH);

  printf("{\"schema\":\"pqb-s5-run/v3\",\"tool\":\"s5_budget_v3\",\"binary_sha256\":\"%s\",\n",P.bin_sha.c_str());
  printf("\"k\":%d,\"m\":%d,\"nbytes\":%d,\"start\":%llu,\"n\":%llu,\n",
         P.K,P.M,P.NB,(unsigned long long)run_start,(unsigned long long)(seg_start-run_start));
  printf("\"range_total_batches\":%llu,\"range_scanned_batches\":%llu,\"covered_end\":%llu,\"range_complete\":%d,\n",
         (unsigned long long)P.NBATCH,(unsigned long long)C.batches_valid,
         (unsigned long long)seg_start,complete?1:0);
  printf("\"hits_total\":%llu,\"hits_saved\":%llu,\"hits_dropped\":%llu,\"hits_committed\":%llu,\n",
         (unsigned long long)C.hp_records,(unsigned long long)C.hp_records,0ull,(unsigned long long)C.hp_records);
  printf("\"hashes_nominal\":%llu,\"hashes_actual\":%llu,\"hashes_saved\":%lld,\n",
         nominal,executed_this_run,(long long)nominal-(long long)executed_this_run);
  printf("\"hashes_actual_spent\":%llu,\"hashes_actual_spent_is_lower_bound\":%llu,\"rescanned_batches\":%llu,\n",
         (unsigned long long)C.hashes_spent,(unsigned long long)(lower_bound?1:0),(unsigned long long)C.rescanned);
  printf("\"ignored_uncommitted_records\":%llu,\"quarantine_events\":%llu,\"dup_removed\":0,\n",
         (unsigned long long)C.ignored,(unsigned long long)C.q_events);
  printf("\"q_m\":%.12Le,\"lambda_model\":%.6Lf,\"lambda_variant_level\":%.6Lf,\n",qm,lam_model,lam_variant);
  printf("\"cap\":%d,\"waves\":%lld,\"segments_planned\":%llu,\"segments_done\":%llu,\n",
         CAP,waves,(unsigned long long)C.planned,(unsigned long long)C.seg_count);
  printf("\"kernel_elapsed_s\":%.6f,\"scan_wall_elapsed_s\":%.6f,\"ghs_kernel_actual\":%.6f,\n",
         elapsed,scan_wall,(elapsed>0? (double)executed_this_run/elapsed/1e9 : 0.0));
  printf("\"target_hex\":\"%s\",\"salt_hex\":\"%s\",\n",P.target_hex.c_str(),P.salt_hex.c_str());
  printf("\"indices\":[");
  for(size_t i=0;i<all.size();i++) printf("%s%llu",i?",":"",all[i].idx);
  printf("],\n\"first_hit_variant\":[");
  for(size_t i=0;i<all.size();i++) printf("%s%d",i?",":"",(int)all[i].v);
  printf("]}\n"); fflush(stdout);

  cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var);
  cudaFree(d_hits); cudaFree(d_hash); cudaEventDestroy(t0); cudaEventDestroy(t1);
  free(hits); free(vars); close(lockfd);
  return complete? 0 : 6;
}