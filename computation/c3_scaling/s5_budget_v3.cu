// s5_budget_v3.cu — PQB C3 S5 固定预算扫描（v3.1：分段可恢复；v2 保留为对照，不替换）
//
// v3.1 修订（20261210，按审核意见 R-1…R-9；设备函数一行未动）
//   R-1 CAP 去重：判据改为"本进程启动时的已提交量 + 设备累计命中"，不再把本进程前面已提交的
//       命中再加一遍；设备缓冲溢出（H>CAP）单独判定，两条拒绝原因分开报告。
//   R-2 删除 Params/Ckpt 上的 memset，改为值初始化（Params P{} / Ckpt C{}），避免破坏
//       std::string / std::vector 的内部状态。
//   R-3 下界标志持久化：输出使用检查点里的 spent_lower_bound，不再只看本次启动的局部变量；
//       首段中断（run_start==0）同样计入重扫批次，不再被 run_start>0 的条件漏掉。
//   R-4 hashes_saved 改为同一区间计算（本次启动的名义量 − 本次启动的实际量），并新增
//       hashes_nominal_this_run；hashes_nominal 仍表示已提交区间的名义量。
//   R-5 绑定强制：正式路径必须同时给 --expect-binary-sha256 与 --prereg-sha256，二者都写入
//       检查点参数指纹；离线夹具必须显式加 --synthetic-unbound，输出与检查点标注 binding_mode。
//   R-6 恢复日志严格化：逐行严格解析，残缺行不计数；隔离目录与日志的父目录在截断前完成 fsync；
//       幂等判定用解析出的三元组（prefix,tail,sha）精确匹配，不用"包含摘要子串"。
//   R-7 planned_segments 改为除法加余数，避免 (N+L-1) 溢出；检查点整数解析加严格语法与溢出检查。
//   R-8 CAP 拒收的措辞与副作用：段首的 phase=scanning 是必要的崩溃检测标记，拒收时复位 idle 并
//       检查写盘返回值；准确表述为"不提交该段命中、不推进已完成区间"，不称"零改动"。
//   R-9 检查点 schema 升为 pqb-s5-ckpt/v2（参数集新增 prereg_sha256 与 binding_mode，格式即变）。
//   R-10 结构校验改为严格 JSON 解析：重复键、错误嵌套、尾逗号（如 [1,]）、前导零、小数/指数、
//        未支持转义与多余尾字符一律拒绝；检查点/命中行/恢复日志共用同一解析器。
//   R-11 恢复日志读取失败只有 ENOENT 视为空；其他 open/read 失败停止恢复（rc=3），不截断命中文件。
//   R-12 recovery.log 的残缺片段先落盘保留（quarantine/tornlog_*.bin + recovery_repairs.log），再修日志。
//   R-13 正式路径新增 --prereg-file：程序自读预注册文件、自算摘要并与 --prereg-sha256 比对，
//        不一致即 REFUSED_PREREG_MISMATCH，不再"记录调用方传入的摘要"就算绑定。
//   R-25（C-01…C-05，20261215）：按 v47 清单修复实现层缺陷，扫描逻辑与参数一行未改。
//        C-02 阶段护栏：g_stage 标记 0 启动／1 Phase 1 只读／2 Phase 2 恢复写入／3 扫描；
//             stage==1 时任何创建、改名、删除都视为内部错误并以 9 退出，不再只靠注释约束。
//        C-03 对象种类探测：新增 probe_kind()（lstat 并保留 errno），区分 不存在／普通／目录／
//             其他／访问错误。旧 path_exists() 把 EACCES/ESTALE/EIO 折叠为"不存在"，在 NFS 上
//             会静默跳过归档。归档前判类型、归档后回读校验类型与大小。
//        C-04 终止信号：安装 SIGXFSZ/SIGTERM/SIGINT/SIGHUP 处理，只向预开 fd 写一条固定记录
//             后 _exit(128+sig)。强度边界：ulimit -f 生效时 termination.log 的 write 自身可能
//             失败，故保证只是"能写进 stderr 就一定留下信号号与阶段"，不是持久化保证。
//             上次残留的 ckpt.json.tmp 改名 *.stale_<stamp> 保留并记账，不静默覆盖。
//        C-05 错误分类：参数错误统一 REFUSED_BAD_ARGS；建目录／取锁／初检点／运行中写失败各有
//             结构化标签；return_tag_check.py 静态校验"每个非零返回点都有标签"。
//   R-24 启动顺序改为三阶段（按 Q3 裁定）：Phase 0 取锁（明确声明会创建目录/ .lock，是唯一的前置
//        写入）；Phase 1 只读校验（检查点结构、参数、设备绑定、命中前缀、两份事件日志完整性）——
//        所有拒绝都发生在这里；Phase 2 才做恢复性写入（归档陈旧 progress → 新目录写初始检查点 →
//        隔离未提交尾部并修日志），写完再只读复核一次。因此"存在未提交尾部 + 修复日志损坏"这种
//        组合会被整体拒绝且目录不变；初始检查点不再早于日志校验落盘。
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
//   K-013 未提交进度事件（R-22/R-23/R-24）：段内进度写 progress.json（独立于检查点），段提交前删除；
//         陈旧 progress.json 只在"全部只读校验通过"之后归档到 quarantine/，拒绝路径不得改动目录；
//         归档 rename 与两次目录 fsync 失败一律拒绝继续。
//
// 与 v2 的输出兼容：保留 k,m,nbytes,n,hits_total,hits_saved,hits_dropped,hashes_nominal,
//   hashes_actual,hashes_saved,q_m,lambda_model,lambda_variant_level,cap,waves,
//   kernel_elapsed_s,scan_wall_elapsed_s,ghs_kernel_actual,target_hex,salt_hex,indices,first_hit_variant。
//   其中 hashes_actual 在"单进程跑满整区间"时与 v2 同义（本次实际执行的 SHA-256 次数）；
//   分段或恢复运行后它与 hashes_actual_spent 不同，字段含义见输出说明。
//
//   R-21 设备绑定：--print-device 只查询并打印一行身份 JSON（不读预注册、不碰检查点、不启 kernel）；
//         正式路径必须给 --expect-device-arch/--expect-device-uuid，扫描前自查设备并比对，
//         预期身份与三项可见性变量写入检查点参数指纹（schema 升 pqb-s5-ckpt/v3），
//         换卡或换可见性配置续跑即 REFUSED_DEVICE_BINDING_MISMATCH。
//         uuid 只有一种规范形式：32 位小写 hex；HSA 的 "GPU-" 8-4-4-4-12 形式按已声明格式解析，
//         空/全零/截断/未知前缀一律判不可用。
//
// 退出码：0 完成；2 用法/参数；3 IO 或校验无法进行；4 状态类拒绝（含并发、参数不符、前缀不符、
//         绑定缺失或二进制/预注册身份不符）；5 命中数超过 CAP（不提交该段命中、不推进已完成区间，
//         phase 复位为 idle）；6 未跑满（被 --max-segments 截断，状态已提交）
//
// usage: s5_budget_v3 --k 40 --m 12 --nbytes 5 --target <hex> --salt <hex22>
//                      --n-batches <N> --seg-len <L> --ckpt <dir>
//                      --expect-binary-sha256 <hex64> --prereg-sha256 <hex64>
//                      [--wave W] [--cap C] [--start S] [--max-segments K]
//        s5_budget_v3 ... --synthetic-unbound      # 仅限离线夹具/自测，标注不可用于正式证据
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
#include <signal.h>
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
// R-14：两遍 vsnprintf。第一遍只问长度，第二遍写入恰好大小的缓冲。
// 旧实现在 512 字节处静默截断——修复事件里含完整路径，长路径会把 JSON 截半。
static std::string fmt(const char *f, ...){
  va_list ap; va_start(ap,f);
  va_list ap2; va_copy(ap2,ap);
  int n=vsnprintf(NULL,0,f,ap);
  va_end(ap);
  if(n<0){ va_end(ap2); return std::string(); }
  std::vector<char> buf((size_t)n+1);
  vsnprintf(&buf[0],buf.size(),f,ap2);
  va_end(ap2);
  return std::string(&buf[0],(size_t)n);
}

// R-14：JSON 字符串内容转义。路径里出现引号/反斜杠/控制字符时，直接拼进 JSON 会产生非法文档。
static std::string j_quote(const std::string &in){
  std::string o; o.reserve(in.size()+8);
  o.push_back('"');
  for(size_t i=0;i<in.size();i++){
    unsigned char c=(unsigned char)in[i];
    if(c=='"'||c=='\\'){ o.push_back('\\'); o.push_back((char)c); }
    else if(c=='\n'){ o+="\\n"; }
    else if(c=='\t'){ o+="\\t"; }
    else if(c=='\r'){ o+="\\r"; }
    else if(c<0x20){ char tmp[8]; snprintf(tmp,sizeof(tmp),"\\u%04x",(unsigned)c); o+=tmp; }
    else o.push_back((char)c);
  }
  o.push_back('"');
  return o;
}

// C-03（收口）：path_exists() 已删除。它等价于 stat()==0，把 ENOENT 与 EACCES/ESTALE/EIO
// 折叠成同一个 false；只要它还留在文件里，就是一处随时会被再次误用的语义陷阱。
// 删除而非修改，是为了让编译器枚举全部历史使用点——"全局不存在折叠点"因此由编译结果
// 保证，而不是靠人工搜索。需要存在性判断时用下面的 path_state()，需要大小时用 stat_regular_size()。

// ---- C-03：对象种类探测（保留 errno） ----
// 旧 path_exists() 是 stat()==0，把 ENOENT / EACCES / ESTALE / EIO 一并折叠为 false；
// 在 NFS 上"不可访问"会被当成"不存在"，导致静默跳过归档或校验。需要区分时一律用本函数。
enum ProbeKind { PK_ERR=0, PK_NONE=1, PK_REG=2, PK_DIR=3, PK_OTHER=4 };
static ProbeKind probe_kind(const std::string &p, int *err_out){
  struct stat st;
  if(lstat(p.c_str(),&st)==0){
    if(S_ISREG(st.st_mode)) return PK_REG;
    if(S_ISDIR(st.st_mode)) return PK_DIR;
    return PK_OTHER;
  }
  int e=errno; if(err_out)*err_out=e;
  return (e==ENOENT)? PK_NONE : PK_ERR;
}
static const char* probe_kind_name(ProbeKind k){
  switch(k){
    case PK_REG: return "reg"; case PK_DIR: return "dir"; case PK_OTHER: return "other";
    case PK_NONE: return "none"; default: return "error";
  }
}
// 三态存在性：PS_ERR 表示"无法判定"，与 PS_NONE（确认不存在）严格区分。
// 调用方必须对 PS_ERR 做出决定，不能把它当 false 用。
enum PathState { PS_ERR=0, PS_NONE=1, PS_PRESENT=2 };
static PathState path_state(const std::string &p, int *err_out){
  int e=0; ProbeKind k=probe_kind(p,&e);
  if(k==PK_ERR){ if(err_out)*err_out=e; return PS_ERR; }
  return (k==PK_NONE)? PS_NONE : PS_PRESENT;
}

// ---- C-02：阶段标记与写入护栏 ----
// stage 0=启动 1=Phase 1 只读校验 2=Phase 2 恢复写入 3=扫描
static volatile sig_atomic_t g_stage = 0;
static const char* stage_name(int st){
  switch(st){
    case 1: return "phase1_readonly"; case 2: return "phase2_recovery_write";
    case 3: return "scan"; default: return "startup";
  }
}
static void guard_write(const char *what){
  if(g_stage==1){
    fprintf(stderr,"INTERNAL_ERROR_WRITE_IN_READONLY_PHASE what=%s\n",what);
    _exit(9);
  }
}

// ---- C-05：参数错误统一出口（数十个出口，逐条写标签必漏） ----
static int bad_args(void){ fprintf(stderr,"REFUSED_BAD_ARGS\n"); return 2; }

// ---- C-04：终止信号证据保全 ----
// 只做 async-signal-safe 动作（write/_exit），不 malloc、不 fsync、不碰目标文件。
static int g_term_fd = -1;
static void term_u32(char *b, size_t *n, unsigned long v){
  char t[24]; int k=0;
  if(v==0){ b[(*n)++]='0'; return; }
  while(v){ t[k++]=(char)('0'+v%10); v/=10; }
  while(k) b[(*n)++]=t[--k];
}
static void term_record(int sig){
  char b[192]; size_t n=0;
  const char *p="{\"ev\":\"terminated\",\"sig\":"; while(*p) b[n++]=*p++;
  term_u32(b,&n,(unsigned long)sig);
  p=",\"phase\":\""; while(*p) b[n++]=*p++;
  const char *ph=stage_name((int)g_stage); while(*ph) b[n++]=*ph++;
  p="\"}\n"; while(*p) b[n++]=*p++;
  ssize_t r1=write(2,b,n); (void)r1;
  if(g_term_fd>=0){ ssize_t r2=write(g_term_fd,b,n); (void)r2; }
  _exit(128+sig);
}
static void install_term_handlers(void){
  struct sigaction sa; memset(&sa,0,sizeof(sa));
  sa.sa_handler=term_record; sigemptyset(&sa.sa_mask); sa.sa_flags=0;
  sigaction(SIGXFSZ,&sa,NULL); sigaction(SIGTERM,&sa,NULL);
  sigaction(SIGINT,&sa,NULL);  sigaction(SIGHUP,&sa,NULL);
}

static long long file_size(const std::string &p){
  struct stat st; if(stat(p.c_str(),&st)!=0) return -1; return (long long)st.st_size;
}
// C-03：把"拿不到大小"拆成三种情形，避免 file_size()<0 被折叠成 0 字节。
// 返回 0 成功（文件不存在时 sz=0）；-1 访问错误（errno 有效）；-2 类型异常（非普通文件）。
static int stat_regular_size(const std::string &p, long long *sz, int *err_out){
  int e=0; ProbeKind k=probe_kind(p,&e);
  if(k==PK_ERR){ if(err_out)*err_out=e; return -1; }
  if(k==PK_NONE){ *sz=0; return 0; }
  if(k!=PK_REG){ if(err_out)*err_out=0; return -2; }
  long long s=file_size(p);
  if(s<0){ if(err_out)*err_out=errno; return -1; }
  *sz=s; return 0;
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
  guard_write("mkdir_p");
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
  guard_write("write_all_fsync");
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
  if(fd<0) return -1;                     // errno 保留给调用方区分 ENOENT 与其他失败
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

// ---------------------------------------------------------------- 设备身份（uuid 规范化与查询）
// 两个来源的表示不同，必须各自按已声明格式解析，再归一到同一种规范形式（32 位小写十六进制）：
//   1) HIP 运行时 hipDeviceGetUuid：16 个原始字节 → 直接 hex，无前缀、无分隔符。
//   2) HSA（rocminfo）"Uuid:" 行：固定字面量 "GPU-"，其后为 8-4-4-4-12 分组的 32 位 hex。
// 归一化只做"按上述格式解析 + 去分隔符 + 转小写"，不做前缀匹配式放宽，也不补零或截断：
// 空串、全零、长度不符、含非 hex 字符、前缀不是 "GPU-" 一律返回 false，由调用方按"不可用"拒绝。
// ==== DEVICE_IDENTITY_BEGIN ====
static bool di_all_zero(const std::string &h){
  for(size_t i=0;i<h.size();i++) if(h[i]!='0') return false;
  return true;
}

static bool di_uuid_from_bytes(const unsigned char *b, size_t n, std::string *out){
  static const char *H="0123456789abcdef";
  if(n!=16) return false;
  out->clear(); out->reserve(32);
  for(size_t i=0;i<16;i++){ out->push_back(H[(b[i]>>4)&0xf]); out->push_back(H[b[i]&0xf]); }
  if(di_all_zero(*out)){ out->clear(); return false; }
  return true;
}

static bool di_uuid_from_hsa(const std::string &raw, std::string *out){
  std::string s=raw;
  while(!s.empty() && (s.back()=='\n'||s.back()=='\r'||s.back()==' '||s.back()=='\t')) s.pop_back();
  size_t b=0; while(b<s.size() && (s[b]==' '||s[b]=='\t')) b++;
  s=s.substr(b);
  if(s.size()!=40) return false;                 // "GPU-" + 32 hex + 4 '-'
  if(s.compare(0,4,"GPU-")!=0) return false;
  std::string hex; hex.reserve(32);
  for(size_t i=4;i<s.size();i++){
    if(i==12||i==17||i==22||i==27){ if(s[i]!='-') return false; continue; }
    char c=s[i]; char lc=c;
    if(c>='A'&&c<='F') lc=(char)(c-'A'+'a');
    if(!((lc>='0'&&lc<='9')||(lc>='a'&&lc<='f'))) return false;
    hex.push_back(lc);
  }
  if(hex.size()!=32) return false;
  if(di_all_zero(hex)) return false;
  *out=hex; return true;
}
// 规范形式校验：32 位小写 hex 且非全零
static bool di_is_canon32(const std::string &h){
  if(h.size()!=32) return false;
  for(size_t i=0;i<h.size();i++){
    char c=h[i];
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return false;
  }
  return !di_all_zero(h);
}
// ==== DEVICE_IDENTITY_END ====

struct DevIdentity { bool ok; std::string arch, uuid, note; };

// 只查询、不扫描、不落盘。CUDA 兼容路径没有可用的 uuid 接口，故直接标记不可用（正式路径会拒绝）。
static DevIdentity query_device_identity(int idx){
  DevIdentity d; d.ok=false; d.uuid.clear(); d.note.clear();
#if defined(__HIP_PLATFORM_AMD__) || defined(__HIPCC__) || defined(__HIP__)
  hipDeviceProp_t pr; memset(&pr,0,sizeof(pr));
  if(hipGetDeviceProperties(&pr,idx)!=hipSuccess){ d.note="hipGetDeviceProperties failed"; return d; }
  d.arch=std::string(pr.gcnArchName);
  hipUUID u; memset(&u,0,sizeof(u));
  if(hipDeviceGetUuid(&u,idx)!=hipSuccess){ d.note="hipDeviceGetUuid failed"; }
  else{
    std::string c;
    if(di_uuid_from_bytes((const unsigned char*)u.bytes,16,&c)) d.uuid=c;
    else d.note="hip uuid empty or all-zero";
  }
#else
  (void)idx;
  d.note="device identity query requires the HIP runtime";
  return d;
#endif
  d.ok=!d.arch.empty();
  return d;
}

static std::string di_env(const char *name){
  const char *v=getenv(name);
  return v? std::string(v) : std::string("-");
}

struct Params {
  int K,M,NB; uint8_t tgt[8]; uint8_t salt[22];
  uint64_t NBATCH, SEGLEN, WAVE; int CAP;
  std::string target_hex, salt_hex, bin_sha;
  // R-5：绑定身份。binding_mode ∈ {"prereg","synthetic_unbound"}；prereg_sha256 为预注册文件摘要，
  // 写入检查点参数指纹，因此换预注册或换绑定模式都无法续跑同一检查点。
  std::string prereg_sha, binding_mode;
  // R-21：设备绑定。预期身份来自启动器（正式路径）或本进程实测（合成夹具），
  // 与可见性环境一起写入检查点参数指纹——换卡/换可见性配置续跑会被 REFUSED_DEVICE_BINDING_MISMATCH 拦下。
  std::string dev_arch, dev_uuid, vis_hip, vis_rocr, vis_cuda;
};

static std::string params_json(const Params &p){
  // 设备与可见性字段来自命令行/环境，必须转义：直接 %s 插入会让含引号或反斜杠的值写出非法 JSON。
  return fmt("{\"k\":%d,\"m\":%d,\"nbytes\":%d,\"target_hex\":\"%s\",\"salt_hex\":\"%s\","
             "\"n_batches\":%llu,\"seg_len\":%llu,\"wave\":%llu,\"cap\":%d,\"binary_sha256\":\"%s\","
             "\"prereg_sha256\":\"%s\",\"binding_mode\":\"%s\","
             "\"device_arch\":%s,\"device_uuid\":%s,"
             "\"visible_hip\":%s,\"visible_rocr\":%s,\"visible_cuda\":%s}",
             p.K,p.M,p.NB,p.target_hex.c_str(),p.salt_hex.c_str(),
             (unsigned long long)p.NBATCH,(unsigned long long)p.SEGLEN,
             (unsigned long long)p.WAVE,p.CAP,p.bin_sha.c_str(),
             p.prereg_sha.c_str(),p.binding_mode.c_str(),
             j_quote(p.dev_arch).c_str(),j_quote(p.dev_uuid).c_str(),
             j_quote(p.vis_hip).c_str(),j_quote(p.vis_rocr).c_str(),j_quote(p.vis_cuda).c_str());
}

// R-7：除法加余数，避免 (N+L-1) 在 N 接近 ULLONG_MAX 时溢出
static uint64_t planned_segments(const Params &p){
  uint64_t q=p.NBATCH/p.SEGLEN, r=p.NBATCH%p.SEGLEN;
  return q + (r?1ull:0ull);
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
    std::string("{\"schema\":\"pqb-s5-ckpt/v3\",\"tool\":\"s5_budget_v3.5\",\n")+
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
  guard_write("rename_ckpt");
  if(rename(tmp.c_str(),(dir+"/ckpt.json").c_str())!=0){ if(why)*why="rename ckpt failed"; return -1; }
  if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after rename failed"; return -1; }
  return 0;
}

// R-22：未提交进度事件。检查点只在段提交时推进，段内进度不能塞进检查点伪装成已提交；
// 因此每个 wave 同步完成后单独写一份 progress.json（原子替换），记录 pid、段起点与已完成范围，
// 供外部观察"首段确实执行过、但尚未提交"。段提交后删除该文件。
static int progress_store(const std::string &dir, uint64_t seg_start, uint64_t seg_end,
                          uint64_t done, uint64_t waves, std::string *why){
  std::string body =
    std::string("{\"schema\":\"pqb-s5-progress/1\",\"tool\":\"s5_budget_v3.5\",\n")+
    fmt("\"pid\":%ld,\"seg_start\":%llu,\"seg_end\":%llu,\"batches_done\":%llu,\"waves_done\":%llu,\n",
        (long)getpid(),(unsigned long long)seg_start,(unsigned long long)seg_end,
        (unsigned long long)done,(unsigned long long)waves)+
    std::string("\"phase\":\"scanning\",\"note\":\"uncommitted\",\n")+
    "\"updated_utc\":\""+utc_now()+"\"}\n";
  std::string tmp=dir+"/progress.json.tmp";
  if(write_all_fsync(tmp,body,false)!=0){ if(why)*why="write progress.tmp failed"; return -1; }
  guard_write("rename_progress");
  if(rename(tmp.c_str(),(dir+"/progress.json").c_str())!=0){ if(why)*why="rename progress failed"; return -1; }
  if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after progress rename failed"; return -1; }
  return 0;
}

// R-23/R-24：陈旧未提交进度事件的归档。上一次运行被强制终止时可能遗留 progress.json。
// 只在 Phase 2 调用（Phase 1 全部只读校验通过之后）。
// 该文件只能在本进程"全部只读校验通过"之后处理：任何拒绝路径都不得改动检查点目录内容，
// 否则一次被拒的参数/绑定/损坏检查点请求就会先删证据再报错。
// 持久化顺序：只读校验 → 归档（rename 进 quarantine/，保留证据而不删除）→ 目录 fsync → 首次写入。
// 归档失败（含目标已存在、rename 失败、fsync 失败）一律拒绝继续，不静默忽略。
// C-03：本函数只接受普通文件。目录/其他类型不得被改名成 .json——那会造出"看起来是进度文件、
// 实际是目录"的归档件；探测失败（EACCES/ESTALE/EIO）不得当作"没有陈旧进度"。
// 返回 0 成功；-1 归档过程失败；-2 对象类型异常（调用方须以 REFUSED_STALE_PROGRESS_NOT_REGULAR 拒绝）。
static int archive_stale_progress(const std::string &dir, std::string *why){
  const std::string p=dir+"/progress.json", t=dir+"/progress.json.tmp";
  int ep=0, et=0;
  ProbeKind kp=probe_kind(p,&ep), kt=probe_kind(t,&et);
  if(kp==PK_ERR){ if(why)*why="probe progress.json failed: "+std::string(strerror(ep)); return -1; }
  if(kt==PK_ERR){ if(why)*why="probe progress.json.tmp failed: "+std::string(strerror(et)); return -1; }
  if(kp==PK_DIR||kp==PK_OTHER){
    if(why)*why=std::string("progress.json is not a regular file: ")+probe_kind_name(kp); return -2;
  }
  if(kt==PK_DIR||kt==PK_OTHER){
    if(why)*why=std::string("progress.json.tmp is not a regular file: ")+probe_kind_name(kt); return -2;
  }
  const bool has_p=(kp==PK_REG), has_t=(kt==PK_REG);
  if(!has_p && !has_t) return 0;
  long long sp=has_p? file_size(p) : -1;
  long long st=has_t? file_size(t) : -1;
  // C-03（精度修正，非新判据）：此处原本 fail-closed，但 sp/st 若为 -1 会与回读大小比较后
  // 报成 "size mismatch"，掩盖真实原因。显式区分。
  if(has_p && sp<0){ if(why)*why="stat progress.json before archive failed"; return -1; }
  if(has_t && st<0){ if(why)*why="stat progress.json.tmp before archive failed"; return -1; }
  guard_write("mkdir_quarantine");
  if(mkdir_p(dir+"/quarantine")!=0){ if(why)*why="mkdir quarantine failed"; return -1; }
  if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after mkdir quarantine failed"; return -1; }
  std::string stamp=utc_now();
  for(size_t i=0;i<stamp.size();i++) if(stamp[i]==':'||stamp[i]=='/') stamp[i]='-';
  std::string dstp, dstt;
  if(has_p){
    dstp=dir+"/quarantine/progress_stale_"+stamp+".json";
    int ed=0; PathState sd=path_state(dstp,&ed);
    if(sd==PS_ERR){ if(why)*why="quarantine target probe failed: "+std::string(strerror(ed)); return -1; }
    if(sd==PS_PRESENT){ if(why)*why="quarantine target already exists"; return -1; }
    guard_write("rename_stale_progress");
    if(rename(p.c_str(),dstp.c_str())!=0){ if(why)*why="rename stale progress failed"; return -1; }
  }
  if(has_t){
    dstt=dir+"/quarantine/progress_stale_"+stamp+".json.tmp";
    int et2=0; PathState st2=path_state(dstt,&et2);
    if(st2==PS_ERR){ if(why)*why="quarantine target probe failed (tmp): "+std::string(strerror(et2)); return -1; }
    if(st2==PS_PRESENT){ if(why)*why="quarantine target already exists (tmp)"; return -1; }
    guard_write("rename_stale_progress_tmp");
    if(rename(t.c_str(),dstt.c_str())!=0){ if(why)*why="rename stale progress.tmp failed"; return -1; }
  }
  // 回读校验：归档件必须是普通文件且字节数与源一致
  if(has_p){
    int e2=0; ProbeKind k2=probe_kind(dstp,&e2);
    if(k2!=PK_REG){ if(why)*why=std::string("archived object is not regular: ")+probe_kind_name(k2); return -1; }
    if(file_size(dstp)!=sp){ if(why)*why="archived progress size mismatch"; return -1; }
  }
  if(has_t){
    int e3=0; ProbeKind k3=probe_kind(dstt,&e3);
    if(k3!=PK_REG){ if(why)*why=std::string("archived object is not regular (tmp): ")+probe_kind_name(k3); return -1; }
    if(file_size(dstt)!=st){ if(why)*why="archived progress.tmp size mismatch"; return -1; }
  }
  if(fsync_dir(dir+"/quarantine")!=0){ if(why)*why="fsync quarantine dir failed"; return -1; }
  if(fsync_dir(dir)!=0){ if(why)*why="fsync parent dir after progress archive failed"; return -1; }
  return 0;
}

// --- R-10：严格 JSON 解析（只覆盖本程序写出的固定格式）
// 约束：对象键唯一且顺序保留；数字只能是十进制无符号整数（无前导零、无符号、无小数、无指数）；
// 数组不允许尾逗号（[1,] 非法）；字符串拒绝未支持转义与控制字符；文档解析后不得有多余字符。
// 目的：结构校验不能依赖"按字符串找键"——那种做法接受重复键、错误嵌套与部分非法语法。
struct JVal {
  int t;                                  // 1=bool 2=num 3=str 4=arr 5=obj
  bool b; unsigned long long num; std::string str;
  std::vector<JVal> arr; std::vector<std::string> keys; std::vector<JVal> vals;
};

static void j_ws(const std::string &s,size_t &i){
  while(i<s.size() && (s[i]==' '||s[i]=='\t'||s[i]=='\r'||s[i]=='\n')) i++;
}

static bool j_string(const std::string &s,size_t &i,std::string *out,std::string *err){
  if(i>=s.size()||s[i]!='"'){ if(err)*err="expected string"; return false; }
  i++; out->clear();
  while(i<s.size()){
    unsigned char c=(unsigned char)s[i];
    if(c=='"'){ i++; return true; }
    if(c=='\\'){
      if(i+1>=s.size()){ if(err)*err="truncated escape"; return false; }
      char e=s[i+1];
      if(e=='"'||e=='\\'||e=='/'){ out->push_back(e); i+=2; continue; }
      if(e=='n'){ out->push_back('\n'); i+=2; continue; }
      if(e=='t'){ out->push_back('\t'); i+=2; continue; }
      if(e=='r'){ out->push_back('\r'); i+=2; continue; }
      // R-18：j_quote() 会把 <0x20 的控制字符写成 \u00xx，解析端必须能读回，否则自己写的事件自己读不出。
      if(e=='u'){
        if(i+6>s.size()){ if(err)*err="truncated \\u escape"; return false; }
        unsigned cp=0;
        for(int t=0;t<4;t++){
          char h=s[i+2+t]; unsigned d;
          if(h>='0'&&h<='9') d=(unsigned)(h-'0');
          else if(h>='a'&&h<='f') d=(unsigned)(h-'a'+10);
          else if(h>='A'&&h<='F') d=(unsigned)(h-'A'+10);
          else{ if(err)*err="bad hex in \\u escape"; return false; }
          cp=(cp<<4)|d;
        }
        i+=6;
        if(cp>=0xd800 && cp<=0xdbff){            // 代理对高位，必须紧跟低位
          if(i+6>s.size()||s[i]!='\\'||s[i+1]!='u'){ if(err)*err="lone high surrogate"; return false; }
          unsigned lo=0;
          for(int t=0;t<4;t++){
            char h=s[i+2+t]; unsigned d;
            if(h>='0'&&h<='9') d=(unsigned)(h-'0');
            else if(h>='a'&&h<='f') d=(unsigned)(h-'a'+10);
            else if(h>='A'&&h<='F') d=(unsigned)(h-'A'+10);
            else{ if(err)*err="bad hex in \\u escape"; return false; }
            lo=(lo<<4)|d;
          }
          if(lo<0xdc00||lo>0xdfff){ if(err)*err="bad low surrogate"; return false; }
          i+=6;
          cp=0x10000+((cp-0xd800)<<10)+(lo-0xdc00);
        } else if(cp>=0xdc00 && cp<=0xdfff){ if(err)*err="lone low surrogate"; return false; }
        if(cp<0x80){ out->push_back((char)cp); }
        else if(cp<0x800){ out->push_back((char)(0xc0|(cp>>6))); out->push_back((char)(0x80|(cp&0x3f))); }
        else if(cp<0x10000){ out->push_back((char)(0xe0|(cp>>12))); out->push_back((char)(0x80|((cp>>6)&0x3f))); out->push_back((char)(0x80|(cp&0x3f))); }
        else{ out->push_back((char)(0xf0|(cp>>18))); out->push_back((char)(0x80|((cp>>12)&0x3f))); out->push_back((char)(0x80|((cp>>6)&0x3f))); out->push_back((char)(0x80|(cp&0x3f))); }
        continue;
      }
      if(err)*err="unsupported escape"; return false;
    }
    if(c<0x20){ if(err)*err="control character in string"; return false; }
    out->push_back((char)c); i++;
  }
  if(err)*err="unterminated string"; return false;
}

static bool j_number(const std::string &s,size_t &i,unsigned long long *out,std::string *err){
  size_t st=i; unsigned long long v=0; size_t nd=0;
  while(i<s.size() && s[i]>='0' && s[i]<='9'){
    unsigned long long d=(unsigned long long)(s[i]-'0');
    if(v>(~0ull-d)/10){ if(err)*err="integer overflow"; return false; }
    v=v*10+d; i++; nd++;
  }
  if(nd==0){ if(err)*err="expected integer"; return false; }
  if(nd>1 && s[st]=='0'){ if(err)*err="leading zero"; return false; }
  if(i<s.size() && (s[i]=='.'||s[i]=='e'||s[i]=='E')){
    if(err)*err="only integers are accepted"; return false;
  }
  *out=v; return true;
}

static bool j_value(const std::string &s,size_t &i,JVal *v,std::string *err,int depth);
static bool j_object(const std::string &s,size_t &i,JVal *v,std::string *err,int depth);
static bool j_array(const std::string &s,size_t &i,JVal *v,std::string *err,int depth);

static bool j_object(const std::string &s,size_t &i,JVal *v,std::string *err,int depth){
  if(depth>8){ if(err)*err="nesting too deep"; return false; }
  v->t=5; i++;
  j_ws(s,i);
  if(i<s.size() && s[i]=='}'){ i++; return true; }
  for(;;){
    j_ws(s,i);
    std::string k;
    if(!j_string(s,i,&k,err)) return false;
    for(size_t q=0;q<v->keys.size();q++)
      if(v->keys[q]==k){ if(err)*err="duplicate key: "+k; return false; }
    j_ws(s,i);
    if(i>=s.size()||s[i]!=':'){ if(err)*err="expected ':'"; return false; }
    i++; j_ws(s,i);
    JVal child; child.t=0; child.b=false; child.num=0;
    if(!j_value(s,i,&child,err,depth+1)) return false;
    v->keys.push_back(k); v->vals.push_back(child);
    j_ws(s,i);
    if(i<s.size() && s[i]==','){ i++; continue; }
    if(i<s.size() && s[i]=='}'){ i++; return true; }
    if(err)*err="expected ',' or '}'"; return false;
  }
}

static bool j_array(const std::string &s,size_t &i,JVal *v,std::string *err,int depth){
  if(depth>8){ if(err)*err="nesting too deep"; return false; }
  v->t=4; i++;
  j_ws(s,i);
  if(i<s.size() && s[i]==']'){ i++; return true; }
  for(;;){
    j_ws(s,i);
    JVal child; child.t=0; child.b=false; child.num=0;
    if(!j_value(s,i,&child,err,depth+1)) return false;
    v->arr.push_back(child);
    j_ws(s,i);
    if(i<s.size() && s[i]==','){ i++; continue; }     // 逗号后必须还有值：[1,] 会在这里失败
    if(i<s.size() && s[i]==']'){ i++; return true; }
    if(err)*err="expected ',' or ']'"; return false;
  }
}

static bool j_value(const std::string &s,size_t &i,JVal *v,std::string *err,int depth){
  j_ws(s,i);
  if(i>=s.size()){ if(err)*err="unexpected end of input"; return false; }
  char c=s[i];
  if(c=='{') return j_object(s,i,v,err,depth);
  if(c=='[') return j_array(s,i,v,err,depth);
  if(c=='"'){ v->t=3; return j_string(s,i,&v->str,err); }
  if(c=='t'){ if(s.compare(i,4,"true")==0){ i+=4; v->t=1; v->b=true; return true; } if(err)*err="bad literal"; return false; }
  if(c=='f'){ if(s.compare(i,5,"false")==0){ i+=5; v->t=1; v->b=false; return true; } if(err)*err="bad literal"; return false; }
  if(c>='0'&&c<='9'){ v->t=2; return j_number(s,i,&v->num,err); }
  if(err)*err=fmt("unexpected character '%c'",c);
  return false;
}

static bool j_parse_doc(const std::string &text,JVal *v,std::string *err){
  size_t i=0;
  if(!j_value(text,i,v,err,0)) return false;
  j_ws(text,i);
  if(i!=text.size()){ if(err)*err="trailing characters after document"; return false; }
  return true;
}

static const JVal* j_get(const JVal &o,const char *k){
  if(o.t!=5) return NULL;
  for(size_t i=0;i<o.keys.size();i++) if(o.keys[i]==k) return &o.vals[i];
  return NULL;
}

static bool j_u64(const JVal &o,const char *k,uint64_t *out){
  const JVal *p=j_get(o,k);
  if(!p||p->t!=2) return false;
  *out=(uint64_t)p->num; return true;
}

static bool j_str(const JVal &o,const char *k,std::string *out){
  const JVal *p=j_get(o,k);
  if(!p||p->t!=3) return false;
  *out=p->str; return true;
}

static bool j_arr_u64(const JVal &o,const char *k,std::vector<uint64_t> *out){
  const JVal *p=j_get(o,k);
  if(!p||p->t!=4) return false;
  out->clear();
  for(size_t i=0;i<p->arr.size();i++){
    if(p->arr[i].t!=2) return false;
    out->push_back((uint64_t)p->arr[i].num);
  }
  return true;
}

// 键集合必须与固定集合完全一致（重复键已在解析阶段拒绝）
static bool j_keys_exact(const JVal &o,const char **allowed,size_t n){
  if(o.t!=5||o.keys.size()!=n) return false;
  for(size_t i=0;i<o.keys.size();i++){
    bool found=false;
    for(size_t j=0;j<n;j++) if(o.keys[i]==allowed[j]) found=true;
    if(!found) return false;
  }
  return true;
}

static bool is_hex64(const std::string &h){
  if(h.size()!=64) return false;
  for(size_t i=0;i<64;i++) if(hexval(h[i])<0) return false;
  return true;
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

// R-6/R-12：恢复日志。两个文件分工：
//   recovery.log          只放 quarantine_tail 事件
//   recovery_repairs.log  只放"恢复日志残缺片段已被保留"的事件（R-12 新增，避免直接丢弃证据）
// 读取规则：只有 ENOENT 视为空日志；其他 open/read 失败返回 -2，调用方必须停止恢复。
struct RecEntry {
  std::string type;                                   // quarantine_tail | repair_torn_log
  uint64_t prefix, tail, complete; int truncated;
  std::string sha;
  uint64_t torn_bytes; std::string torn_sha, torn_saved;
};

static int read_fd_all(int fd, std::string &out){
  out.clear(); char buf[4096];
  for(;;){
    ssize_t r=read(fd,buf,sizeof(buf));
    if(r<0){ if(errno==EINTR) continue; return -1; }
    if(r==0) return 0;
    out.append(buf,(size_t)r);
  }
}

static int parse_rec_line(const std::string &line, RecEntry *e){
  JVal o; std::string err;
  if(!j_parse_doc(line,&o,&err)||o.t!=5) return -1;
  std::string ev;
  if(!j_str(o,"event",&ev)||ev!="quarantine_tail") return -1;
  static const char *K[]={"utc","event","prefix_bytes","tail_bytes","tail_sha256",
                          "complete_records","truncated_line"};
  if(!j_keys_exact(o,K,sizeof(K)/sizeof(K[0]))) return -1;
  uint64_t tr=0;
  if(!j_u64(o,"prefix_bytes",&e->prefix)) return -1;
  if(!j_u64(o,"tail_bytes",&e->tail)) return -1;
  if(!j_u64(o,"complete_records",&e->complete)) return -1;
  if(!j_u64(o,"truncated_line",&tr)||tr>1) return -1;
  e->truncated=(int)tr;
  if(!j_str(o,"tail_sha256",&e->sha)||!is_hex64(e->sha)) return -1;
  e->type="quarantine_tail";
  return 0;
}

static int parse_repair_line(const std::string &line, RecEntry *e){
  JVal o; std::string err;
  if(!j_parse_doc(line,&o,&err)||o.t!=5) return -1;
  std::string ev;
  if(!j_str(o,"event",&ev)||ev!="repair_torn_log") return -1;
  static const char *K[]={"utc","event","torn_bytes","torn_sha256","torn_saved"};
  if(!j_keys_exact(o,K,sizeof(K)/sizeof(K[0]))) return -1;
  if(!j_u64(o,"torn_bytes",&e->torn_bytes)) return -1;
  if(!j_str(o,"torn_sha256",&e->torn_sha)||!is_hex64(e->torn_sha)) return -1;
  if(!j_str(o,"torn_saved",&e->torn_saved)) return -1;
  e->type="repair_torn_log";
  return 0;
}

// 返回 0 正常；1 末尾有未换行的残缺片段（torn 输出该片段，good_bytes 指到最后一个完整行之后）；
// -1 有完整行但无法解析；-2 打开或读取失败（非 ENOENT）
static int scan_event_log(const std::string &path, std::vector<RecEntry> *v, uint64_t *good_bytes,
                          std::string *torn, std::string *err){
  v->clear(); *good_bytes=0; torn->clear();
  int fd=open(path.c_str(),O_RDONLY);
  if(fd<0){
    if(errno==ENOENT) return 0;
    if(err) *err=fmt("open %s failed: %s",path.c_str(),strerror(errno));
    return -2;
  }
  std::string t;
  if(read_fd_all(fd,t)!=0){
    int e2=errno; close(fd);
    if(err) *err=fmt("read %s failed: %s",path.c_str(),strerror(e2));
    return -2;
  }
  close(fd);
  size_t pos=0,last_nl=0;
  while(pos<t.size()){
    size_t e=t.find('\n',pos);
    if(e==std::string::npos){
      *good_bytes=last_nl;
      *torn=t.substr(last_nl);
      return 1;
    }
    std::string line=t.substr(pos,e-pos);
    pos=e+1; last_nl=pos;
    if(line.empty()) continue;
    RecEntry r{}; r.truncated=0; r.torn_bytes=0;
    if(parse_rec_line(line,&r)!=0){
      if(err) *err=fmt("%s entry %zu is not a valid quarantine_tail record",path.c_str(),v->size()+1);
      return -1;
    }
    v->push_back(r);
  }
  *good_bytes=last_nl;
  return 0;
}

static int scan_repair_log(const std::string &path, std::vector<RecEntry> *v, std::string *err){
  v->clear();
  int fd=open(path.c_str(),O_RDONLY);
  if(fd<0){
    if(errno==ENOENT) return 0;
    if(err) *err=fmt("open %s failed: %s",path.c_str(),strerror(errno));
    return -2;
  }
  std::string t;
  if(read_fd_all(fd,t)!=0){ int e2=errno; close(fd);
    if(err) *err=fmt("read %s failed: %s",path.c_str(),strerror(e2));
    return -2; }
  close(fd);
  size_t pos=0;
  while(pos<t.size()){
    size_t e=t.find('\n',pos);
    if(e==std::string::npos){ if(err) *err="recovery_repairs.log ends with a partial line"; return -1; }
    std::string line=t.substr(pos,e-pos);
    pos=e+1;
    if(line.empty()) continue;
    RecEntry r{}; r.truncated=0; r.torn_bytes=0;
    if(parse_repair_line(line,&r)!=0){
      if(err) *err=fmt("recovery_repairs.log entry %zu is invalid",v->size()+1);
      return -1;
    }
    v->push_back(r);
  }
  return 0;
}

static void summarize_rec_log(const std::vector<RecEntry> &v, uint64_t *events, uint64_t *ignored){
  *events=0; *ignored=0;
  for(size_t i=0;i<v.size();i++){
    if(v[i].type=="quarantine_tail"){ (*events)++; *ignored += v[i].complete; }
  }
}

// 尾部隔离：复制 → fsync（文件 / 子目录 / 父目录）→ 写事件 → 截断。按 (prefix,tail,sha) 幂等。
// R-12：recovery.log 的残缺片段先落盘保留（quarantine/tornlog_*.bin + recovery_repairs.log），再修日志。
static int quarantine_tail(const std::string &dir, uint64_t prefix_bytes, uint64_t total_bytes,
                           uint64_t *ignored_records, std::string *why){
  uint64_t tail=total_bytes-prefix_bytes;
  if(tail==0){ *ignored_records=0; return 0; }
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
  if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after mkdir quarantine failed"; return -1; }
  std::string qname=dir+"/quarantine/"+fmt("tail_%llu_%llu_%s.jsonl",
        (unsigned long long)prefix_bytes,(unsigned long long)tail,tail_sha.substr(0,12).c_str());
  bool need_write=true;
  int eq=0; ProbeKind kq=probe_kind(qname,&eq);
  if(kq==PK_ERR){ if(why)*why="quarantine tail probe failed: "+std::string(strerror(eq)); return -1; }
  if(kq!=PK_NONE){
    if(kq!=PK_REG){ if(why)*why=std::string("existing quarantine path is not regular: ")+probe_kind_name(kq); return -1; }
    std::string h; uint64_t sz=0;
    if(sha256_file_prefix(qname,(uint64_t)-1,&h,&sz)==0 && h==tail_sha) need_write=false;
    else { if(why)*why="existing quarantine file differs from tail"; return -1; }
  }
  if(need_write){
    if(write_all_fsync(qname,buf,false)!=0){ if(why)*why="write quarantine failed"; return -1; }
    if(fsync_dir(dir+"/quarantine")!=0){ if(why)*why="fsync quarantine dir failed"; return -1; }
    if(fsync_dir(dir)!=0){ if(why)*why="fsync parent dir after quarantine write failed"; return -1; }
  }
  std::vector<RecEntry> ents; uint64_t good=0; std::string torn,lerr;
  int ls=scan_event_log(dir+"/recovery.log",&ents,&good,&torn,&lerr);
  if(ls<0){ if(why)*why=lerr; return -1; }
  if(ls==1){
    // 1) 残缺字节先持久化，绝不直接丢弃
    std::string fsha=sha256_bytes(torn.data(),torn.size());
    std::string tname=dir+"/quarantine/"+fmt("tornlog_%llu_%llu_%s.bin",
        (unsigned long long)good,(unsigned long long)torn.size(),fsha.substr(0,12).c_str());
    bool need_torn=true;
    int etn=0; ProbeKind ktn=probe_kind(tname,&etn);
    if(ktn==PK_ERR){ if(why)*why="torn-log copy probe failed: "+std::string(strerror(etn)); return -1; }
    if(ktn!=PK_NONE){
      if(ktn!=PK_REG){ if(why)*why=std::string("existing torn-log path is not regular: ")+probe_kind_name(ktn); return -1; }
      std::string h; uint64_t sz=0;
      if(sha256_file_prefix(tname,(uint64_t)-1,&h,&sz)==0 && h==fsha) need_torn=false;
      else { if(why)*why="existing torn-log copy differs from fragment"; return -1; }
    }
    if(need_torn){
      if(write_all_fsync(tname,torn,false)!=0){ if(why)*why="write torn-log copy failed"; return -1; }
      if(fsync_dir(dir+"/quarantine")!=0){ if(why)*why="fsync quarantine dir failed (torn copy)"; return -1; }
      if(fsync_dir(dir)!=0){ if(why)*why="fsync parent dir failed (torn copy)"; return -1; }
    }
    // 2) 记录修复事件（同一片段摘要只记一次）
    std::vector<RecEntry> reps; std::string rerr;
    int rs=scan_repair_log(dir+"/recovery_repairs.log",&reps,&rerr);
    if(rs!=0){ if(why)*why=rerr; return -1; }
    bool seen_repair=false;
    for(size_t i=0;i<reps.size();i++) if(reps[i].torn_sha==fsha) seen_repair=true;
    if(!seen_repair){
      std::string line=fmt("{\"utc\":\"%s\",\"event\":\"repair_torn_log\",\"torn_bytes\":%llu,"
                           "\"torn_sha256\":\"%s\",\"torn_saved\":%s}\n",
                           utc_now().c_str(),(unsigned long long)torn.size(),fsha.c_str(),j_quote(tname).c_str());
      if(write_all_fsync(dir+"/recovery_repairs.log",line,true)!=0){ if(why)*why="append recovery_repairs.log failed"; return -1; }
      if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after repair event failed"; return -1; }
    }
    // 3) 截到最后一个完整行
    int lfd=open((dir+"/recovery.log").c_str(),O_WRONLY);
    if(lfd<0){ if(why)*why="open recovery.log for repair failed"; return -1; }
    if(ftruncate(lfd,(off_t)good)!=0){ close(lfd); if(why)*why="truncate torn recovery.log failed"; return -1; }
    if(fsync(lfd)!=0){ close(lfd); if(why)*why="fsync repaired recovery.log failed"; return -1; }
    close(lfd);
    if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after recovery.log repair failed"; return -1; }
    // 4) 重新读取
    ents.clear(); good=0; torn.clear(); lerr.clear();
    ls=scan_event_log(dir+"/recovery.log",&ents,&good,&torn,&lerr);
    if(ls!=0){ if(why)*why=lerr.empty()?"recovery.log still inconsistent after repair":lerr; return -1; }
  }
  bool seen=false;
  for(size_t i=0;i<ents.size();i++)
    if(ents[i].type=="quarantine_tail" && ents[i].prefix==prefix_bytes && ents[i].tail==tail && ents[i].sha==tail_sha){ seen=true; break; }
  if(!seen){
    std::string line=fmt("{\"utc\":\"%s\",\"event\":\"quarantine_tail\",\"prefix_bytes\":%llu,"
                         "\"tail_bytes\":%llu,\"tail_sha256\":\"%s\",\"complete_records\":%llu,"
                         "\"truncated_line\":%d}\n",
                         utc_now().c_str(),(unsigned long long)prefix_bytes,(unsigned long long)tail,
                         tail_sha.c_str(),(unsigned long long)complete,truncated?1:0);
    if(write_all_fsync(dir+"/recovery.log",line,true)!=0){ if(why)*why="append recovery.log failed"; return -1; }
    if(fsync_dir(dir)!=0){ if(why)*why="fsync dir after recovery.log append failed"; return -1; }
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
  if(read_text_file(dir+"/ckpt.json",text)!=0){
    if(why)*why=fmt("ckpt.json unreadable (%s)",strerror(errno));
    return -3;                                   // IO 失败 ≠ 内容损坏
  }
  std::string body;
  if(verify_self_sha(text,&body,why)!=0) return -1;
  JVal root; std::string jerr;
  if(!j_parse_doc(text,&root,&jerr)){ if(why)*why="ckpt is not strict JSON: "+jerr; return -1; }
  static const char *ROOTKEYS[]={"schema","tool","params","segments_planned","seg_count",
    "seg_starts","seg_ends","seg_spent","seg_rescanned","batches_valid","hashes_spent",
    "spent_lower_bound","rescanned_batches","quarantine_events","ignored_uncommitted_records",
    "hits_prefix_bytes","hits_prefix_records","hits_prefix_sha256","phase","phase_seg_start",
    "updated_utc","self_sha256"};
  if(!j_keys_exact(root,ROOTKEYS,sizeof(ROOTKEYS)/sizeof(ROOTKEYS[0]))){
    if(why)*why="ckpt top-level keys are not the fixed set"; return -1;
  }
  std::string schema;
  if(!j_str(root,"schema",&schema)||schema!="pqb-s5-ckpt/v3"){
    if(why)*why="unexpected checkpoint schema"; return -1;
  }
  const JVal *pp=j_get(root,"params");
  static const char *PKEYS[]={"k","m","nbytes","target_hex","salt_hex","n_batches","seg_len","wave",
    "cap","binary_sha256","prereg_sha256","binding_mode",
    "device_arch","device_uuid","visible_hip","visible_rocr","visible_cuda"};
  if(!pp||!j_keys_exact(*pp,PKEYS,sizeof(PKEYS)/sizeof(PKEYS[0]))){
    if(why)*why="params keys are not the fixed set"; return -1;
  }
  uint64_t pk=0,pm=0,pnb=0,pnbatch=0,pseg=0,pwave=0,pcap=0;
  std::string ptgt,psalt,pbin,ppre,pbm,pdarch,pduuid,pvhip,pvrocr,pvcuda;
  if(!j_u64(*pp,"k",&pk)||!j_u64(*pp,"m",&pm)||!j_u64(*pp,"nbytes",&pnb)||
     !j_str(*pp,"target_hex",&ptgt)||!j_str(*pp,"salt_hex",&psalt)||
     !j_u64(*pp,"n_batches",&pnbatch)||!j_u64(*pp,"seg_len",&pseg)||!j_u64(*pp,"wave",&pwave)||
     !j_u64(*pp,"cap",&pcap)||!j_str(*pp,"binary_sha256",&pbin)||
     !j_str(*pp,"prereg_sha256",&ppre)||!j_str(*pp,"binding_mode",&pbm)||
     !j_str(*pp,"device_arch",&pdarch)||!j_str(*pp,"device_uuid",&pduuid)||
     !j_str(*pp,"visible_hip",&pvhip)||!j_str(*pp,"visible_rocr",&pvrocr)||
     !j_str(*pp,"visible_cuda",&pvcuda)){
    if(why)*why="params field type mismatch"; return -1;
  }
  if(pk!=(uint64_t)p.K||pm!=(uint64_t)p.M||pnb!=(uint64_t)p.NB||
     pnbatch!=(uint64_t)p.NBATCH||pseg!=(uint64_t)p.SEGLEN||pwave!=(uint64_t)p.WAVE||
     pcap!=(uint64_t)p.CAP||ptgt!=p.target_hex||psalt!=p.salt_hex||
     pbin!=p.bin_sha||ppre!=p.prereg_sha||pbm!=p.binding_mode){
    if(why)*why="params differ from this invocation"; return -2;
  }
  // R-21：设备绑定不符是独立拒绝类别，不能与"参数不符"混为一谈。
  if(pdarch!=p.dev_arch||pduuid!=p.dev_uuid){
    if(why)*why=fmt("device identity differs: ckpt %s/%s vs this run %s/%s",
                    pdarch.c_str(),pduuid.c_str(),p.dev_arch.c_str(),p.dev_uuid.c_str());
    return -4;
  }
  if(pvhip!=p.vis_hip||pvrocr!=p.vis_rocr||pvcuda!=p.vis_cuda){
    if(why)*why=fmt("visibility config differs: ckpt %s|%s|%s vs this run %s|%s|%s",
                    pvhip.c_str(),pvrocr.c_str(),pvcuda.c_str(),
                    p.vis_hip.c_str(),p.vis_rocr.c_str(),p.vis_cuda.c_str());
    return -4;
  }
  if(!j_u64(root,"segments_planned",&c->planned)||!j_u64(root,"seg_count",&c->seg_count)){
    if(why)*why="segment counters missing"; return -1;
  }
  if(!j_arr_u64(root,"seg_starts",&c->st)||!j_arr_u64(root,"seg_ends",&c->en)||
     !j_arr_u64(root,"seg_spent",&c->spent)||!j_arr_u64(root,"seg_rescanned",&c->resc)){
    if(why)*why="segment arrays missing or not integer arrays"; return -1;
  }
  if(!j_u64(root,"batches_valid",&c->batches_valid)||!j_u64(root,"hashes_spent",&c->hashes_spent)||
     !j_u64(root,"spent_lower_bound",&c->spent_lb)||!j_u64(root,"rescanned_batches",&c->rescanned)||
     !j_u64(root,"quarantine_events",&c->q_events)||!j_u64(root,"ignored_uncommitted_records",&c->ignored)||
     !j_u64(root,"hits_prefix_bytes",&c->hp_bytes)||!j_u64(root,"hits_prefix_records",&c->hp_records)){
    if(why)*why="counters missing or not integers"; return -1;
  }
  if(!j_str(root,"hits_prefix_sha256",&c->hp_sha)){ if(why)*why="hits prefix sha missing"; return -1; }
  if(!is_hex64(c->hp_sha)){ if(why)*why="hits prefix sha is not 64 hex chars"; return -1; }
  if(!j_str(root,"phase",&c->phase)){ if(why)*why="phase missing"; return -1; }
  if(!j_u64(root,"phase_seg_start",&c->phase_start)){ if(why)*why="phase_seg_start missing"; return -1; }
  if(c->phase!="idle" && c->phase!="scanning"){ if(why)*why="phase value invalid: "+c->phase; return -1; }
  if(c->st.size()!=c->seg_count||c->en.size()!=c->seg_count||c->spent.size()!=c->seg_count||c->resc.size()!=c->seg_count){
    if(why)*why="segment array length mismatch"; return -1;
  }
  if(c->planned!=planned_segments(p)){ if(why)*why="planned segment count mismatch"; return -1; }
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
  // R-16：语义层约束。语法合法、摘要自洽的检查点仍可能语义荒谬，必须逐项拒绝。
  if(c->spent_lb>1){ if(why)*why=fmt("spent_lower_bound=%llu is neither 0 nor 1",(unsigned long long)c->spent_lb); return -1; }
  uint64_t bv=0,hs=0,rs=0;
  for(uint64_t i=0;i<c->seg_count;i++){
    uint64_t len=c->en[i]-c->st[i];
    // 每段最多 len 个 batch、每个 batch M 个候选；NBATCH*M 已在参数校验阶段确认不溢出
    uint64_t cap=len*(uint64_t)p.M;
    if(c->spent[i]>cap){
      if(why)*why=fmt("segment %llu spent %llu > batches*M %llu",(unsigned long long)i,(unsigned long long)c->spent[i],(unsigned long long)cap);
      return -1;
    }
    if(c->resc[i]>len){
      if(why)*why=fmt("segment %llu rescanned %llu > segment length %llu",(unsigned long long)i,(unsigned long long)c->resc[i],(unsigned long long)len);
      return -1;
    }
    if(bv>~0ull-len||hs>~0ull-c->spent[i]||rs>~0ull-c->resc[i]){
      if(why)*why="segment counters overflow while summing"; return -1;
    }
    bv += len; hs += c->spent[i]; rs += c->resc[i];
  }
  if(bv!=c->batches_valid){ if(why)*why="batches_valid inconsistent with segments"; return -1; }
  if(hs!=c->hashes_spent){ if(why)*why="hashes_spent inconsistent with segments"; return -1; }
  if(rs!=c->rescanned){ if(why)*why="rescanned inconsistent with segments"; return -1; }
  if(c->batches_valid>p.NBATCH){ if(why)*why="batches_valid exceeds n_batches"; return -1; }
  if(c->hashes_spent>(uint64_t)p.NBATCH*(uint64_t)p.M){
    if(why)*why="hashes_spent exceeds n_batches*m"; return -1;
  }
  if(c->rescanned>c->batches_valid){ if(why)*why="rescanned exceeds valid batches"; return -1; }
  if(c->hp_records>(uint64_t)p.CAP){
    if(why)*why="committed hit records exceed cap"; return -1;
  }
  // phase=scanning 表示"上一次运行死在段内"，此时待扫描起点必须正好是下一段起点且有剩余区间
  if(c->phase=="scanning"){
    uint64_t next=(c->seg_count>0)? c->en[c->seg_count-1] : 0;
    if(c->phase_start!=next){
      if(why)*why=fmt("phase=scanning but phase_seg_start=%llu != next uncommitted start %llu",
                      (unsigned long long)c->phase_start,(unsigned long long)next);
      return -1;
    }
    if(c->seg_count>=c->planned){ if(why)*why="phase=scanning after the last planned segment"; return -1; }
    if(next>=p.NBATCH){ if(why)*why="phase=scanning without remaining range"; return -1; }
  }
  return 0;
}

// ---------------------------------------------------------------- 命中文件
static int hits_append(const std::string &dir, const std::vector<hitrec> &recs){
  if(recs.empty()){
    // 零命中段也必须让 hits.jsonl 存在，否则后续前缀摘要无从计算
    std::string path=dir+"/hits.jsonl";
    int eh=0; PathState sh=path_state(path,&eh);
    if(sh==PS_ERR){ errno=eh; return -1; }        // 上层打印 REFUSED_HITS_APPEND_FAILED + strerror(errno)
    if(sh==PS_NONE){
      guard_write("hits_create");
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
    JVal el; std::string jerr;
    static const char *HK[]={"idx","v"};
    uint64_t idx=0,v=0;
    if(!j_parse_doc(line,&el,&jerr)||!j_keys_exact(el,HK,2)||!j_u64(el,"idx",&idx)||!j_u64(el,"v",&v)||v>255){
      if(why)*why="malformed hit line: "+(jerr.empty()?"field/type/key-set mismatch":jerr);
      return -1;
    }
    if(!first && idx<=last){ if(why)*why=fmt("hit records not strictly increasing (%llu then %llu)",last,(unsigned long long)idx); return -1; }
    last=idx; first=false;
    hitrec r; r.idx=(unsigned long long)idx; r.v=(unsigned char)v; out->push_back(r);
  }
  return 0;
}

// ---------------------------------------------------------------- main
int main(int argc,char**argv){
  install_term_handlers();   // C-04：先装信号，后续任何阶段被终止都留记录
  if(argc==2 && strcmp(argv[1],"--selftest")==0) return do_selftest();
  if(argc==2 && strcmp(argv[1],"--binary-sha256-only")==0){
    std::string s=read_self_sha();
    if(s.empty()){ fprintf(stderr,"REFUSED_SELF_HASH_UNREADABLE\n"); return 3; }
    printf("%s\n",s.c_str()); return 0;
  }
  if(argc==2 && strcmp(argv[1],"--print-device")==0){
    // 只查询、只打印一行 JSON，不读预注册、不碰检查点、不启动 kernel。
    // 与扫描路径一致：先选定设备 0，再查询身份。
    {
      cudaError_t sel=cudaSetDevice(0);
      if(sel!=cudaSuccess){
        fprintf(stderr,"REFUSED_DEVICE_QUERY_FAILED cannot select device 0: %s\n",cudaGetErrorString(sel));
        return 3;
      }
    }
    DevIdentity d=query_device_identity(0);
    if(!d.ok){ fprintf(stderr,"REFUSED_DEVICE_QUERY_FAILED %s\n",d.note.c_str()); return 3; }
    std::string exe=read_self_sha();
    printf("{\"schema\":\"s5-device-identity/1\",\"index\":0,\"arch\":%s,\"uuid\":%s,"
           "\"uuid_note\":%s,\"visible_env\":{\"HIP_VISIBLE_DEVICES\":%s,"
           "\"ROCR_VISIBLE_DEVICES\":%s,\"CUDA_VISIBLE_DEVICES\":%s},"
           "\"exe_sha256\":%s,\"preflight_utc\":\"%s\"}\n",
           j_quote(d.arch).c_str(), d.uuid.empty()? "null" : j_quote(d.uuid).c_str(),
           j_quote(d.note).c_str(),
           j_quote(di_env("HIP_VISIBLE_DEVICES")).c_str(),
           j_quote(di_env("ROCR_VISIBLE_DEVICES")).c_str(),
           j_quote(di_env("CUDA_VISIBLE_DEVICES")).c_str(),
           j_quote(exe).c_str(), utc_now().c_str());
    return 0;
  }

  Params P{};                     // R-2：值初始化，不对含 std::string 的对象做 memset
  std::string ckpt_dir, expect_sha, start_arg, target_hex, salt_hex, prereg_arg, prereg_file;
  uint64_t max_segments=(uint64_t)-1;
  bool seen_k=false,seen_m=false,seen_nb=false,seen_t=false,seen_s=false,seen_n=false,
       seen_seg=false,seen_ck=false,seen_wave=false,seen_cap=false,seen_start=false,seen_max=false,seen_expect=false,
       seen_prereg=false,seen_synth=false,seen_prereg_file=false,
       seen_darch=false,seen_duuid=false;

  for(int i=1;i<argc;i++){
    std::string a=argv[i];
    if(a.size()<3||a[0]!='-'||a[1]!='-'||a[2]=='-'){ fprintf(stderr,"unexpected argument: %s\n",argv[i]); return bad_args(); }
    std::string name=a.substr(2);
    if(name=="synthetic-unbound"){                 // 布尔 flag，不取值
      if(seen_synth){ fprintf(stderr,"duplicate --synthetic-unbound\n"); return bad_args(); }
      seen_synth=true; continue;
    }
    if(name.empty()||i+1>=argc){ fprintf(stderr,"missing value for --%s\n",name.c_str()); return bad_args(); }
    const char *v=argv[++i];
    unsigned long long tmp=0;

    if(name=="k"){ if(seen_k){ fprintf(stderr,"duplicate --k\n"); return bad_args(); } seen_k=true;
      if(parse_u64_strict(v,&tmp,1,256)) return bad_args(); P.K=(int)tmp; continue; }
    if(name=="m"){ if(seen_m){ fprintf(stderr,"duplicate --m\n"); return bad_args(); } seen_m=true;
      if(parse_u64_strict(v,&tmp,1,256)) return bad_args(); P.M=(int)tmp; continue; }
    if(name=="nbytes"){ if(seen_nb){ fprintf(stderr,"duplicate --nbytes\n"); return bad_args(); } seen_nb=true;
      if(parse_u64_strict(v,&tmp,1,8)) return bad_args(); P.NB=(int)tmp; continue; }
    if(name=="n-batches"){ if(seen_n){ fprintf(stderr,"duplicate --n-batches\n"); return bad_args(); } seen_n=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return bad_args(); P.NBATCH=tmp; continue; }
    if(name=="seg-len"){ if(seen_seg){ fprintf(stderr,"duplicate --seg-len\n"); return bad_args(); } seen_seg=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return bad_args(); P.SEGLEN=tmp; continue; }
    if(name=="wave"){ if(seen_wave){ fprintf(stderr,"duplicate --wave\n"); return bad_args(); } seen_wave=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return bad_args(); P.WAVE=tmp; continue; }
    if(name=="cap"){ if(seen_cap){ fprintf(stderr,"duplicate --cap\n"); return bad_args(); } seen_cap=true;
      if(parse_u64_strict(v,&tmp,1,1ull<<24)) return bad_args(); P.CAP=(int)tmp; continue; }
    if(name=="start"){ if(seen_start){ fprintf(stderr,"duplicate --start\n"); return bad_args(); } seen_start=true;
      if(parse_u64_strict(v,&tmp,0,~0ull)) return bad_args(); start_arg=v; continue; }
    if(name=="max-segments"){ if(seen_max){ fprintf(stderr,"duplicate --max-segments\n"); return bad_args(); } seen_max=true;
      if(parse_u64_strict(v,&tmp,1,~0ull)) return bad_args(); max_segments=tmp; continue; }
    if(name=="target"){ if(seen_t){ fprintf(stderr,"duplicate --target\n"); return bad_args(); } seen_t=true;
      target_hex=v; continue; }
    if(name=="salt"){ if(seen_s){ fprintf(stderr,"duplicate --salt\n"); return bad_args(); } seen_s=true;
      salt_hex=v; continue; }
    if(name=="ckpt"){ if(seen_ck){ fprintf(stderr,"duplicate --ckpt\n"); return bad_args(); } seen_ck=true;
      ckpt_dir=v; continue; }
    if(name=="expect-binary-sha256"){ if(seen_expect){ fprintf(stderr,"duplicate --expect-binary-sha256\n"); return bad_args(); } seen_expect=true;
      expect_sha=v; continue; }
    if(name=="prereg-sha256"){ if(seen_prereg){ fprintf(stderr,"duplicate --prereg-sha256\n"); return bad_args(); } seen_prereg=true;
      prereg_arg=v; continue; }
    if(name=="prereg-file"){ if(seen_prereg_file){ fprintf(stderr,"duplicate --prereg-file\n"); return bad_args(); } seen_prereg_file=true;
      prereg_file=v; continue; }
    if(name=="expect-device-arch"){ if(seen_darch){ fprintf(stderr,"duplicate --expect-device-arch\n"); return bad_args(); } seen_darch=true;
      P.dev_arch=v; continue; }
    if(name=="expect-device-uuid"){ if(seen_duuid){ fprintf(stderr,"duplicate --expect-device-uuid\n"); return bad_args(); } seen_duuid=true;
      P.dev_uuid=v; continue; }
    fprintf(stderr,"unknown option --%s\n",name.c_str()); return bad_args();
  }
  if(P.WAVE==0) P.WAVE=4294967296ull;
  if(P.CAP==0) P.CAP=4096;

  if(!seen_k||!seen_m||!seen_nb||!seen_n||!seen_seg||!seen_ck||!seen_t||!seen_s){
    fprintf(stderr,"usage: %s --k K --m M --nbytes NB --target hex --salt hex22 --n-batches N --seg-len L --ckpt DIR\n"
                   "          --expect-binary-sha256 HEX64 --prereg-sha256 HEX64 --prereg-file PATH\n"
                   "          [--wave W] [--cap C] [--start S] [--max-segments K]\n"
                   "          --expect-device-arch ARCH --expect-device-uuid HEX32   (formal 必填)\n"
                   "       %s ... --synthetic-unbound   (离线夹具/自测；不得用于正式证据)\n"
                   "       %s --selftest | --binary-sha256-only | --print-device\n",argv[0],argv[0],argv[0]);
    return bad_args();
  }
  P.target_hex=target_hex; P.salt_hex=salt_hex;
  if(P.NB*8!=P.K){ fprintf(stderr,"nbytes*8 (%d) != k (%d)\n",P.NB*8,P.K); return bad_args(); }
  if(parse_hex_strict(P.target_hex.c_str(),P.tgt,P.NB)!=P.NB) return bad_args();
  if(parse_hex_strict(P.salt_hex.c_str(),P.salt,22)!=22) return bad_args();
  if(P.WAVE==0||P.SEGLEN==0){ fprintf(stderr,"wave/seg-len must be >= 1\n"); return bad_args(); }
  if(P.SEGLEN % P.WAVE != 0){
    fprintf(stderr,"seg-len (%llu) must be a multiple of wave (%llu); tail segment may be shorter\n",
            (unsigned long long)P.SEGLEN,(unsigned long long)P.WAVE);
    return bad_args();
  }
  if(P.NBATCH==0){ fprintf(stderr,"n-batches must be >= 1\n"); return bad_args(); }
  if(P.NBATCH > (~0ull)/(unsigned long long)P.M){
    fprintf(stderr,"NBATCH*M overflows unsigned long long: NBATCH=%llu M=%d\n",
            (unsigned long long)P.NBATCH,P.M);
    return bad_args();
  }

  // R-5：绑定强制。正式路径必须同时给出预注册身份与预期二进制哈希；离线夹具必须显式声明
  // --synthetic-unbound，且该模式写进检查点与输出，不能冒充正式证据。
  if(!seen_synth && !seen_expect){
    fprintf(stderr,"REFUSED_BINDING_REQUIRED --expect-binary-sha256 is mandatory; use --synthetic-unbound only for offline fixtures\n");
    return bad_args();
  }
  if(!seen_synth && !seen_prereg){
    fprintf(stderr,"REFUSED_BINDING_REQUIRED --prereg-sha256 is mandatory; use --synthetic-unbound only for offline fixtures\n");
    return bad_args();
  }
  // R-13：正式路径必须给出预注册文件本身，程序自行计算摘要并与 --prereg-sha256 比对；
  // 只"记录调用方传入的摘要"不构成绑定。
  if(!seen_synth && !seen_prereg_file){
    fprintf(stderr,"REFUSED_BINDING_REQUIRED --prereg-file is mandatory on the formal path; use --synthetic-unbound only for offline fixtures\n");
    return bad_args();
  }
  P.bin_sha=read_self_sha();
  if(P.bin_sha.empty()){ fprintf(stderr,"REFUSED_SELF_HASH_UNREADABLE\n"); return 3; }
  if(seen_synth){
    P.binding_mode="synthetic_unbound";
    P.prereg_sha="synthetic";
    fprintf(stderr,"[binding] SYNTHETIC_UNBOUND self_sha256=%s (not evidence)\n",P.bin_sha.c_str());
  }else{
    P.binding_mode="prereg";
    std::string e=expect_sha;
    for(size_t i=0;i<e.size();i++) e[i]=(char)tolower((unsigned char)e[i]);
    if(e.size()!=64 || e!=P.bin_sha){
      fprintf(stderr,"REFUSED_BINARY_MISMATCH expected=%s actual=%s\n",e.c_str(),P.bin_sha.c_str());
      return 4;
    }
    std::string pr=prereg_arg;
    for(size_t i=0;i<pr.size();i++) pr[i]=(char)tolower((unsigned char)pr[i]);
    if(pr.size()!=64){ fprintf(stderr,"REFUSED_PREREG_FORMAT must be 64 hex chars\n"); return bad_args(); }
    for(size_t i=0;i<64;i++) if(hexval(pr[i])<0){ fprintf(stderr,"REFUSED_PREREG_FORMAT non-hex character\n"); return bad_args(); }
    std::string pre;
    if(read_text_file(prereg_file,pre)!=0){
      fprintf(stderr,"REFUSED_PREREG_UNREADABLE %s: %s\n",prereg_file.c_str(),strerror(errno));
      return 3;
    }
    std::string calc=sha256_bytes(pre.data(),pre.size());
    if(calc!=pr){
      fprintf(stderr,"REFUSED_PREREG_MISMATCH declared=%s computed=%s file=%s\n",
              pr.c_str(),calc.c_str(),prereg_file.c_str());
      return 4;
    }
    P.prereg_sha=calc;                    // 只有"实测摘要与声明一致"才写入绑定
  }

  // R-21：设备身份门。正式路径必须显式给出预期身份；先查设备并比对，然后才碰检查点。
  {
    P.vis_hip=di_env("HIP_VISIBLE_DEVICES");
    P.vis_rocr=di_env("ROCR_VISIBLE_DEVICES");
    P.vis_cuda=di_env("CUDA_VISIBLE_DEVICES");
    if(P.binding_mode=="prereg" && (!seen_darch || !seen_duuid)){
      fprintf(stderr,"REFUSED_DEVICE_BINDING_REQUIRED "
                     "--expect-device-arch and --expect-device-uuid are mandatory on the formal path\n");
      return bad_args();
    }
    if(seen_darch && P.dev_arch.empty()){
      fprintf(stderr,"REFUSED_DEVICE_BINDING_REQUIRED --expect-device-arch is empty\n"); return bad_args();
    }
    if(seen_duuid && !di_is_canon32(P.dev_uuid)){
      fprintf(stderr,"REFUSED_DEVICE_UUID_FORMAT --expect-device-uuid must be 32 lowercase hex, non-zero\n");
      return bad_args();
    }
    // 顺序承诺：选定设备 → 查询并核对 → 才创建检查点或启动扫描。
    {
      cudaError_t sel=cudaSetDevice(0);
      if(sel!=cudaSuccess){
        fprintf(stderr,"REFUSED_DEVICE_QUERY_FAILED cannot select device 0: %s\n",cudaGetErrorString(sel));
        return 3;
      }
    }
    DevIdentity d=query_device_identity(0);
    if(!d.ok){ fprintf(stderr,"REFUSED_DEVICE_QUERY_FAILED %s\n",d.note.c_str()); return 3; }
    if(!seen_darch) P.dev_arch=d.arch;                 // 合成夹具：以实测值为准，仍写入检查点绑定
    if(!seen_duuid) P.dev_uuid = d.uuid.empty()? std::string("-") : d.uuid;
    if(P.dev_arch!=d.arch){
      fprintf(stderr,"REFUSED_DEVICE_IDENTITY_MISMATCH arch expected=%s actual=%s\n",
              P.dev_arch.c_str(),d.arch.c_str());
      return 4;
    }
    if(P.dev_uuid!="-"){
      if(d.uuid.empty()){
        fprintf(stderr,"REFUSED_DEVICE_UUID_UNAVAILABLE %s\n",d.note.c_str()); return 3;
      }
      if(P.dev_uuid!=d.uuid){
        fprintf(stderr,"REFUSED_DEVICE_IDENTITY_MISMATCH uuid expected=%s actual=%s\n",
                P.dev_uuid.c_str(),d.uuid.c_str());
        return 4;
      }
    } else if(d.uuid!=""){                              // 合成夹具曾以 "-" 绑定，本次却拿得到 uuid：仍视为换了对象
      fprintf(stderr,"REFUSED_DEVICE_IDENTITY_MISMATCH recorded uuid unavailable, current=%s\n",d.uuid.c_str());
      return 4;
    }
  }

// ================= Phase 0：取锁（本程序在校验前唯一的写入点） =================
  // 事实边界（不许含糊）：本步会 (a) 必要时创建检查点目录，(b) 可能新建 .lock（O_CREAT）。
  // 所以不能声称"取锁不改变目录"——只能说：除这两项之外，Phase 1 全程不写、不改名、不删除。
  // C-03：这两个前态判断只用于打印 dir_created/lock_created，但探测失败曾被折叠成"不存在"，
  // 于是在日志里被写成"已新建"。改为三态：无法判定即拒绝，不输出可能错误的创建标记。
  int edir_probe=0, elock_probe=0;
  const PathState dir_state = path_state(ckpt_dir,&edir_probe);
  const PathState lock_state= path_state(ckpt_dir+"/.lock",&elock_probe);
  if(dir_state==PS_ERR){
    // 不新增标签：ENOTDIR / EACCES / ESTALE / EIO 对"能否把这里当检查点目录用"是同一个结论。
    // 与旧实现的差别只在时机与原因——旧代码继续走到 mkdir_p 才失败，且无法说明是哪种错误。
    fprintf(stderr,"REFUSED_CKPT_DIR_UNWRITABLE %s: %s (probe)\n",ckpt_dir.c_str(),strerror(edir_probe)); return 3;
  }
  if(lock_state==PS_ERR){
    fprintf(stderr,"REFUSED_LOCK_UNWRITABLE %s/.lock: %s (probe)\n",ckpt_dir.c_str(),strerror(elock_probe)); return 3;
  }
  const bool dir_preexisted  = (dir_state ==PS_PRESENT);
  const bool lock_preexisted = (lock_state==PS_PRESENT);
  if(mkdir_p(ckpt_dir)!=0){ fprintf(stderr,"REFUSED_CKPT_DIR_UNWRITABLE %s: %s\n",ckpt_dir.c_str(),strerror(errno)); return 3; }
  // 单写者互斥：必须在任何状态读取之前，否则两个进程会同时读到同一检查点
  int lockfd=open((ckpt_dir+"/.lock").c_str(),O_WRONLY|O_CREAT,0600);
  if(lockfd<0){ fprintf(stderr,"REFUSED_LOCK_UNWRITABLE %s\n",strerror(errno)); return 3; }
  if(flock(lockfd,LOCK_EX|LOCK_NB)!=0){ fprintf(stderr,"REFUSED_CONCURRENT another writer holds %s/.lock\n",ckpt_dir.c_str()); return 4; }
  {   // C-04：termination.log 的 fd 必须预开，handler 内不做 open
    int tf=open((ckpt_dir+"/termination.log").c_str(),O_WRONLY|O_CREAT|O_APPEND,0644);
    if(tf<0){ fprintf(stderr,"REFUSED_TERMLOG_UNWRITABLE %s\n",strerror(errno)); return 3; }
    g_term_fd=tf;
  }
  fprintf(stderr,"[phase0] lock acquired dir_created=%d lock_created=%d\n",
          dir_preexisted?0:1, lock_preexisted?0:1);

  Ckpt C{};                        // R-2：值初始化（含 std::string/std::vector，不得 memset）
  C.hp_bytes=0; C.hp_records=0; C.hp_sha=sha256_bytes("",0);
  C.planned=planned_segments(P);
  C.phase="idle"; C.phase_start=0;
  uint64_t ignored_uncommitted=0;
  size_t recovery_repairs=0;

  g_stage=1;   // C-02：本阶段任何创建/改名/删除都会触发 INTERNAL_ERROR 并以 9 退出
  // ================= Phase 1：只读校验（不写、不改名、不删除） =================
  // 任何拒绝都发生在本阶段，因此除 Phase 0 的两项外，拒绝时目录内容与进入时相同。
  // C-03：ckpt.json 探测失败曾被当作"没有检查点"，随后会走新目录分支——那等于在
  // 看不见既有状态的情况下从头重扫。这是本类折叠点里后果最重的一处，必须拒绝。
  int eck=0; PathState ck_state=path_state(ckpt_dir+"/ckpt.json",&eck);
  if(ck_state==PS_ERR){
    fprintf(stderr,"REFUSED_CKPT_PROBE_FAILED path=ckpt.json: %s\n",strerror(eck)); return 3;
  }
  bool has_ckpt=(ck_state==PS_PRESENT);
  if(!has_ckpt){
    long long hs=0; int ehs=0;
    int hsr=stat_regular_size(ckpt_dir+"/hits.jsonl",&hs,&ehs);
    if(hsr==-1){ fprintf(stderr,"REFUSED_HITS_PROBE_FAILED %s\n",strerror(ehs)); return 3; }
    if(hsr==-2){ fprintf(stderr,"REFUSED_HITS_NOT_REGULAR path=hits.jsonl\n"); return 3; }
    if(hs>0){ fprintf(stderr,"REFUSED_ORPHAN_HITS hits.jsonl exists without ckpt.json\n"); return 4; }
    if(seen_start && start_arg!="0"){
      fprintf(stderr,"REFUSED_START_WITHOUT_CKPT --start %s requires an existing checkpoint\n",start_arg.c_str());
      return 4;
    }
    // 新目录：初始检查点推迟到 Phase 2 才写，避免"日志损坏被拒但已落盘"的半状态
  }else{
    std::string why;
    int lr=ckpt_load(ckpt_dir,P,&C,&why);
    if(lr==-2){ fprintf(stderr,"REFUSED_PARAM_MISMATCH %s\n",why.c_str()); return 4; }
    if(lr==-3){ fprintf(stderr,"REFUSED_CKPT_UNREADABLE %s\n",why.c_str()); return 3; }
    if(lr==-4){ fprintf(stderr,"REFUSED_DEVICE_BINDING_MISMATCH %s\n",why.c_str()); return 4; }
    if(lr!=0){ fprintf(stderr,"REFUSED_CKPT_CORRUPT %s\n",why.c_str()); return 4; }
    if(seen_start){
      unsigned long long s_ull=0;
      if(parse_u64_strict(start_arg.c_str(),&s_ull,0,~0ull)) return bad_args();
      uint64_t s=(uint64_t)s_ull;
      if(s!=0 && (!C.seg_count || s!=C.en[C.seg_count-1])){
        fprintf(stderr,"REFUSED_START_MISMATCH --start %llu does not equal checkpoint end\n",(unsigned long long)s);
        return 4;
      }
    }
  }

  // 命中前缀：只校验；是否隔离留到 Phase 2 决定
  uint64_t hits_size=0;
  bool tail_pending=false;
  {
    // C-03：原写法 file_size()<0 时直接把 sz 置 0，等于把"读不到"折叠成"空文件"，
    // 随后会命中 REFUSED_PREFIX_SHORT——标签指着"文件太短"，真实原因是访问失败。
    long long sz=0; int ehz=0;
    int hzr=stat_regular_size(ckpt_dir+"/hits.jsonl",&sz,&ehz);
    if(hzr==-1){ fprintf(stderr,"REFUSED_HITS_PROBE_FAILED %s\n",strerror(ehz)); return 3; }
    if(hzr==-2){ fprintf(stderr,"REFUSED_HITS_NOT_REGULAR path=hits.jsonl\n"); return 3; }
    hits_size=(uint64_t)sz;
    if(hits_size < C.hp_bytes){
      fprintf(stderr,"REFUSED_PREFIX_SHORT file=%llu recorded=%llu\n",
              (unsigned long long)hits_size,(unsigned long long)C.hp_bytes);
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
    tail_pending = hits_size > C.hp_bytes;
  }

  // 事件日志：只解析。两份日志的完整性都在此判完，且都发生在任何写入之前——
  // 因此"存在未提交尾部 + 修复日志损坏"这种组合会被整体拒绝，而不是先隔离再失败。
  bool rec_log_torn=false;
  {
    std::vector<RecEntry> ents; uint64_t good=0; std::string torn,lerr;
    int ls=scan_event_log(ckpt_dir+"/recovery.log",&ents,&good,&torn,&lerr);
    if(ls==-2){ fprintf(stderr,"REFUSED_RECOVERY_LOG_UNREADABLE %s\n",lerr.c_str()); return 3; }
    if(ls==-1){ fprintf(stderr,"REFUSED_RECOVERY_LOG_CORRUPT %s\n",lerr.c_str()); return 4; }
    if(ls==1){
      if(!tail_pending){
        // 残缺但没有待隔离尾部：无法判断截断是否完成，拒绝自动继续
        fprintf(stderr,"REFUSED_RECOVERY_LOG_TORN trailing partial line without pending tail\n");
        return 4;
      }
      rec_log_torn=true;            // 由 Phase 2 的隔离流程先保留残缺字节再修
    }
    std::vector<RecEntry> reps; std::string rerr;
    int rs=scan_repair_log(ckpt_dir+"/recovery_repairs.log",&reps,&rerr);
    if(rs==-2){ fprintf(stderr,"REFUSED_REPAIR_LOG_UNREADABLE %s\n",rerr.c_str()); return 3; }
    if(rs!=0){
      // 修复日志损坏时无论有无待隔离尾部都拒绝：既不能信任历史计数，也不能在其后追加。
      fprintf(stderr,"REFUSED_REPAIR_LOG_CORRUPT %s%s\n",rerr.c_str(),
              tail_pending?"（同时存在未提交尾部：本次不隔离、不修复，目录保持进入时的状态）":"");
      return 4;
    }
    recovery_repairs=reps.size();
  }

  uint64_t run_start = (C.seg_count>0)? C.en[C.seg_count-1] : 0;
  const bool interrupted_at_load = (C.phase=="scanning");
  if(interrupted_at_load){
    fprintf(stderr,"[recovery] previous run died inside segment starting at %llu\n",
            (unsigned long long)C.phase_start);
  }
  // R-3：历史下界标志来自检查点，不能被本次启动的局部判定覆盖为"精确"
  bool lower_bound = interrupted_at_load || tail_pending || (C.spent_lb!=0);
  if(lower_bound) C.spent_lb=1;
  const bool resume_rescan = interrupted_at_load || tail_pending;
  // R-1：本进程启动时的已提交命中数。全局 CAP 判据用它加设备累计值，避免重复计入本进程前几段。
  const uint64_t committed_base = C.hp_records;

  fprintf(stderr,"[phase1] validation ok has_ckpt=%d tail_pending=%d rec_log_torn=%d hits_bytes=%llu\n",
          has_ckpt?1:0, tail_pending?1:0, rec_log_torn?1:0, (unsigned long long)hits_size);

  g_stage=2;
  // ================= Phase 2：恢复性写入（顺序固定，失败即退出） =================
  // 2.1 归档陈旧未提交进度；2.2 新目录写初始检查点；2.3 隔离未提交尾部并修日志。
  // 注意：本阶段会真实改动目录；若中途失败（磁盘满、权限等），可能留下部分状态。
  // 幂等性靠三处保证：隔离文件按摘要比对、事件按摘要去重、截断按记录前缀做。
  {
    std::string why;
    // C-04：上一轮被信号终止留下的 ckpt.json.tmp 不静默覆盖，改名保留并记账。
    {
      const std::string tmp=ckpt_dir+"/ckpt.json.tmp";
      int et=0; ProbeKind kt=probe_kind(tmp,&et);
      if(kt==PK_ERR){
        fprintf(stderr,"REFUSED_CKPT_TMP_PROBE_FAILED %s\n",strerror(et));
        close(lockfd); return 3;
      }
      if(kt==PK_DIR||kt==PK_OTHER){
        fprintf(stderr,"REFUSED_CKPT_TMP_NOT_REGULAR kind=%s\n",probe_kind_name(kt));
        close(lockfd); return 3;
      }
      if(kt==PK_REG){
        long long sz=file_size(tmp);
        std::string stamp=utc_now();
        for(size_t i=0;i<stamp.size();i++) if(stamp[i]==':'||stamp[i]=='/') stamp[i]='-';
        std::string dst=tmp+".stale_"+stamp;
        guard_write("preserve_stale_ckpt_tmp");
        if(rename(tmp.c_str(),dst.c_str())!=0){
          fprintf(stderr,"REFUSED_CKPT_TMP_PRESERVE_FAILED %s\n",strerror(errno));
          close(lockfd); return 3;
        }
        if(fsync_dir(ckpt_dir)!=0){
          fprintf(stderr,"REFUSED_CKPT_TMP_PRESERVE_FSYNC_FAILED %s\n",strerror(errno));
          close(lockfd); return 3;
        }
        // 注意：recovery.log 的每一行必须是 quarantine_tail 记录（parse_rec_line 严格），
        // 本事件不属于隔离记录，写入其中会被 Phase 2 末尾的"写完再只读复核"拒绝
        // （实测即为 REFUSED_RECOVERY_LOG_INCONSISTENT_AFTER_WRITE）。故单独记入 stale_tmp.log，
        // 该文件不参与任何校验，仅作审计流水。
        char ev[600];
        snprintf(ev,sizeof(ev),"{\"ev\":\"stale_tmp_preserved\",\"file\":\"ckpt.json.tmp\",\"as\":\"%s\",\"bytes\":%lld}\n",
                 dst.c_str(),sz);
        if(write_all_fsync(ckpt_dir+"/stale_tmp.log",std::string(ev),true)!=0){
          fprintf(stderr,"REFUSED_CKPT_TMP_PRESERVE_LOG_FAILED %s\n",strerror(errno));
          close(lockfd); return 3;
        }
        fprintf(stderr,"[phase2] stale ckpt.json.tmp preserved as %s bytes=%lld\n",dst.c_str(),sz);
      }
    }
    int ar=archive_stale_progress(ckpt_dir,&why);
    if(ar!=0){
      if(ar==-2) fprintf(stderr,"REFUSED_STALE_PROGRESS_NOT_REGULAR %s\n",why.c_str());
      else       fprintf(stderr,"REFUSED_STALE_PROGRESS_ARCHIVE %s\n",why.c_str());
      close(lockfd);
      return 3;
    }
    if(!has_ckpt){
      if(ckpt_store(ckpt_dir,P,C,&why)!=0){ fprintf(stderr,"REFUSED_CKPT_INIT_WRITE_FAILED %s\n",why.c_str()); return 3; }
    }
    if(tail_pending){
      if(quarantine_tail(ckpt_dir,C.hp_bytes,hits_size,&ignored_uncommitted,&why)!=0){
        fprintf(stderr,"REFUSED_QUARANTINE_FAILED %s\n",why.c_str()); return 3;
      }
      fprintf(stderr,"[recovery] quarantined %llu tail bytes, %llu complete records ignored\n",
              (unsigned long long)(hits_size-C.hp_bytes),(unsigned long long)ignored_uncommitted);
    }
  }
  // 2.4 写入之后重新只读统计事件（隔离可能追加了事件），并重算下界标志
  {
    std::vector<RecEntry> ents; uint64_t good=0; std::string torn,lerr;
    int ls=scan_event_log(ckpt_dir+"/recovery.log",&ents,&good,&torn,&lerr);
    if(ls!=0){ fprintf(stderr,"REFUSED_RECOVERY_LOG_INCONSISTENT_AFTER_WRITE %s\n",lerr.c_str()); return 4; }
    uint64_t ev=0,ig=0;
    summarize_rec_log(ents,&ev,&ig);
    C.q_events=ev; C.ignored=ig;
    std::vector<RecEntry> reps; std::string rerr;
    int rs=scan_repair_log(ckpt_dir+"/recovery_repairs.log",&reps,&rerr);
    if(rs!=0){ fprintf(stderr,"REFUSED_REPAIR_LOG_INCONSISTENT_AFTER_WRITE %s\n",rerr.c_str()); return 4; }
    recovery_repairs=reps.size();
    lower_bound = lower_bound || (ignored_uncommitted>0);
    if(lower_bound) C.spent_lb=1;
    fprintf(stderr,"[phase2] recovery writes done q_events=%llu ignored=%llu repairs=%llu\n",
            (unsigned long long)C.q_events,(unsigned long long)C.ignored,
            (unsigned long long)recovery_repairs);
  }
  // 2.5 恢复性写入的结果必须立刻落盘。否则一旦后续段失败、或区间已在本进程之前完成而提前返回，
  //     检查点会继续声称 quarantine_events=0 / spent_lower_bound=0，与 recovery.log 的实际内容矛盾。
  if(has_ckpt && (tail_pending || rec_log_torn || ignored_uncommitted>0)){
    std::string why;
    if(ckpt_store(ckpt_dir,P,C,&why)!=0){
      fprintf(stderr,"REFUSED_RECOVERY_STATE_PERSIST %s\n",why.c_str());
      return 3;
    }
    fprintf(stderr,"[phase2] recovery state persisted q_events=%llu ignored=%llu spent_lower_bound=%d\n",
            (unsigned long long)C.q_events,(unsigned long long)C.ignored,(int)C.spent_lb);
  }

  g_stage=3;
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
  auto release_all=[&](){
    cudaFree(d_salt); cudaFree(d_tgt); cudaFree(d_buf); cudaFree(d_var);
    cudaFree(d_hits); cudaFree(d_hash); cudaEventDestroy(t0); cudaEventDestroy(t1);
    free(hits); free(vars); close(lockfd);
  };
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
      if(ckpt_store(ckpt_dir,P,C,&w2)!=0){ fprintf(stderr,"REFUSED_CKPT_STORE_FAILED phase=scanning %s\n",w2.c_str()); return 3; } }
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
      { std::string pw;
        if(progress_store(ckpt_dir,seg_start,seg_end,batch0-seg_start,waves,&pw)!=0){
          fprintf(stderr,"REFUSED_PROGRESS_STORE_FAILED %s\n",pw.c_str());
          release_all(); return 3;
        } }
    }
    unsigned long long H=0,Hh=0;
    CUDA_CHECK(cudaMemcpy(&H,d_hits,8,cudaMemcpyDeviceToHost));
    CUDA_CHECK(cudaMemcpy(&Hh,d_hash,8,cudaMemcpyDeviceToHost));
    // R-1 判据①：设备缓冲是否被截断。kernel 只在 pos<cap 时写记录，H>CAP 说明 host 缓冲里的记录已不全，
    // 此时既不能当真值也不能去重补救，直接拒收。
    if(H>(unsigned long long)CAP){
      fprintf(stderr,"REFUSED_HITS_CAP_BUFFER_OVERFLOW dev_hits=%llu cap=%d segment=[%llu,%llu)\n",
              H,CAP,(unsigned long long)seg_start,(unsigned long long)seg_end);
      C.phase="idle";
      { std::string w3;
        if(ckpt_store(ckpt_dir,P,C,&w3)!=0){
          fprintf(stderr,"REFUSED_CKPT_STORE_FAILED phase=idle after=CAP_OVERFLOW %s\n",w3.c_str());
          release_all(); return 3;
        } }
      fprintf(stderr,"[cap] segment hits not appended; committed range not advanced (phase reset to idle)\n");
      release_all(); return 5;
    }
    // R-1 判据②：全局上限 = 启动时已提交量 + 本进程累计命中。不能用 hp_records（它已含本进程前几段的提交）
    if((uint64_t)committed_base+(uint64_t)H>(uint64_t)CAP){
      fprintf(stderr,"REFUSED_HITS_CAP committed_base=%llu this_process=%llu grand_total=%llu cap=%d segment=[%llu,%llu)\n",
              (unsigned long long)committed_base,H,
              (unsigned long long)((uint64_t)committed_base+(uint64_t)H),CAP,
              (unsigned long long)seg_start,(unsigned long long)seg_end);
      C.phase="idle";
      { std::string w3;
        if(ckpt_store(ckpt_dir,P,C,&w3)!=0){
          fprintf(stderr,"REFUSED_CKPT_STORE_FAILED phase=idle after=CAP_TOTAL %s\n",w3.c_str());
          release_all(); return 3;
        } }
      fprintf(stderr,"[cap] segment hits not appended; committed range not advanced (phase reset to idle)\n");
      release_all(); return 5;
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
    if(hits_append(ckpt_dir,seg)!=0){ fprintf(stderr,"REFUSED_HITS_APPEND_FAILED %s\n",strerror(errno)); return 3; }
    // K-009：新文件的旧长度前缀必须仍匹配旧摘要（只追加，不重写）
    if(old_bytes>0){
      std::string h;
      if(sha256_file_prefix(ckpt_dir+"/hits.jsonl",old_bytes,&h,NULL)!=0){ fprintf(stderr,"REFUSED_PREFIX_RECHECK_UNREADABLE\n"); return 3; }
      if(h!=C.hp_sha){ fprintf(stderr,"REFUSED_PREFIX_REWIND old prefix changed\n"); return 4; }
    }
    {
      std::string h; uint64_t sz=0;
      if(sha256_file_prefix(ckpt_dir+"/hits.jsonl",(uint64_t)-1,&h,&sz)!=0){ fprintf(stderr,"REFUSED_HITS_HASH_FAILED\n"); return 3; }
      C.hp_sha=h; C.hp_bytes=sz; C.hp_records=old_records+delta;
    }
    C.st.push_back(seg_start); C.en.push_back(seg_end);
    C.spent.push_back(executed_delta);
    uint64_t resc=0;
    if(first_seg_of_resume && resume_rescan){
      // R-3：被中断的那一段整体重扫；首段中断（run_start==0）同样计入，不再被 run_start>0 漏掉
      resc=seg_end-seg_start;
    }
    first_seg_of_resume=false;
    C.resc.push_back(resc);
    C.seg_count++;
    guard_write("unlink_progress");
    unlink((ckpt_dir+"/progress.json").c_str());   // 该段已提交，未提交进度不再成立
    C.batches_valid += seg_end-seg_start;
    C.hashes_spent += executed_delta;
    C.rescanned += resc;
    C.phase="idle";
    if(ckpt_store(ckpt_dir,P,C,NULL)!=0){ fprintf(stderr,"REFUSED_CKPT_STORE_FAILED phase=segment_commit\n"); return 3; }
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
  // R-4：与"本次启动实际计算量"配对的是"本次启动的名义量"，不能再拿全区间名义量相减
  const unsigned long long batches_this_run=(unsigned long long)(seg_start-run_start);
  const unsigned long long nominal_this_run=batches_this_run*(unsigned long long)P.M;
  const unsigned long long saved_this_run=(nominal_this_run>=executed_this_run)? (nominal_this_run-executed_this_run):0ull;
  const bool complete = (seg_start>=P.NBATCH);

  printf("{\"schema\":\"pqb-s5-run/v3.5\",\"tool\":\"s5_budget_v3.5\",\"binary_sha256\":\"%s\",\n",P.bin_sha.c_str());
  printf("\"binding_mode\":\"%s\",\"prereg_sha256\":\"%s\",\"binary_bound\":%d,\n",
         P.binding_mode.c_str(),P.prereg_sha.c_str(),(P.binding_mode=="prereg")?1:0);
  printf("\"k\":%d,\"m\":%d,\"nbytes\":%d,\"start\":%llu,\"n\":%llu,\n",
         P.K,P.M,P.NB,(unsigned long long)run_start,(unsigned long long)(seg_start-run_start));
  printf("\"range_total_batches\":%llu,\"range_scanned_batches\":%llu,\"covered_end\":%llu,\"range_complete\":%d,\n",
         (unsigned long long)P.NBATCH,(unsigned long long)C.batches_valid,
         (unsigned long long)seg_start,complete?1:0);
  printf("\"hits_total\":%llu,\"hits_saved\":%llu,\"hits_dropped\":%llu,\"hits_committed\":%llu,\n",
         (unsigned long long)C.hp_records,(unsigned long long)C.hp_records,0ull,(unsigned long long)C.hp_records);
  printf("\"hashes_nominal\":%llu,\"hashes_nominal_this_run\":%llu,\"hashes_actual\":%llu,\"hashes_saved\":%llu,\n",
         nominal,nominal_this_run,executed_this_run,saved_this_run);
  printf("\"hashes_actual_spent\":%llu,\"hashes_actual_spent_is_lower_bound\":%llu,\"rescanned_batches\":%llu,\n",
         (unsigned long long)C.hashes_spent,(unsigned long long)C.spent_lb,(unsigned long long)C.rescanned);
  printf("\"ignored_uncommitted_records\":%llu,\"quarantine_events\":%llu,\"dup_removed\":0,\n",
         (unsigned long long)C.ignored,(unsigned long long)C.q_events);
  // R-15：名字必须准确——校的是预注册文件的字节摘要，不是预注册内容；
  // 内容级校验由受审启动器负责（见 s5_launcher.py）。
  printf("\"recovery_log_repairs\":%llu,\"prereg_bytes_verified\":%d,\n",
         (unsigned long long)recovery_repairs,(P.binding_mode=="prereg")?1:0);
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