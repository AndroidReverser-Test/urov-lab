# 统一读取指令模拟：实现、覆盖范围与验证

初稿日期：2026-12-01；最终整理：2026-12-02。本文对应本次源码重构，模块版本仍为 **1.2.5**、用户态 ABI 仍为 **v1**，没有创建新 Release。框架的完整背景见 [1.2.5 技术博客](implementation-1.2.5.zh-CN.md)；本文聚焦读取指令的解码、取数和提交。

本次把分散的 GPR、SIMD 和结构读取收敛为同一个读取描述符和提交层，补齐单 lane、广播、非特权、RCpc2/RCpc3 有序读取，以及普通 App 的 TBI 数据指针。普通读取直接借用内核保存的寄存器数组，取消整套寄存器来回复制。内部描述符由 104 字节缩至 48 字节；同设备、同编译参数的最终解码微基准中位数由 11.5695 ns/条降至 9.2495 ns/条，减少约 20.1%。这个百分比只描述解码，不代表整个 KPM 异常路径的加速比。

## 1. 框架怎样形成读取覆盖

### 注册、执行与读取

[用户态库](../api/src/urov.c) 通过带认证的 `prctl` 请求执行 QUERY、REGISTER、SET_PAGE、STATUS 和 DEACTIVATE。[后端](../module/backend.c) 校验映射、页数和预算，将注册影像复制到内核缓冲，保存真实代码与映射身份，并通过原生页表锁路径修改目标叶 PTE 的 AP 属性。修改后的页仍供用户态取指执行，数据读取则触发权限异常。固定的 PAGE_AP / all-callers 策略覆盖符合条件的读取者，不需要逐一登记读取指令地址。

这里有两个相互独立的内容视图：执行和解码取指必须使用真实代码；读取结果来自注册影像及其未覆盖区域的原始内容。若读取指令本身也在受管页内，`uz_fetch_insns()` 通过真实代码视图取指，不能把替代影像当成指令解码。

```mermaid
flowchart TD
    R[REGISTER 校验映射并复制影像] --> P[修改目标页 AP 属性]
    P --> I[用户态取指：执行真实代码]
    P --> D[用户态数据读取：EL0 Data Abort]
    D --> V[核对 ESR、会话、VMA、映射身份和读权限]
    V --> F[从真实代码视图读取 opcode]
    F --> X[统一解码为 uro_load]
    X --> C[核对完整访问范围与 FAR]
    C --> B[完整取数到最多 64 字节暂存区]
    B --> G[提交目标 GPR 或 FPSIMD、写回基址、PC 加 4]
    G --> L[必要时继续原有 LL/SC 补偿]
```

### 异常入口和内存视图

`uz_abort_before()` 只接管符合条件的 AArch64 EL0 叶页权限异常，排除无效 FAR、页表遍历、外部异常和不支持的 syndrome 扩展。它持有会话读取引用，复核 VMA 的文件、页偏移、权限和当前映射身份，再进入 `uz_emulate_load()`。仅靠 FAR 或 ESR 中的目标寄存器信息不足以恢复一条指令，因此始终从真实 opcode 解码整个访问。

同页读取走 `page_view_mm()`，在已有页锁保护下取得稳定影像；跨页读取由 `read_range()` 按页分段，受管段使用对应父/子影像，普通邻页使用 nofault uaccess。所有段读取成功后才提交架构寄存器。跨页访问不承诺多页 SET 的整体原子快照，保持原有每页发布契约。

`/proc/pid/mem`、`process_vm_readv` 和 GUP 派生读取使用另一组内核代读 hook，把成功读取的对应范围替换为影像；这些路径不依赖本次 CPU 指令解码器。App 回归同时验证了直接读取和这些代读通道。

### 生命周期与加载器

默认 RX 策略下，受管映射变成可写或经受监测路径被写入后退役，恢复原生访问，后续 SET 返回 `ESTALE`。fork 子快照、mremap、munmap、缺页重建和读者 epoch 仍由原后端管理。本次没有重写这些机制。

KCLF 是可选的 SO 加载器，与读取模拟是独立职责；例如先由加载器和 Dobby 修改真实代码，再注册希望读取者看到的影像。本次提交也包含此前的 Dobby/KCLF memfd 分配、失败传播、TLS 和原理文档改动，背景及既有设备证据见 [映射生命周期](mapping-lifecycle.zh-CN.md)。最终验证使用完整 Diagnostics 构建和 `loader=off`；本轮重新构建集成库并运行 memfd 分配专项、21 组 KCLF 主机回归，没有重跑 SO 注入和 TLS 设备专项。

## 2. 重构前的成本与本次结构

| 原路径 | 本次实现 |
|---|---|
| 普通读取先复制 31 个 X 寄存器、SP、PC 和 PSTATE 到模型，末尾整套写回 | `uro_decode_load(opcode, regs->regs, regs->sp, pc, &load)` 直接借用输入；仅提交实际目标、基址写回和 PC |
| GPR 与 SIMD 按寻址形式重复解码，LDTR 失败后改 opcode 再试 | 按 immediate/register、literal、pair、exclusive/ordered、structure 家族分派；统一地址计算，直接识别合法 LDTR |
| 每次先尝试 LSE RMW，包括普通 LDR | 先解码纯读取；失败后才构建完整模型并进入原 RMW 后端 |
| GPR 逐字节移位拼值，模型与后端各有一份提交逻辑 | [load_exec.h](../module/load_exec.h) 共用固定宽度取值和提交，采用对齐及别名安全的常量长度 builtin memcpy |
| 普通 SIMD 与多结构各有提交循环 | 共用 vector commit，按连续、交织、lane、replicate 布局写入私有 FPSIMD 快照 |
| 大描述符、结构目的寄存器的动态下标写入 | 48 字节内部描述符、固定四槽目的寄存器；元素数以移位计算，避免该路径的除法和多余栈物化 |
| LL/SC 预扫描在普通读之前已拿到整套模型 | 只有确实找到前序 exclusive、需要反向恢复状态时才复制寄存器 |
| LL/SC 窗口可能提前执行本机不支持的可选读取 | 描述符记录 LOR/RCpc 版本；提前模拟时核对当前 CPU ID 字段，不吞掉原生 SIGILL |

生产实现集中在以下位置：

- [decode.h](../module/decode.h)：`uro_load` 是内部执行描述符，包含地址、读取字节数、目标、扩展规则、writeback 和向量布局，不属于 UAPI。
- [decode.c](../module/decode.c)：`uro_decode_load()` 只计算描述符，不读用户内存、不改寄存器，失败保持输出不变。旧 `uro_decode()` 保留为兼容包装。
- [load_exec.h](../module/load_exec.h)：`uro_load_commit_gpr()` 和 `uro_load_commit_vector()` 只消费成功描述符及完整字节暂存区，不再执行可失败的源内存访问。
- [load_address.h](../module/load_address.h)：区分架构指针与实际数据访存地址，处理 TBI 范围和 CPU 配置相关的有序读取对齐。
- [backend.c](../module/backend.c)：负责异常身份、权限、快照、内存顺序、FPSIMD 发布和 exclusive 补偿。
- [emulate.c](../module/emulate.c)：旧字节视图模型共用 GPR commit；因没有 FPSIMD、exclusive monitor 和内存顺序后端，明确拒绝这些类别。

没有新增动态分配、解码缓存或间接函数跳转表；实际 opcode 仍按原策略读取。原有 LL/SC 指令扫描缓存继续比较真实代码，不依赖新的缓存失效假设。

## 3. 指令覆盖

以下为 AArch64 little-endian 用户态、当前后端可接纳的普通内存映射。表中支持表示实现具备该语义，具体 CPU 特性和操作系统状态仍决定指令能否执行。

| 类别 | 指令与数据宽度 | 寻址和布局 |
|---|---|---|
| GPR 单寄存器 | LDRB/H、LDR W/X、LDRSB/SH 到 W/X、LDRSW | unsigned imm12、signed imm9、pre/post-index、寄存器偏移 |
| GPR 无缩放/非特权 | LDUR、LDTR 及 B/H/SB/SH/SW 变体 | signed imm9；LDTR 不写回，按 EL0 访问语义处理 |
| GPR literal | LDR W/X、LDRSW | PC-relative signed imm19 × 4 |
| GPR pair | LDP/LDNP W/X、LDPSW | signed imm7 × 元素宽度；LDP/LDPSW 的 offset、pre/post-index；LDNP offset |
| SIMD/FP 单寄存器 | LDR/LDUR B/H/S/D/Q | unsigned、unscaled、pre/post-index、寄存器偏移 |
| SIMD/FP literal/pair | LDR literal S/D/Q；LDP/LDNP S/D/Q | 对应 literal、pair 寻址 |
| AdvSIMD 多结构 | LD1 的 1–4 个寄存器，LD2/LD3/LD4 | 64/128 位目标、合法 B/H/S/D 排列；连续或解交织 |
| AdvSIMD 单 lane（新增） | LD1/LD2/LD3/LD4 `.B/.H/.S/.D` | 所有合法 lane，下标取决于元素宽度；只覆盖目标 lane |
| AdvSIMD 广播（新增） | LD1R/LD2R/LD3R/LD4R | B/H/S/D 元素广播至各个 64/128 位目标 |
| Exclusive | LDXR/LDAXR B/H/W/X、LDXP/LDAXP W/X | 自然对齐；描述符保留 exclusive 类型和 acquire，交由既有 LL/SC 后端处理 |
| Ordered（补齐） | LDAR/LDLAR、LDAPR 的 B/H/W/X 形式 | 无偏移基址；完成取数后执行 acquire barrier |
| RCpc unscaled（新增） | LDAPUR B/H/W/X、LDAPURSB/SH 到 W/X、LDAPURSW | signed imm9，无写回；FEAT_LRCPC2 |
| RCpc3 GPR（新增） | LDAPR W/X post-index；LDIAPP W/X | 固定 post-index；pair 支持无写回或固定 post-index |
| RCpc3 SIMD（新增） | LDAPUR B/H/S/D/Q；LDAP1 D lane 0/1 | LDAPUR signed imm9；LDAP1 保留其他 lane |

寄存器偏移统一支持 UXTW、SXTW、LSL/UXTX、SXTX，以及该数据宽度允许的缩放。修正了把负数 LSL/UXTX 偏移视作巨大正数而拒绝的问题。LD1–LD4 与 LD1R–LD4R 共用无写回、立即数 post-index 和寄存器 post-index，支持负寄存器偏移、合法 `Rm == Rn` 及 V31→V0 寄存器绕回。上述基址形式支持 X 寄存器和 SP；literal 保留 PC-relative 语义。

TBI 仅用于数据地址：在 `TCR_EL1.TBI0=1` 且 `SCTLR_EL1.TCF0=0` 时，忽略 bits 63:56，仍检查 bits 55:VA_BITS 和整个读取范围。无 tag 路径不增加系统寄存器读取。X/SP 的值及写回保留 tag；控制 ABI 和指令 PC 保持原地址契约。LL/SC 的保留地址、窗口访存及 native-step 比较使用同一归一化规则。

与纯读取相邻的 RMW 解码同步收紧：LDAPR 不会再误入 LDCLR；ST* 别名按 `Rt == 31` 识别，无结果寄存器时不错误启用 acquire；CAS/CASP 使用各自的固定编码位与 acquire/release 位，拒绝误落入的 LDXP。RMW 仍进入原有写入后端和 experimental 策略，不能据此推导任意跨线程原子性保证。

## 4. 必须保持的语义

1. **先完整取数，后提交。** 访问范围、FAR、邻页和 FPSIMD helper 检查成功后才改目的寄存器、基址和 PC。mmap 写者导致的 `EAGAIN` 保持现场并重试；不可支持的访问沿既有失败路径处理。
2. **符号和零扩展准确。** 窄值先按目标语义符号扩展；写 W 寄存器后 X 的高 32 位清零。GPR 的 Rt=31 丢弃结果；Rn=31 表示 SP，检查 SP 自身的 16 字节对齐。
3. **SIMD 布局准确。** B/H/S/D 与 64 位结构/广播清除目标高位；lane 形式保留目标 lane 外的完整 128 位。V31 是普通向量寄存器，不是零寄存器。FPSR/FPCR 及未涉及的 V 寄存器随原快照保留。
4. **writeback 读取旧操作数。** GPR 目的与写回基址冲突、pair 重复目的等受约束编码按拒绝策略处理。结构读取的 V 目的不会与 X 基址冲突。post-index 写回属于模 2^64 寄存器运算，可以产生未映射的结果指针；检查的是本次实际读取范围。pre-index 则检查偏移后的访问地址。旧 `uro_emulate()` 单页合成模型继续保留其更严格的写回范围契约；生产 PAGE_AP 与 LL/SC 读取使用上述架构语义。
5. **有序读取有实际屏障和对齐检查。** 在完整读取字节后执行 `dmb ishld`，再提交结果；对 RCpc/limited acquire 使用更强的顺序。非自然对齐时检查 FEAT_LSE2、SCTLR.nAA 和 SCTLR.A；LDIAPP 逐个目的元素检查 16 字节边界，LDAP1 按 8 字节 lane 检查。该屏障不把多页读取变为原子操作，也不代替既有 exclusive 补偿。
6. **exclusive 保留后端边界。** 异常会影响本地 monitor，不能只填入一个 LDXR 结果就声称完成原子序列。原有 LL/SC 扫描、窗口和 native step 继续处理这一问题；本次保留其限制，并回归长序列、CLREX 和间接跳转。
7. **提前模拟检查 CPU 特性。** 真正的读取权限异常已经证明 CPU 可以执行当前指令；LL/SC 窗口中的后续指令没有这个保证。LOR/RCpc1/2/3 的特性字节仍容纳在 48 B 描述符中。窗口遇到不支持的扩展时拒绝提前提交，让原生执行保留未定义指令异常。

## 5. 验证结果与证据边界

设备为 Pixel 6，内核 `6.1.134-android14-11-g66e758f7d0c0-ab13748739`，4 KiB 页。构建使用 Android NDK `26.1.10909125`。最终验证从暂存区导出全部待提交源码，再独立构建；确认设备没有驻留 KPM 后加载该 Diagnostics 产物，`loader=off`。

| 测试 | 最终结果 | 说明 |
|---|---|---|
| `load-test`，Linux/WSL ASan+UBSan 及 Android | 1,199,300 checks；1,000,000 随机编码；接受 62,885 个描述符 | 拒绝时输出不变、TBI/对齐/特性边界及提交内存安全；随机测试不替代语义 oracle |
| `load-device` 原生 CPU 对照 | 4,310 个汇编 fixture，37,602 次比较通过 | LLVM 汇编实际指令；三组地址 × tag 00/ab/ff；比较 X0–X7、SP、NZCV 和全部 32 个 V 寄存器 |
| `load-device --overlay` 真实 KPM | 37,602 次比较通过，136,518 次覆盖命中 | 普通页内、两受管页边界、受管/普通页边界；命中数还包括 libc 等读取，因此不等于矩阵比较数 |
| Literal 原生与 KPM | 分别 12 次比较通过 | W/X/LDRSW/S/D/Q，前向/后向 PC-relative；执行真实重定位指令 |
| libc / prefetch | 96 组通过 | memcpy、memmove、memcmp、memchr、strlen；非对齐、tagged、跨页及 PRFM/PRFUM |
| 不可读邻页 | 6 个预期故障通过 | post-index GPR pair 和 LD4 跨 PROT_NONE × 三种 tag，GPR/SIMD/SP/写回不变；正例阶段 failures=0 |
| 原 App | 73 checks，0 failures | 包含 API、CRC、libc、直接读、内核代读、fork、并发更新和缺页 |
| `lifecycle-device` | 606 个父进程断言通过 | 子快照、保护、移动、替换、并发发布与 RX 退役 |
| `perf-device` | LSE、DC ZVA、LL/SC-8192、tagged LL/SC、CLREX、间接跳转、代码变化、子视图及 1–256 页通过 | 另验证不支持的 LDAPUR 窗口保留原生 SIGILL 及前一读取结果；临时用 experimental，结束恢复 RX |
| `host_compat.sh` | 完整通过 | 核心 4,152、PTL 17,968、扫描 4,194,304 words，另含锁/预算/映射/ABI/窗口/RELRO/profile |
| 构建与 ELF | default、Diagnostics、OverlayOnly 全部成功 | KPM 为 AArch64 relocatable；新增 Android 测试工具的 16K LOAD/4K+16K RELRO 静态检查通过 |
| 同批 memfd / 集成改动 | 21 组 KCLF 主机套件、真实读取 bridge、KCLF memfd 故障测试通过；Dobby 两种分配器设备测试通过 | 集成三库及 Dobby 测试从暂存源码构建，并通过 ELF 检查；不是本轮注入验证 |

CPU 不支持的 **132 个 fixture** 在原生探测时收到 SIGILL，明确标记 `SKIP CPU`，没有计入 37,602 次比较：54 个 GPR LDAPUR 和 78 个 RCpc3 用例，均包括 X/SP 基址。对应解码、宽度、符号扩展、对齐和保留位有主机检查，但 **没有在支持 FEAT_LRCPC2/3 的设备上验证执行或覆盖**。测试只允许故障 PC 正好位于 fixture 的 SIGILL 被跳过；SIGSEGV、SIGBUS 和 runner 内异常均为失败。

SP fixture 使用独立汇编 runner，在目标 RX 地址作为 SP 时不向该地址压栈，并使用 alternate signal stack 捕获失败。屏障存在于实际后端代码，当前差分测试核对值和状态，没有进行多核 acquire/RCpc 内存模型 litmus 验证。4K/16K 主机模型和 ELF 检查也不等于 16K 内核实机通过。

最终本地日志在忽略目录 `out/load-push-verify/`：`host-final.log`、`device-model-final.log`、`device-final.log`、`app-final.log`、`lifecycle-final.log`、`perf-final.log`、`kclf-host-final.log`、`memfd-final.log`。这些记录不随源码自动分发。早期 `out/load-refactor/` 和 `out/load-app-coverage/` 的结果不作为最终产物的验证记录。

### 解码性能口径

`tests/load_bench.c` 分别链接重构前和最终 `decode.c/decode.h`，16 条共同支持的指令等权重复，校验和相同。两者均使用 `-O2 -mgeneral-regs-only -fno-builtin`，固定 Pixel 6 CPU6；按旧、新、新、旧顺序运行，每轮 4,000,000 次，共 7 轮，舍弃每次运行的前两轮预热。

| 指标 | 重构前 | 最终实现 |
|---|---:|---:|
| `sizeof(struct uro_load)` | 104 B | 48 B |
| 剩余 10 轮的中位数 | 11.5695 ns/条 | 9.2495 ns/条 |
| 剩余轮次的最小/最大值 | 11.536 / 11.585 ns | 9.220 / 9.293 ns |

固定 CPU affinity，没有锁定频率。原始日志为 `bench-{before,after}-{1,2}.log`，统计为 `benchmark-final.json`。基线为提交 `86a39955` 的 decoder；最终版包括 CPU 特性描述字段。此结果只比较相同工作集的解码；未测量整套异常路径的前后 A/B。异常进出、VMA 校验、影像锁、FPSIMD 保存/发布、LL/SC 扫描仍可能占主要成本。

## 6. 明确未覆盖的部分

- SVE/SME 的向量长度、predicate、gather、first-fault/non-faulting 和流式状态；已有活动 SVE/SME 的 FPSIMD 状态也保持保守拒绝。
- 带指针认证的 LDRAA/LDRAB；它们需要正确执行认证、密钥选择及失败行为。
- LS64 的 LD64B、MTE tag load、SVE/SME 状态及其他未列出的扩展；不能直接套用普通连续字节读取的语义。
- MTE tag checking、AArch32、big-endian EL0、带 tag 的控制 ABI/指令 PC、设备内存/MMIO 副作用与任意外部写入一致性。普通 TBI 数据读取支持不等于完整 MTE 支持。
- PRFM/PRFUM 是预取提示，没有本任务所需的读取结果；保留编码及不支持的类别不会伪装成普通 LDR。

扩大覆盖以明确可表达的 A64 GPR/FPSIMD 读取为边界，没有通过放宽 mask 将未知指令当成成功。

## 7. 构建与复现

从仓库根目录执行；`$KP_KEY` 由操作者提供设备管理凭据，不写入源码。项目测试密钥仍为 `test_config.h` 中的固定值。

```powershell
$NDK = 'D:\androidSDK\ndk\26.1.10909125'
.\build.ps1 -Ndk $NDK -OutDir out/load-push-verify/default
.\build.ps1 -Ndk $NDK -Diagnostics -OutDir out/load-push-verify/diagnostics
.\build.ps1 -Ndk $NDK -OverlayOnly -OutDir out/load-push-verify/overlay-only
.\tests\build.ps1 -Ndk $NDK
python tests/check_elf.py out/tests/load-test out/tests/load-device

adb push out/tests/load-test /data/local/tmp/urov-load-test
adb push out/tests/load-device /data/local/tmp/urov-load-device
adb shell chmod 755 /data/local/tmp/urov-load-test /data/local/tmp/urov-load-device
adb shell /data/local/tmp/urov-load-test
adb shell /data/local/tmp/urov-load-device
# 以下要求已加载对应项目测试密钥的 KPM，且没有活动会话
adb shell /data/local/tmp/urov-load-device --overlay
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z status
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z memory
```

```bash
# Linux/WSL，从仓库根目录执行
bash tests/host_compat.sh
```

模块加载、替换和生命周期/perf 专项命令见 [项目 README](../README.md) 与 [测试入口](../tests/README.md)。按项目已记录的热卸载限制，更换驻留 KPM 使用受控重启；不要在其他应用的活动会话中执行这组专项。

解码微基准可单独构建：

```powershell
$clang = Join-Path $NDK 'toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe'
& $clang --target=aarch64-linux-android26 -O2 -mgeneral-regs-only -fno-builtin `
  -I module tests/load_bench.c module/decode.c -o out/load-push-verify/bench-after
# 前版对照使用改动前独立保存的 decode.c/decode.h，其他参数和 harness 相同
adb push out/load-push-verify/bench-after /data/local/tmp/urov-bench-after
adb shell chmod 755 /data/local/tmp/urov-bench-after
adb shell taskset 40 /data/local/tmp/urov-bench-after
```

### 本地最终产物

| 相对路径 | 本次验证 |
|---|---|
| `out/load-push-verify/default/urov-z.kpm` | 默认完整构建通过 |
| `out/load-push-verify/diagnostics/urov-z.kpm` | 最终实际加载并执行上述设备回归 |
| `out/load-push-verify/overlay-only/urov-z.kpm` | 无 KCLF 构建通过 |

SHA-256（同时保存在 `out/load-push-verify/SHA256SUMS.txt`）：

```text
26ca6944c9938289eea26b10b692304f89e5191aabedff3650d1f2bc2852faa7  default/urov-z.kpm
16024d840daf413f1c519f5262f8a96b9fd08398121a5f54b55eeab6b826b72b  diagnostics/urov-z.kpm
0d04a4b74b14964c5df97be376ab21b7d8d11e3992eb54c1fc61791f0be19396  overlay-only/urov-z.kpm
```

产物使用暂存区导出至 `out/load-push-verify/source/` 的源码构建，并显式指定仓库外的 KernelPatch 头文件根目录。完整构建包含本次一并提交的 KCLF 改动。验证后模块保持驻留，读取会话 inactive、页数为零、缓冲占用为零、`writes=rx`、`loader=off`。编译产物仍放在忽略目录，未上传 Release 附件。

## 8. 编码核对参考

指令字段与未分配组合核对参考 [Arm A64 LDAPR 说明](https://support.arm.com/documentation/ddi0602/2024-03/Base-Instructions/LDAPR--Load-Acquire-RCpc-Register-?lang=en)、[Arm LD1 multiple structures 说明](https://support.arm.com/documentation/ddi0602/2021-06/SIMD-FP-Instructions/LD1--multiple-structures---Load-multiple-single-element-structures-to-one--two--three--or-four-registers-?lang=en)，并交叉查看 [QEMU A64 decoder](https://github.com/qemu/qemu/blob/master/target/arm/tcg/a64.decode) 与 [A64 translator](https://github.com/qemu/qemu/blob/master/target/arm/tcg/translate-a64.c)。实现与测试在本仓库维护，真实汇编 fixture 和 CPU 差分结果是本次执行语义的直接证据。

RCpc3 编码另与 [LLVM 汇编测试](https://github.com/llvm/llvm-project/blob/main/llvm/test/MC/AArch64/armv8.9a-lrcpc3.s) 核对；CPU 特性位使用 [Linux 系统寄存器定义](https://github.com/torvalds/linux/blob/master/arch/arm64/tools/sysreg)。有序读取对齐依据 [Arm SCTLR_EL1](https://support.arm.com/documentation/ddi0601/2026-09/AArch64-Registers/SCTLR-EL1--System-Control-Register--EL1-)；TBI 范围参考 [Linux tagged pointers](https://www.kernel.org/doc/html/latest/arch/arm64/tagged-pointers.html) 和 [Android tagged pointers](https://source.android.com/docs/security/test/tagged-pointers)。
