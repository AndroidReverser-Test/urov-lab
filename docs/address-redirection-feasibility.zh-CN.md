# UROV-Z：读取地址重定向与原指令重试的可行性

分析日期：2026-11-15，Asia/Shanghai。源码基线：当前工作树 `9e3e075`，KPM 版本 1.2.5。阅读了当前实现文章、原理文章、设计契约顶部修订、1.2.5 审计和历史性能分析，并核对关键实现；本文不是整个模块的完整安全审计。

本文保留上述历史基线的分析与行号；当前读取实现见 [2026-12-01 重构记录](load-emulation-refactor-2026-12-01.zh-CN.md)。

**结论：修改保存的基址寄存器、保持 PC 不变，能够让 CPU 重试原 load 并从另一地址取值；但“只改地址，然后放任程序继续执行”不能作为当前 all-callers 读取覆盖的通用替代方案。** 普通指令不会自动恢复被借用的地址寄存器。若补充用户态可读影像、原生单步和状态修复，可实现受限重放后端，但需要新的生命周期协议，也没有已验证的性能优势。

当前连接设备是 Pixel 6 / oriole、Android 16、AArch64、Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739`、4096 字节页。设备管理入口的 root 已确认可用，检查时 KPM 数量为 0。本次只运行独立用户态机制实验，未加载或修改 KPM，也没有重跑历史 App 回归。设备管理凭据不写入本文或测试文件。

**当前框架实际如何工作**

| 层次 | 核对到的实现 | 对本方案的影响 |
| --- | --- | --- |
| 模块与控制 | `module/urov_z.c:12` 声明 1.2.5；`backend.c:4866` 的 prctl hook 检查 ABI/MAC；`dispatch` 分派注册、更新和注销。全局一个 owner-mm 会话 | kpatch 管理密钥与应用 API 模块密钥是两个入口；重定向不能省去 mm 所有权校验 |
| 注册 | `validate_target_vma` 要求整页、文件背书、RX 且非 W，并排除特殊映射；`do_register` 复制影像和记录映射身份 | 不是给任意用户指针安装覆盖 |
| 影像 | 默认 RX 每页为 `image / spare / snapshot` 三页；snapshot 是注册时的真实字节，image 是 snapshot 加替代窗口 | `fake_addr` 是复制来源，不是长期保留、可以直接用于重试的映射 |
| 权限陷阱 | `ap_arm_pages` 清 `PTE_USER`，保留原输出物理页和执行许可；原生 PTL 内修改并做 TLBI | 取指沿真实映射；受管 EL0 数据访问进入异常 |
| 直接读取 | `uz_abort_before → uz_fetch_insns → uz_emulate_load → commit_model` | 当前主路径在内核完成指令效果，随后 PC 加 4 |
| 内核代读 | remote-VM 返回缓冲覆盖；readv 的 remote GUP/PIN 和 fast GUP 为受支持路径提供独立替代页 | 修改 EL0 读取指令不能取代这些 hook |
| 更新与释放 | 每页短锁保护复制/发布，spare 完整准备后交换；双 epoch 读者计数保护旧影像及会话寿命 | 现有读者生命周期以“内核内已经完成读取”为前提 |
| 映射与进程 | 跟踪 mprotect、unmap、remap、refault 和 fork 子快照；默认 RX 观察到可写化/受监测写入后退役 | 增加用户影像映射后，这些生命周期也必须覆盖新映射 |

关键源码：[注册及影像布局](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L4516)、[AP 安装](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L1357)、[原生页表访问](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/pt_access.h#L116)、[PTE 修改与 TLBI](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/pt_leaf.h#L19)。Linux 6.1 的 `PAGE_EXECONLY` 与 `PAGE_READONLY_EXEC` 定义也显示了本实现使用的 `PTE_USER` 区别；应结合模块的运行时准入条件理解，不能推广到任意 ARM 配置。[Linux pgtable-prot.h](https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/pgtable-prot.h)

异常入口只接管预期的 AArch64 EL0 data abort：EC=0x24、level-3 permission FSC=0x0f，并检查 FAR 有效性、mm、受管页及映射身份。真实 PROT_NONE、错误映射或不属于模块的 fault 不能直接提供 image。

`uz_fetch_insns` 读取真实指令：受管页使用 native snapshot，其余位置 nofault 取指，不能从替代 image 解释 CPU 正在执行的 opcode。`uro_decode` 算出有效地址、总宽度、目的寄存器、符号扩展和 writeback；后端取齐最多 64 字节。单页走快路径，跨页用 `read_range` 拼接受管影像与未受管邻页的原生字节。成功后才提交 GPR/FPSIMD 和 PC；不支持的受管读取产生失败记录及 SIGSEGV。

这里应阅读 [uz_emulate_load](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L3940)，而不是仅阅读较小的 `module/emulate.c` 测试模型。[uz_commit](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L1546) 明确处理写回并执行 `m->pc += 4U`。

`args->skip_origin=1` 的含义是跳过被 hook 的 Linux `do_mem_abort` 原函数，**不是自动跳过用户指令**。跳不跳用户指令由保存的 PC 决定。现有源码遇到 mmap trylock 竞争时就会保持寄存器和 PC 不变，让原指令重试，见 [backend.c:4136](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L4136)。Linux 异常返回代码从保存现场恢复通用寄存器、SP、ELR/PSTATE 后执行 ERET，没有独立的“下一次 load 地址”参数。[Linux entry.S](https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/entry.S)

**必须区分“修改地址”的四种含义**

| 修改对象 | 保留原 PC 重试的结果 |
| --- | --- |
| FAR_EL1、异常函数的 `far` 参数或报告字段 | 只是修改故障记录/处理输入，不能改变指令的寻址操作数；映射和寄存器不变时仍访问原地址 |
| 保存现场中的 Xn/SP/地址操作数 | 可以改变硬件有效地址；同时改变了程序可见的寄存器状态，必须证明其被正常覆盖或安排修复 |
| 原指令的编码，如 Rn/立即数字段 | 属于代码补丁：需要处理编码范围、可用寄存器、I-cache 同步、同一 PC 的并发执行和真实指令快照一致性；不是通用的两行重试改动 |
| 原 VA 的 PTE 输出物理页 | 会改变该映射下后续取指/数据访问看到的页。读指令本身可能位于目标页，其他线程也可能执行它；普通 PTE 不提供两个独立的取指/数据 PFN |

FAR 是故障地址记录，返回后指令按其真实寻址规则计算地址；Arm 对 FAR 的定义与 literal load 的 PC 相对寻址分别见 [FAR_EL1](https://developer.arm.com/documentation/102670/0300/AArch64-registers/AArch64-register-descriptions/AArch64-Generic-System-control-register-description/FAR-EL1--Fault-Address-Register--EL1-) 和 [A64 LDR literal](https://support.arm.com/documentation/ddi0596/2020-12/Base-Instructions/LDR--literal---Load-Register--literal--?lang=en)。本次用户态实验改的是 signal context 的故障报告字段，未执行 EL1 `MSR FAR_EL1`；它是上述寻址结论的辅助验证。

**最主要的阻碍：正确的读取值不等于正确的完整现场**

假设原程序执行：

```asm
ldr x2, [x9]        // 原 x9 = A
add x10, x9, #8     // 正常应得到 A + 8
```

异常时将保存的 x9 改为影像地址 B，再返回原 PC，第一条确实能读到 `*(uint64_t *)B`。但是第二条得到的是 `B + 8`。CPU 没有“执行这一条时临时借用 x9，然后自动恢复 A”的规则。无论原地等到下一次 fault，还是等到下一次 syscall，后面的指令都可能已经使用了错误指针。

前/后索引更不能简单恢复旧值：`ldr x2,[x9],#8` 与 `ldr x2,[x9,#8]!` 执行后应保留的基址是 **A+8**。硬件在重定向现场产生的是 **B+8**；恢复到 A 也不正确。恢复逻辑需要使用原现场解码得到的 writeback。

还存在这些寻址与指令边界：

- 对 `ldr x2,[x9,#16]`，若替代有效地址是 B+16，应令 x9=B；直接把 x9 设成 B+16 会再次加 16。普通立即数、以及偏移寄存器不与基址重合的形式，可以在检查后使用 `new_base = old_base + (new_EA - old_EA)`，但这不是所有编码通用的公式。
- register-offset 若 Rn 与 Rm 是同一个物理寄存器，修改它会同时改变基址和扩展/移位后的偏移，不能照搬上述公式。应解析依赖或拒绝此类重试。
- literal load 用 PC+imm，没有可重定向的普通基址；保持原 PC/原 opcode 时修改任意无关 GPR 都无效。当前解码器将 literal 的 `rn` 置为 31，而 SP 寻址也使用 31；新后端不能只看 `load.rn` 判断寻址类型，见 [decode.c:275](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/decode.c#L275)。
- SIMD 目的寄存器是 Vn，不会自然覆盖用于寻址的 Xn。由硬件完成向量装载确实省去该指令的向量结果组装，但仍需恢复地址现场。
- SP、带标签/认证的地址、特殊对齐、SVE/SME 多地址或 fault-first 等形态需要各自的证明；“硬件执行原指令”不等于可以跳过地址和访问范围解码。
- exclusive load、LL/SC、LSE 不是普通只读复制。替代影像页与原页不是同一存储位置，不能把影像上的监视器/原子效果当作原页上的效果；异常与单步还会影响独占状态。现有模块对此也有明确限制。

存在一个值得保留的窄例外：**无 writeback、无 exclusive 语义的 `ldr x9,[x9]`**。x9 本来就应该被读取结果覆盖，临时地址能被同一指令的正常目的写入消除。可以据此讨论特定指令优化，或明确允许源指针改变的协作调用接口；它不能证明任意读取点都可透明重定向，而且仍要解决影像寿命、异步信号等问题。

**当前存储结构也不能直接用于 EL0 重试**

`image` 来自 [uz_alloc_buffer](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L620) 管理的内核存储，普通 EL0 不能把这个内核虚拟地址作为合法读取源。需要在目标 mm 中建立独立、生命周期受控的用户可读映射；这条新路径必须处理权限、映射被修改、fork/exec/exit、以及与 SET 的一致性。注册时的用户 `fake_addr` 仅被复制，现有 API 没要求调用结束后保持该来源可用。

跨页也不能只调整一个指针。当前 RX arena 按 `image / spare / snapshot` 排列，两个相邻目标页的 image 并不相邻，见 [backend.c:4623](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L4623)。跨页访问可能是“第一页 image 尾部 + 第二页 image”，也可能是“第一页 image + 普通邻页原生内容”。重试前必须保证一个连续的用户地址窗口准确表示完整读取范围；不能让第二半读到 spare、错误邻页或意外可读的保护页。临时 scratch 复制可用于受限普通读，但不能据此保留任意共享内存/原子访问语义。

更容易遗漏的是 reader epoch：[uz_abort_before 的 out](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L4268) 在退出 hook 前就减少读者计数，因为当前实现已经完成字节读取和寄存器提交。如果改成返回 EL0 后才读取，保持这个退出动作会让 SET/注销误以为旧影像已经无人使用。

仅增加一次页引用也不够：[page_swap_image](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L1229) 会把旧 image 变成下一轮 spare；页没有释放，内容仍可能被重写。新方案需要延长“这一版内容”的寿命直到硬件读取完成，或提供独立不可复用的副本。不能跨用户态执行持有内核 spinlock/PTL，也不能用关中断等待用户指令完成。

**补齐之后，受限重放后端可以是什么样**

```mermaid
flowchart TD
    A[原地址读取触发权限异常] --> B[校验归属、解码地址和范围]
    B --> C{本次指令可重定向吗}
    C -->|否| D[继续现有软件模拟或既定失败行为]
    C -->|是| E[固定本次影像版本及用户可读窗口]
    E --> F[记录每线程恢复状态，修改地址操作数并启用单步]
    F --> G[保持原 PC 返回，硬件执行原 load]
    G --> H[单步完成异常：保留读取结果，修复基址或原写回值]
    H --> I[恢复原调试状态，释放读者引用，再继续 PC+4]
```

这套流程是**设计推论，尚未实现为 KPM 或实测**。首先可限制为：普通 A64 连续非原子读取、已知地址模式、非 SP、无标签、单页固定影像；其他形式继续现有处理。必须把完成、重试、失败/取消、信号递送、线程退出、调度迁移、SET/DEACTIVATE 与原有 ptrace/调试器单步状态纳入同一状态机。返回用户态前若先递送信号，信号帧不能无条件带出临时基址；若重试又 fault，也不能把别名地址直接作为原程序的故障语义。

当前源码有 `uz_replay_*`、`uz_step_*`、`uz_dbg_before` 和迁移处理可供参考，但它们用于写入重放/LLSC，不是通用 load 基址恢复设施。**`UROV_Z_NATIVE_STEP` 默认是 0**，普通 `build.ps1` 没有开启它；只有 debug 与 switch hook 都成功才形成 STEP 能力。见 [backend.c:47](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L47)、[hook 安装](https://github.com/AndroidReverser-Test/urov-lab/blob/9e3e075/module/backend.c#L6657)。因此不能把现有代码中的辅助函数当成已经可用、完整透明的实现。Linux 自己也有 task 单步状态、debug hook 与调试监视器管理，接入时需遵守其约定。[Linux debug-monitors.c](https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/debug-monitors.c)

用户态 trampoline 也是一种设计方向，但它改变执行 PC，需要处理 PC 相对语义、保留全部活跃寄存器、返回跳转以及信号/调试可见状态。复制一条指令并简单 `br x16` 并不自动保留原 x16。它同样属于独立后端工作，不能作为“无需解码/恢复”的捷径。

**本次真机验证及可复现材料**

测试以 shell UID 2000 运行，用自身 `PROT_NONE` 页和 `SA_SIGINFO` 异常现场模拟地址故障；修改保存的 X9 后保持 PC 不变，CPU 执行二进制中原有的 A64 指令。测试只改自身映射；未改模块、其他进程或系统配置。它验证指令重试和寄存器语义，不验证 KPM 的 AP trap、单步 hook、并发生命周期或性能。

| 观测项 | 实际结果 |
| --- | --- |
| 只改 signal context 的 fault_address | 同一原 PC 再次 fault |
| 普通 `LDR` | 读到影像值，后续指令看到影像基址 |
| `LDR #16` 正确修改基址 | 从影像 +16 读取 |
| 将影像有效地址直接写入 Rn | 偏移重复计算，读到影像 +32 |
| post-index | 读值正确，指针写回影像 +8 |
| pre-index | 读值正确，指针写回影像 +8 |
| `LDR X9,[X9]` | 正常目的写入覆盖临时基址 |
| `LDP` | 两个值正确，基址仍被改变 |
| `LDR Q0` | 向量值正确，基址仍被改变 |
| 跨页 `LDP` | 第二半来自别名邻页，不会自动选择原生邻页 |
| literal `LDR` | 改 X9 无效，原 PC 再次 fault |

输出为 `checks=11 failures=0`，含义是 **11 项观测符合预测**，不是“通用透明重定向方案通过 11 项测试”。

本地材料位于忽略目录，未加入发布产物：[C 源码](E:/KernelPatch/kpms/urov-lab/out/address-retry-20261115/retry_probe.c)、[汇编指令](E:/KernelPatch/kpms/urov-lab/out/address-retry-20261115/retry_probe.S)、[设备输出](E:/KernelPatch/kpms/urov-lab/out/address-retry-20261115/device-result.txt)、[复现脚本](E:/KernelPatch/kpms/urov-lab/out/address-retry-20261115/run.ps1)。构建使用 NDK 26.1.10909125、`-O2 -Wall -Wextra -Werror`，并反汇编核对测试指令。

**对当前工程的建议**

保留软件模拟作为普通读取主路径。如果目的在于补充某些向量指令，可以研究上述受限硬件重放作为 fallback，并先验证状态恢复；如果目的在于降低 CRC/大量读取开销，不应先假设单步重放更快。

普通成功路径的成本结构大致是：当前为“一次 data abort + 解码/读取/提交”；完整硬件重放为“一次 data abort + 地址准备 + 硬件 load + 一次单步异常 + 状态修复”。后者减少一些结果模拟，却保留第一轮 fault 并增加完成陷阱。二者实际耗时必须同负载比较，本次未做性能测量。仓库旧版本的历史扫描开销与优化倍数也不能当作新方案的基准。

最终判断是：**架构上允许原 PC 重试；无恢复的通用透明地址替换不成立；加上用户映射、完成通知与现场/生命周期管理后，有限指令集合可以实现，但不能当作现有模拟器的简单替换。**
