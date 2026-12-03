# UROV-Z 热路径与可靠性审计（2026-12-02）

本次基线为 `8ca180f`，模块版本保持 **1.2.5**，用户态 ABI 保持 **v1**。结论：现有 PAGE_AP 架构已经有较完整的指令模拟、原生页表锁、每页影像锁和生命周期管理，但子进程读取的扩展性仍明显落后于 owner；退役代码页的取指源还存在可复现的错误。本次修复该错误，并优化查找、LL/SC 准备和缓存。公开接口与指令覆盖范围不变。

## 实现如何协同

| 部分 | 当前实现与作用 |
|---|---|
| 控制入口 | `api/src/urov.c` 封装带 MAC 的 prctl；`uz_prctl_before()` 校验请求，`dispatch()` 串行处理 QUERY、REGISTER、SET、STATUS、DEACTIVATE。全局同时只有一个 owner mm 会话 |
| 注册 | `do_register()` 校验普通文件 RX 页、排序并拒绝重复地址，保留原始描述符编号；分配影像、spare、真实快照和 fork 预留；在原生页表锁下清除叶 PTE 的用户数据访问位，并执行 TLB 维护 |
| 执行视图 | CPU 继续执行真实代码；解码器也必须取得真实 opcode。活动受管页使用真实快照，退役页在本次修复后使用 native nofault 读取 |
| 直接读取 | 用户态数据读取触发 EL0 Data Abort。`uz_abort_before()` 校验 ESR/FAR、会话、VMA、映射身份、读权限和页状态；`uro_decode_load()` 计算完整访问；取齐所有字节后才提交 GPR/FPSIMD、基址写回及 PC |
| 内核代读 | `access_remote_vm` 后置覆盖服务 proc mem 等路径；process_vm_readv、fast-GUP 的适配在合法 GET/PIN 引用规则下提供影像页副本。这些路径不依赖普通 LDR 指令模拟 |
| 发布与回收 | 每页短锁保护完整缓冲复制；控制锁串行化 SET、映射修改和注销。读者 epoch 保持描述符、索引、影像和缓存的生命周期；旧索引必须等旧 epoch 排空后才能复用 |
| fork 与映射变化 | copy_mm 在子进程运行前复制 image/snapshot、保留子 mm；子进程具有独立地址、权限和退役状态。mremap/munmap/MAP_FIXED 更新对应描述符，子进程不跟随父 SET |
| 写入策略 | 默认 RX：变为可写或经受监测内核路径写入后退役，恢复 native 读写，旧注册不能继续 SET。experimental 保留已有 store/RMW/LLSC 实验语义与限制 |
| KCLF / Dobby | KCLF 负责 SO 的准备、映射、重定位、task_work 执行与清理；Dobby 改真实指令；UROV 注册先前保存的影像，负责读取覆盖。内部 `urov_z_read_current_real()` 保证加载器解析真实字节 |

```mermaid
flowchart LR
    A[REGISTER 校验与复制] --> B[原生 PTL 修改 AP]
    B --> C[CPU 执行真实代码]
    B --> D[数据读取权限异常]
    D --> E[会话和映射校验]
    E --> F[真实取指与统一解码]
    F --> G[完整读取影像]
    G --> H[提交寄存器与 PC]
    H --> I[需要时处理 LL/SC]
    J[proc / readv / GUP] --> K[对应内核代读 hook]
    K --> G
```

VMA 元数据保护、页表锁与影像锁分别解决不同对象的稳定性，不能为节省锁操作而相互替代；Linux 官方也区分这些保护范围，见 [Process Addresses](https://docs.kernel.org/mm/process_addrs.html)。本次未删除 VMA/PTL 校验，也未缓存裸 VMA/PTE 指针。

## 已修复的问题

### 退役代码页仍使用旧 opcode

旧 `uz_fetch_insns()` 只要查到描述符就读取 snapshot，没有判断 dead。RX 页通过 mprotect 或 proc mem 写入退役后，执行的已是新代码，但它对另一受管页的数据读取仍触发异常；模拟器会按旧 opcode 提交结果。

新增测试先注册两个页，将第一个页的 `LDRB W0,[X0]` 改为 `LDRH W0,[X0]`，读取第二个页中值为 0x61 的影像。预期 **0x6161**，基线实际为 **0x61**。owner/child × mprotect/proc 四个用例全部复现；修改后四个全部通过。活动受管页继续使用所属 mm 的真实快照，退役页改走 nofault，子进程 COW 不影响父页。

跨页 `read_range()` 也统一使用已有 `uz_mapping_matches()`，补齐缺少 pgoff 时的原始范围核对与偏移溢出检查，避免与异常入口的身份判定分叉。

### 子进程查找与重复解析

此前 owner 地址查找为二分，子进程却扫描最多 4,096 个 shadow 槽；每次指令读取、LL/SC 回溯和数据读取都可能执行该扫描。找到子描述符后，page_view_mm 和 GUP 路径还会按 mm/index 再遍历一次，虽然返回的描述符已经属于目标 mm。

新增 [shadow_index.h](../module/shadow_index.h)，以 `(mm, page_base)` 排序、二分查找，匹配后再核对描述符当前 base/gone。两个预分配表交替发布，沿用同一读者 epoch；fork 或子映射移动/退役后重建。事务期间遇到未发布的新地址仍允许稳定槽扫描，稳态的命中与未命中均为 **O(log S)**。相同虚拟地址在不同子进程中是不同 key。

读取、GUP 拷贝及已解析页的写入直接使用返回描述符的缓冲和锁。fork 创建槽改为串行追加，不再对每个新页重新搜索此前所有槽；写路径不再隐式创建子影像，影像只在 fork 事务中建立。

原始注册编号另有 `descriptor_slots` 逆映射：SET_PAGE 和按编号查询由 O(N) 降为 **O(1)**。它与描述符放在同一分配内，mremap 只改变地址索引，不改变编号和稳定槽。

### LL/SC 逐次开销

普通读取也要判断是否中断 exclusive 序列。旧代码在异常入口、读取模拟和准备函数三处各清零 1,208 字节的 uz_llsc。现在仅初始化一次 **88 字节控制前缀**；pending stores、寄存器模型和 FPSIMD 大块数据分别受 npend/win/fp_valid 约束，成功构造后才消费。原有 LL/SC、向量窗口和失败路径均需保持正确。

八槽负向指令证明缓存此前只服务 owner。现在也服务有引用保护的子 mm：key 保留 mm/PC，每次命中仍逐字比较真实代码，并复查此前失败的边界取指；不缓存寄存器相关的正向执行计划。代码变化使缓存失效，忙槽或分配失败仍走原始扫描。本次另外验证子进程通过 proc mem 修改 COW 指令后，旧负证明失效、父进程结果不变。

注册时仅初始化缓存元数据，不再清零约 **1 MiB** 的 saved/probe scratch。words=0 阻止未填充 payload 被读取，扫描成功后才发布有效长度。

## 性能测量

设备：Pixel 6 / Android 16 / Linux `6.1.134-android14-11-g66e758f7d0c0-ab13748739` / 4 KiB。NDK 26.1.10909125，普通完整构建、loader=off，前后相同编译参数与**同一个测试二进制**，固定 taskset 40（CPU6）。每条路径预热至少 100 ms，再跑 11 轮，每轮 8,192 次，舍弃前两轮；每进程取九轮中位数，独立运行三次，表中再取三次中位数。

short 为 CLREX; LDR；long 的读取前有包含 1,024 个 NOP 的负向 LL/SC 回溯范围，运行时分支跳过 NOP。计时包含循环、调用、异常和模拟成本，不包括 REGISTER/fork。每轮核对读取结果累加值。未锁定 CPU 频率，未做交错启动前后模块的统计试验，小幅变化不能视为适用于所有负载的稳定增益。

| 进程 | 页数 | 路径 | 基线 ns/次 | 修改后 ns/次 | 耗时减少 |
|---|---:|---|---:|---:|---:|
| owner | 1 | short | 408.053 | 381.068 | 6.61% |
| owner | 16 | short | 429.009 | 395.909 | 7.72% |
| owner | 256 | short | 452.285 | 424.191 | 6.21% |
| owner | 1 | long | 702.600 | 668.257 | 4.89% |
| owner | 16 | long | 729.839 | 693.997 | 4.91% |
| owner | 256 | long | 755.891 | 724.768 | 4.12% |
| child | 1 | short | 396.227 | 386.616 | 2.43% |
| child | 16 | short | 608.141 | 413.656 | 31.98% |
| child | 256 | short | 4420.946 | 453.790 | 89.74% |
| child | 1 | long | 8121.535 | 678.624 | 91.64% |
| child | 16 | long | 8712.868 | 713.656 | 91.81% |
| child | 256 | long | 21749.506 | 762.140 | 96.50% |

最大差异来自原本很慢的子进程路径，不能称为“所有读取加速 28 倍”。owner 本来已具备索引和缓存，优化空间较小。新索引的额外存储为 `2 * (8 + 24 * shadow_slots)` 字节，再分别按运行时页大小计入额度；编号逆映射为 `4 * page_count` 字节，与描述符一并取整。fork_copies=0 不分配子索引。预算不足时注册返回 ENOMEM 并释放全部部分分配，不在异常路径临时分配索引。

原始数据保存在忽略目录 `out/hotpath-20261202/`：`bench-warm-before-{1,2,3}.log`、`bench-final-{1,2,3}.log`、`benchmark-summary.json`。早期 bench-before 日志没有 100 ms 预热，bench-warm-after 日志为尚未加入子索引的中间版本，两组都未计入上表。

## 验证与边界

| 项目 | 本轮结果 |
|---|---|
| 主机 ASan/UBSan | 完整 host_compat.sh 通过：1,199,300 load 检查、17,968 PTL 检查、锁/预算/映射身份/ABI/扫描/RELRO 等 |
| 索引并发 | owner/child 两表共 10,000 次发布，四个 reader、四个 mm key，保留旧表跨调度检查；ASan/UBSan、TSan 和 Android ARM64 均通过，设备完成 133,008 次读者校验。WSL 默认 ASLR 下 TSan 初始化失败，setarch x86_64 -R 后正常运行通过 |
| 新 hotpath 用例 | 四个退役 opcode 用例、64 个逆序描述符的 SET/move/fork/三通道读取、无效与退役编号均通过 |
| 子索引设备压力 | 四个子进程使用相同 VA，合计 320 次映射移动；父进程同时 80 次 SET；直接/readv/proc 值和父子隔离均通过 |
| 读取差分 | 37,602 次 native/model 与 37,602 次真实覆盖比较通过；12 个 literal、96 个 libc 场景；六个不可读邻页故障保持寄存器不提交 |
| CPU 跳过 | 132 个本机不支持的 RCpc2/3 fixture 明确跳过，不计为执行通过 |
| 生命周期 | 606 个父断言通过；100 次部分 mremap+SET 与 100 次同页 SET，各配四线程三通道读取，另有子保护/重缺页/替换和 RX 退役 |
| LL/SC/experimental | 8,192 指令窗口、tagged、CLREX、间接跳转、代码变化、子 COW 缓存失效、LSE、DC ZVA、可选 ISA 原生 SIGILL 均通过；结束恢复 RX |
| 原 App | 73 checks / 0 failures |
| KCLF / Dobby 集成 | 同一普通 KPM 重新以 loader=on 加载；manual、linker 各三轮、十个独立页、三通道 CRC、并发压力和撤销清理通过，assertions_failed=0。module_absent 基线本轮明确跳过 |
| 资源 | 默认配置、156 KiB 配额下新增索引分配失败的回滚、fork_copies=0 均通过；释放后 used=0 |
| 构建 | 普通完整、Diagnostics、OverlayOnly 全部成功；新增/修改 Android 工具和集成库的 16K LOAD/4K+16K RELRO 静态检查通过 |

设备日志同在本轮 out 目录，分别为 hotpath-final、load-final、lifecycle-final、perf-final、app-final、integration-manual、integration-all 等日志。当前仅这台 4K 内核经过本轮实机验证，16K/其他内核仍属于模型和静态构建覆盖。

仍然存在的架构成本和限制：

- 受管直接读取仍需权限异常及返回，FPSIMD 读还需状态保存/发布；索引无法消除这些成本。
- 负向 LL/SC 缓存仍必须比较代码字节，因为本框架没有覆盖全部 native 写入源的代码 epoch；只看 PC/opcode 会损害正确性。
- REGISTER 的可执行 VMA 分支图扫描、fork 的两份页快照及 GUP 新页复制仍有冷路径/批量开销。本轮没有声称测量或消除这些成本。
- 影像一致性仍以单页为单位；全局会话/控制事务、读者计数和命中计数可能限制高并发扩展性。应根据真实多线程 profiling 再决定是否分片。
- SVE/SME、MTE tag checking、PAC load、任意外部写入/别名和任意 LL/SC 多核语义仍按既有设计限制处理。已有支持不代表对任意应用完全透明。
- 本宿主采用受控重启更换驻留 KPM，没有通过热卸载回收正在使用的跳板。

## 复现与产物

从 urov-lab 根目录执行；设备管理凭据使用操作者的环境变量，不写入仓库。

```powershell
.\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125 -OutDir out/hotpath-current
.\tests\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125
adb push out/tests/hotpath-device /data/local/tmp/urov-hotpath-device
adb shell chmod 755 /data/local/tmp/urov-hotpath-device
# 已加载项目测试密钥的当前 KPM，writes=rx，且没有其他活动会话
adb shell /data/local/tmp/urov-hotpath-device
adb shell taskset 40 /data/local/tmp/urov-hotpath-device --bench
```

--retired 只运行四个可在旧版复现的取指错误；默认模式再运行编号与子索引压力。--bench 与正确性专项分开，前后必须使用同一份工具二进制和相同模块构建配置。

```bash
bash tests/host_compat.sh
cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=thread -pthread \
  tests/page_index_test.c -o out/page-index-tsan
setarch x86_64 -R out/page-index-tsan
```

本地已验证普通完整 KPM：`out/hotpath-20261202/after-index-default/urov-z.kpm`，SHA256 `894685be9e2dfbd25ba7c82a699f92e537955ff3054d7c881f57a7b4f32b51a8`。Diagnostics 与 OverlayOnly 的本次目录分别为 final-diagnostics、final-overlay-only；它们完成构建验证，设备回归加载的是上述普通完整构建。
