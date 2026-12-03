# 读取路径优化回归

## 2026-12-03 SET、readv 与 Dobby

本轮保留 KCLF 源码。先构建默认 KPM、API、测试和集成库，更新 KPM 使用受控重启。以下设备测试要求默认 RX、无其他活动会话；读取路径和新批量接口需要本轮默认模块。

```powershell
.\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125
.\api\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125
.\tests\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125
.\integration\build.ps1 -Sdk D:\androidSDK -Ndk D:\androidSDK\ndk\26.1.10909125
adb push out/tests/throughput-device /data/local/tmp/urov-throughput-device
adb push out/tests/batch-device /data/local/tmp/urov-batch-device
adb push out/integration/native/dobby-patch-device /data/local/tmp/urov-dobby-patch-device
adb shell chmod 755 /data/local/tmp/urov-throughput-device /data/local/tmp/urov-batch-device /data/local/tmp/urov-dobby-patch-device
adb shell /data/local/tmp/urov-throughput-device --bench
adb shell /data/local/tmp/urov-batch-device
adb shell taskset 40 /data/local/tmp/urov-batch-device --bench
adb shell /data/local/tmp/urov-dobby-patch-device
```

`throughput-device` 测 1/2/4/8 线程同页/不同页直接读取、SET 8 B/整页的 P50/P95/P99，以及无关进程的 native readv。线程按调用者 affinity 轮流绑定 CPU，吞吐计入全部线程完成；SET writer 未绑定且频率未锁定。`--direct`、`--set`、`--native` 可独立选择路径，`--check` 缩短运行。前后对比必须冻结同一个测试 ELF；本次使用的冻结文件、旧/新 KPM hash 和调频限制见审计。80 线程不保证同时占满 64 个槽，旧版未出现 EBUSY 的单次运行也不能证明没有槽污染问题。

`batch-device` 覆盖 256 页逆序更新、校验和源读取失败不发布、generation、length=0、退役/unmap、fork 与交叉真实源。四读者由 barrier 启动，writer 等全部首轮完成，并每 20 批等待各 reader heartbeat 推进，保留所有三通道一致性断言；`--concurrent` 单独运行此项。`--bench` 预热至少 100 ms，交替比较 1/16/64 页串行与批量更新，各 128 样本。批量 SET 不保证跨页读事务。

`mm-index-test` 直接测试生产 mm 集合，`page-index-test` 增加 10,000 次增量更新差分及并发发布；`dobby-allocator-test`、`dobby-patch-test` 使用生产实现与可控 VM/权限替身验证 4K/16K 边界及失败传播。`dobby-patch-device` 链接真实 Dobby 库，检查 128 轮指令更新后的执行值与 RX 权限，再对比同页 16 处 patch 的逐次/批量开销。该新接口需要调用者隔离执行，不自动批量化现有 DobbyHook。

`host_compat.sh` 运行新增模型的 ASan/UBSan。WSL 的两个并发索引测试也可运行 TSan：

```bash
cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=thread -pthread tests/page_index_test.c -o out/page-index-tsan
setarch x86_64 -R out/page-index-tsan
cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=thread -pthread tests/mm_index_test.c -o out/mm-index-tsan
setarch x86_64 -R out/mm-index-tsan
```

本轮最终主机、设备专项、73 项 App 和 manual/linker 各三轮均通过，16K 仅有模型和 ELF 验证。具体收益、撤回的计数器分片试验及独立 GUP/fork 副本的保留原因见 [非 KCLF 优化记录](../docs/non-kclf-optimization-2026-12-03.zh-CN.md)。

## 2026-12-02 热路径、退役取指与子索引

`tests/build.ps1` 新增 `hotpath-device`。默认 RX、无其他活动会话时运行：

```powershell
adb push out/tests/hotpath-device /data/local/tmp/urov-hotpath-device
adb shell chmod 755 /data/local/tmp/urov-hotpath-device
adb shell /data/local/tmp/urov-hotpath-device
adb shell taskset 40 /data/local/tmp/urov-hotpath-device --bench
```

默认模式验证 owner/child 经 mprotect 或 proc mem 退役代码页后，修改的 LDRH 不能被旧 LDRB 快照替代；64 个逆序描述符的 SET/move/fork/三通道读取；四子进程共 320 次移动与父进程 80 次 SET。`--retired` 单独运行四个取指负例，旧版会返回 0x61 而非 0x6161。`--bench` 独立测 1/16/256 页的 owner/child 短/长指令回溯，每路径预热 100 ms，再计时 11 × 8192 次，去掉前两轮。

`page-index-test` 现在同时验证生产 owner/child 索引与 epoch，覆盖四个 mm 的相同 VA 和 10,000 次并发发布；`perf-device` 增加子进程 proc 写入 COW 指令后负向证明缓存失效的回归。详细测量口径、配额失败回滚与完整结果见 [热路径审计](../docs/hotpath-audit-2026-12-02.zh-CN.md)。

## 2026-12-01 统一读取模拟

`tests/build.ps1` 同时构建 `load-test` 和 `load-device`。前者直接编译生产解码/提交代码，覆盖 literal、宽度/符号、SP/ZR、保留位、TBI、CPU 特性和对齐、地址溢出、exclusive/RMW 分类和 100 万随机编码；Linux/WSL 的 `host_compat.sh` 使用 ASan/UBSan 运行同一测试。最终为 1,199,300 项检查。

`load_matrix.py` 生成 4,310 个 LLVM 汇编 fixture，`load-device` 将真实 CPU 执行结果与生产解码/提交比较，覆盖 GPR/SIMD 寻址、LDTR、ordered/exclusive、RCpc2/3、LD1–LD4 multiple、所有合法 lane、LD1R–LD4R、V31 绕回和负寄存器偏移。X/SP 基址、三组地址和 tag 00/ab/ff 共九轮；比较 SP、X0–X7、NZCV 和全部 V 寄存器。SP fixture 使用独立汇编 runner 与 alternate signal stack。

`--overlay` 通过真实 KPM 执行同一矩阵，验证页内、跨两受管页和受管/普通页边界，另有六个不可读邻页的失败不提交用例。工具还执行 12 个前向/后向 literal 用例，以及 96 组 memcpy/memmove/memcmp/memchr/strlen 和预取场景。

```powershell
.\tests\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125
adb push out/tests/load-test /data/local/tmp/urov-load-test
adb push out/tests/load-device /data/local/tmp/urov-load-device
adb shell chmod 755 /data/local/tmp/urov-load-test /data/local/tmp/urov-load-device
adb shell /data/local/tmp/urov-load-test
adb shell /data/local/tmp/urov-load-device
# 已加载项目固定测试密钥的 urov-z，默认 RX，且无其他活动会话
adb shell /data/local/tmp/urov-load-device --overlay
```

硬件不支持的 fixture 仅在该指令 PC 收到 SIGILL 时输出 `SKIP CPU`，SIGSEGV/SIGBUS 不算跳过。Pixel 6 本轮跳过 132 个 RCpc2/3 用例，原生与 KPM 各通过 37,602 次矩阵比较、12 次 literal 比较；RCpc2/3 仍需相应硬件验证。值比较不等于多核内存顺序证明。`load_bench.c` 用相同 harness 对比前后 decoder，只测解码成本；最终为 11.5695 → 9.2495 ns/条。详细口径、边界、结果和复现见 [重构记录](../docs/load-emulation-refactor-2026-12-01.zh-CN.md)。

## 块扫描与 LL/SC 专项

在 urov-lab 根目录运行：

```powershell
.\tests\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125
adb push out/tests/insn-scan-test /data/local/tmp/urov-insn-scan-test
adb push out/tests/perf-device /data/local/tmp/urov-perf-device
adb push out/tests/window-hint-test /data/local/tmp/urov-window-hint-test
adb push out/tests/kclf-profile-test /data/local/tmp/urov-kclf-profile-test
adb shell chmod 755 /data/local/tmp/urov-insn-scan-test /data/local/tmp/urov-perf-device
adb shell chmod 755 /data/local/tmp/urov-window-hint-test /data/local/tmp/urov-kclf-profile-test
adb shell /data/local/tmp/urov-insn-scan-test
adb shell /data/local/tmp/urov-window-hint-test
adb shell /data/local/tmp/urov-kclf-profile-test
# 先在 inactive 状态开启写入专项；KP_KEY 使用设备管理凭据
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z writes=experimental
adb shell taskset 40 /data/local/tmp/urov-perf-device
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z writes=rx
```

`insn-scan-test` 不需要模块：运行 4152 项核心自检和块扫描的 4K/16K 边界、回退、重置测试。

`window-hint-test` 不需要模块：验证 128 个 HINT 编码与 64 个屏障选项不会错误接受 PAC/AUT、等待或有序操作，并检查 FMOV S/H 的高位清零。`kclf-profile-test` 运行 68 项布局/task_work/file API ABI 正反例；不依赖 live BTF 或 root。三个纯测试也可在主机 C 编译器下运行，建议对模型测试开启 undefined-behavior sanitizer。

`perf-device` 需要已加载固定项目测试密钥的 urov-z、无其他活动会话，并显式使用 `writes=experimental`。LSE 子用例通过 `HWCAP_ATOMICS` 检测，不支持的 CPU 输出 `SKIP LSE`；`taskset 40` 表示 CPU 6，应按设备调整。覆盖页数、长 LL/SC、tagged 保留地址和读取、CLREX、间接分支、代码写入、子快照、LSE 和 DC ZVA。另用独立会话验证本机不支持的 LDAPUR 位于 LL/SC 窗口时仍保留原生 SIGILL 与此前的覆盖读取值；支持 LRCPC2 的 CPU 明确跳过该负例。DC ZVA 按 DCZID_EL0 判断大小，验证块内非对齐地址及两侧不受影响的影像；禁用或超出测试支持的 8–64 字节范围会明确跳过。所有 Android 工具均使用 16 KiB ELF segment alignment。

页数计时不含 CRC，固定只读一页与读取全部页分别测量。这里只验证读路径，不是任意应用兼容性测试。子快照用例依赖模块 store 模拟器已有的 I-cache flush，未验证关闭 native step 时对受管页执行 EL0 缓存维护指令。更多证据和限制见 [优化记录](../docs/performance-optimization-1.2.1.zh-CN.md)。

`app/` 的原有 73 项回归和 `integration/` 的 manual/linker 各三轮应另外执行，见 [集成说明](../docs/INTEGRATION.md)。

## 1.2.3 兼容性与生命周期

```powershell
adb push out/tests/runtime-compat-test /data/local/tmp/urov-runtime-compat-test
adb push out/tests/page-index-test /data/local/tmp/urov-page-index-test
adb push out/tests/lifecycle-device /data/local/tmp/urov-lifecycle-device
adb shell chmod 755 /data/local/tmp/urov-runtime-compat-test /data/local/tmp/urov-page-index-test /data/local/tmp/urov-lifecycle-device
adb shell /data/local/tmp/urov-runtime-compat-test
adb shell /data/local/tmp/urov-page-index-test
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z writes=rx
adb shell /data/local/tmp/urov-lifecycle-device
```

- `runtime-compat-test`：在线 NUMA node、policy allocator 优先、失败返回、W0 负返回值和边界、4096 组 DC ZVA 几何/权限组合。无需模块。
- `page-index-test`：四个 pthread reader 与 10000 次双缓冲索引发布，持有旧索引跨调度后再核对 generation/slot，验证 epoch 回收。无需模块。
- `lifecycle-device`：606 项父进程断言，子进程另有保护/重缺页/迁移/替换断言。使用 memfd 文件 RX 映射，检查父 PROT_NONE/SET/unmap 后子三通道值和执行独立；拒绝 DONTUNMAP；100 次部分 mremap + SET 配合四线程读取稳定页；100 次同页 SET 配合四线程三通道一致性读取；RX mprotect、COW 写入和 proc 写入退役，以及 ESTALE。要求默认 `writes=rx`，不应在其他活动会话中运行。仅重试保证未提交的 EBUSY。

主机 Linux/WSL 可使用同一实现运行 ASAN/UBSAN（从仓库根目录）：

```bash
bash tests/host_compat.sh
# 可选本机已保存的真实 BTF；二者必须分别对应下列平台
bash tests/host_compat.sh out/fuxi-5.15.74.btf out/audit-20261114/oriole.btf
out/compat-1.2.5/compat-check --gki out/gki-6.12-arm64.btf out/gki-6.18-arm64.btf out/gki-6.18-16k-arm64.btf
cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -fsanitize=thread -pthread tests/page_index_test.c -o out/compat-1.2.5/page-index-tsan
out/compat-1.2.5/page-index-tsan
```

BTF 文件不随源码分发。无文件时仍可运行合成 ABI、allocator、ZVA、index、指令与 RELRO 测试。当前证据与已知限制见 [1.2.5 审计](../docs/compatibility-audit-1.2.5.zh-CN.md)。测试失败并退出后可用 `urovz-query` 回收死亡会话；保持模块驻留，更新二进制采用受控重启。

## 1.2.4 页表与 ELF 兼容性

`pt-leaf-test` 直接编译生产 `pt_leaf.h`，用 native unfold/TLBI 替身验证 4K/16K 连续组的每个位置、相邻 PTE 不被单页权限修改、AF/dirty 合并后重新读取、缺少 helper/错误页形态拒绝以及 arm/disarm。共 17968 项检查；这是模型，不是连续 PTE 内核实机验证。`runtime-compat-test` 增加 18 组共享/公开 GUP 入口与 GET/PIN 选择正反例。`compat-check` 增加连续 PTE 值参数、fast-GUP page**、旧 compound grab 的 ABI 检查；三份新 GKI BTF 同时检查完整 apply callback 和 unfold helper。

```powershell
adb push out/tests/pt-leaf-test /data/local/tmp/pt-leaf-test
adb shell chmod 755 /data/local/tmp/pt-leaf-test
adb shell /data/local/tmp/pt-leaf-test
$elfInputs = @(Get-ChildItem out/tests -File | Where-Object { !$_.Extension } | ForEach-Object FullName)
python tests/check_elf.py @elfInputs 'out/integration/native/lib*.so' out/integration/native/relro-test out/integration/native/dobby-memfd-test out/integration/native/dobby-patch-device out/app/lib/arm64-v8a/liburovz.so out/app/urovz-query out/app/compat-check 'out/api/*.so' out/api/urov-query
```

`check_elf.py` 只需 Python 标准库，检查 ELF64/AArch64、16K LOAD 对齐、4K 和 16K 下 RELRO 区域完整映射、与可变/可执行数据隔离。会拒绝旧 `common-page-size=16384` 在本仓库 NDK r26 产物中产生的 RELRO 尾部空洞；不能用单纯的 LOAD 对齐检查代替它。检查的是链接后的工具/SO，不接受 relocatable KPM 或静态库。

## 1.2.5 并发、预算与通用报告

`optimization-test` 直接编译生产的 `short_lock.h`、`buffer_budget.h`、`mapping_identity.h`。测试不同页锁独立推进、四线程 80000 次完整影像发布、八线程 80000 次额度 reservation，覆盖取整/溢出/失败释放/槽耗尽，以及 4K/16K split/move/replacement/边界/偏移溢出。主机脚本使用 ASAN/UBSAN，并运行 `inspect_cli_test.py` 检查输入错误与静态报告不会冒充运行通过。

```bash
bash tests/host_compat.sh
out/compat-1.2.5/compat-check --inspect kernel.btf --symbols symbols.txt --kernel 6.1.134
```

`--inspect` 使用 raw BTF（不是 uzbtf package）。可省略符号表或版本，相应证据输出 unknown/unavailable；原位置参数及 `--gki` 仍为有固定预期的 regression fixture。主机输出目录可用 `UROV_TEST_OUT` 覆盖。

`resource-device` 需要 KPM 和无活动会话，默认注册三个页并验证读取、执行、释放。以下负例修改全局 inactive 配置，测试结束须恢复默认；不要在其他应用的活动会话中运行：

```powershell
adb push out/tests/resource-device /data/local/tmp/urov-resource-device
adb shell chmod 755 /data/local/tmp/urov-resource-device
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z buffer_kb=64
adb shell /data/local/tmp/urov-resource-device --budget
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z memory
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z buffer_kb=65536
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z fork_copies=0
adb shell /data/local/tmp/urov-resource-device --nofork
adb shell /data/local/tmp/kpatch $KP_KEY kpm ctl0 urov-z fork_copies=4
```

`--budget` 期望 ENOMEM、inactive、原生值保持；管理员查询还应得到 used=0。`--nofork` 验证线程可读而独立 fork 被拒绝。`--hold` 保持三页会话五秒，供另一个 shell 读取 memory 并确认 active 配置修改失败。experimental 专项同时验证 3→7→3 缓冲布局切换。`memory.denied` 与 `health.retired_writes` 包含预期负例，不要求始终为零。

本轮 TSan 在 WSL 初始化时因 unexpected memory mapping 退出 66，未执行测试；不要把该结果写为 race detector 通过。默认/Diagnostics/OverlayOnly 的构建和具体实机覆盖范围见审计；仅诊断完整构建在本轮设备实际加载，模块保持驻留。

## KCLF 1.6.5 集成回归

```bash
# 默认使用同级 ../kclf 的 1.6.5 测试树；也可传入其绝对路径
python3 tests/kclf_host.py
# 仅验证 target/worker 真实读取桥接、TBI、短读与错误传播
python3 tests/kclf_embedded_test.py
```

runner 在临时目录中组合实际内嵌源码和独立 KCLF 的 21 组主机测试，适配兼容 harness 的 profile、TIF、memfd 名称和 TLS 分配契约；不修改两边的源码。末尾运行实际读取 bridge 和 `kclf_memfd_test.py` 的分配/失败/文件引用测试。需要 Linux/WSL、GCC/G++ 与 ASan/UBSan。68 项 profile 回归继续由 `host_compat.sh` 和 `tests/build.ps1` 覆盖。

`tests/build.ps1` 还构建 `memfd-test`，`integration/build.ps1` 构建 `dobby-memfd-test`；前者覆盖辅助分配器的 512 个真实映射、命名、私有 fork、EINTR 和 fd 回收，后者直接验证 OSMemory 的零页、定址冲突和 EMFILE/ENOSPC。已有注入/TLS 设备记录和限制见 [映射生命周期](../docs/mapping-lifecycle.zh-CN.md)。
