# 2026-12-03 非 KCLF 性能与可靠性优化

本轮继续 [12 月 2 日热路径审计](hotpath-audit-2026-12-02.zh-CN.md)，修改范围为 UROV 后端、公开 API、Dobby、测试及文档。`module/kclf/` 无源码改动。版本仍为 1.2.5、ABI v1；新增可查询的批量 SET 能力，不替换既有 Release 附件。

## 修改与约束

### SET 不再等待整个读者 epoch

原实现虽然已用每页 `image_lock` 保护读取和影像交换，SET 后仍翻转全局 epoch，等待旧读者退出，才允许旧 image 成为 spare。持续的 direct/readv/proc 读取会让更新进入 `msleep(1)` 等待；本机实际调度下单次更新约需 12 ms。

本轮逐一检查 `page_view`、store、fork 快照、GUP 与 proc 路径：读取 image/snapshot、选择缓存的 backing page 和复制字节都在同一个页锁内完成，锁外不保留可继续读取的影像指针。GUP 返回的是独立 order-0 页的副本。因此 `page_swap_image` 可在锁内合并最新 snapshot 的窗口外字节，交换 image/spare 及对应 backing page 指针；释放页锁后旧 image 已无读者，可直接复用。用户访问、分配和可能缺页的操作仍在锁外。

这只取消 SET 的全局等待。索引发布仍排空旧 epoch，注销仍先恢复页权限，再关闭并排空全部读者，最后释放会话。不会把索引或会话对象的生命周期简化为页锁。

### readv、内部读取和子进程索引

- `process_vm_readv` 先解析目标 mm，仅 owner 和已知子 mm 占用 readv 槽及长期读者引用。其他进程不再因无关会话占满 64 个槽而被返回 EBUSY。受管目标自身的槽数上限仍为 64。
- readv 和内部真实读取的表增加占用位图，稳态查询只检查占用槽；readv 分配从 task hash 对应槽开始，after hook 直接释放 before hook 保存的记录。释放顺序为先清位图、再释放槽，避免旧释放覆盖新发布。嵌套内部读取各自持有一个槽。
- 新增 [mm_index.h](../module/mm_index.h)：会话内只追加的 mm 身份 hash 集合，将无关 mm 判断从 shadow 池扫描变为预期 O(1)。mm 引用及 key 保留到会话结束，已退役子页不会让身份集合失效。
- [shadow_index.h](../module/shadow_index.h) 只重新排序发生变化的 mm 段，复制其他已排序段；仍采用双缓冲不可变发布和 epoch 回收。其他需扫描稳定槽的路径改为已用长度，而非预留容量。

mm 集合容量是至少 `2 * shadow_slots` 的二次幂，每槽 `sizeof(uintptr_t)`，按运行时页大小计入覆盖预算；`fork_copies=0` 不分配该表。4,096 个 shadow 槽对应最多 64 KiB mm 表。owner/child 描述符另缓存三个 backing page 指针，ARM64 每描述符增加 24 B。

### REGISTER、TLB 与 GUP

REGISTER 按排序后的地址，在一次 mmap 读锁内捕获元数据，同一 VMA 内复用查找结果；释放锁后再执行可能缺页的远程复制。最终 arming 仍在原生锁保护下复核 VMA 权限及文件页身份，映射变化可返回 ESTALE。代码分支图直接使用同一 mmap 锁内已收集的 executable 区间，省去第二次 VMA 遍历；只清零实际使用的 bitmap，后续追加区域单独初始化。

所有 PTE 修改都经过 `pt_leaf.h` 的 `uz_pte_apply`。本仓库 KernelPatch 的 `flush_tlb_kernel_page` 实际执行 `dsb ishst; tlbi vaale1is; dsb ish; isb`，是对应 VA、全部 ASID 的 inner-shareable 广播。成功 CAS 已在释放原生 PTL 前完成该操作，因此删除外围重复的 `flush_tlb_all` 和 replay 的额外本地 flush。保留原生 contiguous-PTE unfold、每次 PTE 修改的广播 TLBI、内存屏障和指令写入后的 I-cache 维护。

owner 注册和 child 快照创建时缓存 vmalloc backing page，GUP 读取不再每次调用 `vmalloc_to_page`；SET 与 backing page 指针一起交换。GET/PIN 的独立副本、引用转移和错误清理保持原有所有权规则。

### 批量 SET API

新增 `UROV_Z_SET_PAGES=7`、能力 `UROV_Z_CAP_SET_PAGES=0x10000` 和 `urov_set_pages`，请求结构仍为 184 B，单条更新描述符为 24 B。应用先 QUERY 能力；旧 API 和操作码保持不变。

一次更新 1–256 个不同的注册编号。内核先验证整批描述符、generation、窗口和退役状态，再把所有源数据暂存到对应 spare，完成后逐页发布；只递增一次 generation。重复/非法编号、源读取失败或退役检查失败不会发布本批影像。源读取仍使用真实内存语义，交叉引用其他受管页不会被前面的发布影响。

**批量不提供跨页读取事务。** 单次页内复制保持一致，连续读多个页可能跨越发布时刻。响应 copy-out 失败可能发生在提交后，调用方需查询状态，不能直接重试。API 不自动降级成多次 SET_PAGE。单页更新继续使用 `urov_set_page` 更合适。完整契约与示例见 [API README](../api/README.md)。

### Dobby 分配与显式批量 patch

普通/近地址分配器使用 allocator 容器引用，消除每次调用的容器副本；从最新池开始查找，新页分配后直接返回，避免递归重扫。线性分配器先验证对齐和剩余容量，失败不会消耗 padding，使用减法检查避免加法溢出。近地址范围采用饱和边界，并在对齐后重新检查范围与页容量。

代码空隙搜索改成有界零字节扫描，去掉固定 4 KiB 的栈上零模式；修复 16 KiB 页上大请求可能越读模式缓冲的问题。POSIX 页大小缓存为进程内固定值。

Android/Linux 新增 `DobbyCodePatchBatch`：同一运行时页内的多个不重叠 patch 共用一次 RWX→RX 权限周期和一次合并的 ClearCache。先验证目标、源/描述符重叠及整数边界；有序且源不在目标范围内时为 O(n)，无序输入保留两两重叠检查。调用者必须保证输入稳定，并隔离目标执行和其他 patch；此 API 不使多指令修改原子化。若最终 RX 恢复失败，已写入字节仍执行 cache flush 并返回错误。

现有 `DobbyHook` 不会自动批处理。十页集成用例验证原有 hook 路径；新增 [dobby_patch_device.cpp](../tests/dobby_patch_device.cpp) 链接真实 Dobby 库，验证新接口的指令执行和实际 RX 权限。接口声明及契约在 [dobby.h](../Dobby/include/dobby.h)。

## 性能证据

设备为 Pixel 6 / ARM64 / 4 KiB，内核 `6.1.134-android14-11-g66e758f7d0c0-ab13748739`。普通完整构建，默认 RX，native step 关闭。每次替换 KPM 使用受控重启。CPU 频率未锁定，短样本受温度、调频、调度及运行顺序影响；下表不代表任意应用的统一加速比。

旧版模块是上轮完成索引优化后的 `out/hotpath-20261202/after-index-default/urov-z.kpm`，SHA256 `894685be9e2dfbd25ba7c82a699f92e537955ff3054d7c881f57a7b4f32b51a8`。前后使用同一冻结 throughput 可执行文件，SHA256 `b47c6510cb09194660f0f95e3b2d7413bee3ab719a47aafc42bd27843ed56a98`，保存在 `out/next-opt/throughput-frozen`。当前重新链接的测试程序 hash 不同，不能混作这个冻结基线。

| 场景 | 旧版或逐次调用 P50 | 最终版或批量 P50 | 口径 |
|---|---:|---:|---|
| SET 8 B，3 个读者 | 11,999.308 μs | 10.417 μs | 512 样本，direct/proc/readv 同时读取 |
| SET 4 KiB，3 个读者 | 11,988.525 μs | 10.661 μs | 同上，完整缓冲一致性检查 |
| 16 页完整 SET | 15.462 μs | 6.958 μs | 最终版内逐页/批量交替，128 样本，CPU 6 |
| 64 页完整 SET | 65.267 μs | 28.768 μs | 同上 |
| Dobby 同页 16 处 patch | 57.170 μs | 3.662 μs | 最终库内逐次/批量交替，128 样本 |

SET 8 B 三读者 P99 为 14,519.206 → 14.445 μs，4 KiB 为 12,883.098 → 12.939 μs。最终独立 SET 复测的三读者 P50 为 10.254 / 5.819 μs，同样无读取错误；采用上表较保守的完整运行数值。

无读者 SET 不声称加速：独立运行的旧版 P50 为 1.017 / 1.057 μs，最终版为 1.139 / 1.140 μs；最终完整运行短样本曾出现 5.737 / 6.226 μs。该测试只丢弃 32 次启动采样，没有稳定频率或绑定 writer，不能用一次短运行判断固定开销。单页批量 API 比 SET_PAGE 多了验证/暂存描述符成本，本轮为 1.140 vs 0.977 μs。

直接读取吞吐也没有稳定提升：旧版独立运行 shared 1/2/4/8 线程为 1496.745 / 861.922 / 469.027 / 275.365 ns/op；最终复测为 1596.179 / 911.107 / 476.627 / 282.518 ns/op。更早旧版同程序为 1607.144 / 914.123 / 475.343 / 282.297 ns/op。这里是全部调用数除以总完成时间，含循环与线程调度，不是单次延迟；小幅差异不作收益承诺。试验过的 64 分片计数器没有稳定收益，已从最终代码撤回，hits/replays 保留精确原子计数。

无关 readv 旧版压力曾出现 `errors=4110, busy=3951, checked_calls=373760`；旧版重跑也有一次零错误，说明 80 线程不保证同时占满槽。最终完整运行 active 80 线程 400,000 次检查零错误，所有设备专项完成后 `readv_slots_full=0`。修复依据是无关 mm 在分配槽前被排除，而非把某次压力成功当作饱和证明。

## 验证范围

| 层次 | 最终结果 |
|---|---|
| 默认 / Diagnostics / OverlayOnly KPM | 三种构建通过；仅默认完整构建在本轮最终设备实际加载；无意外 raw memset/memcpy 或 atomic helper 未解析引用 |
| API、测试、两个 APK、Dobby 静态库 | 构建通过；31 个链接后的 ELF 完成 16K LOAD 对齐及 4K/16K RELRO 检查 |
| WSL ASan/UBSan | `host_compat.sh` 全部通过：1,199,300 load 检查、80,000 次并发影像发布/额度保留、17,968 PTL 检查、ABI/映射、索引、Dobby、已有 KCLF profile 和 RELRO |
| WSL TSan | owner/child 索引与 mm 集合通过；使用 `setarch x86_64 -R`，分别有 10,000 次发布及 4,096 key 并发读取 |
| 批量 SET | 校验/源失败不发布、256 页逆序、length=0、退役/unmap、fork 快照、交叉源通过；4 个读者经 barrier 启动并持续 heartbeat，200 批更新三通道错误为零 |
| 读取与生命周期 | native/model 和 overlay 各 37,602 次比较、12 个 literal、96 个 libc 场景通过；132 个本机不支持的 RCpc2/3 fixture 跳过；6 个不可读邻页故障符合预期 |
| hotpath / lifecycle | owner/child 退役取指、64 逆序编号、4 子进程 320 次移动与 80 次父 SET；606 项 lifecycle 父断言及子断言通过 |
| experimental | 8,192 指令 LL/SC、tag、CLREX、分支、代码修改、子缓存失效、LSE、DC ZVA、原生 SIGILL 负例通过；结束恢复 RX |
| 资源与分配 | 默认释放、64 KiB 预算失败回滚、fork_copies=0 通过；索引、Dobby 模型和 512 个真实 memfd 映射通过 |
| Dobby 新接口实机 | 128 轮正序/逆序 patch 后执行返回值、实际 RX 权限、非法输入不改字节通过 |
| App / 集成 | 原 App 73/73；重新构建的 Dobby payload，manual/linker 各 3 轮、每轮 10 hook、三通道 CRC、4 线程压力和活动覆盖下 probe 均通过 |

16 KiB 仅有模型和 ELF 验证，本机未实测该 granule；连续 PTE、其他内核版本和未启用的 native step 也不由本轮结果扩展认证。数值一致性检查不等同多核内存顺序形式证明。

未采用共享 GUP 导出页或借用父影像的懒 fork：导出页可能活过会话和 SET，当前 vmalloc arena 不能直接转交独立页所有权；子进程必须维持 fork 时刻的影像。保留独立副本及既有引用规则，优化查找、缓存和发布外围开销。此处需要独立的版本所有权设计，不能仅删掉复制。

## 产物与复现

最终默认 KPM：`out/urov-z.kpm`，与 `out/next-opt/final-default/urov-z.kpm` 相同，SHA256：

```text
846bf86aa7c7c2bc0ad3cb075730db0f4992eb53e7e8682c407817c3d7b0c7a8
```

Diagnostics：`out/next-opt/final-diagnostics/urov-z.kpm`，SHA256 `5d404e4891f8d7f4fd5526fa0a422df75d7754ffd779444ecf82b59cf1bdc1dd`。
OverlayOnly：`out/next-opt/final-overlay/urov-z.kpm`，SHA256 `add2e8139c02b5f58523f216f2c45bc25b6d34c8fba23de087623c7ac67289b4`。

构建与运行命令见 [测试 README](../tests/README.md)。原始证据位于忽略目录 `out/next-opt/`：`baseline-*-repeat.log`、`final-throughput-bench.log`、`final-set-repeat.log`、`final-direct-repeat.log`、`final-batch*.log`、`final-dobby-patch-device.log`、`host-final.log`、`final-tsan-checked.log`、`final-elf-linked.log` 及各项 `final-*.log`。`final-elf.log` 是误将源码/可重定位 .o 传给链接后 ELF 检查器的拒绝记录；修正输入列表后所有链接产物通过。`final-tsan.log` 是 shell 参数展开导致未开始编译的失败记录，实际 TSan 结果以 `final-tsan-checked.log` 为准。中间 sharded 构建的 `throughput-after-*` 不代表最终代码。

设备最终保留普通完整 KPM，`writes=rx`、`inactive`、`used=0`、`shadow_used=0`，加载器无请求、无 manual image。预算与 fork 配置已恢复 64 MiB / 4 份。`memory.denied=2`、`retired_writes=7` 来自预期负例；mapping 压力产生 mmap 重试，最终无 readv 槽耗尽、GUP 分配失败或 rearm 错误。设备管理凭据不写入源码、文档或校验清单。
