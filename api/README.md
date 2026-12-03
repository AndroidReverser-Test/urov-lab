# UROV-Z 用户态 C API

这个目录可独立复制到 Android NDK 项目中使用，无需 KernelPatch 内核头文件。它封装 UROV-Z ABI v1 的 `prctl` syscall、密钥派生、MAC、请求初始化和结果转换，支持 little-endian AArch64、Android API 26 及以上。头文件也可由 C++11 及以上代码包含。

应用无需 root 调用 API，但设备管理员必须先加载 `urov-z.kpm`。传给 API 的是模块加载参数 `key=` 对应的 **32 位十六进制模块密钥**，不是 kpatch superkey。API 不负责获取 root、加载模块或卸载模块。

## 目录与构建

- `include/urov/urov.h`：面向应用的 API、客户端上下文、查询和状态结构。
- `include/urov/abi.h`、`auth.h`：模块与应用共用的协议和认证实现，避免两份定义发生漂移。
- `src/urov.c`：唯一需要链接的实现文件。
- `examples/query.c`：可编译、可运行的查询示例。
- `build.ps1`：生成静态库、动态库和示例；`CMakeLists.txt`：NDK CMake 接入。
- `LICENSE`：GPL v2 文本；这些源文件声明 GPL-2.0-or-later。

在仓库根目录执行：

```powershell
.\api\build.ps1 -Ndk D:\androidSDK\ndk\26.1.10909125
```

输出 `out/api/liburov.a`、`liburov.so`、`urov-query`。当前 NDK r26 构建使用 `max-page-size=16384`、`common-page-size=4096`：保持 16 KB LOAD 对齐，避免旧 Android linker 对 RELRO 尾部未映射空隙执行 mprotect 而失败。CMake 接入也会传递这两个选项。用 `python tests/check_elf.py <产物路径>` 检查 4 KB/16 KB 下 RELRO 完整映射且不覆盖可变数据；换 NDK 或链接布局后应重查，不能只检查 LOAD 的 `p_align`。本轮 16 KB 是布局与模型验证，非实机结论。具体复现及与官方通用建议的区别见 [1.2.4 审计](../docs/compatibility-audit-1.2.4.zh-CN.md)。

应用 CMake 接入：

```cmake
add_subdirectory(path/to/urov-lab/api urov-api)
target_link_libraries(your_native_library PRIVATE urov)
```

也可以直接把 `api/src/urov.c` 编译到自己的 native library，并把 `api/include` 添加到 include 路径。源码必须按 C 编译；C++ 调用方使用头文件提供的 `extern "C"` 接口。

独立示例：

```powershell
adb push out/api/urov-query /data/local/tmp/urov-query
adb shell chmod 755 /data/local/tmp/urov-query
adb shell /data/local/tmp/urov-query $MODULE_KEY
```

## 接口

所有返回 `int` 的函数成功返回 `0`，失败返回 **负 errno**；用 `strerror(-ret)` 打印错误，不依赖调用之后的全局 `errno`。除请求初始化和 destroy 外，失败不修改输出对象；`urov_client_init` 初始化失败也保留旧上下文，所以不要在换密钥失败后继续假定新密钥已生效。

| 函数 | 行为 |
|---|---|
| `urov_client_init` / `urov_client_init_bytes` | 从 32 个 hex 字符 / 16 字节密钥初始化上下文 |
| `urov_client_destroy` | 清零派生密钥；不会注销内核会话 |
| `urov_query` | 查询能力、页大小、最大页数及调用者状态；也会尝试回收死亡 owner |
| `urov_register_pages` | 注册页描述符数组；数据来自 `image`，`length=0` 表示完整运行时页 |
| `urov_register_inline` | 注册单页中的 8/16/24/32 字节覆盖窗口 |
| `urov_set_page` | 更新原始输入数组中 `index` 对应的页，必须给出当前 generation |
| `urov_set_pages` | 一次更新最多 256 个不同页；所有输入先校验和暂存，成功只增加一次 generation；需 `UROV_Z_CAP_SET_PAGES` |
| `urov_set_inline` | 更新单页会话的原覆盖窗口；长度必须与注册时一致 |
| `urov_get_status` | 查询调用者会话，包括 generation、页数、armed 页数和计数器 |
| `urov_deactivate` | 注销当前地址空间的会话；已经 inactive 时幂等成功 |
| `urov_request_init` / `urov_call` | 低层 ABI 接口，供协议测试或自定义封装使用 |

`struct urov_client` 初始化后可只读共享给多个线程。每次调用使用独立请求，没有全局可变客户端状态，也不会自动重试。不要在仍有调用执行时 destroy 或重新初始化同一上下文。并发控制操作可能返回 `-EBUSY`；应用自行决定等待多久。`-EAGAIN` 表示 generation 冲突等情况，应查询状态后决定如何更新。

所有 typed mutation 接口都要求非 NULL 的 `out`，在发起 syscall 之前检查它。它们不持有输入影像；模块在调用期间复制影像，因此成功返回后可复用或释放输入缓冲区。调用期间，描述符、影像和输出内存必须保持有效且内容稳定。

## 使用示例

下面的函数由拥有目标映射的进程调用。`text_page` 必须指向已存在、页对齐、可读可执行且不可写的普通文件映射。覆盖窗口以外仍读取原始快照；取指执行保持原始代码。

```c
#include <urov/urov.h>
#include <errno.h>
#include <stdint.h>

int exercise_overlay(const char *module_key, const void *text_page)
{
    struct urov_client client = {0};
    struct urov_info info;
    struct urov_status status;
    uint64_t fake = UINT64_C(0x1122334455667788);
    int ret = urov_client_init(&client, module_key);
    if (ret) return ret;

    ret = urov_query(&client, &info);
    if (ret) goto out;
    if (!(info.capabilities & UROV_Z_CAP_PAGE_AP)) {
        ret = -EOPNOTSUPP;
        goto out;
    }
    ret = urov_register_inline(&client, text_page, 256, &fake, sizeof(fake), &status);
    if (ret) goto out;

    /* 此时从 text_page + 256 的受支持数据读取应得到 fake。
     * 将实际读取放在另一个函数或使用 volatile，避免编译器常量折叠。 */
    fake = UINT64_C(0xaabbccddeeff0011);
    ret = urov_set_inline(&client, status.generation, &fake, sizeof(fake), &status);
    {
        int cleanup = urov_deactivate(&client);
        if (cleanup) ret = cleanup; /* 不能忽略注销失败 */
    }
out:
    urov_client_destroy(&client);
    return ret;
}
```

这是最小流程示例；生产调用方还必须处理 `-EFAULT` 的状态不确定性：内核可能已完成注册/更新，但最终 copy-out 失败。此时调用 `urov_get_status` 核对状态，不能直接重复提交。上例的输入和输出必须始终有效，不适用于并发解除映射的情况。

多页描述符示例：

```c
struct urov_page pages[2] = {
    { text_page0, image0, 0, 0 },  /* 完整运行时页 */
    { text_page1, image1, 128, 16 }
};
struct urov_status result;
int ret = urov_register_pages(&client, pages, 2, &result);
/* 成功后 urov_set_page 的 index 仍对应输入顺序，即使 base 没有排序。 */
```

批量更新是 ABI v1 的可选扩展，原有请求结构和已有操作不变。先通过
`urov_query` 检查 `UROV_Z_CAP_SET_PAGES`；旧模块不支持操作 7，返回 `-EINVAL`。
批量接口自身不额外发起 QUERY，也不自动降级成多次 SET_PAGE，避免改变失败语义。

```c
struct urov_update updates[2] = {
    { .index = 1, .offset = 128, .image = image1, .length = 16 },
    { .index = 0, .offset = 0, .image = image0, .length = 0 }
};
int ret = urov_set_pages(&client, updates, 2, result.generation, &result);
```

`count` 必须为 1–256 且不超过已注册页数，同批 index 不得重复；`length=0`
表示完整运行时页，此时 offset 必须为 0。描述符可逆序，index 仍对应注册输入顺序。
模块在发布任何一页之前完成全批校验和源数据暂存。重复或非法 index 返回 `-EINVAL`，
退役或已移除页返回 `-ESTALE`，generation 不匹配返回 `-EAGAIN`，无法读取有效用户地址
中的源数据返回 `-EFAULT`；这些校验或暂存失败不发布任何页，也不推进 generation。
同批的源可指向其他受管页，按既有 SET_PAGE 的真实内存读取规则统一暂存。

成功发布仍按页进行：单页复制不会撕裂，但不保证跨页读者只看到全旧或全新批次。
成功后 generation 仅增加一次。最终响应 copy-out 失败仍可能发生在提交之后，
因此 `-EFAULT` 不能直接视为回滚，调用方必须查询状态；输出对象在 API 失败时保持不变。
最多 16 项描述符使用栈缓冲，更大的批次分配临时描述符，所有输入仅在调用期间借用。

本轮批量 API 的实机一致性、失败回滚及 1/16/64 页计时见 [非 KCLF 优化记录](../docs/non-kclf-optimization-2026-12-03.zh-CN.md)。多页批量省去重复 syscall/MAC/响应，单页继续使用 `urov_set_page` 通常更省开销。

## 与 Dobby hook 联合使用的限制

UROV 只替换受支持的数据读取结果，不负责安装 Dobby hook，也不会让 hook 代码自动获得读取豁免。取指仍执行物理页中的代码：先安装 Dobby hook、再注册原始读取影像后，执行的是已修改代码，CRC 等数据读取才得到修改前的字节。

1. **不能依赖覆盖页中的已修改 literal。** Dobby 的远跳转可能使用 `LDR literal; BR; address`，其中 LDR 是数据读取，同样受 `all-callers` 覆盖。若读取影像保存的是 hook 前字节，跳转地址会被替换成原始指令数据，可能导致崩溃；本次实测曾因此发生 App SIGBUS。替换函数、原函数及 trampoline 对覆盖页的其他数据读取也没有例外。
2. **近跳转必须验证，不能只打开开关。** 本仓库测试在 `DobbyHook` 前调用 `dobby_set_near_trampoline(true)`，并在 REGISTER 前检查实际入口为 AArch64 `B imm26`；不能生成该布局时撤销 hook 并报错。还应检查转发 trampoline 及其 literal 所在位置，避免它们落入提供旧字节的覆盖范围。近跳转开关本身不证明任意目标函数、重定位指令或内存布局都兼容。
3. **先保存原页，再 patch，最后注册。** 顺序为：等待注入完成 → 保存 hook 前字节 → `DobbyHook` 并确认跳转布局、参数/返回值 → 确认目标页恢复为 RX 且不可写 → `urov_register_pages` 提交 hook 前影像。UROV 在 REGISTER 时取得的真实快照已经包含 patch，与调用方保存的原始读取影像不同。页大小使用 `info.page_shift`；必须覆盖实际改写的全部字节及涉及的页，不能假定 hook 永远只修改固定长度或单页。
4. **覆盖活动期间不要直接重新 patch 或销毁 hook。** `DobbyHook` / `DobbyDestroy` 会读取或修改代码并切换页权限，可能与影像、映射跟踪及并发执行冲突。调用方须同步相关线程，避免在 patch/恢复期间执行目标函数；API 不提供通用的线程暂停或原子安装保证。正常结束顺序为：成功 `urov_deactivate` → `DobbyDestroy` → 确认无线程、回调或函数指针继续使用 payload 后再释放 SO。注销失败时不得继续释放；若 mutation 返回 `-EFAULT`，先查询实际会话状态再决定如何恢复。
5. **目标映射仍须符合 REGISTER 条件。** Dobby 修改后的目标必须是满足条件的普通 RX 文件映射。KCLF manual 注入的 SO 和通常由匿名内存分配的 Dobby trampoline 不能因此直接注册；manual 注入的 payload 可以控制宿主已有文件代码页。需要覆盖注入 SO 自身时应使用 linker 后端，并重新检查映射条件。

当前验证目标是本仓库带有 NOP 入口的 ARM64 测试函数：manual/linker 各 3 轮，参数和返回值修改、直接读取、`process_vm_readv`、`/proc/self/mem` CRC 均通过。该结果不证明任意函数的 literal、独占/原子序列、并发改映射或任意 Dobby 版本都可透明运行。

随仓库恢复的 Dobby 版本中，可选 SymbolResolver 插件与 `RuntimeModule` 定义不一致，测试构建关闭了 `Plugin.SymbolResolver`，由测试 App 提供目标函数地址；不要据此假设 `DobbySymbolResolver` 已构建或验证。实现示例见 [payload.c](../integration/payload.c)，完整说明见 [集成设计](../docs/INTEGRATION.md) 和 [实测记录](../docs/RESULTS-2026-11-12.md)。

## 使用边界

会话是进程地址空间所有，当前实现全局最多一个会话；client 对象本身没有独立内核句柄。fork 子进程可以继承快照，但不能用复制的 client 控制父进程会话。`QUERY/STATUS` 仅反映调用者的视图，全局状态使用 root 的 `kpm ctl0 urov-z status` 查询。存活的子快照使注销返回 `-EBUSY`。全局 inactive 不证明 hook 跳板已排空；当前 1.1.0 集成测试不热卸载 KPM，详见 [集成生命周期](../docs/INTEGRATION.md)。

输入目标/影像地址必须未带标签；MTE、带标签的外部 ABI 指针、AArch32、SVE/SME load 不在验证范围。API 对自己分配的描述符地址去除 Android heap top-byte tag，不承诺支持任意 MTE 内存。不要把库中的 4096 常量当作设备页大小，读取 `info.page_shift`。

typed API 每次创建全新请求，避免把响应里的 capability 等字段带回 REGISTER。低层 `urov_call` 会设置 size/version/MAC，但保留其他字段以支持协议测试；调用前必须用 `urov_request_init`，填入本次操作需要的输入字段。`request_id` 只是回显关联值，不是防重放 nonce。

模块缺失和密钥错误通常都返回 `-EINVAL`。能力标志表示模块可安装的路径，厂商内核优化仍需要实际测试；不会自动将不支持的读取伪装成成功。测试 App 的 73 项回归已接入此 API。

1.2.3 默认 `writes=rx`：受管页变为可写或经过受监测的内核路径写入后退役，读取恢复原生值，后续 SET 返回 `-ESTALE`。注销再注册才能重新覆盖。辅助写入实验可由认证 KPM 管理控制在 inactive 时切换 `writes=experimental`；UAPI 结构与 ABI 版本不变。映射事务竞争仍可使 API 返回 `-EBUSY`，调用者可重试；最终 copy-out 的 `-EFAULT` 不应盲目重试。新的并发实现和剩余边界见 [1.2.3 审计](../docs/compatibility-audit-1.2.3.zh-CN.md)。
