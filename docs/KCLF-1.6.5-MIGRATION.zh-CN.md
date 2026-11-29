# UROV-Z 内置 KCLF 1.6.5 迁移记录

验证日期：2026-11-29（Asia/Shanghai）。UROV 模块版本保持 1.2.5，用户态 ABI 保持 v1；本次更新内嵌加载器及其集成，不改写历史发布包与审计结论。

`urov-lab` 原来内置 KCLF 1.5.7 的六个 C 单元；独立 `kpms/kclf` 已更新到 1.6.5。迁移以独立项目提交 `a8df85e20114858c63b2aeb52e337173110ffed2` 为源，保留 UROV 的模块入口和读取覆盖语义。

## 两个框架的边界

UROV-Z 把注册的代码页替代影像用于受支持的数据读取。取指和普通代码执行仍使用真实页，因此读取同一地址可以得到影像字节，而执行仍进入当前真实指令。异常模拟负责 AArch64 load、寄存器/FPSIMD 提交、写回和跨页读取；GUP、`process_vm_readv` 与 proc 内存读取由内核辅助路径替换为影像。默认 `writes=rx` 观察到外部写入后退役该页，避免把写入语义伪装成覆盖成功。

KCLF 在目标线程的 EL0 边界借用返回寄存器，跳转到生成的 AArch64 程序。构造函数、析构函数和 bionic linker 调用都在目标用户态执行；内核只准备映射、重定向寄存器、观察完成 token 并清理。请求状态经过 `armed → preparing → ready → running → done/failed`，PID、mm、凭据和 task_work 引用在每个阶段分别持有，`reap` 只回收已经排空的槽位。

## 1.6.5 在 UROV 中的适配

- `kclf.c` 的 standalone KPM 元数据改为 `UROV_KCLF_EMBEDDED` 条件编译，导出 `urov_kclf_preflight/init/control/exit`；版本标签由 `kclf_version.h` 同时提供给模块状态和集成测试。
- UROV 先解析自身 BTF/页表接口、共享 BTF profile，再运行 KCLF preflight；随后发布 overlay hooks，启用真实读取接口，最后创建 KCLF worker 和完成观察 hooks。preflight 不创建异步工作。正常退出先停止 KCLF，再收回 overlay；宿主仍不保证有在途回调时的热卸载安全。
- `kclf_urds` 通过 `urov_z_read_current_real → uz_access_vm` 读取真实代码。这个例外只属于 KCLF 内核准备阶段；注入的 SO 和测试 App 仍遵守 all-callers 覆盖规则。
- `kclf_compat_profile` 保存 task-work、取消函数、`pt_regs`、VMA、mmap 锁和文件 API 的值拷贝。BTF 可释放后，KCLF 仍只使用这些偏移和 ABI 选择；未知原型拒绝对应可选路径，不猜测函数签名。
- 新增 `kclf_file.c`：对可读的 `/data/local/tmp/` 载荷按目标凭据创建 shmem 快照，检查完整写入、ELF 段范围、`.bss` 尾部和头部清理。`kclf_tls.S` 与 `kclf_tls.h` 提供驻留的 EL0 TLS runtime；共享布局中，段、TLS runtime 代码和每次跳板使用同一个后备文件，线程 TLS 数据另行分配。
- manual 的 tmp 暂存路径优先采用最终权限的 `MAP_SHARED` 段映射；共享包络受内核/LSM 拒绝时按构建策略回退到私有 memfd，其他源路径采用文件私有映射。linker 后端仍调用目标 namespace 中的 bionic loader，不能使用 manual 的 `release/images` 生命周期。
- 保留 UROV 原有的 `ke_relro_contains`，取代上游较简单的页取整检查：合法的 link-time padding 不得保护其他 LOAD 的代码或可变数据。ELF 表、符号和重定位仍使用严格的 `ke_contains`。
- `module/btf.h` 改为转引同一份 `kclf_btf.h`，消除旧解析器与新解析器共用 include guard 导致的包含顺序问题；离线检查、overlay 和 loader 使用相同函数原型校验。

```mermaid
flowchart LR
    A[认证 ctl0 请求] --> B[KCLF worker 借用目标 mm 和凭据]
    B --> C[解析 ELF、映射、重定位]
    C --> D[目标 task_work 修改 pt_regs]
    D --> E[EL0 跳板执行构造或 linker]
    E --> F[完成 token、观察、清理]
    B --> G[UROV 同步真实读取接口]
    H[目标与注入 SO 的普通数据读取] --> I[UROV 注册影像]
```

## 构建与验证

`build.ps1` 现在编译七个 KCLF C 单元（含 `kclf_file.c`）和 `kclf_tls.S`，并链接到同一个 `out/urov-z.kpm`；`-OverlayOnly` 完全排除这些单元。集成 APK 通过 `kclf_version.h` 检查加载器版本，避免测试代码继续固定旧版本字符串。

已完成的检查：

- 独立 KCLF 主机 runner 的 21 组测试、UROV 兼容/RELRO/指令扫描回归，以及嵌入式真实读取桥接测试通过。
- KPM、原有 UROV APK 和集成 APK 均在 NDK 26.1.10909125 下构建；KPM 的 `.kpm.info` 为 `urov-z`，加载器状态为 `kclf-1.6.5`。
- Pixel 6 / Android 16 / Linux 6.1.134 / 4 KiB 设备上，`kclf,probe` 报告 `btf=1 source=shared tmp_load=shmem sme=shared`，70/70 完成观察 hook 已安装，准备 worker 正常工作。
- manual 和 linker 后端各运行 3 轮十页 CRC、Dobby hook、四线程压力、活动覆盖期间再次注入和清理，均报告 `RESULT PASS`，最终 overlay inactive、KCLF `no requests`。
- 原有 App `73/73`、生命周期工具 `606` 项父进程断言和默认资源会话通过。并发生命周期测试包含 100 次映射移动/更新、100 次同页影像更新和四线程三通道读取。
- 使用集成后的汇编和 ELF 实现构建的设备 TLS runtime/ELF 专项通过。tmp 源载荷另运行三轮，共 `41` 项设备断言：TLS 模板、BSS、64K 数据对齐、八线程隔离、重复加载、NODELETE release 拒绝、key 耗尽失败和进程退出回收；镜像实际为 `backing=memfd shared=yes`。这里的 64K 是 TLS 数据对齐，不是 64K 内核页测试。
- 普通完整构建、`-Diagnostics` 和 `-OverlayOnly` 均通过。重新构建的普通 KPM 与设备上已验证文件完全相同；用户态 App/测试工具通过 4K/16K ELF LOAD/RELRO 静态检查。

本次普通 KPM SHA-256：`e249f97df01ec4a846e26c855c07f0b1c0b29b637a590af7bbe80c5b7c3107a7`。输出为 `out/urov-z.kpm`；两款 APK 为 `out/app/urov-z-test.apk`、`out/integration/urov-injection-test.apk`。本地证据保存在忽略目录 `out/kclf-sync-1.6.5/`，不含设备 superkey。本次产物通过 [v1.2.5-kclf1.6.5](https://github.com/AndroidReverser-Test/urov-lab/releases/tag/v1.2.5-kclf1.6.5) 分发，历史 Release 附件保持原样。

实机结论仅覆盖上述 Pixel 6、6.1、4K 配置。16K/64K 的 KCLF 代码生成/ELF 模型测试不等同于设备认证；新功能不消除 x16 协作边界、目标权限/namespace、依赖驻留、TLS NODELETE 和不完整 JNI/C++ 集成等限制。设备更新仍使用受控重启替换 KPM，不以 `no requests` 证明宿主跳板可安全热卸载。
