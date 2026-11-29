# UROV-Z 1.2.5 / KCLF 1.6.5

2026-11-29（Asia/Shanghai），Android ARM64 实验性预发布。发布标签为 `v1.2.5-kclf1.6.5`；KPM 和两款测试 APK 的 UROV 版本仍为 1.2.5，用户态 ABI 仍为 v1。原 v1.2.5 Release 保留原附件。

本次将内置加载器从 KCLF 1.5.7 同步到独立仓库提交 `a8df85e20114858c63b2aeb52e337173110ffed2` 的 1.6.5，接入准备 worker、文件后备映射、tmp 源文件暂存、共享映射和 payload-local PT_TLS/TLSDESC。UROV 的真实内存读取接口、共享 BTF profile、RELRO 检查和模块生命周期适配得到保留。实现分析及限制见 [迁移记录](KCLF-1.6.5-MIGRATION.zh-CN.md)，构建与命令见 [项目 README](../README.md)。

| 附件 | 内容与本次验证范围 |
|---|---|
| `urov-z.kpm` | 普通完整构建，内置 KCLF 1.6.5；本次设备实测文件 |
| `urov-z-diagnostics.kpm` | 开启性能诊断计数的完整构建；本次构建验证 |
| `urov-z-overlay-only.kpm` | 完全省去加载器实现；本次构建验证 |
| `urov-z-test.apk` | 原有 UROV 读取/API 测试；1.2.5 / versionCode 125 |
| `urov-injection-test.apk` | 十页 Dobby/CRC/注入联合测试，版本检查与模块共用定义；1.2.5 / versionCode 125 |
| `BUILD-INFO.txt` | 源码提交、上游基线、工具链和构建配置 |
| `VALIDATION.txt` / `VALIDATION.json` | 验证摘要、各产物哈希和设备范围 |
| `SHA256SUMS` | 以上全部附件的 SHA-256 |

三种 KPM 的模块名都为 `urov-z`，每次选择一种加载。完整模式的状态应含 `loader=kclf-1.6.5`；overlay-only 模式不提供加载器命令。两款 APK 使用已有的本地测试签名，签名私钥不作为附件上传。

本次通过的检查：KCLF 21 组主机测试、68 项共享 BTF profile 检查、UROV 兼容/指令/RELRO 回归、嵌入真实读取接口测试，以及 4K/16K 用户态 ELF 布局检查。Pixel 6 / Android 16 / Linux 6.1.134 / 4K 设备上通过 73 项 App 回归、606 项生命周期父进程断言、默认资源会话、manual/linker 各三轮联合测试，以及 41 项 TLS 注入断言。最终覆盖 inactive，加载器请求和 manual 驻留镜像均已清空。普通完整 KPM 重复构建与设备实测文件 SHA-256 一致。

实机结论限于上述设备配置，诊断版和 overlay-only 版本次未替换到设备运行。KCLF 的 16K/64K 主机模型不等于对应页大小的实机验证。需遵守 x16 协作边界、目标权限/namespace、依赖驻留及 TLS NODELETE 生命周期。替换 KPM 使用受控重启。

普通完整 KPM SHA-256：`e249f97df01ec4a846e26c855c07f0b1c0b29b637a590af7bbe80c5b7c3107a7`。

English: This prerelease updates embedded KCLF to 1.6.5 while retaining UROV module/app version 1.2.5 and ABI v1. The default full KPM and both APKs were tested on Pixel 6 / Android 16 / Linux 6.1.134 / 4K. Diagnostic and overlay-only variants were build-validated. See the migration report and validation attachments for scope and limitations.
