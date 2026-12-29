# XWall Native · 5.5.26.1218 原生免狗启动器（研究实现）

面向 **原版 XWall.exe 文件版本 5.5.26.1218（x64）** 的原生 C++ 虚拟狗、离线授权与加壳发布。当前实现位于 [`native-r5/`](native-r5/)；本仓库同时保留旧 Python/Frida 实验代码于 `src/`、`tools/` 作为历史资料。

> 仅用于自有软件/硬件环境的授权兼容性、互操作与逆向研究，不是原厂产品。原厂再升级后必须重新核对二进制与协议。

## 当前版本口径

- 版本号只对应原版 `XWall.exe` 的文件/产品版本：**5.5.26.1218**；不另起自定义启动器版本号。
- 文件名示例：`XWall-MianGou-5.5.26.1218.exe`；资源 `FileVersion/ProductVersion` 同样为 `5.5.26.1218`。
- 官方安装包工作区文件名中的 `V5.5.1222` 是发行/宣传命名，本代码与发布标签以二进制文件版本 `5.5.26.1218` 为准。
- 同机 `XStrCal.exe` 文件版本是 `5.5.10.28`；本实现只做它在新版虚拟狗下的启动与初始化冒烟，不涉及完整结构计算验收。

## 5.5.26.1218 重建内容

- **新版本基线**：对已安装的 1218 二进制逐个做 SHA-256；旧 `XWall1201.rar` 解出的数据库属于 1201 阶段，不作为 1218 的 RVA 依据。使用 IDA 9.5 对 1218 的 `XWall.exe`、`HWKSciCal.dll` 重新建库并反编译。
- **新版硬件探测适配**：新版 `XWall.exe` 的 SetupAPI thunk 表移到 RVA `0x5A0358`，且顺序改为 `GetClassDevsW / DestroyDeviceInfoList / EnumDeviceInfo / GetDeviceRegistryPropertyW`；Hook 只对 `XWall.exe` 安装虚拟磁盘枚举，`XStrCal.exe` 跳过。
- **离线授权**：内层原生 `xwall_guardian` 使用外部 RSA-4096 私钥签发本机绑定 `.xwlic`，凭据验证通过后解密执行内存中的引擎；仓库/发行目录均不放私钥、vault 或 CEK。
- **实物狗保护**：检测 `ROCKEY`、`USB Dongle 32`、`VID_096E&PID_0403` 等在用节点；实物在位时拒绝启动（退出码 4）。
- **配置还原与痕迹清理**：运行前快照 `hwksoftconfig.ini`、`hwutil.ini`、`HWKAutoUpdate.ini`；原版进程结束后还原、删除虚拟狗运行痕迹，退出后清除本机暂存。

## 断网硬闸：直接保护原版进程

断网不是仅靠界面提示，而是操作系统防火墙对本机原版进程的硬阻断：

- `block-network` / 界面【禁止】为原厂目录内所有 exe（含 `XWall.exe`、`XStrCal.exe`、更新器与工具）、本地 `HWKAutoUpdate.exe` 和当前启动器路径建立**入站 + 出站 `Action=Block`** 规则，通常 14 个程序 × 2 = 28 条。
- hosts 受管段把 `www.hwksoft.com`、`hwksoft.com`、`hwksoft.net`、`update.hwksoft.com`、`ms5731009.xincache2.cn`、`xincache2.cn` 映射到 `127.0.0.1`。
- 启动前必须同时满足：受管 hosts 存在、目标原版 exe 的入/出站 `Block` 规则均启用。仅验签/解密成功不够；网络开放时 `run` 退出码 **3**，stderr `ENGINE_DENIED NETWORK_NOT_BLOCKED`，不创建原版进程。
- 只有点击【恢复】或执行 `restore-network` 才撤销隔离；退出启动器不会自动联网。

## 加密混淆套壳（最终发行件）

最终对外可执行文件采用两层保护：

1. 原生内层引擎先以 UPX 5.2.0 `--best --lzma` 压缩。
2. 压缩后的内层用**每次构建新生成的随机 AES-256-GCM 密钥和 nonce** 封装成一个认证密文资源（`XGP2` 头、128-bit tag、密文长度绑定、认证 AAD）。密钥仅分成两片编译进外层壳的私有构建，不提交到仓库。
3. 原生 C++ 外层壳 `requireAdministrator`，运行时先验证并解密到随机命名的临时内层 `xwmg_*.tmp.exe`，设置 `XWALL_PACKED_HOST_V1` 为外层真实路径，启动内层并透传参数/退出码；内层退出后外层主动删除暂存。内层优先以该环境变量定位同目录许可证并绑定防火墙规则到最终外层路径。
4. 外层壳自身再经 UPX `--best --lzma` 压缩。发行目录不附明文内层/分片密钥；`native-r5/protector/README.txt` 说明哪些生成物不公开。
5. 外层为 **Windows GUI 子系统**（`wWinMain`，PE Subsystem 2），内层以 `CREATE_NO_WINDOW` 启动并传静默标准流；双击只出现图形启动器，不再弹黑色命令窗口。只有从已有终端调用诊断子命令时才 `AttachConsole(ATTACH_PARENT_PROCESS)` 借用原终端，不新开控制台。

边界：该方案是 AEAD 密文 + 压缩 + 原生包装壳，可提高静态提取和直接篡改二进制的门槛；不是 VMProtect/Themida 类商业虚拟机级强混淆，也不承诺对有能力动态逆向的分析者不可破解。

## 目录

```text
native-r5/
├─ src/hook_native.cpp       1218 原生 x64 Hook（公开版日期清理模式为无害占位）
├─ src/xwall_guardian.cpp    原生授权验签、解封、运行器；实体狗保护/配置还原/退出清理
├─ src/xwall_gui.h           Win32 GUI、托盘、授权状态、联网【禁止】【恢复】按钮
├─ src/xwall_netguard.h      防火墙 COM 规则、hosts 受管段、启动前断网门禁
├─ src/app.manifest          requireAdministrator + Common Controls v6
├─ protector/                AES-256-GCM 外层壳与构建期密封脚本（不含生成的分片密钥）
├─ forge/                    .NET 10 离线载荷封装与本机许可证签发工具源码
├─ keygen-gui/               可选定 WinForms 签发 GUI 源码（读取外部私钥与 vault）
├─ docs/BUILD.md             1218 重建、加密套壳与签发步骤
├─ docs/VERIFICATION-5.5.26.1218.md  脱敏验证摘要与边界
└─ docs/                     旧 1201/v11-v12 历史记录（仅作沿革）
src/, tools/                  早期 Python/Frida 研究资料，不参与当前原生运行时
```

## 获取/使用

仓库树只保存源码、构建脚本和脱敏说明。GitHub Release 标签 `v5.5.26.1218` 提供：

- `XWall-MianGou-5.5.26.1218.exe`：最终 AES-256-GCM + UPX 包装的原生启动器；
- `XWall-MianGou-5.5.26.1218.exe.sha256`：发布件校验值。

机器绑定的 `.xwlic` 许可证和发行方密钥不会公开上传；持有离线授权时按仓库源码/文档的机器码流程由发行方单独签发。运行发行件时将它和授权 `.xwlic` 放同一目录。旧 1201 的库、偏移与许可证不用于 1218。签发 GUI 已实测：直接无参数双击时从 exe 同目录自动发现并预填 `vault.json` 与 `issuer-rsa4096-private.pem`，填入目标机 64 位机器码即可生成 1218 许可证。

## 验证与边界

- 1218 关键入口已由 IDA 新建库+反编译核对；最终加壳件已实测原版 `XWall.exe` 启动到真实主窗口、`XStrCal.exe` 启动初始化、授权兼容/自动发现、断网硬闸、实物保护拒绝、配置还原与退出清理。
- 完整原生 RTF 计算书导出功能基线在加密打包前直接运行同版本内层引擎验证通过；加壳后的最终发行件复测启动与保护链（详见验证文档）。
- 不是全部变化 PE 的全量函数级重挖审计，也未逐个验收所有标准/高级计算模块；原厂升级后至少重新核对 `XWall.exe` SetupAPI 槽与 `HWKSciCal.dll` 入口。

## 历史版本

- `v5.5.26.0920`：早期 Python/Frida/合成狗研究快照与 Word 彩色修复记录，见 Git 历史与旧 Release。
- `5.5.26.1201`：此前 v10–v12 原生实现阶段；`native-r5/docs/` 下保留的历史说明仅适用于当时定义与版本，不应当成 1218 的验证依据。
