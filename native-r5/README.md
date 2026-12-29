# Native 原生实现 · XWALL 文件版本 5.5.26.1218

本目录是当前有效的原生 x64 实现：虚拟狗、离线授权、正版配置保护、原版进程断网阻断与最终加壳发行链。运行不需要 Python、Frida 或 .NET Runtime（只有构建/签发端工具需要 .NET SDK/Runtime）。

> 仅用于自有、获授权的软件/硬件与数据环境研究，不是原厂产品；原厂升级须重新核对二进制与协议。

## 文件

```text
src/hook_native.cpp       1218 Hook：新 SetupAPI 槽 0x5A0358、新 thunk 顺序、仅 XWall.exe 安装硬件枚举兼容
src/xwall_guardian.cpp    原生内层授权验证、RSA-4096/PBKDF2/AES-GCM、实体狗保护、配置快照还原、清理、路径绑定
src/xwall_gui.h           Win32 图形启动器、托盘、离线许可自动发现；界面只写对应原版 5.5.26.1218
src/xwall_netguard.h      Windows 防火墙 COM（原版进程入/出站 Block）+ hosts 受管段 + 启动硬闸
src/app.manifest          requireAdministrator + Common Controls v6
protector/outer.cpp       AES-256-GCM 认证密文外层壳、临时解密内层生命周期
protector/build_protect.py 构建时随机密钥/分片/密文资源生成脚本
protector/outer.rc       外层资源脚本；icon.ico/payload.bin 等生成物不提交
protector/README.txt     构建机密说明
forge/Program.cs          .NET 10 载荷封装/许可证签发引擎源码
keygen-gui/Program.cs     可选定 WinForms 签发 GUI 源码；从外部读取 vault + 私钥，不含机密
docs/BUILD.md             构建与签发步骤
docs/VERIFICATION-5.5.26.1218.md  本轮脱敏验证摘要
docs/V11*.md, docs/VERIFICATION.md 等旧文档仅记录 1201 历史
```

## 关键版本/安全边界

- 版本号只对应原版 `XWall.exe` 的 `5.5.26.1218`；不是自定义启动器小版本。最终发行文件名与内部 FileVersion/ProductVersion 都用该版号。
- `XWall.exe` SetupAPI 函数表在新版移位且顺序交换；旧 1201 的 RVA 不适用。`XStrCal.exe` 仅冒烟验证启动初始化。
- 断网规则直接绑定原版进程，联网状态解除时不会启动原版程序（退出码 3）；退出启动器不会自动恢复联网。
- 实际物理加密狗在线时拒绝虚拟狗启动（退出码 4），防止合成身份污染实体硬件记录。
- 最终加壳件把内层解密到临时文件 `xwmg_*.tmp.exe` 运行，外层退出后主动清理；密钥分片、vault、RSA 私钥、许可证、明文内层/载荷不入库。
- 公网源码中的 `kRealDateXor` 数组是旧版留下的无害占位模式；正式发行构建使用私有构建参数。公开源码足以理解与重建工具本体，但默认不保证与私发成品逐字节相同。
- 新 1218 载荷使用新的 issuer RSA-4096 与随机 CEK/vault；旧 1201 签发材料不可直接为 1218 签出有效许可证。

详细验收见 [docs/VERIFICATION-5.5.26.1218.md](docs/VERIFICATION-5.5.26.1218.md)。
