# XWALL Native R5 · 原生单文件虚拟狗研究实现

面向 **XWall 5.5.26.1201 x64** 的纯原生C++虚拟狗与离线授权装载器。正式发行件的文件版本与产品版本跟随原厂，统一为 **5.5.26.1201**。当前主实现在 [`native-r5/`](native-r5/)；旧Python/Frida v5实现保留在 `src/`、`tools/` 作为历史基线，不参与原生运行。

> 仅用于授权兼容性研究、逆向分析及自有环境回归，不是原厂产品。原厂组件升级后必须重新验证RVA与协议。

## 最终实现

- **守护器**：纯C++ Win32 GUI单文件程序，CNG校验RSA-4096 PSS/SHA-512许可证，PBKDF2-HMAC-SHA512派生KEK，AES-256-GCM封装CEK并解密Hook载荷；带托盘、单实例、机器码与许可证导入。
- **许可证**：XWL6格式672字节，RSA-4096签名；机器摘要与载荷ID绑定，每次封装使用独立CEK和随机nonce。
- **完全合成Hook**：低层身份、Key、许可证与GetNext命令只返回独立合成数据或零填充占位；在`ByteString::decode`返回点把授权状态替换为合成语义，由原厂自己的计算与导出逻辑继续工作。
- **隐私加固**：发行Hook不包含实物原始应答；运行时清理部署相关的到期文本残留并显示合成日期；旧实物凭据不进入运行时状态。
- **离线发行工具**：`native-r5/forge/`为.NET 10发行工具，支持导入外部RSA-4096私钥、生成密文载荷与签发许可证。
- **单文件算号器**：`native-r5/keygen-gui/`为可选WinForms发行端GUI，直接读取外部vault和私钥路径，不内嵌任何密钥或生产许可证。
- **仓库只含源码和脱敏记录**：无私钥、vault、CEK、生产/测试许可证、明文Hook DLL、编译EXE、原厂二进制、内存快照或真实实物序列。

## 目录

```text
native-r5/
├─ src/hook_native.cpp       最终原生x64 Hook源码（公开版日期模式为无害占位）
├─ src/xwall_guardian.cpp    原生授权、解密、注入与运行器源码
├─ src/xwall_gui.h           Win32 GUI与托盘源码
├─ forge/                    .NET 10离线封装与签发工具
├─ keygen-gui/               可选单文件WinForms算号器源码
├─ docs/BUILD.md             私有发行密钥外置的构建流程
├─ docs/VERIFICATION.md      最终构建实测、计算书对照与边界
└─ .gitignore                排除产物、密钥、vault、许可证和轨迹
docs/LEGACY-v5-README.md     旧v5 Python/Frida历史说明
src/, tools/                 旧v5实现，仅供历史对照
```

## 使用流程

发行方按 [`native-r5/docs/BUILD.md`](native-r5/docs/BUILD.md) 用外部发行私钥构建。仓库不提供现成EXE或许可证。

```bat
xwall-guardian.exe machine-code
XwForge issue-with-key <vault.json> <external-rsa4096-private.pem> <machine-hex> <days> <machine.xwlic>
xwall-guardian.exe verify --license machine.xwlic
xwall-guardian.exe run --license machine.xwlic --exe "C:\Program Files\HWKSoft\XWall\XWall.exe"
```

发行端GUI可由`XwKeygenGui.exe [vault路径] [外部私钥路径]`预填输入；私钥、vault和Forge只留签发方，不能分发给目标机器。

## 最终构建实测

- 默认幕墙：3557字符，SHA256 `a155fd81de39c0011b028bfb79468226e8c7d4c40ddb3f41b03c971b8d7d8fdf`；水密性263.25Pa；玻璃明细2290字符 `79d24d6d…`。
- 隐框幕墙：汇总4750字符 `ae008184…`；导出DOC正文78143字符、UTF-8 134500字节、SHA256 `703f4d9f…`，与原厂硬件保存记录逐字节一致；141页、95表、78图。
- 运行时只读扫描：最终XWall进程内存未见实物HDSR/FACT、原始Key或原始应答；部署相关到期记录由Hook清理为合成日期。
- 授权回归：RSA-4096验签、PBKDF2、AES-GCM封装、载荷解密、注入与正常退出清理通过。

详见 [`native-r5/docs/VERIFICATION.md`](native-r5/docs/VERIFICATION.md)。

## 边界

- 仅针对指定版本XWall.exe/HWKSciCal.dll/HWKUtil.dll的哈希验证；不外推到未来版本或其他结构。
- 物理狗外壳刻印、USB设备接入状态以及其它进程直接访问实物狗，不属于虚拟狗软件能消除的范围。
- 公开源码中的日期清理模式为占位值；真实部署参数由构建方私下提供，绝不能提交到Git。
- 本项目与原厂无关；仅在拥有授权的软件、硬件与数据环境使用。
