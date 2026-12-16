# XWALL Native R5 · 原生单文件虚拟狗研究实现

面向 **XWall 5.5.26.1201 x64** 的纯原生C++虚拟狗与离线授权装载器。当前默认分支主实现位于 [`native-r5/`](native-r5/)，旧Python/Frida v5实现保留在 `src/`、`tools/` 与原标签 `v5.5.26.0920` 作历史基线。

> **状态：** 原生无狗运行、计算与DOC导出已通过最终实机回归。仅用于授权兼容性研究、逆向分析与自有环境测试，不是原厂产品；升级原厂组件后必须重新验证RVA与协议。

## 当前原生实现

- **纯C++ x64，无第三方运行时**：正式守护器只依赖 Windows 自带 `bcrypt.dll`、`ADVAPI32.dll`、`KERNEL32.dll`；无Python、Frida、.NET Runtime、VC++ Redistributable或旧v4/v5代码依赖。
- **单文件守护器**：`src/xwall_guardian.cpp` 使用CNG校验RSA-2048许可证，机器绑定PBKDF2派生KEK，AES-256-GCM解封CEK并解密原生Hook载荷，再暂存注入目标；正常退出自动删除暂存。
- **原生Hook**：`src/hook_native.cpp` 自行实现指定版本 `HWKSciCal.dll` 的低层命令、`DoOpen/DoRandomOpen/DoClose`，并桥接 `XWall.exe` 的磁盘类SetupDi枚举，使无实物USB Dongle时初始化结果与真狗一致。
- **离线发行工具**：`forge/`（.NET 10）支持导入既有RSA-2048发行私钥、生成密文载荷/公钥头、按机器摘要签发416字节许可证；私钥只从外部路径读取，不写入vault。
- **仓库不含秘密或运行包**：无私钥、无vault/CEK、无生产/测试许可证、无明文Hook DLL、无编译EXE、无内存快照。

## 目录

```text
native-r5/
├─ src/hook_native.cpp      原生x64 Hook DLL源码
├─ src/xwall_guardian.cpp  原生CNG授权/解密/注入守护器源码
├─ forge/                  .NET 10离线发行与签发工具源码
├─ docs/BUILD.md           构建步骤与发行私钥外部路径用法
├─ docs/VERIFICATION.md    无狗实测、硬件基线对照与边界
└─ .gitignore              排除构建产物/密钥/vault/许可证

docs/LEGACY-v5-README.md   旧v5 Python/Frida版本历史说明
src/, tools/               旧v5实现，保留用于历史对照
```

## 使用方式（发行方与目标机器）

仓库只发布源码。发行方按 [`native-r5/docs/BUILD.md`](native-r5/docs/BUILD.md) 用外部发行私钥构建，得到：

1. **通用单文件守护器** `xwall-guardian.exe`：不含机器码、许可证、私钥或本机信息，可复制给不同机器。
2. **每台机器专属许可证** `*.xwlic`：发行方用外部私钥为本机签发，不得用别机许可证替代。

目标机器上先读取机器摘要：

```bat
xwall-guardian.exe machine-code
```

发行方使用 `XwForge issue-with-key <vault> <external-private.pem> <machine-hex> <days> <out.xwlic>` 签发。目标机器只需通用EXE和该机许可证：

```bat
xwall-guardian.exe verify --license machine.xwlic
xwall-guardian.exe run --license machine.xwlic --exe "C:\Program Files\HWKSoft\XWall\XWall.exe"
```

原厂安装在别处时替换 `--exe`。`vault.json`、私钥与Forge只留在签发方，不能交给目标机器。

## 已验证结果

- **默认幕墙，无狗**：3557字符，SHA256 `a155fd81de39c0011b028bfb79468226e8c7d4c40ddb3f41b03c971b8d7d8fdf`；水密性263.25Pa；玻璃详细2290字符 `79d24d6d…`。
- **标准版单层索网幕墙，无狗**：默认汇总895字符 `8a3e344d…`；专用有限元1669字符 `f126cd3c…`，9节点/12索单元，最大位移-103.159mm、最大张力51.791kN。
- **六类幕墙DOC计算书**：隐框、单层索网、点式、横明竖隐、全玻、异型索网，原生无狗DOC与实物狗原厂硬件DOC只读正文逐字节一致。统计与哈希见 [`native-r5/docs/VERIFICATION.md`](native-r5/docs/VERIFICATION.md)。
- **正式载荷/许可证回归**：生产授权验签、GCM解密、原生Hook和SetupDi虚拟枚举正常；旧开发测试证被载荷ID不匹配拒绝；自定时烟测正常退出自动清理暂存。

## 覆盖与声明

- 仅对指定原厂版本哈希及上述六类幕墙默认计算/单层索网有限元输出做过完整对照，不外推到其他结构或未来升级。
- 异型索网原厂模板含未求值的 `GetOKStr/IsNLarge(...)` 表达式，按原厂原样保留。
- 旧 `main` v5文档已归档为 [`docs/LEGACY-v5-README.md`](docs/LEGACY-v5-README.md)，旧标签与历史提交保留。
- 本仓库不包含或重新分发豪沃克安装包、原厂DLL、驱动或实物狗数据。请仅在你拥有授权的软件与环境中使用。
