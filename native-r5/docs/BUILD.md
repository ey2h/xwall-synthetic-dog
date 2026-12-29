# 5.5.26.1218 构建与签发说明

以下步骤在拥有授权测试目标的私有构建目录执行。私钥、vault、CEK、明文载荷、分片密钥、许可证与编译产物不得提交到仓库或公开 Release。随机密钥/时间戳会使成品哈希与公开说明不同；正式私发成品哈希只用于校验该次发行。

## 依赖

- Windows x64，Visual Studio 2022 C++ Build Tools（MSVC v143 / Windows 10/11 SDK）与 x64 Host `cl.exe`/`rc.exe`。
- .NET 10 SDK（构建 Forge、签发 GUI）；Python 3.12 + cryptography（生成 RSA、AES-GCM 封装脚本）；UPX 5.2.0 Win64（GitHub 官方发布，zip SHA-256 `b471ebf1b7f20f4a89150264ed9a008a2a5bfd247f3c6d1184a75bb59ca08f5d`）。
- 自带合法授权的安装副本（本交付实测 XWall.exe 文件版本 5.5.26.1218）；不修改原厂安装目录。

下面示例假设工作目录为 `native-r5/`，所有 build 输出只在私有树。

## 1. 可选：签发密钥对（仅发行方）

```powershell
# 例：公私钥放私有目录；也可由发布方外部 HSM/KMS 生成并导出测试用 PEM
$private = "<private dir>\issuer-rsa4096-private.pem"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out $private
```

`forge` 会从外部读取 RSA-4096 私钥；`vault.json` 保存随机 CEK/payload ID，属于签发机密。

## 2. 原生 Hook 与授权引擎

```powershell
# 设置 MSVC include/lib 环境（Developer PowerShell 或 vcvars64.bat）
$S = "src"; New-Item -ItemType Directory -Force build\native,build\forge,build\packed,dist | Out-Null
cl /nologo /LD /O2 /MT /EHsc /utf-8 /std:c++17 /DUNICODE /D_UNICODE src\hook_native.cpp /Fo:build\native\hook.obj /Fe:build\native\xwhook.dll /link /NOLOGO user32.lib
dotnet build forge\XwForge.csproj -c Release -o build\forge
```

公开版 Hook 的 `kRealDateXor` 是占位模式；私有发行构建只在私有目录替换为实际清理参数。1218 SetupAPI 槽 `0x5A0358`、顺序 `GetClassDevsW, DestroyDeviceInfoList, EnumDeviceInfo, GetDeviceRegistryPropertyW` 可由新版数据库反编译复核。

## 3. 封装 Hook 并编译内层 guardian

```powershell
$gen = "build\packed\generated"; $vault = "<private dir>\vault.json"
New-Item -ItemType Directory -Force $gen | Out-Null
build\forge\XwForge.exe import-key $private build\native\xwhook.dll $gen $vault
# 编译资源：版本号应等于被测 XWall.exe 的 5.5.26.1218，清单 requireAdministrator
# 可参照 src\app.manifest、protector\outer.rc 的 VERSIONINFO 格式自建 rc；勿把生成资源提交
rc /nologo /fo build\packed\inner.res <private\app.rc>
cl /nologo /O2 /MT /EHsc /utf-8 /std:c++17 /DUNICODE /D_UNICODE /I build\packed\generated -I src src\xwall_guardian.cpp build\packed\inner.res /Fo:build\packed\inner.obj /Fe:build\packed\inner.exe /link /NOLOGO /SUBSYSTEM:CONSOLE
```

`inner.exe` 只留在私有构建树，不直接发行。

## 4. UPX + AES-256-GCM 外层壳 + 外层 UPX

最终外层的内部资源名 `payload.bin` 随资源类型 610 / ID 501 嵌入，由 `protector\outer.rc` 描述；`icon.ico` 可放入私有构建目录或删除 ICON 行。

```powershell
# 内层压缩
upx --best --lzma -f build\packed\inner.exe -o build\packed\inner-upx.exe
upx -t build\packed\inner-upx.exe

# 随机 AES-256-GCM 密钥/nonce：生成 payload.bin 与 key_material.inc（私有，不可提交）
python protector\build_protect.py seal build\packed

# 外层 rc：把 protector\protector.manifest 复制为同目录 manifest 文件名并准备 icon.ico（若 rc 引用）
rc /nologo /fo build\packed\outer.res protector\outer.rc
cl /nologo /O2 /MT /EHsc /utf-8 /std:c++17 /DUNICODE /D_UNICODE /I build\packed protector\outer.cpp build\packed\outer.res /Fo:build\packed\outer-obj.obj /Fe:build\packed\outer-unpacked.exe /link /NOLOGO /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup
upx --best --lzma -f build\packed\outer-unpacked.exe -o dist\XWall-MianGou-5.5.26.1218.exe
upx -t dist\XWall-MianGou-5.5.26.1218.exe
```

`build_protect.py` 默认输出到 `native-r5/build/packed/`，也可显式传私有构建目录。`protector/README.txt` 说明生成物不入公开源码。内层读取 `XWALL_PACKED_HOST_V1`（外层设置为最终 exe 路径）来查同目录 `.xwlic`、绑定防火墙到最终外层路径；该变量缺省时退回进程实际镜像路径。

外层启动时先做 AES-GCM 认证，再将已验证内层写到随机 `xwmg_*.tmp.exe`，绑定外层路径并透传 stdout/stderr/退出码；内层退出后外层主动删除临时文件。发行目录不要放明文 `inner.exe` 或 `inner-upx.exe`。

**无控制台窗口**：外层必须用 `/SUBSYSTEM:WINDOWS`（`wWinMain` 入口，PE 子系统 2），不能编译为 CONSOLE；内层引擎虽保留 CONSOLE 子系统供 `wmain`，外层以 `CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW` 启动，并在没有终端时传入可继承的 NUL 静默标准句柄，因此双击最终 exe 只出现启动器 GUI，不会另弹黑色命令框。仅当外层从既有终端被调用时才 `AttachConsole(ATTACH_PARENT_PROCESS)` 借用父终端输出；绝不可 `AllocConsole`。

## 5. 签发本机许可证（仅发行方）

```powershell
# 目标机只读命令：得到 64 位机器码
dist\XWall-MianGou-5.5.26.1218.exe machine-code

# 使用本次发行的新 vault + 对应 RSA-4096 私钥；旧 1201 签发材料不能签此载荷
build\forge\XwForge.exe issue-with-key $vault $private <64位机器码> 365 <目标机.xwlic>
# 目标机同目录放置 exe 与 xwlic 后验证
dist\XWall-MianGou-5.5.26.1218.exe verify --license <目标机.xwlic>
```

只有到期/续期且 payload 未变时，仅需用原签发私钥和 vault 重新 `issue-with-key`，启动器无须重编译。若原厂升级、重打包或换密钥/CEK 导致 payload ID 不匹配，必须按新版本重新构建并发布新的签发材料。

可选定签发 GUI（仅发行方）：

```powershell
dotnet publish keygen-gui\XwKeygenGui.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o <private-issuer-dir>
```

签发 GUI 支持命令行参数传入私有 vault 与外部私钥，也支持把 `vault.json`、`issuer-rsa4096-private.pem` 与 `XwKeygenGui.exe` 同目录放置：**无参数直接双击 exe 时自动发现并预填这两个同目录路径**（状态栏显示“已自动加载同目录签发材料”），不会自动加载别处的旧版材料。GUI/Forge 源码不含真实私钥或 vault。

## 6. 发布前检查

1. `git status --ignored --short` 与候选文件扫描：不能含私钥块、真实 vault CEK/payload ID、生成的 `*.inc`、许可证、明文载荷、`.exe/.dll/.pdb` 外发误入源码树。
2. Release 只附成品 exe 与校验文本；不公开本机绑定 `.xwlic`。
3. 成品先通过 `upx -t`、`verify`、最终加壳 GUI 启动、真实 XWall 启动/退出清理、离线硬闸退出码 3、实物在位退出码 4、篡改密文认证失败测试。
