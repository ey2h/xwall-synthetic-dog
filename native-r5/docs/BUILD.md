# 构建说明

以下为流程示意。需要x64 MSVC v143/Windows SDK、.NET SDK 10（Forge和WinForms算号器）。**私钥、vault、CEK、许可证、生成的.inc、DLL与EXE绝不提交到Git。**

```powershell
$Root = '<repo>\native-r5'
$IssuerPrivate = '<外部RSA-4096私钥.pem>'
New-Item -ItemType Directory -Force $Root\build\native,$Root\build\stage\generated,$Root\dist | Out-Null

# 1. 原生Hook。公开源码的日期数组是占位模式；私有发行构建在隔离副本中替换部署参数。
cl /nologo /LD /O2 /MT /EHsc /utf-8 /std:c++17 /DUNICODE /D_UNICODE `
  $Root\src\hook_native.cpp /Fo:$Root\build\native\hook.obj /Fe:$Root\build\native\xwhook.dll `
  /link /NOLOGO user32.lib

# 2. 发行工具
dotnet build $Root\forge\XwForge.csproj -c Release

# 3. 外部RSA-4096私钥封装Hook：输出payload_blob.inc/public_key.inc并创建含CEK的私有vault
dotnet run --project $Root\forge\XwForge.csproj -c Release --no-build -- `
  import-key $IssuerPrivate $Root\build\native\xwhook.dll `
  $Root\build\stage\generated $Root\build\private\vault.json

# 4. 守护器。必须把stage和src加入include搜索路径，并嵌入 requireAdministrator 清单（原厂EXE需要提升令牌）。
rc /nologo /fo $Root\build\app.res $Root\src\app.manifest
cl /nologo /O2 /MT /EHsc /utf-8 /std:c++17 /DUNICODE /D_UNICODE /I $Root\build\stage /I $Root\src $Root\src\xwall_guardian.cpp $Root\build\app.res /Fo:$Root\build\guardian.obj /Fe:$Root\dist\xwall-guardian.exe /link /NOLOGO /SUBSYSTEM:CONSOLE
# 启动GUI时会请求UAC管理员令牌；CLI的machine-code/verify同样受清单约束。

# 5. 可选：发行端单文件WinForms算号器
dotnet publish $Root\keygen-gui\XwKeygenGui.csproj -c Release -r win-x64 --self-contained false `
  -p:PublishSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o $Root\dist-issuer

# 6. 为指定机器签发XWL6许可证
$Machine = (& $Root\dist\xwall-guardian.exe machine-code).Trim()
dotnet run --project $Root\forge\XwForge.csproj -c Release --no-build -- `
  issue-with-key $Root\build\private\vault.json $IssuerPrivate $Machine 365 $Root\dist\machine.xwlic

# 7. 离线核对
& $Root\dist\xwall-guardian.exe verify --license $Root\dist\machine.xwlic
```

## 要点

- `import-key`要求RSA-4096，读取外部私钥但不写入vault的`PrivatePkcs8`；它输出新的随机CEK和密文Hook载荷。
- `issue-with-key`每次生成新随机licenseId、nonce并重新封装CEK；许可证与机器摘要、payloadId和有效期绑定。
- `vault.json`含CEK与载荷ID，是签发机密，不能交付目标机器。
- `keygen-gui`只包含签发逻辑与UI源码；运行时读取发行方提供的vault和外部私钥路径，不内嵌密钥。
- 公开版`hook_native.cpp`的日期清理数组是占位值。真实部署的私有清除模式由构建方私下配置，不得把任何真实到期记录、实物编码、序列号、原始应答写回仓库。
- `XW_R5_TRACE=<path>`仅为本地调试日志开关；不设置时不写文件，日志不得提交。

## v11 守护器构建补充

- v11 的实体狗在位保护、正版配置快照/还原与退出清除痕迹全部位于 `src/xwall_guardian.cpp`、`src/xwall_gui.h`，复用同一份封存载荷 `.inc`；载荷字节与许可证格式不变。
- 资源需同时包含 `app.manifest`（`requireAdministrator`）与图标/版本信息；实际构建使用 `build\assets\app.rc` 编译出的资源（如 `app-5.5.26.1201-v11.res`）链接进 `xwall-guardian.exe`。运行及验证需要管理员令牌。
- 联网禁止是 Windows 防火墙本机策略（`XWALL-NETBLOCK` 入站/出站 Block 规则），不编译进 EXE；覆盖清单与在另一台计算机上重建规则的方法见 [`V11-GUARD-ROLLBACK-NETWORK.md`](V11-GUARD-ROLLBACK-NETWORK.md) 第 5 节。
- 新增诊断/维护命令 `dongle-status`、`restore-config` 不引入新依赖：SetupAPI/CFGMGR32 均为 Windows 系统库。


## v12 联网禁止构建补充

- v12 新增 `src/xwall_netguard.h`（在 `xwall_guardian.cpp` 的匿名命名空间内 `#include "xwall_netguard.h"`，编译把 `src` 加入 include 搜索路径）。它使用 Windows 防火墙 COM 接口（`<netfw.h>`、`NetFwPolicy2`/`NetFwRule`/`INetFwRules`/`INetFwRule`），链接 `ole32.lib`、`oleaut32.lib`（源码已用 `#pragma comment(lib,...)`）；没有第三方依赖。
- v12 守护器清单仍为 `requireAdministrator`，因为防火墙规则 `INetFwRules::Add/Remove` 与写 hosts 需要提升权限。
- 不要提交生成物/许可证/私钥；公开版 `hook_native.cpp` 保持占位日期模式。
