# 构建说明

以下命令仅示意流程，路径均使用占位符。需要 x64 Native Tools、MSVC v143、Windows SDK 和 .NET SDK 10。不得把外部私钥、生成的 vault、许可证或明文DLL提交到 Git。

```powershell
$Root = '<repo>\native-r5'
$IssuerPrivate = '<external-existing-rsa2048-private.pem>'
New-Item -ItemType Directory -Force $Root\build\native,$Root\build\stage\generated,$Root\dist | Out-Null

# 1. 编译原生 Hook DLL（发布时不附此明文DLL）
cl /nologo /O2 /MT /DUNICODE /D_UNICODE /LD `
  $Root\src\hook_native.cpp /Fo:$Root\build\native\hook.obj /Fe:$Root\build\native\xwhook.dll `
  /link /NOLOGO

# 2. 构建离线发行工具
dotnet build $Root\forge\XwForge.csproj -c Release

# 3. 用既有发行私钥加密原生Hook载荷。genDir 的父目录用于编译时 include。
dotnet run --project $Root\forge\XwForge.csproj -c Release --no-build -- `
  import-key $IssuerPrivate $Root\build\native\xwhook.dll `
  $Root\build\stage\generated $Root\build\sensitive\vault.json

# 4. 编译单文件守护器（/I 指向包含 generated 子目录的 stage）
cl /nologo /O2 /MT /std:c++17 /DUNICODE /D_UNICODE `
  /I $Root\build\stage $Root\src\xwall_guardian.cpp `
  /Fo:$Root\build\guardian.obj /Fe:$Root\dist\xwall-guardian.exe /link /NOLOGO

# 5. 本机签发；machine-code 输出为32字节hex机器摘要
$Machine = (& $Root\dist\xwall-guardian.exe machine-code).Trim()
dotnet run --project $Root\forge\XwForge.csproj -c Release --no-build -- `
  issue-with-key $Root\build\sensitive\vault.json $IssuerPrivate $Machine 365 `
  $Root\dist\local.xwlic

# 6. 离线验证载荷授权与运行
& $Root\dist\xwall-guardian.exe verify --license $Root\dist\local.xwlic`
```

- `import-key` 接受 RSA-2048 的未加密 PKCS#8 或 PKCS#1 PEM；它读取现有私钥而不写入 vault 的 `PrivatePkcs8`。
- 产物 `vault.json` 含 CEK 等签发机密，仍应作为机密材料保管。
- 正式EXE本身可通用分发；每个机器用 `issue-with-key` 单独签发许可证，私钥始终留在发行方。
- `XW_R5_TRACE=<path>` 仅用于本地调试日志；不设置时不写文件。
