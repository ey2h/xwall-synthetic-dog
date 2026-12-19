# XWALL Native R5 · 原生单文件虚拟狗研究实现

面向 **XWall 5.5.26.1201 x64** 的纯原生 C++ 虚拟狗与离线授权装载器。正式发行件的文件版本与产品版本跟随原厂，统一为 **5.5.26.1201**。当前主实现在 [`native-r5/`](native-r5/)；旧 Python/Frida v5 实现保留在 `src/`、`tools/` 作为历史基线，不参与原生运行。

> 仅用于授权兼容性研究、逆向分析及自有环境回归，不是原厂产品。原厂组件升级后必须重新验证 RVA 与协议。

## v11 守护增强（2026-12-19）

v11 在不改动封存 Hook 载荷与原厂安装目录的前提下，给外层守护器增加了正版保护、痕迹清除与联网隔离。完整记录见 [`native-r5/docs/V11-GUARD-ROLLBACK-NETWORK.md`](native-r5/docs/V11-GUARD-ROLLBACK-NETWORK.md)。

### 1. 实体加密狗在位保护

- 启动时、每次点击“启动 XWall / 启动 XStrCal”前、实际拉起原版进程前，都会通过 SetupAPI 检测真实加密狗：匹配 `ROCKEY`、`USB Dongle 32 / DONGLE_32`、`USB\VID_096E&PID_0403` 等标识，并要求设备节点 `DN_STARTED` 且 `problem==0`。
- 检测到可用实体狗时：GUI 只显示“实体狗在位保护”提示框并退出码 `4`；命令行 `run` 输出 `DONGLE_PRESENT …` 并退出码 `4`；此时尚未解密载荷、未创建原版进程。防止虚拟身份写入真狗使用历史、导致正版被判定克隆而闪退锁定。
- 被系统禁用、拔出或带错误码的节点视同离线，虚拟狗可正常运行。
- 只读诊断命令：`xwall-guardian.exe dongle-status` → `DONGLE_PRESENT`（退出码 `10`）/ `DONGLE_ABSENT`（退出码 `0`）。`machine-code`、`verify` 仅做本机计算/离线验签，不启动原版软件。
- 运行中途插入实体狗不会强杀已运行的原版进程，从下一次启动操作起拦截。

### 2. 正版配置自动还原

- 根因：虚拟狗运行期间原版会把合成身份追加到 `%LOCALAPPDATA%\HWKSoft\XWall\hwksoftconfig.ini` 的 `[BlockInfo]`；之后真狗运行正版读到混合历史，触发反克隆惩罚分支（`DBUSER` 非零、改写 `*.dwg` 为 `xwork…` 并访问违例闪退）。
- v11 在每次虚拟狗会话启动原版前，把 `hwksoftconfig.ini`、`hwutil.ini`、`HWKAutoUpdate.ini` 逐字节快照到 `%LOCALAPPDATA%\XWallNativeR5\rollback`，并用 `session.armed` 提交标记；快照失败则中止启动。
- 最后一个由守护器拉起的原版进程退出时立即原子还原（即使启动器仍在托盘）；退出启动器（`WM_DESTROY`）再次兜底；异常中断残留由下次 GUI 启动自动恢复；也可执行 `xwall-guardian.exe restore-config` 手动还原。还原失败时保留备份并输出 `CONFIG_RESTORE_FAILED` 供重试。
- 还原后 `[BlockInfo]` 只保留真实加密狗记录，三个 ini 与运行前备份逐字节一致。工程文件、数据库等原版正常读写不在快照范围。

### 3. 退出后清除全部虚拟狗运行痕迹

- 还原成功后删除 `%TEMP%\xwr5_*.dll` 明文暂存 Hook（含此前强制结束遗留的文件；按文件名 PID 跳过其他仍在运行的守护器实例）。
- 删除 `%LOCALAPPDATA%\XWallNativeR5` 整个目录：`rollback` 备份与状态、`rollback.log`、暂存在本机的 `license.xwlic` 全部清除。
- 删除 `HKCU\Software\XWallNativeR5` 注册表项（`OriginalDir` 等偏好）。
- 清理时机：最后一个原版进程退出、启动器真正退出、命令行 `run` 结束、`restore-config` 成功后。强杀/断电不触发退出钩子：下次打开 GUI 会自动还原配置并清理过期暂存，或执行 `restore-config`。
- 本地许可证副本会随退出清除；GUI 下次启动会自动尝试 exe 同目录的 `*.xwlic`（发行包中的 `xwall-local-365d.xwlic`）并验签载入。把 exe 单独复制到别处使用时，每次启动需重新导入授权。

### 4. 正版与免狗联网禁止

- 由 Windows 防火墙按程序路径在内核层阻断：每个目标 exe 同时建立入站 + 出站两条 `Action=Block`、`Profile=Any`、`Enabled=True` 规则，前缀 `XWALL-NETBLOCK`。
- 覆盖：正版安装目录全部 exe（`XWall.exe`、`XStrCal.exe`、自更新器、修复工具、`HWKStartLocalDBInstance.exe` 等根目录及 X64/X86 副本）、AppData 自更新副本、工具包 `xwall-guardian.exe` / `XwKeygenGui.exe` / `XwForge.exe`、各活动构建副本，以及历史 `XWallVirtualDog*` / `XWallSyntheticDogV5*` 程序。操作机实测共 30 个程序、60 条规则全部启用封禁。
- 原有 `BLOCK-HWK-Out:*` 出站规则保留；Hosts 黑洞保留：`www.hwksoft.com`、`hwksoft.com`、`hwksoft.net`、`update.hwksoft.com`、`ms5731009.xincache2.cn`、`xincache2.cn` → `127.0.0.1`。
- Domain / Private / Public 防火墙配置文件启用、`mpssvc` 运行；真实加密狗驱动服务 `Rockey6SmartSvc_X64.exe` 未封禁，回环本地数据库通信不受影响。
- 规则保存在本机并持久生效；复制工具包到另一台电脑时需在目标机重建同等规则（详见 v11 文档第 5 节）。

### 5. 上游运行能力（保留自 main）

- 内嵌 `requireAdministrator` 清单（`native-r5/src/app.manifest`）：GUI 启动请求管理员令牌，满足原厂 EXE 提升令牌要求。
- `runEngine` 区分 `ERROR_ELEVATION_REQUIRED`，远程 `LoadLibraryW` 注入等待 60 秒并报告 `LOADLIBRARY_FAILED(code=…,wait=…)`。
- 主页面按钮文案为“最小化到托盘”；真正退出通过托盘菜单“退出启动器”。

## 最终实现

- **守护器**：纯 C++ Win32 GUI 单文件程序，CNG 校验 RSA-4096 PSS/SHA-512 许可证，PBKDF2-HMAC-SHA512 派生 KEK，AES-256-GCM 封装 CEK 并解密 Hook 载荷；带托盘、单实例、机器码与许可证导入。
- **许可证**：XWL6 格式 672 字节，RSA-4096 签名；机器摘要与载荷 ID 绑定，每次封装使用独立 CEK 和随机 nonce。
- **完全合成 Hook**：低层身份、Key、许可证与 GetNext 命令只返回独立合成数据或零填充占位；在 `ByteString::decode` 返回点把授权状态替换为合成语义，由原厂自己的计算与导出逻辑继续工作。
- **隐私加固**：发行 Hook 不包含实物原始应答；运行时清理部署相关的到期文本残留并显示合成日期；旧实物凭据不进入运行时状态。
- **离线发行工具**：`native-r5/forge/` 为 .NET 10 发行工具，支持导入外部 RSA-4096 私钥、生成密文载荷与签发许可证。
- **单文件算号器**：`native-r5/keygen-gui/` 为可选 WinForms 发行端 GUI，直接读取外部 vault 和私钥路径，不内嵌任何密钥或生产许可证。
- **仓库只含源码和脱敏记录**：无私钥、vault、CEK、生产/测试许可证、明文 Hook DLL、编译 EXE、原厂二进制、内存快照或真实实物序列。

## 目录

```text
native-r5/
├─ src/hook_native.cpp       最终原生 x64 Hook 源码（公开版日期模式为无害占位）
├─ src/xwall_guardian.cpp    原生授权、解密、注入运行器 + v11 实体狗保护/配置还原/退出清理
├─ src/xwall_gui.h           Win32 GUI、托盘、单实例、v11 错误提示与许可证回退载入
├─ src/app.manifest          requireAdministrator + Common Controls v6 清单
├─ forge/                    .NET 10 离线封装与签发工具
├─ keygen-gui/               可选单文件 WinForms 算号器源码
├─ docs/BUILD.md             私有发行密钥外置的构建流程
├─ docs/VERIFICATION.md      最终构建实测、计算书对照与边界
├─ docs/V11-GUARD-ROLLBACK-NETWORK.md  v11 功能、联网封禁、验证与边界完整记录
└─ .gitignore                排除产物、密钥、vault、许可证和轨迹
docs/LEGACY-v5-README.md     旧 v5 Python/Frida 历史说明
src/, tools/                 旧 v5 实现，仅供历史对照
```

## 命令速查

```bat
xwall-guardian.exe machine-code
xwall-guardian.exe verify --license machine.xwlic
xwall-guardian.exe run --license machine.xwlic --exe "C:\Program Files\HWKSoft\XWall\XWall.exe"
xwall-guardian.exe dongle-status
xwall-guardian.exe restore-config
```

发行方按 [`native-r5/docs/BUILD.md`](native-r5/docs/BUILD.md) 用外部发行私钥构建。仓库不提供现成 EXE 或许可证。

```bat
XwForge issue-with-key <vault.json> <external-rsa4096-private.pem> <machine-hex> <days> <machine.xwlic>
```

发行端 GUI 可由 `XwKeygenGui.exe [vault路径] [外部私钥路径]` 预填输入；私钥、vault 和 Forge 只留签发方，不能分发给目标机器。

| 命令 | 行为 |
|---|---|
| 无参数 | 启动 GUI；实体狗在位只显示保护提示并退出 4 |
| `dongle-status` | 只读检测实体狗：`DONGLE_PRESENT`(10) / `DONGLE_ABSENT`(0) |
| `verify --license FILE` | 离线验签与载荷摘要校验 |
| `machine-code` | 输出本机机器码 |
| `run --license FILE --exe TARGET` | 虚拟狗运行原版；目标退出时还原配置并清理痕迹，实体狗在位返回 4 |
| `restore-config` | 还原上次未还原的配置快照并清理运行痕迹 |

## 最终构建实测

- 默认幕墙：3557 字符，SHA256 `a155fd81de39c0011b028bfb79468226e8c7d4c40ddb3f41b03c971b8d7d8fdf`；水密性 263.25Pa；玻璃明细 2290 字符 `79d24d6d…`。
- 隐框幕墙：汇总 4750 字符 `ae008184…`；导出 DOC 正文 78143 字符、UTF-8 134500 字节、SHA256 `703f4d9f…`，与原厂硬件保存记录逐字节一致；141 页、95 表、78 图。
- 运行时只读扫描：最终 XWall 进程内存未见实物 HDSR/FACT、原始 Key 或原始应答；部署相关到期记录由 Hook 清理为合成日期。
- 授权回归：RSA-4096 验签、PBKDF2、AES-GCM 封装、载荷解密、注入与正常退出清理通过。
- **v11 回归（2026-12-19）**：
  - 实体狗在位：`verify` 返回 0；`dongle-status` → `DONGLE_PRESENT`(10)；`run` → 退出 4，未创建原版进程、配置哈希未变；GUI 只弹保护提示框并退出 4；测试后加密狗两节点 Status=OK。
  - 实体狗离线（PnP 禁用父设备模拟拔出，测后已恢复）：`DONGLE_ABSENT`；CLI 与 GUI 均输出 `ENGINE_OK` 并出现原版主窗口；运行期间配置哈希由 `79caa4e0…` 变为 `784690ef…`（`[BlockInfo]` 多出合成记录）且 `session.armed=True`；优雅关闭原版后哈希回到 `79caa4e0…`，只保留真狗记录。
  - 原版退出后、启动器仍在托盘时：`%LOCALAPPDATA%\XWallNativeR5` 目录、`HKCU\Software\XWallNativeR5`、`%TEMP%\xwr5_*.dll` 全部清除；托盘退出后启动器退出码 0，最终目录条目为空。三个 ini 与运行前 `*.pristine` 逐字节一致。
  - 网络封禁：60 条 `XWALL-NETBLOCK` 规则全部 Enabled/Block，覆盖 30 个程序（30 入站 + 30 出站）；三个防火墙配置文件启用、服务运行中；hosts 黑洞完整。

详见 [`native-r5/docs/VERIFICATION.md`](native-r5/docs/VERIFICATION.md) 与 [`native-r5/docs/V11-GUARD-ROLLBACK-NETWORK.md`](native-r5/docs/V11-GUARD-ROLLBACK-NETWORK.md)。

## 边界

- 仅针对指定版本 XWall.exe/HWKSciCal.dll/HWKUtil.dll 的哈希验证；不外推到未来版本或其他结构。
- 实体狗检测依据 Windows PnP 在位且设备已启动无错误码；热插拔在运行中发生时从下一次启动拦截。守护器需要管理员令牌（requireAdministrator）。
- 守护器快照/还原/清理与防火墙规则都在外层；不修改原厂安装目录磁盘文件。杀进程/断电不触发退出钩子，依靠下次 GUI 启动自动恢复或 `restore-config`。
- 防火墙规则保存在本机 Windows 策略中，不随工具包复制迁移；新路径副本需补规则。仓库不包含任何私钥、vault、CEK、许可证或生产 EXE。
- 物理狗外壳刻印、USB 设备接入状态以及其它进程直接访问实物狗，不属于虚拟狗软件能消除的范围。
- 公开源码中的日期清理模式为占位值；真实部署参数由构建方私下提供，绝不能提交到 Git。
- 本项目与原厂无关；仅在拥有授权的软件、硬件与数据环境使用。
