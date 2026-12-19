# v11/v12 守护增强：实体狗在位保护、正版配置还原、退出清除痕迹、启动器联网禁止

> **v12 更新（2026-12-19）**：联网禁止已内置启动器并增加【禁止】【恢复】按钮与“未禁止不得启动”门禁；第 5 节为 v11 外部规则历史，当前实现见文末第 10 节。

日期：2026-12-19　对象：`xwall-guardian.exe`（原生 C++，Windows 10/11 x64，FileVersion `5.5.26.1201`）

本文档记录原生 R5 守护器从 v10 升级到 v11 的功能、原因、命令与验证。仓库只收录源码与脱敏说明，不包含 EXE、DLL、明文载荷、私钥、vault、CEK 或生产/测试许可证。

## 1. 背景：合成身份写入历史导致正版进入惩罚分支

虚拟狗运行期间，原版 XWall 会把当前读到的合成身份追加写入 `%LOCALAPPDATA%\HWKSoft\XWall\hwksoftconfig.ini` 的 `[BlockInfo]` 使用历史。之后在真狗在位时直接运行正版，启动期的反克隆校验会读到“合成 ID + 真狗 FACT”的混合历史，把 `DBUSER` 置为非零并进入惩罚工作线程：改写磁盘上的 `*.dwg` 为 `xwork…` 并在 `XWall.exe` 内访问违例，外观是版本图片一闪、进程以 `0xc0000005` 闪退。

v11 不修改原厂 EXE/DLL 磁盘文件，也不改封存的 Hook 载荷；所有保护都在外层守护器完成。

## 2. 实体加密狗在位保护

- `realDonglePresent()` 使用 SetupAPI：先枚举当前在位的 DiskDrive 类，再用 `DIGCF_PRESENT|DIGCF_ALLCLASSES` 兜底；读取 `SPDRP_FRIENDLYNAME`、`SPDRP_DEVICEDESC`、`SPDRP_HARDWAREID`，命中 `ROCKEY`、`DONGLE 32`、`DONGLE_32`、`DONGLE32`、`VID_096E&PID_0403` 任一标识后，必须 `CM_Get_DevNode_Status` 返回 `DN_STARTED` 且 `problem==0` 才判定实体狗在位。
- 被系统禁用、拔出或带错误码的设备节点视为离线：实体狗不可用，虚拟狗允许运行。
- 三重拦截：
  1. `main()` 入口：无参数 GUI 弹出“XWALL 原生虚拟狗 · 实体狗在位保护”提示框并返回退出码 `4`；`run` 模式向 stderr 输出 `DONGLE_PRESENT …` 并返回 `4`。此路径在读取许可证、解密载荷、创建任何进程之前结束。
  2. `guiStart()`：每次点击“启动 XWall / 启动 XStrCal”前再次检测，运行中途插入实体狗后下一次点击会被拦截。
  3. `runEngine()`：在暂存 Hook DLL、创建原版进程前再次检测。
- `machine-code` 与 `verify` 仅做本机机器码计算/离线验签，不启动原版软件，实体狗在位时仍可用。
- 诊断命令：`xwall-guardian.exe dongle-status` → `DONGLE_PRESENT`（退出码 `10`）或 `DONGLE_ABSENT`（退出码 `0`）。
- 运行中途插入实体狗不会强杀已经运行的原版进程；从下一次启动操作起拦截。

## 3. 正版配置快照与自动还原

- 保护对象：`%LOCALAPPDATA%\HWKSoft\XWall\hwksoftconfig.ini`、`hwutil.ini`、`HWKAutoUpdate.ini`。
- `RbSession`（`runEngine` 内栈对象，RAII）：每次虚拟狗会话的第一个原版进程启动前，将三个文件复制到 `%LOCALAPPDATA%\XWallNativeR5\rollback\*.orig`（原本不存在则写 `*.absent`），最后写入 `session.armed` 提交标记。三个文件快照成功才允许拉起原版；快照失败以 `CONFIG_BACKUP_FAILED` 中止启动。
- 同一守护器可同时拉起 XWall 与 XStrCal（引用计数 `g_rbActive`）。最后一个由本守护器拉起的原版进程退出时，析构函数立即还原：备份与当前文件逐字节比较，有差异则 `CopyFileW` 到同目录临时文件，再 `MoveFileExW(MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)` 原子覆盖；原本不存在的文件则删除。成功后删除备份与 `session.armed`。
- 兜底/恢复时机：
  - 最后一个原版进程退出时立即还原（启动器窗口仍在托盘也执行）；
  - 退出启动器（`WM_DESTROY`）再次尝试还原；
  - 上次被强制结束留下的 `session.armed` 快照在下次 GUI 启动时由 `rbRecoverAtStartup` 自动还原并清理过期暂存；
  - 手动执行 `xwall-guardian.exe restore-config` 立即还原并清理。
- 还原失败时保留备份与 `session.armed`，输出 `CONFIG_RESTORE_FAILED changed=N backups_kept=yes`，下次启动或手动命令可重试。
- 还原范围仅限三个许可相关 ini；虚拟运行期间原版自身对工程文件、数据库（XWall.mdf 等）的正常读写不在回滚范围。

## 4. 退出后清除全部虚拟狗痕迹

还原成功（或确认没有待还原状态）后，`rbCleanupAll()` 依次清理：

1. `%TEMP%\xwr5_*.dll`：明文 Hook 暂存 DLL，包含此前强制结束遗留的旧暂存。从文件名解析守护器 PID：自己的文件与 PID 已退出的文件删除；其他仍存活的守护器实例暂存文件跳过。注入后标记 `staged_file_deleted=pending` 的文件会在此时重试删除。
2. `%LOCALAPPDATA%\XWallNativeR5` 整个目录：含 `rollback\` 备份与状态、`rollback.log`、GUI 暂存在本机的 `license.xwlic`；逐文件删除后移除目录本身。
3. `HKCU\Software\XWallNativeR5` 注册表项（`OriginalDir` 等 GUI 偏好）。

执行时机：最后一个原版进程退出时、启动器真正退出（`WM_DESTROY`）时、命令行 `run` 结束、手动 `restore-config` 成功后。受影响的正常退出路径不会留下上述运行痕迹。

配套：由于暂存 `license.xwlic` 在退出时被清除，GUI 启动时本地副本不存在会自动尝试 exe 同目录的 `*.xwlic`（例如发行包中的 `xwall-local-365d.xwlic`）；验签通过后进入工作台并在本次运行期间暂存副本，退出时随目录一起清除。把 exe 单独复制到别处使用时，每次启动需要在界面重新导入许可证。

异常中断（任务管理器结束/杀进程/断电）不执行退出钩子：残留快照由下次 GUI 启动自动恢复并清理，或执行 `xwall-guardian.exe restore-config` 立即收尾。

## 5. 正版与免狗联网禁止

网络禁止通过 Windows 防火墙按程序路径实施，对正版直接运行、虚拟狗注入运行、旧版免狗运行以及守护器本身同时生效：

- 规则命名前缀 `XWALL-NETBLOCK`。每个目标 EXE 同时建立 Inbound 与 Outbound 两条规则：`Action=Block`、`Profile=Any`、`Enabled=True`，协议/端口为任意（Windows 防火墙不拦截本地回环，本地 SQL 数据库通信不受影响）。
- 覆盖范围：
  - 正版安装目录 `C:\Program Files\HWKSoft\XWall` 递归全部 exe：`XWall.exe`、`XStrCal.exe`、`HWKAutoUpdate.exe`、`HWKCADBag.exe`、`hwkcalc.exe`、`HWKThermUtil.exe`、`HWKStartLocalDBInstance.exe`（根目录及 X64/X86 副本）、`msiexec.exe`、`豪沃克修复工具.exe`、`图库迁移工具.exe`；
  - AppData 自更新副本 `%LOCALAPPDATA%\HWKSoft\XWall\HWKAutoUpdate.exe`；
  - 工具包全部 exe：`xwall-guardian.exe`、`XwKeygenGui.exe`、`XwForge.exe`；
  - 各个活动构建/发布副本中的 `xwall-guardian.exe`；
  - 历史免狗程序 `XWallVirtualDog*.exe`、`XWallSyntheticDogV5*.exe` 及安装包。
- 真实硬件加密狗驱动服务 `C:\Program Files\Common Files\HWKSoft\Rockey6SmartSvc_X64.exe` 不属于封禁对象，实体狗正常识别。
- 原有 `BLOCK-HWK-Out:*` 出站规则保留；Hosts 黑洞保留：
  `www.hwksoft.com`、`hwksoft.com`、`hwksoft.net`、`update.hwksoft.com`、`ms5731009.xincache2.cn`、`xincache2.cn` → `127.0.0.1`。
- 前置条件：`mpssvc` 服务运行，Domain / Private / Public 三个防火墙配置文件均启用。操作机实测 `total_rules=60 enabled=60 block=60 inbound=30 outbound=30 unique_programs=30`（30 个程序 × 2 方向），证据为 `firewall-netblock-rules.csv` 与 `firewall-netblock-check.txt`（保存在操作机证据目录，不提交到仓库）。

在另一台电脑上以管理员 PowerShell 建立同等规则的示例（只列示意路径，实际需遍历全部目标 exe）：

```powershell
$targets = @(
  "$env:ProgramFiles\HWKSoft\XWall\XWall.exe",
  "$env:ProgramFiles\HWKSoft\XWall\XStrCal.exe",
  "<工具包路径>\xwall-guardian.exe"
)
foreach ($p in $targets) {
  foreach ($dir in 'Inbound','Outbound') {
    New-NetFirewallRule -DisplayName "XWALL-NETBLOCK $dir : $(Split-Path $p -Leaf)" `
      -Direction $dir -Action Block -Program $p -Profile Any -Enabled True
  }
}
```

防火墙规则是 Windows 本机策略并持久保存；复制免狗工具包到另一台电脑时，需要在目标机重建同等规则。免狗守护器代码本身不发起网络连接，且其 EXE 也在封禁名单内。新生成且路径未知的副本需要补充对应规则。

## 6. 与上游 main 的合并

v11 源码基于 origin/main 最新历史（包含 `Require elevation for target launch and diagnose injection failures` 与 `Clarify workbench minimize-to-tray button label`）：

- `src/app.manifest`：`requireAdministrator`，并内嵌到资源中；GUI 启动会请求管理员令牌，满足原厂 EXE 提升令牌要求。
- `runEngine`：`CreateProcessW` 失败时区分 `ERROR_ELEVATION_REQUIRED`；远程 `LoadLibraryW` 注入线程等待上限 60 秒，超时/失败报告 `LOADLIBRARY_FAILED(code=…,wait=…)`。
- `xwall_gui.h`：`TARGET_CREATE_ELEVATION_REQUIRED` 错误文案；主页面对应按钮文案为“最小化到托盘”。

## 7. 命令速查

| 命令 | 作用 |
|---|---|
| `xwall-guardian.exe` | GUI；实体狗在位时只显示保护提示并退出 4 |
| `xwall-guardian.exe dongle-status` | 只读检测：`DONGLE_PRESENT`(10) / `DONGLE_ABSENT`(0) |
| `xwall-guardian.exe verify --license FILE` | 离线验签、载荷摘要校验（不启动原版） |
| `xwall-guardian.exe machine-code` | 输出本机机器码（不启动原版） |
| `xwall-guardian.exe run --license FILE --exe TARGET` | 虚拟狗运行原版；目标退出时还原配置并清理痕迹，实体狗在位直接返回 4 |
| `xwall-guardian.exe restore-config` | 恢复上次未还原的快照，并清理运行痕迹；成功返回 0 |

## 8. 验证摘要（脱敏，2026-12-19）

- 最终二进制内嵌清单 `requestedExecutionLevel=requireAdministrator`；`verify` 输出 `LICENSE_OK` 与 `PAYLOAD_OK bytes=143360 sha256=ddc08a754259bc52a0fdbb68cd1e9016957e3a31e155e307127d443761d3f920`。
- 实体狗在位：`dongle-status` → `DONGLE_PRESENT` 退出 10；`run` 退出 4，未创建原版进程，配置文件哈希保持基线；GUI 只出现保护提示框并退出 4。测试后加密狗两个 PnP 节点 Status=OK。
- 实体狗离线（PnP 禁用父设备模拟拔出，测试后已启用恢复）：`DONGLE_ABSENT`；GUI 自动从 exe 同目录许可证载入，点击启动输出 `ENGINE_OK` 并出现原版主窗口。
- CLI 与 GUI 会话中，运行期间 `hwksoftconfig.ini` SHA256 由基线 `79caa4e0…` 变为 `784690ef…`（`[BlockInfo]` 多出合成记录），且 `rollback\session.armed=True`；优雅关闭原版后配置哈希回到 `79caa4e0…`、`[BlockInfo]` 恢复仅真狗一条记录。
- 原版退出后、启动器尚在托盘时：`%LOCALAPPDATA%\XWallNativeR5` 目录、`HKCU\Software\XWallNativeR5` 注册表项、`%TEMP%\xwr5_*.dll` 全部消失；托盘退出后启动器退出码 0，最终目录条目为空。`restore-config` 另实测可清除人为种入的注册表测试项。
- 测试后 `hwksoftconfig.ini`、`hwutil.ini`、`HWKAutoUpdate.ini` 三者与运行前 `*.pristine` 备份逐字节相同。
- 网络封禁：Windows 防火墙 60 条 `XWALL-NETBLOCK` 规则全部 Enabled/Block；三个配置文件启用，服务运行中；hosts 黑洞条目完整。

## 9. 边界

- 需要 Windows 10/11 x64 与管理员令牌（清单要求）；仅适配 XWall 5.5.26.1201 对应模块及已验证的封存载荷。
- 守护器的快照/还原/清理与防火墙规则都在外层；不修改原厂安装目录磁盘文件，也不改变 Hook 载荷的计算与导出行为。
- 杀进程/断电不触发退出钩子，依靠下次 GUI 启动自动恢复或 `restore-config`。
- 运行中途插入实体狗只拦截下一次启动，不终止当前进程。
- Windows 防火墙规则保存在本机，不随工具包复制迁移；新副本路径需补规则。


## 10. v12：联网禁止内置启动器、【禁止】【恢复】按钮、未禁止不得启动

v12 将联网禁止从操作机上的外部手工规则升级为启动器自带的受管功能，新增源文件 `src/xwall_netguard.h`：

- **GUI**：主界面顶部动态显示 `联网已禁止（入站/出站阻断）· 可启动原版` 或 `联网未禁止 · 请点击【禁止】，否则禁止启动`；底部新增【禁止】【恢复】按钮（控件 ID 214/215），原“最小化到托盘”按钮保留。
- **【禁止】**：经 Windows 防火墙 COM API（`CoCreateInstance(__uuidof(NetFwPolicy2))` → `get_Rules` → `CoCreateInstance(__uuidof(NetFwRule))` → `INetFwRules::Add`）为每个受保护程序建立入站+出站 `Action=Block`、`Profile=Any`、`Enabled=True`、`Protocol=Any` 规则，名称 `XWALL-GUARD-BLOCK-IN-NNN` / `XWALL-GUARD-BLOCK-OUT-NNN`。同时写入 hosts 受管段 `# === XWALL-GUARD-NETBLOCK begin/end ===`（6 个厂商域名→127.0.0.1）并刷新 DNS 缓存。受保护程序集合：启动器自身（GetModuleFileName）、同目录存在的 `xwall-guardian.exe`/`XwKeygenGui.exe`/`XwForge.exe`、原版目录递归全部 `.exe`、`%LOCALAPPDATA%\HWKSoft\XWall\HWKAutoUpdate.exe`。重复点击会先移除旧的 `XWALL-GUARD-BLOCK-` 规则再重建。
- **【恢复】**：删除全部 `XWALL-GUARD-BLOCK-`、`XWALL-NETBLOCK*`、`BLOCK-HWK-Out:*` 规则，并移除 hosts 受管段映射（清除 DNS 缓存）；网络恢复，启动按钮立即禁用。
- **启动门禁**：`guiStart` 在实体狗检查之后、授权与启动之前调用 `fwNetworkBlocked(g_origDir)`，要求每个受保护程序同时具备启用的入站与出站 Block 规则（Profile 覆盖全部）且 hosts 受管映射完整；否则弹窗并停止。`guiUpdatePaths` 中启动按钮使能条件为 `文件存在 && 未运行 && g_netBlocked`。`runEngine` 在入口与配置快照后调用 `fwTargetBlocked(exe)`（目标 exe 双向 Block + hosts 完整），失败返回 `ENGINE_DENIED NETWORK_NOT_BLOCKED`（退出码 3），不创建原版进程。错误提示映射 `NETWORK_NOT_BLOCKED`。
- **状态持久化与检测**：禁止/恢复结果写入系统防火墙与 hosts，退出启动器（退出清痕只删除 `%TEMP%\xwr5_*.dll`、`%LOCALAPPDATA%\XWallNativeR5`、`HKCU\Software\XWallNativeR5`）不会撤销联网阻断；下次启动时 `guiRefreshNet()` 自动检测已有规则（包括历史 `XWALL-NETBLOCK` / `BLOCK-HWK-Out:` 或手工建立的等效 Block 规则）并设置按钮状态。
- **CLI**：`network-status` → `NETWORK_BLOCKED`(退出 10) / `NETWORK_OPEN`(退出 0)；`block-network`；`restore-network`；与 GUI 调用相同函数，需管理员令牌。`run` 仍受实体狗在位保护、联网阻断门禁、配置快照/还原/清痕、授权校验多重约束。
- **实测（脱敏）**：stage 初始 28 条规则；点击【恢复】输出移除 28 条后 `NETWORK_OPEN`、规则 (0,0,0)、hosts 无映射、启动按钮禁用、状态“联网未禁止”。程序化触发启动只弹“尚未禁止联网……”提示框，无 XWall 新进程；CLI `run` rc=3、stderr `ENGINE_DENIED NETWORK_NOT_BLOCKED`。点击【禁止】后建 28 条规则（全部 Enabled/Block）、hosts 恢复、按钮可用；虚拟狗成功启动 `ENGINE_OK pid=11348`，运行中配置哈希改变、`rollback_armed=True`、`temp_xwr5=1`、启动按钮禁用、网络仍 BLOCKED；关闭后配置回基线、痕量清除、按钮重新可用、网络保持 BLOCKED；托盘退出码 0。最终工具包执行 `block-network` 输出 `added=32 rebuilt=28`，`network-status` → `NETWORK_BLOCKED`，32 条规则覆盖 16 个程序（16 入站+16 出站）。历史 83 条外部规则在恢复测试中被清除，最终旧前缀规则 0 条。
