# Native R5 · XWALL 原生单文件虚拟狗研究实现

本目录是面向 **XWall 5.5.26.1201 x64** 的纯原生C++实现和发行端源码。运行时不依赖Python、Frida、.NET Runtime或旧v4/v5引擎。仅用于授权兼容性研究、逆向分析与自有环境回归，不是原厂产品。

## 组成

```text
native-r5/
├─ src/hook_native.cpp       原生x64 Hook：合成授权状态、IAT解码覆盖、运行期残留清理
├─ src/xwall_guardian.cpp    CNG许可证、PBKDF2派生、GCM载荷与运行器
├─ src/xwall_gui.h           Win32授权界面、托盘、单实例、联网状态与【禁止】【恢复】按钮
├─ src/xwall_netguard.h      v12 防火墙COM管控、hosts受管段、启动网络门禁
├─ forge/                    .NET 10离线封装与签发工具
├─ keygen-gui/               .NET 10 WinForms单文件算号器发行端源码
├─ docs/BUILD.md             私有发行材料外置的构建说明
├─ docs/VERIFICATION.md      最终构建验收与覆盖边界
├─ docs/V11-GUARD-ROLLBACK-NETWORK.md  v11 实体狗保护/配置还原/退出清痕/联网禁止记录
└─ .gitignore                防止产物与签发机密误提交
```

## 架构

1. `xwall-guardian.exe`内嵌RSA-4096公钥、载荷ID及AES-256-GCM密文Hook载荷；不内嵌私钥、vault、机器码或许可证。
2. XWL6许可证为672字节：160字节头与512字节RSA-4096 PSS/SHA-512签名。机器摘要通过SHA-256盐和PBKDF2-HMAC-SHA512（310000轮）派生KEK，以AES-256-GCM包装随机CEK。
3. 守护器验签并核对机器、时间、载荷ID后解封CEK、解密Hook并校验摘要，在验证成功后才暂存和注入目标程序；正常退出清理暂存。
4. Hook接管`HWKSciCal`的`DoOpen/DoRandomOpen/DoClose`与指定低层命令。身份应答返回独立合成`HDSR/FACT`，Key返回合成序列，大块许可证/GetNext应答返回零填充占位。
5. Hook在`HWKUtil!ByteString::decode`的调用返回处覆盖合成明文状态：许可证结果27字节、GetNext结果20字节。原厂自己的属性表、计算、有限元和报告导出继续执行。
6. Hook桥接磁盘类SetupDi枚举以兼容无物理狗初始化，并清理部署相关的到期文本堆残留、规范“关于”显示为合成信息。

## 版本与隐私

- 发行件FileVersion/ProductVersion为`5.5.26.1201`。
- 最终Hook静态不含实物原始ID/Key/40字节许可证应答/32字节Next应答，运行时也不还原这些实物凭据。
- 公开源码的`kRealDateXor`是无害占位模式；真实部署的私有清理模式由构建方私下替换或注入，绝不入库。
- 仓库不包含原厂二进制、私有vault、私钥、CEK、许可证、明文字节载荷、轨迹或内存快照。
- 实物狗外壳序列、USB插入状态和其他程序对物理设备的直接访问不由本项目控制。

## v11 守护增强（2026-12-19）

- **实体加密狗在位保护**：`dongle-status` 只读检测；GUI/`run`/每次点击启动/`runEngine` 拉起前都检查 PnP 设备（`ROCKEY`、`DONGLE_32`、`VID_096E&PID_0403`，要求设备已启动且无错误码）。检测到实体狗在位即停止：GUI 提示并退出 4，`run` 输出 `DONGLE_PRESENT` 并退出 4；被禁用/离线的节点视同未插入。`machine-code`/`verify` 不启动原版，仍可用。
- **正版配置快照与还原**：`runEngine` 内 `RbSession` 在创建原版进程前快照 `hwksoftconfig.ini`、`hwutil.ini`、`HWKAutoUpdate.ini` 到 `%LOCALAPPDATA%\XWallNativeR5\rollback`；最后一个原版进程退出时原子还原，退出启动器再兜底，下次 GUI 启动自动恢复残留，`restore-config` 可手动还原。避免 `[BlockInfo]` 合成历史触发正版反克隆惩罚闪退。
- **退出清除所有虚拟狗运行痕迹**：还原后删除 `%TEMP%\xwr5_*.dll`、`%LOCALAPPDATA%\XWallNativeR5` 整个目录（备份/日志/暂存许可证）以及 `HKCU\Software\XWallNativeR5`。本地无暂存许可证时 GUI 自动载入 exe 同目录 `*.xwlic`。
- **正版与免狗联网禁止**：Windows 防火墙按程序路径建立 `XWALL-NETBLOCK` 入站+出站 `Block` 规则，覆盖正版安装目录全部 exe、AppData 更新器、工具包 exe、活动守护器副本及历史免狗程序；原有 `BLOCK-HWK-Out` 与 hosts 黑洞保留，真实加密狗驱动服务不封禁，回环本地数据库不受影响。规则为本机策略，更换机器需重建。
- **合并上游 main**：requireAdministrator 清单内嵌、注入失败错误码与 `LOADLIBRARY_FAILED(code=…,wait=…)` 诊断、按钮“最小化到托盘”。

命令：`dongle-status`、`restore-config`（其余同下）。完整设计、验证与边界见 [`docs/V11-GUARD-ROLLBACK-NETWORK.md`](docs/V11-GUARD-ROLLBACK-NETWORK.md)。


## v12 联网禁止内置启动器（2026-12-19）

- 联网禁止不再只是外部手工规则：主界面新增【禁止】【恢复】按钮，顶部实时显示联网状态；`xwall_guardian.cpp` 新增 `xwall_netguard.h`（Windows 防火墙 COM：`NetFwPolicy2`/`INetFwRules`/`INetFwRule` + hosts 受管段 + DNS 缓存刷新）。
- 【禁止】：对启动器自身、同目录 xwall-guardian.exe / XwKeygenGui.exe / XwForge.exe、原版目录递归全部 exe、AppData 自更新器逐个建立入站+出站 Block 规则（`XWALL-GUARD-BLOCK-IN/OUT-NNN`，Profile=Any，Enabled=True，Protocol Any），并写入 6 个域名→127.0.0.1 的 hosts 受管段。【恢复】：删除启动器规则及历史 `XWALL-NETBLOCK` / `BLOCK-HWK-Out:` 规则，移除 hosts 受管段，恢复网络并立即禁用启动按钮。
- 没有禁止不得启动：`guiStart` 检查 `fwNetworkBlocked(g_origDir)`，未禁止弹窗拒绝且启动按钮禁用；`runEngine` 入口与快照后检查 `fwTargetBlocked(exe)`，未禁止返回 `ENGINE_DENIED NETWORK_NOT_BLOCKED`（exit 3），不创建原版进程、不写快照。禁止/恢复状态持久化，退出启动器不撤销，下次打开自动检测。
- 维护命令：`network-status`（`NETWORK_BLOCKED` 10 / `NETWORK_OPEN` 0）、`block-network`、`restore-network`，与 GUI 共用实现。
- 实测：点击恢复后历史 83 条规则清零、hosts 受管段清空、按钮禁用，GUI 与 CLI 启动均被拒且无原版进程；点击禁止后建立规则（stage 28 条、工具包 32 条，均为入站+出站 Block）、hosts 恢复、按钮可用，虚拟狗成功启动并在退出后照常还原配置/清除痕迹，网络保持阻断。最终工具包状态：32 条规则覆盖 16 个程序，`network-status=NETWORK_BLOCKED`。
