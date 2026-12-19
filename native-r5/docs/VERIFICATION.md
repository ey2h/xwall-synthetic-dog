# 验证摘要（脱敏）

对象为隔离的原厂XWall 5.5.26.1201 x64及最终版本信息同为`5.5.26.1201`的原生发行构建。实物硬件基线为未修改原厂程序与USB Dongle；原生测试不依赖修改原厂安装目录。以下只记录可复现的数值、正文哈希和统计，不含真实实物编码、序列号、密钥、vault、许可证或内存快照。

## 1. 默认幕墙计算

| 指标 | 最终原生无狗结果 | 原厂正确基线 |
|---|---|---|
| 默认汇总 | 3557字符 / `a155fd81de39c0011b028bfb79468226e8c7d4c40ddb3f41b03c971b8d7d8fdf` | 一致 |
| 水密性 | 263.25Pa | 一致 |
| 玻璃系统U值 | 5.336516W/(m²·K) | 一致 |
| 隔声量 | 33.980186dB / 38.138213dB | 一致 |
| 玻璃挠度 | 1.750738mm，满足 | 一致 |
| 玻璃明细 | 2290字符 / `79d24d6dd20ac600f120d3829650f2a2111e56542b3481551681f60288df0a7f` | 一致 |

## 2. 隐框幕墙同场景对照

在最终构建的新工程中选择`产品类别=幕墙`、`产品结构=隐框幕墙`，随后增加计算信息并导出DOC。

- 隐藏中间栏汇总：4750字符，SHA256 `ae008184918e7d45ad2ae8ab7c486e391d551c4be12f735f41f56c5004972103`。
- 与原厂硬件保存的中间栏记录：同一哈希。
- 导出DOC为有效OLE复合文档，大小1201152字节；整文件二进制哈希受保存时间戳/书签等元数据影响，不应当作正文是否一致的判据。
- 双方均由Word只读对象模型提取正文，再以UTF-8字节计算SHA256：

| 指标 | 原厂硬件记录 | 最终原生构建 | 结果 |
|---|---:|---:|---|
| 正文字符数 | 78143 | 78143 | 一致 |
| UTF-8字节数 | 134500 | 134500 | 一致 |
| 正文SHA256 | `703f4d9fa58f5dbba7cc8f0abc19f09e01d8c63b5d7c822b92473bf00b21e087` | 同左 | 逐字节一致 |
| 页数 | 141 | 141 | 一致 |
| 表格数 | 95 | 95 | 一致 |
| 内嵌图数 | 78 | 78 | 一致 |
| 节数 | 2 | 2 | 一致 |

正文证据含玻璃托块、结构胶、立柱、转角立柱有限元、横梁、连接件、焊缝、预埋件等完整章节与计算数值。

## 3. 原生合成与运行时

- 低层身份/Key由Hook直接提供合成值；40字节许可证应答与32字节GetNext应答只返回零填充占位。
- `ByteString::decode`原生IAT包装先调用原厂解码函数，再将合成许可证状态（`1A2B3C4D`、功能掩码及合成头尾）与GetNext状态写回其输出对象。
- “关于”窗口实测自然读取到合成编码与合成到期日`2038年12月1日`。
- 最终Hook明文静态扫描：不含实物原始ID/Key/原始应答，不含实物真实编码/真实到期文本；发行Hook用独立XOR模式执行部署相关的到期文本堆清理，实际模式未公开。
- 运行时只读扫描最终原厂进程约250MB以上可读内存：未命中实物HDSR/FACT、ASCII/UTF-16编码、原始ID/Key/两段原始应答；原到期文本所在堆位置被替换为等长合成日期，打开再关闭“关于”后复扫仍无真实到期文本。
- 运行时只读扫描守护器进程：仅合成状态标记；暂存Hook哈希与构建产物一致。
- 用户态注册表与本地原厂配置可读项扫描未发现实物关键标识。
- 仍可能观察到通用厂商/协议字样及USB设备模型名称；它们不包含具体授权凭证。

## 4. 授权与版本回归

- XWL6为672字节，RSA-4096 PSS/SHA-512；PBKDF2-HMAC-SHA512 310000轮；AES-256-GCM包装CEK与独立加密载荷。
- 每次重建Hook后重新生成随机CEK、密文载荷和许可证；旧载荷ID的许可证被拒绝。
- 守护器与单文件算号器的FileVersion/ProductVersion均为`5.5.26.1201`；旧RSA-2048/416字节格式及其许可证不适用于此代实现。
- 生产发行EXE、许可证、私钥、vault、明文Hook均不在此仓库。

## 5. 覆盖边界

- 最终带原厂版本号的构建上已重新实测：默认幕墙计算与隐框幕墙中间栏/DOC。更早的预发行语义版本曾验证其它幕墙类型及单层索网输出，不代表最终构建对全部类型都已完成逐一复验。
- 仅适用于指定XWall/HWKSciCal/HWKUtil文件版本与哈希；升级后RVA、IAT和结构可能变化。
- 物理外壳刻印、USB是否接入及其它进程直接访问实物狗不由本软件控制；本项目不包含原厂安装包、驱动或实物数据。
- 公开源码中的清理模式是占位值，不能当作真实部署模式分发或声称可清理特定部署记录。

## 6. v11 守护增强回归（2026-12-19，脱敏）

- 对象：含 v11 保护/还原/清理与上游 `requireAdministrator` 清单的原生构建；封存 Hook 载荷未变（`PAYLOAD_OK bytes=143360 sha256=ddc08a754259bc52a0fdbb68cd1e9016957e3a31e155e307127d443761d3f920`），许可证校验 `LICENSE_OK`。
- 实体狗在位（真实 PnP 两节点 OK）：`dongle-status` → `DONGLE_PRESENT` 退出 10；`run` → 退出 4，仅 stderr 输出 `DONGLE_PRESENT …`，未创建原版进程、未写配置、未创建守护器数据目录；GUI 只显示标题“XWALL 原生虚拟狗 · 实体狗在位保护”的提示框，关闭后退出码 4。
- 实体狗离线（禁用父 USB 设备节点模拟拔出，测后启用恢复）：`DONGLE_ABSENT` 退出 0；GUI 由 exe 同目录 `*.xwlic` 自动载入并在本地暂存副本。CLI `run` 与 GUI 点击启动均输出 `ENGINE_OK`，原版主窗口出现并响应。
- 运行期间：`rollback\session.armed=True`；`hwksoftconfig.ini` SHA256 由基线 `79caa4e0…` 变为 `784690ef…`，`[BlockInfo]` 由 `Size=48`（仅真狗 1 条）变为 `Size=92`（多出 1 条合成记录）。证明原版确实会在虚拟狗运行期写入合成历史，而 v11 基线快照早于该写入。
- 优雅关闭原版后：守护器（CLI `run`）退出码 0，或 GUI 启动器仍在托盘；配置 SHA256 回到 `79caa4e0…`、`[BlockInfo]` 回到仅真狗 1 条的 `Size=48`；三个 ini 均与运行前 `*.pristine` 逐字节一致。`rollback\session.armed=False`，`rollback.log` 已随清理删除。
- 退出清痕：CLI stdout 输出 `CLEANUP … guard_dir=deleted registry=deleted`；GUI 在最后一个原版进程退出后、启动器尚未退出时 `guard_dir_exists=False`、`registry_exists=False`、`temp_xwr5=0`，托盘退出后启动器退出码 0、目录条目为空。`restore-config` 另实测清除人为种入的 `HKCU\Software\XWallNativeR5` 测试项。
- 异常中断恢复：开发过程中一次强制中断留下 `session.armed` 与已改写的配置（哈希 `784690ef…`），执行 `restore-config` 输出 `CONFIG_RESTORE OK changed=1` 并恢复基线，同时删除残留目录/暂存 DLL。
- 网络封禁（v11 阶段的历史外部规则，已被 v12 启动器托管取代）：当时操作机 Windows 防火墙有 `XWALL-NETBLOCK` 规则 60 条，覆盖 30 个程序，全部 `Enabled/Block`；v12 的恢复测试已实际清除这些旧规则并由启动器重新建立 32 条规则（见第 7 节）。
- 边界同 v11 功能文档：热插拔运行中不中断当前进程；强杀/断电依靠下次 GUI 启动恢复或 `restore-config`；防火墙规则与 hosts 写入本机，v12 起由启动器按钮在目标机创建。


## 7. v12 启动器内置联网禁止与按钮（2026-12-19，脱敏）

- 状态门禁：受保护程序集合=启动器自身、同目录存在的 xwall-guardian.exe/XwKeygenGui.exe/XwForge.exe、原版目录递归全部 exe、AppData 自更新器。`fwNetworkBlocked` 要求每个程序存在启用的入站+出站 Block 规则（Profile 覆盖全部）且 hosts 受管段 6 条映射完整；`runEngine` 另以 `fwTargetBlocked(exe)` 复核目标 exe。
- GUI 按钮实测（stage exe，实体狗离线，初始 28 条规则+hosts）：顶部状态“联网已禁止（入站/出站阻断）· 可启动原版”，启动按钮 enabled。点击【恢复】：移除 28 条规则（历史全部 83 条也已在该轮清除）、hosts 映射清空、`network-status=NETWORK_OPEN`、规则计数 (0,0,0)、启动按钮 disabled、状态“联网未禁止 · 请点击【禁止】，否则禁止启动”。
- 未禁止时尝试启动：GUI 弹窗内容“尚未禁止联网。请先点击主界面的【禁止】按钮；联网阻断生效后才能启动原版程序。”，无 XWall 新进程；CLI `run` rc=3，stdout 仅 `LICENSE_OK/PAYLOAD_OK`，stderr `ENGINE_DENIED NETWORK_NOT_BLOCKED`，无 XWall 新进程。
- 点击【禁止】：输出 `NETWORK_BLOCKED`，规则 (28,28,0) 即 28 条全部 Enabled/Block，hosts 受管段恢复，启动按钮重新 enabled，状态显示“联网已禁止：新建 28 条阻断规则…”。随后虚拟狗成功启动 `ENGINE_OK pid=11348`；运行中配置哈希改变、`rollback_armed=True`、`saved_license=True`、`temp_xwr5=1`、启动按钮 disabled、网络仍 `NETWORK_BLOCKED`；优雅关闭后配置哈希回基线、`guard_dir=False`、`registry=False`、`temp_xwr5=0`、启动按钮重新 enabled、网络保持阻断；托盘退出码 0，最终仍 `NETWORK_BLOCKED`。
- 工具包最终执行 `block-network`：`NETWORK_BLOCK OK added=32 rebuilt=28`；`network-status` → `NETWORK_BLOCKED` 退出 10，`dongle-status` → `DONGLE_PRESENT` 退出 10；32 条 `XWALL-GUARD-BLOCK-` 规则覆盖 16 个程序（16 入站+16 出站）全部 Enabled/Block，旧 `XWALL-NETBLOCK` / `BLOCK-HWK-Out:` 前缀规则 0 条；hosts 受管段存在。防火墙 Profile Domain/Private/Public 启用、mpssvc Running。
- 边界：规则/hosts 写入当前机器，不随工具包复制；新机器初始为未禁止状态，必须先点击【禁止】；退出启动器不撤销禁止/恢复选择；运行中途更改防火墙状态后下一次启动同样会被门禁拦截。
