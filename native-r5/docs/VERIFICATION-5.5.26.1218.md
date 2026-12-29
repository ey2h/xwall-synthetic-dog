# XWALL 5.5.26.1218 · 脱敏验证摘要

验证日期：2026-12-29。对象为本机安装的原厂 x64 XWall 与该版本从零重建的虚拟狗/启动器。以下只记录版本、公开 SHA-256、界面/协议命中、输出统计与边界，不含机器专属许可证、私钥、vault、CEK、分片密钥或实物原始应答。

## 1. 版本与模块哈希

| 文件 | 大小（字节） | 文件版本/结论 | SHA-256 |
| --- | ---: | --- | --- |
| XWall.exe | 15,311,360 | 原版 5.5.26.1218；相对旧 1201 有变化 | `b21f313fb1dfa6f249802bdf469f7581eca5709f00ba41920431dd93136902e8` |
| XStrCal.exe | 1,959,424 | 原版 5.5.10.28；文件哈希与旧 1201 阶段的对照副本相同 | `b2979c9606794b75589a164567888f36db5a49ed58822dffd9f2839e93b64a2e` |
| HWKSciCal.dll | 445,440 | 哈希与旧版不同；核心 DOG 入口字节相同，新库独立建 | `c2a394e566b59c435b8c587aa2f2751a317545a817ef6a98ccd555011e954e41` |
| HWKPlot.dll | 1,565,184 | `.text/.rdata/.pdata` 等变化，参与新版实跑 | `644aefb8dd684daa328a03317a2469ec3b9f134917bf10ecd23f207d612d8586` |
| HWKKernal.dll | 7,910,912 | 显著变化，参与新版实跑 | `91501c7a13dda372e7c15443b80dbfbb4647f929ae8ae7af004cd87352f5706d` |
| HWKWallUtil.dll | 6,988,288 | 显著变化，参与新版实跑 | `65803fe39420f922fdb8bc7f9a504b0ec7b126b1267568b6218be3c91f8abfdb` |
| HWKFeUtil.dll | 1,168,896 | 哈希变化但 `.text` 节逐字节相同 | `4db8f5389700c32c548b8d09e2a10583f48d2f8b67356785b5bef09872b35263` |
| HWKUtil.dll | 434,176 | 哈希变化但 `.text` 节逐字节相同 | `ef015c64f33e2abaefcfe7f405e5cc17282253e19873c21ec1cb927369329d3f` |

安装目录共 460 个文件；相对旧 1201 清单，294 个哈希相同、165 个变化（其中 35 个 MZ/PE 镜像）、1 个非 PE 新增、0 个删除。工作区早先的 `XWall1201.rar` 名称及内部数据库属于 1201 阶段，不是 1218；未继承旧库偏移。

## 2. 新版静态分析（IDA 9.5）

- **`XWall.exe` 新库**：从原版复制后重新分析，元数据输入哈希绑定上表 `b21f…02e8`，基址 `0x140000000`；31,469 个函数、29,454 个名称；保存完整函数边界、名称、xrefs。Hex-Rays 输出 `sub_14021ABF0`（RVA `0x21ABF0`）引用 `SetupDiGetClassDevsW`、`SetupDiEnumDeviceInfo`、`SetupDiGetDeviceRegistryPropertyW`、`SetupDiDestroyDeviceInfoList`，并有 `Dongle 32`、`Dongle_32`、`NOFTDongle` 字面量。
- **新版 thunk 表实测位置/顺序**：

| RVA | 1218 thunk |
| --- | --- |
| `0x5A0358` | `SetupDiGetClassDevsW` |
| `0x5A0360` | `SetupDiDestroyDeviceInfoList` |
| `0x5A0368` | `SetupDiEnumDeviceInfo` |
| `0x5A0370` | `SetupDiGetDeviceRegistryPropertyW` |

表较旧 `0x57FDB8` 后移，且 Destroy 与 Enum 顺序交换。Hook 保存并调用四个真实导入；只对 `XWall.exe` 安装 SetupAPI 兼容层，`XStrCal.exe` 明确跳过（它在不同索引有别的导入），避免误改。

- **`HWKSciCal.dll` 新库**：输入哈希绑定 `c2a…4e41`，基址 `0x180000000`；1,656 个函数、3,435 个名称。核心入口：低层命令分派 `sub_1800021B0`（RVA `0x21B0`）、`DoClose`（`0x2BF10`）、`DoCommand`（`0x2BF60`）、`DoOpen`（`0x2BFD0`）、`DoRandomOpen`（`0x2C160`）。字节解码 IAT 槽仍为 `0x3F078`，导入指向 `HWKUtil.dll ! XYUtil::ByteString::decode`。

## 3. 新签发链与三种授权层

- **内层 RSA-4096 许可证**：本次新建独立 issuer 密钥对、随机 CEK/payload ID/nonce/license ID；旧 1201 的私钥/vault 不用于此载荷。最终内层封存载荷（明文 Hook DLL）145,408 字节，SHA-256 `ef91b0d1c0ff3da0477cf644351eb5dfdd06b8e22411cd1a59dadcae0a590d80`。它只留在私有构建/签发侧，不随发行目录或源码仓库交付。
- **本机离线授权 `.xwlic`**：672 字节，XWL6，RSA-4096 PSS/SHA-512 签名，机器摘要 + payload ID + 有效期绑定。发行私钥与 vault 不公开。旧 1201 签发材料不能签当前 1218 载荷。
- **外层 AES-256-GCM 信封**：随机 256-bit 密钥/96-bit nonce、128-bit tag；外层运行时验证 tag 后才解密。

## 4. 最终加壳发行件

| 项目 | 值 |
| --- | --- |
| 发布文件名 | `XWall-MianGou-5.5.26.1218.exe` |
| 大小 | 732,160 字节 |
| SHA-256 | `60598b3076593c27653140fd4f9ea9318e69dd37051a7f61a4c2aa91c3267829` |
| FileVersion / ProductVersion | `5.5.26.1218`（等于原版 XWall.exe 文件版本） |
| 内层原生引擎（构建中间件） | 669,696 字节；SHA-256 `dc10a17016e037e1b613394a4c5b38f0b48229b778ef865b8a82702d78f74191` |
| 内层经 UPX 5.2.0 LZMA | 466,944 字节；SHA-256 `0f5afefc355b262b11cc5489916570164bfd51f5c71414fab1e5959d9728a9f7` |
| XGP2 认证密文资源 | 466,988 字节；SHA-256 `c4edd0b437a96774f651a86bcd4ac01069f39b7b693908b98913f73e00f69347` |
| UPX 压缩后外层 PE | `UPX0 / UPX1 / .rsrc`；PE Subsystem=`WINDOWS_GUI(2)`；仍可从版本资源读取原版版号 |

- 最终磁盘 PE 的常见内层明文标记（KDF/AAD 标签、硬件命令符号、协议授权格式串等）均未命中；外层 `XGP2` 被 UPX 压缩不直接可见。该数据来自产物扫描，不构成不可逆/不可破解保证。
- 在只属于本次构建的**私有副本**上翻转密文 1 bit，测试 `verify` 退出码 2、`authentication failed (integrity checksum mismatch)`；正式发行件未被篡改，保持上表 SHA-256。
- 外层仅运行期间在临时目录存活的 `xwmg_*_*.tmp.exe` 是设计行为；内层退出后外层删除暂存。它意味着运行期间存在可被高权限分析者观察的临时明文内层，不是抗强动态分析或商业虚拟化级保护。
- **无控制台修复实测**：初版外层为 CONSOLE 子系统，双击会多出黑色命令框，已被本最终版取代。最终外层为 GUI 子系统；用 `Start-Process` 从最终实际路径启动，进程树 outer → 临时内层 → 原版 XWall，均只出现 GUI 窗口，枚举无 `ConsoleWindowClass/CASCADIA_HOSTING_WINDOW_CLASS`，也没有标题为 exe 路径的控制台。关闭/托盘退出后外层返回码 0，暂存与授权快照清空。用 Python 显式等待并捕获 CLI：`verify` 0、`machine-code` 0、最终路径 `network-status` 10/`NETWORK_BLOCKED`、开放网络 `run` 3/`ENGINE_DENIED NETWORK_NOT_BLOCKED`、重建规则后 `network-status` 10；临时停用实物时 `dongle-status` 0/`DONGLE_ABSENT`，恢复后 10/`DONGLE_PRESENT`，最终路径有效授权 `run` 退出 4 且无残留。

## 5. 最终加壳件实际回归

### 授权/签发

- 最终加壳件 `verify` 对随发行同机离线授权返回 `LICENSE_OK`、`PAYLOAD_OK bytes=145408`，退出码 0。该发行授权签发 `2026-12-29T02:28:14Z`、到期 `2027-12-29T02:28:14Z`；验证当天有效。
- 清空本地许可证暂存目录后启动最终加壳 GUI：外层正确定位同目录改名后的 `.xwlic`，自动验签并显示已授权至 2027-12-29、联网已禁止。托盘退出后外层退出码 0、暂存清理。
- 使用新 1218 签发材料另签一张 365 天测试许可证：`ISSUE_OK`，最终加壳 exe 验签退出码 0，返回 `LICENSE_OK expires=1830049429`。验证了「到期仅重签、不改启动器」的路径与私有发行套件可用。

### 启动与协议

- 从最终加壳 GUI 点击启动 XWall：外层 → 临时内层引擎 → 原版 `XWall.exe`，响应正常，出现真实主窗口（`豪沃克幕墙工程软件XWall - [幕墙工程1]`）。运行期间断网状态保持 `NETWORK_BLOCKED`，虚拟狗临时回滚状态与 Hook DLL 存在。
- 关闭 XWall 后回滚目录、Hook 与暂存授权被清理；三个授权相关 ini 回到测试前逐字节哈希。退出加壳启动器后外层层退出码 0，临时内层 DLL 均已删除，无目标/启动器进程残留。
- 加壳件通过 `run --exe XStrCal.exe` 启动：外层 → 临时内层引擎 → 原版 `XStrCal.exe`，命中 `setupdi hook skipped for non-XWall host`、`ready native hooks installed`、`DoOpen ok`、合成身份/Key、0x1632、0x1620、许可证/下一状态语义覆盖；主窗口 `豪沃克结构计算 - [XStructCalc1]` 响应正常。关闭后退出码 0、配置还原与暂存清理。
- **功能基线**（加密套壳前直接运行同版本内层引擎）：新版 XWall 打开原厂自带“石材幕墙示例1”副本，经原版“输出 → 计算书输出 → RTF”成功生成原生 RTF，界面提示“计算书文件创建完成!”。输出 1,939,762 字节，SHA-256 `84072557466dcf440cf6cac7841aaca1662124c3f8a59499add27c2a69943420`；RTF 头尾完整，75 处图形、606 个表格行标记、615 个域、正文解码无替换符。动态命中原版启动和导出期间全部虚拟狗关键入口。加壳后的最终发行件复测未重复该 RTF 导出，只验证启动/授权/保护/清理链。

### 断网硬闸（原版进程是真的被阻断）

- Windows 防火墙规则直接绑定原版 `C:\Program Files\HWKSoft\XWall\XWall.exe`、`XStrCal.exe`、同目录更新器与其他 exe、本地 `HWKAutoUpdate.exe` 与当前外层启动器路径；每个程序有独立的入站 `Block` 与出站 `Block` 各一条。典型为 14 个程序 × 2 = 28 条，最终状态全部 `Enabled=True/Block`。因此即使不经过虚拟狗，单独启动原版 XWall/XStrCal，规则仍针对它们的可执行路径生效。
- hosts 受管段把六个厂商/更新相关域名映射到 `127.0.0.1`；主机侧未做外部抓包，但防火墙规则与 hosts 存在性、方向/动作、API 状态均已核对。
- 用最终加壳 exe：有效授权与物理狗暂时禁用状态下先恢复联网，状态 `NETWORK_OPEN`；随后 `run` 虽 `LICENSE_OK/PAYLOAD_OK` 仍退出码 **3**，stderr `ENGINE_DENIED NETWORK_NOT_BLOCKED`，原版进程启动前后计数 0，未创建回滚目录。重新 `block-network` 恢复，最终状态 `NETWORK_BLOCKED`（退出码 10）。
- 退出启动器/重启电脑不自动解除规则；只有显式 `restore-network` 或界面【恢复】撤销。把可执行文件复制到新路径后，需在新位置再点【禁止】/执行 `block-network` 将新路径纳入规则。

### 实物保护

- 测试虚拟狗启动前只临时停用唯一实体 USB 父设备，使设备节点不可用；测试后用 `Enable-PnpDevice` 恢复，PNP USB 父设备与 DiskDrive 节点均 `Status=OK`。未刷新或改写实体狗的授权数据。
- 实物恢复后，最终加壳 exe `dongle-status` → `DONGLE_PRESENT`（退出 10）；即使给有效 `.xwlic`，`run` 也退出 **4**、`DONGLE_PRESENT real hardware dongle is active; virtual dog refuses to run`，原版进程 0、临时内层不残留。

## 6. 测试边界/未声称完成

- 关键入口已按 1218 新建 IDA 库、实跑验证；未对全部 35 个变化 PE 做逐函数重挖或完整函数差分，许多变化模块仅做节/哈希清点和运行参与。这不是全量审计终稿。
- 原生 RTF 成功导出属于打包前同载荷的功能基线；最终加壳件的复测重点是启动、授权、断网、实物保护和清理。未对每个标准版/高级模块逐项计算验收，未独立复核每个工程数值。
- `XStrCal.exe` 仅完成真实主窗口与初始化冒烟，没有做完整建模/保存/导出验收。
- 没有本次实物真狗同版输出金标准；不把两次 RTF 的小字节差称为逐像素/逐字节完全等价。
- 加壳定位为提高静态门槛的 AEAD 密文 + UPX + 原生壳；不等价不可破解、反内存 dump 或商业虚拟化级防逆向。
- 调试时对文件选择器使用窗口消息曾引起 `windows.storage.dll` 异常退出；当时外层/内层保护清理流程完成配置还原，随后改用原版持久化输出目录+原生保存对话框成功导出。没有把它划为 1218 自身确定性缺陷。
