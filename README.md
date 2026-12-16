> **新增原生 R5 实现（独立分支 `native-r5-fresh1201`）：** `native-r5/` 提供纯 C++ 单文件守护器、原生 Hook DLL 与 .NET 10 离线发行工具的脱敏源码。当前预览见 [native-r5/README.md](native-r5/README.md) 与 [native-r5/docs/VERIFICATION.md](native-r5/docs/VERIFICATION.md)。旧 `main` 的 Python/Frida 说明保留作历史基线。
>
# xwall-synthetic-dog · v5.5.26.0920

面向 XWall/XStrCal 的**独立软件狗合成引擎**与**计算书彩色修复工具**。

本仓库只包含自主实现与逆向分析得出的接口/状态模型，不包含原厂安装包、DLL、EXE、
真狗抓包、脱敏回放表或任何从实物 ROCKEY6 Smart 录制的应答字节。

> **当前源码适配基线已更新为 `XWall.exe 5.5.26.1201 x64`（新版原生直接彩色；RVA 0x205180）；`XStrCal.exe 5.5.10.28`尚未独立验收。** 历史验收记录中的 `5.5.26.824 / 5.5.9.22` 属升级前基线，详情见 docs/VERIFICATION.md 末节。
>
> **历史基线：`XWall.exe 5.5.26.824 x64`、`XStrCal.exe 5.5.9.22 x64`（仅启动）。** 升级原厂XWall/XStrCal或其DLL后内部RVA/属性布局可能变化，须按新文件版本与哈希重新验收。
>
> 标签 `v5.5.26.0920` 是**本项目合成狗的版本号**，不是原厂 XWall 的发行版本号。
> 本仓库不是原厂产品，也不冒充原厂签名或官方安装包。

## 当前状态（请先读）

| 模块 | 状态 | 已验证范围 |
|---|---|---|
| 计算书彩色修复 `tools/doc_color_repair.py` | **已通过真实 Word 屏幕验收** | 原版导出件 61/62 个 EMF；最终合成狗原生导出件完整 62 个 EMF，全部替换为不透明 PNG。最终 RTF、DOC 在真实可见 Word 显示鲜艳渐变；原生输出修复前为灰度 |
| 独立合成引擎 `src/xwall_dog/engine.py` | **v5 XWall端到端、无实物狗冷启动、原生单文件及自动彩色修复已实测；其余回归待做** | 不加载录制 profile；标准版能力；原厂新建空白工程→增加结构→增加计算→完整中文计算页→XWall 报“计算书文件创建完成”→修复后 RTF/DOC 真实 Word 屏幕彩色。与实物狗原生对照全文归一化逐段100%一致、121页/62图、第26页正文像素零差异。另在临时禁用实物 USB Dongle 32（PnP状态Error）期间成功冷启动、新建、计算、导出92.01s，修复后正文与原厂逐字节一致。XStrCal仅验证进入真实主窗口，尚未计算/保存/导出；最终原生自解压单EXE内嵌普通Python/Frida/Pillow/pywin32运行时和PyArmor混淆引擎，已实测启动XWall/XStrCal，并对XWall真实导出完成提示自动生成62图全转PNG的彩色RTF/DOC、前台通知可见。 |

详细的根因、证据和版本演进见 [docs/VERIFICATION.md](docs/VERIFICATION.md)。

## 目录

- [src/xwall_dog/engine.py](src/xwall_dog/engine.py)：VirtualDog/5-synthetic，Frida 进程内合成引擎。
- [src/xwall_dog/XWallSyntheticDogV5.cs](src/xwall_dog/XWallSyntheticDogV5.cs)：原生.NET Framework 4单文件自解压启动器源码，内嵌运行时载荷并启动自动修复监视器。
- [src/xwall_dog/xwall_v5_autorepair.py](src/xwall_dog/xwall_v5_autorepair.py)：导出完成提示监视、原厂OLE忙碌自动重试、自动彩色副本生成；不含狗协议或身份信息。
- [tools/doc_color_repair.py](tools/doc_color_repair.py)：RTF/DOC 导出件彩色修复器。
- [docs/VERIFICATION.md](docs/VERIFICATION.md)：实测记录、根因、边界与后续路线。
- [VERSION](VERSION)：本项目版本。

## 运行环境

- Windows 10/11 x64。
- 本机已按自身授权安装并可正常启动的 XWall；原版文件只在运行时被读取/加载，不被复制进仓库。
- Python 3.12、Frida 17.x、Pillow、pywin32（DOC 路径与 Word 验收需要本机安装 Microsoft Word）。

```powershell
python -m pip install frida pillow pywin32
python src\xwall_dog\engine.py --version
python src\xwall_dog\engine.py --exe "C:\Program Files\HWKSoft\XWall\XWall.exe" --verbose
```

可选把工程文件传给原版程序，便于只读测试：

```powershell
python src\xwall_dog\engine.py --exe "C:\Program Files\HWKSoft\XWall\XWall.exe" `
  --app-arg "D:\work\石材幕墙示例1.cwx" --verbose
```

引擎在当前进程内安装用户态钩子，不安装驱动、不写原版目录、不依赖 profile 或录制表。

## 计算书彩色修复

原版导出的计算书内嵌大量填充多边形 EMF。问题是：同一 EMF 用标准 GDI 回放颜色正常，
原版真狗导出的 DOC 在 Word 的交互屏幕上却把渐变显示成纯灰阶 `R=G=B`；Word 导出 PDF
又会看到彩色，因此只检查文件字节、Pillow 提取图或 PDF 会得到假阳性。

修复器只读源文件，另存彩色副本：

```powershell
# RTF：每个 \emfblip 组原位重建为不透明 RGB PNG
python tools\doc_color_repair.py rtf input.rtf output-color.rtf

# DOC：Word 原生 DOC→RTF→替换图元→DOC，保留文字、表格、页眉页脚与页面设置
python tools\doc_color_repair.py doc input.doc output-color.doc
```

验收必须在**可见的 Word 窗口**中看实际像素，不以 PDF 导出或“内嵌 RGBA 有颜色”代替。
实测修复后的 RTF 与 DOC 均显示不透明、鲜艳的渐变和蓝色坐标轴。

## 合成狗设计

v5 不保存 `ff1c00 / ff1a00 / getcurrent / getnext / randomtest` 的任何录制应答，改为：

1. 合成两个 32 位身份字 `HDSR=0x1A2B3C4D`、`FACT=0x5E6F7081`。
2. **保留原厂 HWKGlobPropMap 的带类型 VARIANT 属性表**；只观察/规范化原厂 setter，合成身份经 HWKUtil 真实 `XYUtil::String` 构造和原厂虚 setter 写入。不能替换成裸整数 getter，否则 `HWKUDataInfo::InitCurrent` 的 `VariantChangeType` 会抛异常，导致启动警告、中间栏停在未求值公式源码、导出崩溃。
3. 合成标准版完整能力位 `fM/fMM=01FFFF0000`、`fD=12471`；高能力半字节保持零，避免误亮其它版本（如线材优化）。**披露：**为恢复完整结露/热工章节，最终权限集合与逆向得到的标准版权限集一致；它属于合成授权状态，不是回放真狗命令应答，身份和随机响应仍为自主生成。
4. `DoRandomTestValue` 每次用实时 TickCount 派生的种子计算 MSVC LCG，生成四字挑战应答；原版校验代码得到同一组 `TRC/TRCv`。
5. 打开、查找、在位标志、状态查询均为计算或常量级语义返回，不含二进制回放块。

已知边界：当前版本仍依赖本机原版文件的内部 RVA（见引擎常量），版本升级会改变偏移；
合成狗不是 USB 设备驱动，不提供物理令牌的密码算法。

## 原厂导出流程注意

- 原厂 XWall 的 Word/OLE 计算书生成本身较慢：未挂钩的实物狗本轮导出确认到完成 **160.48 s**，首个输出文件134.12 s，且出现“服务器正在运行中”，重试后继续。完整权限的 v5 一次热缓存成功轮次为 **39.97 s**；机器状态不同耗时明显波动。高开销逐调用诊断追踪只用于定位，不属于正常路径。
- XWall 选择“RTF 输出”时，原生最终落盘可能是扩展名 `.rtf`、内容为 OLE Word 二进制。原厂实物狗本轮同样如此。应用成功保存后，将原生 OLE 复制为 `.doc` 输入修复器；修复器通过 Word 无损 `DOC→RTF` 得到纯文本中间 RTF，再把 62 个 EMF 全部替换为 PNG，最终保存原生彩色 DOC。该工作目录中的 `doc-repaired-word.rtf` 即最终纯文本彩色 RTF。
- **完整性教训：**早期 v5 用稀疏能力位，虽能成功导出但漏掉整节结露计算（114页/57图）。经实物狗对照补齐后为121页/62图，3285个归一化段落匹配率1.0、无差异块；不得用“成功弹完成框”替代内容对照。
- 用真实可见 Word 截屏验收，不以 PDF、提取图元或文件扩展名代替屏幕结果。最终实测细节见研发交付目录中的 `ACCEPTANCE.md`（原厂文档与截图不随公开仓库分发）。

## 版本

- 项目版本：`5.5.26.0920`（文件 [VERSION](VERSION) 与 Git 标签 `v5.5.26.0920`）。
- 引擎标识：`VirtualDog/5-synthetic`。

## 发布卫生

本仓库提交前已排除：原厂 EXE/DLL、IDA 数据库、样本工程、任何录制/日志/临时构建产物、
真狗标识、机器名与用户目录证据。提交内容仅为源码和说明文档。
