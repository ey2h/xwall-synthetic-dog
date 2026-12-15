# xwall-synthetic-dog · v5.5.26.0920

面向 XWall/XStrCal 的**独立软件狗合成引擎**与**计算书彩色修复工具**。

本仓库只包含自主实现与逆向分析得出的接口/状态模型，不包含原厂安装包、DLL、EXE、
真狗抓包、脱敏回放表或任何从实物 ROCKEY6 Smart 录制的应答字节。

> 标签 `v5.5.26.0920` 是**本项目合成狗的版本号**，不是原厂 XWall 的发行版本号。
> 本仓库不是原厂产品，也不冒充原厂签名或官方安装包。

## 当前状态（请先读）

| 模块 | 状态 | 已验证范围 |
|---|---|---|
| 计算书彩色修复 `tools/doc_color_repair.py` | **已通过真实 Word 屏幕验收** | 原版导出件 61 个 EMF；合成狗新版本原生导出件 57 个 EMF，全部替换为不透明 PNG。最终 RTF、DOC 在 Microsoft Word 16 实际窗口中显示红/橙/黄/绿/青/蓝鲜艳渐变；原生输出修复前为灰度 |
| 独立合成引擎 `src/xwall_dog/engine.py` | **v5 纯合成端到端已实测；其余平台回归待做** | 不加载录制 profile；标准版能力合成；原厂新建空白工程→增加结构→增加计算→真实中文数值计算页→XWall 报“计算书文件创建完成”(同步实测102.27 s)→修复后 RTF/DOC 真实 Word 屏幕彩色。XStrCal、拔实物狗冷启动、安装器封装尚未验收 |

详细的根因、证据和版本演进见 [docs/VERIFICATION.md](docs/VERIFICATION.md)。

## 目录

- [src/xwall_dog/engine.py](src/xwall_dog/engine.py)：VirtualDog/5-synthetic，Frida 进程内合成引擎。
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
3. 合成标准版能力位 `fM/fMM=0184210000`、`fD=4279`，高能力位清零，避免误亮其它版本（如线材优化）模块；`GetCurrent/GetNext` 写身份后返回成功。
4. `DoRandomTestValue` 每次用实时 TickCount 派生的种子计算 MSVC LCG，生成四字挑战应答；原版校验代码得到同一组 `TRC/TRCv`。
5. 打开、查找、在位标志、状态查询均为计算或常量级语义返回，不含二进制回放块。

已知边界：当前版本仍依赖本机原版文件的内部 RVA（见引擎常量），版本升级会改变偏移；
合成狗不是 USB 设备驱动，不提供物理令牌的密码算法。

## 原厂导出流程注意

- 原厂 XWall 的 Word/OLE 计算书生成本身较慢：本次干净对照新建工程首个输出文件在导出确认后约 **111.65 s** 出现，并可能出现“服务器正在运行中”，选择“重试”后继续；纯合成 v5 的一次完整成功轮次为 **102.27 s**。高开销逐调用诊断追踪会显著拖慢生成，只用于定位，不属于正常路径。
- XWall 选择“RTF 输出”时，原生最终落盘可能是扩展名 `.rtf`、内容为 OLE Word 二进制。对照流程同样如此。应用成功保存后，将原生 OLE 复制为 `.doc` 输入修复器；修复器通过 Word 无损 `DOC→RTF` 得到纯文本中间 RTF，再把 57 个 EMF 全部替换为 PNG，最终保存原生彩色 DOC。该工作目录中的 `doc-repaired-word.rtf` 即最终纯文本彩色 RTF。
- 用真实可见 Word 截屏验收，不以 PDF、提取图元或文件扩展名代替屏幕结果。最终实测细节见研发交付目录中的 `ACCEPTANCE.md`（原厂文档与截图不随公开仓库分发）。

## 版本

- 项目版本：`5.5.26.0920`（文件 [VERSION](VERSION) 与 Git 标签 `v5.5.26.0920`）。
- 引擎标识：`VirtualDog/5-synthetic`。

## 发布卫生

本仓库提交前已排除：原厂 EXE/DLL、IDA 数据库、样本工程、任何录制/日志/临时构建产物、
真狗标识、机器名与用户目录证据。提交内容仅为源码和说明文档。
