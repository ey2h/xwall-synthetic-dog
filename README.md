# xwall-synthetic-dog · v5.5.26.0920

面向 XWall/XStrCal 的**独立软件狗合成引擎**与**计算书彩色修复工具**。

本仓库只包含自主实现与逆向分析得出的接口/状态模型，不包含原厂安装包、DLL、EXE、
真狗抓包、脱敏回放表或任何从实物 ROCKEY6 Smart 录制的应答字节。

> 标签 `v5.5.26.0920` 是**本项目合成狗的版本号**，不是原厂 XWall 的发行版本号。
> 本仓库不是原厂产品，也不冒充原厂签名或官方安装包。

## 当前状态（请先读）

| 模块 | 状态 | 已验证范围 |
|---|---|---|
| 计算书彩色修复 `tools/doc_color_repair.py` | **已通过真实 Word 屏幕验收** | 原版导出的 RTF、DOC 各 61 个 EMF 图元替换为不透明 PNG；RTF 第 27 页、DOC 第 30 页在 Microsoft Word 16 的实际窗口中显示红/橙/黄/绿/青/蓝鲜艳渐变 |
| 独立合成引擎 `src/xwall_dog/engine.py` | **实验版 / 研发中** | 不读取录制应答；启动后能合成身份属性、实时计算 LCG 随机挑战并命中属性读取。完整主界面/计算/导出的端到端无狗验收尚在推进，本标签为研究快照 |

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
2. 以自建的进程内 32 位属性表替代 HWKPlot 的授权属性存储，按对象实例隔离。
3. `GetCurrent/GetNext` 直接合成成功状态与身份属性，不解析硬件密文。
4. `DoRandomTestValue` 每次用实时 TickCount 派生的种子计算 MSVC LCG，生成四字挑战应答；
   原版校验代码及合成属性表得到同一组 `TRC/TRCv`。
5. 打开、查找、在位标志、状态查询均为计算或常量级语义返回，不含二进制回放块。

已知边界：当前版本仍依赖本机原版文件的内部 RVA（见引擎常量），版本升级会改变偏移；
合成狗不是 USB 设备驱动，不提供物理令牌的密码算法。

## 版本

- 项目版本：`5.5.26.0920`（文件 [VERSION](VERSION) 与 Git 标签 `v5.5.26.0920`）。
- 引擎标识：`VirtualDog/5-synthetic`。

## 发布卫生

本仓库提交前已排除：原厂 EXE/DLL、IDA 数据库、样本工程、任何录制/日志/临时构建产物、
真狗标识、机器名与用户目录证据。提交内容仅为源码和说明文档。
