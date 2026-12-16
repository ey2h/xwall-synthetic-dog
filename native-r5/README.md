# Native R5 · XWALL 原生单文件虚拟狗研究实现

本目录是面向 **XWall 5.5.26.1201 x64** 的全新原生实现，运行时为纯 C++，不依赖 Python、Frida、.NET Runtime、VC++ Redistributable 或旧 v4/v5 引擎代码。仅用于授权兼容性研究、逆向分析与自有环境回归，不是原厂产品。

## 与旧主线的关系

- 本分支保留原 `main` 的历史 v5 实现，在独立 `native-r5/` 目录加入新实现。
- 旧 Python/Frida 引擎、颜色修复工具与本原生二进制无运行时依赖。
- 版本基线只对应 XWall.exe/HWKSciCal.dll/HWKPlot.dll 等指定文件哈希；原厂升级后 RVA 与协议布局必须重测。

## 组成

```text
native-r5/
├─ src/hook_native.cpp       原生 x64 Hook DLL：狗协议、初始化命令、虚拟磁盘枚举
├─ src/xwall_guardian.cpp   原生 CNG 守护器：许可证验签、GCM 载荷解密、内存暂存注入
├─ forge/                    .NET 10 离线发行工具：封装 CEK、加密载荷、按机器签发许可证
├─ docs/BUILD.md             从源码重建步骤（外部发行私钥不入库）
├─ docs/VERIFICATION.md      无狗回归、原厂硬件对照与覆盖边界
└─ .gitignore                防止构建产物、密钥、vault、许可证误提交
```

## 运行结构

1. `xwall-guardian.exe` 仅嵌入 RSA 公钥、加密载荷 ID 与 AES-256-GCM 密文载荷。
2. 许可证为外部按机器签发的 416 字节令牌：机器摘要、有效期、载荷 ID、封装后的 CEK、RSA-2048 PKCS#1 v1.5/SHA-256 签名。
3. 守护器先验签与检查机器/时间，再用机器派生 KEK 解封 CEK，以 GCM 解密并校验载荷。
4. 仅在验证成功后将内嵌原生 Hook DLL 暂存到系统临时目录，启动目标并注入；正常退出时清除暂存。
5. 原生 Hook 接管 HWKSciCal 的 `DoOpen/DoRandomOpen/DoClose/低层命令`，并在 XWall.exe 导入表桥接磁盘类 SetupDi 枚举，使无实物狗时初始化仍得到与实物在线一致的结果。

## 已验证要点

- 无狗默认幕墙：3557字符，SHA256 `a155fd81de39c0011b028bfb79468226e8c7d4c40ddb3f41b03c971b8d7d8fdf`；水密性263.25Pa；玻璃详细2290字符，SHA256 `79d24d6d…`。
- 标准版单层索网幕墙：专用有限元1669字符，SHA256 `f126cd3c…`；9节点/12索单元，最大位移-103.159mm、最大张力51.791kN。
- 六类幕墙 DOC 与实物狗原厂硬件基线逐字节正文一致：隐框、单层索网、点式、横明竖隐、全玻、异型索网。详见 [docs/VERIFICATION.md](docs/VERIFICATION.md)。
- 正式发行件只依赖 Windows 系统DLL：`bcrypt.dll`、`ADVAPI32.dll`、`KERNEL32.dll`。

## 边界与安全

- 本仓库只含源码和脱敏文档；**不含**发行私钥、开发私钥、vault/CEK、生产/测试许可证、明文Hook DLL、编译EXE、原厂二进制或完整内存转储。
- 发行工具通过外部私钥本机路径读取密钥，不将私钥复制到 vault；vault 仍含 CEK 等敏感签发材料，必须离线保管且不得提交。
- 原生 Hook 的地址为指定 XWall 版本专用，不能当作通用永久补丁。
- 异型索网默认耳板输出含原厂模板未求值的 `GetOKStr/IsNLarge(...)` 符号表达式，按原厂原样保留，未修补或美化。
- 本项目与豪沃克官方无关；请仅在你拥有授权的软件与数据上使用。
