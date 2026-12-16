# Native R5 · XWALL 原生单文件虚拟狗研究实现

本目录是面向 **XWall 5.5.26.1201 x64** 的纯原生C++实现和发行端源码。运行时不依赖Python、Frida、.NET Runtime或旧v4/v5引擎。仅用于授权兼容性研究、逆向分析与自有环境回归，不是原厂产品。

## 组成

```text
native-r5/
├─ src/hook_native.cpp       原生x64 Hook：合成授权状态、IAT解码覆盖、运行期残留清理
├─ src/xwall_guardian.cpp    CNG许可证、PBKDF2派生、GCM载荷与运行器
├─ src/xwall_gui.h           Win32授权界面、托盘和单实例
├─ forge/                    .NET 10离线封装与签发工具
├─ keygen-gui/               .NET 10 WinForms单文件算号器发行端源码
├─ docs/BUILD.md             私有发行材料外置的构建说明
├─ docs/VERIFICATION.md      最终构建验收与覆盖边界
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
