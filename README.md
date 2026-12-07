# QNFix - 黔农云防闪退模块

防止 [黔农云](https://csii.com.qny)（贵州农信手机银行，包名 `csii.com.qny`）在已 Root 的 Android 设备上启动即闪退。

## 闪退原因

黔农云使用了 DexProtector 加壳保护。其 native 保护库（`libdexjni.so` / `libDexHelper.so`）在 `JNI_OnLoad` 阶段会扫描 `/proc/self/maps`，一旦发现 `libzygisk.so`（Magisk 内置 Zygisk 或 ZygiskNext 注入的运行时）出现在进程内存映射中，就通过空指针调用主动崩溃（SIGSEGV，fault addr 0x1f4，PC/LR 全为 0）。

简单说：**只要 Zygisk 运行时进了应用进程，黔农云就闪退。**

## 解决方案

阻止 `libzygisk.so` 进入应用进程：

| Root 环境 | 做法 |
|-----------|------|
| **Magisk** | 开机时关闭内置 Zygisk（`zygisk=0`），并将应用加入 denylist，使 `libzygisk.so` 不被注入 denylist 中的应用进程 |
| **KernelSU** | 将应用从 denylist 移除，使 ZygiskNext 不把 `libzygisk.so` 注入该进程 |

此外，模块附带一个 Zygisk `.so`，通过**安全的 PLT hook**（仅进程内重定向，不修改 libc 代码）过滤 `/proc/self/maps`、`/proc/self/status` 读取，清洗 `dl_iterate_phdr` 模块名，拦截 `__system_property_get` 与 `ptrace`，作为兜底防线。

## 安全边界

- **仅针对 `csii.com.qny`**，不碰其他应用
- **不 patch libc**，不使用 inline hook（不 mprotect libc 页、不改指令），避免系统不稳定
- **不关闭系统级服务**，只做针对单应用的 denylist 配置
- 检测字符串在 `.so` 中 XOR 编码（key 0x5A），避免明文泄露

## 安装

### 方式一：Magisk 模块安装

1. 将 `qnfix.zip` 拷贝到手机
2. 在 Magisk 管理器中「从本地安装」选择该 zip
3. 重启设备

### 方式二：手动部署

```sh
# 模块目录结构
/data/adb/modules/qnfix/
├── module.prop      # 模块声明
├── service.sh      # 开机配置脚本
├── sepolicy.rule   # SELinux 规则
└── zygisk/
    └── arm64-v8a.so  # Zygisk 模块库
```

手动放置后重启即可。

## 文件说明

| 文件 | 说明 |
|------|------|
| `qnfix_module/qnfix.cpp` | Zygisk 模块源码：`/proc` 过滤、`dl_iterate_phdr` 清洗、PLT hook |
| `qnfix_module/service.sh` | 开机脚本：检测 Magisk/KernelSU，配置 denylist |
| `qnfix_module/zygisk.h` | Zygisk API 头文件（LSPosed） |
| `qnfix_module/module.prop` | Magisk 模块声明 |
| `apk_analysis/` | 早期 Frida / strace / LD_PRELOAD 排查脚本（v2–v12） |

## 编译

需要 Android NDK（arm64）：

```sh
clang++ -target aarch64-linux-android30 -shared -fPIC -O2 -std=c++17 \
  -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -Wl,-soname,qnfix.so -o qnfix.so qnfix.cpp -I . -llog -ldl
```

## 验证

安装并重启后启动黔农云：

```sh
# 检查应用进程是否存活
adb shell pidof csii.com.qny

# 检查无闪退
adb logcat -d | grep -E "FATAL|SIGSEGV|exited due to signal"
```

正常情况下应用会显示「温馨提示 / 隐私协议」弹窗，点击「同意」后进入主页，进程持续存活。

## 环境要求

- Magisk ≥ 31.1（内置 Zygisk）或 KernelSU + ZygiskNext
- Android 11+（测试于 Android 11 / API 30，Android 17 / KernelSU 理论可用）
- arm64 架构

## 已知限制

- 在 Magisk `zygisk=0` 配置下，`libzygisk.so` 不注入应用进程，`.so` 的 hook 无法在此配置下触发（这是阻止崩溃的关键）；`.so` 在启用 Zygisk 的环境（如 KernelSU + ZygiskNext）中生效，作为 `/proc` 扫描兜底。
- KernelSU 的 denylist CLI 因版本而异，`service.sh` 做了多路径兼容（`ksud denylist rm` + `su -c denylist rm`）。若仍闪退，请反馈 `logcat -s qnfix` 与 denylist 状态。
