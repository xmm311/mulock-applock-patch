# 多用户应用锁 VIP 解锁补丁

对 `com.mulock.app`（多用户应用锁）1.63.11 的静态分析与本地补丁工程。

本仓库只包含**补丁脚本、分析文档与成品 APK**，不含原版 APK。原版请自行获取。

---

## 目录

```
.
├── README.md
├── docs/
│   └── analysis.md          完整逆向分析报告（授权体系、补丁点、偏移索引）
├── scripts/
│   ├── patch.py             补丁生成器：orig.apk -> 解锁版
│   └── repack.py            精确重打包（保持 resources.arsc 不压缩 + 4 字节对齐）
├── keys/
│   └── test-key.jks         测试签名密钥（口令见下）
└── dist/
    └── 多用户应用锁_1.63.11_vip_patched.apk
```

---

## 成品

| 项 | 值 |
|---|---|
| 文件 | `dist/多用户应用锁_1.63.11_vip_patched.apk` |
| 包名 | `com.mulock.app` |
| 版本 | 1.63.11 (versionCode 194) |
| 大小 | 227,090 B |
| MD5 | `6cff4fa79e1350d07d748d981e6efffa` |
| 签名 | v2 + v3，RSA 2048，自签 `CN=MultiLock Patch` |

已在实际设备（Android 16 / arm64）安装并验证：`DashboardActivity` 正常启动，界面显示 **VIP授权已生效 / 全部保护功能已开放**。

---

## 授权机制概要

应用是 **Xposed 模块**（`assets/xposed_init` → `com.mulock.app.XposedEntry`，作用域 `system` / `android` / `com.android.systemui`），代码经 R8 混淆为 `x.a` ~ `x.z4`。

全部 VIP 判断收敛到一个方法 **`x.b3.o(Context)`**，全包 16 处调用。原实现是五重校验：

1. APK 签名 SHA-256 == `2ca48830ccf86afa0348098ba632858faf445e61407c9a6aa46cb5ecdb91b27a`
2. `ApplicationInfo.FLAG_DEBUGGABLE` 未置位
3. `Debug.isDebuggerConnected()` / `waitingForDebugger()` 均为 false
4. `/proc/self/status` 的 `TracerPid` == 0
5. `license_state` 中 `status ∈ {active, trial}` 且未过期

授权令牌由服务端 **ECDSA P-256** 签名（公钥硬编码在 `b3.R()`），伪造 token 需要私钥，不可行，因此必须短路调用方。

时钟不是系统时间，而是 `server_time + (elapsedRealtime/1000 - elapsed_at_check)`，**改系统时间无效**。

模块侧另有租约校验 `XposedEntry.Y0(ZJJ)Z`，通过 `control.conf` 与 Intent 下发。

详见 [`docs/analysis.md`](docs/analysis.md)。

---

## 补丁点

共 9 处，全部为「返回常量」型改写，不改控制流，避免栈/寄存器校验问题。

### `x/b3.smali`

| 方法 | 原行为 | 改后 |
|---|---|---|
| `o(Context)Z` | 五重校验 | `const/4 p0,0x1; return p0` |
| `t(Context)Z` | `status=="active" && o()` | 恒 `true` |
| `v(Context)Z` | `status=="trial" && o()` | 恒 `false` |
| `F(Context)J` | 计算剩余天数 | `Long.MAX_VALUE` |
| `i(Context)J` | 推算服务器时间 | `elapsedRealtime()/1000` |
| `y(m,p,b)Lx/l2;` | HTTP 出口 | 不联网，返回伪造成功 JSON |
| `L(m,p,b)Lx/l2;` | 验签后返回 | 直接返回 `y()` 结果 |
| `K(Context,J)V` | 挂 AlarmManager 复检 | 空实现 |

### `x/v.smali`

| 位置 | 改动 |
|---|---|
| 诊断页 `licenseLeaseAllowed` 分支 | 常量 `1`，不再报告「租约未同步」 |

### `com/mulock/app/XposedEntry.smali`

| 方法/字段 | 改动 |
|---|---|
| `Y0(ZJJ)Z` | 恒 `true` |
| `Z0(JJ)J` | 恒 `Long.MAX_VALUE` |
| `g1:Z` 赋值处 | 插入 `const/4 v5, 0x1` |

---

## 构建

### 依赖

```
apktool       仅用于解码 smali（-r 跳过资源）
smali.jar     重新汇编 dex
zipalign      Android SDK build-tools
apksigner     Android SDK build-tools
keytool       JDK
```

### 一键生成

```bash
python3 scripts/patch.py orig.apk out.apk
```

脚本内部流程：

1. `apktool d -f -r` 解码
2. 按上表改写 smali
3. `smali.jar assemble -a 30` 汇编回 dex
4. `repack.py` 精确重打包
5. `zipalign -f -p 4` 对齐
6. `apksigner sign` 签名

### 为什么需要 `repack.py`

Android 10+ 要求 `resources.arsc` **必须 Stored（不压缩）且 4 字节对齐**，否则 `PackageParser` 直接拒装。用 `zip -r` 重压整个目录会把它压成 Deflate，导致：

```
INSTALL_FAILED_INVALID_APK
```

`repack.py` 按原包的 entry 列表逐项复刻，保持：

- 不写目录条目
- `resources.arsc` 强制 `ZIP_STORED`
- 其余沿用原包 `compress_type`
- 时间戳统一 `1981-01-01`

重打包后与原包的差异只剩 `classes.dex` 与签名文件。

### 签名密钥

`keys/test-key.jks`

```
storepass: mulock123
keypass:   mulock123
alias:     key0
```

---

## 踩过的坑

记录在此，避免重蹈。

### 1. `resources.arsc` 被压缩

见上。现象：安装失败 `INSTALL_FAILED_INVALID_APK`。

### 2. `i()` 宽寄存器越界

原写法：

```smali
.method public static i(Landroid/content/Context;)J
    .locals 2

    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J
    move-result-wide v0

    const-wide/16 p0, 0x3e8     # ← p0 = v2，wide 需要 v2+v3，但总共只有 3 个寄存器
    div-long/2addr v0, p0

    return-wide v0
.end method
```

崩溃：

```
java.lang.VerifyError: Verifier rejected class x.b3:
long x.b3.i(android.content.Context): [0xFFFFFFFF] wide register index out of range (2+1 >= 3)
```

修复：改用局部寄存器，`.locals 4` + `const-wide/16 v2`。

### 3. `JSONObject.remove(String)` 不存在

Android 的 `org.json.JSONObject` 没有 Java EE 的 `remove(String)` 方法。崩溃：

```
java.lang.NoSuchMethodError: No virtual method remove(Ljava/lang/String;)V in class Lorg/json/JSONObject;
```

修复：删掉该调用。

### 4. `L()` 验签导致网络短路失效

`L()` 内部会调 `R(d, e)` 做 ECDSA 验签。`y()` 返回的 `d`/`e` 是空串，`R()` 直接返回 null，`L()` 判定「服务器签名验证失败」。虽然 `o()` 不读这个结果，但 `f()` 会走错误分支。

修复：把 `L()` 也改成直接返回 `y()` 结果。

### 5. `pm install` 读不到 `/sdcard`

```
avc: denied { read } for scontext=u:r:system_server:s0 tcontext=u:object_r:fuse:s0
Error: Unable to open file: /sdcard/Download/xxx.apk
```

system_server 无法读 `/sdcard`。修复：先 `cp` 到 `/data/local/tmp/` 再安装。

### 6. 模块代码需重启才生效

`XposedEntry` 运行在 `system_server` 与 `SystemUI` 进程中。覆盖安装 APK 后，这些进程仍持有旧版代码的映射（`/proc/<pid>/maps` 里能看到 `base.apk (deleted)`），日志持续输出：

```
MultiUserAppLock: license lease ended; VIP features disabled, freezing remains active
```

必须重启设备才能加载新模块。若不重启，可临时把到期时间推到极远：

```bash
sed -i 's/^license_grace_until=.*/license_grace_until=9999999999/; \
        s/^license_grace_elapsed_until=.*/license_grace_elapsed_until=9999999999/; \
        s/^license_saved_elapsed=.*/license_saved_elapsed=0/' /data/system/mulock/control.conf
```

---

## 使用说明

1. **签名变化**：原包签名被硬编码校验，重签后必然不匹配，因此 `o()` 必须整体短路。
2. **无法与原版共存**：同包名不同签名，安装会报 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`。需先卸载原版（会丢锁设置和 PIN）。
3. **这是 Xposed 模块**：VIP 功能（隐藏抽屉、深度隐藏、通知伪装）依赖模块在 system 进程 hook。**仅装 APK 不激活模块，VIP 开关会显示已授权但功能不生效**。需在 LSPosed 中启用模块、勾选「系统框架」、重启。
4. **Root 权限**：应用的冻结功能需要 root。首次启动需在 KernelSU / Magisk 中手动授权。
5. **冻结功能本来就免费**：原代码注释写明 `VIP features disabled, freezing remains active`，本补丁不涉及。

---

## 环境

- 分析/构建：Debian chroot（arm64）
- 验证设备：Android 16，arm64，KernelSU + LSPosed
- 工具版本：apktool 3.0.3、smali/baksmali 3.x、aapt2 2.19

---

## 免责声明

本项目仅用于**个人设备上的软件研究与兼容性测试**。请在获得软件合法授权的前提下使用。作者不对任何滥用行为负责。
