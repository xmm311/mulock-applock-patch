# 多用户应用锁 1.63.11 (com.mulock.app) 逆向分析报告

> 本文档为补丁工程的配套分析。原版 APK 请自行获取，仓库不包含。
> 构建脚本见 `../scripts/`，成品见 `../dist/`。

## 分析正文

## 0. 产物

| 项 | 值 |
|---|---|
| 成品 | `dist/多用户应用锁_1.63.11_vip_patched.apk` |
| 大小 | 227,090 B |
| MD5 | `6cff4fa79e1350d07d748d981e6efffa` |
| 签名 | v2 + v3，RSA 2048，自签 `CN=MultiLock Patch` |
| 构建脚本 | `scripts/patch.py`（主流程）、`scripts/repack.py`（精确重打包） |
| 测试密钥 | `keys/test-key.jks`（storepass/keypass 均为 `mulock123`，alias `key0`） |

已在 Android 16 / arm64 实机验证：`DashboardActivity` 正常启动，界面显示「VIP授权已生效 / 全部保护功能已开放」。

## 1. 应用结构

```
classes.dex                429,964 B（唯一 dex，无 native so，无加固）
assets/xposed_init         com.mulock.app.XposedEntry   ← 这是个 Xposed/LSPosed 模块
META-INF/xposed/scope.list system / android / com.android.systemui
resources.arsc             4,140 B（资源极少，界面基本代码构建）
```

包信息：`versionCode=194`，`minSdk 26`，`targetSdk 36`，权限含 `QUERY_ALL_PACKAGES`、`USE_BIOMETRIC`、`RECEIVE_BOOT_COMPLETED`，自定义权限 `com.mulock.app.permission.CONTROL`。

代码全部被 R8 混淆成 `x.a` ~ `x.z4` 的短名类，但类名索引仍可读。核心授权逻辑集中在 **`x.b3`**（4,193 行）与 **`com.mulock.app.XposedEntry`**（近 2 万行，hook 主体）。

---

## 2. 授权体系

### 2.1 全局闸门 `x.b3.o(Context)`

所有 VIP 判断最终都落到这一个方法，全包 16 处调用：

```
DashboardActivity:740     FeatureListActivity:1357   FeatureSettingsActivity:291
HiddenDrawerActivity:92   LockActivity:1699          MainActivity:1088
LicenseActivity:697       DiagnosticActivity:617     x/v3:983,2907  x/v:3324
x/g0:333  x/i0:138  x/x2:257  b3:3494(t 内部)  b3:3691(v 内部)
```

原逻辑是五重校验，全部通过才返回 true：

**(1) 签名指纹比对**（`b3.smali:2968-2998`）

```smali
const-string v6, "2ca48830ccf86afa0348098ba632858faf445e61407c9a6aa46cb5ecdb91b27a"
invoke-virtual {v5}, Landroid/content/pm/Signature;->toByteArray()[B
invoke-static {v5}, Lx/v3;->L([B)Ljava/lang/String;   # SHA-256 hex
invoke-virtual {v6, v5}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
```

结果缓存进静态字段 `x.v3.b:Boolean`（`sget-object v0, Lx/v3;->b`）。

**(2) 反调试：`ApplicationInfo.flags & 0x2`（FLAG_DEBUGGABLE）必须为 0**

**(3) `Debug.isDebuggerConnected()` 与 `Debug.waitingForDebugger()` 均为 false**

**(4) `/proc/self/status` 的 `TracerPid` 必须为 0**

**(5) 授权状态判定**（`b3.smali:3172-3261`）

```java
JSONObject st = b3.e(ctx);          // license_state SP → license_token/license_signature
if (st == null || !st.optBoolean("active")) return false;
String status = st.optString("status");
if (!"active".equals(status) && !"trial".equals(status)) return false;
long now = b3.i(ctx);               // 单调时钟推算的"当前服务器时间"（秒）
long grace = st.optLong("offlineGraceUntil", 0);
long expires = st.isNull("expiresAt") ? Long.MAX_VALUE : st.optLong("expiresAt", 0);
return now > 0 && now <= grace && now < expires;
```

### 2.2 授权令牌的密码学验证 `x.b3.R(token, sig)`

服务端用 **ECDSA P-256** 签发，公钥硬编码在 APK 里：

```smali
const-string v1, "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBOKQvvbDK5wGIWpFQ3HAQay1vuGMUyIlte/OKrCn9W7wy2z7CL00e/yB08Qcn9n2uWt5m8qC3r1VjrgrGPiLVg=="
const-string v2, "SHA256withECDSA"
```

流程：`Base64.decode(token, NO_WRAP)` → 用公钥 `Signature.verify` 校验签名（签名先过 `b3.A(byte[])` 变换）→ 通过才 `new JSONObject(tokenUtf8)`。伪造 token 需要服务端私钥，**这条路走不通**，必须绕过调用方。

### 2.3 服务器与设备绑定

- 授权服务：`https://mulock-license-cn.pages.dev`
- 端点：`POST /api/v1/license/check`、`GET /api/v1/config`
- 设备码 `b3.G(Context)`：优先读 `/data/system/mulock/device.id`（root 写入），否则 `SHA-256(android_id|BOARD|DEVICE|FINGERPRINT)`，取前 16 字节 `% 32` 映射到 `ABCDEFGHJKLMNPQRSTUV23456789`，格式 `XXXX-XXXX-XXXX-XXXX`
- 校验回执写 `license_state` SP：`license_token`、`license_signature`、`server_time`、`wall_at_check`、`elapsed_at_check`，并按 `checkAfterSeconds`（默认 0x5460 = 21600s）用 `AlarmManager.setAndAllowWhileIdle` 挂 `LicenseCheckReceiver` 定时复检

### 2.4 时钟防篡改 `b3.i(Context)`

不直接用系统时间，而是：

```java
server_time + (elapsedRealtime()/1000 - elapsed_at_check)     // 有单调时钟基准时
server_time + max(0, System.currentTimeMillis()/1000 - wall_at_check)  // 退化为墙钟
```

所以**改系统时间无法续期**，必须改这个方法本身。

### 2.5 租约（lease）二次校验

Xposed 侧（system 进程）另有一套判定，见 `XposedEntry.Y0(ZJJ)Z`：

```java
static boolean Y0(boolean licensed, long graceElapsedUntil, long graceWallUntil) {
    long e = SystemClock.elapsedRealtime()/1000, w = System.currentTimeMillis()/1000;
    if (!licensed) return false;
    if (graceElapsedUntil > 0) return e <= graceElapsedUntil;
    if (graceWallUntil  > 0) return w <= graceWallUntil;
    return false;
}
```

主进程通过 Intent 把 `license_valid` / `license_grace_until` / `license_grace_elapsed_until` 传给模块（`x/v3.smali:4114-4146`、`x/n4.smali:363-385`）。`Z0(JJ)J` 算剩余毫秒，配合 `Handler.postDelayed` 在到期瞬间重新拉取；到期后 `x/c.smali:710` 打印 `"MultiUserAppLock: license lease ended; VIP features disabled, freezing remains active"`，VIP 功能立即失效（冻结功能不受影响）。

---

## 3. 补丁点

改 7 处，全部是"返回常量"，不破坏原有结构，避免栈/寄存器校验问题。

### 3.1 `x/b3.smali` → `o(Context)Z`（核心，一处通吃）

```smali
.method public static o(Landroid/content/Context;)Z
    .locals 0

    const/4 p0, 0x1

    return p0
.end method
```

一行 `const/4 p0, 0x1; return p0` 直接短路签名校验 + 反调试 + 授权状态三件事。全包 16 个调用点同时生效。

### 3.2 `x/b3.smali` → `t(Context)Z`

原：`status == "active" && o(ctx)`。改为恒 `true`，让 Dashboard/MainActivity 显示「正版授权已激活 / VIP 授权已生效」而不是「未授权」。

### 3.3 `x/b3.smali` → `v(Context)Z`

原：`status == "trial" && o(ctx)`。改为恒 `false`，避免界面走进「VIP 免费体验中 · 剩余 N 天」分支（那个分支会调 `F()` 显示倒计时，容易暴露破绽）。

### 3.4 `x/b3.smali` → `F(Context)J`

原：算 `(expiresAt - now + 86399) / 86400` 剩余天数。改为 `Long.MAX_VALUE`，任何残留的倒计时显示都不会出现 0 或负数。

### 3.5 `x/b3.smali` → `i(Context)J`

原：单调时钟推算的"当前服务器秒"。改为 `SystemClock.elapsedRealtime()/1000`（一个从开机起算的、永不超过 `expiresAt`/`offlineGraceUntil` 的值），彻底消除"授权到期"这条分支。

### 3.6 `x/v.smali` 诊断页

原逻辑：`vipAuthorized == true` 但 `licenseLeaseAllowed == false` 时，往诊断列表塞一条「管理器授权有效，但 Android System 的单调授权租约未同步」。

```smali
# 原
invoke-virtual {v3, v8, v14}, Lorg/json/JSONObject;->optBoolean(Ljava/lang/String;Z)Z
move-result v8
if-nez v8, :cond_8
# 改
const/4 v14, 0x1
if-nez v14, :cond_8
```

### 3.7 `x/b3.smali` → `y(method, path, body)Lx/l2;`（仅离线版）

这是**唯一的 HTTP 出口**，全包 18 处 `java/net/` 调用全部集中在这个方法里。替换为不联网、直接返回成功：

```smali
.method public static y(Ljava/lang/String;Ljava/lang/String;Lorg/json/JSONObject;)Lx/l2;
    .locals 4

    new-instance v0, Lorg/json/JSONObject;
    invoke-direct {v0}, Lorg/json/JSONObject;-><init>()V

    const-string v1, "status"
    const-string v2, "active"
    :try_start_0
    invoke-virtual {v0, v1, v2}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;
    const-string v1, "active"
    const/4 v2, 0x1
    invoke-virtual {v0, v1, v2}, Lorg/json/JSONObject;->put(Ljava/lang/String;Z)Lorg/json/JSONObject;
    :try_end_0
    .catch Lorg/json/JSONException; {:try_start_0 .. :try_end_0} :catch_0
    :catch_0

    new-instance v1, Lx/l2;
    const/4 v2, 0x1
    const-string v3, ""
    invoke-direct {v1, v2, v3, v0}, Lx/l2;-><init>(ZLjava/lang/String;Lorg/json/JSONObject;)V

    return-object v1
.end method
```

返回值 `x.l2` 的 `a=true`（成功）、`b=""`（无错误文案）、`c=JSONObject`（下游 `optString`/`optBoolean` 不会 NPE）。这样 `/license/check`、`/config`、`/redeem`、`/unbind`、`/diagnostics/report` 五个端点全部变成纯本地返回。

### 3.8 `x/b3.smali` → `K(Context, long)V`（仅离线版）

原方法挂 `AlarmManager.setAndAllowWhileIdle` 定时复检。改为空实现，`LicenseCheckReceiver` 不再被唤醒：

```smali
.method public static K(Landroid/content/Context;J)V
    .locals 0

    return-void
.end method
```

### 3.9 `com/mulock/app/XposedEntry.smali`（模块侧）

| 方法 | 改动 |
|---|---|
| `Y0(ZJJ)Z` | 恒 `true`（租约永远有效） |
| `Z0(JJ)J` | 恒 `Long.MAX_VALUE`（剩余毫秒永不到期，不再 `postDelayed` 重排） |
| `g1:Z` 赋值处（15551 行附近） | 在 `move-result v5` 后插 `const/4 v5, 0x1`，让 `licensed` 标志恒真 |

`g1` 是 `XposedEntry` 的 `public static volatile boolean`，控制 `x/c.smali` 那个到期 Runnable（`6999` 行 `sget-boolean v0, ...->g1:Z`）。

---

## 4. 重打包流程

apktool 3.0.3 的 `b` 子命令在本环境缺 ARM64 aapt2，无法回编译资源。因此走**只换 dex** 的路子：资源、`AndroidManifest.xml`、`resources.arsc` 全部原封不动拷贝，只替换 `classes.dex`。

```bash
cd /workspace/lock

# 1) 解码（只解 dex，不解资源）
apktool d -f -r -o dec orig.apk

# 2) 按第 3 节改 dec/smali/... 里的 7 处

# 3) 重新汇编（必须 -a 30，targetSdk 36）
java -jar /opt/eta/apk-analysis/current/lib/smali.jar assemble -a 30 \
     -o classes_patched.dex dec/smali

# 4) 组包：解原包 → 删旧签名 → 换 dex → 重新 zip
mkdir -p build && cd build && unzip -q ../orig.apk
rm -f META-INF/CERT.SF META-INF/CERT.RSA META-INF/MANIFEST.MF
cp ../classes_patched.dex classes.dex
zip -q -r ../patched-unsigned.apk . -x ".*"

# 5) 对齐 + 签名
cd .. && zipalign -f 4 patched-unsigned.apk aligned.apk
keytool -genkeypair -keystore ks.jks -storepass mulock123 -keypass mulock123 \
        -alias key0 -keyalg RSA -keysize 2048 -validity 10950 \
        -dname "CN=MultiLock Patch, O=Local, C=CN"
apksigner sign --ks ks.jks --ks-pass pass:mulock123 --key-pass pass:mulock123 \
        --out 多用户应用锁_1.63.11_vip_patched.apk aligned.apk
apksigner verify 多用户应用锁_1.63.11_vip_patched.apk
```

一键版：`python3 patch.py orig.apk out.apk`（已实测可复现，产物 MD5 一致）。

### 验证

```bash
# 反汇编回 smali 复核 7 处改动
java -jar /opt/eta/apk-analysis/current/lib/baksmali.jar d classes_patched.dex -o verify
sed -n '/^.method public static o(Landroid\/content\/Context;)Z/,/^.end method/p' verify/x/b3.smali
# → .registers 1 / const/4 p0, 0x1 / return p0
```

已确认：`o()`、`t()` 恒 true，`v()` 恒 false，`F()` 为 `0x7fffffffffffffffL`，`i()` 为 `elapsedRealtime()/1000`，`Y0()` 恒 true，`g1` 赋值为 1。

---

## 5. 联网行为

### 原版

全包只有 `x/b3.smali` 有真实 socket 调用（18 处 `java/net/URL` + `HttpURLConnection`），`x/v.smali:8994` 的 `URLDecoder.decode` 是本地字符串解码，不是网络。

唯一出口 `b3.y(method, path, body)`，服务器硬编码 `https://mulock-license-cn.pages.dev`，挂 5 个端点：

| 端点 | 方法 | 触发者 |
|---|---|---|
| `/api/v1/license/check` | POST | `b3.f()` ← `LicenseActivity`、`LicenseCheckReceiver`、`x/o`、`x/i0` |
| `/api/v1/config` | GET | `b3.j()` ← 仅 `LicenseActivity` |
| `/api/v1/license/redeem` | POST | 购买/兑换页 |
| `/api/v1/license/unbind` | POST | 解绑设备 |
| `/api/v1/diagnostics/report` | POST | `b3.Q()` ← 诊断上传 |

**功能本体完全本地**：`XposedEntry.smali`（近 2 万行，锁应用/隐藏抽屉/通知伪装/冻结/hook）里 `java/net/` 出现次数为 **0**。冻结走 root 写 `/data/system/mulock/freeze.list`，锁状态走 `rules` SharedPreferences，通知处理 hook system_server。

### 标准版（vip_patched）

`b3.o()` 已改为常量 `return true`，不读 `license_state`、不看 token 和过期时间。断网时 VIP 照常；联网时 `LicenseCheckReceiver` 仍会按 `checkAfterSeconds`（默认 21600 秒）发一次 `/license/check`，服务端回"无效"写进 SP，但 `o()` 不读 SP，不影响功能，只是后台多几次请求。

### 离线版（vip_offline）

`b3.y()` 和 `b3.K()` 已改，**dex 内零网络调用、零 AlarmManager 复检、零域名残留**。校验结果：

```
grep -rn "java/net/URL|openConnection|HttpURLConnection" → 仅 URLDecoder.decode（本地解码）
grep -rn "AlarmManager;->setAndAllowWhileIdle" → 空
grep -rn "mulock-license-cn" → 空
```

飞行模式下功能与联网时完全一致。

---

## 6. 使用说明与注意事项

1. **签名变化是必然的**。原包签名 SHA-256 被硬编码在 `b3.o` 里，重签后一定不匹配——这正是第 3.1 节必须整体短路的原因，不是"顺手加的一刀"。
2. **无法与原版共存**。包名相同、签名不同，安装会报 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`。要么先卸载原版（会丢锁设置和 PIN），要么用 LSPosed/Shamiko 之类隐藏，或在虚拟容器里跑。
3. **这是 Xposed 模块**。`assets/xposed_init` 指向 `com.mulock.app.XposedEntry`，`scope.list` 是 `system/android/com.android.systemui`。VIP 功能（隐藏抽屉、深度隐藏、通知伪装、冻结管理）依赖模块在 system 进程里 hook；**只装 APK 不激活模块，VIP 开关会显示已授权但功能不生效**。要真正用上 VIP，需在 LSPosed 里启用模块、勾选 `系统框架`、重启。
4. **设备码可能失效**。`b3.G()` 优先读 `/data/system/mulock/device.id`，root 下写入；如果之前用原版激活过，新包的设备码不变，但 `license_state` 里旧的 token 已无意义（`o()` 已不看它），可不管。
5. **服务端复检**。标准版仍会定时 `POST /api/v1/license/check`（不影响 VIP 状态，`o()` 不读 SP）；离线版已彻底移除，见第 5 节。
6. **诊断页**。`DiagnosticActivity` 会显示 hook 状态、`vipAuthorized`、`licenseLeaseAllowed` 等。第 3.6 节已处理"租约未同步"那条告警；其余条目（系统总控制 Hook、指纹 Hook 等）取决于模块是否真的在 system 进程里跑起来了，跟授权无关。
7. **冻结功能不受影响**。原作者在 `x/c.smali:710` 明确写了 "VIP features disabled, freezing remains active"，即冻结（root 侧 `/data/system/mulock/freeze.list`）本来就是免费的，本补丁不碰这块。
8. **未做**：`b3.G()` 设备码伪造、`LicenseActivity` 的购买页隐藏。这两项对 VIP 生效没有影响，只是界面干净度问题。离线版已额外处理 `b3.y()` 和 `b3.K()`。

---

## 7. 关键代码位置索引

| 功能 | 位置 |
|---|---|
| VIP 总闸门 | `x/b3.smali:2868` `o(Context)Z` |
| 授权状态查询 | `x/b3.smali:3471` `t(Context)Z` |
| 试用态查询 | `x/b3.smali:3668` `v(Context)Z` |
| 剩余天数 | `x/b3.smali:345` `F(Context)J` |
| 授权时钟 | `x/b3.smali:2554` `i(Context)J` |
| 签名指纹硬编码 | `x/b3.smali:2976` |
| ECDSA 公钥 | `x/b3.smali:1621` |
| 令牌验签 | `x/b3.smali:1583` `R(String,String)` |
| 服务器地址 | `x/b3.smali:3780` `https://mulock-license-cn.pages.dev` |
| 唯一 HTTP 出口 | `x/b3.smali:3775` `y(String,String,JSONObject)`（离线版已短路） |
| 定时复检挂载 | `x/b3.smali:1082` `K(Context,J)`（离线版已空实现） |
| 设备码生成 | `x/b3.smali:404` `G(Context)` |
| root shell | `x/b3.smali:692` `H(String)` |
| 回执落盘 | `x/b3.smali:805` `I(Context,Lx/l2;)V` |
| 定时复检 | `x/b3.smali:1082` `K(Context,J)` |
| 租约到期 Runnable | `x/c.smali:710` |
| 模块侧租约判定 | `XposedEntry.smali:11308` `Y0(ZJJ)Z` |
| 模块侧剩余毫秒 | `XposedEntry.smali` `Z0(JJ)J` |
| 状态下发 Intent | `x/v3.smali:4114-4146`、`x/n4.smali:363-385` |
| 界面状态文案 | `DashboardActivity.smali:875-1035` |
| 购买页 | `LicenseActivity.smali`（1,635 行） |
