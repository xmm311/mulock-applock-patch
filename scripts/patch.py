#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多用户应用锁 (com.mulock.app) 1.63.11 会员解锁补丁生成器
用法:
    python3 patch.py orig.apk out.apk
依赖: apktool(仅解码) / smali.jar / zipalign / apksigner / keytool

原理（详见 report.md）:
    x.b3.o(Context) 是全局 VIP 闸门，原实现同时校验
      (1) APK 签名 SHA-256 == 2ca48830...b27a
      (2) ApplicationInfo.FLAG_DEBUGGABLE 未置位
      (3) Debug.isDebuggerConnected()/waitingForDebugger() 为 false
      (4) /proc/self/status TracerPid == 0
      (5) license_state 里 status ∈ {active, trial} 且未过期
    重打包后签名必然变化，因此必须整体短路。
"""
import os
import re
import shutil
import subprocess
import sys

SMALI_JAR = "/opt/eta/apk-analysis/current/lib/smali.jar"
BAKSMALI_JAR = "/opt/eta/apk-analysis/current/lib/baksmali.jar"
KS = "ks.jks"
KSPASS = "mulock123"
ALIAS = "key0"


def run(cmd, **kw):
    print("+", " ".join(cmd) if isinstance(cmd, list) else cmd)
    subprocess.run(cmd, check=True, **kw)


def replace_method(src: str, signature: str, body: str) -> str:
    s = src.index(signature)
    e = src.index(".end method", s) + len(".end method")
    return src[:s] + body + src[e:]


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    apk_in, apk_out = sys.argv[1], sys.argv[2]
    work = "work"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)

    # 1) 解码（只需要 smali，资源保持原样，避免 aapt2 依赖）
    run(["apktool", "d", "-f", "-r", "-o", os.path.join(work, "dec"), apk_in])

    # 2) 打补丁
    p = os.path.join(work, "dec", "smali", "x", "b3.smali")
    src = open(p, encoding="utf-8").read()

    # 2.1 VIP 总闸门 o(Context) -> 恒 true
    src = replace_method(src, ".method public static o(Landroid/content/Context;)Z", """.method public static o(Landroid/content/Context;)Z
    .locals 0

    const/4 p0, 0x1

    return p0
.end method""")

    # 2.2 授权状态 t(Context) -> 恒 true（界面显示"已授权"）
    src = replace_method(src, ".method public static t(Landroid/content/Context;)Z", """.method public static t(Landroid/content/Context;)Z
    .locals 0

    const/4 p0, 0x1

    return p0
.end method""")

    # 2.3 试用态 v(Context) -> 恒 false（不再显示"免费体验中 / 剩余 N 天"）
    src = replace_method(src, ".method public static v(Landroid/content/Context;)Z", """.method public static v(Landroid/content/Context;)Z
    .locals 0

    const/4 p0, 0x0

    return p0
.end method""")

    # 2.4 剩余天数 F(Context) -> Long.MAX_VALUE
    src = replace_method(src, ".method public static F(Landroid/content/Context;)J", """.method public static F(Landroid/content/Context;)J
    .locals 2

    const-wide v0, 0x7fffffffffffffffL

    return-wide v0
.end method""")

    # 2.5 授权时钟 i(Context) -> 当前单调时钟（永不超过 expiresAt/offlineGraceUntil）
    src = replace_method(src, ".method public static i(Landroid/content/Context;)J", """.method public static i(Landroid/content/Context;)J
    .locals 4

    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v0

    const-wide/16 v2, 0x3e8

    div-long/2addr v0, v2

    return-wide v0
.end method""")

    # 2.55 离线静默：所有授权网络出口 b3.y() 直接返回成功（不发任何 HTTP 请求）
    #      body 固定返回一个带 status/active/expiresAt 的 JSON，保证下游解析不空指针
    src = replace_method(src, ".method public static y(Ljava/lang/String;Ljava/lang/String;Lorg/json/JSONObject;)Lx/l2;", """.method public static y(Ljava/lang/String;Ljava/lang/String;Lorg/json/JSONObject;)Lx/l2;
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
.end method""")

    # 2.555 跳过服务端签名验证：b3.L() 直接返回 y() 的结果
    #        y() 已返回 a=true 且 c 非空，无需再走 ECDSA 校验（否则会因 d/e 为空而判定失败）
    src = replace_method(src, ".method public static L(Ljava/lang/String;Ljava/lang/String;Lorg/json/JSONObject;)Lx/l2;", """.method public static L(Ljava/lang/String;Ljava/lang/String;Lorg/json/JSONObject;)Lx/l2;
    .locals 0

    invoke-static {p0, p1, p2}, Lx/b3;->y(Ljava/lang/String;Ljava/lang/String;Lorg/json/JSONObject;)Lx/l2;

    move-result-object p0

    return-object p0
.end method""")

    # 2.56 拆掉定时复检：b3.K(Context,long) 不再挂 AlarmManager
    src = replace_method(src, ".method public static K(Landroid/content/Context;J)V", """.method public static K(Landroid/content/Context;J)V
    .locals 0

    return-void
.end method""")

    open(p, "w", encoding="utf-8").write(src)

    # 2.6 诊断页：不再报告"租约未同步"
    pv = os.path.join(work, "dec", "smali", "x", "v.smali")
    s = open(pv, encoding="utf-8").read()
    old = '''    const-string v8, "licenseLeaseAllowed"

    invoke-virtual {v3, v8, v14}, Lorg/json/JSONObject;->optBoolean(Ljava/lang/String;Z)Z

    move-result v8

    if-nez v8, :cond_8'''
    new = '''    const-string v8, "licenseLeaseAllowed"

    const/4 v14, 0x1

    if-nez v14, :cond_8'''
    if old in s:
        s = s.replace(old, new)
        open(pv, "w", encoding="utf-8").write(s)

    # 2.7 Xposed 模块侧（system 进程内的锁/冻结逻辑）也恒判定为已授权
    px = os.path.join(work, "dec", "smali", "com", "mulock", "app", "XposedEntry.smali")
    sx = open(px, encoding="utf-8").read()
    sx = replace_method(sx, ".method public static Y0(ZJJ)Z", """.method public static Y0(ZJJ)Z
    .locals 0

    const/4 p0, 0x1

    return p0
.end method""")
    sx = replace_method(sx, ".method public static Z0(JJ)J", """.method public static Z0(JJ)J
    .locals 2

    const-wide v0, 0x7fffffffffffffffL

    return-wide v0
.end method""")
    old_g1 = """    move-result v5

    sput-boolean v5, Lcom/mulock/app/XposedEntry;->g1:Z"""
    new_g1 = """    move-result v5

    const/4 v5, 0x1

    sput-boolean v5, Lcom/mulock/app/XposedEntry;->g1:Z"""
    if old_g1 in sx:
        sx = sx.replace(old_g1, new_g1)
    open(px, "w", encoding="utf-8").write(sx)

    # 3) 汇编回 dex（原始 resources.arsc / AndroidManifest.xml 直接沿用）
    dex = os.path.join(work, "classes.dex")
    run(["java", "-jar", SMALI_JAR, "assemble", "-a", "30", "-o", dex,
         os.path.join(work, "dec", "smali")])

    # 4) 组包（丢掉旧签名，替换 classes.dex）
    pkg = os.path.join(work, "pkg")
    os.makedirs(pkg)
    run(["unzip", "-q", os.path.abspath(apk_in), "-d", pkg])
    for f in ("META-INF/CERT.SF", "META-INF/CERT.RSA", "META-INF/MANIFEST.MF"):
        fp = os.path.join(pkg, f)
        if os.path.exists(fp):
            os.remove(fp)
    shutil.copy(dex, os.path.join(pkg, "classes.dex"))
    unsigned = os.path.join(work, "unsigned.apk")
    if os.path.exists(unsigned):
        os.remove(unsigned)
    run(["zip", "-q", "-r", os.path.abspath(unsigned), "."], cwd=pkg)

    # 5) 对齐 + 签名
    if not os.path.exists(KS):
        run(["keytool", "-genkeypair", "-keystore", KS, "-storepass", KSPASS,
             "-keypass", KSPASS, "-alias", ALIAS, "-keyalg", "RSA", "-keysize", "2048",
             "-validity", "10950", "-dname", "CN=MultiLock Patch, O=Local, C=CN"])
    aligned = os.path.join(work, "aligned.apk")
    run(["zipalign", "-f", "4", unsigned, aligned])
    run(["apksigner", "sign", "--ks", KS, "--ks-pass", "pass:" + KSPASS,
         "--key-pass", "pass:" + KSPASS, "--out", apk_out, aligned])
    run(["apksigner", "verify", apk_out])
    print("done ->", apk_out)


if __name__ == "__main__":
    main()
