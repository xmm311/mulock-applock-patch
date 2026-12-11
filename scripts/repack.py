#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
按原包的 entry 列表与压缩方式精确重打包。
- 不写目录条目（原包就没有）
- resources.arsc / *.png / assets/xposed_init 保持 Stored
- 其余 Deflate
- 保留原包的 ZipInfo 顺序
"""
import os
import sys
import zipfile

src_apk, new_dex, out_apk = sys.argv[1], sys.argv[2], sys.argv[3]

# 这些后缀/路径必须 Stored（与原包一致）
STORED = {"resources.arsc"}
STORED_SUFFIX = (".png",)
SKIP_PREFIX = ("META-INF/CERT.", "META-INF/MANIFEST.MF")

zin = zipfile.ZipFile(src_apk, "r")

# 原包各 entry 的 compress_type，用于兜底沿用
orig_types = {i.filename: i.compress_type for i in zin.infolist()}

dex_data = open(new_dex, "rb").read()

with zipfile.ZipFile(out_apk, "w", zipfile.ZIP_DEFLATED) as zout:
    for info in zin.infolist():
        name = info.filename
        if name.endswith("/"):
            continue                      # 跳过目录条目
        if name.startswith(SKIP_PREFIX):
            continue                      # 去掉旧签名

        if name == "classes.dex":
            data = dex_data
        else:
            data = zin.read(name)

        # 决定压缩方式
        if name in STORED or name.endswith(STORED_SUFFIX):
            ctype = zipfile.ZIP_STORED
        else:
            ctype = orig_types.get(name, zipfile.ZIP_DEFLATED)
            if ctype == zipfile.ZIP_STORED and name != "classes.dex":
                # 原包是 Stored 的也照抄，除了 dex（dex 保持 Deflate）
                ctype = zipfile.ZIP_STORED

        zi = zipfile.ZipInfo(name, date_time=(1981, 1, 1, 1, 1, 0))
        zi.compress_type = ctype
        zi.external_attr = info.external_attr
        zi.internal_attr = info.internal_attr
        zi.create_system = info.create_system
        zout.writestr(zi, data, compress_type=ctype)

zin.close()
print("rebuilt:", out_apk, os.path.getsize(out_apk), "bytes")
