#!/usr/bin/env bash
# يبني Khabt.exe و Khabt-Setup-<ver>.exe (يتطلب: zig عبر pip ziglang، و makensis، و node.exe الرسمي لويندوز)
set -euo pipefail
cd "$(dirname "$0")"
ROOT=../..
VER=$(node -p "require('$ROOT/package.json').version")
NODE_EXE=${NODE_EXE:-/tmp/nodewin/package/bin/node.exe}

echo "▸ بناء Khabt.exe"
python3 -m ziglang cc -target x86_64-windows-gnu -O2 -s -municode -Wl,--subsystem,windows \
  -o Khabt.exe launcher.c launcher.rc -lshell32 -luser32

echo "▸ تجهيز الملفات"
rm -rf stage && mkdir -p stage/runtime stage/app/node_modules
cp Khabt.exe stage/
cp "$NODE_EXE" stage/runtime/node.exe
cp -r $ROOT/server.js $ROOT/package.json $ROOT/README.md $ROOT/src $ROOT/public stage/app/
for m in $ROOT/node_modules/*; do [ -d "$m" ] || continue;
  case "$(basename "$m")" in sherpa-onnx-linux-*|sherpa-onnx-darwin-*) continue;; esac
  cp -r "$m" stage/app/node_modules/
done

echo "▸ بناء المثبّت"
mkdir -p $ROOT/dist
makensis -V2 -DVERSION="$VER" khabt.nsi
ls -la $ROOT/dist/Khabt-Setup-$VER.exe
