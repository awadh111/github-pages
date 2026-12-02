#!/usr/bin/env bash
# خبت — تشغيل مباشر بدون تثبيت
cd "$(dirname "$0")" && exec node server.js --open "$@"
