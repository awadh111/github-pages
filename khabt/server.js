#!/usr/bin/env node
/*
 * خبت (Khabt) — نقطة الدخول.
 * تشغيل: node server.js [--open]     يتطلب Node.js 18 أو أحدث، ولا يحتاج تثبيت حزم خارجية.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import { VERSION, PORT, DATA_DIR, CONV_DIR, SECURITY_DIR, loadSettings, getSettings } from './src/config.js';
import { createApp } from './src/app.js';

const [major] = process.versions.node.split('.').map(Number);
if (major < 18) {
  console.error('خبت يحتاج Node.js 18 أو أحدث. الإصدار الحالي: ' + process.version);
  process.exit(1);
}

const args = new Set(process.argv.slice(2));

function openBrowser(url) {
  const [cmd, a] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]]
    : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try { spawn(cmd, a, { detached: true, stdio: 'ignore', windowsHide: true }).unref(); } catch { /* لا متصفح */ }
}

function lanAddresses() {
  const out = [];
  for (const list of Object.values(os.networkInterfaces())) {
    for (const i of list || []) if (i.family === 'IPv4' && !i.internal) out.push(i.address);
  }
  return out;
}

async function main() {
  for (const d of [DATA_DIR, CONV_DIR, SECURITY_DIR]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  await loadSettings();
  const s = getSettings();
  const host = s.lan.enabled ? '0.0.0.0' : '127.0.0.1';
  const server = createApp();
  server.on('error', e => {
    if (e.code === 'EADDRINUSE') {
      console.error(`\n  ! المنفذ ${PORT} مستخدم. إن كان خبت يعمل بالفعل فافتح http://127.0.0.1:${PORT}`);
      if (args.has('--open')) openBrowser(`http://127.0.0.1:${PORT}`);
    } else console.error('  ! ' + e.message);
    process.exit(1);
  });
  server.listen(PORT, host, () => {
    const local = `http://127.0.0.1:${PORT}`;
    console.log(`\n  خبت ${VERSION} يعمل على ${local}`);
    if (s.lan.enabled) {
      console.log(`  الربط من الجوال: ${lanAddresses().map(a => `http://${a}:${PORT}`).join(' أو ') || '(لا توجد شبكة)'}`);
      console.log(`  رمز الربط: ${s.lan.code}`);
    }
    if (args.has('--open')) openBrowser(local);
  });
  const stop = () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 1500).unref(); };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

main().catch(e => { console.error('تعذّر تشغيل خبت:', e); process.exit(1); });
