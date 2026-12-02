/*
 * سجل التدقيق: كل فحص وعزل وحذف وتنظيف يُسجَّل بسطر JSON مع الوقت.
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import { AUDIT_FILE } from '../config.js';

const MAX_BYTES = 2 * 1024 * 1024;
const KEEP_LINES = 1000;

export async function audit(action, details = {}) {
  const line = JSON.stringify({ at: new Date().toISOString(), action, ...details }) + '\n';
  try {
    await fsp.mkdir(path.dirname(AUDIT_FILE), { recursive: true, mode: 0o700 });
    await fsp.appendFile(AUDIT_FILE, line, { mode: 0o600 });
    const st = await fsp.stat(AUDIT_FILE);
    if (st.size > MAX_BYTES) {
      const lines = (await fsp.readFile(AUDIT_FILE, 'utf8')).trim().split('\n');
      await fsp.writeFile(AUDIT_FILE, lines.slice(-KEEP_LINES).join('\n') + '\n', { mode: 0o600 });
    }
  } catch { /* السجل لا يجب أن يُفشل العملية نفسها */ }
}

export async function readAudit(limit = 100) {
  try {
    const lines = (await fsp.readFile(AUDIT_FILE, 'utf8')).trim().split('\n').filter(Boolean);
    return lines.slice(-limit).reverse().map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  } catch { return []; }
}
