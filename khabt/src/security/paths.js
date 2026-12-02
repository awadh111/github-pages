/*
 * مسارات الفحص والتنظيف: قوائم مسموحة ثابتة، وتحقق من أن كل مسار حقيقي يقع داخلها.
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { getSettings } from '../config.js';

const IS_WIN = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';

const env = k => process.env[k] || '';

/** مجلدات بدء التشغيل: أكثر ما تستغله البرامج الخبيثة للبقاء بعد إعادة التشغيل */
export function startupDirs() {
  if (IS_WIN) {
    return [
      path.join(env('APPDATA'), 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
      path.join(env('ProgramData') || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
    ].filter(p => path.isAbsolute(p));
  }
  if (IS_MAC) return [path.join(os.homedir(), 'Library', 'LaunchAgents')];
  return [path.join(os.homedir(), '.config', 'autostart')];
}

export function downloadsDir() {
  return path.join(os.homedir(), 'Downloads');
}

export function tempDirs() {
  const list = [os.tmpdir()];
  if (IS_WIN) list.push(path.join(env('SystemRoot') || 'C:\\Windows', 'Temp'));
  return [...new Set(list.filter(Boolean))];
}

/** المجلدات التي يفحصها كل نوع فحص */
export function scanTargets(kind, customPath) {
  const settings = getSettings();
  if (kind === 'custom') {
    if (!customPath) throw new Error('حدّد المجلد المراد فحصه');
    return [customPath];
  }
  if (kind === 'quick') return [...tempDirs(), downloadsDir(), ...startupDirs()];
  if (kind === 'full') return [os.homedir(), ...tempDirs(), ...startupDirs(), ...(settings.security.scanFolders || [])];
  throw new Error('نوع فحص غير معروف');
}

/** يعيد المسار الحقيقي (بعد حل الروابط الرمزية) إن كان موجوداً */
async function realOrNull(p) {
  try { return await fsp.realpath(p); } catch { return null; }
}

/** يتحقق أن المسار مجلد موجود وأنه مطلق، ويعيده حقيقياً */
export async function validFolder(p) {
  const s = String(p || '').trim();
  if (!s || !path.isAbsolute(s)) throw new Error('أدخل مساراً كاملاً (مطلقاً) لمجلد موجود');
  const real = await realOrNull(s);
  if (!real) throw new Error('المجلد غير موجود: ' + s);
  const st = await fsp.stat(real);
  if (!st.isDirectory()) throw new Error('هذا ليس مجلداً');
  return real;
}

/** مجلدات لا يدخل فيها الفاحص (ضخمة أو نظامية أو مؤقتة للتطوير) */
export const SKIP_DIRS = new Set(['node_modules', '.git', '$recycle.bin', 'system volume information', '.cache', 'windowsapps', 'winsxs']);
