/*
 * خبت — الإعدادات ومسارات البيانات
 * يقرأ البيانات بنفس صيغة الإصدار 2.5 حتى تعمل المحادثات والإعدادات القديمة دون ترحيل.
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

export const VERSION = '3.0.0';
export const APP_ID = 'khabt';
export const PORT = Number(process.env.KHABT_PORT) || 3939;
export const MAX_BODY = 40 * 1024 * 1024;

export const DATA_DIR = process.env.KHABT_DATA || defaultDataDir();
export const CONV_DIR = path.join(DATA_DIR, 'conversations');
export const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');
export const SECURITY_DIR = path.join(DATA_DIR, 'security');
export const QUARANTINE_DIR = path.join(SECURITY_DIR, 'quarantine');
export const AUDIT_FILE = path.join(SECURITY_DIR, 'audit.log');
export const HASHES_FILE = path.join(SECURITY_DIR, 'bad-hashes.txt');

export function defaultDataDir() {
  if (process.platform === 'win32') return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'Khabt');
  if (process.platform === 'darwin') return path.join(os.homedir(), 'Library', 'Application Support', 'Khabt');
  return path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), '.local', 'share'), 'khabt', 'data');
}

export const DEFAULT_SYSTEM = 'أنت «خبت»، مساعد ذكي ومفيد يعمل على جهاز المستخدم. أجب باللغة التي يكتب بها المستخدم، بوضوح ودقة، واستخدم تنسيق Markdown عند الحاجة. لديك أدوات يمكنك استدعاؤها (البحث، الحاسبة، التاريخ، فتح التطبيقات...) فاستخدمها عندما تفيد الإجابة، ولا تخترع نتائجها.';

export const DEFAULT_SETTINGS = {
  ollamaUrl: 'http://127.0.0.1:11434',
  temperature: 0.7,
  defaultModel: '',
  systemPrompt: DEFAULT_SYSTEM,
  toolsEnabled: true,
  // مجموعات الأدوات التي يُسمح للنموذج باستخدامها
  links: { web: true, apps: true, browser: true, files: false, folders: [], clipboard: true, system: true },
  lan: { enabled: false, code: '', secret: '' },
  // models: قائمة أسماء مفصولة بفواصل تظهر في متجر النماذج (تُعدَّل إذا تغيّرت أسماء المزوّد)
  providers: {
    openai: { apiKey: '', baseUrl: 'https://api.openai.com/v1', models: '' },
    anthropic: { apiKey: '', baseUrl: 'https://api.anthropic.com', models: '' },
    gemini: { apiKey: '', baseUrl: 'https://generativelanguage.googleapis.com', models: '' },
    custom: { apiKey: '', baseUrl: '', label: 'مزوّد مخصّص', models: '' }
  },
  security: {
    // مجلدات الفحص المخصّصة التي أضافها المستخدم
    scanFolders: []
  }
};

let settings = structuredClone(DEFAULT_SETTINGS);
export const getSettings = () => settings;

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export function mergeDeep(base, extra) {
  if (!extra || typeof extra !== 'object') return base;
  for (const k of Object.keys(extra)) {
    if (UNSAFE_KEYS.has(k)) continue;
    const a = base[k], b = extra[k];
    if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) mergeDeep(a, b);
    else base[k] = b;
  }
  return base;
}

export async function writeFileAtomic(file, data, mode = 0o600) {
  await fsp.mkdir(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(3).toString('hex')}.tmp`;
  await fsp.writeFile(tmp, data, { mode });
  await fsp.rename(tmp, file);
}

export async function loadSettings() {
  try {
    const raw = JSON.parse(await fsp.readFile(SETTINGS_FILE, 'utf8'));
    settings = mergeDeep(structuredClone(DEFAULT_SETTINGS), raw);
    if (/«نواة»/.test(settings.systemPrompt)) settings.systemPrompt = DEFAULT_SYSTEM;
  } catch {
    settings = structuredClone(DEFAULT_SETTINGS);
  }
  if (!settings.lan.code) settings.lan.code = String(crypto.randomInt(100000, 1000000));
  if (!settings.lan.secret) settings.lan.secret = crypto.randomBytes(24).toString('hex');
  await saveSettings().catch(() => {});
  return settings;
}

export async function saveSettings() {
  await writeFileAtomic(SETTINGS_FILE, JSON.stringify(settings, null, 2), 0o600);
}
