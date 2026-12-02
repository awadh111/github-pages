/*
 * الإعدادات: قراءة آمنة (تخفي المفاتيح) وتحديث مع التحقق من كل حقل.
 */
import { getSettings, saveSettings } from './config.js';
import { validFolder } from './security/paths.js';

const PROVIDER_NAMES = ['openai', 'anthropic', 'gemini', 'custom'];

/** يعيد الإعدادات بدون المفاتيح السرية؛ الرمز وكلمة الربط تظهر فقط على الجهاز نفسه */
export function publicSettings(local) {
  const s = getSettings();
  const providers = {};
  for (const name of PROVIDER_NAMES) {
    const p = s.providers[name];
    providers[name] = { hasKey: Boolean(p.apiKey), baseUrl: p.baseUrl, label: p.label || '', models: p.models || '' };
  }
  return {
    ollamaUrl: s.ollamaUrl,
    temperature: s.temperature,
    defaultModel: s.defaultModel,
    systemPrompt: s.systemPrompt,
    toolsEnabled: s.toolsEnabled,
    links: { ...s.links },
    providers,
    lan: { enabled: s.lan.enabled, code: local ? s.lan.code : '' },
    security: { scanFolders: [...s.security.scanFolders] }
  };
}

function httpUrl(v, label) {
  const s = String(v || '').trim().replace(/\/+$/, '');
  if (!s) return '';
  let u;
  try { u = new URL(s); } catch { throw new Error(`عنوان ${label} غير صالح`); }
  if (!/^https?:$/.test(u.protocol)) throw new Error(`عنوان ${label} يجب أن يبدأ بـ http أو https`);
  return s;
}

/**
 * يطبّق التحديثات. يعيد { restartRequired } لأن تغيير الربط بالجوال يحتاج إعادة تشغيل.
 */
export async function applySettings(b) {
  const s = getSettings();
  const before = s.lan.enabled;

  if (typeof b.ollamaUrl === 'string') s.ollamaUrl = httpUrl(b.ollamaUrl, 'Ollama') || s.ollamaUrl;
  if (b.temperature !== undefined) {
    const t = Number(b.temperature);
    if (Number.isFinite(t)) s.temperature = Math.min(2, Math.max(0, t));
  }
  if (typeof b.defaultModel === 'string') s.defaultModel = b.defaultModel.slice(0, 200);
  if (typeof b.systemPrompt === 'string') s.systemPrompt = b.systemPrompt.slice(0, 20000);
  if (typeof b.toolsEnabled === 'boolean') s.toolsEnabled = b.toolsEnabled;

  if (b.links && typeof b.links === 'object') {
    for (const k of ['web', 'apps', 'browser', 'files', 'clipboard', 'system']) {
      if (typeof b.links[k] === 'boolean') s.links[k] = b.links[k];
    }
    if (Array.isArray(b.links.folders)) {
      const folders = [];
      for (const f of b.links.folders.slice(0, 20)) folders.push(await validFolder(String(f)));
      s.links.folders = [...new Set(folders)];
    }
  }

  if (b.providers && typeof b.providers === 'object') {
    for (const name of PROVIDER_NAMES) {
      const incoming = b.providers[name];
      if (!incoming || typeof incoming !== 'object') continue;
      const p = s.providers[name];
      if (typeof incoming.apiKey === 'string' && incoming.apiKey !== '') p.apiKey = incoming.apiKey.trim().slice(0, 500);
      if (incoming.clearKey === true) p.apiKey = '';
      if (typeof incoming.baseUrl === 'string') p.baseUrl = httpUrl(incoming.baseUrl, name === 'custom' ? 'المزوّد المخصّص' : name);
      if (typeof incoming.label === 'string') p.label = incoming.label.slice(0, 60);
      if (typeof incoming.models === 'string') p.models = incoming.models.slice(0, 1000);
    }
  }

  if (b.security && Array.isArray(b.security.scanFolders)) {
    const folders = [];
    for (const f of b.security.scanFolders.slice(0, 20)) folders.push(await validFolder(String(f)));
    s.security.scanFolders = [...new Set(folders)];
  }

  if (b.lan && typeof b.lan.enabled === 'boolean') s.lan.enabled = b.lan.enabled;

  await saveSettings();
  return { restartRequired: before !== s.lan.enabled };
}
