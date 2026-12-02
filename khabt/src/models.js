/*
 * النماذج: نماذج Ollama المحلية (عرض، تنزيل مع تقدم، حذف) وقوائم نماذج المزوّدين السحابيين.
 */
import { getSettings } from './config.js';
import { readLines } from './providers/stream.js';

const DEFAULT_CLOUD = {
  openai: ['gpt-4o-mini', 'gpt-4o'],
  anthropic: ['claude-sonnet-4-5', 'claude-haiku-4-5'],
  gemini: ['gemini-2.5-flash', 'gemini-2.5-pro'],
  custom: []
};

const LABEL = { openai: 'OpenAI', anthropic: 'Anthropic', gemini: 'Gemini', custom: 'مزوّد مخصّص' };

function ollamaUrl() { return getSettings().ollamaUrl.replace(/\/+$/, ''); }

export async function ollamaStatus() {
  try {
    const r = await fetch(ollamaUrl() + '/api/version', { signal: AbortSignal.timeout(3000) });
    if (!r.ok) return { reachable: false };
    const j = await r.json();
    return { reachable: true, version: j.version || '' };
  } catch {
    return { reachable: false };
  }
}

export async function listModels() {
  const settings = getSettings();
  let local = { reachable: false, models: [] };
  try {
    const r = await fetch(ollamaUrl() + '/api/tags', { signal: AbortSignal.timeout(4000) });
    if (r.ok) {
      const j = await r.json();
      local = {
        reachable: true,
        models: (j.models || []).map(m => ({
          name: m.name || m.model, size: m.size || 0, modified: m.modified_at || null,
          family: m.details?.family || '', params: m.details?.parameter_size || '', quant: m.details?.quantization_level || ''
        }))
      };
    }
  } catch { /* Ollama غير مشغّل — نعرض الحالة في الواجهة */ }

  const cloud = [];
  for (const prov of ['openai', 'anthropic', 'gemini', 'custom']) {
    const p = settings.providers[prov];
    if (prov !== 'custom' && !p.apiKey) continue;
    if (prov === 'custom' && !p.baseUrl) continue;
    const names = (p.models || '').split(/[,،\n]/).map(s => s.trim()).filter(Boolean);
    for (const name of names.length ? names : DEFAULT_CLOUD[prov]) {
      cloud.push({ id: `${prov}:${name}`, name, prov, label: p.label || LABEL[prov] });
    }
  }
  return { local, cloud };
}

/** تنزيل نموذج من مكتبة Ollama مع بث التقدم كأسطر NDJSON */
export async function pullModel(name, emit, signal) {
  const r = await fetch(ollamaUrl() + '/api/pull', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: name, stream: true }), signal
  });
  if (!r.ok) throw new Error('تعذّر بدء التنزيل (' + r.status + ')');
  for await (const line of readLines(r.body)) {
    if (!line.trim()) continue;
    let j;
    try { j = JSON.parse(line); } catch { continue; }
    if (j.error) throw new Error(j.error);
    emit({ t: 'progress', status: j.status || '', total: j.total || 0, completed: j.completed || 0 });
  }
}

export async function deleteModel(name) {
  const r = await fetch(ollamaUrl() + '/api/delete', {
    method: 'DELETE', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: name }), signal: AbortSignal.timeout(20000)
  });
  if (!r.ok) throw new Error('تعذّر حذف النموذج (' + r.status + ')');
}
