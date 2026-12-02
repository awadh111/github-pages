/*
 * المزوّدون: Ollama (محلي) · OpenAI · Anthropic · Gemini · أي مزوّد متوافق مع OpenAI.
 * كل مزوّد يحوّل الرسائل المحايدة إلى صيغته، ويبثّ النص والتفكير واستدعاءات الأدوات
 * عبر دالة emit موحّدة، ثم يعيد النتيجة النهائية للحلقة (chat.js).
 *
 * الرسالة المحايدة:
 *   { role: 'user'|'assistant'|'tool', content, images?: [dataUrl], toolCalls?: [{id,name,args}], toolResults?: [{id,name,content}] }
 */
import { readLines, sseData } from './stream.js';

export const PROVIDERS = ['openai', 'anthropic', 'gemini', 'custom'];

const UA_HEADERS = { 'Content-Type': 'application/json' };

function httpError(status, who, text) {
  let msg = '';
  try { msg = JSON.parse(text)?.error?.message || JSON.parse(text)?.error || ''; } catch { msg = text.slice(0, 300); }
  if (typeof msg === 'object') msg = JSON.stringify(msg).slice(0, 300);
  const map = {
    400: 'الطلب غير صالح', 401: 'مفتاح API غير صحيح أو منتهي', 403: 'لا تملك صلاحية لهذا النموذج',
    404: 'النموذج أو العنوان غير موجود', 429: 'تجاوزت حد الاستخدام — حاول بعد قليل', 500: 'خطأ داخلي في المزوّد', 503: 'الخدمة غير متاحة حالياً'
  };
  const e = new Error(`${who}: ${map[status] || 'خطأ ' + status}${msg ? ' — ' + String(msg).slice(0, 240) : ''}`);
  e.status = status;
  return e;
}

async function assertOk(r, who) {
  if (r.ok) return;
  throw httpError(r.status, who, await r.text().catch(() => ''));
}

function estimateCtx(messages, toolsOn) {
  const chars = messages.reduce((a, m) => a + (m.content?.length || 0) + (m.toolResults || []).reduce((b, t) => b + String(t.content).length, 0), 0);
  const need = Math.ceil(chars / 3) + (toolsOn ? 2000 : 800);
  return Math.min(32768, Math.max(4096, Math.ceil(need / 1024) * 1024));
}

/* ───────── Ollama ───────── */

async function streamOllama(ctx) {
  const { settings, model, messages, system, tools, temperature, emit, signal } = ctx;
  const msgs = [];
  if (system) msgs.push({ role: 'system', content: system });
  for (const m of messages) {
    if (m.role === 'user') {
      const o = { role: 'user', content: m.content || '' };
      if (m.images?.length) o.images = m.images.map(u => u.replace(/^data:[^;]+;base64,/, ''));
      msgs.push(o);
    } else if (m.role === 'assistant') {
      const o = { role: 'assistant', content: m.content || '' };
      if (m.toolCalls?.length) o.tool_calls = m.toolCalls.map(c => ({ function: { name: c.name, arguments: c.args || {} } }));
      msgs.push(o);
    } else if (m.role === 'tool') {
      for (const r of m.toolResults || []) msgs.push({ role: 'tool', content: r.content, tool_name: r.name });
    }
  }
  const body = {
    model, stream: true, messages: msgs, keep_alive: '30m',
    options: { temperature, num_ctx: estimateCtx(messages, Boolean(tools?.length)) }
  };
  if (tools?.length) body.tools = tools.map(t => ({ type: 'function', function: t }));
  const res = await fetch(settings.ollamaUrl + '/api/chat', { method: 'POST', headers: UA_HEADERS, body: JSON.stringify(body), signal });
  await assertOk(res, 'Ollama');
  const toolCalls = [];
  let text = '';
  for await (const line of readLines(res.body)) {
    if (!line.trim()) continue;
    let j;
    try { j = JSON.parse(line); } catch { continue; }
    if (j.error) throw new Error('Ollama: ' + j.error);
    if (j.message?.thinking) emit({ t: 'think', c: j.message.thinking });
    if (j.message?.content) { text += j.message.content; emit({ t: 'delta', c: j.message.content }); }
    for (const c of j.message?.tool_calls || []) {
      toolCalls.push({ id: 'ol' + toolCalls.length + Math.random().toString(36).slice(2, 6), name: c.function?.name, args: c.function?.arguments || {} });
    }
    if (j.done && j.eval_count) emit({ t: 'stats', s: { tokens: j.eval_count, ms: Math.round((j.eval_duration || 0) / 1e6) } });
  }
  return { text, toolCalls };
}

/* ───────── OpenAI وكل مزوّد متوافق معه ───────── */

async function streamOpenAICompat(ctx) {
  const { settings, prov, model, messages, system, tools, temperature, emit, signal } = ctx;
  const p = settings.providers[prov];
  if (!p.baseUrl) throw new Error('لم يتم ضبط عنوان المزوّد في الإعدادات');
  const headers = { ...UA_HEADERS };
  if (p.apiKey) headers.Authorization = 'Bearer ' + p.apiKey;
  const who = prov === 'openai' ? 'OpenAI' : (p.label || 'المزوّد');
  const msgs = [];
  if (system) msgs.push({ role: 'system', content: system });
  for (const m of messages) {
    if (m.role === 'user') {
      msgs.push(m.images?.length
        ? { role: 'user', content: [{ type: 'text', text: m.content || '' }, ...m.images.map(url => ({ type: 'image_url', image_url: { url } }))] }
        : { role: 'user', content: m.content || '' });
    } else if (m.role === 'assistant') {
      const o = { role: 'assistant', content: m.content || null };
      if (m.toolCalls?.length) o.tool_calls = m.toolCalls.map(c => ({ id: c.id, type: 'function', function: { name: c.name, arguments: JSON.stringify(c.args || {}) } }));
      msgs.push(o);
    } else if (m.role === 'tool') {
      for (const r of m.toolResults || []) msgs.push({ role: 'tool', tool_call_id: r.id, content: r.content });
    }
  }
  const body = { model, stream: true, messages: msgs };
  // بعض نماذج OpenAI الجديدة ترفض حقل temperature
  if (!(prov === 'openai' && /^(o\d|gpt-5)/.test(model))) body.temperature = temperature;
  if (tools?.length) body.tools = tools.map(t => ({ type: 'function', function: t }));
  const res = await fetch(p.baseUrl.replace(/\/+$/, '') + '/chat/completions', { method: 'POST', headers, body: JSON.stringify(body), signal });
  await assertOk(res, who);
  let text = '';
  const calls = new Map();
  for await (const d of sseData(res.body)) {
    if (d === '[DONE]') break;
    let j;
    try { j = JSON.parse(d); } catch { continue; }
    const delta = j.choices?.[0]?.delta || {};
    if (delta.reasoning_content) emit({ t: 'think', c: delta.reasoning_content });
    if (delta.content) { text += delta.content; emit({ t: 'delta', c: delta.content }); }
    for (const tc of delta.tool_calls || []) {
      const k = tc.index ?? 0;
      const cur = calls.get(k) || { id: '', name: '', args: '' };
      if (tc.id) cur.id = tc.id;
      if (tc.function?.name) cur.name += tc.function.name;
      if (tc.function?.arguments) cur.args += tc.function.arguments;
      calls.set(k, cur);
    }
    if (j.usage?.completion_tokens) emit({ t: 'stats', s: { tokens: j.usage.completion_tokens } });
  }
  const toolCalls = [...calls.values()].filter(c => c.name).map((c, i) => ({ id: c.id || 'call' + i, name: c.name, args: parseArgs(c.args) }));
  return { text, toolCalls };
}

function parseArgs(s) {
  if (!s) return {};
  try { const v = JSON.parse(s); return v && typeof v === 'object' ? v : {}; } catch { return {}; }
}

/* ───────── Anthropic ───────── */

async function streamAnthropic(ctx) {
  const { settings, model, messages, system, tools, temperature, emit, signal } = ctx;
  const p = settings.providers.anthropic;
  if (!p.apiKey) throw new Error('أضف مفتاح Anthropic في الإعدادات أولاً');
  const msgs = [];
  for (const m of messages) {
    if (m.role === 'user') {
      const parts = [];
      for (const u of m.images || []) {
        const mm = /^data:([^;]+);base64,(.*)$/s.exec(u);
        if (mm) parts.push({ type: 'image', source: { type: 'base64', media_type: mm[1], data: mm[2] } });
      }
      parts.push({ type: 'text', text: m.content || '' });
      msgs.push({ role: 'user', content: parts });
    } else if (m.role === 'assistant') {
      const parts = [];
      if (m.content) parts.push({ type: 'text', text: m.content });
      for (const c of m.toolCalls || []) parts.push({ type: 'tool_use', id: c.id, name: c.name, input: c.args || {} });
      msgs.push({ role: 'assistant', content: parts.length ? parts : [{ type: 'text', text: '…' }] });
    } else if (m.role === 'tool') {
      msgs.push({ role: 'user', content: (m.toolResults || []).map(r => ({ type: 'tool_result', tool_use_id: r.id, content: String(r.content) })) });
    }
  }
  const body = { model, max_tokens: 8192, stream: true, messages: msgs, temperature: Math.min(1, temperature) };
  if (system) body.system = system;
  if (tools?.length) body.tools = tools.map(t => ({ name: t.name, description: t.description, input_schema: t.parameters }));
  const res = await fetch(p.baseUrl.replace(/\/+$/, '') + '/v1/messages', {
    method: 'POST', body: JSON.stringify(body), signal,
    headers: { ...UA_HEADERS, 'x-api-key': p.apiKey, 'anthropic-version': '2023-06-01' }
  });
  await assertOk(res, 'Anthropic');
  let text = '';
  const blocks = new Map();
  for await (const d of sseData(res.body)) {
    let j;
    try { j = JSON.parse(d); } catch { continue; }
    if (j.type === 'content_block_start') {
      const b = j.content_block || {};
      blocks.set(j.index, b.type === 'tool_use' ? { id: b.id, name: b.name, json: '' } : { type: b.type });
    } else if (j.type === 'content_block_delta') {
      const dl = j.delta || {};
      if (dl.type === 'text_delta') { text += dl.text; emit({ t: 'delta', c: dl.text }); }
      else if (dl.type === 'thinking_delta') emit({ t: 'think', c: dl.thinking });
      else if (dl.type === 'input_json_delta') { const b = blocks.get(j.index); if (b) b.json += dl.partial_json || ''; }
    } else if (j.type === 'message_delta' && j.usage?.output_tokens) {
      emit({ t: 'stats', s: { tokens: j.usage.output_tokens } });
    } else if (j.type === 'error') {
      throw new Error('Anthropic: ' + (j.error?.message || 'خطأ'));
    }
  }
  const toolCalls = [...blocks.values()].filter(b => b.name).map(b => ({ id: b.id, name: b.name, args: parseArgs(b.json) }));
  return { text, toolCalls };
}

/* ───────── Gemini ───────── */

/** Gemini يتوقع أنواع الحقول بالحروف الكبيرة (OBJECT, STRING...) */
function geminiSchema(s) {
  if (!s || typeof s !== 'object') return s;
  if (Array.isArray(s)) return s.map(geminiSchema);
  const out = {};
  for (const [k, v] of Object.entries(s)) {
    if (k === 'type' && typeof v === 'string') out.type = v.toUpperCase();
    else out[k] = geminiSchema(v);
  }
  return out;
}

async function streamGemini(ctx) {
  const { settings, model, messages, system, tools, temperature, emit, signal } = ctx;
  const p = settings.providers.gemini;
  if (!p.apiKey) throw new Error('أضف مفتاح Gemini في الإعدادات أولاً');
  const contents = [];
  for (const m of messages) {
    if (m.role === 'user') {
      const parts = [];
      for (const u of m.images || []) {
        const mm = /^data:([^;]+);base64,(.*)$/s.exec(u);
        if (mm) parts.push({ inlineData: { mimeType: mm[1], data: mm[2] } });
      }
      parts.push({ text: m.content || '' });
      contents.push({ role: 'user', parts });
    } else if (m.role === 'assistant') {
      const parts = [];
      if (m.content) parts.push({ text: m.content });
      for (const c of m.toolCalls || []) parts.push({ functionCall: { name: c.name, args: c.args || {} } });
      contents.push({ role: 'model', parts: parts.length ? parts : [{ text: '…' }] });
    } else if (m.role === 'tool') {
      contents.push({ role: 'user', parts: (m.toolResults || []).map(r => ({ functionResponse: { name: r.name, response: { result: safeJson(r.content) } } })) });
    }
  }
  const body = { contents, generationConfig: { temperature } };
  if (system) body.systemInstruction = { parts: [{ text: system }] };
  if (tools?.length) body.tools = [{ functionDeclarations: tools.map(t => ({ name: t.name, description: t.description, parameters: geminiSchema(t.parameters) })) }];
  const url = `${p.baseUrl.replace(/\/+$/, '')}/v1beta/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`;
  const res = await fetch(url, { method: 'POST', body: JSON.stringify(body), signal, headers: { ...UA_HEADERS, 'x-goog-api-key': p.apiKey } });
  await assertOk(res, 'Gemini');
  let text = '';
  const toolCalls = [];
  for await (const d of sseData(res.body)) {
    let j;
    try { j = JSON.parse(d); } catch { continue; }
    if (j.error) throw new Error('Gemini: ' + (j.error.message || 'خطأ'));
    for (const part of j.candidates?.[0]?.content?.parts || []) {
      if (part.functionCall) toolCalls.push({ id: 'g' + toolCalls.length + Math.random().toString(36).slice(2, 6), name: part.functionCall.name, args: part.functionCall.args || {} });
      else if (part.text) emit({ t: part.thought ? 'think' : 'delta', c: part.text });
      if (part.text && !part.thought) text += part.text;
    }
    if (j.usageMetadata?.candidatesTokenCount) emit({ t: 'stats', s: { tokens: j.usageMetadata.candidatesTokenCount } });
  }
  return { text, toolCalls };
}

function safeJson(s) {
  try { return JSON.parse(s); } catch { return String(s); }
}

/** يرسل دورة واحدة للنموذج ويعيد النص واستدعاءات الأدوات (إن وُجدت) */
export async function streamTurn(ctx) {
  const { prov } = ctx;
  if (prov === 'ollama') return streamOllama(ctx);
  if (prov === 'anthropic') return streamAnthropic(ctx);
  if (prov === 'gemini') return streamGemini(ctx);
  if (prov === 'openai' || prov === 'custom') return streamOpenAICompat(ctx);
  throw new Error('مزوّد غير معروف: ' + prov);
}
