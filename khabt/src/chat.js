/*
 * المحادثة: يبثّ الرد للواجهة كأسطر NDJSON، ويشغّل حلقة الأدوات حتى يكتمل الرد.
 * أحداث البث:
 *   delta  نص جديد      think  تفكير النموذج     tool  حالة أداة (run/done/error)
 *   status حالة عامة     note   ملاحظة            sep   فاصل بين جولات الأدوات
 *   stats  إحصاءات       error  خطأ               done  انتهى
 * معرّف النموذج: "prov:name" حيث prov أحد: ollama, openai, anthropic, gemini, custom. وبدون بادئة = ollama.
 */
import { getSettings } from './config.js';
import { readJson } from './http/index.js';
import { streamTurn, PROVIDERS } from './providers/index.js';
import { activeTools, toolDefs, execTool } from './tools/index.js';
import { SERVICES } from './services.js';

const MAX_TOOL_ROUNDS = 6;

export function parseModelId(id, settings) {
  const s = String(id || '');
  const m = /^(ollama|openai|anthropic|gemini|custom):(.+)$/.exec(s);
  if (m) return { prov: m[1], model: m[2] };
  return { prov: 'ollama', model: s || settings.defaultModel || '' };
}

function friendlyError(e, prov) {
  const msg = String(e?.message || e || '');
  if (e?.name === 'AbortError') return '';
  if (/fetch failed|ECONNREFUSED|ENOTFOUND|EAI_AGAIN/.test(msg) || e?.cause?.code === 'ECONNREFUSED') {
    return prov === 'ollama'
      ? 'تعذّر الاتصال بـ Ollama. تأكد من أنه يعمل على جهازك (ollama serve) أو راجع عنوانه في الإعدادات.'
      : 'تعذّر الاتصال بالإنترنت أو بالمزوّد. تحقّق من الشبكة وعنوان المزوّد.';
  }
  return msg.slice(0, 600);
}

function sanitizeMessages(list) {
  if (!Array.isArray(list)) return [];
  return list
    .filter(m => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
    .slice(-60)
    .map(m => {
      const out = { role: m.role, content: m.content.slice(0, 200000) };
      if (m.role === 'user' && Array.isArray(m.images)) {
        const imgs = m.images.filter(u => typeof u === 'string' && /^data:image\/[\w.+-]+;base64,/.test(u)).slice(0, 8);
        if (imgs.length) out.images = imgs;
      }
      return out;
    });
}

export async function handleChat(req, res) {
  const settings = getSettings();
  const b = await readJson(req);
  const { prov, model } = parseModelId(b.model, settings);
  if (!model) throw Object.assign(new Error('اختر نموذجاً أولاً من متجر النماذج'), { status: 400 });
  if (!PROVIDERS.includes(prov) && prov !== 'ollama') throw Object.assign(new Error('مزوّد غير معروف'), { status: 400 });

  const persona = SERVICES.find(s => s.id === b.service);
  const system = [persona?.prompt, settings.systemPrompt].filter(Boolean).join('\n\n');
  const messages = sanitizeMessages(b.messages);
  if (!messages.length) throw Object.assign(new Error('الرسالة فارغة'), { status: 400 });

  res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
  const emit = obj => { if (!res.writableEnded) res.write(JSON.stringify(obj) + '\n'); };

  const ac = new AbortController();
  res.on('close', () => { if (!res.writableEnded) ac.abort(); });
  const t0 = Date.now();

  let tools = b.tools !== false ? activeTools(settings) : [];
  const ctx = { tools, settings, signal: ac.signal, emit };
  const convo = messages.map(m => ({ ...m }));
  const temperature = Number.isFinite(Number(b.temperature)) ? Math.min(2, Math.max(0, Number(b.temperature))) : settings.temperature;

  try {
    emit({ t: 'status', c: 'thinking' });
    for (let round = 0; round < (tools.length ? MAX_TOOL_ROUNDS : 1); round++) {
      let turn;
      try {
        turn = await streamTurn({
          prov, model, messages: convo, system, temperature, settings, emit, signal: ac.signal,
          tools: tools.length ? toolDefs(tools) : []
        });
      } catch (e) {
        // نموذج محلي لا يدعم الأدوات: نعيد المحاولة بدونها مع ملاحظة واضحة
        if (prov === 'ollama' && tools.length && /tool|function/i.test(e.message) && round === 0) {
          emit({ t: 'note', c: 'هذا النموذج لا يدعم الأدوات الذكية — تم الرد بدونها. اختر نموذجاً يدعمها مثل qwen2.5 أو qwen3.' });
          tools = [];
          ctx.tools = tools;
          turn = await streamTurn({ prov, model, messages: convo, system, temperature, settings, emit, signal: ac.signal, tools: [] });
        } else throw e;
      }
      if (!turn.toolCalls.length) {
        convo.push({ role: 'assistant', content: turn.text });
        break;
      }
      convo.push({ role: 'assistant', content: turn.text, toolCalls: turn.toolCalls });
      const results = [];
      for (const c of turn.toolCalls) {
        const content = await execTool(c.name, c.args, ctx, emit);
        results.push({ id: c.id, name: c.name, content });
      }
      convo.push({ role: 'tool', toolResults: results });
      emit({ t: 'sep' });
      if (ac.signal.aborted) break;
    }
    emit({ t: 'done', ms: Date.now() - t0 });
  } catch (e) {
    if (!ac.signal.aborted) emit({ t: 'error', error: friendlyError(e, prov) });
  } finally {
    res.end();
  }
}
