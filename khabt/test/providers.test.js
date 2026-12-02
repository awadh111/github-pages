import { test } from 'node:test';
import assert from 'node:assert/strict';
import { streamTurn } from '../src/providers/index.js';
import { getSettings } from '../src/config.js';

// نحاكي استجابة SSE بسطور data: متتالية
function sseResponse(lines) {
  const enc = new TextEncoder();
  const body = new ReadableStream({
    start(c) { for (const l of lines) c.enqueue(enc.encode(l + '\n')); c.close(); }
  });
  return new Response(body, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
}

test('OpenAI: يجمّع استدعاء الأداة المقسّم على أجزاء ويحلل الوسائط', async () => {
  const s = getSettings();
  s.providers.openai.apiKey = 'sk-test';
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => sseResponse([
    'data: ' + JSON.stringify({ choices: [{ delta: { content: 'أبحث' } }] }),
    'data: ' + JSON.stringify({ choices: [{ delta: { tool_calls: [{ index: 0, id: 'c1', function: { name: 'calculate', arguments: '{"expr' } }] } }] }),
    'data: ' + JSON.stringify({ choices: [{ delta: { tool_calls: [{ index: 0, function: { arguments: 'ession":"2+2"}' } }] } }] }),
    'data: [DONE]'
  ]);
  const events = [];
  try {
    const turn = await streamTurn({ prov: 'openai', model: 'gpt-4o', messages: [{ role: 'user', content: 'احسب' }], system: '', tools: [{ name: 'calculate', description: 'x', parameters: {} }], temperature: 0.5, settings: s, emit: e => events.push(e), signal: undefined });
    assert.equal(turn.text, 'أبحث');
    assert.equal(turn.toolCalls.length, 1);
    assert.equal(turn.toolCalls[0].name, 'calculate');
    assert.deepEqual(turn.toolCalls[0].args, { expression: '2+2' });
    assert.ok(events.some(e => e.t === 'delta'));
  } finally {
    globalThis.fetch = realFetch;
    s.providers.openai.apiKey = '';
  }
});

test('Anthropic: يقرأ نص الرد وأداة tool_use مع input_json_delta', async () => {
  const s = getSettings();
  s.providers.anthropic.apiKey = 'sk-ant-test';
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => sseResponse([
    'data: ' + JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text' } }),
    'data: ' + JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'مرحباً' } }),
    'data: ' + JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'tu1', name: 'get_datetime' } }),
    'data: ' + JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"timezone":"Asia/Riyadh"}' } }),
    'data: ' + JSON.stringify({ type: 'message_stop' })
  ]);
  try {
    const turn = await streamTurn({ prov: 'anthropic', model: 'claude-x', messages: [{ role: 'user', content: 'الوقت؟' }], system: 'sys', tools: [{ name: 'get_datetime', description: 'd', parameters: { type: 'object' } }], temperature: 0.7, settings: s, emit: () => {}, signal: undefined });
    assert.equal(turn.text, 'مرحباً');
    assert.deepEqual(turn.toolCalls, [{ id: 'tu1', name: 'get_datetime', args: { timezone: 'Asia/Riyadh' } }]);
  } finally {
    globalThis.fetch = realFetch;
    s.providers.anthropic.apiKey = '';
  }
});

test('مزوّد بدون مفتاح يعطي رسالة عربية واضحة', async () => {
  const s = getSettings();
  await assert.rejects(streamTurn({ prov: 'gemini', model: 'g', messages: [], tools: [], temperature: 1, settings: s, emit: () => {} }), /مفتاح Gemini/);
});
