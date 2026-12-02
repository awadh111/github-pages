/*
 * تخزين المحادثات: ملف JSON لكل محادثة في مجلد conversations (نفس صيغة الإصدار 2.5).
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import { CONV_DIR, writeFileAtomic } from './config.js';

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : '');
const file = id => path.join(CONV_DIR, id + '.json');

export const validId = id => ID_RE.test(String(id || ''));

function sanitizeMessage(m) {
  if (!m || (m.role !== 'user' && m.role !== 'assistant')) return null;
  const out = { role: m.role, content: str(m.content, 500000) };
  if (Array.isArray(m.images)) {
    const imgs = m.images.filter(u => typeof u === 'string' && /^data:image\/[\w.+-]+;base64,/.test(u) && u.length < 15e6).slice(0, 8);
    if (imgs.length) out.images = imgs;
  }
  return out;
}

export function sanitizeConversation(c, id) {
  const messages = (Array.isArray(c.messages) ? c.messages : []).map(sanitizeMessage).filter(Boolean).slice(0, 2000);
  return {
    id,
    title: str(c.title, 200) || 'محادثة جديدة',
    model: str(c.model, 200),
    pinned: Boolean(c.pinned),
    updatedAt: Date.now(),
    messages
  };
}

export async function listConversations() {
  const files = await fsp.readdir(CONV_DIR).catch(() => []);
  const out = [];
  await Promise.all(files.filter(f => f.endsWith('.json')).map(async f => {
    try {
      const c = JSON.parse(await fsp.readFile(path.join(CONV_DIR, f), 'utf8'));
      out.push({ id: c.id, title: c.title, model: c.model, updatedAt: c.updatedAt || 0, pinned: Boolean(c.pinned), count: (c.messages || []).length });
    } catch { /* ملف تالف — نتجاهله */ }
  }));
  out.sort((a, b) => (b.pinned - a.pinned) || (b.updatedAt - a.updatedAt));
  return out;
}

export async function getConversation(id) {
  return JSON.parse(await fsp.readFile(file(id), 'utf8'));
}

export async function saveConversation(id, body) {
  const c = sanitizeConversation(body, id);
  await writeFileAtomic(file(id), JSON.stringify(c), 0o600);
  return c;
}

export async function deleteConversation(id) {
  await fsp.unlink(file(id)).catch(() => {});
}
