/*
 * المعاينة قبل أي حذف أو عزل:
 * الخادم يحفظ قائمة العناصر بالضبط، ويُصدر رمزاً عشوائياً قصير الصلاحية يُستخدم مرة واحدة فقط.
 * التنفيذ لا يقبل إلا الرمز، فلا يمكن للواجهة أن تغيّر القائمة بعد أن رآها المستخدم.
 */
import crypto from 'node:crypto';

const TTL_MS = 5 * 60 * 1000;
const store = new Map();

function prune(now) {
  for (const [id, p] of store) if (p.expiresAt <= now) store.delete(id);
}

export function createPreview(kind, payload) {
  const now = Date.now();
  prune(now);
  const id = crypto.randomBytes(24).toString('hex');
  const expiresAt = now + TTL_MS;
  store.set(id, { kind, payload, expiresAt });
  return { id, expiresAt: new Date(expiresAt).toISOString() };
}

/** يستهلك المعاينة (مرة واحدة) ويعيد حمولتها، أو يرفض إن كانت منتهية أو من نوع مختلف */
export function takePreview(id, kind) {
  const p = store.get(String(id || ''));
  store.delete(String(id || ''));
  if (!p || p.expiresAt <= Date.now()) throw new Error('انتهت صلاحية المعاينة أو لم تعد موجودة — أعد المعاينة ثم أكّد');
  if (p.kind !== kind) throw new Error('هذه المعاينة لعملية أخرى');
  return p.payload;
}
