/*
 * محرك ClamAV (مفتوح المصدر). يعمل إن كان `clamscan` مثبتاً على الجهاز.
 * رموز الخروج: 0 = نظيف، 1 = وُجد تهديد، 2 = خطأ.
 */
import { runProgram, hasProgram } from '../exec.js';

/** يحلّل مخرجات clamscan: كل سطر تهديد بصيغة `المسار: اسم_التهديد FOUND` */
export function parseClamOutput(stdout) {
  const threats = [];
  for (const line of String(stdout || '').split(/\r?\n/)) {
    const m = /^(.+): (.+) FOUND$/.exec(line.trim());
    if (m) threats.push({ engineId: '', threat: m[2], file: m[1], detectedAt: new Date().toISOString() });
  }
  return threats;
}

export const clamav = {
  id: 'clamav',
  name: 'ClamAV',

  async available() {
    const r = await hasProgram('clamscan', ['--version']);
    return r.available ? { available: true, reason: '', version: r.output } : { available: false, reason: 'ClamAV غير مثبّت على هذا الجهاز' };
  },

  async scan(paths, { signal, onProgress } = {}) {
    const threats = [];
    const errors = [];
    for (let i = 0; i < paths.length; i++) {
      if (signal?.aborted) break;
      onProgress?.({ path: paths[i], index: i, total: paths.length });
      const r = await runProgram('clamscan', [
        '--infected', '--recursive', '--no-summary', '--follow-dir-symlinks=0', '--follow-file-symlinks=0', paths[i]
      ], { timeout: 6 * 60 * 60 * 1000, signal });
      if (r.code === 1 || r.code === 0) threats.push(...parseClamOutput(r.stdout));
      else if (!r.aborted) errors.push(`ClamAV (${paths[i]}): ${(r.stderr || '').trim().slice(0, 160) || 'خطأ غير معروف'}`);
    }
    return { threats, errors };
  },

  async update() {
    const r = await runProgram('freshclam', [], { timeout: 15 * 60 * 1000 });
    if (r.error === 'ENOENT') return { ok: false, message: 'freshclam غير موجود — ثبّت ClamAV أولاً' };
    return { ok: r.code === 0, message: r.code === 0 ? 'تم تحديث تواقيع ClamAV' : ('فشل التحديث (قد يحتاج صلاحيات مدير): ' + (r.stderr || r.stdout || '').trim().slice(0, 200)) };
  }
};
