/*
 * عارض Markdown آمن: يبني عناصر DOM مباشرة من النص، فلا يُنفَّذ أي HTML من النموذج.
 * يدعم: العناوين، الفقرات، القوائم، الاقتباسات، الجداول، كتل الكود، الكود المضمّن،
 * الخط العريض والمائل، والروابط (http/https وmailto فقط).
 */
import { el, icon } from './dom.js';

const SAFE_HREF = /^(https?:\/\/|mailto:)/i;

function copyButton(getText) {
  const btn = el('button', { class: 'btn ghost small', type: 'button', title: 'نسخ الكود', 'aria-label': 'نسخ الكود' }, icon('copy'), 'نسخ');
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(getText());
      btn.lastChild.textContent = 'تم';
      setTimeout(() => { btn.lastChild.textContent = 'نسخ'; }, 1500);
    } catch { /* الحافظة غير متاحة */ }
  });
  return btn;
}

/** يحوّل النص المضمّن (كود، خط عريض، مائل، روابط) إلى عقد */
function inline(text, parent) {
  const re = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(__[^_\n]+__)|(\*[^*\n]+\*)|(\[[^\]\n]+\]\([^)\s]+\))|(https?:\/\/[^\s<>()]+[^\s<>().,;:!?'"])/g;
  let last = 0;
  let m;
  while ((m = re.exec(text))) {
    if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    const tok = m[0];
    if (m[1]) parent.appendChild(el('code', { text: tok.slice(1, -1) }));
    else if (m[2] || m[3]) parent.appendChild(el('strong', { text: tok.slice(2, -2) }));
    else if (m[4]) parent.appendChild(el('em', { text: tok.slice(1, -1) }));
    else if (m[5]) {
      const mm = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(tok);
      if (mm && SAFE_HREF.test(mm[2])) parent.appendChild(el('a', { href: mm[2], target: '_blank', rel: 'noopener noreferrer', text: mm[1] }));
      else parent.appendChild(document.createTextNode(tok));
    } else if (m[6]) {
      parent.appendChild(el('a', { href: tok, target: '_blank', rel: 'noopener noreferrer', text: tok }));
    }
    last = m.index + tok.length;
  }
  if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
  return parent;
}

const isTableSep = l => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l);
const splitRow = l => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(s => s.trim());

/** يحوّل نصاً كاملاً إلى عنصر div.md يحتوي العقد */
export function renderMarkdown(src) {
  const root = el('div', { class: 'md', dir: 'auto' });
  const lines = String(src || '').replace(/\r\n?/g, '\n').split('\n');
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];

    // كتلة كود
    const fence = /^```\s*([\w+#.-]*)\s*$/.exec(line);
    if (fence) {
      const code = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) { code.push(lines[i]); i++; }
      i++; // تخطي سطر الإغلاق
      const text = code.join('\n');
      root.appendChild(el('div', { class: 'code-block' },
        el('header', {}, el('span', { text: fence[1] || 'code' }), copyButton(() => text)),
        el('pre', {}, el('code', { text }))));
      continue;
    }

    if (!line.trim()) { i++; continue; }

    // عنوان
    const h = /^(#{1,3})\s+(.*)$/.exec(line);
    if (h) {
      const level = Math.min(5, h[1].length + 2);
      root.appendChild(inline(h[2], el('h' + level)));
      i++; continue;
    }

    // فاصل
    if (/^(\*\s*){3,}$|^-{3,}$/.test(line.trim())) { root.appendChild(el('hr')); i++; continue; }

    // اقتباس
    if (/^>\s?/.test(line)) {
      const q = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) { q.push(lines[i].replace(/^>\s?/, '')); i++; }
      root.appendChild(el('blockquote', {}, renderMarkdown(q.join('\n'))));
      continue;
    }

    // جدول: سطر رأس يليه سطر فاصل
    if (line.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const head = splitRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) { rows.push(splitRow(lines[i])); i++; }
      root.appendChild(el('table', {},
        el('thead', {}, el('tr', {}, head.map(c => inline(c, el('th', {}))))),
        el('tbody', {}, rows.map(r => el('tr', {}, r.map(c => inline(c, el('td', {}))))))));
      continue;
    }

    // قائمة غير مرتبة
    if (/^\s*[-*•]\s+/.test(line)) {
      const ul = el('ul');
      while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
        ul.appendChild(inline(lines[i].replace(/^\s*[-*•]\s+/, ''), el('li'))); i++;
      }
      root.appendChild(ul);
      continue;
    }

    // قائمة مرتبة
    if (/^\s*\d+[.)]\s+/.test(line)) {
      const ol = el('ol');
      while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
        ol.appendChild(inline(lines[i].replace(/^\s*\d+[.)]\s+/, ''), el('li'))); i++;
      }
      root.appendChild(ol);
      continue;
    }

    // فقرة: الأسطر المتتالية تُدمج مع سطر جديد
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^(```|#{1,3}\s|>\s?|\s*[-*•]\s+|\s*\d+[.)]\s+)/.test(lines[i])) {
      para.push(lines[i]); i++;
    }
    if (!para.length) { para.push(lines[i]); i++; }
    const p = el('p');
    para.forEach((t, k) => { if (k) p.appendChild(el('br')); inline(t, p); });
    root.appendChild(p);
  }
  return root;
}
