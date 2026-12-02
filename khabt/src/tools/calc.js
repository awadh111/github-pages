/*
 * حاسبة رياضية آمنة: محلل تعابير بدون eval، تدعم الأرقام العربية والأقواس والدوال الشائعة.
 */

const FN = {
  sqrt: Math.sqrt, abs: Math.abs, round: Math.round, floor: Math.floor, ceil: Math.ceil,
  log: Math.log10, ln: Math.log,
  sin: x => Math.sin(x * Math.PI / 180), cos: x => Math.cos(x * Math.PI / 180), tan: x => Math.tan(x * Math.PI / 180),
  exp: Math.exp
};
const CONST = { pi: Math.PI, e: Math.E };

export function calculate(expr) {
  const src = String(expr || '')
    .replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d))
    .replace(/[×xX]/g, '*').replace(/÷/g, '/').replace(/،/g, ',').replace(/٫/g, '.').replace(/−/g, '-')
    .replace(/\s+/g, '');
  if (!src) throw new Error('التعبير فارغ');
  if (src.length > 300) throw new Error('التعبير طويل جداً');
  let i = 0;
  const peek = () => src[i];

  function expr0() {
    let v = term();
    while (peek() === '+' || peek() === '-') { const op = src[i++]; const r = term(); v = op === '+' ? v + r : v - r; }
    return v;
  }
  function term() {
    let v = power();
    while (peek() === '*' || peek() === '/' || peek() === '%') {
      const op = src[i++];
      const r = power();
      if (op === '*') v *= r;
      else if (op === '/') { if (r === 0) throw new Error('قسمة على صفر'); v /= r; }
      else v %= r;
    }
    return v;
  }
  function power() { let v = unary(); if (peek() === '^') { i++; v = Math.pow(v, power()); } return v; }
  function unary() {
    if (peek() === '-') { i++; return -unary(); }
    if (peek() === '+') { i++; return unary(); }
    return postfix();
  }
  function postfix() {
    let v = atom();
    while (peek() === '!') {
      i++;
      if (v < 0 || v > 170 || v % 1) throw new Error('مضروب غير صالح');
      let f = 1;
      for (let k = 2; k <= v; k++) f *= k;
      v = f;
    }
    return v;
  }
  function atom() {
    if (peek() === '(') {
      i++;
      const v = expr0();
      if (src[i++] !== ')') throw new Error('أقواس غير متطابقة');
      return v;
    }
    const num = /^\d+(\.\d+)?(e[+-]?\d+)?/i.exec(src.slice(i));
    if (num) {
      i += num[0].length;
      let v = parseFloat(num[0]);
      // "50%" تعني 0.5 عندما لا يتبعها رقم أو قوس
      if (peek() === '%' && !/[\d(]/.test(src[i + 1] || '')) { i++; v /= 100; }
      return v;
    }
    const id = /^[a-z]+/i.exec(src.slice(i));
    if (id) {
      const name = id[0].toLowerCase();
      i += id[0].length;
      if (name in CONST) return CONST[name];
      if (name in FN) {
        if (src[i++] !== '(') throw new Error('متوقع ( بعد ' + name);
        const v = expr0();
        if (src[i++] !== ')') throw new Error('أقواس غير متطابقة');
        return FN[name](v);
      }
      throw new Error('دالة غير معروفة: ' + name);
    }
    throw new Error('تعبير غير صالح عند: ' + (src.slice(i, i + 10) || 'النهاية'));
  }

  const v = expr0();
  if (i < src.length) throw new Error('رموز زائدة: ' + src.slice(i));
  if (!Number.isFinite(v)) throw new Error('النتيجة غير محدودة');
  return Math.round(v * 1e10) / 1e10;
}
