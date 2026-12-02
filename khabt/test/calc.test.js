import { test } from 'node:test';
import assert from 'node:assert/strict';
import { calculate } from '../src/tools/calc.js';

test('العمليات الأساسية وترتيب الأولويات', () => {
  assert.equal(calculate('2+3*4'), 14);
  assert.equal(calculate('(2+3)*4'), 20);
  assert.equal(calculate('2^3^2'), 512);
  assert.equal(calculate('-3+5'), 2);
});

test('الأرقام العربية والنسبة المئوية', () => {
  assert.equal(calculate('١٠ + ٥'), 15);
  assert.equal(calculate('1500*15%'), 225);
});

test('الدوال والثوابت', () => {
  assert.equal(calculate('sqrt(16)'), 4);
  assert.equal(calculate('sin(90)'), 1);
  assert.equal(calculate('5!'), 120);
});

test('الأخطاء تُرفض بوضوح', () => {
  assert.throws(() => calculate('1/0'), /قسمة على صفر/);
  assert.throws(() => calculate('(1+2'), /أقواس/);
  assert.throws(() => calculate('foo(2)'), /دالة غير معروفة/);
  assert.throws(() => calculate(''), /فارغ/);
  assert.throws(() => calculate('process.exit()'), /./);
});
