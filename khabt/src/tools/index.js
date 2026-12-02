/*
 * الأدوات التي يستطيع النموذج استدعاءها (Function Calling).
 * ملاحظة أمنية: لا توجد أي أداة حذف أو عزل أو تنظيف هنا. تلك العمليات تتم من واجهة الحماية فقط بعد المعاينة.
 */
import * as device from '../device/index.js';
import { calculate } from './calc.js';
import { webSearch, fetchPage, weather, currency } from './net.js';

const dateTime = tz => {
  const timeZone = tz || 'Asia/Riyadh';
  const now = new Date();
  const f = (loc, o) => new Intl.DateTimeFormat(loc, { timeZone, ...o }).format(now);
  return {
    timezone: timeZone,
    gregorian: f('ar-SA-u-ca-gregory-nu-latn', { dateStyle: 'full' }),
    hijri_umm_al_qura: f('ar-SA-u-ca-islamic-umalqura-nu-latn', { dateStyle: 'full' }),
    time: f('ar-SA-u-nu-latn', { timeStyle: 'short' }),
    iso: now.toISOString()
  };
};

const obj = (props, required) => ({ type: 'object', properties: props, ...(required ? { required } : {}) });
const S = description => ({ type: 'string', description });
const N = description => ({ type: 'number', description });

/** كل أداة: مجموعة (لتفعيلها من الإعدادات)، واسم عربي للعرض، وتنفيذ */
export const TOOLS = [
  { name: 'get_datetime', group: 'core', icon: '🕒', label: () => 'التاريخ والوقت',
    description: 'يعيد التاريخ والوقت الحاليين بالتقويم الميلادي والهجري (أم القرى). استخدمه عند السؤال عن اليوم أو التاريخ أو الوقت.',
    parameters: obj({ timezone: S('المنطقة الزمنية IANA، الافتراضي Asia/Riyadh') }),
    run: a => dateTime(a.timezone) },
  { name: 'calculate', group: 'core', icon: '🧮', label: a => 'حساب: ' + (a.expression || ''),
    description: 'حاسبة دقيقة. استخدمها لأي عملية حسابية بدلاً من الحساب الذهني. تدعم + - * / ^ % ! والأقواس و sqrt, abs, round, log, ln, sin, cos, tan, pi.',
    parameters: obj({ expression: S('التعبير الرياضي') }, ['expression']),
    run: a => ({ expression: a.expression, result: calculate(a.expression) }) },
  { name: 'web_search', group: 'web', icon: '🔎', label: a => 'بحث في الويب: ' + (a.query || ''),
    description: 'يبحث في الإنترنت ويعيد عناوين وروابط ومقتطفات. استخدمه للأخبار والمعلومات الحديثة. اذكر الروابط في إجابتك.',
    parameters: obj({ query: S('عبارة البحث') }, ['query']),
    run: (a, c) => webSearch(a.query, c.signal) },
  { name: 'fetch_webpage', group: 'web', icon: '🌐', label: a => 'قراءة صفحة: ' + (a.url || ''),
    description: 'يقرأ نص صفحة ويب من رابط كامل.',
    parameters: obj({ url: S('رابط الصفحة الكامل') }, ['url']),
    run: (a, c) => fetchPage(a.url, c.signal) },
  { name: 'get_weather', group: 'core', icon: '⛅', label: a => 'الطقس: ' + (a.city || ''),
    description: 'يعيد حالة الطقس الحالية وتوقعات 4 أيام لأي مدينة.',
    parameters: obj({ city: S('اسم المدينة مثل الرياض أو Jeddah') }, ['city']),
    run: (a, c) => weather(a.city, c.signal) },
  { name: 'convert_currency', group: 'core', icon: '💱', label: a => `تحويل عملة: ${a.amount || ''} ${a.from || ''} → ${a.to || ''}`,
    description: 'يحوّل مبلغاً بين عملتين بسعر الصرف الحالي. استخدم رموز ISO مثل SAR, USD, EUR, AED.',
    parameters: obj({ amount: N('المبلغ'), from: S('رمز العملة المصدر'), to: S('رمز العملة الهدف') }, ['amount', 'from', 'to']),
    run: (a, c) => currency(a.amount, a.from, a.to, c.signal) },
  { name: 'list_apps', group: 'apps', icon: '📱', label: a => a.search ? 'البحث في التطبيقات: ' + a.search : 'قائمة التطبيقات',
    description: 'يعرض التطبيقات المثبتة على جهاز المستخدم. يمكن تمرير كلمة للبحث.',
    parameters: obj({ search: S('كلمة للبحث في أسماء التطبيقات (اختياري)') }),
    run: async a => {
      let list = await device.listApps();
      if (a.search) { const q = device.norm(a.search); list = list.filter(x => device.norm(x.name).includes(q)); }
      return { count: list.length, apps: list.slice(0, 80).map(x => x.name) };
    } },
  { name: 'open_app', group: 'apps', icon: '🚀', label: a => 'فتح تطبيق: ' + (a.name || ''),
    description: 'يفتح تطبيقاً مثبتاً على جهاز المستخدم بالاسم. استخدمه عندما يطلب المستخدم فتح برنامج.',
    parameters: obj({ name: S('اسم التطبيق') }, ['name']),
    run: async a => ({ opened: (await device.openApp(a.name)).name }) },
  { name: 'open_url', group: 'browser', icon: '🧭', label: a => 'فتح رابط: ' + (a.url || ''),
    description: 'يفتح رابطاً في متصفح المستخدم الافتراضي.',
    parameters: obj({ url: S('الرابط الكامل يبدأ بـ https://') }, ['url']),
    run: async a => ({ opened: await device.openUrl(a.url) }) },
  { name: 'list_files', group: 'files', icon: '📁', label: a => 'عرض الملفات' + (a.path ? ': ' + a.path : ''),
    description: 'يعرض الملفات والمجلدات داخل المجلدات التي سمح بها المستخدم (قراءة فقط).',
    parameters: obj({ path: S('مسار مجلد داخل المجلدات المسموح بها (اختياري)') }),
    run: (a, c) => device.listFiles(a.path, c.settings.links.folders) },
  { name: 'read_file', group: 'files', icon: '📄', label: a => 'قراءة ملف: ' + (a.path || ''),
    description: 'يقرأ محتوى ملف نصي داخل المجلدات المسموح بها.',
    parameters: obj({ path: S('مسار الملف') }, ['path']),
    run: (a, c) => device.readFile(a.path, c.settings.links.folders) },
  { name: 'copy_to_clipboard', group: 'clipboard', icon: '📋', label: () => 'نسخ إلى الحافظة',
    description: 'ينسخ نصاً إلى حافظة الجهاز ليلصقه المستخدم في أي برنامج.',
    parameters: obj({ text: S('النص المراد نسخه') }, ['text']),
    run: async a => { await device.copyToClipboard(a.text); return { copied: true, chars: String(a.text || '').length }; } },
  { name: 'system_info', group: 'system', icon: '💻', label: () => 'معلومات الجهاز',
    description: 'يعيد معلومات جهاز المستخدم: نظام التشغيل، المعالج، الذاكرة، مدة التشغيل.',
    parameters: obj({}),
    run: () => device.systemInfo() }
];

/** الأدوات المفعّلة حسب الإعدادات */
export function activeTools(settings) {
  if (!settings.toolsEnabled) return [];
  const l = settings.links;
  const on = { core: true, web: !!l.web, apps: !!l.apps, browser: !!l.browser, files: !!l.files, clipboard: !!l.clipboard, system: !!l.system };
  return TOOLS.filter(t => on[t.group]);
}

export function toolDefs(list) {
  return list.map(t => ({ name: t.name, description: t.description, parameters: t.parameters }));
}

/** يحوّل وسائط الأداة إلى كائن، وينفّذها، ويعيد نتيجة نصية لإرسالها للنموذج */
export async function execTool(name, rawArgs, ctx, emit) {
  const id = Math.random().toString(36).slice(2, 9);
  let args = rawArgs;
  if (typeof args === 'string') { try { args = JSON.parse(args || '{}'); } catch { args = {}; } }
  args = args && typeof args === 'object' ? args : {};
  const tool = (ctx.tools || []).find(t => t.name === name);
  emit({ t: 'tool', id, name, icon: tool?.icon || '🛠️', label: String(tool ? tool.label(args) : name).slice(0, 160), status: 'run' });
  try {
    if (!tool) throw new Error('هذه الأداة غير مفعّلة. يمكن تفعيلها من الإعدادات.');
    const result = await tool.run(args, ctx);
    emit({ t: 'tool', id, status: 'done' });
    let out = JSON.stringify(result);
    if (out.length > 16000) out = out.slice(0, 16000) + '…(تم الاقتطاع)';
    return out;
  } catch (e) {
    emit({ t: 'tool', id, status: 'error', detail: String(e.message || e).slice(0, 200) });
    return JSON.stringify({ error: String(e.message || e) });
  }
}

