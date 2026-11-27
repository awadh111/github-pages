'use strict';
/* درع — الواجهة الأمامية (بدون أطر عمل) */

(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const view = $('#view');

  /* ------------------------------ أدوات ------------------------------ */

  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ESC[c]);

  const SEV = {
    c: { label: 'حرجة', color: '#F2555A' },
    h: { label: 'عالية', color: '#F59E3B' },
    m: { label: 'متوسطة', color: '#EAC54F' },
    l: { label: 'منخفضة', color: '#4C9AFF' },
    i: { label: 'معلومات', color: '#6B7C8F' }
  };
  const STATUS = { open: 'مفتوحة', fixed: 'تمت معالجتها', false_positive: 'إيجابية كاذبة', accepted: 'خطر مقبول' };
  const SCAN_STATUS = { queued: 'في الانتظار', running: 'قيد التشغيل', done: 'مكتمل', failed: 'فشل' };
  const TYPE_INFO = {
    quick: { desc: 'نظرة أولية على المنافذ الشائعة وTLS ورؤوس الأمان.', time: '~ 1 دقيقة' },
    web: { desc: 'TLS، رؤوس الأمان، الملفات المكشوفة، CORS، DNS ومطابقة الثغرات المعروفة (CVE).', time: '~ 1–3 دقائق' },
    net: { desc: 'فحص موسّع لـ 40 منفذاً مع لافتات الخدمات وTLS وDNS ومطابقة CVE.', time: '~ 2–5 دقائق' },
    api: { desc: 'رؤوس الأمان وسياسة CORS وملفات تعريف الارتباط ومطابقة CVE لواجهات REST.', time: '~ 1–3 دقائق' }
  };
  const CHECK_INFO = {
    ports: { desc: 'اكتشاف المنافذ المفتوحة والخدمات الخطرة المكشوفة', tag: 'TCP' },
    tls: { desc: 'الشهادة، تاريخ الانتهاء، الثقة والبروتوكولات القديمة', tag: 'TLS 1.0–1.3' },
    headers: { desc: 'HSTS، CSP، X-Frame-Options وغيرها', tag: 'HTTP' },
    web: { desc: 'توجيه HTTPS، ملفات تعريف الارتباط، ملفات مكشوفة، CORS', tag: 'OWASP' },
    components: { desc: 'كشف إصدارات الخادم والمكونات القديمة', tag: 'CWE-1104' },
    dns: { desc: 'سجلات SPF وDMARC وCAA لمنع انتحال النطاق', tag: 'DNS' },
    intel: { desc: 'كل عناوين IPv4/IPv6، الاسم العكسي، ASN، مالك الشبكة، الدولة، وكشف CDN/WAF', tag: 'DNS · RDAP · ASN' },
    cve: { desc: 'مطابقة الإصدارات المكتشفة مع NVD وقائمة CISA KEV ودرجات EPSS', tag: 'CVE · KEV · EPSS' },
    nmap: { desc: 'اكتشاف الخدمات وإصداراتها بدقة عبر Nmap -sV (يتطلب تثبيت Nmap)', tag: 'nmap -sV' }
  };

  const nf = new Intl.NumberFormat('en-US');
  const dtf = new Intl.DateTimeFormat('ar-u-nu-latn-ca-gregory', { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  const rtf = new Intl.RelativeTimeFormat('ar-u-nu-latn', { numeric: 'auto' });

  function ago(iso) {
    if (!iso) return '—';
    const s = (Date.parse(iso) - Date.now()) / 1000;
    const a = Math.abs(s);
    if (a < 45) return 'الآن';
    if (a < 3600) return rtf.format(Math.round(s / 60), 'minute');
    if (a < 86400) return rtf.format(Math.round(s / 3600), 'hour');
    return rtf.format(Math.round(s / 86400), 'day');
  }
  const fmtDate = (iso) => (iso ? dtf.format(new Date(iso)) : '—');
  function fmtDur(ms) {
    if (ms == null) return '—';
    const s = Math.round(ms / 1000);
    return s < 60 ? `${s} ثانية` : `${Math.floor(s / 60)} د ${s % 60} ث`;
  }
  function scoreClass(n) {
    if (n == null) return '';
    return n >= 80 ? 'score-good' : n >= 60 ? 'score-mid' : n >= 40 ? 'score-bad' : 'score-crit';
  }
  function scoreLabel(n) {
    return n >= 80 ? 'وضع جيد' : n >= 60 ? 'مخاطر متوسطة' : n >= 40 ? 'مخاطر مرتفعة' : 'مخاطر حرجة';
  }
  const scoreColor = (n) => (n >= 80 ? '#3DDBB0' : n >= 60 ? '#EAC54F' : n >= 40 ? '#F59E3B' : '#F2555A');

  const sevBadge = (s) => `<span class="sev pill-${s}">${SEV[s].label}</span>`;
  const countsHtml = (c) =>
    c ? `<div class="counts" aria-label="حرجة ${c.c}، عالية ${c.h}، متوسطة ${c.m}، منخفضة ${c.l}">${['c', 'h', 'm', 'l'].map((k) => `<span class="pill-${k}" title="${SEV[k].label}">${c[k]}</span>`).join('')}</div>` : '<span class="muted">—</span>';

  const icon = {
    alert: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M12 8v5M12 16.5h.01"/><circle cx="12" cy="12" r="9"/></svg>',
    check: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M20 6L9 17l-5-5"/></svg>',
    warn: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true" style="flex:none;margin-top:2px"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/></svg>',
    play: '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M7 4v16l13-8z"/></svg>',
    redo: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M1 4v6h6"/><path d="M3.5 15a9 9 0 102.1-9.4L1 10"/></svg>',
    down: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg>',
    trash: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6"/></svg>',
    shield: '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#3DDBB0" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/></svg>'
  };

  let toastTimer;
  function toast(msg, err = false) {
    let el = $('.toast');
    if (!el) {
      el = document.createElement('div');
      el.className = 'toast';
      el.setAttribute('role', 'status');
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.toggle('err', err);
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (el.hidden = true), 4000);
  }

  class ApiError extends Error {}
  async function api(path, opts = {}) {
    const init = { method: opts.method || 'GET', headers: {}, credentials: 'same-origin' };
    if (opts.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch {
      throw new ApiError('تعذّر الاتصال بالخادم. تأكد أن خادم درع يعمل.');
    }
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      showLogin();
      throw new ApiError(data.error || 'يجب تسجيل الدخول');
    }
    if (!res.ok) throw new ApiError(data.error || 'حدث خطأ غير متوقع');
    return data;
  }

  /* ------------------------------ الدخول ------------------------------ */

  function showLogin() {
    $('#login').hidden = false;
    setTimeout(() => $('#token').focus(), 50);
  }
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('#login-err');
    err.hidden = true;
    try {
      await api('/api/login', { method: 'POST', body: { token: $('#token').value } });
      $('#login').hidden = true;
      $('#token').value = '';
      $('#logout').hidden = false;
      route();
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    }
  });
  $('#logout').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST', body: {} }).catch(() => {});
    showLogin();
  });

  $('#search-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const q = $('#q').value.trim();
    location.hash = '#/findings' + (q ? '?q=' + encodeURIComponent(q) : '');
  });

  /* ------------------------------ الموجّه ------------------------------ */

  let poll = null;
  let meta = null;
  let routeToken = 0;

  function stopPoll() {
    clearTimeout(poll);
    poll = null;
  }

  function parseHash() {
    const h = location.hash.replace(/^#/, '') || '/';
    const [path, qs] = h.split('?');
    return { parts: path.split('/').filter(Boolean), params: new URLSearchParams(qs || '') };
  }

  async function route() {
    stopPoll();
    const token = ++routeToken;
    const { parts, params } = parseHash();
    const name = parts[0] || 'dashboard';
    document.querySelectorAll('.nav a').forEach((a) => {
      const r = a.dataset.route;
      const on = r === name || (name === 'report' && r === 'scans');
      on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
    });
    if (name !== 'findings') $('#q').value = '';
    const alive = () => token === routeToken;
    try {
      if (!meta) {
        meta = await api('/api/meta');
        if (meta.authRequired) $('#logout').hidden = !meta.authed;
        if (meta.authRequired && !meta.authed) return showLogin();
      }
      if (name === 'dashboard') await renderDashboard(alive, params);
      else if (name === 'new') renderNew(params);
      else if (name === 'report' && parts[1]) await renderReport(parts[1], alive, params);
      else if (name === 'scans') await renderScans(alive);
      else if (name === 'assets') await renderAssets(alive);
      else if (name === 'findings') await renderFindings(alive, params);
      else if (name === 'ip') await renderIp(alive, params);
      else view.innerHTML = emptyState('الصفحة غير موجودة', 'تحقق من الرابط أو عُد إلى لوحة التحكم.', '#/', 'لوحة التحكم');
    } catch (e) {
      if (alive()) view.innerHTML = emptyState('تعذّر تحميل البيانات', e.message, location.hash || '#/', 'إعادة المحاولة');
    }
    window.scrollTo({ top: 0 });
  }
  window.addEventListener('hashchange', route);

  function emptyState(title, text, href, cta) {
    return `<div class="card empty">${icon.shield}<h2>${esc(title)}</h2><p>${esc(text)}</p>${href ? `<a class="btn btn-primary" href="${esc(href)}">${esc(cta)}</a>` : ''}</div>`;
  }

  function updateNavCount(n) {
    const el = $('#nav-crit');
    el.hidden = !n;
    el.textContent = n || '';
  }

  /* ------------------------------ لوحة التحكم ------------------------------ */

  let dashRange = 30;

  async function renderDashboard(alive) {
    if (!view.querySelector('.dash')) view.innerHTML = '<div class="skeleton"></div>';
    const s = await api('/api/stats?range=' + dashRange);
    if (!alive()) return;
    updateNavCount(s.openCritical);

    if (!s.totalScans) {
      view.innerHTML = `
        <div class="page-head"><div><h1>مرحباً بك في درع</h1><p>منصة فحص أمني لمواقعك وخوادمك — ابدأ بإضافة أول هدف.</p></div></div>
        ${emptyState('لا توجد فحوصات بعد', 'أدخل نطاقك أو عنوان خادمك، وسيفحص درع المنافذ المفتوحة وشهادة TLS ورؤوس الأمان والملفات المكشوفة وسجلات DNS، ثم يقدّم لك تقريراً بالعربية مع خطوات المعالجة.', '#/new', 'ابدأ أول فحص')}`;
      return;
    }

    const max = Math.max(4, ...s.series.map((x) => Math.max(x.found, x.fixed)));
    const top = Math.ceil(max / 4) * 4;
    const labelEvery = Math.ceil(s.series.length / 12);
    const dayFmt = { format: (d) => `${d.getDate()}/${d.getMonth() + 1}` };
    const sevTotal = s.severity.c + s.severity.h + s.severity.m + s.severity.l;
    const C = 2 * Math.PI * 60;
    let acc = 0;
    const arcs = ['c', 'h', 'm', 'l']
      .filter((k) => s.severity[k])
      .map((k) => {
        const len = (s.severity[k] / sevTotal) * C;
        const d = Math.max(len - (sevTotal > s.severity[k] ? 2 : 0), 0.5);
        const out = `<circle cx="80" cy="80" r="60" fill="none" stroke="${SEV[k].color}" stroke-width="18" stroke-dasharray="${d} ${C - d}" stroke-dashoffset="${-acc}" transform="rotate(-90 80 80)"/>`;
        acc += len;
        return out;
      })
      .join('');

    view.innerHTML = `
    <div class="dash" style="display:flex;flex-direction:column;gap:24px">
      <div class="page-head">
        <div><h1>نظرة عامة على الوضع الأمني</h1><p>${s.assets} أصل · ${s.totalScans} فحص · ${s.schedules} فحص مجدول</p></div>
        <div class="seg" role="group" aria-label="الفترة الزمنية">
          ${[7, 30, 90].map((r) => `<button type="button" data-range="${r}" aria-pressed="${r === dashRange}">${r === 7 ? '7 أيام' : r === 30 ? '30 يوماً' : '90 يوماً'}</button>`).join('')}
        </div>
      </div>

      <section class="grid-kpi" aria-label="المؤشرات الرئيسية">
        <div class="card kpi">
          <div class="kpi-top"><span>مؤشر الأمان</span>${s.scoreDelta != null && s.scoreDelta !== 0 ? `<span class="pill ${s.scoreDelta > 0 ? 'pill-accent' : 'pill-c'}">${s.scoreDelta > 0 ? '+' : ''}${s.scoreDelta} نقطة</span>` : ''}</div>
          <div class="kpi-val"><b class="${scoreClass(s.score)}">${s.score ?? '—'}</b><span>/ 100</span></div>
          <div class="bar"><i style="width:${s.score || 0}%;background:${scoreColor(s.score || 0)}"></i></div>
        </div>
        <div class="card kpi">
          <div class="kpi-top"><span>ثغرات حرجة مفتوحة</span>${s.newCritical ? `<span class="pill pill-c">${s.newCritical} هذا الأسبوع</span>` : ''}</div>
          <div class="kpi-val"><b style="color:${s.openCritical ? 'var(--c-fg)' : 'var(--accent)'}">${s.openCritical}</b><span>ثغرة</span></div>
          <div class="kpi-foot">${s.severity.h} عالية · ${s.severity.m} متوسطة · ${s.severity.l} منخفضة</div>
        </div>
        <div class="card kpi">
          <div class="kpi-top"><span>الأصول المراقبة</span></div>
          <div class="kpi-val"><b>${s.assets}</b><span>أصل</span></div>
          <div class="kpi-foot">${s.assetsScanned} منها بفحص مكتمل</div>
        </div>
        <div class="card kpi">
          <div class="kpi-top"><span>فحوصات قيد التشغيل</span>${s.running ? '<span class="pill pill-accent"><span class="dot live"></span>مباشر</span>' : ''}</div>
          <div class="kpi-val"><b>${s.running}</b><span>فحص</span></div>
          <div class="kpi-foot">${s.schedules} فحص مجدول متكرر</div>
        </div>
      </section>

      <section class="row">
        <div class="card" style="flex:2 1 480px">
          <div class="card-head">
            <div><h2>الثغرات المكتشفة مقابل المعالَجة</h2><span class="sub">آخر ${dashRange} يوماً · ${s.bucket === 'day' ? 'يومياً' : 'أسبوعياً'}</span></div>
            <div class="legend"><span><i style="background:#F59E3B"></i>مكتشفة</span><span><i style="background:#3DDBB0"></i>تمت معالجتها</span></div>
          </div>
          <div class="chart" role="img" aria-label="رسم بياني للثغرات المكتشفة والمعالجة">
            <div class="chart-y"><span>${top}</span><span>${(top * 2) / 3 | 0}</span><span>${top / 3 | 0}</span><span>0</span></div>
            <div class="chart-bars">
              ${s.series
                .map(
                  (b) => `<div class="chart-col" title="${esc(dayFmt.format(new Date(b.start)))} — مكتشفة ${b.found}، معالجة ${b.fixed}">
                    <i style="height:${(b.found / top) * 100}%;background:#F59E3B"></i><i style="height:${(b.fixed / top) * 100}%;background:#3DDBB0"></i></div>`
                )
                .join('')}
            </div>
          </div>
          <div class="chart-x" aria-hidden="true">${s.series.map((b, i) => `<span>${i % labelEvery === 0 ? esc(dayFmt.format(new Date(b.start))) : ''}</span>`).join('')}</div>
        </div>

        <div class="card" style="flex:1 1 300px">
          <div class="card-head"><div><h2>توزيع الخطورة</h2><span class="sub">${sevTotal} ثغرة مفتوحة في آخر فحص لكل أصل</span></div></div>
          <div class="donut-wrap">
            <svg width="180" height="180" viewBox="0 0 160 160" role="img" aria-label="توزيع الثغرات حسب الخطورة">
              <circle cx="80" cy="80" r="60" fill="none" stroke="#1F2C3A" stroke-width="18"/>${arcs}
            </svg>
            <div class="donut-center"><b>${sevTotal}</b><span>إجمالي</span></div>
          </div>
          <ul class="sev-list">${['c', 'h', 'm', 'l'].map((k) => `<li><span class="dot" style="background:${SEV[k].color};border-radius:3px;width:10px;height:10px"></span>${SEV[k].label}<b>${s.severity[k]}</b></li>`).join('')}</ul>
        </div>
      </section>

      <section class="row">
        <div class="card" style="flex:3 1 520px">
          <div class="card-head"><h2>الفحوصات الأخيرة</h2><a href="#/scans" style="font-size:14px;text-decoration:none">عرض الكل</a></div>
          ${scansTable(s.recent)}
        </div>
        <div class="card" style="flex:2 1 340px">
          <div class="card-head"><h2>تنبيهات حرجة وعالية</h2><a href="#/findings" style="font-size:14px;text-decoration:none">كل الثغرات</a></div>
          ${
            s.alerts.length
              ? `<ul class="alert-list">${s.alerts
                  .map(
                    (a) => `<li><a class="alert-item" href="#/report/${esc(a.scanId)}?f=${esc(a.id)}">
                      <span class="alert-icon pill-${a.sev}">${icon.alert}</span>
                      <span class="alert-body"><b>${esc(a.title)}</b><small class="ltr">${esc(a.host)} · CVSS ${esc(a.cvss)}</small></span>
                      <span class="alert-time">${esc(ago(a.at))}</span></a></li>`
                  )
                  .join('')}</ul>`
              : `<div class="empty" style="padding:24px">${icon.check.replace('16', '28').replace('16', '28')}<p>لا توجد ثغرات حرجة أو عالية مفتوحة.</p></div>`
          }
        </div>
      </section>
    </div>`;

    view.querySelectorAll('[data-range]').forEach((b) =>
      b.addEventListener('click', () => {
        dashRange = Number(b.dataset.range);
        renderDashboard(alive);
      })
    );
    bindRows();
    if (s.running && alive()) poll = setTimeout(() => alive() && renderDashboard(alive), 3000);
  }

  function scansTable(scans) {
    if (!scans.length) return '<p class="muted">لا توجد فحوصات.</p>';
    return `<div class="table-wrap"><table>
      <thead><tr><th>الهدف</th><th>النوع</th><th>الحالة</th><th>الدرجة</th><th>النتائج</th></tr></thead>
      <tbody>${scans
        .map(
          (s) => `<tr class="click" data-href="#/report/${esc(s.id)}">
          <td><a class="target-link ltr" href="#/report/${esc(s.id)}">${esc(s.host)}</a></td>
          <td style="color:var(--text-2);white-space:nowrap">${esc(s.typeName)}</td>
          <td style="min-width:150px">${statusCell(s)}</td>
          <td><span class="score ${scoreClass(s.score)}">${s.score ?? '—'}</span></td>
          <td>${s.status === 'done' ? countsHtml(s.counts) : '<span class="muted">—</span>'}</td></tr>`
        )
        .join('')}</tbody></table></div>`;
  }

  function statusCell(s) {
    if (s.status === 'running' || s.status === 'queued')
      return `<div style="display:flex;align-items:center;gap:10px"><div class="bar" style="flex:1"><i style="width:${s.progress || 2}%"></i></div><span class="mono" style="font-size:12px;color:var(--accent)">${s.status === 'queued' ? 'انتظار' : (s.progress || 0) + '%'}</span></div>`;
    if (s.status === 'failed') return `<span class="pill pill-c" title="${esc(s.error)}">فشل</span>`;
    return `<span style="display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:13px"><span class="dot" style="background:#6B7C8F"></span>${esc(ago(s.finishedAt))}</span>`;
  }

  function bindRows() {
    view.querySelectorAll('tr[data-href]').forEach((tr) =>
      tr.addEventListener('click', (e) => {
        if (e.target.closest('a,button')) return;
        location.hash = tr.dataset.href;
      })
    );
  }

  /* ------------------------------ فحص جديد ------------------------------ */

  function renderNew(params) {
    const st = {
      target: params.get('target') || '',
      type: 'web',
      checks: new Set(meta.types.web.checks),
      schedule: 'none',
      intensity: 'balanced',
      authorized: false,
      busy: false
    };

    view.innerHTML = `
      <div class="page-head"><div>
        <nav class="crumbs" aria-label="مسار التنقل"><a href="#/scans">الفحوصات</a><span aria-hidden="true">‹</span><span>فحص جديد</span></nav>
        <h1>إعداد فحص جديد</h1><p>حدّد الهدف ونوع الفحص والفحوصات المطلوبة، ثم ابدأ أو جدوِل التنفيذ.</p>
      </div></div>
      <ol class="steps" id="steps"><li><span>1</span>الهدف</li><li><span>2</span>نوع الفحص</li><li><span>3</span>الجدولة والتأكيد</li></ol>
      <form class="row" id="scan-form" novalidate>
        <div class="form-col">
          <section class="card">
            <h2>1. الهدف</h2>
            <div class="field">
              <label for="target">النطاق أو عنوان IP أو رابط التطبيق</label>
              <input class="input ltr" id="target" name="target" type="text" dir="ltr" placeholder="https://example.com" autocomplete="off" spellcheck="false" value="${esc(st.target)}" required aria-describedby="target-hint target-err">
              <span class="hint" id="target-hint">مثال: example.com أو https://app.example.com:8443 أو 203.0.113.10</span>
              <span class="field-error" id="target-err" hidden></span>
            </div>
            ${meta.allowPrivate ? '' : '<div class="info-box">لحماية المنصة من إساءة الاستخدام، فحص العناوين الداخلية (مثل 10.x و192.168.x و localhost) معطّل. يمكن لمدير الخادم تفعيله بالمتغير ALLOW_PRIVATE=1.</div>'}
          </section>

          <section class="card">
            <h2>2. نوع الفحص</h2>
            <div class="types" role="radiogroup" aria-label="نوع الفحص">
              ${Object.entries(meta.types)
                .map(
                  ([id, t]) => `<button type="button" class="type-card" role="radio" data-type="${id}" aria-checked="${id === st.type}">
                  <span class="t-top"><span>${esc(t.name)}</span><span class="radio"></span></span>
                  <p>${esc(TYPE_INFO[id].desc)}</p><small>${esc(TYPE_INFO[id].time)}</small></button>`
                )
                .join('')}
            </div>
            <div>
              <h3 style="margin:4px 0 6px;font-size:15px;font-weight:600;color:var(--text-2)">الفحوصات المضمّنة</h3>
              ${Object.entries(meta.checks)
                .map(
                  ([id, name]) => {
                    const off = id === 'nmap' && !meta.nmap;
                    return `<label class="check-row${off ? ' off' : ''}"><input type="checkbox" data-check="${id}" ${st.checks.has(id) ? 'checked' : ''} ${off ? 'disabled' : ''}>
                  <span><b>${esc(name)}</b><small>${esc(off ? 'غير متاح: ثبّت Nmap من nmap.org ثم أعد تشغيل درع' : CHECK_INFO[id].desc)}</small></span><span class="tag">${esc(id === 'nmap' && meta.nmap ? 'v' + meta.nmap.version : CHECK_INFO[id].tag)}</span></label>`;
                  }
                )
                .join('')}
            </div>
          </section>

          <section class="card">
            <h2>3. الجدولة والإعدادات</h2>
            <div class="grid-3">
              <div class="field"><label for="schedule">التكرار</label>
                <select class="select" id="schedule"><option value="none">مرة واحدة الآن</option><option value="daily">الآن ثم يومياً</option><option value="weekly">الآن ثم أسبوعياً</option><option value="monthly">الآن ثم شهرياً</option></select></div>
              <div class="field"><label for="intensity">شدة الفحص</label>
                <select class="select" id="intensity"><option value="balanced">متوازنة (موصى بها)</option><option value="gentle">لطيفة — أقل تأثيراً على الخادم</option></select></div>
            </div>
          </section>
        </div>

        <aside class="card summary" aria-label="ملخص الفحص">
          <h2 style="font-size:18px">ملخص الفحص</h2>
          <dl id="sum"></dl>
          <div class="divider"></div>
          <div class="warn">${icon.warn}<span>افحص فقط الأنظمة التي تملكها أو لديك إذن كتابي بفحصها. الفحص غير المصرّح به قد يخالف الأنظمة المحلية.</span></div>
          <label class="ack"><input type="checkbox" id="auth"><span>أُقرّ بأنني مخوّل بإجراء هذا الفحص على الهدف المحدد.</span></label>
          <span class="field-error" id="form-err" role="alert" hidden></span>
          <button type="submit" class="btn btn-primary" id="start" style="min-height:50px;font-size:16px" disabled>${icon.play} بدء الفحص</button>
        </aside>
      </form>`;

    const form = $('#scan-form');
    const targetEl = $('#target');

    function sync() {
      st.target = targetEl.value.trim();
      $('#sum').innerHTML = `
        <div><dt>الهدف</dt><dd class="mono ltr" style="font-size:13px">${esc(st.target || '—')}</dd></div>
        <div><dt>نوع الفحص</dt><dd>${esc(meta.types[st.type].name)}</dd></div>
        <div><dt>عدد الفحوصات</dt><dd>${st.checks.size} من ${Object.keys(meta.checks).length}</dd></div>
        <div><dt>المدة التقديرية</dt><dd>${esc(TYPE_INFO[st.type].time)}</dd></div>
        <div><dt>التنفيذ</dt><dd>${esc($('#schedule').selectedOptions[0].textContent)}</dd></div>`;
      const steps = $('#steps').children;
      steps[0].classList.toggle('on', !!st.target);
      steps[1].classList.toggle('on', !!st.target && st.checks.size > 0);
      steps[2].classList.toggle('on', st.authorized);
      $('#start').disabled = !(st.target && st.checks.size && st.authorized) || st.busy;
    }

    view.querySelectorAll('.type-card').forEach((b) =>
      b.addEventListener('click', () => {
        st.type = b.dataset.type;
        st.checks = new Set(meta.types[st.type].checks);
        view.querySelectorAll('.type-card').forEach((x) => x.setAttribute('aria-checked', String(x === b)));
        view.querySelectorAll('[data-check]').forEach((c) => (c.checked = st.checks.has(c.dataset.check)));
        sync();
      })
    );
    view.querySelectorAll('[data-check]').forEach((c) =>
      c.addEventListener('change', () => {
        c.checked ? st.checks.add(c.dataset.check) : st.checks.delete(c.dataset.check);
        sync();
      })
    );
    targetEl.addEventListener('input', () => {
      targetEl.removeAttribute('aria-invalid');
      $('#target-err').hidden = true;
      sync();
    });
    $('#schedule').addEventListener('change', sync);
    $('#auth').addEventListener('change', (e) => {
      st.authorized = e.target.checked;
      sync();
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if ($('#start').disabled) return;
      st.busy = true;
      sync();
      $('#start').innerHTML = 'جارٍ البدء…';
      $('#form-err').hidden = true;
      try {
        const scan = await api('/api/scans', {
          method: 'POST',
          body: { target: st.target, type: st.type, checks: [...st.checks], schedule: $('#schedule').value, intensity: $('#intensity').value, authorized: true }
        });
        toast('بدأ الفحص ' + scan.id);
        location.hash = '#/report/' + scan.id;
      } catch (ex) {
        st.busy = false;
        $('#start').innerHTML = icon.play + ' بدء الفحص';
        if (/الهدف|النطاق|صيغة|عنوان/.test(ex.message)) {
          targetEl.setAttribute('aria-invalid', 'true');
          $('#target-err').textContent = ex.message;
          $('#target-err').hidden = false;
          targetEl.focus();
        } else {
          $('#form-err').textContent = ex.message;
          $('#form-err').hidden = false;
        }
        sync();
      }
    });
    sync();
    if (!st.target) targetEl.focus();
  }

  /* ------------------------------ التقرير ------------------------------ */

  const reportState = { id: null, sel: null, filter: 'all' };

  async function renderReport(id, alive, params) {
    if (reportState.id !== id) {
      reportState.id = id;
      reportState.sel = params.get('f');
      reportState.filter = 'all';
    }
    const s = await api('/api/scans/' + encodeURIComponent(id));
    if (!alive()) return;

    const head = `
      <div class="page-head">
        <div>
          <nav class="crumbs" aria-label="مسار التنقل"><a href="#/scans">الفحوصات</a><span aria-hidden="true">‹</span><span class="mono">${esc(s.id)}</span></nav>
          <h1 style="display:flex;flex-wrap:wrap;align-items:center;gap:12px">تقرير فحص <span class="mono ltr" style="font-size:22px;font-weight:500;color:var(--text-2)">${esc(s.host)}</span></h1>
          <p>${esc(s.typeName)} · ${s.status === 'done' ? `اكتمل ${esc(fmtDate(s.finishedAt))} · استغرق ${esc(fmtDur(s.durationMs))} · ${nf.format(s.requests || 0)} طلباً` : esc(SCAN_STATUS[s.status])}${s.ip ? ` · <span class="mono ltr">${esc(s.ip)}</span>` : ''}</p>
        </div>
        <div class="actions">
          ${s.status === 'done' || s.status === 'failed' ? `<button type="button" class="btn" id="rescan">${icon.redo} إعادة الفحص</button>` : ''}
          ${s.status === 'done' ? `<button type="button" class="btn" id="json">${icon.down} JSON</button><button type="button" class="btn btn-primary" id="pdf">${icon.down} تصدير PDF</button>` : ''}
          ${s.status !== 'running' ? `<button type="button" class="btn btn-danger icon-btn" id="del" aria-label="حذف الفحص" title="حذف الفحص">${icon.trash}</button>` : ''}
        </div>
      </div>`;

    if (s.status === 'queued' || s.status === 'running') {
      const order = (meta.order || []).filter((c) => s.checks.includes(c));
      const curIdx = order.findIndex((c) => meta.checks[c] === s.step);
      view.innerHTML =
        head +
        `<section class="card progress-card">
          <div style="display:flex;align-items:center;gap:18px">
            <div class="radar" aria-hidden="true"></div>
            <div style="flex:1;min-width:0"><h2 style="font-size:20px">${s.status === 'queued' ? 'الفحص في قائمة الانتظار…' : 'جارٍ الفحص: ' + esc(s.step || 'التحضير')}</h2>
            <p class="muted" style="margin:4px 0 0">يمكنك مغادرة هذه الصفحة، سيستمر الفحص في الخادم.</p></div>
            <b class="mono" style="font-size:28px;color:var(--accent)">${s.progress || 0}%</b>
          </div>
          <div class="bar"><i style="width:${Math.max(2, s.progress || 0)}%"></i></div>
          <ol class="step-list">${order
            .map((c, i) => `<li class="${curIdx > i || s.progress === 100 ? 'done' : curIdx === i ? 'now' : ''}">${curIdx > i ? icon.check : `<span class="dot" style="background:${curIdx === i ? 'var(--accent)' : '#3a4a5c'}"></span>`}${esc(meta.checks[c])}</li>`)
            .join('')}</ol>
        </section>`;
      bindReportActions(s);
      poll = setTimeout(() => alive() && renderReport(id, alive, params), 1500);
      return;
    }

    if (s.status === 'failed') {
      view.innerHTML = head + `<div class="card empty"><span class="alert-icon pill-c" style="width:48px;height:48px">${icon.alert}</span><h2>فشل الفحص</h2><p>${esc(s.error)}</p></div>`;
      bindReportActions(s);
      return;
    }

    const findings = s.findings;
    const c = { c: 0, h: 0, m: 0, l: 0, i: 0 };
    findings.forEach((f) => f.status === 'open' && c[f.sev]++);
    const shown = reportState.filter === 'all' ? findings : reportState.filter === 'closed' ? findings.filter((f) => f.status !== 'open') : findings.filter((f) => f.sev === reportState.filter && f.status === 'open');
    if (!findings.some((f) => f.id === reportState.sel)) reportState.sel = (findings.find((f) => f.sev !== 'i') || findings[0] || {}).id;
    const cur = findings.find((f) => f.id === reportState.sel);
    const C = 2 * Math.PI * 50;
    const delta = s.previousScore != null ? s.score - s.previousScore : null;

    view.innerHTML =
      head +
      `<section class="row">
        <div class="card gauge-card">
          <div class="gauge">
            <svg width="110" height="110" viewBox="0 0 120 120" role="img" aria-label="درجة الأمان ${s.score} من 100">
              <circle cx="60" cy="60" r="50" fill="none" stroke="#1F2C3A" stroke-width="12"/>
              <circle cx="60" cy="60" r="50" fill="none" stroke="${scoreColor(s.score)}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${(s.score / 100) * C} ${C}" transform="rotate(-90 60 60)"/>
            </svg>
            <div class="gauge-center"><b>${s.score}</b><span>من 100</span></div>
          </div>
          <div style="display:flex;flex-direction:column;gap:4px">
            <span class="muted" style="font-size:14px">درجة الأمان</span>
            <span class="${scoreClass(s.score)}" style="font-size:20px;font-weight:700">${scoreLabel(s.score)}</span>
            <span class="muted" style="font-size:13px">${delta == null ? 'أول فحص لهذا الهدف' : delta === 0 ? 'بدون تغيير عن الفحص السابق' : delta > 0 ? `تحسّن ${delta} نقطة عن الفحص السابق` : `انخفاض ${-delta} نقطة عن الفحص السابق`}</span>
          </div>
        </div>
        <div class="sev-grid">${['c', 'h', 'm', 'l', 'i'].map((k) => `<div class="sev-tile"><span style="color:var(--${k}-fg)">${SEV[k].label}</span><b>${c[k]}</b></div>`).join('')}</div>
      </section>
      ${s.intel ? `<section class="card">${intelHtml(s.intel)}</section>` : ''}
      ${s.components && s.components.length || s.services && s.services.length ? `<section class="card">${stackHtml(s)}</section>` : ''}

      <section class="row">
        <div class="card findings">
          <div class="card-head">
            <h2>النتائج (${findings.length})</h2>
            <div class="chips" role="group" aria-label="تصفية النتائج">
              ${[['all', 'الكل'], ['c', 'حرجة'], ['h', 'عالية'], ['m', 'متوسطة'], ['l', 'منخفضة'], ['i', 'معلومات'], ['closed', 'مغلقة']]
                .map(([k, l]) => `<button type="button" data-filter="${k}" aria-pressed="${reportState.filter === k}">${l}</button>`)
                .join('')}
            </div>
          </div>
          ${
            shown.length
              ? `<ul class="finding-list">${shown
                  .map(
                    (f) => `<li><button type="button" class="finding-btn ${f.status !== 'open' ? 'dim' : ''}" data-f="${esc(f.id)}" aria-pressed="${f.id === reportState.sel}">
                      ${sevBadge(f.sev)}<span class="f-text"><b>${esc(f.title)}</b><small>${esc(f.location)}</small></span>
                      ${f.status !== 'open' ? `<span class="pill pill-i">${STATUS[f.status]}</span>` : `<span class="f-cvss">${f.sev === 'i' ? '' : esc(f.cvss)}</span>`}</button></li>`
                  )
                  .join('')}</ul>`
              : '<p class="muted">لا توجد نتائج ضمن هذا التصنيف.</p>'
          }
        </div>
        ${cur ? detailHtml(cur) : `<div class="card detail">${emptyState('لا توجد ثغرات', 'لم يعثر الفحص على أي مشكلة.', '', '')}</div>`}
      </section>`;

    view.querySelectorAll('[data-filter]').forEach((b) =>
      b.addEventListener('click', () => {
        reportState.filter = b.dataset.filter;
        renderReport(id, alive, params);
      })
    );
    view.querySelectorAll('[data-f]').forEach((b) =>
      b.addEventListener('click', () => {
        reportState.sel = b.dataset.f;
        renderReport(id, alive, params).then(() => {
          if (matchMedia('(max-width: 980px)').matches) $('.detail').scrollIntoView({ behavior: 'smooth' });
        });
      })
    );
    view.querySelectorAll('[data-status]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/scans/${s.id}/findings/${reportState.sel}`, { method: 'PATCH', body: { status: b.dataset.status } });
          toast('تم تحديث حالة النتيجة');
          renderReport(id, alive, params);
        } catch (e) {
          toast(e.message, true);
        }
      })
    );
    bindCopyIp();
    $('#copy-ev') &&
      $('#copy-ev').addEventListener('click', () => navigator.clipboard.writeText(cur.evidence).then(() => toast('تم نسخ الدليل')));
    bindReportActions(s);
  }

  function detailHtml(f) {
    return `<article class="card detail" aria-label="تفاصيل النتيجة">
      <div style="display:flex;flex-direction:column;gap:10px">
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px">${sevBadge(f.sev)}<span class="pill pill-i">${STATUS[f.status]}</span><span class="mono muted" style="font-size:12px">${esc(f.id)}</span></div>
        <h2>${esc(f.title)}</h2>
      </div>
      <dl class="meta-grid">
        <div><dt>درجة CVSS (تقديرية)</dt><dd class="mono">${f.sev === 'i' ? '—' : esc(f.cvss)}</dd></div>
        <div><dt>التصنيف</dt><dd class="mono ltr">${esc(f.cwe)}</dd></div>
        <div><dt>الموقع</dt><dd class="mono ltr" style="font-size:13px">${esc(f.location)}</dd></div>
      </dl>
      <div><h3>الوصف</h3><p>${esc(f.desc)}</p></div>
      ${f.evidence ? `<div><div style="display:flex;justify-content:space-between;align-items:center"><h3>دليل الاكتشاف</h3><button type="button" class="btn btn-sm no-print" id="copy-ev">نسخ</button></div><pre class="evidence">${esc(f.evidence)}</pre></div>` : ''}
      ${f.fix ? `<div class="fix"><h3>${icon.check} التوصية للمعالجة</h3><p>${esc(f.fix)}</p></div>` : ''}
      ${f.cves && f.cves.length ? cveHtml(f.cves) : ''}
      ${
        f.sev === 'i'
          ? ''
          : `<div class="actions">${
              f.status === 'open'
                ? `<button type="button" class="btn btn-soft" data-status="fixed">تمت المعالجة</button><button type="button" class="btn" data-status="accepted">قبول الخطر</button><button type="button" class="btn" data-status="false_positive">إيجابية كاذبة</button>`
                : `<button type="button" class="btn" data-status="open">إعادة فتح</button>`
            }</div>`
      }
    </article>`;
  }

  function bindReportActions(s) {
    const r = $('#rescan');
    r &&
      r.addEventListener('click', async () => {
        r.disabled = true;
        try {
          const n = await api(`/api/scans/${s.id}/rescan`, { method: 'POST', body: {} });
          toast('بدأت إعادة الفحص');
          location.hash = '#/report/' + n.id;
        } catch (e) {
          toast(e.message, true);
          r.disabled = false;
        }
      });
    const p = $('#pdf');
    p && p.addEventListener('click', () => window.print());
    const j = $('#json');
    j &&
      j.addEventListener('click', async () => {
        const data = await api('/api/scans/' + s.id);
        const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = `dir3-${s.host}-${s.id}.json`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    const d = $('#del');
    d &&
      d.addEventListener('click', async () => {
        if (!confirm('حذف هذا الفحص ونتائجه نهائياً؟')) return;
        try {
          await api('/api/scans/' + s.id, { method: 'DELETE' });
          toast('تم حذف الفحص');
          location.hash = '#/scans';
        } catch (e) {
          toast(e.message, true);
        }
      });
  }


  /* ------------------------------ معلومات IP ------------------------------ */

  function flag(cc) {
    if (!/^[A-Z]{2}$/i.test(cc || '')) return '';
    return esc(cc.toUpperCase());
  }

  function intelHtml(intel) {
    const rows = intel.ips
      .map((x) => {
        const owner = x.rdap ? x.rdap.org || x.rdap.name : '';
        const country = (x.asn && x.asn.country) || (x.rdap && x.rdap.country) || '';
        return `<tr>
          <td><div style="display:flex;align-items:center;gap:8px"><span class="mono ltr" style="font-size:14px;font-weight:600">${esc(x.ip)}</span>
            <button type="button" class="btn btn-sm copy-ip no-print" data-ip="${esc(x.ip)}" aria-label="نسخ ${esc(x.ip)}">نسخ</button></div>
            <div class="muted" style="font-size:12px">IPv${x.version}${x.primary ? ' · العنوان المفحوص' : ''}${x.private ? ' · شبكة داخلية' : ''}</div></td>
          <td class="mono ltr" style="font-size:12px;text-align:right">${esc(x.ptr && x.ptr.length ? x.ptr.join(', ') : '—')}</td>
          <td>${x.asn ? `<span class="mono">AS${esc(x.asn.asn)}</span><div style="font-size:12px;color:var(--text-2)">${esc(x.asn.name)}</div>` : '<span class="muted">—</span>'}</td>
          <td>${owner ? esc(owner) : '<span class="muted">—</span>'}${x.rdap && x.rdap.handle ? `<div class="mono muted" style="font-size:11px">${esc(x.rdap.handle)}</div>` : ''}</td>
          <td class="mono ltr" style="font-size:12px;text-align:right">${esc((x.rdap && (x.rdap.cidr || x.rdap.range)) || (x.asn && x.asn.prefix) || '—')}</td>
          <td>${country ? `<span class="pill pill-i">${flag(country)}</span>` : '<span class="muted">—</span>'}</td>
          <td class="ltr" style="font-size:12px;text-align:right">${x.rdap && x.rdap.abuseEmail ? `<a href="mailto:${esc(x.rdap.abuseEmail)}">${esc(x.rdap.abuseEmail)}</a>` : '<span class="muted">—</span>'}</td>
        </tr>`;
      })
      .join('');
    return `
      <div class="card-head">
        <div><h2>معلومات IP والاستضافة</h2><span class="sub">${intel.ips.length} عنوان · <span class="mono ltr">${esc(intel.host)}</span></span></div>
        ${intel.cdn ? `<span class="pill pill-l">خلف ${esc(intel.cdn.name)}</span>` : '<span class="pill pill-i">اتصال مباشر — بدون CDN ظاهر</span>'}
      </div>
      ${intel.cdn ? `<div class="info-box" style="margin-bottom:14px">الموقع يعمل خلف ${esc(intel.cdn.name)}، لذا العناوين أدناه تخص شبكة المزوّد وليس الخادم الأصلي.</div>` : ''}
      <div class="table-wrap"><table>
        <thead><tr><th>عنوان IP</th><th>الاسم العكسي (PTR)</th><th>ASN</th><th>مالك الشبكة</th><th>النطاق</th><th>الدولة</th><th>بلاغات الإساءة</th></tr></thead>
        <tbody>${rows}</tbody></table></div>
      ${
        intel.nameservers || intel.mx
          ? `<dl class="meta-grid" style="margin-top:16px">
          ${intel.cname && intel.cname.length ? `<div><dt>CNAME</dt><dd class="mono ltr" style="font-size:13px">${esc(intel.cname.join(', '))}</dd></div>` : ''}
          <div><dt>خوادم الأسماء (NS)</dt><dd class="mono ltr" style="font-size:13px">${esc((intel.nameservers || []).join('\n') || '—')}</dd></div>
          <div><dt>خوادم البريد (MX)</dt><dd class="mono ltr" style="font-size:13px">${esc((intel.mx || []).join('\n') || '—')}</dd></div>
        </dl>`
          : ''
      }
      ${intel.errors && intel.errors.length ? `<p class="muted" style="font-size:12px;margin:12px 0 0">${esc(intel.errors.join(' · '))}</p>` : ''}`;
  }

  function stackHtml(s) {
    const comps = s.components || [];
    const svcs = s.services || [];
    return `
      <div class="card-head"><div><h2>الخدمات والمكونات المكتشفة</h2><span class="sub">${svcs.length} خدمة · ${comps.length} مكوّن بإصدار معروف</span></div></div>
      <div class="row">
        ${svcs.length ? `<div style="flex:1 1 320px;min-width:0"><div class="table-wrap"><table><thead><tr><th>المنفذ</th><th>الخدمة</th><th>اللافتة / الإصدار</th></tr></thead><tbody>
          ${svcs.map((x) => `<tr><td class="mono">${esc(x.port)}/${esc(x.proto)}</td><td>${esc(x.service)}</td><td class="mono ltr" style="font-size:12px;text-align:right">${esc(x.banner || '—')}</td></tr>`).join('')}
        </tbody></table></div></div>` : ''}
        ${comps.length ? `<div style="flex:1 1 320px;min-width:0"><div class="table-wrap"><table><thead><tr><th>المكوّن</th><th>الإصدار</th><th>المصدر</th></tr></thead><tbody>
          ${comps.map((x) => `<tr><td>${esc(x.label || x.product)}</td><td class="mono">${esc(x.version)}</td><td class="muted" style="font-size:12px">${esc(x.source || '')}</td></tr>`).join('')}
        </tbody></table></div></div>` : ''}
      </div>`;
  }

  const CVE_SEV = (n) => (n >= 9 ? 'c' : n >= 7 ? 'h' : n >= 4 ? 'm' : n > 0 ? 'l' : 'i');
  const pct = (x) => (x == null ? '—' : (x * 100).toFixed(x < 0.1 ? 2 : 1) + '%');

  function cveHtml(cves) {
    const kev = cves.filter((c) => c.kev).length;
    return `<div>
      <h3>الثغرات المعروفة (${cves.length})${kev ? ` · <span style="color:var(--c-fg)">${kev} مستغلة فعلياً</span>` : ''}</h3>
      <p class="muted" style="font-size:12px;margin-bottom:10px">المصادر: NVD (التفاصيل وCVSS) · CISA KEV (الاستغلال الفعلي) · FIRST EPSS (احتمال الاستغلال خلال 30 يوماً). الأوصاف بالإنجليزية كما وردت في المصدر.</p>
      <ul class="cve-list">${cves
        .map(
          (c) => `<li><details>
          <summary>
            <span class="sev pill-${CVE_SEV(c.cvss || 0)} mono">${c.cvss ?? '—'}</span>
            <span class="mono ltr" style="font-weight:600">${esc(c.id)}</span>
            ${c.kev ? `<span class="pill pill-c">مستغلة فعلياً${c.kev.ransomware ? ' · فدية' : ''}</span>` : ''}
            ${c.exploitRef ? '<span class="pill pill-h">يوجد استغلال منشور</span>' : ''}
            <span class="cve-epss" title="احتمال الاستغلال (EPSS)">EPSS ${pct(c.epss)}</span>
          </summary>
          <div class="cve-body">
            <p class="ltr" style="text-align:left">${esc(c.description)}</p>
            <dl class="meta-grid">
              <div><dt>CVSS ${esc(c.cvssVersion || '')}</dt><dd class="mono ltr" style="font-size:12px">${esc(c.vector || '—')}</dd></div>
              <div><dt>CWE</dt><dd class="mono">${esc(c.cwe || '—')}</dd></div>
              <div><dt>تاريخ النشر</dt><dd>${esc(c.published ? c.published.slice(0, 10) : '—')}</dd></div>
              <div><dt>EPSS (الترتيب المئوي)</dt><dd class="mono">${pct(c.epss)} (${c.epssPercentile != null ? Math.round(c.epssPercentile * 100) : '—'})</dd></div>
            </dl>
            ${c.kev ? `<div class="warn" style="margin-top:12px"><span><b>CISA KEV:</b> أُضيفت ${esc(c.kev.added)} — ${esc(c.kev.action || '')}</span></div>` : ''}
            <div class="cve-links">
              <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">NVD</a>
              <a href="https://www.cve.org/CVERecord?id=${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">CVE.org</a>
              ${(c.references || []).filter((r) => /^https?:\/\//.test(r.url)).slice(0, 4).map((r) => `<a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer" class="ltr">${esc(new URL(r.url).hostname)}${r.tags.includes('Patch') ? ' (ترقيع)' : r.tags.includes('Exploit') ? ' (استغلال)' : ''}</a>`).join('')}
            </div>
          </div>
        </details></li>`
        )
        .join('')}</ul></div>`;
  }

  function bindCopyIp() {
    view.querySelectorAll('.copy-ip').forEach((b) => b.addEventListener('click', () => navigator.clipboard.writeText(b.dataset.ip).then(() => toast('تم نسخ ' + b.dataset.ip))));
  }

  /* ------------------------------ صفحة كشف IP ------------------------------ */

  async function renderIp(alive, params) {
    const q = params.get('q') || '';
    view.innerHTML = `
      <div class="page-head"><div><h1>كشف IP</h1><p>اعرض كل عناوين IP للنطاق، الاسم العكسي، رقم ASN، مالك الشبكة، الدولة، ومزوّد CDN/WAF.</p></div></div>
      <form class="card" id="ip-form" style="display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end">
        <div class="field" style="flex:1 1 320px"><label for="ip-q">النطاق أو عنوان IP</label>
          <input class="input ltr" id="ip-q" dir="ltr" placeholder="example.com" value="${esc(q)}" autocomplete="off" spellcheck="false" required></div>
        <button class="btn btn-primary" type="submit" style="min-height:48px">كشف</button>
      </form>
      <div id="ip-out"></div>`;
    $('#ip-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const v = $('#ip-q').value.trim();
      if (v) location.hash = '#/ip?q=' + encodeURIComponent(v);
    });
    if (!q) return $('#ip-q').focus();
    const out = $('#ip-out');
    out.innerHTML = '<div class="skeleton"></div>';
    try {
      const intel = await api('/api/ip?target=' + encodeURIComponent(q));
      if (!alive()) return;
      out.innerHTML = `<section class="card">${intelHtml(intel)}</section>
        <div class="actions" style="margin-top:16px"><a class="btn btn-primary" href="#/new?target=${encodeURIComponent(q)}">فحص هذا الهدف أمنياً</a></div>`;
      bindCopyIp();
    } catch (e) {
      if (alive()) out.innerHTML = `<div class="card empty"><h2>تعذّر الكشف</h2><p>${esc(e.message)}</p></div>`;
    }
  }

  /* ------------------------------ قائمة الفحوصات ------------------------------ */

  async function renderScans(alive) {
    const scans = await api('/api/scans');
    if (!alive()) return;
    view.innerHTML = `
      <div class="page-head"><div><h1>الفحوصات</h1><p>${scans.length} فحص</p></div><a href="#/new" class="btn btn-primary">فحص جديد</a></div>
      ${
        scans.length
          ? `<div class="card"><div class="table-wrap"><table>
        <thead><tr><th>المعرّف</th><th>الهدف</th><th>النوع</th><th>الحالة</th><th>الدرجة</th><th>النتائج</th><th>التاريخ</th></tr></thead>
        <tbody>${scans
          .map(
            (s) => `<tr class="click" data-href="#/report/${esc(s.id)}">
            <td class="mono" style="font-size:12px;color:var(--faint)">${esc(s.id)}</td>
            <td><a class="target-link ltr" href="#/report/${esc(s.id)}">${esc(s.host)}</a></td>
            <td style="white-space:nowrap;color:var(--text-2)">${esc(s.typeName)}${s.origin && s.origin.startsWith('schedule') ? ' <span class="pill pill-l">مجدول</span>' : ''}</td>
            <td style="min-width:150px">${statusCell(s)}</td>
            <td><span class="score ${scoreClass(s.score)}">${s.score ?? '—'}</span></td>
            <td>${s.status === 'done' ? countsHtml(s.counts) : '<span class="muted">—</span>'}</td>
            <td style="white-space:nowrap;color:var(--faint);font-size:13px">${esc(fmtDate(s.createdAt))}</td></tr>`
          )
          .join('')}</tbody></table></div></div>`
          : emptyState('لا توجد فحوصات بعد', 'ابدأ بفحص أول هدف لك.', '#/new', 'فحص جديد')
      }`;
    bindRows();
    if (scans.some((s) => s.status === 'running' || s.status === 'queued')) poll = setTimeout(() => alive() && renderScans(alive), 2500);
  }

  /* ------------------------------ الأصول ------------------------------ */

  const EVERY_LABEL = { daily: 'يومياً', weekly: 'أسبوعياً', monthly: 'شهرياً' };

  async function renderAssets(alive) {
    const assets = await api('/api/assets');
    if (!alive()) return;
    view.innerHTML = `
      <div class="page-head"><div><h1>الأصول</h1><p>${assets.length} أصل تمت إضافته عبر الفحوصات</p></div><a href="#/new" class="btn btn-primary">إضافة أصل</a></div>
      ${
        assets.length
          ? `<div class="asset-grid">${assets
              .map(
                (a) => `<div class="card asset">
                <div class="asset-top"><div style="display:flex;flex-direction:column;gap:2px;min-width:0"><b>${esc(a.host)}</b><span class="mono muted ltr" style="font-size:12px">${esc(a.ip || '')}</span>${a.asn ? `<span class="muted" style="font-size:12px">${esc(a.asn)}${a.country ? ' · ' + esc(a.country) : ''}</span>` : ''}${a.cdn ? `<span><span class="pill pill-l">${esc(a.cdn)}</span></span>` : ''}</div>
                <span class="score ${scoreClass(a.score)}" style="font-size:28px">${a.score ?? '—'}</span></div>
                ${countsHtml(a.counts)}
                <div class="muted" style="font-size:13px">${a.scans} فحص · آخر فحص ${esc(ago(a.lastScanAt))}${a.schedule ? ` · <span class="pill pill-l">مجدول ${EVERY_LABEL[a.schedule.every]}</span>` : ''}</div>
                <div class="actions">
                  ${a.lastScanId ? `<a class="btn btn-sm" href="#/report/${esc(a.lastScanId)}">آخر تقرير</a>` : ''}
                  <a class="btn btn-sm" href="#/new?target=${encodeURIComponent(a.target)}">فحص جديد</a>
                  ${a.schedule ? `<button type="button" class="btn btn-sm btn-danger" data-unsched="${esc(a.schedule.id)}">إلغاء الجدولة</button>` : ''}
                </div></div>`
              )
              .join('')}</div>`
          : emptyState('لا توجد أصول', 'تُضاف الأصول تلقائياً عند فحصها.', '#/new', 'فحص جديد')
      }`;
    view.querySelectorAll('[data-unsched]').forEach((b) =>
      b.addEventListener('click', async () => {
        await api('/api/schedules/' + b.dataset.unsched, { method: 'DELETE' }).catch((e) => toast(e.message, true));
        toast('تم إلغاء الجدولة');
        renderAssets(alive);
      })
    );
  }

  /* ------------------------------ الثغرات ------------------------------ */

  async function renderFindings(alive, params) {
    const sev = params.get('sev') || '';
    const q = params.get('q') || '';
    $('#q').value = q;
    const list = await api('/api/findings?' + new URLSearchParams({ sev, q }));
    if (!alive()) return;
    const link = (s) => '#/findings?' + new URLSearchParams({ ...(s ? { sev: s } : {}), ...(q ? { q } : {}) });
    view.innerHTML = `
      <div class="page-head"><div><h1>الثغرات المفتوحة</h1><p>${list.length} نتيجة من آخر فحص لكل أصل${q ? ` · بحث: «${esc(q)}»` : ''}</p></div>
        <div class="chips" role="group" aria-label="تصفية حسب الخطورة">${[['', 'الكل'], ['c', 'حرجة'], ['h', 'عالية'], ['m', 'متوسطة'], ['l', 'منخفضة']]
          .map(([k, l]) => `<button type="button" data-go="${esc(link(k))}" aria-pressed="${sev === k}">${l}</button>`)
          .join('')}</div></div>
      ${
        list.length
          ? `<div class="card"><div class="table-wrap"><table>
        <thead><tr><th>الخطورة</th><th>الثغرة</th><th>الأصل</th><th>CVSS</th><th>CWE</th><th>اكتُشفت</th></tr></thead>
        <tbody>${list
          .map(
            (f) => `<tr class="click" data-href="#/report/${esc(f.scanId)}?f=${esc(f.id)}">
            <td>${sevBadge(f.sev)}</td>
            <td><a href="#/report/${esc(f.scanId)}?f=${esc(f.id)}" style="color:var(--text);text-decoration:none;font-weight:600">${esc(f.title)}</a><div class="mono muted ltr" style="font-size:12px;text-align:right">${esc(f.location)}</div></td>
            <td class="mono ltr" style="font-size:13px;text-align:right">${esc(f.host)}</td>
            <td class="mono">${esc(f.cvss)}</td><td class="mono ltr" style="font-size:13px;text-align:right">${esc(f.cwe)}</td>
            <td style="white-space:nowrap;color:var(--faint);font-size:13px">${esc(ago(f.at))}</td></tr>`
          )
          .join('')}</tbody></table></div></div>`
          : emptyState('لا توجد ثغرات مطابقة', q || sev ? 'جرّب تغيير معايير البحث أو التصفية.' : 'لا توجد ثغرات مفتوحة في أصولك.', '', '')
      }`;
    view.querySelectorAll('[data-go]').forEach((b) => b.addEventListener('click', () => (location.hash = b.dataset.go)));
    bindRows();
  }

  /* ------------------------------ البدء ------------------------------ */

  route();
  // تحديث عدّاد الثغرات الحرجة في القائمة
  api('/api/stats?range=7')
    .then((s) => updateNavCount(s.openCritical))
    .catch(() => {});
})();
