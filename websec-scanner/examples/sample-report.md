# تقرير الفحص الأمني — http://demo-shop.local/

- **التاريخ:** 2026-11-26T10:33:41+00:00
- **الدرجة:** 0/100 — **التقدير: F** (حرج — توجد ثغرات خطيرة تتطلب تدخلاً فورياً)
- **الصفحات المفحوصة:** 4 — **عدد الطلبات:** 51 — **المدة:** 0.1 ث — **الفحص النشط:** مفعّل

## الملخص التنفيذي

تم فحص 4 صفحة باستخدام 51 طلباً، واكتُشفت 25 ملاحظة أمنية (2 حرجة، 4 عالية، 6 متوسطة، 8 منخفضة، 5 معلوماتية). الدرجة الأمنية 0/100 بتقدير F. توجد 6 ثغرة حرجة/عالية الخطورة يجب إصلاحها أولاً وفق المهل الموضّحة في خطة الإصلاح، لأنها قد تؤدي إلى تسريب بيانات أو اختراق الحسابات.

| الخطورة | العدد |
|---|---|
| حرجة | 2 |
| عالية | 4 |
| متوسطة | 6 |
| منخفضة | 8 |
| معلوماتية | 5 |

## خطة الإصلاح ذات الأولوية

| # | الثغرة | الخطورة | الجهد | المهلة المقترحة | تم |
|---|---|---|---|---|---|
| 1 | ملف متغيرات البيئة .env مكشوف | حرجة | منخفض | فوراً (خلال 24 ساعة) | ☐ |
| 2 | مستودع Git مكشوف للعامة (.git) | حرجة | منخفض | فوراً (خلال 24 ساعة) | ☐ |
| 3 | إعداد CORS خطير: يعكس أي Origin مع السماح بالاعتمادات | عالية | متوسط | خلال 7 أيام | ☐ |
| 4 | نموذج يرسل بيانات حساسة عبر اتصال غير مشفّر | عالية | منخفض | خلال 7 أيام | ☐ |
| 5 | احتمال ثغرة XSS منعكسة (Reflected XSS) | عالية | متوسط | خلال 7 أيام | ☐ |
| 6 | احتمال ثغرة حقن SQL (ظهور خطأ قاعدة بيانات) | عالية | متوسط | خلال 7 أيام | ☐ |
| 7 | طرق HTTP خطرة مفعّلة (TRACE / PUT / DELETE) | متوسطة | منخفض | خلال 30 يوماً | ☐ |
| 8 | لا توجد حماية من هجمات Clickjacking | متوسطة | منخفض | خلال 30 يوماً | ☐ |
| 9 | سياسة أمان المحتوى (CSP) غير موجودة | متوسطة | مرتفع | خلال 30 يوماً | ☐ |
| 10 | مكتبة JavaScript قديمة ذات ثغرات معروفة | متوسطة | متوسط | خلال 30 يوماً | ☐ |
| 11 | عرض محتويات المجلدات مفعّل (Directory Listing) | متوسطة | منخفض | خلال 30 يوماً | ☐ |
| 12 | ملفات تعريف ارتباط بدون الخاصية HttpOnly | متوسطة | منخفض | خلال 30 يوماً | ☐ |
| 13 | نموذج POST بدون رمز حماية CSRF ظاهر | منخفضة | متوسط | خلال 90 يوماً | ☐ |
| 14 | ترويسة Referrer-Policy غير موجودة | منخفضة | منخفض | خلال 90 يوماً | ☐ |
| 15 | ترويسة X-Content-Type-Options غير موجودة | منخفضة | منخفض | خلال 90 يوماً | ☐ |
| 16 | سكربتات خارجية بدون فحص سلامة (SRI) | منخفضة | منخفض | خلال 90 يوماً | ☐ |
| 17 | تعليقات HTML تحتوي على معلومات حساسة | منخفضة | منخفض | خلال 90 يوماً | ☐ |
| 18 | كشف نوع وإصدار برنامج الخادم | منخفضة | منخفض | خلال 90 يوماً | ☐ |
| 19 | كشف التقنية المستخدمة عبر X-Powered-By | منخفضة | منخفض | خلال 90 يوماً | ☐ |
| 20 | ملفات تعريف ارتباط بدون الخاصية SameSite | منخفضة | منخفض | خلال 90 يوماً | ☐ |
| 21 | ملف security.txt غير موجود | معلوماتية | منخفض | عند المراجعة القادمة | ☐ |
| 22 | ترويسة Permissions-Policy غير موجودة | معلوماتية | منخفض | عند المراجعة القادمة | ☐ |
| 23 | عناوين بريد إلكتروني ظاهرة في الصفحات | معلوماتية | منخفض | عند المراجعة القادمة | ☐ |
| 24 | ملف robots.txt يكشف مسارات حساسة | معلوماتية | منخفض | عند المراجعة القادمة | ☐ |
| 25 | حقل كلمة مرور بدون تحديد autocomplete | معلوماتية | منخفض | عند المراجعة القادمة | ☐ |

## تفاصيل الثغرات وطرق الإصلاح

### 1. ملف متغيرات البيئة .env مكشوف

**الخطورة:** حرجة — **الفئة:** ملفات حساسة مكشوفة — **الثقة:** مؤكد — **CWE-538** — **OWASP:** A05:2021 – Security Misconfiguration

ملف .env يحتوي عادةً على كلمات مرور قاعدة البيانات ومفاتيح API وأسرار التطبيق، وهو متاح للتنزيل.

**المواقع المتأثرة:**

- `http://demo-shop.local/.env`

**الدليل:**

```text
/.env → HTTP 200: APP_KEY=**** ⏎ DB_PASSWORD=**** ⏎ DB_HOST=**** ⏎ 
```

**خطوات الإصلاح:**

1. احجب الوصول إلى الملف فوراً من إعدادات الخادم.
2. انقل الملف خارج المجلد العام (document root).
3. غيّر جميع الأسرار الموجودة في الملف (كلمات مرور، مفاتيح، APP_KEY) لأنها تُعدّ مسرّبة.

_nginx:_

```
location ~ /\.env { deny all; return 404; }
```

_apache (.htaccess):_

```
<Files ".env">
    Require all denied
</Files>
```

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html>

### 2. مستودع Git مكشوف للعامة (.git)

**الخطورة:** حرجة — **الفئة:** ملفات حساسة مكشوفة — **الثقة:** مؤكد — **CWE-527** — **OWASP:** A05:2021 – Security Misconfiguration

مجلد .git متاح عبر الويب، ويمكن لأي شخص تنزيل الشيفرة المصدرية كاملة بتاريخها، بما فيها كلمات المرور ومفاتيح API التي رُفعت يوماً ما.

**المواقع المتأثرة:**

- `http://demo-shop.local/.git/HEAD`

**الدليل:**

```text
/.git/HEAD → HTTP 200: ref: refs/heads/main ⏎ 
```

**خطوات الإصلاح:**

1. امنع الوصول إلى أي مسار يبدأ بنقطة (.git, .svn, .env ...) من إعدادات الخادم فوراً.
2. لا تنشر مجلد .git على خادم الإنتاج؛ استخدم عملية نشر تنسخ الملفات المبنية فقط.
3. اعتبر كل الأسرار الموجودة في المستودع مسرّبة: غيّر كلمات المرور ومفاتيح API.
4. راجع سجلات الخادم لمعرفة إن كان أحد قد نزّل المجلد.

_nginx:_

```
location ~ /\.(?!well-known) {
    deny all;
    return 404;
}
```

_apache:_

```
<DirectoryMatch "/\.(git|svn|hg)">
    Require all denied
</DirectoryMatch>
```

**مراجع:** <https://github.com/internetwache/GitTools> · <https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html>

### 3. إعداد CORS خطير: يعكس أي Origin مع السماح بالاعتمادات

**الخطورة:** عالية — **الفئة:** التحكم في الوصول — **الثقة:** مؤكد — **CWE-942** — **OWASP:** A01:2021 – Broken Access Control

الخادم يعيد قيمة Origin المرسلة كما هي في Access-Control-Allow-Origin مع Access-Control-Allow-Credentials: true، فيستطيع أي موقع خبيث قراءة بيانات المستخدم المسجّل دخوله.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
Origin: https://websec-scanner-probe.invalid → Access-Control-Allow-Origin: https://websec-scanner-probe.invalid; Allow-Credentials: true
```

**خطوات الإصلاح:**

1. استخدم قائمة بيضاء ثابتة من النطاقات المسموح بها وقارن Origin بها مطابقةً تامة.
2. لا تعكس قيمة Origin تلقائياً، ولا تقبل null.
3. فعّل Allow-Credentials فقط للنطاقات الموثوقة التي تحتاجها.

_express (cors):_

```
const allowed = ['https://app.example.com'];
app.use(cors({
  origin: (origin, cb) => cb(null, allowed.includes(origin)),
  credentials: true,
}));
```

_nginx:_

```
map $http_origin $cors_ok {
    default "";
    "https://app.example.com" $http_origin;
}
add_header Access-Control-Allow-Origin $cors_ok always;
```

**مراجع:** <https://portswigger.net/web-security/cors> · <https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing>

### 4. نموذج يرسل بيانات حساسة عبر اتصال غير مشفّر

**الخطورة:** عالية — **الفئة:** التشفير والنقل — **الثقة:** مؤكد — **CWE-319** — **OWASP:** A02:2021 – Cryptographic Failures

نموذج (غالباً يحتوي على كلمة مرور) يُرسل بياناته عبر HTTP، فيمكن اعتراض بيانات الدخول.

**المواقع المتأثرة:**

- `http://demo-shop.local/login`

**الدليل:**

```text
form action=http://demo-shop.local/login (يحتوي حقل كلمة مرور)
```

**خطوات الإصلاح:**

1. اجعل صفحة النموذج وعنوان action يستخدمان HTTPS حصراً.

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html>

### 5. احتمال ثغرة XSS منعكسة (Reflected XSS)

**الخطورة:** عالية — **الفئة:** الحقن — **الثقة:** محتمل — **CWE-79** — **OWASP:** A03:2021 – Injection

قيمة مُدخلة في معامل URL ظهرت في الصفحة دون ترميز للأحرف الخاصة (< > ")، ما قد يسمح بحقن سكربت يُنفَّذ في متصفح الضحية. تحتاج النتيجة إلى تحقق يدوي.

**المواقع المتأثرة:**

- `http://demo-shop.local/search?q=shoes`

**الدليل:**

```text
المعامل «q»: القيمة 'shoes"><b>wsx57505e9d</b>' ظهرت دون ترميز في الاستجابة
```

**خطوات الإصلاح:**

1. رمّز كل مُخرَج حسب سياقه (HTML, attribute, JavaScript, URL) باستخدام دوال الترميز في إطار العمل.
2. استخدم محرك قوالب يرمّز تلقائياً (Twig, Blade, Jinja2, React) وتجنّب الإخراج الخام (|raw, {!! !!}, dangerouslySetInnerHTML).
3. تحقق من المدخلات بقوائم بيضاء، وفعّل CSP كطبقة دفاع إضافية.

_php:_

```
echo htmlspecialchars($_GET['q'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
```

_javascript:_

```
element.textContent = userInput;   // بدلاً من innerHTML
```

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html>

### 6. احتمال ثغرة حقن SQL (ظهور خطأ قاعدة بيانات)

**الخطورة:** عالية — **الفئة:** الحقن — **الثقة:** محتمل — **CWE-89** — **OWASP:** A03:2021 – Injection

إضافة علامة اقتباس إلى معامل في الرابط أدّت إلى ظهور رسالة خطأ من قاعدة البيانات، ما يدل على أن المدخل يُدمج مباشرة في استعلام SQL. تحتاج النتيجة إلى تحقق يدوي.

**المواقع المتأثرة:**

- `http://demo-shop.local/product?id=5`

**الدليل:**

```text
المعامل «id» + ' ← You have an error in your SQL syntax
```

**خطوات الإصلاح:**

1. استخدم الاستعلامات المُعدّة مسبقاً (Prepared Statements / Parameterized Queries) في كل الاستعلامات.
2. لا تبنِ الاستعلامات بدمج النصوص، واستخدم ORM حيث أمكن.
3. امنح حساب قاعدة البيانات أقل الصلاحيات الممكنة، وعطّل عرض أخطاء قاعدة البيانات للمستخدم.

_php (PDO):_

```
$stmt = $pdo->prepare('SELECT * FROM products WHERE id = ?');
$stmt->execute([$_GET['id']]);
```

_python:_

```
cursor.execute("SELECT * FROM products WHERE id = %s", (product_id,))
```

_node (pg):_

```
await client.query('SELECT * FROM products WHERE id = $1', [id]);
```

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>

### 7. طرق HTTP خطرة مفعّلة (TRACE / PUT / DELETE)

**الخطورة:** متوسطة — **الفئة:** إعدادات الخادم — **الثقة:** مؤكد — **CWE-650** — **OWASP:** A05:2021 – Security Misconfiguration

تفعيل TRACE قد يسمح بهجمات Cross-Site Tracing، وتفعيل PUT/DELETE على الخادم دون حاجة قد يسمح برفع أو حذف ملفات.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
Allow: GET, POST, OPTIONS, PUT, DELETE, TRACE
```

**خطوات الإصلاح:**

1. اسمح فقط بالطرق التي يحتاجها التطبيق (GET, POST, HEAD عادةً) وعطّل TRACE.

_nginx:_

```
if ($request_method !~ ^(GET|HEAD|POST)$) {
    return 405;
}
```

_apache:_

```
TraceEnable off
```

**مراجع:** <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods>

### 8. لا توجد حماية من هجمات Clickjacking

**الخطورة:** متوسطة — **الفئة:** ترويسات الأمان — **الثقة:** مؤكد — **CWE-1021** — **OWASP:** A05:2021 – Security Misconfiguration

لا توجد ترويسة X-Frame-Options ولا توجيه frame-ancestors في CSP، فيمكن تضمين الموقع داخل iframe في موقع خبيث وخداع المستخدم للنقر على أزرار مخفية.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**خطوات الإصلاح:**

1. أضف X-Frame-Options: DENY (أو SAMEORIGIN إذا كنت تضمّن صفحاتك داخل موقعك).
2. يُفضَّل أيضاً إضافة frame-ancestors 'self' إلى CSP.

_nginx:_

```
add_header X-Frame-Options "SAMEORIGIN" always;
```

_apache:_

```
Header always set X-Frame-Options "SAMEORIGIN"
```

_express (helmet):_

```
app.use(helmet.frameguard({ action: 'sameorigin' }));
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options> · <https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html>

### 9. سياسة أمان المحتوى (CSP) غير موجودة

**الخطورة:** متوسطة — **الفئة:** ترويسات الأمان — **الثقة:** مؤكد — **CWE-1021** — **OWASP:** A05:2021 – Security Misconfiguration

Content-Security-Policy هي خط الدفاع الأقوى ضد هجمات XSS وحقن المحتوى؛ غيابها يعني أن أي سكربت محقون سيُنفَّذ بلا قيود.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**خطوات الإصلاح:**

1. ابدأ بسياسة في وضع المراقبة Content-Security-Policy-Report-Only لجمع المخالفات دون كسر الموقع.
2. حدّد المصادر المسموحة صراحةً (default-src 'self') وأضف النطاقات الخارجية المطلوبة فقط.
3. تجنّب 'unsafe-inline' و 'unsafe-eval'؛ استخدم nonce أو hash للسكربتات المضمّنة.
4. بعد استقرار السياسة، حوّلها إلى ترويسة Content-Security-Policy الفعلية.

_nginx:_

```
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" always;
```

_apache:_

```
Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
```

_express (helmet):_

```
app.use(helmet.contentSecurityPolicy({
  directives: { defaultSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'self'"] }
}));
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy> · <https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html> · <https://csp-evaluator.withgoogle.com/>

### 10. مكتبة JavaScript قديمة ذات ثغرات معروفة

**الخطورة:** متوسطة — **الفئة:** سلامة المكونات — **الثقة:** مؤكد — **CWE-1104** — **OWASP:** A06:2021 – Vulnerable and Outdated Components

تم اكتشاف إصدار قديم من مكتبة واجهة أمامية له ثغرات أمنية منشورة (غالباً XSS).

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
jQuery 1.12.4 — CVE-2020-11022 / CVE-2020-11023 / CVE-2019-11358 (XSS, Prototype Pollution) — حدّث إلى 3.5.0+ (http://demo-shop.local/static/js/jquery-1.12.4.min.js)
```

**خطوات الإصلاح:**

1. حدّث المكتبة إلى أحدث إصدار مستقر واختبر التوافق.
2. استخدم أداة لمراقبة الاعتماديات مثل npm audit أو Dependabot أو Snyk.
3. أزل المكتبات غير المستخدمة.

_npm:_

```
npm install jquery@latest
npm audit fix
```

**مراجع:** <https://retirejs.github.io/retire.js/> · <https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/>

### 11. عرض محتويات المجلدات مفعّل (Directory Listing)

**الخطورة:** متوسطة — **الفئة:** كشف المعلومات — **الثقة:** مؤكد — **CWE-548** — **OWASP:** A05:2021 – Security Misconfiguration

الخادم يعرض قائمة الملفات عند طلب مجلد لا يحتوي صفحة index، ما قد يكشف ملفات حساسة.

**المواقع المتأثرة:**

- `http://demo-shop.local/static/js/`

**الدليل:**

```text
/static/js/ يعرض قائمة الملفات
```

**خطوات الإصلاح:**

1. عطّل عرض المجلدات في إعدادات الخادم.

_nginx:_

```
autoindex off;
```

_apache:_

```
Options -Indexes
```

**مراجع:** <https://cwe.mitre.org/data/definitions/548.html>

### 12. ملفات تعريف ارتباط بدون الخاصية HttpOnly

**الخطورة:** متوسطة — **الفئة:** ملفات تعريف الارتباط والجلسات — **الثقة:** مؤكد — **CWE-1004** — **OWASP:** A05:2021 – Security Misconfiguration

بدون HttpOnly يستطيع JavaScript قراءة ملف تعريف الارتباط، فتؤدي أي ثغرة XSS إلى سرقة الجلسة مباشرة.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
Cookie: PHPSESSID
```

**خطوات الإصلاح:**

1. أضف HttpOnly لكل ملفات الجلسة والمصادقة.
2. اترك HttpOnly فقط لملفات تحتاجها الواجهة فعلاً ولا تحتوي على أسرار.

_php.ini:_

```
session.cookie_httponly = 1
```

_django (settings.py):_

```
SESSION_COOKIE_HTTPONLY = True
```

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#httponly-attribute>

### 13. نموذج POST بدون رمز حماية CSRF ظاهر

**الخطورة:** منخفضة — **الفئة:** التحكم في الوصول — **الثقة:** محتمل — **CWE-352** — **OWASP:** A01:2021 – Broken Access Control

لم يُعثر على حقل مخفي يشبه رمز CSRF. إن لم تكن هناك حماية أخرى (SameSite أو ترويسة مخصصة) يمكن لموقع خبيث إرسال النموذج باسم المستخدم. (قد تكون نتيجة إيجابية كاذبة إن كانت الحماية بطريقة أخرى.)

**المواقع المتأثرة:**

- `http://demo-shop.local/`
- `http://demo-shop.local/login`

**الدليل:**

```text
POST http://demo-shop.local/subscribe — الحقول: email
POST http://demo-shop.local/login — الحقول: user, pass
```

**خطوات الإصلاح:**

1. أضف رمز CSRF عشوائياً مرتبطاً بالجلسة لكل نموذج يغيّر البيانات وتحقّق منه على الخادم.
2. استخدم الحماية المدمجة في إطار العمل (Django, Laravel, Rails, ASP.NET) بدلاً من كتابتها يدوياً.
3. اجعل ملفات الجلسة SameSite=Lax كطبقة حماية إضافية.

_laravel (blade):_

```
<form method="POST" action="/profile">
    @csrf
    ...
</form>
```

_django:_

```
<form method="post">{% csrf_token %} ... </form>
```

_express (csrf-csrf):_

```
const { doubleCsrfProtection } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET });
app.use(doubleCsrfProtection);
```

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html>

### 14. ترويسة Referrer-Policy غير موجودة

**الخطورة:** منخفضة — **الفئة:** ترويسات الأمان — **الثقة:** مؤكد — **CWE-200** — **OWASP:** A05:2021 – Security Misconfiguration

قد تتسرّب عناوين URL الكاملة (وما فيها من معرّفات أو رموز) إلى المواقع الخارجية عبر ترويسة Referer.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**خطوات الإصلاح:**

1. أضف Referrer-Policy: strict-origin-when-cross-origin (أو no-referrer للصفحات الحساسة).

_nginx:_

```
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

_apache:_

```
Header always set Referrer-Policy "strict-origin-when-cross-origin"
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy>

### 15. ترويسة X-Content-Type-Options غير موجودة

**الخطورة:** منخفضة — **الفئة:** ترويسات الأمان — **الثقة:** مؤكد — **CWE-693** — **OWASP:** A05:2021 – Security Misconfiguration

بدون nosniff قد يخمّن المتصفح نوع الملف ويُنفّذ ملفاً مرفوعاً كسكربت.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**خطوات الإصلاح:**

1. أضف الترويسة X-Content-Type-Options: nosniff لكل الاستجابات.

_nginx:_

```
add_header X-Content-Type-Options "nosniff" always;
```

_apache:_

```
Header always set X-Content-Type-Options "nosniff"
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options>

### 16. سكربتات خارجية بدون فحص سلامة (SRI)

**الخطورة:** منخفضة — **الفئة:** سلامة المكونات — **الثقة:** مؤكد — **CWE-353** — **OWASP:** A08:2021 – Software and Data Integrity Failures

تحميل سكربتات من نطاقات خارجية (CDN) بدون الخاصية integrity يعني أن اختراق الـ CDN يؤدي إلى تنفيذ شيفرة خبيثة على موقعك.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
<script> https://cdn.example.net/lib.js
```

**خطوات الإصلاح:**

1. أضف integrity و crossorigin="anonymous" لكل سكربت أو ملف CSS من نطاق خارجي بإصدار ثابت.
2. يمكن توليد الـ hash عبر srihash.org أو الأمر في المثال.

_html:_

```
<script src="https://cdn.example.com/lib.min.js"
        integrity="sha384-..."
        crossorigin="anonymous"></script>
```

_shell:_

```
curl -s URL | openssl dgst -sha384 -binary | openssl base64 -A
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity> · <https://www.srihash.org/>

### 17. تعليقات HTML تحتوي على معلومات حساسة

**الخطورة:** منخفضة — **الفئة:** كشف المعلومات — **الثقة:** مؤكد — **CWE-615** — **OWASP:** A05:2021 – Security Misconfiguration

تعليقات في الشيفرة المرسلة للمتصفح تذكر كلمات مرور أو مفاتيح أو ملاحظات داخلية.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
<!-- TODO: remove before prod, db_pass = hunter2 -->
```

**خطوات الإصلاح:**

1. أزل التعليقات الحساسة من القوالب، واستخدم أداة تصغير (minifier) تحذف التعليقات عند البناء.
2. إذا كان التعليق يحتوي سرّاً حقيقياً فغيّره فوراً.

**مراجع:** <https://cwe.mitre.org/data/definitions/615.html>

### 18. كشف نوع وإصدار برنامج الخادم

**الخطورة:** منخفضة — **الفئة:** كشف المعلومات — **الثقة:** مؤكد — **CWE-200** — **OWASP:** A05:2021 – Security Misconfiguration

ترويسة Server تكشف اسم البرنامج ورقم إصداره، ما يسهّل على المهاجم البحث عن ثغرات معروفة لهذا الإصدار.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
Server: Apache/2.4.29
```

**خطوات الإصلاح:**

1. أخفِ رقم الإصدار من ترويسة Server.
2. حافظ على تحديث الخادم بأحدث الإصدارات الأمنية بغض النظر عن الإخفاء.

_nginx:_

```
server_tokens off;
```

_apache:_

```
ServerTokens Prod
ServerSignature Off
```

_iis (web.config):_

```
<security><requestFiltering removeServerHeader="true" /></security>
```

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html>

### 19. كشف التقنية المستخدمة عبر X-Powered-By

**الخطورة:** منخفضة — **الفئة:** كشف المعلومات — **الثقة:** مؤكد — **CWE-200** — **OWASP:** A05:2021 – Security Misconfiguration

ترويسات مثل X-Powered-By أو X-AspNet-Version تكشف لغة البرمجة أو الإطار وإصداره.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
X-Powered-By: PHP/5.6.40
```

**خطوات الإصلاح:**

1. أزل ترويسات X-Powered-By / X-AspNet-Version / X-AspNetMvc-Version من الاستجابات.

_php.ini:_

```
expose_php = Off
```

_express:_

```
app.disable('x-powered-by');  // أو استخدم helmet
```

_nginx (كوسيط):_

```
proxy_hide_header X-Powered-By;
```

_asp.net (web.config):_

```
<httpRuntime enableVersionHeader="false" />
```

**مراجع:** <https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html>

### 20. ملفات تعريف ارتباط بدون الخاصية SameSite

**الخطورة:** منخفضة — **الفئة:** ملفات تعريف الارتباط والجلسات — **الثقة:** مؤكد — **CWE-1275** — **OWASP:** A01:2021 – Broken Access Control

SameSite تحد من إرسال ملف تعريف الارتباط في الطلبات القادمة من مواقع أخرى، وهي حماية إضافية ضد CSRF.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
Cookie: PHPSESSID
```

**خطوات الإصلاح:**

1. أضف SameSite=Lax (أو Strict للملفات الحساسة). استخدم None فقط مع Secure عند الحاجة الفعلية.

_set-cookie:_

```
Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value>

### 21. ملف security.txt غير موجود

**الخطورة:** معلوماتية — **الفئة:** إعدادات الخادم — **الثقة:** مؤكد

ملف /.well-known/security.txt يخبر الباحثين الأمنيين كيف يبلّغونك عن الثغرات (RFC 9116).

**المواقع المتأثرة:**

- `http://demo-shop.local/.well-known/security.txt`

**خطوات الإصلاح:**

1. أنشئ الملف /.well-known/security.txt يحتوي على Contact و Expires على الأقل.

_security.txt:_

```
Contact: mailto:security@example.com
Expires: 2027-12-31T23:59:59Z
Preferred-Languages: ar, en
```

**مراجع:** <https://securitytxt.org/> · <https://www.rfc-editor.org/rfc/rfc9116>

### 22. ترويسة Permissions-Policy غير موجودة

**الخطورة:** معلوماتية — **الفئة:** ترويسات الأمان — **الثقة:** مؤكد — **CWE-693** — **OWASP:** A05:2021 – Security Misconfiguration

تتيح هذه الترويسة تعطيل ميزات المتصفح غير المستخدمة (الكاميرا، الميكروفون، الموقع الجغرافي) لتقليل أثر أي سكربت خبيث.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**خطوات الإصلاح:**

1. أضف Permissions-Policy وعطّل الميزات التي لا يحتاجها موقعك.

_nginx:_

```
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy>

### 23. عناوين بريد إلكتروني ظاهرة في الصفحات

**الخطورة:** معلوماتية — **الفئة:** كشف المعلومات — **الثقة:** مؤكد — **CWE-200**

عناوين البريد الظاهرة نصاً قد تُجمع تلقائياً لأغراض الرسائل المزعجة والتصيّد.

**المواقع المتأثرة:**

- `http://demo-shop.local/`

**الدليل:**

```text
sales@shop-demo.test
```

**خطوات الإصلاح:**

1. استخدم نموذج تواصل بدلاً من عرض البريد، أو اعرض عنواناً عاماً مخصصاً لذلك.

### 24. ملف robots.txt يكشف مسارات حساسة

**الخطورة:** معلوماتية — **الفئة:** كشف المعلومات — **الثقة:** مؤكد — **CWE-200**

robots.txt ملف عام؛ ذكر مسارات إدارية أو خاصة فيه يدلّ المهاجمين عليها مباشرة.

**المواقع المتأثرة:**

- `http://demo-shop.local/robots.txt`

**الدليل:**

```text
Disallow: /admin-backup/
```

**خطوات الإصلاح:**

1. لا تعتمد على robots.txt لإخفاء المسارات؛ احمِها بالمصادقة.
2. أزل المسارات الحساسة من الملف واستخدم ترويسة X-Robots-Tag: noindex بدلاً منه.

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/Robots_txt>

### 25. حقل كلمة مرور بدون تحديد autocomplete

**الخطورة:** معلوماتية — **الفئة:** ملفات تعريف الارتباط والجلسات — **الثقة:** مؤكد — **CWE-522** — **OWASP:** A07:2021 – Identification and Authentication Failures

تحديد autocomplete بشكل صحيح يساعد مدراء كلمات المرور ويمنع الحفظ في الحقول غير المناسبة.

**المواقع المتأثرة:**

- `http://demo-shop.local/login`

**الدليل:**

```text
حقل كلمة المرور «pass»
```

**خطوات الإصلاح:**

1. استخدم autocomplete="current-password" في تسجيل الدخول و "new-password" في التسجيل وتغيير كلمة المرور.

_html:_

```
<input type="password" name="password" autocomplete="current-password">
```

**مراجع:** <https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/autocomplete>

## الصفحات المفحوصة

- http://demo-shop.local/
- http://demo-shop.local/search?q=shoes
- http://demo-shop.local/product?id=5
- http://demo-shop.local/login

---
_أُنشئ بواسطة WebSec Scanner 1.0.0. الفحص الآلي لا يغني عن اختبار الاختراق اليدوي._