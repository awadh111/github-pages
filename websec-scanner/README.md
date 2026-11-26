# WebSec Scanner — أداة فحص المواقع وكشف الثغرات وإعداد تقارير الإصلاح

أداة سطر أوامر مكتوبة بـ Python (بدون أي مكتبات خارجية) تفحص موقع الويب بحثاً عن الثغرات وأخطاء الإعداد الشائعة،
ثم تُنتج **تقريراً عربياً احترافياً** فيه درجة أمنية، وخطة إصلاح مرتبة حسب الأولوية، وخطوات إصلاح عملية مع أمثلة
إعدادات جاهزة للنسخ (Nginx, Apache, Express, PHP, Django, Laravel…).

> ⚠️ **تنبيه قانوني:** استخدم الأداة فقط على مواقع تملكها أو لديك **تصريح مكتوب** بفحصها. الأداة تطلب تأكيد ذلك قبل البدء.

## التثبيت

### ويندوز 10 / 11

**الطريقة 1 — المثبّت الجاهز `setup.exe` (لا يحتاج Python):**
حمّل `websec-scanner-setup-<version>.exe` من صفحة **Releases** أو من **Actions → WebSec Scanner - build Windows installer → Artifacts**،
شغّله واتبع الخطوات. سيُضاف الأمر `websec` إلى PATH واختصار «WebSec Scanner Console» إلى قائمة ابدأ.

**الطريقة 2 — حزمة Python (`websec-scanner-windows.zip`):**
1. فك الضغط في أي مجلد.
2. انقر نقراً مزدوجاً على `install.bat` (لا يحتاج صلاحيات المسؤول). إن لم يكن Python مثبتاً سيعرض تثبيته عبر winget.
3. افتح طرفية **جديدة** (cmd أو PowerShell أو Windows Terminal) واكتب `websec -h`.

لإلغاء التثبيت: من «التطبيقات والميزات» أو بتشغيل `uninstall.bat`.

### Kali Linux / Debian / Ubuntu

```bash
cd websec-scanner && ./packaging/linux/build-deb.sh
sudo dpkg -i build/websec-scanner_*_all.deb      # يثبّت /usr/bin/websec و man websec
```

أو بدون صلاحيات root: `./packaging/linux/install.sh` (يثبّت في `~/.local/bin`)، أو `pip install .`

## الاستخدام (بأسلوب أدوات Kali)

```text
websec -u https://example.com -y                 فحص موقع
websec -u example.com -y -a --open               فحص مع فحوص الحقن وفتح التقرير
websec -l targets.txt -y -f html,json -q         فحص قائمة مواقع
websec -u https://staging.example.com -y --fail-on high    للاستخدام في CI/CD
websec --list-checks                             عرض وحدات الفحص
websec                                           الوحدة التفاعلية
```

مثال على المخرجات:

```text
[*] Connecting to https://example.com/
[*] Module: headers
    [MEDIUM] Missing Content-Security-Policy
    [LOW] Server version disclosure
[*] Module: exposure
    [CRITICAL] Exposed .env file
[+] Scan complete — 12 pages, 87 requests, 6.3s
    Score: 45/100   Grade: F
[+] Report: C:\Users\you\Documents\WebSec\reports\websec-example.com-20261126-101500.html
```

### الوحدة التفاعلية (مثل msfconsole)

```text
websec > set target https://example.com
websec(example.com) > set active true
websec(example.com) > show options
websec(example.com) > run
websec(example.com) > show findings
websec(example.com) > info 1          ← تفاصيل الثغرة وخطوات الإصلاح وأمثلة الإعدادات
websec(example.com) > open            ← فتح تقرير HTML في المتصفح
websec(example.com) > exit
```

لغة الطرفية: الإنجليزية افتراضياً على ويندوز (لأن طرفيته لا تعرض العربية بشكل صحيح) والعربية على لينكس، ويمكن تغييرها بـ `--lang ar|en`.
**التقارير دائماً بالعربية.**

تُحفظ التقارير بثلاث صيغ: **HTML** (للعرض والطباعة PDF)، **Markdown**، و **JSON**.
شاهد مثالاً جاهزاً في [`examples/sample-report.html`](examples/sample-report.html).

## ماذا تفحص الأداة؟

| المجال | الفحوص |
|---|---|
| **التشفير و TLS** | استخدام HTTPS، التحويل من HTTP، صلاحية الشهادة وانتهاؤها، دعم TLS 1.0/1.1، المحتوى المختلط |
| **ترويسات الأمان** | HSTS، CSP (وجودها وضعفها)، الحماية من Clickjacking، nosniff، Referrer-Policy، Permissions-Policy |
| **ملفات تعريف الارتباط** | Secure، HttpOnly، SameSite |
| **التحكم في الوصول** | CORS خاطئ (انعكاس Origin، قبول null)، لوحات إدارة مكشوفة، نماذج بدون CSRF |
| **ملفات حساسة مكشوفة** | `.git`، `.env`، `.svn`، نسخ احتياطية وتفريغات SQL، ملفات إعداد `.bak`، `phpinfo`، `server-status`، `.DS_Store` |
| **كشف المعلومات** | إصدار الخادم، X-Powered-By، رسائل الأخطاء و Stack traces، تعليقات HTML حساسة، عرض المجلدات، robots.txt |
| **المكونات** | مكتبات JS قديمة بثغرات معروفة (jQuery, Bootstrap, AngularJS, Lodash, Moment…)، غياب SRI |
| **الحقن (اختياري `--active`)** | مؤشرات XSS المنعكس، وأخطاء SQL عند إدخال علامة اقتباس |

## محتوى التقرير

- **الدرجة الأمنية** (0–100) وتقدير من A إلى F، وملخص تنفيذي لغير المختصين.
- **خطة إصلاح ذات أولوية**: لكل ثغرة الخطورة، جهد الإصلاح، والمهلة المقترحة (الحرجة خلال 24 ساعة، العالية خلال 7 أيام…)، مع خانة «تم» لتتبع التقدم.
- **تفاصيل كل ثغرة**: الوصف، الروابط المتأثرة، الدليل، خطوات الإصلاح، أمثلة إعدادات قابلة للنسخ، مرجع CWE و OWASP Top 10 ومراجع خارجية.
- الأسرار المكتشفة (مثل محتوى `.env`) **تُحجب** في التقرير تلقائياً.

## الخيارات

```text
target:
  -u, --url URL           الموقع المستهدف
  -l, --list FILE         ملف فيه موقع في كل سطر
  -y, --authorized        تأكيد امتلاك تصريح الفحص (مطلوب في التشغيل غير التفاعلي)
scan:
  -a, --active            فحوص XSS/SQLi الخفيفة على معاملات GET الموجودة
  -p, --max-pages N       أقصى عدد صفحات للزحف (20)
  -d, --max-depth N       أقصى عمق للزحف (3)
  -r, --max-requests N    أقصى عدد طلبات (400)
      --delay SEC         التأخير بين الطلبات (0.1)
  -t, --timeout SEC       مهلة كل طلب (10)
  -s, --skip LIST         تخطي فحوص: tls,headers,cookies,cors,methods,exposure,content
      --list-checks       عرض وحدات الفحص
output:
  -o, --output DIR        مجلد التقارير (reports)
  -f, --format FMT        html,md,json
      --open              فتح تقرير HTML عند الانتهاء
      --fail-on SEV       رمز خروج 2 عند وجود ثغرة بهذه الخطورة أو أعلى
  -v / -q                 مخرجات تفصيلية / مختصرة
      --lang auto|ar|en   لغة الطرفية
  -i, --interactive       الوحدة التفاعلية
```

رموز الخروج: `0` نجاح، `1` خطأ، `2` ثغرات تتجاوز `--fail-on`، `130` إلغاء.

### الاستخدام في CI (GitHub Actions)

```yaml
- name: Security scan
  working-directory: websec-scanner
  run: python3 -m websec_scanner -u https://staging.example.com -y --fail-on high -f html,json
```

## مبادئ السلامة في التصميم

- **غير تدميري:** طلبات GET/HEAD/OPTIONS/TRACE فقط؛ لا تُرسل نماذج POST ولا تُتبع روابط مثل logout/delete.
- **محدود:** حد أقصى لعدد الطلبات والصفحات، وتأخير بين الطلبات، والزحف داخل نفس النطاق فقط.
- **الوضع النشط اختياري:** يرسل حمولة غير ضارة (`<b>token</b>` وعلامة `'`) إلى معاملات موجودة مسبقاً فقط.
- **مقاوم للنتائج الكاذبة:** يكشف الخوادم التي تعيد 200 لكل المسارات (soft-404) ويتحقق من محتوى الملفات قبل الإبلاغ.

## البنية

```text
websec_scanner/
├── cli.py          واجهة سطر الأوامر بأسلوب Kali وتأكيد التصريح
├── console.py      الوحدة التفاعلية (set / run / show / info)
├── term.py         الألوان والبادئات [+] [*] [!] ودعم طرفية ويندوز
├── scanner.py      تنسيق الفحص ودمج النتائج
├── http.py         عميل HTTP (حدود، تأخير، إعادة توجيه، أخطاء TLS)
├── crawler.py      الزاحف ومحلل HTML
├── kb.py           قاعدة معرفة الثغرات ونصوص الإصلاح (أضف ثغرات جديدة هنا)
├── report.py       توليد تقارير HTML / Markdown / JSON
└── checks/         وحدات الفحص: tls, headers, cookies, cors, methods, exposure, content, active
packaging/
├── windows/        install.bat / install.ps1 / uninstall، سكربت Inno Setup لبناء setup.exe
└── linux/          build-deb.sh (حزمة .deb لـ Kali)، install.sh، صفحة man
```

يُبنى `setup.exe` تلقائياً على GitHub Actions (`.github/workflows/websec-windows.yml`) عند كل تعديل،
ويُنشر كإصدار عند إنشاء وسم `websec-v1.0.0`.

## الاختبارات

```bash
python3 -m unittest discover -s tests -v
```

تشغّل الاختبارات خادماً محلياً فيه ثغرات متعمدة للتأكد من اكتشافها، وخادماً محصّناً للتأكد من عدم وجود نتائج كاذبة.

## حدود الأداة

الفحص الآلي لا يكتشف الثغرات المنطقية (صلاحيات خاطئة، IDOR، منطق الدفع…) ولا يفحص الصفحات خلف تسجيل الدخول.
اعتبر التقرير نقطة بداية، وأجرِ اختبار اختراق يدوي دورياً للأنظمة المهمة.
