"""قاعدة معرفة الثغرات: الوصف، الخطورة، خطوات الإصلاح، وأمثلة الإعدادات.

كل فحص يُنشئ الثغرة عبر make(id) حتى تبقى نصوص الإصلاح موحّدة في مكان واحد.
"""

from __future__ import annotations

import copy
from typing import Dict

from .models import Finding

OWASP = {
    "A01": "A01:2021 – Broken Access Control",
    "A02": "A02:2021 – Cryptographic Failures",
    "A03": "A03:2021 – Injection",
    "A05": "A05:2021 – Security Misconfiguration",
    "A06": "A06:2021 – Vulnerable and Outdated Components",
    "A07": "A07:2021 – Identification and Authentication Failures",
    "A08": "A08:2021 – Software and Data Integrity Failures",
}

MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
OWASP_CS = "https://cheatsheetseries.owasp.org/cheatsheets/"

KB: Dict[str, dict] = {
    # ------------------------------------------------------------------ TLS / HTTPS
    "tls-not-used": dict(
        title="الموقع لا يستخدم HTTPS",
        severity="high", category="التشفير والنقل", cwe="CWE-319", owasp=OWASP["A02"], effort="متوسط",
        description="يُقدَّم الموقع عبر HTTP غير المشفّر، ما يسمح لأي طرف على الشبكة (Wi-Fi عام، مزوّد خدمة) "
                    "بقراءة البيانات وتعديلها، بما فيها كلمات المرور وملفات تعريف الجلسة.",
        remediation=[
            "استخرج شهادة TLS مجانية من Let's Encrypt (مثلاً عبر certbot) أو من مزوّد الاستضافة.",
            "فعّل HTTPS على الخادم واجعل جميع الروابط الداخلية تستخدم https://.",
            "أعد توجيه كل طلبات HTTP إلى HTTPS بإعادة توجيه دائمة 301.",
            "بعد التأكد من عمل HTTPS بالكامل، فعّل ترويسة HSTS.",
        ],
        snippets={
            "certbot": "sudo certbot --nginx -d example.com -d www.example.com",
            "nginx": "server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}",
            "apache": "<VirtualHost *:80>\n    ServerName example.com\n    Redirect permanent / https://example.com/\n</VirtualHost>",
        },
        references=["https://letsencrypt.org/getting-started/", OWASP_CS + "Transport_Layer_Security_Cheat_Sheet.html"],
    ),
    "no-https-redirect": dict(
        title="لا يوجد تحويل تلقائي من HTTP إلى HTTPS",
        severity="medium", category="التشفير والنقل", cwe="CWE-319", owasp=OWASP["A02"], effort="منخفض",
        description="النسخة المشفّرة من الموقع متاحة، لكن الطلبات عبر HTTP لا تُحوَّل إليها، فيبقى المستخدمون "
                    "الذين يكتبون العنوان بدون https:// على اتصال غير مشفّر.",
        remediation=[
            "أضف إعادة توجيه دائمة (301) من كل عناوين HTTP إلى ما يقابلها في HTTPS.",
            "فعّل HSTS لمنع المتصفح من استخدام HTTP مستقبلاً.",
        ],
        snippets={
            "nginx": "server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}",
            "apache (.htaccess)": "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
        },
        references=[OWASP_CS + "HTTP_Strict_Transport_Security_Cheat_Sheet.html"],
    ),
    "cert-invalid": dict(
        title="شهادة TLS غير صالحة أو غير موثوقة",
        severity="high", category="التشفير والنقل", cwe="CWE-295", owasp=OWASP["A02"], effort="منخفض",
        description="فشل التحقق من شهادة الموقع (موقّعة ذاتياً، أو لا تطابق اسم النطاق، أو سلسلة الشهادات ناقصة). "
                    "يظهر للمستخدمين تحذير أمني ويصبح الاتصال عرضة لهجمات الوسيط (MITM).",
        remediation=[
            "استخدم شهادة صادرة من جهة موثوقة (مثل Let's Encrypt) تغطي جميع أسماء النطاق المستخدمة.",
            "تأكد من تثبيت السلسلة الكاملة (fullchain) وليس الشهادة الطرفية فقط.",
            "تحقق من النتيجة باستخدام: openssl s_client -connect example.com:443 -servername example.com",
        ],
        snippets={"nginx": "ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;"},
        references=["https://www.ssllabs.com/ssltest/"],
    ),
    "cert-expired": dict(
        title="شهادة TLS منتهية الصلاحية",
        severity="critical", category="التشفير والنقل", cwe="CWE-298", owasp=OWASP["A02"], effort="منخفض",
        description="انتهت صلاحية شهادة الموقع؛ المتصفحات تحجب الموقع أو تعرض تحذيراً كاملاً للمستخدمين.",
        remediation=[
            "جدّد الشهادة فوراً (certbot renew أو من لوحة الاستضافة).",
            "فعّل التجديد التلقائي وأضف مراقبة تنبّهك قبل انتهاء الصلاحية بـ 30 يوماً على الأقل.",
        ],
        snippets={"cron": "0 3 * * * certbot renew --quiet --deploy-hook 'systemctl reload nginx'"},
        references=["https://certbot.eff.org/docs/using.html#renewing-certificates"],
    ),
    "cert-expiring": dict(
        title="شهادة TLS تقترب من انتهاء الصلاحية",
        severity="medium", category="التشفير والنقل", cwe="CWE-298", owasp=OWASP["A02"], effort="منخفض",
        description="ستنتهي صلاحية الشهادة قريباً؛ إن لم تُجدَّد سيتوقف الوصول الآمن إلى الموقع.",
        remediation=[
            "جدّد الشهادة الآن وتأكد من أن التجديد التلقائي يعمل (certbot renew --dry-run).",
            "أضف تنبيهاً لمراقبة تاريخ انتهاء الشهادة.",
        ],
        references=["https://certbot.eff.org/docs/using.html#renewing-certificates"],
    ),
    "tls-weak-protocol": dict(
        title="الخادم يدعم بروتوكولات TLS قديمة (1.0 / 1.1)",
        severity="medium", category="التشفير والنقل", cwe="CWE-327", owasp=OWASP["A02"], effort="منخفض",
        description="الإصداران TLS 1.0 و 1.1 مُهملان رسمياً (RFC 8996) ويحتويان على نقاط ضعف معروفة.",
        remediation=[
            "عطّل TLS 1.0 و 1.1 واترك TLS 1.2 و TLS 1.3 فقط.",
            "استخدم مجموعة تشفير حديثة (مثل إعدادات Mozilla «Intermediate»).",
        ],
        snippets={
            "nginx": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;",
            "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
        },
        references=["https://ssl-config.mozilla.org/", "https://datatracker.ietf.org/doc/html/rfc8996"],
    ),
    # ------------------------------------------------------------------ Security headers
    "missing-hsts": dict(
        title="ترويسة HSTS غير موجودة",
        severity="medium", category="ترويسات الأمان", cwe="CWE-523", owasp=OWASP["A05"], effort="منخفض",
        description="بدون Strict-Transport-Security يمكن للمهاجم تنفيذ هجوم SSL-Stripping وإجبار المتصفح على "
                    "استخدام HTTP في أول زيارة أو عند النقر على رابط http://.",
        remediation=[
            "أضف الترويسة Strict-Transport-Security على جميع استجابات HTTPS.",
            "ابدأ بقيمة max-age قصيرة للاختبار ثم ارفعها إلى سنة (31536000).",
            "أضف includeSubDomains إذا كانت كل النطاقات الفرعية تعمل بـ HTTPS، ثم فكّر في التسجيل في hstspreload.org.",
        ],
        snippets={
            "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
            "apache": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
            "express (helmet)": "app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));",
        },
        references=[MDN + "Strict-Transport-Security", "https://hstspreload.org/"],
    ),
    "hsts-weak": dict(
        title="إعداد HSTS ضعيف (مدة max-age قصيرة)",
        severity="low", category="ترويسات الأمان", cwe="CWE-523", owasp=OWASP["A05"], effort="منخفض",
        description="قيمة max-age أقل من 6 أشهر تقلل الحماية التي توفرها HSTS.",
        remediation=["ارفع max-age إلى 31536000 (سنة) على الأقل."],
        snippets={"nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'},
        references=[MDN + "Strict-Transport-Security"],
    ),
    "missing-csp": dict(
        title="سياسة أمان المحتوى (CSP) غير موجودة",
        severity="medium", category="ترويسات الأمان", cwe="CWE-1021", owasp=OWASP["A05"], effort="مرتفع",
        description="Content-Security-Policy هي خط الدفاع الأقوى ضد هجمات XSS وحقن المحتوى؛ غيابها يعني أن أي "
                    "سكربت محقون سيُنفَّذ بلا قيود.",
        remediation=[
            "ابدأ بسياسة في وضع المراقبة Content-Security-Policy-Report-Only لجمع المخالفات دون كسر الموقع.",
            "حدّد المصادر المسموحة صراحةً (default-src 'self') وأضف النطاقات الخارجية المطلوبة فقط.",
            "تجنّب 'unsafe-inline' و 'unsafe-eval'؛ استخدم nonce أو hash للسكربتات المضمّنة.",
            "بعد استقرار السياسة، حوّلها إلى ترويسة Content-Security-Policy الفعلية.",
        ],
        snippets={
            "nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" always;",
            "apache": "Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\"",
            "express (helmet)": "app.use(helmet.contentSecurityPolicy({\n  directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], baseUri: [\"'self'\"] }\n}));",
        },
        references=[MDN + "Content-Security-Policy", OWASP_CS + "Content_Security_Policy_Cheat_Sheet.html",
                    "https://csp-evaluator.withgoogle.com/"],
    ),
    "csp-unsafe": dict(
        title="سياسة CSP تحتوي على توجيهات غير آمنة",
        severity="low", category="ترويسات الأمان", cwe="CWE-1021", owasp=OWASP["A05"], effort="متوسط",
        description="السياسة الحالية تسمح بـ 'unsafe-inline' أو 'unsafe-eval' أو مصادر عامة (*)، ما يُضعف الحماية من XSS.",
        remediation=[
            "استبدل 'unsafe-inline' بـ nonce عشوائي لكل طلب أو بـ hash للسكربتات المضمّنة.",
            "أزل 'unsafe-eval' بإعادة كتابة الشيفرة التي تستخدم eval / new Function.",
            "استبدل * بقائمة نطاقات محددة.",
        ],
        snippets={"مثال nonce": "Content-Security-Policy: script-src 'self' 'nonce-R4nd0m123'; object-src 'none'\n<script nonce=\"R4nd0m123\">...</script>"},
        references=["https://csp-evaluator.withgoogle.com/"],
    ),
    "missing-clickjacking": dict(
        title="لا توجد حماية من هجمات Clickjacking",
        severity="medium", category="ترويسات الأمان", cwe="CWE-1021", owasp=OWASP["A05"], effort="منخفض",
        description="لا توجد ترويسة X-Frame-Options ولا توجيه frame-ancestors في CSP، فيمكن تضمين الموقع داخل iframe "
                    "في موقع خبيث وخداع المستخدم للنقر على أزرار مخفية.",
        remediation=[
            "أضف X-Frame-Options: DENY (أو SAMEORIGIN إذا كنت تضمّن صفحاتك داخل موقعك).",
            "يُفضَّل أيضاً إضافة frame-ancestors 'self' إلى CSP.",
        ],
        snippets={
            "nginx": 'add_header X-Frame-Options "SAMEORIGIN" always;',
            "apache": 'Header always set X-Frame-Options "SAMEORIGIN"',
            "express (helmet)": "app.use(helmet.frameguard({ action: 'sameorigin' }));",
        },
        references=[MDN + "X-Frame-Options", OWASP_CS + "Clickjacking_Defense_Cheat_Sheet.html"],
    ),
    "missing-xcto": dict(
        title="ترويسة X-Content-Type-Options غير موجودة",
        severity="low", category="ترويسات الأمان", cwe="CWE-693", owasp=OWASP["A05"], effort="منخفض",
        description="بدون nosniff قد يخمّن المتصفح نوع الملف ويُنفّذ ملفاً مرفوعاً كسكربت.",
        remediation=["أضف الترويسة X-Content-Type-Options: nosniff لكل الاستجابات."],
        snippets={
            "nginx": 'add_header X-Content-Type-Options "nosniff" always;',
            "apache": 'Header always set X-Content-Type-Options "nosniff"',
        },
        references=[MDN + "X-Content-Type-Options"],
    ),
    "missing-referrer-policy": dict(
        title="ترويسة Referrer-Policy غير موجودة",
        severity="low", category="ترويسات الأمان", cwe="CWE-200", owasp=OWASP["A05"], effort="منخفض",
        description="قد تتسرّب عناوين URL الكاملة (وما فيها من معرّفات أو رموز) إلى المواقع الخارجية عبر ترويسة Referer.",
        remediation=["أضف Referrer-Policy: strict-origin-when-cross-origin (أو no-referrer للصفحات الحساسة)."],
        snippets={
            "nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
            "apache": 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
        },
        references=[MDN + "Referrer-Policy"],
    ),
    "missing-permissions-policy": dict(
        title="ترويسة Permissions-Policy غير موجودة",
        severity="info", category="ترويسات الأمان", cwe="CWE-693", owasp=OWASP["A05"], effort="منخفض",
        description="تتيح هذه الترويسة تعطيل ميزات المتصفح غير المستخدمة (الكاميرا، الميكروفون، الموقع الجغرافي) "
                    "لتقليل أثر أي سكربت خبيث.",
        remediation=["أضف Permissions-Policy وعطّل الميزات التي لا يحتاجها موقعك."],
        snippets={"nginx": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'},
        references=[MDN + "Permissions-Policy"],
    ),
    "server-version-disclosure": dict(
        title="كشف نوع وإصدار برنامج الخادم",
        severity="low", category="كشف المعلومات", cwe="CWE-200", owasp=OWASP["A05"], effort="منخفض",
        description="ترويسة Server تكشف اسم البرنامج ورقم إصداره، ما يسهّل على المهاجم البحث عن ثغرات معروفة لهذا الإصدار.",
        remediation=[
            "أخفِ رقم الإصدار من ترويسة Server.",
            "حافظ على تحديث الخادم بأحدث الإصدارات الأمنية بغض النظر عن الإخفاء.",
        ],
        snippets={
            "nginx": "server_tokens off;",
            "apache": "ServerTokens Prod\nServerSignature Off",
            "iis (web.config)": "<security><requestFiltering removeServerHeader=\"true\" /></security>",
        },
        references=[OWASP_CS + "HTTP_Headers_Cheat_Sheet.html"],
    ),
    "x-powered-by-disclosure": dict(
        title="كشف التقنية المستخدمة عبر X-Powered-By",
        severity="low", category="كشف المعلومات", cwe="CWE-200", owasp=OWASP["A05"], effort="منخفض",
        description="ترويسات مثل X-Powered-By أو X-AspNet-Version تكشف لغة البرمجة أو الإطار وإصداره.",
        remediation=["أزل ترويسات X-Powered-By / X-AspNet-Version / X-AspNetMvc-Version من الاستجابات."],
        snippets={
            "php.ini": "expose_php = Off",
            "express": "app.disable('x-powered-by');  // أو استخدم helmet",
            "nginx (كوسيط)": "proxy_hide_header X-Powered-By;",
            "asp.net (web.config)": "<httpRuntime enableVersionHeader=\"false\" />",
        },
        references=[OWASP_CS + "HTTP_Headers_Cheat_Sheet.html"],
    ),
    # ------------------------------------------------------------------ Cookies
    "cookie-no-secure": dict(
        title="ملفات تعريف ارتباط بدون الخاصية Secure",
        severity="medium", category="ملفات تعريف الارتباط والجلسات", cwe="CWE-614", owasp=OWASP["A05"], effort="منخفض",
        description="ملفات تعريف الارتباط بدون Secure قد تُرسل عبر HTTP غير المشفّر فتُسرق الجلسة.",
        remediation=["أضف الخاصية Secure لكل ملفات تعريف الارتباط، وخصوصاً ملفات الجلسة والمصادقة."],
        snippets={
            "php": "session_set_cookie_params(['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);",
            "express": "app.use(session({ cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }));",
            "django (settings.py)": "SESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True",
        },
        references=[OWASP_CS + "Session_Management_Cheat_Sheet.html#cookies"],
    ),
    "cookie-no-httponly": dict(
        title="ملفات تعريف ارتباط بدون الخاصية HttpOnly",
        severity="medium", category="ملفات تعريف الارتباط والجلسات", cwe="CWE-1004", owasp=OWASP["A05"], effort="منخفض",
        description="بدون HttpOnly يستطيع JavaScript قراءة ملف تعريف الارتباط، فتؤدي أي ثغرة XSS إلى سرقة الجلسة مباشرة.",
        remediation=[
            "أضف HttpOnly لكل ملفات الجلسة والمصادقة.",
            "اترك HttpOnly فقط لملفات تحتاجها الواجهة فعلاً ولا تحتوي على أسرار.",
        ],
        snippets={
            "php.ini": "session.cookie_httponly = 1",
            "django (settings.py)": "SESSION_COOKIE_HTTPONLY = True",
        },
        references=[OWASP_CS + "Session_Management_Cheat_Sheet.html#httponly-attribute"],
    ),
    "cookie-no-samesite": dict(
        title="ملفات تعريف ارتباط بدون الخاصية SameSite",
        severity="low", category="ملفات تعريف الارتباط والجلسات", cwe="CWE-1275", owasp=OWASP["A01"], effort="منخفض",
        description="SameSite تحد من إرسال ملف تعريف الارتباط في الطلبات القادمة من مواقع أخرى، وهي حماية إضافية ضد CSRF.",
        remediation=["أضف SameSite=Lax (أو Strict للملفات الحساسة). استخدم None فقط مع Secure عند الحاجة الفعلية."],
        snippets={"set-cookie": "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"},
        references=[MDN + "Set-Cookie#samesitesamesite-value"],
    ),
    # ------------------------------------------------------------------ CORS
    "cors-reflect-credentials": dict(
        title="إعداد CORS خطير: يعكس أي Origin مع السماح بالاعتمادات",
        severity="high", category="التحكم في الوصول", cwe="CWE-942", owasp=OWASP["A01"], effort="متوسط",
        description="الخادم يعيد قيمة Origin المرسلة كما هي في Access-Control-Allow-Origin مع "
                    "Access-Control-Allow-Credentials: true، فيستطيع أي موقع خبيث قراءة بيانات المستخدم المسجّل دخوله.",
        remediation=[
            "استخدم قائمة بيضاء ثابتة من النطاقات المسموح بها وقارن Origin بها مطابقةً تامة.",
            "لا تعكس قيمة Origin تلقائياً، ولا تقبل null.",
            "فعّل Allow-Credentials فقط للنطاقات الموثوقة التي تحتاجها.",
        ],
        snippets={
            "express (cors)": "const allowed = ['https://app.example.com'];\napp.use(cors({\n  origin: (origin, cb) => cb(null, allowed.includes(origin)),\n  credentials: true,\n}));",
            "nginx": "map $http_origin $cors_ok {\n    default \"\";\n    \"https://app.example.com\" $http_origin;\n}\nadd_header Access-Control-Allow-Origin $cors_ok always;",
        },
        references=["https://portswigger.net/web-security/cors", OWASP_CS + "HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing"],
    ),
    "cors-reflect": dict(
        title="إعداد CORS يعكس أي Origin",
        severity="medium", category="التحكم في الوصول", cwe="CWE-942", owasp=OWASP["A01"], effort="متوسط",
        description="الخادم يقبل أي نطاق في CORS. إذا كانت الواجهة تعتمد على شبكة داخلية أو رموز في الطلب قد تتسرب البيانات.",
        remediation=["استبدل الانعكاس التلقائي بقائمة بيضاء ثابتة من النطاقات المسموح بها."],
        references=["https://portswigger.net/web-security/cors"],
    ),
    "cors-null-origin": dict(
        title="إعداد CORS يقبل Origin: null",
        severity="medium", category="التحكم في الوصول", cwe="CWE-942", owasp=OWASP["A01"], effort="منخفض",
        description="القيمة null يمكن توليدها من iframe معزول (sandbox) في أي موقع، لذا قبولها يعادل السماح للجميع.",
        remediation=["احذف null من قائمة النطاقات المسموح بها."],
        references=["https://portswigger.net/web-security/cors"],
    ),
    # ------------------------------------------------------------------ Exposed files
    "exposed-git": dict(
        title="مستودع Git مكشوف للعامة (.git)",
        severity="critical", category="ملفات حساسة مكشوفة", cwe="CWE-527", owasp=OWASP["A05"], effort="منخفض",
        description="مجلد .git متاح عبر الويب، ويمكن لأي شخص تنزيل الشيفرة المصدرية كاملة بتاريخها، "
                    "بما فيها كلمات المرور ومفاتيح API التي رُفعت يوماً ما.",
        remediation=[
            "امنع الوصول إلى أي مسار يبدأ بنقطة (.git, .svn, .env ...) من إعدادات الخادم فوراً.",
            "لا تنشر مجلد .git على خادم الإنتاج؛ استخدم عملية نشر تنسخ الملفات المبنية فقط.",
            "اعتبر كل الأسرار الموجودة في المستودع مسرّبة: غيّر كلمات المرور ومفاتيح API.",
            "راجع سجلات الخادم لمعرفة إن كان أحد قد نزّل المجلد.",
        ],
        snippets={
            "nginx": "location ~ /\\.(?!well-known) {\n    deny all;\n    return 404;\n}",
            "apache": "<DirectoryMatch \"/\\.(git|svn|hg)\">\n    Require all denied\n</DirectoryMatch>",
        },
        references=["https://github.com/internetwache/GitTools", OWASP_CS + "Secrets_Management_Cheat_Sheet.html"],
    ),
    "exposed-svn": dict(
        title="مستودع SVN/Mercurial مكشوف",
        severity="high", category="ملفات حساسة مكشوفة", cwe="CWE-527", owasp=OWASP["A05"], effort="منخفض",
        description="بيانات نظام التحكم بالإصدارات متاحة عبر الويب وقد تكشف الشيفرة المصدرية.",
        remediation=["امنع الوصول إلى المسارات المخفية (.svn, .hg) وأزلها من خادم الإنتاج."],
        snippets={"nginx": "location ~ /\\.(?!well-known) {\n    deny all;\n}"},
        references=[OWASP_CS + "Secrets_Management_Cheat_Sheet.html"],
    ),
    "exposed-env": dict(
        title="ملف متغيرات البيئة .env مكشوف",
        severity="critical", category="ملفات حساسة مكشوفة", cwe="CWE-538", owasp=OWASP["A05"], effort="منخفض",
        description="ملف .env يحتوي عادةً على كلمات مرور قاعدة البيانات ومفاتيح API وأسرار التطبيق، وهو متاح للتنزيل.",
        remediation=[
            "احجب الوصول إلى الملف فوراً من إعدادات الخادم.",
            "انقل الملف خارج المجلد العام (document root).",
            "غيّر جميع الأسرار الموجودة في الملف (كلمات مرور، مفاتيح، APP_KEY) لأنها تُعدّ مسرّبة.",
        ],
        snippets={
            "nginx": "location ~ /\\.env { deny all; return 404; }",
            "apache (.htaccess)": "<Files \".env\">\n    Require all denied\n</Files>",
        },
        references=[OWASP_CS + "Secrets_Management_Cheat_Sheet.html"],
    ),
    "exposed-config": dict(
        title="ملف إعدادات أو نسخة احتياطية منه مكشوف",
        severity="high", category="ملفات حساسة مكشوفة", cwe="CWE-538", owasp=OWASP["A05"], effort="منخفض",
        description="ملف إعدادات (أو نسخة .bak / ~ منه) يمكن تنزيله كنص، وقد يحتوي على بيانات اتصال وأسرار.",
        remediation=[
            "احذف النسخ الاحتياطية والملفات المؤقتة من خادم الإنتاج.",
            "امنع الوصول إلى الامتدادات: .bak, .old, .orig, .swp, ~ وملفات .htpasswd.",
            "غيّر أي أسرار وردت في الملف.",
        ],
        snippets={"nginx": "location ~* \\.(bak|old|orig|swp|save|dist)$|~$ {\n    deny all;\n}"},
        references=[OWASP_CS + "Secrets_Management_Cheat_Sheet.html"],
    ),
    "exposed-backup": dict(
        title="ملف نسخة احتياطية أو تفريغ قاعدة بيانات متاح للتنزيل",
        severity="high", category="ملفات حساسة مكشوفة", cwe="CWE-530", owasp=OWASP["A05"], effort="منخفض",
        description="أرشيف أو ملف SQL متاح في المجلد العام؛ قد يحتوي على كامل الموقع أو بيانات المستخدمين.",
        remediation=[
            "احذف الملف من المجلد العام فوراً واحفظ النسخ الاحتياطية خارج الخادم أو في تخزين خاص.",
            "راجع السجلات لمعرفة إن تم تنزيله، وطبّق إجراءات الاستجابة لتسرب البيانات إذا لزم.",
        ],
        snippets={"nginx": "location ~* \\.(sql|bak|tar|tar\\.gz|tgz|zip|7z|rar)$ {\n    deny all;\n}"},
        references=[OWASP_CS + "Database_Security_Cheat_Sheet.html"],
    ),
    "exposed-ds-store": dict(
        title="ملف .DS_Store مكشوف",
        severity="low", category="ملفات حساسة مكشوفة", cwe="CWE-538", owasp=OWASP["A05"], effort="منخفض",
        description="ملف macOS يكشف أسماء الملفات والمجلدات في الدليل، ما يساعد على اكتشاف ملفات مخفية.",
        remediation=["احذف ملفات .DS_Store من الخادم وأضفها إلى .gitignore، وامنع المسارات المخفية."],
        references=["https://en.wikipedia.org/wiki/.DS_Store"],
    ),
    "exposed-phpinfo": dict(
        title="صفحة phpinfo() متاحة للعامة",
        severity="medium", category="كشف المعلومات", cwe="CWE-200", owasp=OWASP["A05"], effort="منخفض",
        description="تكشف صفحة phpinfo إعدادات PHP الكاملة والمسارات والمتغيرات، وأحياناً أسراراً في متغيرات البيئة.",
        remediation=["احذف ملفات phpinfo.php / info.php من خادم الإنتاج."],
        references=["https://www.php.net/manual/en/function.phpinfo.php"],
    ),
    "exposed-server-status": dict(
        title="صفحة حالة الخادم (server-status) متاحة",
        severity="medium", category="كشف المعلومات", cwe="CWE-200", owasp=OWASP["A05"], effort="منخفض",
        description="صفحة mod_status تكشف الطلبات الجارية وعناوين IP للزوار والمسارات الداخلية.",
        remediation=["قيّد الوصول إلى /server-status لعناوين IP الإدارية فقط أو عطّل mod_status."],
        snippets={"apache": "<Location \"/server-status\">\n    SetHandler server-status\n    Require ip 127.0.0.1\n</Location>"},
        references=["https://httpd.apache.org/docs/2.4/mod/mod_status.html"],
    ),
    "exposed-admin-panel": dict(
        title="لوحة إدارة متاحة للعامة",
        severity="low", category="التحكم في الوصول", cwe="CWE-284", owasp=OWASP["A01"], effort="متوسط",
        description="صفحة تسجيل دخول إدارية متاحة لأي زائر، ما يجعلها هدفاً لهجمات تخمين كلمات المرور.",
        remediation=[
            "قيّد الوصول للوحة الإدارة بعناوين IP محددة أو عبر VPN.",
            "فعّل المصادقة الثنائية (2FA) وحدّاً لعدد المحاولات (rate limiting).",
        ],
        snippets={"nginx": "location /admin {\n    allow 203.0.113.10;\n    deny all;\n}"},
        references=[OWASP_CS + "Authentication_Cheat_Sheet.html"],
    ),
    "directory-listing": dict(
        title="عرض محتويات المجلدات مفعّل (Directory Listing)",
        severity="medium", category="كشف المعلومات", cwe="CWE-548", owasp=OWASP["A05"], effort="منخفض",
        description="الخادم يعرض قائمة الملفات عند طلب مجلد لا يحتوي صفحة index، ما قد يكشف ملفات حساسة.",
        remediation=["عطّل عرض المجلدات في إعدادات الخادم."],
        snippets={"nginx": "autoindex off;", "apache": "Options -Indexes"},
        references=["https://cwe.mitre.org/data/definitions/548.html"],
    ),
    "dangerous-methods": dict(
        title="طرق HTTP خطرة مفعّلة (TRACE / PUT / DELETE)",
        severity="medium", category="إعدادات الخادم", cwe="CWE-650", owasp=OWASP["A05"], effort="منخفض",
        description="تفعيل TRACE قد يسمح بهجمات Cross-Site Tracing، وتفعيل PUT/DELETE على الخادم دون حاجة قد يسمح "
                    "برفع أو حذف ملفات.",
        remediation=["اسمح فقط بالطرق التي يحتاجها التطبيق (GET, POST, HEAD عادةً) وعطّل TRACE."],
        snippets={
            "nginx": "if ($request_method !~ ^(GET|HEAD|POST)$) {\n    return 405;\n}",
            "apache": "TraceEnable off",
        },
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"],
    ),
    # ------------------------------------------------------------------ Content
    "mixed-content": dict(
        title="محتوى مختلط (موارد HTTP داخل صفحة HTTPS)",
        severity="medium", category="التشفير والنقل", cwe="CWE-319", owasp=OWASP["A02"], effort="منخفض",
        description="الصفحة المشفّرة تحمّل سكربتات أو أنماطاً أو صوراً عبر HTTP، فيمكن لمهاجم على الشبكة استبدالها.",
        remediation=[
            "غيّر روابط الموارد إلى https:// أو إلى روابط نسبية.",
            "أضف upgrade-insecure-requests إلى CSP كحل مؤقت.",
        ],
        snippets={"csp": "Content-Security-Policy: upgrade-insecure-requests"},
        references=["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"],
    ),
    "insecure-form-action": dict(
        title="نموذج يرسل بيانات حساسة عبر اتصال غير مشفّر",
        severity="high", category="التشفير والنقل", cwe="CWE-319", owasp=OWASP["A02"], effort="منخفض",
        description="نموذج (غالباً يحتوي على كلمة مرور) يُرسل بياناته عبر HTTP، فيمكن اعتراض بيانات الدخول.",
        remediation=["اجعل صفحة النموذج وعنوان action يستخدمان HTTPS حصراً."],
        references=[OWASP_CS + "Transport_Layer_Security_Cheat_Sheet.html"],
    ),
    "form-no-csrf": dict(
        title="نموذج POST بدون رمز حماية CSRF ظاهر",
        severity="low", category="التحكم في الوصول", cwe="CWE-352", owasp=OWASP["A01"], effort="متوسط",
        description="لم يُعثر على حقل مخفي يشبه رمز CSRF. إن لم تكن هناك حماية أخرى (SameSite أو ترويسة مخصصة) "
                    "يمكن لموقع خبيث إرسال النموذج باسم المستخدم. (قد تكون نتيجة إيجابية كاذبة إن كانت الحماية بطريقة أخرى.)",
        confidence="محتمل",
        remediation=[
            "أضف رمز CSRF عشوائياً مرتبطاً بالجلسة لكل نموذج يغيّر البيانات وتحقّق منه على الخادم.",
            "استخدم الحماية المدمجة في إطار العمل (Django, Laravel, Rails, ASP.NET) بدلاً من كتابتها يدوياً.",
            "اجعل ملفات الجلسة SameSite=Lax كطبقة حماية إضافية.",
        ],
        snippets={
            "laravel (blade)": "<form method=\"POST\" action=\"/profile\">\n    @csrf\n    ...\n</form>",
            "django": "<form method=\"post\">{% csrf_token %} ... </form>",
            "express (csrf-csrf)": "const { doubleCsrfProtection } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET });\napp.use(doubleCsrfProtection);",
        },
        references=[OWASP_CS + "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
    ),
    "password-autocomplete": dict(
        title="حقل كلمة مرور بدون تحديد autocomplete",
        severity="info", category="ملفات تعريف الارتباط والجلسات", cwe="CWE-522", owasp=OWASP["A07"], effort="منخفض",
        description="تحديد autocomplete بشكل صحيح يساعد مدراء كلمات المرور ويمنع الحفظ في الحقول غير المناسبة.",
        remediation=["استخدم autocomplete=\"current-password\" في تسجيل الدخول و \"new-password\" في التسجيل وتغيير كلمة المرور."],
        snippets={"html": "<input type=\"password\" name=\"password\" autocomplete=\"current-password\">"},
        references=["https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/autocomplete"],
    ),
    "missing-sri": dict(
        title="سكربتات خارجية بدون فحص سلامة (SRI)",
        severity="low", category="سلامة المكونات", cwe="CWE-353", owasp=OWASP["A08"], effort="منخفض",
        description="تحميل سكربتات من نطاقات خارجية (CDN) بدون الخاصية integrity يعني أن اختراق الـ CDN يؤدي "
                    "إلى تنفيذ شيفرة خبيثة على موقعك.",
        remediation=[
            "أضف integrity و crossorigin=\"anonymous\" لكل سكربت أو ملف CSS من نطاق خارجي بإصدار ثابت.",
            "يمكن توليد الـ hash عبر srihash.org أو الأمر في المثال.",
        ],
        snippets={
            "html": "<script src=\"https://cdn.example.com/lib.min.js\"\n        integrity=\"sha384-...\"\n        crossorigin=\"anonymous\"></script>",
            "shell": "curl -s URL | openssl dgst -sha384 -binary | openssl base64 -A",
        },
        references=["https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity", "https://www.srihash.org/"],
    ),
    "vulnerable-js-library": dict(
        title="مكتبة JavaScript قديمة ذات ثغرات معروفة",
        severity="medium", category="سلامة المكونات", cwe="CWE-1104", owasp=OWASP["A06"], effort="متوسط",
        description="تم اكتشاف إصدار قديم من مكتبة واجهة أمامية له ثغرات أمنية منشورة (غالباً XSS).",
        remediation=[
            "حدّث المكتبة إلى أحدث إصدار مستقر واختبر التوافق.",
            "استخدم أداة لمراقبة الاعتماديات مثل npm audit أو Dependabot أو Snyk.",
            "أزل المكتبات غير المستخدمة.",
        ],
        snippets={"npm": "npm install jquery@latest\nnpm audit fix"},
        references=["https://retirejs.github.io/retire.js/", "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"],
    ),
    "error-disclosure": dict(
        title="رسائل خطأ تكشف تفاصيل داخلية",
        severity="medium", category="كشف المعلومات", cwe="CWE-209", owasp=OWASP["A05"], effort="منخفض",
        description="تظهر رسائل خطأ مفصّلة (Stack trace، أخطاء SQL، وضع التصحيح) تكشف المسارات والتقنيات وبنية قاعدة البيانات.",
        remediation=[
            "عطّل وضع التصحيح (debug) في بيئة الإنتاج.",
            "اعرض صفحة خطأ عامة للمستخدم وسجّل التفاصيل في سجلات الخادم فقط.",
        ],
        snippets={
            "php.ini": "display_errors = Off\nlog_errors = On",
            "django": "DEBUG = False",
            "laravel (.env)": "APP_DEBUG=false",
            "asp.net": "<customErrors mode=\"RemoteOnly\" />",
        },
        references=[OWASP_CS + "Error_Handling_Cheat_Sheet.html"],
    ),
    "sensitive-comments": dict(
        title="تعليقات HTML تحتوي على معلومات حساسة",
        severity="low", category="كشف المعلومات", cwe="CWE-615", owasp=OWASP["A05"], effort="منخفض",
        description="تعليقات في الشيفرة المرسلة للمتصفح تذكر كلمات مرور أو مفاتيح أو ملاحظات داخلية.",
        remediation=[
            "أزل التعليقات الحساسة من القوالب، واستخدم أداة تصغير (minifier) تحذف التعليقات عند البناء.",
            "إذا كان التعليق يحتوي سرّاً حقيقياً فغيّره فوراً.",
        ],
        references=["https://cwe.mitre.org/data/definitions/615.html"],
    ),
    "email-disclosure": dict(
        title="عناوين بريد إلكتروني ظاهرة في الصفحات",
        severity="info", category="كشف المعلومات", cwe="CWE-200", owasp=None, effort="منخفض",
        description="عناوين البريد الظاهرة نصاً قد تُجمع تلقائياً لأغراض الرسائل المزعجة والتصيّد.",
        remediation=["استخدم نموذج تواصل بدلاً من عرض البريد، أو اعرض عنواناً عاماً مخصصاً لذلك."],
    ),
    "missing-security-txt": dict(
        title="ملف security.txt غير موجود",
        severity="info", category="إعدادات الخادم", cwe=None, owasp=None, effort="منخفض",
        description="ملف /.well-known/security.txt يخبر الباحثين الأمنيين كيف يبلّغونك عن الثغرات (RFC 9116).",
        remediation=["أنشئ الملف /.well-known/security.txt يحتوي على Contact و Expires على الأقل."],
        snippets={"security.txt": "Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59Z\nPreferred-Languages: ar, en"},
        references=["https://securitytxt.org/", "https://www.rfc-editor.org/rfc/rfc9116"],
    ),
    "robots-sensitive": dict(
        title="ملف robots.txt يكشف مسارات حساسة",
        severity="info", category="كشف المعلومات", cwe="CWE-200", owasp=None, effort="منخفض",
        description="robots.txt ملف عام؛ ذكر مسارات إدارية أو خاصة فيه يدلّ المهاجمين عليها مباشرة.",
        remediation=[
            "لا تعتمد على robots.txt لإخفاء المسارات؛ احمِها بالمصادقة.",
            "أزل المسارات الحساسة من الملف واستخدم ترويسة X-Robots-Tag: noindex بدلاً منه.",
        ],
        references=["https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/Robots_txt"],
    ),
    # ------------------------------------------------------------------ Active (light) probes
    "reflected-xss": dict(
        title="احتمال ثغرة XSS منعكسة (Reflected XSS)",
        severity="high", category="الحقن", cwe="CWE-79", owasp=OWASP["A03"], effort="متوسط",
        confidence="محتمل",
        description="قيمة مُدخلة في معامل URL ظهرت في الصفحة دون ترميز للأحرف الخاصة (< > \")، ما قد يسمح بحقن "
                    "سكربت يُنفَّذ في متصفح الضحية. تحتاج النتيجة إلى تحقق يدوي.",
        remediation=[
            "رمّز كل مُخرَج حسب سياقه (HTML, attribute, JavaScript, URL) باستخدام دوال الترميز في إطار العمل.",
            "استخدم محرك قوالب يرمّز تلقائياً (Twig, Blade, Jinja2, React) وتجنّب الإخراج الخام (|raw, {!! !!}, dangerouslySetInnerHTML).",
            "تحقق من المدخلات بقوائم بيضاء، وفعّل CSP كطبقة دفاع إضافية.",
        ],
        snippets={
            "php": "echo htmlspecialchars($_GET['q'], ENT_QUOTES | ENT_HTML5, 'UTF-8');",
            "javascript": "element.textContent = userInput;   // بدلاً من innerHTML",
        },
        references=[OWASP_CS + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
    ),
    "sqli-error": dict(
        title="احتمال ثغرة حقن SQL (ظهور خطأ قاعدة بيانات)",
        severity="high", category="الحقن", cwe="CWE-89", owasp=OWASP["A03"], effort="متوسط",
        confidence="محتمل",
        description="إضافة علامة اقتباس إلى معامل في الرابط أدّت إلى ظهور رسالة خطأ من قاعدة البيانات، "
                    "ما يدل على أن المدخل يُدمج مباشرة في استعلام SQL. تحتاج النتيجة إلى تحقق يدوي.",
        remediation=[
            "استخدم الاستعلامات المُعدّة مسبقاً (Prepared Statements / Parameterized Queries) في كل الاستعلامات.",
            "لا تبنِ الاستعلامات بدمج النصوص، واستخدم ORM حيث أمكن.",
            "امنح حساب قاعدة البيانات أقل الصلاحيات الممكنة، وعطّل عرض أخطاء قاعدة البيانات للمستخدم.",
        ],
        snippets={
            "php (PDO)": "$stmt = $pdo->prepare('SELECT * FROM products WHERE id = ?');\n$stmt->execute([$_GET['id']]);",
            "python": "cursor.execute(\"SELECT * FROM products WHERE id = %s\", (product_id,))",
            "node (pg)": "await client.query('SELECT * FROM products WHERE id = $1', [id]);",
        },
        references=[OWASP_CS + "SQL_Injection_Prevention_Cheat_Sheet.html"],
    ),
}


def make(finding_id: str, url: str | None = None, evidence: str | None = None, **overrides) -> Finding:
    """أنشئ Finding من قاعدة المعرفة مع إمكانية تعديل أي حقل."""
    data = copy.deepcopy(KB[finding_id])
    data.update(overrides)
    f = Finding(id=finding_id, **data)
    f.add(url, evidence)
    return f


# عناوين إنجليزية تُستخدم في مخرجات الطرفية عند --lang en (التقارير تبقى بالعربية)
TITLE_EN = {
    "tls-not-used": "Site is not served over HTTPS",
    "no-https-redirect": "No HTTP to HTTPS redirect",
    "cert-invalid": "Invalid / untrusted TLS certificate",
    "cert-expired": "TLS certificate expired",
    "cert-expiring": "TLS certificate expiring soon",
    "tls-weak-protocol": "Deprecated TLS 1.0 / 1.1 supported",
    "missing-hsts": "Missing HSTS header",
    "hsts-weak": "Weak HSTS max-age",
    "missing-csp": "Missing Content-Security-Policy",
    "csp-unsafe": "Unsafe CSP directives",
    "missing-clickjacking": "No clickjacking protection",
    "missing-xcto": "Missing X-Content-Type-Options",
    "missing-referrer-policy": "Missing Referrer-Policy",
    "missing-permissions-policy": "Missing Permissions-Policy",
    "server-version-disclosure": "Server version disclosure",
    "x-powered-by-disclosure": "Technology disclosure (X-Powered-By)",
    "cookie-no-secure": "Cookies without Secure flag",
    "cookie-no-httponly": "Cookies without HttpOnly flag",
    "cookie-no-samesite": "Cookies without SameSite",
    "cors-reflect-credentials": "CORS reflects any Origin with credentials",
    "cors-reflect": "CORS reflects any Origin",
    "cors-null-origin": "CORS accepts null Origin",
    "exposed-git": "Exposed .git repository",
    "exposed-svn": "Exposed SVN/Mercurial repository",
    "exposed-env": "Exposed .env file",
    "exposed-config": "Exposed config / backup config file",
    "exposed-backup": "Downloadable backup / database dump",
    "exposed-ds-store": "Exposed .DS_Store",
    "exposed-phpinfo": "Public phpinfo() page",
    "exposed-server-status": "Public server-status page",
    "exposed-admin-panel": "Public admin panel",
    "directory-listing": "Directory listing enabled",
    "dangerous-methods": "Dangerous HTTP methods enabled",
    "mixed-content": "Mixed content",
    "insecure-form-action": "Credentials form submitted over HTTP",
    "form-no-csrf": "POST form without visible CSRF token",
    "password-autocomplete": "Password field without autocomplete hint",
    "missing-sri": "External scripts without SRI",
    "vulnerable-js-library": "Outdated JavaScript library with known CVEs",
    "error-disclosure": "Verbose error messages",
    "sensitive-comments": "Sensitive HTML comments",
    "email-disclosure": "Email addresses disclosed",
    "missing-security-txt": "Missing security.txt",
    "robots-sensitive": "robots.txt reveals sensitive paths",
    "reflected-xss": "Possible reflected XSS",
    "sqli-error": "Possible SQL injection (DB error)",
}
