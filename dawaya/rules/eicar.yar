// ملف اختبار EICAR القياسي. غير ضار، ويُستخدم للتحقق من أن الكشف يعمل end-to-end.
rule EICAR_Test_File
{
    meta:
        description = "ملف اختبار EICAR القياسي (غير ضار)"
        severity = "danger"
        author = "dawaya"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    condition:
        $eicar
}
