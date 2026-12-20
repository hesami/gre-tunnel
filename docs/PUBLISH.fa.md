# راهنمای انتشار در hesami/gre-tunnel

## ۱. ادغام فایل‌ها

از مخزن موجود در شاخه main یک کپی محلی به‌روز داشته باشید. محتویات بسته را روی ریشهٔ همان مخزن کپی کنید. پوشهٔ مخفی .github را هم منتقل کنید. README جدید جایگزین راهنمای قبلی می‌شود. gre-manager.sh و تاریخچهٔ Git را حفظ کنید. فایل‌های dist خروجی ساخت و در gitignore هستند.

اگر مخزن خصوصی است، پیش از عمومی کردن همهٔ تاریخچه، شاخه‌ها، تگ‌ها، فایل‌های قدیمی و خروجی‌های Actions را برای اطلاعات حساس بررسی کنید. در صورت وجود راز، آن را تعویض کنید. عمومی کردن مخزن برای روش نصب از فایل ضروری نیست.

در Git Bash یا PowerShell از داخل مخزن، تغییرات را ببینید و فقط فایل‌های انتشار را اضافه کنید.

```bash
git status --short
git add .github/workflows/dualpath-ci.yml .github/workflows/dualpath-release.yml .gitignore .gitattributes README.md RELEASE.md CHANGELOG.md SECURITY.md dualpath.py deploy.py install.sh tools tests docs
git diff --cached --stat
git diff --cached --check
git commit -m "Release DualPath v2.1.0"
git push origin main
```

در صورت حفاظت شاخه، از مسیر Pull Request معمول خودتان استفاده کنید. دسترسی Git برای ثبت workflowها لازم است.

## ۲. فقط یکی از راه‌های انتشار را انتخاب کنید

**راه پیشنهادی** پس از سبز شدن DualPath tests، به Actions → DualPath release → Run workflow بروید، شاخه main را انتخاب و اجرا کنید. GitHub Actions با توکن داخلی و دسترسی contents: write تگ v2.1.0 و Release را ایجاد می‌کند. نیازی به ساخت توکن شخصی در مخزن نیست.

**راه دوم** اگر انتشار با Git را ترجیح می‌دهید، روی همان commit این دو دستور را اجرا کنید.

```bash
git tag -a v2.1.0 -m "DualPath v2.1.0"
git push origin v2.1.0
```

**راه سوم** اگر در وب GitHub یک Release را دستی می‌سازید، تگ v2.1.0 باید به commit جدید اشاره کند. متن RELEASE.md را استفاده کنید. پس از انتشار، workflow به رویداد published پاسخ می‌دهد و فایل‌ها را اضافه می‌کند. در مخزنی با Immutable Releases یا Actions غیرفعال، در پیش‌نویس و پیش از Publish چهار فایل dist را دستی آپلود کنید. در حالت دستی workflow انتشار را غیرفعال کنید تا آپلود تکراری رخ ندهد.

## ۳. کنترل نتیجه

در [آخرین انتشار](https://github.com/hesami/gre-tunnel/releases/latest) باید install.sh، dualpath.py، dualpath.json و SHA256SUMS را ببینید. فایل install.sh در Release باید خروجی ساخت باشد و به‌تنهایی اجرا شود. فایل هم‌نام در ریشهٔ مخزن برای نصب محلی و ساخت است. فایل‌های Source code خود گیت‌هاب جای فایل‌های انتشار را نمی‌گیرند.

برای بررسی دانلود عمومی بدون تغییر روی سرور و بدون sudo از یک محیط بدون احراز هویت GitHub اجرا کنید.

```bash
set -o pipefail
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/hesami/gre-tunnel/releases/latest/download/install.sh | bash -s -- --check
```

نتیجهٔ این نسخه باید DualPath 2.1.0 باشد. اگر به 404 برخوردید، دسترسی عمومی، Latest بودن انتشار، نام فایل و نتیجهٔ Actions را ببینید. برای به‌روزرسانی نیز دسترسی به فایل‌های انتشار لازم است.

## ۴. نصب خصوصی یا انتقال با SFTP

فایل dist/install.sh داخل این بسته، یا install.sh ضمیمهٔ Release را از دستگاه مورد اعتماد به /root/install.sh منتقل و روی هر سرور `sudo bash /root/install.sh` را اجرا کنید. این روش نیازی به دسترسی مستقیم سرور به GitHub ندارد ولی apt برای نصب پیش‌نیازها لازم است. روش دیگر اجرای `deploy.py` روی کامپیوتر دارای دسترسی SSH است. برای مخزن خصوصی به‌روزرسانی را با این دو روش انجام دهید. هیچ توکنی در دستور نصب وارد نکنید.

## نسخه‌های بعدی

در dualpath.py مقدار VERSION را با قالب X.Y.Z افزایش دهید، یادداشت RELEASE.md و CHANGELOG.md را اصلاح و `bash tools/check.sh` را اجرا کنید. برای ساخت دستی با Python، `python3 tools/build.py v2.1.0` یا معادل ویندوز آن `py -3 tools/build.py v2.1.0` را با شمارهٔ مناسب اجرا کنید. تگ با نسخهٔ فایل باید مطابق باشد. Release منتشرشده را بازنویسی نکنید. برای اصلاحات تگ بالاتری بسازید. موقع تغییر مالک مخزن، ثابت REPO، محدودیت workflow و لینک‌های راهنما را هم بازبینی کنید.
