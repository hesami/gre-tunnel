# DualPath v2.0.0

نصب دو مسیر WireGuard و GRE روی IPsec، مدیریت دسترسی، منوی جدا برای سرور ورودی و خروجی و به‌روزرسانی از Release.

روی Ubuntu ابتدا در سرور خارج و سپس در ایران اجرا کنید. در نصب جدید هر دو پنجرهٔ SSH را باز نگه دارید.

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/hesami/gre-tunnel/releases/latest/download/install.sh | sudo bash
```

این دستور برای انتشار عمومی است. اگر مخزن خصوصی است، فایل install.sh ضمیمهٔ انتشار را دریافت و با sudo bash install.sh اجرا کنید. برای نصب از کامپیوتر شخصی با SSH کلیدمحور، deploy.py را کنار dualpath.py اجرا کنید.

پس از نصب با sudo dualpath منو و با sudo dualpath update به‌روزرسانی را اجرا کنید. نصب روی نسخهٔ قبلی DualPath وقفهٔ کوتاه دارد. پورت‌های gre-manager.sh به‌طور خودکار منتقل نمی‌شوند. لطفاً پیش از انتقال ترافیک اصلی، یک ورودی آزمایشی را بررسی کنید.
