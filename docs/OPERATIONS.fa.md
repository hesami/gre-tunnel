# مدیریت و بازیابی

تمام فرمان‌های این صفحه در نشست root اجرا می‌شوند. برای نمایش منو از dualpath و برای وضعیت از dualpath status استفاده کنید. هنگام اجرای فرمان مدیریتی دیگر ابتدا از منو خارج شوید.

## آزمون و حالت‌ها

پس از راه‌اندازی هر دو ماشین، در ایران اجرا کنید.

```bash
dualpath status
dualpath test
wg show dp-wg latest-handshakes
swanctl --list-sas --ike dualpath
```

برای WireGuard زمان آخرین ارتباط و پاسخ پینگ را بررسی کنید. برای GRE وجود ESTABLISHED و dp-child با وضعیت INSTALLED و عبور واقعی بسته لازم است. active (exited) به تنهایی سلامت اتصال را ثابت نمی‌کند. برای دسترسی کاربر یک کپی از پروفایل سالم را با IP ایران و همان پورت ورودی امتحان کنید. احراز هویت، نام میزبان و پارامترهای TLS را حفظ کنید.

| دستور | کاربرد |
|---|---|
| dualpath mode wg | ثابت روی WireGuard |
| dualpath mode gre | فقط GRE در صورت فعال بودن نشست IPsec |
| dualpath mode auto | مقایسهٔ دوره‌ای هر دو مسیر |
| dualpath mode off | توقف هدایت جریان‌های جدید |
| dualpath clients | جایگزینی فهرست مبدأها در ایران برای تمام پورت‌ها |
| dualpath ports | جایگزینی کل فهرست پورت‌ها ابتدا در خارج و سپس ایران |
| dualpath backup | ذخیره تنظیمات و فایل‌های سرویس در پوشهٔ خصوصی root |
| dualpath update | بررسی و نصب آخرین انتشار عمومی روی همین میزبان |

در وضع خودکار هر مسیر با پنج پینگ و اولین پورت TCP بررسی می‌شود. دو دور خرابی یا سه دور برتری پیوسته و کافی موجب تغییر مسیر می‌شود. جابه‌جایی عادی دست‌کم ۹۰ ثانیه فاصله دارد. پینگ و TCP معیار ظرفیت نیستند. اتصال قبلی ممکن است پس از خرابی به برقراری مجدد نیاز داشته باشد. تغییر پورت‌ها و IPهای مجاز منجر به بازسازی سرویس فعال می‌شود.

## توقف و رفع خطا

```bash
journalctl -u dualpath -u dualpath-monitor -n 40 --no-pager
journalctl -k -n 100 --no-pager | grep 'apparmor="DENIED"'
```

ابتدا ایران سپس خارج با dualpath disable و dualpath stop از سرویس خارج می‌شوند. تنظیمات، وابستگی‌ها و مجوز محدود AppArmor باقی می‌مانند. کل فایروال را پاک نکنید. محدوده‌های داخلی 10.231.10.0/30 و 10.231.20.0/30 و 10.231.30.0/30 نباید با شبکهٔ موجود هم‌پوشانی داشته باشند. اگر forwarding خاموش باشد، فعال کردن آن از طرف برنامه روی ایران با بستن عبور ترافیک نامرتبط همراه است. برای ماشین دارای نقش مسیریاب این گزینه مناسب نیست.

## بازگشت به نسخهٔ قبلی DualPath

به‌روزرسانی از منو قبل از جایگزینی، فایل‌های برنامه و سرویس را ذخیره می‌کند. اگر اعمال نسخه یا شروع مجدد سرویس خطا دهد برای بازیابی آن‌ها تلاش می‌کند. افت کیفیت پس از نصب به‌طور خودکار باعث بازگشت نمی‌شود. برای بازگشت دستی پس از توقف سرویس‌ها و در صورتی که قالب تنظیمات تغییر نکرده، مسیر پشتیبان پیش از ارتقا را وارد کنید.

```bash
B=/root/dualpath-backups/REPLACE_WITH_BACKUP_NAME
(
set -e
test -f "$B/usr/local/sbin/dualpath"
test -f "$B/etc/systemd/system/dualpath.service"
test -f "$B/etc/systemd/system/dualpath-monitor.service"
install -m 0755 "$B/usr/local/sbin/dualpath" /usr/local/sbin/dualpath
install -m 0644 "$B/etc/systemd/system/"dualpath*.service /etc/systemd/system/
systemctl daemon-reload
)
```

در صورت موفقیت، ابتدا خارج بعد ایران systemctl start dualpath.service و فقط روی ایران systemctl start dualpath-monitor.service را اجرا کنید. نسخهٔ شل قدیمی مستقل است و این دستورات به آن مربوط نمی‌شوند.
