# معماری هدف — کلاینت چندموتوره VPN

> **وضعیت:** سند معماری هدف (Target Architecture) · نسخه ۱
> **پلتفرم‌های هدف:** Android و Linux Desktop
> **مدل محصول:** کلاینت لوکال و BYO-Config — بدون بک‌اند، بدون سرور اختصاصی

---

## ۱. هدف محصول

ساخت یک کلاینت حرفه‌ای، کراس‌پلتفرم (Android + Linux) و **چندموتوره** که هسته‌های آماده‌ی
عبور از سانسور و VPN را داخل خودش اجرا کند و کاربر بتواند با پروفایل/سابسکریپشن خودش به آن‌ها
متصل شود. هیچ پروتکل تونل یا رمزنگاری از صفر نوشته نمی‌شود؛ فقط کانفیگ تولید، مدیریت و
اتصال به هسته‌های آماده انجام می‌شود.

موتورهای موردنظر:

- **sing-box** — موتور اصلی و فرانت‌اند TUN
- **Xray-core** — موتور دوم (sidecar)
- **Psiphon Tunnel Core** — هسته‌ی Psiphon
- **Aether** — هسته‌ی Rust مبتنی بر MASQUE / WARP
- **WireGuard / Proton VPN** — از مسیر ایمپورت کانفیگ WireGuard کاربر داخل sing-box
- **Lantern** — مرجع مطالعه و الهام (اپ Flutter کامل؛ هسته‌ی جدا و قابل embed در MVP نیست)

الگوی پیاده‌سازی، پروژه‌ی [PattNG](https://github.com/patterniha/PattNG) است:
کامپایل هر هسته برای هر ABI اندروید به‌صورت `.so` (اسکریپت‌های `compile-aether.sh`،
`compile-psiphon.sh`، `compile-hevtun.sh`) و اجرا کنار اپ، با یک سرویس TUN در جلو.

---

## ۲. اصول معماری

1. **یک کدبیس UI برای هر دو پلتفرم** — رابط کاربری یک بار با Flutter نوشته می‌شود.
2. **هسته‌ی مشترک Rust** — منطق اپ (پروفایل، سابسکریپشن، ساخت کانفیگ، چرخه‌ی عمر موتورها)
   یک بار در Rust (`vpn-core`) نوشته و بین Android و Linux به اشتراک گذاشته می‌شود.
3. **موتورها آماده‌اند، ما پروتکل نمی‌نویسیم** — sing-box / Xray / Psiphon / Aether به‌صورت
   لایب‌ری یا باینری sidecar از بیرون مصرف می‌شوند.
4. **یک اتصال فعال در هر لحظه** — روی Android محدودیت سیستمی و روی Linux سیاست محصول است.
   انتخاب پروفایل در UI تعیین می‌کند کدام موتور اجرا شود.
5. **بدون بک‌اند در MVP** — همه‌چیز لوکال است: پروفایل‌ها، سابسکریپشن‌ها و کانفیگ‌ها روی
   دستگاه کاربر می‌مانند. بک‌اند (در صورت نیاز آینده) یک لایه‌ی جدا و غیرمرتبط با هسته است.
6. **هسته‌ها چسبونده به اپ نیستند** — Core Manager هسته‌ها را جدا، per-architecture و با
   چک‌سام دانلود و مدیریت می‌کند (هم برای سایز اپ، هم برای سازگاری لایسنس).
7. **GUI هرگز با دسترسی روت اجرا نمی‌شود** — روی Linux یک Helper Daemon ممتاز جدا از UI کار می‌کند.
8. **امنیت و حریم خصوصی پیش‌فرض** — Kill-switch، جلوگیری از DNS Leak و عدم لاگ‌گیری اتصال از روز اول.

---

## ۳. استک نهایی

| لایه | انتخاب | توضیح |
|---|---|---|
| رابط کاربری | **Flutter** (Android + Linux) | یک کدبیس Dart؛ خروجی APK/AAB و باینری لینوکس |
| مدیریت استیت | **Riverpod** | — |
| مسیریابی UI | `go_router` | — |
| هسته‌ی منطق مشترک | **Rust** — crate با نام `vpn-core` | پارس کانفیگ، ساخت کانفیگ موتورها، تست تأخیر، مدیریت پروفایل |
| پل Flutter ↔ Rust | **`flutter_rust_bridge`** | تولید خودکار binding |
| موتور اصلی | **sing-box** | TUN فرانت‌اند + پروتکل‌های VLESS/VMess/Trojan/SS/Hysteria2/TUIC/WireGuard/Reality |
| موتور دوم | **Xray-core** (sidecar) | موارد خاص Xray مثل XHTTP |
| Psiphon | **psiphon-tunnel-core** (Go) | لایب‌ری رسمی: gomobile برای Android / cgo و ConsoleClient برای Linux |
| Aether | **Aether** (Rust, MASQUE/HTTP3) | باینری آماده per-arch؛ خروجی SOCKS5 لوکال |
| لایه‌ی TUN اندروید | **hev-socks5-tunnel** (`tun2socks`) | تبدیل TUN به SOCKS برای sidecarها |
| اندروید نیتیو | Kotlin + `VpnService` | اجازه‌ی سیستم، Foreground Notification، Split Tunneling |
| لینوکس نیتیو | Helper Daemon به زبان Rust + systemd | ساخت TUN، اجرای sidecarها، nftables |
| ذخیره‌سازی لوکال | Drift (SQLite) | پروفایل‌ها و سابسکریپشن‌ها |
| اسرار کاربر | Android Keystore / Linux Secret Service | کلید خصوصی WireGuard، توکن‌ها |
| بک‌اند | — | در MVP وجود ندارد (BYO-Config) |

---

## ۴. هسته‌ها و روش اتصال روی هر پلتفرم

### ۴.۱ جدول خلاصه

| هسته | Android | Linux |
|---|---|---|
| **sing-box** | لایب‌ری `libbox` داخل پروسه‌ی اپ، مستقیم به `VpnService` (Packet Tunnel کامل) | باینری؛ TUN با دسترسی روت از طریق Helper Daemon |
| **Psiphon** | لایب‌ری `psi` (gomobile پچ‌شده‌ی خود Psiphon)؛ اینترفیس `PsiphonProvider.BindToDevice(fd)` مستقیم به فایل‌دیسکریپتور `VpnService` وصل می‌شود؛ در غیر این صورت SOCKS/HTTP لوکال + `hev-socks5-tunnel` | باینری ConsoleClient یا لایب‌ری cgo؛ خروجی SOCKS/HTTP لوکال → از طریق sing-box TUN |
| **Aether** | اجرای باینری به‌اسم `.so` از `nativeLibraryDir` + `hev-socks5-tunnel` به SOCKS لوکال آن (الگوی PattNG) | باینری sidecar آماده (glibc/musl) → SOCKS روی `127.0.0.1:1819` → sing-box TUN |
| **Xray-core** | باینری sidecar + `hev-socks5-tunnel` | باینری sidecar → SOCKS لوکال → sing-box TUN |
| **WireGuard / Proton** | کانفیگ `.conf` کاربر → outbound WireGuard داخل sing-box (`libbox`) | همان کانفیگ → outbound WireGuard داخل sing-box (ماژول کرنل یا userspace) |
| **Lantern** | **lantern-core** (Go/radiance) — موتور Owner | gomobile در یک AAR واحد + libbox (Android)؛ helper process (Linux) |

### ۴.۲ sing-box (موتور اصلی)

- روی Android: کتابخانه‌ی `libbox` مستقیماً TUN را از `VpnService` می‌گیرد.
- روی Linux: sing-box هم فرانت‌اند TUN است و هم outbound؛ sidecarها (Psiphon/Aether/Xray)
  پشت آن به‌صورت outbound از نوع SOCKS قرار می‌گیرند. یعنی روی Linux فقط sing-box به TUN
  و روت دسترسی دارد و بقیه‌ی هسته‌ها پروسه‌های معمولی کاربر هستند. این ساده‌ترین و امن‌ترین طرح است.

### ۴.۳ Psiphon

- مرجع: [Psiphon-Labs/psiphon-tunnel-core](https://github.com/Psiphon-Labs/psiphon-tunnel-core) (Go، GPL-3.0)
- دو مدل اتصال: **Packet Tunnel** (رله‌ی مستقیم پکت روی TUN) و **Port Forward**
  (SOCKS/HTTPS پروکسی لوکال). روی Android مدل Packet Tunnel با
  `BindToDevice(fd)` تمیزترین راه است؛ روی Linux شروع کار با مدل Proxy ساده‌تر است.
- بیلد Android با gomobile پچ‌شده‌ی خود Psiphon انجام می‌شود
  (`MobileLibrary`، پکیج `psi` با اینترفیس Start/Stop و `PsiphonProvider`).
- لیست سرورها (Server Entries) داخل باینری embed می‌شود یا طبق مکانیزم رسمی Psiphon
  از drops به‌روز می‌شود؛ ما سرور Psiphon خودمان را در MVP راه نمی‌اندازیم.
- خروجی Start موفق شامل پورت‌های SOCKS/HTTP لوکال برای مدل Proxy است.

### ۴.۴ Aether

- مرجع: [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether/releases) (Rust، AGPL-3.0)
- پروتکل‌ها: MASQUE روی HTTP/3 و HTTP/2، WireGuard، حالت‌های Nested (`--mim`، `--gool`)،
  خروجی Tor اختیاری، اسکن خودکار endpoint.
- خروجی: **SOCKS5 لوکال روی `127.0.0.1:1819`** — کنترل با فلگ CLI، متغیر محیطی یا فایل کانفیگ TOML.
- باینری آماده برای هر سه ABI اندروید (`armeabi-v7a`, `arm64-v8a`, `x86_64`) و لینوکس
  (glibc و musl استاتیک) در Releases منتشر می‌شود و برای هر فایل `.sha256` جدا هست.
- هویت WARP (کلید دیوایس) باید **پایدار** بماند؛ اگر هر بار ری‌جنریت شود، Cloudflare
  ریت‌لیمیت می‌کند. پس دیتای هویت Aether در مسیر ماندگار ذخیره می‌شود
  (Android: دیتای اپ؛ Linux: `~/.local/share/aether/` یا مسیر داده‌ی `vpn-core`).
- روی Android به روش PattNG بیلد می‌شود (`compile-aether.sh`): Cargo + NDK clang،
  لینک استاتیک `libc++` (تا خطای `libc++_shared.so not found` ندهد)، خروجی با نام
  `lib...so` در `jniLibs` قرار می‌گیرد تا از `nativeLibraryDir` به‌صورت executable اجرا شود.
  بیلد نیازمند repo پچ‌شده‌ی `quiche` کنار سورس Aether است.

### ۴.۵ Xray-core

- فقط برای پروفایل‌هایی که به قابلیت‌های خاص Xray نیاز دارند (مثلاً XHTTP یا تغییرات
  کانفیگ). به‌صورت باینری sidecar با SOCKS لوکال، هم روی Android (با hev) هم روی Linux (با sing-box TUN).
- نسخه‌ی PattNG از Xray تغییراتی دارد (اتصال به کانفیگ‌های بدون رمزنگاری برای VLESS/Trojan
  در آدرس‌های عمومی)؛ این تغییر در MVP ما پیاده نمی‌شود مگر تست واقعی نیازش نشان بدهد.

### ۴.۶ WireGuard و Proton VPN

- سرورهای رایگان Proton به‌صورت عمومی و پایدار قابل استفاده نیستند؛ کانفیگ هر کاربر به
  اکانت خودش گره خورده است.
- راه درست: کاربر فایل کانفیگ WireGuard را از Proton می‌گیرد و داخل اپ **Import** می‌کند؛
  اپ آن را به outbound از نوع WireGuard در کانفیگ sing-box تبدیل می‌کند. هسته‌ی اضافه‌ای لازم نیست.

### ۴.۷ Lantern — موتور Owner (لازم و قطعی)

- مرجع: [getlantern/lantern](https://github.com/getlantern/lantern/tree/main/lantern-core)
  (Go، GPL-3.0) — پکیج `lantern-core/mobile` قابل بیلد با gomobile است:
  `SetupRadiance`, `StartVPN`/`StopVPN`, `ConnectToServer(tag)`, `GetAvailableServers`.
- نکته‌ی معماری حیاتی: lantern-core روی **radiance** اجرا می‌شود و radiance خودش روی
  **sing-box libbox** سوار است؛ Lantern صاحب کل پشته‌ی تونل است (اکانت/سرورها، انتخاب
  سرور، پروکسی شخصی، split tunnel داخلی). پس Lantern یک «هسته‌ی کوچک SOCKSده» مثل
  Psiphon/Aether نیست؛ **موتور Owner** است (بخش ۴.۸).
- روش یکپارچه‌سازی:
  - **Android:** یک AAR واحد gomobile که هم libbox و هم `lantern-core/mobile` را پشت یک
    Go wrapper package خودمان export کند (دو Go runtime همزمان در یک اپ ممکن نیست).
    `VpnService` ما PlatformInterface هر دو را پیاده می‌کند.
  - **Linux:** مدل helper process خود Lantern (IPC داخلی‌اش)؛ به‌صورت sidecar ممتاز جدا از UI.
- Lantern به‌عنوان موتور انتخابی کاربر کنار بقیه عمل می‌کند. اگر در فاز Lantern مشخص شود
  radiance یک mixed inbound لوکال در دسترس می‌گذارد، به کلاس Provider ارتقا پیدا می‌کند.

### ۴.۸ چین‌کردن موتورها (Chaining) — زیرساخت پایه

کاربر باید بتواند چند موتور را زنجیره کند؛ مثال‌ها: Aether ورودی + sing-box خروجی،
Psiphon به‌عنوان خروجی نهایی، VLESS از داخل Aether. برای اینکه این قابلیت عام و تمیز
پیاده شود، موتورها به دو کلاس تقسیم می‌شوند:

- **کلاس Provider:** یک endpoint لوکال SOCKS5/HTTP اکسپوز می‌کند و خودش تونل را می‌سازد:
  Aether (SOCKS بومی)، Psiphon در حالت Proxy (SOCKS/HTTP لوکال)، Xray با inbound نوع socks.
  هر hop از کلاس Provider یک outbound نوع `socks` در کانفیگ sing-box می‌شود.
- **کلاس Native:** پروتکل‌هایی که sing-box خودش می‌فهمد (VLESS/Hysteria2/Trojan/VMess/SS/
  TUIC/WireGuard) — مستقیم outbound نیتیو در کانفیگ sing-box، بدون پروسه‌ی جدا.
- **کلاس Owner:** کل پشته‌ی تونل را خودش مدیریت می‌کند و داخلش نمی‌شود hop تزریق کرد:
  **Lantern (radiance)**. Owner به‌تنهایی و به‌عنوان جایگزین کل زنجیره انتخاب می‌شود.

**Composer:** sing-box نقش فرانت‌اند و آهنگساز زنجیره را دارد — روی Linux باینری sing-box
با TUN، روی Android کتابخانه‌ی libbox. زنجیره به‌صورت outboundهای دارای `detour` ساخته
می‌شود؛ معنای `detour` در sing-box: اتصال آن outbound **از طریق** outbound مقصد برقرار
می‌شود. پس برای زنجیره‌ی `[h0, h1, ..., hn]` (به ترتیب از دستگاه به سمت اینترنت):

```text
outbound_i.detour = outbound_{i-1}        (i >= 1)
route.final       = outbound_{n}          (آخرین hop = خروجی نهایی)
```

مثال `[Aether, VLESS]`: ترافیک اول وارد تونل Aether می‌شود، خروجی VLESS از داخل همان
تونل dial می‌شود و از سرور VLESS به مقصد می‌رسد. مثال برعکس `[VLESS, Psiphon]`:
خروجی نهایی Psiphon است و اتصالش از داخل VLESS برقرار می‌شود.

**چرخه‌ی عمر زنجیره (ChainRunner):**

1. همه‌ی hopهای Provider به‌صورت پروسه/لایب‌ری جدا start می‌شوند و endpoint لوکالشان
   (پورت SOCKS) اعلام می‌شود.
2. Composer کانفیگ نهایی را از روی endpointها می‌سازد (بخش Chain در `vpn-core`).
3. sing-box/libbox با TUN فرانت‌اند بالا می‌آید؛ ترافیک دستگاه وارد زنجیره می‌شود.
4. Disconnect: اول composer متوقف، بعد Providerها به ترتیب معکوس.

**مدل داده:** پروفایل زنجیره‌ای یک `ChainProfile` است: لیست مرتب `Hop { engine, uri/config }`.
پروفایل تک‌موتوره حالت خاص زنجیره‌ی یک‌عضوی است — API و UI هر دو فقط با ChainProfile
کار می‌کنند تا از روز اول چین‌کردن محدودیت طراحی نداشته باشد.

نکته‌ی Android: Providerها روی Android هم endpoint می‌دهند (Psiphon و Lantern لایب‌ری
داخل پروسه، Aether باینری اجرایی). در حالت composer، libbox خودش TUN را می‌گیرد و
نیازی به hev نیست مگر hop اول hev باشد.

---

## ۵. معماری سیستم

```mermaid
flowchart TD
    UI["Flutter UI<br/>Android + Linux مشترک"]
    CORE["vpn-core (Rust)<br/>پروفایل، سابسکریپشن، ساخت کانفیگ<br/>مدیریت چرخه عمر موتورها"]
    ENG["Engine (trait مشترک)<br/>start / stop / status / logs / stats"]
    CM["Core Manager<br/>دانلود هسته per-arch + چک sha256<br/>آپدیت و ولیدیشن نسخه"]
    AND["Android<br/>VpnService (Kotlin)<br/>libbox · psi · hev-socks5-tunnel"]
    LNX["Linux Helper Daemon (Rust + systemd)<br/>sing-box TUN فرانت‌اند"]
    SIDE["sidecarها<br/>xray · aether · psiphon<br/>SOCKS لوکال"]
    STORE["Drift/SQLite + Keystore/Secret Service"]

    UI --> CORE
    CORE --> ENG
    CORE --> CM
    CORE --> STORE
    ENG --> AND
    ENG --> LNX
    LNX --> SIDE
    AND --> SIDE
    CM --> SIDE
```

اصل کلیدی: **sing-box فرانت‌اند TUN روی Linux است** و sidecarها فقط SOCKS لوکال می‌دهند؛
روی Android هر موتور راه خودش را تا `VpnService` دارد (`libbox` و `psi` مستقیم،
بقیه با `hev-socks5-tunnel`).

---

## ۶. اجزای سیستم

### ۶.۱ Flutter UI

- یک کدبیس Dart برای هر دو پلتفرم؛ صفحات: اتصال (Connect)، پروفایل‌ها/سابسکریپشن‌ها،
  انتخاب موتور و سرور، تنظیمات (DNS، روتینگ، Kill-switch، Split Tunnel)، لاگ و آمار.
- استیت با Riverpod؛ ناوبری با `go_router`؛ تم Material 3.
- UI فقط با `vpn-core` (از طریق `flutter_rust_bridge`) و در موارد سیستمی با
  Platform Channel صحبت می‌کند و مستقیم هیچ هسته‌ای را اجرا نمی‌کند.

### ۶.۲ vpn-core (Rust)

مسئولیت‌ها:

- مدل پروفایل و سابسکریپشن و CRUD آن‌ها
- پارس فرمت‌های ورودی (بخش ۸) و نرمال‌سازی به مدل داخلی `Profile`
- ساخت کانفیگ هر موتور از روی پروفایل:
  - sing-box JSON (TUN + outbound + DNS + route rules)
  - Xray JSON (inbound SOCKS لوکال + outbound)
  - فایل کانفیگ/فلگ‌های Aether (TOML/env)
  - کانفیگ Psiphon JSON برای لایب‌ری (`ClientLibrary`) یا فایل کانفیگ ConsoleClient
- مدیریت چرخه‌ی عمر موتور فعال: start/stop/status/logs/stats (بخش ۷)
- تست تأخیر سرورها و انتخاب خودکار (URLTest)
- Core Manager: دانلود، چک‌سام، نصب و آپدیت هسته‌ها (بخش ۱۰)
- لاگ‌گیری ساخت‌یافته و آمار اتصال (بدون لاگ ترافیک کاربر)

### ۶.۳ پلتفرم اندروید (Kotlin)

- `VpnService` با دسترسی کاربر و Foreground Notification؛ `Builder` برای روت، DNS، MTU و
  Split Tunneling بر اساس اپ.
- سه مسیر اتصال به TUN:
  1. `libbox` (sing-box) — مستقیم
  2. Psiphon `psi` — با `BindToDevice(fd)` مستقیم به fd حاصل از `Builder.establish()`
  3. `hev-socks5-tunnel` — برای Aether و Xray که SOCKS لوکال می‌دهند
- ارتباط با Flutter از طریق MethodChannel: فقط `connect(profileId)`، `disconnect`،
  رویدادهای وضعیت. منطق در Kotlin نگهداری نمی‌شود؛ Kotlin فقط «بازوی پلتفرم» است.

### ۶.۴ پلتفرم لینوکس (Helper Daemon)

- یک دیمن کوچک Rust که با systemd اجرا می‌شود و با Unix Socket از `vpn-core` دستور می‌گیرد.
- مسئولیت‌ها: اجرای sing-box با TUN (دسترسی روت)، اجرای sidecarها به‌نام کاربر عادی
  (نه روت)، اعمال Kill-switch با `nftables`، چرخه‌ی عمر پروسه‌ها و جمع‌کردن لاگ آن‌ها.
- UI و `vpn-core` هرگز روت نمی‌شوند. نصب دیمن و سیاست `polkit` در فاز انتشار مشخص می‌شود.

---

## ۷. انتزاع موتورها (Engine Abstraction)

در `vpn-core` هر موتور یک اینترفیس مشترک دارد:

```rust
enum EngineKind { SingBox, Xray, Psiphon, Aether }

trait Engine {
    async fn start(&self, profile: &Profile) -> Result<ConnectionInfo>;
    async fn stop(&self) -> Result<()>;
    fn status(&self) -> EngineStatus;        // Stopped | Starting | Connected | Failed(reason)
    fn logs(&self) -> Vec<LogLine>;
    fn stats(&self) -> Stats;                  // up/down bytes, uptime, latency
    async fn healthcheck(&self) -> Result<Latency>;
}
```

قوانین:

- فقط **یک** موتور در هر لحظه فعال است؛ سوئیچ = stop قبلی + start جدید.
- هر پروفایل یک `EngineKind` دارد؛ کانفیگ خام پروفایل نزد موتور خودش می‌ماند
  و `vpn-core` آن را به فرمت اجرایی همان موتور ترجمه می‌کند.
- وضعیت، لاگ و آمار همه از یک نام و یک شکل به UI می‌رسند.
- آمار ترافیک از Clash API داخلی sing-box خوانده می‌شود و برای sidecarها از روی
  API لوکال خودشان یا تخمین پروسه.

---

## ۸. پروفایل و سابسکریپشن

### ۸.۱ فرمت‌های ورودی (Import)

- لینک‌های اشتراک URI: `vless://`، `vmess://`، `trojan://`، `ss://`، `hysteria2://`، `tuic://`
- سابسکریپشن: URL متنی (base64 یا لیست لینک‌ها) با به‌روزرسانی دوره‌ای
- فایل Clash YAML (تبدیل outboundها به خروجی sing-box)
- فایل کانفیگ sing-box ‏(JSON) و Xray ‏(JSON)
- فایل کانفیگ WireGuard ‏(`.conf`) — مسیر Proton و سایر سرویس‌ها
- QR Code برای افزودن سریع لینک
- پروفایل اختصاصی Aether (فلگ‌ها/هویت) و Psiphon (بدون کانفیگ کاربر؛ سرور از لیست embed‌شده)

### ۸.۲ مدل داده پروفایل

| فیلد | نوع | توضیح |
|---|---|---|
| `id` | UUID | شناسه یکتا |
| `name` | String | نام نمایشی |
| `engine` | EngineKind | موتور اجرا |
| `raw_config` | String | کانفیگ خام ورودی کاربر (URI/JSON/YAML/WireGuard) |
| `subscription_id` | UUID? | اگر از سابسکریپشن آمده |
| `server` | جزئیات اتصال | آدرس، پورت، پروتکل (استخراج‌شده برای نمایش و تست) |
| `latency_ms` | Option<i64> | آخرین تست تأخیر |
| `is_favorite` / `last_used_at` | — | مرتب‌سازی و میانبر اتصال |

---

## ۹. جریان اتصال

```text
۱) کاربر پروفایل را انتخاب و Connect می‌زند.
۲) vpn-core کانفیگ متناسب با موتور پروفایل را می‌سازد.
۳) Core Manager مطمئن می‌شود هسته‌ی آن موتور و معماری دستگاه نصب و سالم است.
۴) موتور اجرا می‌شود:
   - Android: VpnService/establish یا bind مستقیم fd
   - Linux: Helper Daemon، sing-box TUN + sidecar در صورت نیاز
۵) سلامت اتصال چک می‌شود (handshake + تست واقعی ترافیک، نه فقط پاسخ handshake)
۶) وضعیت Connected + آمار (سرعت، زمان اتصال، آپ‌تایم) به UI می‌رسد.
   در صورت خطا: وضعیت Failed با دلیل و دکمه‌ی تلاش مجدد / انتخاب سرور دیگر.
```

---

## ۱۰. Core Manager

- هسته‌ها **داخل باینری اپ چسبونده نمی‌شوند**؛ جدا دانلود، نصب و آپدیت می‌شوند.
- برای هر هسته و هر معماری (`x86_64`, `aarch64`, `armv7` در لینوکس؛
  `armeabi-v7a`, `arm64-v8a`, `x86_64` در اندروید) یک manifest نسخه‌دار نگهداری می‌شود.
- قبل از اجرا: چک `sha256` فایل دانلودشده با مقدار منتشرشده؛ در صورت عدم تطابق اجرا متوقف می‌شود.
- محل نصب:
  - Android: دیتای اپ (`nativeLibraryDir` برای ترفند `.so`‌های اجرایی، طبق الگوی PattNG)
  - Linux: مسیر داده‌ی کاربر (مثلاً `~/.local/share/<app>/cores/`)
- هسته‌های sidecar همیشه با کمترین دسترسی اجرا می‌شوند (کاربر عادی، بدون روت).

---

## ۱۱. روتینگ، DNS و Kill-switch

- **Rule-setها:** ایران (GeoIP/Geosite مخصوص)، جهانی (Global)، و حالت‌های سفارشی کاربر؛
  به‌روزرسانی rule-setها ریموت و زمان‌بندی‌شده داخل `vpn-core`.
- **DNS:** رزالور داخلی با DoH/DoT؛ از DNS Leak جلوگیری می‌شود و DNS لوکال ISP وارد تونل نمی‌شود.
- **Kill-switch:** در Linux با `nftables` (در صورت قطع تونل، ترافیک به بیرون blocked)؛
  در Android با مفهوم Always-on / قفل‌کردن روت در خود `VpnService`.
- **Split Tunneling:** Android بر اساس اپ؛ Linux در فازهای بعد بر اساس Process/UID.
- **IPv6:** مدیریت آگاهانه؛ یا کامل داخل تونل یا blocked — هیچ نشتی IPv6 خام به بیرون.

---

## ۱۲. ذخیره‌سازی و امنیت

- پروفایل‌ها و سابسکریپشن‌ها: Drift/SQLite روی دستگاه.
- اسرار (کلید خصوصی WireGuard و هویت Aether و هر توکن): Android Keystore و Linux Secret Service؛
  هرگز در فایل ساده‌ی متنی.
- هویت Aether و دیتای Psiphon در مسیر ماندگار؛ پاک‌شدن آن‌ها یعنی ثبت دیوایس/دانلود مجدد.
- هیچ لاگی از ترافیک، مقصد یا محتوای کاربر ثبت نمی‌شود؛ لاگ‌ها فقط خطای اتصال و وضعیت هسته‌اند.
- هسته‌های دانلودشده فقط با چک‌سام اجرا می‌شوند (بخش ۱۰).

---

## ۱۳. ساختار Repository

```text
VPn/
├── ARCHITECTURE.md            # همین سند
├── apps/
│   └── client/                # Flutter (Android + Linux)
│       ├── lib/               # UI و Riverpod
│       ├── android/           # Kotlin: VpnService + MethodChannel
│       └── linux/             # بیلد لینوکس + ثبت Helper Daemon
├── crates/
│   ├── vpn-core/              # هسته‌ی مشترک Rust (پروفایل، کانفیگ، موتورها)
│   └── linux-daemon/          # Helper Daemon لینوکس (TUN، nftables، sidecarها)
├── cores/                     # manifest و اسکریپت بیلد هسته‌ها (compile-*.sh)
│   ├── sing-box/
│   ├── xray/
│   ├── psiphon/
│   └── aether/
└── infra/                     # CI، بسته‌بندی انتشار (deb/AppImage/Flatpak)
```

---

## ۱۴. بیلد و انتشار

- **Android:** APK/AAB؛ هسته‌ها per-ABI در `jniLibs` (`.so`‌های اجرایی با ترفند PattNG) و
  یا دانلود زمان اجرا از Core Manager؛ حداقل SDK هم‌ردیف Android 7+ برای پوشش دستگاه‌های رایج.
- **Linux:** باینری Flutter + هسته‌های sidecar (دانلودشده یا بسته‌بندی‌شده)؛
  خروجی انتشار در قالب `.deb`، `AppImage` یا `Flatpak` — انتخاب نهایی بسته به تست نصب روی توزیع‌های هدف.
- **CI:** بیلد خودکار هر هسته per-arch + چک‌سام + تست دود (اتصال واقعی به یک خروجی آزمایشی).

---

## ۱۵. لایسنس و سازگاری انتشار

| هسته | لایسنس | اثر |
|---|---|---|
| sing-box | GPL-3.0 | انتشار عمومی بسته نیازمند رعایت شرایط GPL است |
| Psiphon Tunnel Core | GPL-3.0 | همان |
| Aether | AGPL-3.0 | سخت‌گیرانه‌ترین؛ دانلود جدا و اجرا به‌صورت پروسه‌ی مستقل ریسک را کم می‌کند |
| Xray-core | MPL-2.0 | سبک‌تر؛ تغییرات فایل‌محور |
| Lantern (مرجع) | GPL-3.0 | فقط مرجع مطالعه، نه کد کپی‌شده در MVP |

استراتژی انتشار: برای استفاده‌ی شخصی و توسعه مشکلی نیست. برای انتشار عمومی/تجاری،
هسته‌ها به‌صورت **دانلودشدنی و جدا از اپ** نگه داشته می‌شوند (Core Manager) تا اپ
به یک باینری یکپارچه‌ی دارای قفل لایسنس تبدیل نشود؛ این تصمیم نهایی حقوقی قبل از انتشار عمومی گرفته می‌شود.

---

## ۱۶. فازبندی اجرا (MVP)

| فاز | کار | خروجی قابل تست |
|---|---|---|
| ۰ | اسکافولد: Flutter (Android+Linux) + `vpn-core` + اینترفیس Engine به‌صورت stub | اپ روی هر دو پلتفرم بالا می‌آید، صفحه‌ی Connect و لیست پروفایل |
| ۱ | **sing-box** روی هر دو پلتفرم (`libbox` در Android، باینری+TUN در Linux) | اتصال واقعی با یک پروفایل VLESS/Hysteria2 |
| ۲ | **Aether روی Linux** — باینری sidecar + هویت پایدار + SOCKS | اتصال از طریق sing-box TUN به خروجی Aether |
| ۳ | **Psiphon روی Linux** — ConsoleClient در حالت Proxy | اتصال از طریق sing-box TUN به SOCKS پسیفون |
| ۴ | **Psiphon روی Android** — بیلد `MobileLibrary` با gomobile پچ‌شده | اتصال مستقیم `BindToDevice(fd)` در `VpnService` |
| ۵ | **Xray-core** به‌عنوان sidecar (Android با hev، Linux با sing-box) | پروفایل XHTTP/مخصوص Xray |
| ۶ | Aether روی Android (ترفند `.so` اجرایی + hev، طبق PattNG) | تست روی گوشی واقعی؛ در صورت شکنندگی، فورک cdylib بررسی می‌شود |
| ۷ | پولیش: تست تأخیر گروهی، Kill-switch، آمار، Rule-setهای منطقه‌ای، Core Manager آپدیت | نسخه‌ی قابل انتشار شخصی |

هر فاز به‌تنهایی «اتصال واقعی» دارد؛ هیچ فازی روی موک جلو نمی‌رود.

---

## ۱۷. ریسک‌ها و نکات باز

1. **اجرای باینری روی Android:** اندرویدهای جدید اجرای فایل‌های دیتای اپ را محدود می‌کنند؛
   الگوی PattNG (`lib*.so` در `nativeLibraryDir`) روی گوشی‌های هدف باید تست واقعی شود.
   جایگزین مطمئن‌تر در صورت نیاز: فورک کردن Aether به‌صورت cdylib داخل پروسه.
2. **بیلد Aether:** نیازمند `quiche` پچ‌شده کنار سورس و لینک استاتیک `libc++` است (طبق `compile-aether.sh` در PattNG).
3. **بیلد Psiphon برای Android:** gomobile باید نسخه‌ی پچ‌شده‌ی خود Psiphon باشد؛ API ناپایدار و نیازمند نگهداری است.
4. **دسترسی روت روی Linux:** Helper Daemon نقطه‌ی حساس امنیتی است؛ سیاست نصب، `polkit` و
   اینکه دیمن دقیقاً چه دستورهایی را قبول می‌کند باید در فاز انتشار دقیق شود.
5. **تغییرات upstream:** هر چهار هسته فعال و در حال تغییرند؛ Core Manager باید آپدیت و
   رول‌بک نسخه را پشتیبانی کند.
6. **لایسنس:** تصمیم انتشار عمومی (بسته‌ی یکپارچه یا هسته‌های دانلودشدنی) قبل از اولین
   انتشار عمومی نهایی می‌شود (بخش ۱۵).

---

## ۱۸. تصمیم‌های ثابت‌شده

- استک UI: **Flutter + Riverpod**؛ هسته‌ی منطق: **Rust (`vpn-core`)** با `flutter_rust_bridge`.
- موتور اصلی: **sing-box**؛ موتور دوم: **Xray-core**؛ هسته‌های عبور: **Psiphon** و **Aether**.
- Lantern: **موتور Owner** (lantern-core/radiance) — در زنجیره‌ی Providerها شرکت نمی‌کند؛ حالت خاص تک‌موتوره‌ی Owner است.
- Proton/WireGuard: **فقط از مسیر ایمپورت کانفیگ کاربر**.
- پلتفرم‌ها: **Android + Linux**؛ بدون بک‌اند در MVP؛ **یک اتصال فعال هم‌زمان**.
- الگوی مرجع پیاده‌سازی: **PattNG** (بیلد per-ABI هسته‌ها و ترفند اجرای `.so` روی Android).
