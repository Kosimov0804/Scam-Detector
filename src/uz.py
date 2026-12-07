"""
Simple Uzbek (Latin) texts for everything the bot shows to people.

The analysis code produces short English reasons (they are also used in logs and tests). `sodda()` turns each of
them into plain, everyday Uzbek that anyone understands — no technical words, no percentages.
Unknown reasons fall back to a neutral Uzbek sentence (never raw English).
"""
import logging
import re

log = logging.getLogger("uz")

# ----------------------------------------------------------------------------- verdicts and advice
SARLAVHA = {
    "SAFE": "✅ <b>Xavfsiz ko‘rinadi</b>",
    "LOW_RISK": "✅ <b>Xavf topilmadi</b>",
    "SUSPICIOUS": "⚠️ <b>Ehtiyot bo‘ling — shubhali!</b>",
    "DANGEROUS": "⛔ <b>XAVFLI — bu firibgarlik!</b>",
    "UNCHECKED": "❔ <b>Faylning ichini tekshira olmadim</b>",
}
BELGI = {"SAFE": "✅", "LOW_RISK": "✅", "SUSPICIOUS": "⚠️", "DANGEROUS": "⛔", "UNCHECKED": "❔"}
XAVFSIZ_MASLAHAT = "Firibgarlik belgilari topilmadi. Baribir: SMS-kod va karta ma’lumotini hech kimga bermang."


def maslahat(verdict: str, *, havola=False, fayl=False, kod=False, bot=False, pul=False) -> list[str]:
    """Concrete, short steps for the person — depends on what the message contained."""
    if verdict in ("SAFE", "LOW_RISK"):
        return [XAVFSIZ_MASLAHAT]
    out = []
    if havola:
        out.append("Havolani ochmang.")
    if fayl:
        out.append("Faylni ochmang va o‘rnatmang.")
    if kod:
        out.append("SMS-kod, parol va karta raqamini hech kimga aytmang — hatto «bank xodimi»ga ham.")
    if bot:
        out.append("Botga telefon raqamingizni yubormang.")
    if pul:
        out.append("Notanish odamlarga pul o‘tkazmang.")
    if verdict == "DANGEROUS":
        out.append("Yuboruvchini bloklang va shikoyat qiling (Report).")
    else:
        out.append("Agar yuboruvchini tanimasangiz — javob bermang.")
    return out


# ----------------------------------------------------------------------------- payment receipts (src/receipt.py)
OYLAR = ("yanvar", "fevral", "mart", "aprel", "may", "iyun", "iyul", "avgust", "sentabr", "oktabr", "noyabr", "dekabr")


def _sana(d, vaqt=True) -> str:
    return f"{d.year}-yil {d.day}-{OYLAR[d.month - 1]}" + (f", soat {d:%H:%M}" if vaqt else "")


def _som(n: int) -> str:
    return f"{n:,}".replace(",", " ") + " so‘m"


def chek_javobi(c: dict) -> str:
    """Reply for a payment receipt. A picture never proves that money arrived, so there is no "real receipt" answer."""
    title = {"DANGEROUS": "⛔ <b>SOXTA CHEK! Bu to‘lovga ishonmang</b>",
             "SUSPICIOUS": "⚠️ <b>Shubhali chek — ishonishga shoshilmang!</b>",
             "NO_SIGNS": "🧾 <b>Bu to‘lov cheki. Rasmning o‘zi pul tushganini isbotlamaydi</b>"}[c["verdict"]]
    lines = [title, "", f"💰 Summa: <b>{_som(c['amount'])}</b>"]
    if c["date"]:
        lines.append(f"📅 Chekdagi sana: <b>{_sana(c['date'], c['has_time'])}</b>")
        lines.append(f"🕐 Rasm yuborilgan vaqt: <b>{_sana(c['sent'])}</b>")
    why = []
    for p in c["problems"]:
        if p["kind"] == "future":
            why.append("Chekdagi vaqt hali kelmagan. Kelajakda qilingan to‘lov bo‘lmaydi — chek o‘zgartirilgan."
                       if c["verdict"] == "DANGEROUS" else
                       "Chekdagi vaqt rasm yuborilgan vaqtdan keyin. Haqiqiy chekda bunday bo‘lmasligi kerak.")
        elif p["kind"] == "no_such_date":
            why.append("Chekdagi sana kalendarda yo‘q.")
        elif p["kind"] == "fee":
            why.append(f"Komissiya noto‘g‘ri hisoblangan: {p['pct']:g}% — bu {_som(p['expected'])}, chekda esa {_som(p['fee'])}.")
    if why:
        lines += ["", "<b>Nega?</b>"] + [f"• {w}" for w in why]
    else:
        lines += ["", "Sana va hisobda xato topmadim. Lekin yaxshi yasalgan soxta chekda ham xato bo‘lmaydi."]
        if c["date"] and (c["sent"].date() - c["date"].date()).days >= 1:
            lines.append(f"⚠️ Chek {(c['sent'].date() - c['date'].date()).days} kun oldingi. Eski chekni qayta yuborgan bo‘lishlari mumkin.")
    lines += ["", "<b>Nima qilish kerak?</b>",
              "• Pul tushganini faqat <b>o‘z bank ilovangizda</b> tekshiring (balans va o‘tkazmalar tarixi).",
              "• Pul tushmaguncha tovar, xizmat yoki qaytim bermang."]
    if why:
        lines.append("• «Adashib yubordim, qaytaring» desa — pul qaytarmang, avval balansni tekshiring.")
    return "\n".join(lines)


def _flags(reasons_en: list[str]) -> dict:
    """Which concrete advice applies, from the English reasons (precise phrases, not single words)."""
    t = " ".join(reasons_en).lower()
    return {"havola": "link" in t or "sandbox vm opened" in t or "page " in t or "site" in t,
            "kod": any(k in t for k in ("code, password", "personal data", "card details", "bank card", "sms / login code",
                                        "codes, passwords")),
            "bot": "open a bot" in t or "opens a telegram bot" in t,
            "fayl": "installable" in t or "downloads" in t or "executable" in t or ".apk" in t,
            "pul": "money" in t or "investment" in t or "pig butchering" in t}


# ----------------------------------------------------------------------------- reasons: English -> simple Uzbek
_P = [  # (regex, Uzbek template) — first full match wins; \1, \2 ... are the captured parts
    # message text (predictor)
    (r"text looks like spam/scam.*", "Xabar matni firibgarlik (spam) xabarlariga juda o‘xshaydi."),
    (r"asks you to tell/send a code, password or CVV.*",
     "Sizdan SMS-kod, parol yoki karta ma’lumotini so‘ramoqda. Hech bir bank yoki xizmat buni so‘ramaydi!"),
    (r"text looks somewhat like spam .*and asks for personal data.*", "Xabar shubhali va shaxsiy ma’lumotlaringizni so‘ramoqda."),
    (r"text looks somewhat like spam .*and contains a link, bot or file.*", "Xabar shubhali va unda havola, bot yoki fayl bor."),
    (r"link (\S+) is very likely phishing/malware.*", "Havola firibgarlar saytlariga juda o‘xshaydi: \\1"),
    (r"link (\S+) looks suspicious.*", "Havola shubhali: \\1"),
    (r"link downloads an app/executable directly", "Havola bosilishi bilan telefoningizga ilova (dastur) yuklab beradi."),
    (r"mentions installable files: (.*?) — .*", "Xabarda o‘rnatiladigan fayl bor (\\1). Chatda kelgan ilovalarni o‘rnatmang."),
    (r"asks you to open a bot \((.*?)\).*",
     "Sizni botga (\\1) kirishga undamoqda. Firibgar botlar telefon raqam, kod va karta ma’lumotlarini o‘g‘irlaydi."),
    (r"all links were checked and are trusted.*", "Barcha havolalar tekshirildi — ishonchli saytlar."),
    # link details (url features)
    (r"official government website \((.*)\)", "rasmiy davlat sayti (\\1)"),
    (r"popular site \(top ([\d,]+) worldwide\)", "mashhur, ishonchli sayt"),
    (r"(Google Form|Google Docs/Forms|Microsoft Form|Yandex Form|Typeform) link.*",
     "\\1 so‘rovnomasi — so‘rovnoma uchun normal, lekin u yerga parol, karta raqami yoki SMS-kod yozmang"),
    (r"uses a raw IP address instead of a domain", "sayt nomi o‘rniga raqamli manzil (IP) ishlatilgan"),
    (r"contains '@' \(real destination hidden\)", "havolada «@» belgisi bor — haqiqiy manzil yashirilgan"),
    (r"cheap/abused top-level domain", "firibgarlar ko‘p ishlatadigan arzon domen (.xyz, .top kabi)"),
    (r"link shortener hides the real destination", "qisqartirilgan havola — qayerga olib borishi yashirin"),
    (r"hosted on a free site builder.*", "bepul sayt yasash xizmatida joylashgan — firibgarlar ko‘p ishlatadi"),
    (r"brand name used outside the real domain", "mashhur nom (bank, Telegram, Click…) soxta manzilda ishlatilgan"),
    (r"direct download of an app/executable", "bosilishi bilan ilova (dastur) yuklab beradi"),
    (r"look-alike \(punycode\) domain", "harflari o‘xshatib yasalgan soxta manzil"),
    (r"opens a Telegram BOT.*", "Telegram botini ochadi — botga telefon raqam, kod yoki karta ma’lumotini bermang"),
    (r"many sub-domains", "manzil juda uzun va chalkash"),
    (r"not HTTPS", "himoyalanmagan sayt (HTTPS emas)"),
    # page opened in the sandbox (url inspector)
    (r"page asks for a PASSWORD", "sahifa parol so‘raydi"),
    (r"page asks for your PHONE NUMBER", "sahifa telefon raqamingizni so‘raydi"),
    (r"page asks for BANK CARD details", "sahifa bank karta ma’lumotlarini so‘raydi"),
    (r"page asks for an SMS / LOGIN CODE", "sahifa SMS-kodni so‘raydi"),
    (r"link points to a private/internal address", "havola ichki (shaxsiy) tarmoq manziliga olib boradi"),
    (r"this domain does not exist", "bunday sayt mavjud emas"),
    (r"site did not respond.*", "sayt javob bermadi (allaqachon yopilgan bo‘lishi mumkin)"),
    (r"link immediately DOWNLOADS a file: (\S+).*", "havola darhol fayl yuklab beradi: \\1"),
    (r"imitates a Telegram login.*", "Telegramga kirish yoki «ovoz berish» sahifasiga o‘xshatilgan — akkauntingizni o‘g‘irlash uchun"),
    (r"page redirects with JavaScript.*", "sahifa sizni boshqa joyga yashirincha yo‘naltiradi"),
    (r"page offers app downloads: (.*)", "sahifa ilova yuklab olishni taklif qiladi: \\1"),
    (r"redirects (\d+)x: (\S+) -> (\S+)", "\\2 dan \\3 ga yo‘naltiradi"),
    (r"HTTP (\d+)", "sayt xato qaytardi (\\1)"),
    (r"downloaded file: (.*)", "yuklab olingan faylda: {\\1}"),
    # Telegram channels
    (r"(\d+) of (\d+) checked posts look like spam/scam", "kanalning \\2 ta postidan \\1 tasi firibgarlikka o‘xshaydi"),
    (r"a post links to (\S+) — (\w+) in the sandbox VM", "kanal posti xavfli saytga olib boradi: \\1"),
    # screenshots / chat patterns
    (r"starts by asking if you are someone else \(\"(.*?)\"\).*",
     "Suhbatni «\\1» deb, sizni boshqa odam bilan adashtirgandek boshlagan — bu firibgarlarning eng mashhur usuli."),
    (r"keeps talking after you said it's the wrong person", "Siz «men emasman» desangiz ham, gaplashishda davom etmoqda."),
    (r"a stranger introduces themselves \((.*?)\) and says they are from abroad",
     "Notanish odam o‘zini \\1 deb tanishtirib, chet eldan ekanini aytmoqda."),
    (r"a stranger says they are from abroad", "Notanish odam chet eldan ekanini aytmoqda."),
    (r"says their name is (.*?), but the account is named \"(.*?)\".*",
     "O‘zini «\\1» deb atayapti, lekin akkaunt nomi «\\2» — bu soxta shaxs."),
    (r"steers the chat towards (.*?) — .*",
     "Gapni «\\1» mavzusiga burmoqda — keyin odatda «investitsiya» yoki «ish» taklif qilib, pul so‘rashadi."),
    (r"claims a friend gave them your contact.*", "«Do‘stim raqamingizni berdi» deb bahona qilmoqda."),
    (r"wants to move the conversation to another app", "Suhbatni boshqa ilovaga (WhatsApp va h.k.) ko‘chirishni so‘ramoqda."),
    (r"asks about codes, passwords or card details.*", "Kod, parol yoki karta ma’lumotlarini so‘ramoqda — hech kimga bermang!"),
    (r"talks about sending/transferring money", "Pul o‘tkazish haqida gapirmoqda."),
    (r"message looks like spam/scam \(\d+%\): \"(.*)\"", "Firibgarlik xabariga o‘xshaydi: «\\1»"),
    (r"link (\S+) points to a domain that does not exist", "Havoladagi sayt mavjud emas: \\1"),
    (r"the link you sent \((.*?)\) looks (\w+) in the sandbox VM", "Siz yuborgan havola (\\1) xavfli ko‘rinadi — uni boshqalarga yubormang"),
    (r"sandbox VM opened (\S+): (.*)", "Havola xavfsiz muhitda ochib ko‘rildi (\\1): {\\2}"),
    (r"caption link opened in the VM: (\S+) — (.*)", "Izohdagi havola xavfsiz muhitda ochib ko‘rildi (\\1): {\\2}"),
    # files (bot)
    (r"file name advertises (.*?) — .*", "Fayl nomida «\\1» (chit, buzilgan dastur) — viruslar ko‘pincha shunday tarqatiladi."),
    (r"caption promotes (.*)", "Izohda «\\1» reklama qilinmoqda — bunday fayllar ko‘pincha virusli bo‘ladi."),
    (r"caption text looks like spam/scam.*", "Fayl izohi firibgarlik xabariga o‘xshaydi."),
    (r"this is an installable program — only install apps from Google Play / official sites",
     "Bu o‘rnatiladigan dastur (ilova). Ilovalarni faqat Google Play yoki rasmiy saytdan o‘rnating."),
    (r"archive — files inside could not be checked", "Bu arxiv — ichidagi fayllarni tekshira olmadim."),
    (r"could not download/check it.*", "Faylni yuklab ololmadim yoki tekshira olmadim."),
    # files (static analyzer)
    (r"double extension '(.*)' hides that this is a program", "«\\1» — rasm yoki hujjatga o‘xshatilgan, aslida dastur (virus bo‘lishi mumkin)!"),
    (r"file says '(.*)' but is really a (\w+) program", "Fayl nomi «\\1», lekin aslida bu dastur!"),
    (r"right-to-left override character.*", "Fayl nomida asl turini yashiruvchi maxsus belgi bor."),
    (r"this is an executable program \((\w+)\).*", "Bu o‘rnatiladigan dastur. Dasturlarni faqat rasmiy do‘konlardan (Google Play, App Store) o‘rnating."),
    (r"contains a hard-coded Telegram BOT TOKEN.*", "Ichida firibgarning Telegram boti kaliti bor — o‘g‘irlangan SMS va kodlar shu botga yuboriladi."),
    (r"talks to the Telegram Bot API.*", "Ma’lumotlaringizni Telegram bot orqali kimgadir yuboradi."),
    (r"contains a Discord webhook.*", "O‘g‘irlangan ma’lumotlarni Discord orqali yuboradi."),
    (r"APK is malformed.*", "Ilova fayli tekshiruvdan qochish uchun ataylab buzilgan."),
    (r"pretends to be '(.*?)' but is not the official app.*", "O‘zini «\\1» ilovasi qilib ko‘rsatmoqda, lekin u rasmiy ilova emas!"),
    (r"APK is not signed", "Ilovada rasmiy imzo yo‘q."),
    (r"signed with a DEBUG certificate.*", "Ilova Google Play’dan emas — sinov imzosi bilan qilingan."),
    (r"declares accessibility service .*", "Maxsus imkoniyatlar xizmatidan foydalanadi — telefon ekranini boshqarishi mumkin."),
    (r"requests a lot of permissions \((\d+)\)", "Juda ko‘p ruxsat so‘raydi (\\1 ta)."),
    (r"permission \w+: (.*)", "{\\1}"),
    (r"can control the screen and read everything you type.*", "telefon ekranini boshqara oladi va yozgan hamma narsangizni o‘qiydi"),
    (r"can read incoming SMS.*", "kelgan SMS’larni o‘qiydi — bank va Telegram kodlaringizni o‘g‘irlaydi"),
    (r"can read all your SMS messages", "barcha SMS xabarlaringizni o‘qiydi"),
    (r"can send SMS from your phone.*", "telefoningizdan SMS yubora oladi (pullik raqamlarga ham)"),
    (r"reads all notifications.*", "barcha bildirishnomalarni, jumladan bir martalik kodlarni o‘qiydi"),
    (r"requests device-admin rights.*", "telefon administratori huquqini so‘raydi — o‘chirish qiyin bo‘ladi, telefonni bloklashi mumkin"),
    (r"can install other apps.*", "boshqa ilovalarni o‘zi o‘rnata oladi"),
    (r"can draw over other apps.*", "boshqa ilovalar ustidan soxta oyna (masalan, soxta bank sahifasi) chiqaradi"),
    (r"reads your call history", "qo‘ng‘iroqlar tarixini o‘qiydi"),
    (r"can make phone calls", "qo‘ng‘iroq qila oladi"),
    (r"reads your contacts.*", "kontaktlaringizni o‘qiydi (do‘stlaringizga ham tarqalishi mumkin)"),
    (r"can record audio", "ovoz yozib oladi"),
    (r"can use the camera", "kamerani ishlata oladi"),
    (r"reads phone number / IMEI", "telefon raqamingiz va IMEI ni o‘qiydi"),
    (r"reads your phone number", "telefon raqamingizni o‘qiydi"),
    (r"tracks precise location", "aniq qayerdaligingizni kuzatadi"),
    (r"lists installed apps.*", "telefoningizda qaysi bank ilovalari borligini ko‘radi"),
    (r"starts automatically when the phone boots", "telefon yoqilishi bilan o‘zi ishga tushadi"),
    (r"tries to run forever in background", "doimiy yashirin ishlashga harakat qiladi"),
    (r"uses \w+: (.*)", "{\\1}"),
    (r".*\(code injection\)|starts code inside other processes.*|process hollowing", "boshqa dasturlarga yashirincha kirib oladi (virus usuli)"),
    (r".*\(keylogger\)", "klaviaturada bosgan tugmalaringizni yozib oladi"),
    (r"downloads more files from the internet", "internetdan qo‘shimcha (zararli) fayllar yuklab oladi"),
    (r"connects to the internet", "internetga ulanadi"),
    (r"encrypts data.*", "fayllaringizni qulflab qo‘yishi mumkin (to‘lov talab qiluvchi virus usuli)"),
    (r"checks for debuggers.*", "tekshiruvdan yashirinishga harakat qiladi"),
    (r"tries to gain more privileges", "ko‘proq huquq olishga harakat qiladi"),
    (r"decrypts saved browser passwords.*", "brauzerdagi saqlangan parollaringizni o‘g‘irlaydi"),
    (r"references .* — typical of password/session stealers", "parol va akkaunt o‘g‘irlovchi viruslarga xos joylarni qidiradi"),
    (r"PE header is malformed.*", "Fayl tekshiruvdan qochish uchun ataylab buzilgan."),
    (r"packed with UPX.*|section .* is encrypted/packed.*", "Dasturning asl kodi yashirilgan (shifrlangan)."),
    (r"not digitally signed", "Dasturda rasmiy imzo yo‘q."),
    (r"almost no imported functions.*", "Dastur kodini yashirgan — viruslarga xos."),
    (r"corrupted archive", "Arxiv buzilgan."),
    (r"PASSWORD-PROTECTED archive.*", "Arxiv parol bilan yopilgan — antivirus tekshira olmasligi uchun shunday qilinadi."),
    (r"archive contains executable (.*)", "Arxiv ichida dastur bor: \\1"),
    (r"zip bomb-like number of files", "Arxivda g‘ayrioddiy ko‘p fayl bor (zararli arxivga o‘xshaydi)."),
    (r"inside (.*?): (.*)", "Arxiv ichidagi «\\1»: {\\2}"),
    (r"(?:legacy )?Office document with MACROS", "Hujjat ichida yashirin dastur (makros) bor."),
    (r"obfuscated PowerShell.*", "Yashirilgan buyruqlar — kompyuteringizga virus yuklab oladi."),
    (r"script file — runs commands on your computer", "Skript fayl — kompyuteringizda buyruqlar bajaradi."),
    (r"(\w+) archive — could not look inside.*", "Arxiv ichini ko‘ra olmadim — ichidagi fayllarga ehtiyot bo‘ling."),
    (r"PDF contains JavaScript", "PDF ichida dastur kodi bor."),
    (r"PDF runs an action when opened", "PDF ochilishi bilan o‘zi biror amal bajaradi."),
    (r"PDF tries to launch a program", "PDF dastur ishga tushirishga urinadi."),
    (r"PDF has embedded files", "PDF ichiga fayl yashirilgan."),
]
_RX = [(re.compile(p, re.I | re.S), t) for p, t in _P]
_NESTED = re.compile(r"\{(.*?)\}$|\{(.*?)\}", re.S)


def sodda(en: str) -> str:
    """One English reason -> simple Uzbek. Handles 'Name: reason' prefixes and '; '-joined lists."""
    s = (en or "").strip()
    if not s:
        return ""
    if s.startswith("UZ:"):                          # already simple Uzbek
        return s[3:].strip()
    for rx, tpl in _RX:
        m = rx.fullmatch(s)
        if m:
            out = m.expand(tpl)
            # parts in {...} are lists of further English reasons
            out = re.sub(r"\{(.*?)\}", lambda mm: "; ".join(sodda(x).rstrip(".!").lower()[:1] + sodda(x).rstrip(".!")[1:]
                                                          for x in mm.group(1).split("; ") if x.strip()), out)
            return out[:1].upper() + out[1:]
    m = re.match(r"^(.{1,40}?): (.*)$", s)         # "Sender name: reason" from group screenshots
    if m and not m.group(1).startswith(("http", "permission")):
        inner = sodda(m.group(2))
        if not inner.startswith("Shubhali"):
            return f"{m.group(1)}: {inner}"
    log.warning("no Uzbek text for reason: %s", s[:120])
    return "Shubhali belgi topildi."


def sodda_list(reasons, limit=6) -> list[str]:
    out = []
    for r in reasons:
        u = sodda(r)
        if u and u not in out:
            out.append(u)
    return out[:limit]


# ----------------------------------------------------------------------------- scam stories (screenshots)
FIRIBGARLIK_TURI = {
    "wrong-number": "Bu «adashib yozdim» firibgarligiga o‘xshaydi: firibgar o‘zini boshqa odamga yozgandek ko‘rsatadi, "
                    "do‘stona suhbat boshlaydi, keyin «investitsiya», «kripto» yoki «biznes» taklif qilib, pul so‘raydi.",
    "investment": "Bu «do‘stlashib aldash» (investitsiya) firibgarligiga o‘xshaydi: chet ellik notanish odam ishonchingizni "
                  "qozonadi, so‘ng soxta savdo yoki biznes saytiga pul tikishga undaydi va pulingizni olib qochadi.",
    "stranger": "Notanish odam siz bilan aloqa o‘rnatmoqda. Ehtiyot bo‘ling: shaxsiy ma’lumot, kod va pul bermang.",
}
