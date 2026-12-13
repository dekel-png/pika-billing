"""
engine.py — ליבת מערכת החיובים של ג.ד. פיקה הולדינגס בע"מ (ח.פ 515980514)

גלגול-ווב של build/sim-billing/sim_billing.py (my-aios, 06/08/2026):
קובץ חיובים (שם, טלפון, סכום) → ולידציה → חשבונית מס/קבלה בחשבונית ירוקה
לכל שורה → SMS/וואטסאפ עם לינק למסמך.

עקרונות שלא זזים:
- שער בטיחות: לפני כל הפקה מאמתים שהחשבון המחובר בחשבונית ירוקה הוא ג.ד. פיקה
  (EXPECTED_TAX_ID). חשבון אחר ⇒ עצירה, שום מסמך לא נוצר.
- מניעת חיוב כפול: מקור האמת הוא הספרים עצמם — לפני ריצה שולפים מחשבונית ירוקה
  את כל מסמכי החודש ומדלגים על טלפון שכבר קיבל מסמך. עמיד גם ב-redeploy בענן
  (אין תלות בדיסק מקומי).
- ההודעה ללקוח נשלחת רק אחרי שהמסמך הופק בהצלחה.
- SMS = מקטע אחד: לינק קצר חתום (/d/<token>) במקום הלינק הארוך של חשבונית ירוקה.

כל הסודות ב-env בלבד: SIM_BILLING_GI_KEY/SECRET, INFORU_USER/TOKEN,
GREEN_API_BOT_INSTANCE_ID/TOKEN.
"""

from __future__ import annotations
import os
import io
import re
import csv
import calendar
import time
import hmac
import uuid
import base64
import hashlib
import binascii
import unicodedata
from datetime import datetime
from dataclasses import dataclass, field

import requests

try:
    from zoneinfo import ZoneInfo
    IL_TZ = ZoneInfo("Asia/Jerusalem")
except Exception:
    IL_TZ = None

GI_BASE = os.getenv("SIM_BILLING_GI_BASE", "https://api.greeninvoice.co.il/api/v1").strip()
GI_OAUTH_URL = os.getenv("SIM_BILLING_GI_OAUTH_URL",
                         "https://api.morning.co/idp/v1/oauth/token").strip()
EXPECTED_TAX_ID = os.getenv("EXPECTED_TAX_ID", "515980514").strip()
BUSINESS_NAME = "ג.ד. פיקה הולדינגס בע\"מ"

DOC_TYPE = int(os.getenv("DOC_TYPE", "320"))           # 320 = חשבונית מס/קבלה
PAYMENT_TYPE = int(os.getenv("PAYMENT_TYPE", "4"))     # 4 = הוראת קבע/העברה
VAT_RATE = float(os.getenv("VAT_RATE", "0.18"))
VAT_MODE = os.getenv("VAT_MODE", "included").strip()   # included | add | exempt
LINE_DESCRIPTION = os.getenv("LINE_DESCRIPTION",
                             "חיוב בעבור חבילת תקשורת - חיוב חודשי {month}")
DOC_REMARKS = os.getenv("DOC_REMARKS", "חיוב חודשי בהוראת קבע - חבילת תקשורת")
SMS_SENDER = os.getenv("SMS_SENDER", "GD-PIKA")
MESSAGE_TEMPLATE = os.getenv("MESSAGE_TEMPLATE",
    "שלום {name}, חשבונך חויב ב-{amount} ₪ עבור קו הסלולר לחודש {month}. "
    "המסמך שלך: {link}\n"
    "Hello {name}, your account was charged {amount} ILS for your mobile line "
    "({month}). Your document: {link}\nG.D. Pika Holdings")

# ל-SMS: הודעה קומפקטית באנגלית (עברית כופה קידוד UCS-2 — 70 תווים למקטע במקום
# 160 — והתבנית המלאה הייתה עולה ~5 מקטעים בתשלום לכל עובד).
# לקח מריצת 17/08/2026: הלינק החתום של חשבונית ירוקה הוא ~290 תווים ⇒ כל הודעה
# הייתה 3 מקטעים (142 הודעות = $86.52). עם הלינק הקצר (/d/<token>, למטה) והתבנית
# הזו ההודעה נכנסת למקטע אחד — שליש מהעלות.
SMS_MESSAGE_TEMPLATE = os.getenv("SMS_MESSAGE_TEMPLATE",
    "G.D. Pika: {name}, receipt {month} ({amount} ILS): {link}")
SMS_NAME_MAX = 40   # שם ארוך יותר נחתך — שומר על מקטע אחד גם עם השם הארוך בקובץ

SMS_CHANNELS = ("inforu", "twilio")


def sms_safe_name(name: str) -> str:
    """שם ל-SMS: ASCII בלבד (תו יחיד מחוץ ל-GSM-7 מקפיץ את כל ההודעה ל-UCS-2 —
    70 תווים למקטע), חתוך ל-SMS_NAME_MAX."""
    folded = unicodedata.normalize("NFKD", str(name or ""))
    ascii_ = "".join(c for c in folded if c.isascii() and (c.isalnum() or c in " .'-"))
    ascii_ = re.sub(r"\s+", " ", ascii_).strip()
    if not re.search(r"[A-Za-z0-9]", ascii_):
        ascii_ = "Customer"
    return ascii_[:SMS_NAME_MAX].rstrip()


def build_message(name: str, amount, month: str, link: str) -> str:
    if channel() in SMS_CHANNELS:
        return SMS_MESSAGE_TEMPLATE.format(name=sms_safe_name(name), amount=amount,
                                           month=month, link=link)
    return MESSAGE_TEMPLATE.format(name=name, amount=amount, month=month, link=link)


# --------------------------------------------------------- מקטעי SMS ועלות
# טבלת GSM 03.38 (בסיסית + מורחבת). כל תו אחר ⇒ UCS-2.
_GSM7 = set("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
            "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
_GSM7_EXT = set("^{}\\[~]|€")
SMS_SEGMENT_COST_USD = float(os.getenv("SMS_SEGMENT_COST_USD", "0.2575"))  # Twilio→IL, מחירון 09/2026 (פולבק)
_PRICE_CACHE: dict = {"usd": None, "ts": 0.0}


def twilio_segment_price() -> float:
    """מחיר מקטע SMS לישראל מה-Pricing API של Twilio — המקסימום בין המפעילים, כי
    "הכול או כלום" חייב את המחיר הגרוע ביותר. מטמון 12 שעות; פולבק ל-SMS_SEGMENT_COST_USD."""
    if channel() != "twilio":
        return SMS_SEGMENT_COST_USD
    now = time.time()
    if _PRICE_CACHE["usd"] and now - _PRICE_CACHE["ts"] < 43200:
        return _PRICE_CACHE["usd"]
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    tok = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    if not sid or not tok:
        return SMS_SEGMENT_COST_USD
    try:
        r = requests.get("https://pricing.twilio.com/v1/Messaging/Countries/IL",
                         auth=(sid, tok), timeout=15)
        if r.ok:
            prices = [float(p.get("current_price") or 0)
                      for o in (r.json() or {}).get("outbound_sms_prices", [])
                      for p in o.get("prices", [])]
            mx = max(prices, default=0.0)
            if mx > 0:
                _PRICE_CACHE.update(usd=mx, ts=now)
                return mx
    except Exception:
        pass
    return SMS_SEGMENT_COST_USD


def sms_segments(text: str) -> int:
    """כמה מקטעי SMS (בתשלום) ההודעה תופסת — אותו חישוב כמו אצל הספק."""
    if all(c in _GSM7 or c in _GSM7_EXT for c in text):
        n = sum(2 if c in _GSM7_EXT else 1 for c in text)
        return 1 if n <= 160 else -(-n // 153)
    n = len(text)
    return 1 if n <= 70 else -(-n // 67)


def sms_wave_estimate(rows: list[dict], month: str) -> dict:
    """אומדן לפני ריצה: מקטעים ועלות של כל ההודעות בגל (עם הלינק שבאמת יישלח)."""
    if short_links_enabled():
        sample_link = f"{PUBLIC_BASE_URL}/d/" + "x" * SHORT_TOKEN_LEN
    else:
        sample_link = "https://www.greeninvoice.co.il/api/v1/documents/download?d=" + "x" * 230
    segs = 0
    for r in rows:
        segs += sms_segments(build_message(r["name"], f"{r['amount']:g}", month, sample_link))
    price = twilio_segment_price()
    return {"messages": len(rows), "segments": segs, "price": price,
            "usd": round(segs * price, 2),
            "per_message": (segs / len(rows)) if rows else 0}


def twilio_balance() -> float | None:
    """יתרת Twilio בדולרים; None אם לא twilio או שה-API לא ענה (fail-open — לא חוסם ריצה)."""
    if channel() != "twilio":
        return None
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    tok = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    if not sid or not tok:
        return None
    try:
        r = requests.get(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Balance.json",
                         auth=(sid, tok), timeout=15)
        if r.ok:
            return float((r.json() or {}).get("balance") or 0)
    except Exception:
        pass
    return None


# ------------------------------------------------------------ לינק קצר ל-SMS
# ה-token = מזהה המסמך (UUID, 16 בייט) ב-base64url (22 תווים) + 8 תווי חתימת HMAC
# על SECRET_KEY. בלי מסד נתונים ובלי שירות קיצור חיצוני: בלחיצה השרת שולף מחשבונית
# ירוקה את הלינק החתום הטרי של המסמך ומפנה אליו (app.py: /d/<token>).
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "https://pika-billing.onrender.com").rstrip("/")
SHORT_TOKEN_LEN = 30


def _link_secret() -> bytes:
    return os.getenv("SECRET_KEY", "").encode("utf-8")


def short_links_enabled() -> bool:
    return os.getenv("SHORT_LINKS", "1") == "1" and bool(_link_secret())


def _tag(body: str) -> str:
    sig = hmac.new(_link_secret(), body.encode("ascii"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode("ascii")[:8]


def short_token(doc_id: str) -> str:
    body = base64.urlsafe_b64encode(uuid.UUID(str(doc_id)).bytes).decode("ascii").rstrip("=")
    return body + _tag(body)


def short_link(doc_id: str) -> str:
    """הלינק הקצר למסמך, או '' אם כבוי / אין SECRET_KEY / המזהה לא UUID — הקורא
    נופל ללינק המלא של חשבונית ירוקה."""
    if not short_links_enabled():
        return ""
    try:
        return f"{PUBLIC_BASE_URL}/d/{short_token(doc_id)}"
    except (ValueError, AttributeError, TypeError):
        return ""


def resolve_short_token(token: str) -> str | None:
    """token → מזהה מסמך, או None אם החתימה לא תקפה."""
    if not token or len(token) != SHORT_TOKEN_LEN or not _link_secret():
        return None
    body, tag = token[:22], token[22:]
    if not re.fullmatch(r"[A-Za-z0-9_-]{22}", body) or not hmac.compare_digest(tag, _tag(body)):
        return None
    try:
        return str(uuid.UUID(bytes=base64.urlsafe_b64decode(body + "==")))
    except (ValueError, binascii.Error):
        return None


def gi_doc_url(headers, doc_id: str) -> str:
    """הלינק החתום הטרי של מסמך קיים (לצורך ההפניה מהלינק הקצר)."""
    g = requests.get(f"{GI_BASE}/documents/{doc_id}", headers=headers, timeout=30)
    if g.status_code == 401:
        raise GiError("טוקן חשבונית ירוקה פג")
    if g.ok:
        u = _extract_url(g.json() or {})
        if u:
            return u
    g = requests.get(f"{GI_BASE}/documents/{doc_id}/download/links", headers=headers, timeout=30)
    if g.ok:
        b2 = g.json() or {}
        return b2.get("origin") or b2.get("url") or _extract_url(b2) or ""
    return ""

# ערוץ שליחה: dry (בלי הודעות) | inforu (SMS) | whatsapp (Green API)
def channel() -> str:
    return os.getenv("SEND_CHANNEL", "dry").strip().lower()


COLUMN_ALIASES = {
    "passport": ["מספר דרכון", "דרכון", "passport_number", "passport", "passport no",
                 "passport_no", "passport number"],
    "name":   ["שם מלא", "שם", "שם פרטי", "שם עובד", "שם העובד", "עובד",
               "full_name", "full name", "name", "first name", "first_name",
               "worker"],
    "lastname": ["שם משפחה", "משפחה", "last_name", "last name", "surname",
                 "family name", "family_name"],
    "phone":  ["מספר טלפון", "טלפון", "נייד", "מס טלפון", "מס' טלפון",
               "phone_number", "phone number", "phone", "mobile"],
    "amount": ["סכום", "מחיר", "סכום חיוב", "סכום לחיוב", "סכום גבייה", "סכום גביה",
               "סכום לגבייה", "גבייה", "גביה", "amount", "price"],
    "gmt":    ["מספר חשבון gmt", "חשבון gmt", "gmt_account_number", "gmt_account",
               "gmt account", "gmt", "מספר ארנק gmt", "ארנק gmt"],
}

# עמודות רשות: המערכת עובדת גם בלעדיהן (שם-משפחה מתמזג לשם; GMT מושמט מהקבלה)
OPTIONAL_FIELDS = ("lastname", "gmt")


# ---------------------------------------------------------------- קריאת קובץ

def read_rows_from_bytes(blob: bytes, filename: str):
    """CSV/XLSX → (header, rows). זורק ValueError עם הסבר בעברית."""
    if filename.lower().endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(blob), read_only=True, data_only=True)
        ws = wb.active
        rows = [[c for c in row] for row in ws.iter_rows(values_only=True)]
        wb.close()
    else:
        text = None
        for enc in ("utf-8-sig", "cp1255", "utf-8"):
            try:
                text = blob.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            raise ValueError("לא הצלחתי לקרוא את קידוד הקובץ — לשמור כ-CSV UTF-8 או Excel")
        rows = list(csv.reader(text.splitlines()))
    rows = [r for r in rows if any(str(c).strip() for c in r if c is not None)]
    if not rows:
        raise ValueError("הקובץ ריק")
    header = [str(c).strip() if c is not None else "" for c in rows[0]]
    return header, rows[1:]


def map_columns(header):
    mapping = {}
    lower = [h.strip().lower() for h in header]
    for fieldname, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias.lower() in lower:
                mapping[fieldname] = lower.index(alias.lower())
                break
    missing = [f for f in ("passport", "name", "phone", "amount") if f not in mapping]
    if missing:
        heb = {"passport": "מספר דרכון", "name": "שם", "phone": "מספר טלפון",
               "amount": "סכום"}
        raise ValueError(
            f"חסרות עמודות בקובץ: {', '.join(heb[m] for m in missing)}. "
            f"נמצאו הכותרות: {', '.join(h for h in header if h)}. "
            f"עמודות חובה: מספר דרכון, שם, מספר טלפון, סכום (רשות: שם משפחה, חשבון GMT)")
    return mapping


def normalize_phone(raw):
    # תא מספרי מאקסל (openpyxl מחזיר float/int) — המרה מדויקת בלי לאבד ספרות
    if isinstance(raw, float) and raw.is_integer():
        raw = str(int(raw))
    elif isinstance(raw, int):
        raw = str(raw)
    s = str(raw or "").strip()
    # "5.01E+08" ב-CSV = אקסל דרס את המספר; הספרות האמיתיות אבדו — אין שחזור
    if re.fullmatch(r"\d+(\.\d+)?[eE][+\-]?\d+", s):
        return None, (f"המספר נשמר באקסל בפורמט מדעי ({raw}) והספרות אבדו — "
                      f"יש להגדיר את עמודת הטלפון כטקסט (Text) ולמלא מחדש")
    if s.endswith(".0"):
        s = s[:-2]
    s = re.sub(r"[\s\-().]", "", s)
    if s.startswith("+"):
        s = s[1:]
    if s.startswith("00972"):
        s = s[4:]
    if s.startswith("972"):
        digits = s[3:]
        if digits.startswith("0"):
            digits = digits[1:]
    elif s.startswith("0"):
        digits = s[1:]
    elif s.isdigit() and len(s) == 9 and s.startswith("5"):
        digits = s
    else:
        return None, f"מספר לא מזוהה: {raw}"
    if not (digits.isdigit() and len(digits) == 9 and digits.startswith("5")):
        return None, f"מספר לא תקין (צריך נייד ישראלי): {raw}"
    return "972" + digits, None


def parse_amount(raw):
    s = str(raw or "").replace("₪", "").replace(",", "").strip()
    try:
        val = round(float(s), 2)
    except ValueError:
        return None, f"סכום לא תקין: {raw}"
    if not (0 < val <= 5000):
        return None, f"סכום חריג ({val}) — בדיקה ידנית"
    return val, None


def _clean_id(raw) -> str:
    """דרכון / חשבון GMT: תא מספרי מאקסל → מחרוזת מדויקת; רווחים החוצה."""
    if isinstance(raw, float) and raw.is_integer():
        raw = str(int(raw))
    elif isinstance(raw, int):
        raw = str(raw)
    s = str(raw or "").strip()
    if s.endswith(".0"):
        s = s[:-2]
    return re.sub(r"\s+", "", s)


def load_charges(blob: bytes, filename: str):
    """מחזיר (רשימת שורות תקינות, רשימת שגיאות)."""
    header, raw_rows = read_rows_from_bytes(blob, filename)
    cols = map_columns(header)
    good, bad, seen_phone, seen_pass = [], [], {}, {}
    for i, r in enumerate(raw_rows, start=2):
        def cell(f):
            if f not in cols:
                return None
            idx = cols[f]
            return r[idx] if idx < len(r) else None
        passport = _clean_id(cell("passport"))
        name = str(cell("name") or "").strip()
        last = str(cell("lastname") or "").strip()
        if last:
            name = f"{name} {last}".strip()
        phone, perr = normalize_phone(cell("phone"))
        amount, aerr = parse_amount(cell("amount"))
        gmt = _clean_id(cell("gmt"))
        problems = [e for e in (perr, aerr) if e]
        if not name:
            problems.append("שם חסר")
        if not passport:
            problems.append("מספר דרכון חסר")
        elif re.fullmatch(r"\d+(\.\d+)?[eE][+\-]?\d+", str(cell("passport") or "").strip()):
            problems.append("מספר הדרכון נשמר בפורמט מדעי — להגדיר את העמודה כטקסט")
        if passport and passport in seen_pass:
            problems.append(f"דרכון כפול בקובץ (שורה {seen_pass[passport]})")
        if phone and phone in seen_phone:
            problems.append(f"טלפון כפול בקובץ (שורה {seen_phone[phone]})")
        # רישום גם לשורות פסולות — כפילות מול שורה שגויה עדיין דורשת בדיקה אנושית
        if passport and passport not in seen_pass:
            seen_pass[passport] = i
        if phone and phone not in seen_phone:
            seen_phone[phone] = i
        if problems:
            bad.append({"line": i, "name": name, "passport": passport,
                        "raw_phone": str(cell("phone") or ""), "problems": problems})
        else:
            good.append({"line": i, "passport": passport, "name": name,
                         "phone": phone, "amount": amount, "gmt": gmt})
    return good, bad


# ------------------------------------------------------------- חשבונית ירוקה

class GiError(RuntimeError):
    pass


def gi_token() -> dict:
    """טוקן גישה למורנינג (חשבונית ירוקה). מ-11/2026 הטוקן מונפק ב-OAuth 2.0
    (client-credentials) ב-api.morning.co; נקודת ה-/account/token הישנה מחזירה 404.
    הישנה נשארת כגיבוי בלבד. ה-API של המסמכים עצמו לא השתנה."""
    key = os.getenv("SIM_BILLING_GI_KEY", "").strip()
    secret = os.getenv("SIM_BILLING_GI_SECRET", "").strip()
    if not key or not secret:
        raise GiError("חסרים מפתחות חשבונית ירוקה (SIM_BILLING_GI_KEY/SECRET)")
    hdr = {"Content-Type": "application/json", "Accept": "application/json"}
    errors, jwt = [], ""
    try:
        r = requests.post(GI_OAUTH_URL, headers=hdr, timeout=30,
                          json={"grant_type": "client_credentials",
                                "client_id": key, "client_secret": secret})
        if r.status_code == 200:
            jwt = (_json_dict(r)).get("accessToken") or ""
        if not jwt:
            errors.append(f"OAuth HTTP {r.status_code}")
    except requests.RequestException as e:
        errors.append(f"OAuth {type(e).__name__}")
    if not jwt:
        try:
            r = requests.post(f"{GI_BASE}/account/token", headers=hdr, timeout=30,
                              json={"id": key, "secret": secret})
            if r.status_code < 400:
                jwt = (_json_dict(r)).get("token") or \
                    r.headers.get("X-Authorization-Bearer", "")
            if not jwt:
                errors.append(f"ישן HTTP {r.status_code}")
        except requests.RequestException as e:
            errors.append(f"ישן {type(e).__name__}")
    if not jwt:
        raise GiError("חשבונית ירוקה לא הנפיקה טוקן (" + "; ".join(errors) + ")")
    return {"Authorization": f"Bearer {jwt}", "Content-Type": "application/json"}


def _json_dict(r) -> dict:
    try:
        body = r.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def gi_verify_business(headers) -> str:
    """שער הבטיחות: החשבון חייב להיות ג.ד. פיקה, אחרת עצירה."""
    r = requests.get(f"{GI_BASE}/businesses/me", headers=headers, timeout=30)
    r.raise_for_status()
    biz = r.json() or {}
    tax_id = str(biz.get("taxId", ""))
    if tax_id != EXPECTED_TAX_ID:
        raise GiError(
            f"עצירה! המפתחות מחוברים ל-'{biz.get('name')}' (ח.פ {tax_id}) "
            f"ולא ל-{BUSINESS_NAME} (ח.פ {EXPECTED_TAX_ID}). אף מסמך לא הופק.")
    return biz.get("name", "")


def month_bounds_dates(month: str):
    y, m = (int(x) for x in month.split("-"))
    last = calendar.monthrange(y, m)[1]
    return f"{y}-{m:02d}-01", f"{y}-{m:02d}-{last:02d}"


def gi_month_docs(headers, month: str) -> dict:
    """כל מסמכי החודש (DOC_TYPE) מהספרים — מקור האמת גם למניעת כפל וגם לשליחה חוזרת
    של הודעות: {"phones": {טלפון: doc}, "passports": {דרכון: doc}}, doc = {id, number, url}.
    הדרכון מחולץ מהערות המסמך ("דרכון: X") — fail-open אם לא נמצא."""
    frm, to = month_bounds_dates(month)
    phones, passports, page = {}, {}, 1
    while page <= 40:
        r = requests.post(f"{GI_BASE}/documents/search", headers=headers,
                          json={"fromDate": frm, "toDate": to, "type": [DOC_TYPE],
                                "pageSize": 100, "page": page}, timeout=30)
        r.raise_for_status()
        body = r.json() or {}
        items = body.get("items") or []
        for it in items:
            doc = {"id": str(it.get("id") or ""), "number": str(it.get("number") or ""),
                   "url": _extract_url(it)}
            raw = ((it.get("client") or {}).get("phone")) or ""
            norm, _ = normalize_phone(raw)
            if norm:
                phones.setdefault(norm, doc)
            m = re.search(r"דרכון:\s*(\S+)", str(it.get("remarks") or ""))
            if m:
                passports.setdefault(m.group(1), doc)
        if len(items) < 100:
            break
        page += 1
    return {"phones": phones, "passports": passports}


def gi_billed(headers, month: str) -> tuple[set, set]:
    """(טלפונים, דרכונים) שכבר קיבלו מסמך החודש — תאימות לאחור."""
    d = gi_month_docs(headers, month)
    return set(d["phones"]), set(d["passports"])


def gi_billed_phones(headers, month: str) -> set:
    """תאימות לאחור — הטלפונים בלבד."""
    return gi_billed(headers, month)[0]


def split_vat(amount: float):
    if VAT_MODE == "exempt":
        return amount, 1, amount
    if VAT_MODE == "add":
        return amount, 0, round(amount * (1 + VAT_RATE), 2)
    base = round(amount / (1 + VAT_RATE), 2)
    for delta in (0, -0.01, 0.01, -0.02, 0.02):
        candidate = round(base + delta, 2)
        if round(candidate * (1 + VAT_RATE), 2) == amount:
            return candidate, 0, amount
    return base, 0, round(base * (1 + VAT_RATE), 2)


def _extract_url(body):
    url = body.get("url")
    if isinstance(url, dict):
        return url.get("origin") or url.get("he") or url.get("en") or ""
    if isinstance(url, str):
        return url
    return ""


def gi_create_doc(headers, row: dict, month: str):
    price, vat_type, total = split_vat(row["amount"])
    today = (datetime.now(IL_TZ) if IL_TZ else datetime.now()).date().isoformat()
    # הקבלה מכילה במפורש: דרכון, טלפון וחשבון GMT (בהערות המסמך המודפסות)
    remarks = (f"{DOC_REMARKS}\n"
               f"דרכון: {row.get('passport', '')} · טלפון: 0{row['phone'][3:]}"
               + (f" · חשבון GMT: {row.get('gmt', '')}" if row.get("gmt") else ""))
    payload = {
        "type": DOC_TYPE,
        "date": today,
        "lang": "he",
        "currency": "ILS",
        "remarks": remarks,
        "signed": True,
        "rounding": False,
        "client": {"name": row["name"], "phone": "0" + row["phone"][3:], "add": True},
        "income": [{"description": LINE_DESCRIPTION.format(month=month),
                    "quantity": 1, "price": price, "currency": "ILS",
                    "vatType": vat_type}],
        "payment": [{"date": today, "type": PAYMENT_TYPE, "price": total,
                     "currency": "ILS"}],
    }
    r = requests.post(f"{GI_BASE}/documents", headers=headers, json=payload, timeout=60)
    if r.status_code >= 400:
        raise GiError(f"חשבונית ירוקה דחתה את המסמך (HTTP {r.status_code}): {r.text[:200]}")
    body = r.json() or {}
    doc_id = body.get("id")
    url = _extract_url(body)
    if doc_id and not url:
        g = requests.get(f"{GI_BASE}/documents/{doc_id}", headers=headers, timeout=30)
        if g.ok:
            url = _extract_url(g.json() or {})
    if doc_id and not url:
        g = requests.get(f"{GI_BASE}/documents/{doc_id}/download/links", headers=headers, timeout=30)
        if g.ok:
            b2 = g.json() or {}
            url = b2.get("origin") or b2.get("url") or _extract_url(b2)
    if not doc_id:
        raise GiError(f"המסמך אולי נוצר אבל לא חזר מזהה: {str(body)[:150]}")
    return doc_id, body.get("number", ""), url or ""


# ------------------------------------------------------------------- שליחה

def send_message(phone: str, text: str) -> str:
    ch = channel()
    if ch == "whatsapp":
        inst = os.getenv("GREEN_API_BOT_INSTANCE_ID", "").strip()
        token = os.getenv("GREEN_API_BOT_TOKEN", "").strip()
        if not inst or not token:
            raise RuntimeError("חסרים GREEN_API_BOT_INSTANCE_ID/_TOKEN")
        # אינסטנסים חדשים של Green API מחייבים סאב-דומיין פר-אינסטנס (7107.api...)
        default_host = (f"https://{inst[:4]}.api.green-api.com"
                        if inst[:4].isdigit() else "https://api.green-api.com")
        host = os.getenv("GREEN_API_HOST", default_host).rstrip("/")
        r = requests.post(
            f"{host}/waInstance{inst}/sendMessage/{token}",
            json={"chatId": f"{phone}@c.us", "message": text}, timeout=30)
        r.raise_for_status()
        return "וואטסאפ"
    if ch == "inforu":
        user = os.getenv("INFORU_USER", "").strip()
        tok = os.getenv("INFORU_TOKEN", "").strip()
        if not user or not tok:
            raise RuntimeError("חסרים INFORU_USER/INFORU_TOKEN")
        r = requests.post(
            "https://capi.inforu.co.il/api/v2/SMS/SendSms",
            auth=(user, tok),
            json={"Data": {"Message": text,
                           "Recipients": [{"Phone": "0" + phone[3:]}],
                           "Settings": {"Sender": SMS_SENDER}}},
            timeout=30)
        r.raise_for_status()
        body = r.json() if r.content else {}
        status = body.get("StatusId", body.get("statusId"))
        if status not in (1, "1", None):
            raise RuntimeError(f"InforU החזיר סטטוס {status}")
        return "SMS"
    if ch == "twilio":
        sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
        tok = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
        if not sid or not tok:
            raise RuntimeError("חסרים TWILIO_ACCOUNT_SID/TWILIO_AUTH_TOKEN")
        # שולח אלפאנומרי (GDPIKA) נתמך בישראל בלי רישום; אפשר גם מספר וירטואלי +1...
        sender = os.getenv("TWILIO_FROM", "GDPIKA").strip()
        r = requests.post(
            f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            auth=(sid, tok),
            data={"To": f"+{phone}", "From": sender, "Body": text}, timeout=30)
        if r.status_code >= 400:
            detail = ""
            try:
                detail = (r.json() or {}).get("message", "")[:150]
            except Exception:
                pass
            raise RuntimeError(f"Twilio דחה את ההודעה (HTTP {r.status_code}): {detail}")
        return "SMS"
    if ch == "dry":
        return "לא נשלחה הודעה (ערוץ ההודעות עדיין לא הופעל)"
    raise RuntimeError(f"ערוץ לא מוכר: {ch}")


# --------------------------------------------------------------------- ריצה

@dataclass
class RunState:
    run_id: str
    month: str
    total: int = 0
    done: int = 0
    status: str = "running"          # running | finished | failed
    error: str = ""
    started: str = ""
    results: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    messages_only: bool = False      # שליחה חוזרת של הודעות בלבד — בלי מסמכים חדשים

    @property
    def ok_count(self):
        return sum(1 for r in self.results if r["ok"])

    @property
    def sent_count(self):
        return sum(1 for r in self.results if r.get("sent"))

    @property
    def unsent(self):
        """יש מסמך, ההודעה לא נשלחה — היעד של ריצת "הודעות בלבד" אחרי הטענה."""
        return [r for r in self.results if r["ok"] and not r.get("sent")]

    @property
    def fail_count(self):
        return sum(1 for r in self.results if not r["ok"])

    @property
    def ok_total(self):
        return sum(r["amount"] for r in self.results if r["ok"])


FAILED_PREFIX = "המסמך הופק אך ההודעה נכשלה"


def _deliver(item: dict, r: dict, month: str, doc_id: str, url: str):
    """שולח את ההודעה למסמך קיים ומסמן sent. כשל שליחה לא מפיל את הפריט — המסמך בספרים."""
    # ל-SMS: לינק קצר (מקטע אחד); לוואטסאפ ולדוח: הלינק המלא
    msg_link = (short_link(doc_id) if channel() in SMS_CHANNELS else "") \
        or url or "(link will follow)"
    msg = build_message(r["name"], f"{r['amount']:g}", month, msg_link)
    try:
        item["delivery"] = send_message(r["phone"], msg)
        item["sent"] = channel() != "dry"
    except Exception as se:
        item["delivery"] = f"{FAILED_PREFIX}: {se}"
        item["sent"] = False


def execute_run(state: RunState, rows: list[dict], month: str, limit: int = 0,
                messages_only: bool = False):
    """מפיק מסמך ושולח הודעה לכל שורה. מעדכן את state תוך כדי (ל-polling).
    messages_only: לא מופק שום מסמך — נשלחת הודעה רק למי שכבר יש לו מסמך לחודש
    (שליחה חוזרת אחרי הטענת SMS / למי שלא קיבל). מי שאין לו מסמך — מדולג."""
    state.messages_only = messages_only
    try:
        headers = gi_token()
        gi_verify_business(headers)
        docs = gi_month_docs(headers, month)
        todo = []
        for r in rows:
            existing = docs["phones"].get(r["phone"]) or \
                (docs["passports"].get(r["passport"]) if r.get("passport") else None)
            if messages_only:
                if existing:
                    todo.append((r, existing))
                else:
                    state.skipped.append({**r, "reason": "אין מסמך לחודש הזה — צריך הפקה רגילה"})
            elif existing:
                state.skipped.append({**r, "reason": "כבר קיבל מסמך החודש (לפי חשבונית ירוקה)"})
            else:
                todo.append((r, None))
        if limit:
            for r, _ in todo[limit:]:
                state.skipped.append({**r, "reason": "מעבר למגבלת ריצת הניסיון"})
            todo = todo[:limit]
        state.total = len(todo)
        for r, existing in todo:
            item = {"passport": r.get("passport", ""), "name": r["name"],
                    "phone": "0" + r["phone"][3:], "amount": r["amount"],
                    "gmt": r.get("gmt", ""),
                    "ok": False, "sent": False, "doc_number": "", "doc_url": "",
                    "delivery": "", "error": ""}
            try:
                if existing:
                    doc_id, doc_num, url = existing["id"], existing["number"], existing["url"]
                else:
                    doc_id, doc_num, url = gi_create_doc(headers, r, month)
                item["doc_number"] = doc_num or doc_id
                item["doc_url"] = url
                _deliver(item, r, month, doc_id, url)
                item["ok"] = True
            except Exception as e:
                item["error"] = str(e)[:250]
            state.results.append(item)
            state.done += 1
        state.status = "finished"
    except Exception as e:
        state.error = str(e)[:400]
        state.status = "failed"
