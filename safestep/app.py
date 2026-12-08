import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from flask import Flask, jsonify, request, send_from_directory

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(BASE_DIR, "safestep.db")

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_MODEL = os.environ.get("OPENROUTER_MODEL", "openrouter/free")
MAX_MESSAGE_CHARS = 4000

SYSTEM_PROMPT = """
You are a scam and phishing signal checker for SMS, chat, and bank/mobile-money messages (including Ethiopian contexts like CBE, CBE Birr, and Telebirr).
Be concise, honest, and practical:
- Never claim 100% certainty or prove that money actually transferred.
- Never use a "Safe" or "Trusted" verdict; output tone must be "danger", "warn", or "info".
- Real CBE Birr / bank notices (such as dormant account or voucher expiry notices) WITHOUT suspicious links, PIN/OTP/password requests, or credential traps should NOT be labeled a scam—note the wording and remind the user to verify inside their official app.
- Unverified payment claims ("I sent 1000 birr" with no receipt or reference) should use "warn" and remind the user to check their actual balance.
- Phishing/unverified links, PIN/OTP/password requests, or "account blocked" traps should use "danger".

Return ONLY valid JSON with this exact structure:
{
  "tone": "danger" | "warn" | "info",
  "headline": "short clear title",
  "reasons": ["reason 1", "reason 2"]
}
""".strip()

app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

_db_lock = threading.Lock()
_cache_lock = threading.Lock()
_alerts_cache = {
    "expires_at": 0.0,
    "data": None,
}
CACHE_TTL_SECONDS = 5.0

SEED_ALERTS = [
    (
        "telebirr-bonus-et[.]com",
        "Phishing Link",
        "Fake bonus website asking users for their Telebirr PIN and OTP.",
        23,
    ),
    (
        "0911-XX-XX42",
        "Fake Receipt",
        "Edited screenshot claiming 4,500 ETB transfer without actual deposit.",
        14,
    ),
    (
        "GlobalFast Visa Agency",
        "Fake Agency",
        "Demands 25,000 ETB upfront deposit with no Ministry license.",
        9,
    ),
]

OFFICIAL_RECEIPT_HOSTS = (
    "transactioninfo.ethiotelecom.et",
    "mbreciept.cbe.com.et",
    "apps.cbe.com.et",
    "cbepay1.cbe.com.et",
    "cs.bankofabyssinia.com",
    "receipts.dashenbanksc.com",
    "awashpay.awashbank.com",
    "receipt.ebirr.com",
    "receipts.siinqeebank.com",
    "receipt.zamzambank.com.et",
    "transinfo.wegagenbanksc.com.et",
)


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _db_lock:
        conn = get_db_connection()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    confirmations INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL DEFAULT 0
                )
                """
            )

            columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
            }
            if "created_at" not in columns:
                conn.execute(
                    "ALTER TABLE alerts ADD COLUMN created_at REAL NOT NULL DEFAULT 0"
                )
                conn.execute(
                    "UPDATE alerts SET created_at = ? WHERE created_at = 0",
                    (time.time(),),
                )

            count = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()["cnt"]
            if count == 0:
                now = time.time()
                conn.executemany(
                    """
                    INSERT INTO alerts (target, category, description, confirmations, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (target, category, description, confirmations, now)
                        for target, category, description, confirmations in SEED_ALERTS
                    ],
                )
            conn.commit()
        finally:
            conn.close()


def invalidate_alerts_cache():
    with _cache_lock:
        _alerts_cache["expires_at"] = 0.0
        _alerts_cache["data"] = None


def fetch_all_alerts():
    now = time.monotonic()
    with _cache_lock:
        if _alerts_cache["data"] is not None and now < _alerts_cache["expires_at"]:
            return list(_alerts_cache["data"])

    with _db_lock:
        conn = get_db_connection()
        try:
            rows = conn.execute(
                """
                SELECT id, target, category, description, confirmations
                FROM alerts
                ORDER BY confirmations DESC, id DESC
                """
            ).fetchall()
            items = [
                {
                    "id": row["id"],
                    "target": row["target"],
                    "category": row["category"],
                    "description": row["description"],
                    "confirmations": row["confirmations"],
                }
                for row in rows
            ]
        finally:
            conn.close()

    with _cache_lock:
        _alerts_cache["data"] = items
        _alerts_cache["expires_at"] = time.monotonic() + CACHE_TTL_SECONDS

    return list(items)


def normalize_digits(text):
    return re.sub(r"\D+", "", text or "")


def inspect_urls(text):
    raw_matches = re.findall(
        r"(https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9.-]+\.(?:com|net|org|et|xyz|top|click|info|ly|link)(?::\d+)?(?:/[^\s]*)?)",
        text,
        flags=re.IGNORECASE,
    )
    verified_format_urls = []
    suspicious_urls = []

    for raw in raw_matches:
        cleaned = raw.strip(".,!?;:)\"]'")
        lower_url = cleaned.lower()
        if lower_url.startswith("www."):
            lower_url = "https://" + lower_url
        elif "://" not in lower_url:
            lower_url = "https://" + lower_url

        without_scheme = lower_url.split("://", 1)[1]
        parts = without_scheme.split("/", 1)
        host = parts[0].split(":", 1)[0]
        path = ("/" + parts[1]) if len(parts) > 1 else ""

        host_ok = any(
            host == allowed or host.endswith("." + allowed)
            for allowed in OFFICIAL_RECEIPT_HOSTS
        )
        has_bad_chars = bool(re.search(r"[\s<>\"{}|\\^`]", cleaned))
        looks_like_receipt_path = bool(re.fullmatch(r"/[a-zA-Z0-9._~-]{8,120}", path))

        if host_ok and not has_bad_chars and looks_like_receipt_path:
            verified_format_urls.append(cleaned)
        else:
            suspicious_urls.append(cleaned)

    return verified_format_urls, suspicious_urls


def call_openrouter_llm(message):
    api_key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
    if not api_key:
        return None

    model_name = (os.environ.get("OPENROUTER_MODEL") or OPENROUTER_MODEL).strip() or "openrouter/free"
    payload = {
        "model": model_name,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Analyze this message:\n{message}"},
        ],
    }

    req = urllib.request.Request(
        OPENROUTER_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "HTTP-Referer": "http://127.0.0.1:5000",
            "X-Title": "SafeStep",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None

    raw_text = (
        body.get("choices", [{}])[0]
        .get("message", {})
        .get("content", "")
        .strip()
    )
    if not raw_text:
        return None

    cleaned = raw_text.replace("```json", "").replace("```", "").strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return None

    tone = parsed.get("tone")
    if tone not in ("danger", "warn", "info"):
        tone = "info"

    headline = str(parsed.get("headline") or "Message Check").strip()[:140]
    reasons = parsed.get("reasons")
    if not isinstance(reasons, list) or not reasons:
        reasons = [
            "Verify details directly inside your official app before acting.",
            "Text analysis cannot prove real-world settlement or sender identity.",
        ]
    else:
        reasons = [str(r).strip()[:280] for r in reasons if str(r).strip()][:4]

    return {
        "tone": tone,
        "headline": headline,
        "reasons": reasons,
    }


def fallback_rule_check(text, lower):
    reasons = []
    signals = []
    found_scam = False
    found_caution = False

    official_links, suspicious_links = inspect_urls(text)

    if official_links:
        signals.append(
            f"Matches a known Ethiopian bank/Telebirr receipt URL format ({', '.join(official_links)}). Open carefully and confirm your balance inside your official app."
        )

    if suspicious_links:
        reasons.append(
            f"Contains a link outside verified receipt URLs or with an altered/unverified path ({', '.join(suspicious_links)})."
        )
        found_scam = True

    high_severity_traps = [
        (r"\bpin\b", "Mentions or asks for a PIN—never enter your PIN from a message or link."),
        (r"\botp\b", "Mentions a one-time password (OTP)—never share an OTP with anyone."),
        (r"\bpassword\b", "Mentions or asks for a password."),
        (r"\baccount\s+blocked\b", "Claims your account is blocked to pressure quick action."),
    ]
    for pattern, explanation in high_severity_traps:
        if re.search(pattern, lower):
            reasons.append(explanation)
            found_scam = True

    caution_traps = [
        (r"\b(bonus|reward|prize)\b", "Mentions a bonus, reward, or prize—common bait to get clicks, replies, or details."),
        (r"\b(urgent|immediately|right\s+now|last\s+chance)\b", "Uses urgency pressure to rush your decision."),
        (r"\bverify\s+your\s+account\b", "Asks to verify an account outside your official app."),
        (r"\b(upfront|advance\s+payment|registration\s+fee)\b", "Mentions an upfront or advance fee before delivery or service."),
        (r"\bvisa\b", "Mentions visa, travel, or job fees—verify licensing and official channels independently."),
    ]
    for pattern, explanation in caution_traps:
        if re.search(pattern, lower):
            reasons.append(explanation)
            found_caution = True

    has_cbe_birr_context = bool(
        re.search(r"\bcbe\s*birr\b", lower)
        or re.search(r"\b\d[\d,]*\.\d{2}\s*br\b", lower)
    )
    has_any_link = bool(official_links or suspicious_links)
    if re.search(r"\b(dormant|voucher|expire)\b", lower):
        if has_any_link or not has_cbe_birr_context:
            reasons.append(
                "Mentions account dormancy, vouchers, or expiration deadlines—check your account status inside your official app rather than following links or outside instructions."
            )
            found_caution = True
        else:
            signals.append(
                "Matches standard CBE Birr account/voucher wording without suspicious links or credential traps—still confirm directly inside your official app."
            )

    if found_scam:
        reasons.append("Do not click links, share PIN/OTP/passwords, or send money based on this message.")
        return {
            "tone": "danger",
            "headline": "Red Flags Detected — Do Not Trust or Act Immediately",
            "reasons": reasons,
        }

    if found_caution:
        reasons.append("Verify independently through your official app or a trusted contact before acting.")
        return {
            "tone": "warn",
            "headline": "Caution — Verification Needed Before Acting",
            "reasons": reasons,
        }

    has_ft_ref = bool(re.search(r"\bFT[A-Z0-9]{6,16}\b", text, flags=re.IGNORECASE))
    has_telebirr_prefix = bool(
        re.search(
            r"\b(?:DET|CHQ|DAB|DJA|DEL|ADQ|DEP|CHG|DF|AID)[A-Z0-9]{6,12}\b",
            text,
            flags=re.IGNORECASE,
        )
    )
    if has_ft_ref:
        signals.append("Contains an FT-style transaction reference—confirm the actual credit/debit inside your official bank app.")
    if has_telebirr_prefix:
        signals.append("Contains a Telebirr-style transaction code prefix—confirm your balance and history inside Telebirr.")

    transfer_claim = (
        not official_links
        and not has_ft_ref
        and not has_telebirr_prefix
        and bool(re.search(r"\b(i\s+just\s+)?(sent|transferred|paid|deposited)\b", lower))
        and bool(
            re.search(r"\b(birr|bitr|birt|etb|money|cash)\b", lower)
            or re.search(r"\d", lower)
        )
    )
    if transfer_claim:
        return {
            "tone": "warn",
            "headline": "Unverified Payment Claim — Check Your Official Balance",
            "reasons": [
                "A chat or SMS claim alone does not prove money arrived—no receipt link or reference code was found here.",
                "Check your actual balance and transaction history in your official app before releasing goods or trusting payment.",
            ],
        }

    if signals:
        signals.append("Text analysis cannot prove real-world settlement or sender identity—always check your official app.")
        return {
            "tone": "info",
            "headline": "No Obvious Traps Found — Verify Inside Official App",
            "reasons": signals,
        }

    return {
        "tone": "info",
        "headline": "No Obvious Red Flags Found — Manual Check Still Required",
        "reasons": [
            "No suspicious links, PIN/OTP/password traps, urgency/bonus bait, or database matches were caught by the fallback check.",
            "Absence of detected red flags is not proof of safety or payment—always verify directly in your official app.",
        ],
    }


def analyze_sms_text(message):
    text = (message or "").strip()
    lower = text.lower()

    alerts = fetch_all_alerts()
    digits_in_msg = normalize_digits(text)
    matched_targets = []
    for item in alerts:
        target = str(item.get("target", ""))
        target_lower = target.lower()
        target_digits = normalize_digits(target)
        if target_lower and len(target_lower) >= 5 and target_lower in lower:
            matched_targets.append(target)
        elif len(target_digits) >= 7 and target_digits in digits_in_msg:
            matched_targets.append(target)

    if matched_targets:
        return {
            "tone": "danger",
            "headline": "Matches Saved Scam Alert",
            "reasons": [
                f"Matches a reported entry in your database: {', '.join(matched_targets)}.",
                "Do not click links, share PIN/OTP/passwords, or send money based on this message.",
            ],
        }

    llm_result = call_openrouter_llm(text)
    if llm_result:
        return llm_result

    return fallback_rule_check(text, lower)


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.errorhandler(413)
def handle_payload_too_large(_err):
    return jsonify({"error": "Request payload is too large."}), 413


@app.errorhandler(500)
def handle_internal_error(_err):
    return jsonify({"error": "An internal server error occurred."}), 500


@app.route("/")
def home():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/database")
def database_page():
    return send_from_directory(STATIC_DIR, "database.html")


@app.route("/guide")
def guide_page():
    return send_from_directory(STATIC_DIR, "guide.html")


@app.route("/about")
def about_page():
    return send_from_directory(STATIC_DIR, "about.html")


@app.get("/api/alerts")
def get_alerts():
    q = (request.args.get("q") or "").strip().lower()[:120]
    items = fetch_all_alerts()
    if not q:
        return jsonify(items)

    q_digits = normalize_digits(q)
    filtered = []
    for item in items:
        haystack = f"{item['target']} {item['category']} {item['description']}".lower()
        item_digits = normalize_digits(item["target"])
        if q in haystack or (len(q_digits) >= 4 and q_digits in item_digits):
            filtered.append(item)
    return jsonify(filtered)


@app.post("/api/alerts")
def create_alert():
    payload = request.get_json(silent=True) or {}
    target = str(payload.get("target") or "").strip()
    category = str(payload.get("category") or "Other Scam").strip()
    description = str(payload.get("description") or "").strip()

    if not target or not description:
        return jsonify({"error": "Target and description are required."}), 400
    if len(target) > 160 or len(category) > 80 or len(description) > 400:
        return jsonify({"error": "Input exceeds maximum allowed length."}), 400

    with _db_lock:
        conn = get_db_connection()
        try:
            conn.execute(
                """
                INSERT INTO alerts (target, category, description, confirmations, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (target, category, description, time.time()),
            )
            conn.commit()
        finally:
            conn.close()

    invalidate_alerts_cache()
    return jsonify(fetch_all_alerts()), 201


@app.post("/api/alerts/<int:alert_id>/confirm")
def confirm_alert(alert_id):
    if alert_id <= 0:
        return jsonify({"error": "Invalid alert ID."}), 400

    with _db_lock:
        conn = get_db_connection()
        try:
            cur = conn.execute(
                """
                UPDATE alerts
                SET confirmations = confirmations + 1
                WHERE id = ?
                """,
                (alert_id,),
            )
            if cur.rowcount == 0:
                return jsonify({"error": "Alert not found."}), 404
            conn.commit()
        finally:
            conn.close()

    invalidate_alerts_cache()
    return jsonify(fetch_all_alerts())


@app.post("/api/verify-sms")
def verify_sms():
    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message") or "")
    if not message.strip():
        return jsonify({"error": "Please enter an SMS message to verify."}), 400
    if len(message) > MAX_MESSAGE_CHARS:
        return jsonify({"error": f"Message is too long (max {MAX_MESSAGE_CHARS} characters)."}), 400
    return jsonify(analyze_sms_text(message))


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)