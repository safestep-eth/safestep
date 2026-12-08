import re
from urllib.parse import urlparse

# Known official receipt / transaction domains for Ethiopian banks & wallets
OFFICIAL_RECEIPT_HOSTS = (
    # Telebirr & Mobile Money
    "transactioninfo.ethiotelecom.et",
    "ethiotelecom.et",
    "receipt.ebirr.com",
    "transactioninfo.ebirr.com",
    "mpesa.safaricom.et",
    # Commercial Bank of Ethiopia (CBE) & CBE Birr
    "cbe.com.et",
    "mbreciept.cbe.com.et",
    "mb.cbe.com.et",
    "apps.cbe.com.et",
    "cbepay1.cbe.com.et",
    # Tsehay Bank
    "tsehaybank.com.et",
    "ereceipt.tsehaybank.com.et",
    # Dashen Bank
    "dashenbanksc.com",
    "receipts.dashenbanksc.com",
    # Bank of Abyssinia (BOA)
    "bankofabyssinia.com",
    "cs.bankofabyssinia.com",
    # Awash Bank
    "awashbank.com",
    "awashpay.awashbank.com",
    # Siinqee Bank
    "siinqeebank.com",
    "receipts.siinqeebank.com",
    # Wegagen Bank
    "wegagenbanksc.com.et",
    "transinfo.wegagenbanksc.com.et",
    # ZamZam Bank
    "zamzambank.com.et",
    "receipt.zamzambank.com.et",
    # Bunna Bank & Other Ethiopian Banks
    "bunnabanksc.com",
    "online.bunnabanksc.com",
    "hibretbank.com.et",
    "nibbanksc.com",
    "coopbankoromia.com.et",
    "berhanbanksc.com",
    "abaybank.com.et",
    "enatbanksc.com",
    "addisbanksc.com",
    "anbesabank.com",
    "zemenbank.com",
    "oromiabank.com",
    "globalbankethiopia.com",
    "hijra-bank.com",
    "shabellebank.com",
    "ahadubank.com",
    "gohbetochbank.com",
    "tsedeybank.com.et",
    "gadaabank.com.et",
    "amharabank.com.et",
    "sikketbank.com.et",
)

# Brand keywords used to catch lookalike / typosquatted domains (e.g. "telebirr-bonus", "cbe-reward")
BRAND_TARGETS = (
    "telebirr",
    "cbe",
    "dashen",
    "tsehay",
    "abyssinia",
    "awash",
    "ebirr",
    "mpesa",
    "hibret",
    "wegagen",
    "siinqee",
    "zamzam",
    "bunna",
    "zemen",
    "abay",
    "enat",
    "berhan",
    "coop",
)

SEVERE_SCAM_PATTERNS = [
    (
        r"\b(?:pin|your\s+pin|enter\s+pin|telebirr\s+pin)\b",
        "Mentions or asks for a PIN—legitimate banks and Telebirr never ask for your PIN via links or messages.",
    ),
    (
        r"\b(?:otp|one[-\s]?time\s+password|verification\s+code)\b",
        "Mentions a one-time code (OTP) or verification code commonly used to hijack accounts.",
    ),
    (
        r"\bpassword\b",
        "Mentions a password—never share or enter account passwords from message prompts.",
    ),
    (
        r"\b(?:account\s+(?:is\s+)?(?:blocked|suspended|locked|frozen)|deactivat(?:ed|ion))\b",
        "Claims an account is blocked, suspended, or frozen to create panic and force quick action.",
    ),
    (
        r"\b(?:send\s+money\s+back|refund\s+me|sent\s+by\s+mistake|wrong\s+number\s+transfer)\b",
        "Uses a 'mistaken transfer / send it back' story—a classic social-engineering trap when funds aren't actually settled.",
    ),
]

CAUTION_PATTERNS = [
    (
        r"\b(?:bonus|free\s+(?:birr|etb|data|money)|airdrop|jackpot|lottery|winner|won\s+etb|won\s+birr)\b",
        "Uses bonus, prize, or free-money bait to lure clicks or replies.",
    ),
    (
        r"\b(?:urgent|immediately|right\s+now|within\s+\d+\s*(?:hours?|mins?|minutes?)|last\s+chance|final\s+notice)\b",
        "Uses urgent time pressure to rush you before you verify.",
    ),
    (
        r"\bverify\s+(?:your\s+)?(?:account|identity|wallet|sim)\b",
        "Asks you to verify an account or wallet outside your official app.",
    ),
    (
        r"\b(?:upfront|registration\s+fee|processing\s+fee|service\s+fee\s+first|deposit\s+first|pay\s+first)\b",
        "Mentions an upfront payment or fee before service, delivery, or payout.",
    ),
    (
        r"\b(?:visa|job\s+offer|work\s+abroad|scholarship\s+fee|customs\s+clearance)\b",
        "Mentions visa, overseas job, scholarship, or customs processing—verify official agencies independently.",
    ),
]

SHORTENERS_OR_SUSPICIOUS_TLDS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "grabify.link",
    "iplogger.org",
)


def normalize_digits(text: str) -> str:
    return re.sub(r"\D+", "", text or "")


def parse_etb(value_str: str) -> float:
    return float((value_str or "0").replace(",", "").strip())


def extract_urls(text: str) -> list[str]:
    raw_matches = re.findall(
        r"(https?://[^\s<>]+|www\.[^\s<>]+|[a-zA-Z0-9.-]+\.(?:com\.et|org\.et|gov\.et|net\.et|et|com|net|org|co|io|me|xyz|top|click|info|ly|link)(?::\d+)?(?:/[^\s<>]*)?)",
        text or "",
        flags=re.IGNORECASE,
    )
    cleaned_list = []
    for u in raw_matches:
        c = u.strip(".,!?;:)\"]'").lower()
        if c:
            cleaned_list.append(c)
    return cleaned_list


def get_url_host(cleaned_url: str) -> str:
    candidate = cleaned_url if "://" in cleaned_url else f"https://{cleaned_url}"
    return (urlparse(candidate).hostname or "").lower()


def is_official_receipt_url(cleaned_url: str) -> bool:
    host = get_url_host(cleaned_url)
    if not host:
        return False
    return any(
        host == official or host.endswith("." + official)
        for official in OFFICIAL_RECEIPT_HOSTS
    )


def looks_like_brand_impersonation(host: str) -> bool:
    if not host or is_official_receipt_url(f"https://{host}"):
        return False
    return any(brand in host for brand in BRAND_TARGETS)


def detect_transaction_references(text: str) -> list[str]:
    signals = []
    # Bank FT references (e.g., FT26232BV0RS) or OBTS / transfer refs
    if re.search(r"\bFT[A-Z0-9]{6,18}\b", text or ""):
        signals.append("Includes a bank-style FT transaction reference.")
    elif re.search(r"\b(?:FT|OBTS|WDTS)[A-Z0-9]{5,24}\b", text or "", flags=re.IGNORECASE):
        signals.append("Includes a bank transfer reference code.")

    # Telebirr transaction prefixes (e.g., DET..., CHQ..., DAB...)
    if re.search(
        r"\b(?:DET|CHQ|DAB|DJA|DEL|ADQ|DEP|CHG|DF|AID)[A-Z0-9]{6,14}\b",
        text or "",
        flags=re.IGNORECASE,
    ):
        signals.append("Includes a Telebirr transaction code prefix.")

    # Receipt / ref labels in generic bank messages (like Tsehay Bank "with reference: ...")
    if re.search(r"\b(?:reference|ref|receipt\s*(?:no|id|#)|tx\s*(?:id|no))\s*[:#]?\s*[A-Z0-9-]{5,}\b", text or "", flags=re.IGNORECASE):
        signals.append("Includes a transaction reference label.")

    return signals


def audit_cbe_message(text: str, lower: str, reasons: list[str], official_signals: list[str]) -> tuple[bool, bool]:
    scam = False
    caution = False

    if "thanks for banking with cbe" in lower or "mbreciept.cbe.com.et" in lower or "cbepay1.cbe.com.et" in lower:
        cbe_match = re.search(
            r"Dear\s+.+?\s+You have successfully transferred ETB\s+([\d,]+\.\d{2})\s+"
            r"from account\s+1\*+\d{4}\s+to account\s+1\*+\d{4}\s+\(.+?\)\.\s+"
            r"Service charge of ETB\s+([\d,]+\.\d{2})\s+and\s+VAT\(15%\)\s+of\s+ETB\s+([\d,]+\.\d{2})\s+"
            r"and\s+Disaster Recovery\(5%\)\s+of\s+(?:ETB\s+)?([\d,]+\.\d{2})\s+"
            r"with total of ETB\s+([\d,]+\.\d{2})\.\s+Your current balance is ETB\s+([\d,]+\.\d{2})\.",
            text,
        )
        if cbe_match:
            amt, fee, vat, dr, total, _bal = [parse_etb(g) for g in cbe_match.groups()]
            expected_vat = round(fee * 0.15, 2)
            expected_dr = round(fee * 0.05, 2)
            expected_total = round(amt + fee + vat + dr, 2)
            if (
                abs(vat - expected_vat) > 0.02
                or abs(dr - expected_dr) > 0.02
                or abs(total - expected_total) > 0.02
            ):
                reasons.append(
                    f"CBE fee/total calculation mismatch (message shows total {total:.2f}, expected {expected_total:.2f})."
                )
                scam = True
            else:
                official_signals.append(
                    "CBE transfer wording and VAT (15%) / Disaster Recovery (5%) / total math match expected structure."
                )
        elif "you have successfully transferred etb" in lower:
            reasons.append(
                "CBE transfer wording or account masking differs from standard CBE transfer SMS format."
            )
            caution = True

    return scam, caution


def audit_telebirr_message(text: str, lower: str, urls: list[str], reasons: list[str], official_signals: list[str]) -> tuple[bool, bool]:
    scam = False
    caution = False

    if "thank you for using telebirr" in lower or "e-money account balance" in lower or "telebirr" in lower:
        non_official_urls = [u for u in urls if not is_official_receipt_url(u)]
        if non_official_urls:
            reasons.append(
                f"Telebirr message contains a non-official link ({', '.join(non_official_urls)})—be extra cautious of fake promo/receipt links."
            )
            scam = True

        tb_match = re.search(
            r"You have received ETB\s+([\d,]+\.\d{2})\s+from\s+.+?\(251[79]\*+\d{4}\)\s+"
            r"on\s+\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}\.\s+"
            r"Your transaction number is\s+[A-Z0-9]{8,14}\.\s+"
            r"Your current E-Money Account balance is ETB\s+([\d,]+\.\d{2})\.",
            text,
        )
        if tb_match:
            official_signals.append("Matches standard Telebirr received-transfer structure.")

    return scam, caution


def audit_dashen_message(text: str, lower: str, reasons: list[str], official_signals: list[str]) -> tuple[bool, bool]:
    scam = False
    caution = False

    if "dashen bank" in lower and ("debited" in lower or "credited" in lower or "transferred" in lower):
        db_match = re.search(
            r"Dear Customer,\s+your account\s+'\d+\*+\d+'\s+is\s+(?:debited|credited)\s+with ETB\s+([\d,]+\.\d{2})\s+"
            r"on\s+\d{2}/\d{2}/\d{4}\s+at\s+\d{2}:\d{2}:\d{2}\s+(?:AM|PM)\.\s+"
            r"Your current balance is ETB\s+([\d,]+\.\d{2})\.",
            text,
        )
        if db_match:
            official_signals.append("Matches standard Dashen Bank account alert structure.")
        elif "your account" in lower and "current balance" in lower:
            reasons.append(
                "Dashen Bank alert layout differs slightly from standard template—verify balance in your official app."
            )
            caution = True

    return scam, caution


def analyze_sms_text(message: str, db_alerts: list[dict] | None = None) -> dict:
    text = (message or "").strip()
    lower = text.lower()
    reasons: list[str] = []
    official_signals: list[str] = []
    found_scam = False
    found_caution = False

    # 1. URL & domain inspection
    urls = extract_urls(text)
    official_links = [u for u in urls if is_official_receipt_url(u)]
    external_links = [u for u in urls if not is_official_receipt_url(u)]

    if official_links:
        official_signals.append(
            f"Matches a known Ethiopian bank/Telebirr receipt domain ({', '.join(official_links)})."
        )

    for link in external_links:
        host = get_url_host(link)
        is_et_host = host.endswith(".et")
        is_shortener = any(host == s or host.endswith("." + s) for s in SHORTENERS_OR_SUSPICIOUS_TLDS)
        is_impersonation = looks_like_brand_impersonation(host)

        if is_impersonation or is_shortener:
            reasons.append(
                f"Suspicious link ({link})—either uses a link shortener or resembles a bank/wallet brand outside official domains."
            )
            found_scam = True
        elif is_et_host:
            reasons.append(
                f"Uses an Ethiopian (.et) link ({link}) not yet in the verified receipt list—verify the domain carefully before opening."
            )
            found_caution = True
        else:
            reasons.append(
                f"Contains an external link ({link}) outside known Ethiopian bank/wallet receipt domains."
            )
            found_caution = True

    # 2. High-risk keywords & social engineering patterns
    for pattern, explanation in SEVERE_SCAM_PATTERNS:
        if re.search(pattern, lower, flags=re.IGNORECASE):
            reasons.append(explanation)
            found_scam = True

    for pattern, explanation in CAUTION_PATTERNS:
        if re.search(pattern, lower, flags=re.IGNORECASE):
            reasons.append(explanation)
            found_caution = True

    # 3. Community scam database matching
    digits_in_msg = normalize_digits(text)
    matched_targets = []
    for item in db_alerts or []:
        target = str(item.get("target", "")).strip()
        target_lower = target.lower()
        target_digits = normalize_digits(target)
        if target_lower and len(target_lower) >= 5 and target_lower in lower:
            matched_targets.append(target)
        elif len(target_digits) >= 7 and target_digits in digits_in_msg:
            matched_targets.append(target)

    if matched_targets:
        reasons.append(
            f"Matches a scam entry saved in the community database: {', '.join(matched_targets)}."
        )
        found_scam = True

    # 4. Bank & wallet template / math checks
    cbe_scam, cbe_caution = audit_cbe_message(text, lower, reasons, official_signals)
    tb_scam, tb_caution = audit_telebirr_message(text, lower, urls, reasons, official_signals)
    db_scam, db_caution = audit_dashen_message(text, lower, reasons, official_signals)

    found_scam = found_scam or cbe_scam or tb_scam or db_scam
    found_caution = found_caution or cbe_caution or tb_caution or db_caution

    if found_scam:
        return {
            "tone": "danger",
            "headline": "Scam Warning — Do Not Click Links or Share Details",
            "reasons": reasons,
        }

    if found_caution:
        reasons.append("Verify independently inside your official bank or wallet app before acting.")
        return {
            "tone": "warn",
            "headline": "Caution — Unverified Link, Claim, or Wording Detected",
            "reasons": reasons,
        }

    # 5. Reference codes & unverified payment claims
    ref_signals = detect_transaction_references(text)
    official_signals.extend(ref_signals)

    has_proof_marker = bool(official_links or ref_signals)
    mentions_money_or_transfer = (
        re.search(r"\b(?:sent|transferred|paid|deposited|received|credited|debited)\b", lower) is not None
        or re.search(r"\b(?:birr|bitr|birt|etb)\b", lower) is not None
    )
    has_number = re.search(r"\d", lower) is not None

    if not has_proof_marker and mentions_money_or_transfer and has_number:
        return {
            "tone": "warn",
            "headline": "Unverified Payment Claim — Not Proof of Transfer",
            "reasons": [
                "Anyone can type a message claiming money was sent—this text has no official receipt link or transaction reference code.",
                "Check your actual balance and transaction history in your official app before trusting the payment or handing over goods.",
            ],
        }

    words = re.findall(r"[a-zA-Z0-9']+", text)
    looks_incomplete = (
        not has_proof_marker
        and (
            len(words) < 5
            or text.endswith(("...", ","))
            or re.search(r"\b(?:to|for|from|at|in|with|per)\s*$", lower) is not None
        )
    )
    if looks_incomplete:
        return {
            "tone": "warn",
            "headline": "Incomplete or Unclear Snippet",
            "reasons": [
                "This text is too short or cut off to evaluate reliably.",
                "Paste the full message or receipt link, and confirm real balances directly inside your official app.",
            ],
        }

    if official_signals:
        official_signals.append(
            "No phishing traps, math mismatches, or database scam matches were found—still confirm your actual balance inside your official app."
        )
        return {
            "tone": "safe",
            "headline": "Official Receipt / Reference Format Detected — Verify in App",
            "reasons": official_signals,
        }

    return {
        "tone": "safe",
        "headline": "No Scam Traps or Database Matches Found",
        "reasons": [
            "No phishing links, PIN/OTP traps, urgent/bonus bait, or saved scam database matches were found in this text.",
            "Text messages alone cannot guarantee real-world settlement—always verify inside your official app or account.",
        ],
    }