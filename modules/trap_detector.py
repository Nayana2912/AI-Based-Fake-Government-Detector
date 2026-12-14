"""Passive detector for payment, OTP, credential, and reward trap patterns.

Analyses extracted webpage text, passive HTML form labels/placeholders, and
user-pasted text. Never submits forms, never executes JavaScript, and never
collects or stores user credentials.
"""
import re
from modules.preprocessing import normalise

TRAP_SPECS = [
    (
        "trap_reg_fee",
        "payment",
        re.compile(r"\b(registration|register|joining|enrollment|enrolment|application|form)\s+(fee|fees|charge|charges|amount)\b|\bpay\s+(rs\.?|inr|rupees)?\s*\d+\s*(for\s+)?registration\b"),
    ),
    (
        "trap_proc_fee",
        "payment",
        re.compile(r"\b(processing|verification|service|handling|document|gst)\s+(fee|fees|charge|charges)\b"),
    ),
    (
        "trap_advance_pay",
        "payment",
        re.compile(r"\b(advance\s+(payment|fee|amount|money|deposit)|pay\s+(in\s+)?advance|security\s+deposit|refundable\s+(fee|deposit)|token\s+(amount|money)|deposit\s+first|pay\s+first)\b"),
    ),
    (
        "trap_upi",
        "payment",
        re.compile(r"\b(upi(\s+id|\s+payment|\s+pin|\s+number)?|pay\s+(via|through|using|on)\s+upi|send\s+(to|via)\s+upi|bhim\s+upi|gpay|google\s+pay|phonepe|paytm|vpa|scan\s+(qr|code)\s+to\s+pay)\b"),
    ),
    (
        "trap_bank",
        "sensitive",
        re.compile(r"\b(bank\s+account(\s+number|\s+details?)?|account\s+number|ifsc(\s+code)?|bank\s+details?|passbook\s+details?|net\s*banking(\s+id|\s+details?)?)\b"),
    ),
    (
        "trap_card",
        "sensitive",
        re.compile(r"\b((debit|credit|atm)\s+card(\s+number|\s+details?)?|card\s+number|cvv(\s+code|\s+number)?|expiry\s+date|card\s+expiry)\b"),
    ),
    (
        "trap_otp",
        "sensitive",
        re.compile(r"\b((enter|share|send|submit|verify|provide|type|give)\s+(your\s+)?(the\s+)?(otp|one\s+time\s+password)|otp\s+(required|verification|number|code)|aadhaar\s+otp)\b"),
    ),
    (
        "trap_pin",
        "sensitive",
        re.compile(r"\b(atm\s+pin|upi\s+pin|mpin|tpin|secret\s+pin|4\s+digit\s+pin|(enter|share|send|submit|provide)\s+(your\s+)?pin)\b"),
    ),
    (
        "trap_password",
        "sensitive",
        re.compile(r"\b((enter|share|send|submit|provide)\s+(your\s+)?(login\s+|bank\s+|portal\s+|account\s+)?password|password\s+field|netbanking\s+password)\b"),
    ),
    (
        "trap_sensitive_pii",
        "sensitive",
        re.compile(r"\b(aadhaar\s+(number|details?|card\s+number)|aadhar\s+(number|details?)|pan\s+(card\s+)?(number|details?)|kyc\s+details?|biometric\s+data|mother\s+maiden\s+name)\b"),
    ),
    (
        "trap_free_money",
        "promise",
        re.compile(r"\b(guaranteed\s+(free\s+)?(money|cash|amount|benefit|subsidy)|free\s+(money|cash)|instant\s+cash\s+(transfer|bonus)|cash\s+bonus|direct\s+free\s+cash)\b"),
    ),
    (
        "trap_fake_reward",
        "promise",
        re.compile(r"\b(claim\s+(your\s+)?reward|lucky\s+winner|you\s+have\s+won|congratulations\s+you\s+(won|are\s+selected)|prize\s+money|lottery\s+winner|selected\s+beneficiary)\b"),
    ),
    (
        "trap_urgent_pay",
        "urgency",
        re.compile(r"\b(urgent\s+payment|pay\s+(now|immediately|today|urgently)|pay\s+within\s+\d+\s*(hours?|minutes?)|last\s+chance\s+to\s+pay|pay\s+fee\s+before|immediate\s+payment\s+required)\b"),
    ),
]

TRAP_GROUPS = {trap_id: group for trap_id, group, _ in TRAP_SPECS}

# Map existing keyword strings to equivalent trap IDs so the same warning is not scored twice.
KEYWORD_TO_TRAP = {
    "registration fee": "trap_reg_fee",
    "processing fee": "trap_proc_fee",
    "free money": "trap_free_money",
    "cash bonus": "trap_free_money",
    "claim reward": "trap_fake_reward",
    "claim your reward": "trap_fake_reward",
    "lucky winner": "trap_fake_reward",
    "selected beneficiary": "trap_fake_reward",
    "share otp": "trap_otp",
    "share your otp": "trap_otp",
    "bank details required": "trap_bank",
    "aadhaar details required": "trap_sensitive_pii",
}


def detect_traps(text: str = "", form_labels: tuple | list = ()) -> list[str]:
    """Return deduplicated trap warning IDs found in text and form labels."""
    combined = " ".join([text or "", *(form_labels or ())]).strip()
    if not combined:
        return []
    clean = normalise(combined)
    found = []
    for trap_id, _group, pattern in TRAP_SPECS:
        if pattern.search(clean) and trap_id not in found:
            found.append(trap_id)
    return found


def filter_unscored_traps(traps: list[str], keywords: list[str]) -> list[str]:
    """Exclude traps whose exact concept was already scored as a suspicious keyword."""
    already_scored = {KEYWORD_TO_TRAP[k] for k in keywords if k in KEYWORD_TO_TRAP}
    return [trap_id for trap_id in traps if trap_id not in already_scored]
