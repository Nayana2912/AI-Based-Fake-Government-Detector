import re
from modules.preprocessing import normalise

PATTERNS = {
    "urgency": r"\b(urgent(ly)?|hurry|act now|last chance|today only|expires? (today|soon)|within 24 hours)\b",
    "payment": r"\b(pay|send|deposit|transfer)\b.{0,30}\b(fee|rs|rupees|amount|charge)\b|\bprocessing fee\b",
    "sensitive": r"\b(share|send|enter|submit)\b.{0,30}\b(otp|pin|password|cvv|aadhaar|bank details?)\b",
    "threat": r"\b(will be (blocked|cancelled|suspended)|legal action|lose your benefit|register (now|immediately))\b",
    "benefit": r"\b(government|govt|pm)\b.{0,40}\b(free|cash|subsidy|laptop)\b",
    "promise": r"\b(guaranteed|100 percent|no documents|everyone (is )?eligible|you have won|you are selected)\b",
}

def analyse_content(text, matched_keywords=()):
    """Return the pattern types found. Matched keywords are removed so they are not counted twice."""
    clean = normalise(text or "")
    for keyword in matched_keywords:
        clean = clean.replace(keyword, " ")
    return [name for name, pattern in PATTERNS.items() if re.search(pattern, clean)]
