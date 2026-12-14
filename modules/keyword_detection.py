from modules.preprocessing import normalise

KEYWORDS = ["free money", "guaranteed benefit", "urgent registration", "free scholarship",
            "claim your reward", "claim reward", "instant subsidy", "registration fee",
            "limited time government offer", "free laptop", "lucky winner", "cash bonus",
            "share otp", "share your otp", "bank details required", "aadhaar details required",
            "processing fee", "selected beneficiary", "instant approval", "limited time offer",
            "claim your benefit"]

def find_keywords(url, text=""):
    sources = [normalise(url), normalise(text)]
    return [k for k in KEYWORDS if any(f" {k} " in s or f" {k}s " in s for s in sources)]
