import re
from urllib.parse import unquote

def tokenize(text):
    """Lowercase, remove symbols and split into words. Empty input gives []."""
    return re.findall(r"[a-z0-9]+", unquote(text or "").lower())

def normalise(text):
    """Clean text padded with spaces, with safety advice such as 'never share OTP' removed."""
    clean = " " + " ".join(tokenize(text)) + " "
    return re.sub(r"\b(never|do not|don t) (share|send|enter|submit|pay) (your |any )?\w+", " ", clean)
