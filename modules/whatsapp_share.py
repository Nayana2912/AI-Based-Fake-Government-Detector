"""WhatsApp warning message generator and URL encoder (no API credentials required)."""
from urllib.parse import quote


def build_whatsapp_message(result: dict, lang: str, t: dict, reasons: list[str] | None = None) -> str:
    """Build a factual, reviewable warning message in English, Kannada, or Hindi."""
    category = result.get("result_category", "unable_to_verify")
    url = result.get("url", "")
    score = result.get("score", 0)
    level_text = t.get(result.get("level", "low"), "")
    verdict_text = t.get("cat_" + category, t.get(result.get("verdict", "v_unknown"), ""))

    # Collect concise warning signs without exposing sensitive pasted user data.
    signs = []
    for kw in result.get("keywords", [])[:3]:
        signs.append(f"{t.get('why_keywords', 'Keyword')}: {kw}")
    for trap in result.get("traps", [])[:4]:
        label = t.get(trap, trap)
        if label not in signs:
            signs.append(label)
    for pat in result.get("patterns", [])[:3]:
        msg = t.get("why_" + pat)
        if msg and msg not in signs:
            signs.append(msg)
    for flag in result.get("url_flags", [])[:3]:
        msg = t.get(flag)
        if msg and msg not in signs:
            signs.append(msg)
    if not signs and reasons:
        signs = list(reasons[:3])

    if lang == "kn":
        if category == "likely_suspicious":
            header = "ಎಚ್ಚರಿಕೆ: ಸಂಶಯಾಸ್ಪದ ಸರ್ಕಾರಿ ಯೋಜನೆ ವೆಬ್‌ಸೈಟ್ ಪತ್ತೆಯಾಗಿದೆ"
            summary = "ಈ ಲಿಂಕ್‌ನಲ್ಲಿ ವಂಚನೆಯ ಎಚ್ಚರಿಕೆ ಚಿಹ್ನೆಗಳು ಕಂಡುಬಂದಿವೆ. ದೃಢೀಕರಿಸದೆ ಹಣ, OTP, PIN ಅಥವಾ ಬ್ಯಾಂಕ್ ವಿವರಗಳನ್ನು ಹಂಚಬೇಡಿ."
        elif category == "verified_official":
            header = "ಸೂಚನೆ: ಅಧಿಕೃತ ಸರ್ಕಾರಿ ಡೊಮೇನ್ ಪರಿಶೀಲನೆ"
            summary = f"ಈ ಡೊಮೇನ್ ಅಧಿಕೃತ ಸರ್ಕಾರಿ ಪಟ್ಟಿಗೆ ({result.get('verified_domain', '')}) ಹೊಂದಾಣಿಕೆಯಾಗುತ್ತದೆ. ಆದರೂ ಯೋಜನೆ ಮತ್ತು ಪುಟದ ಮಾಹಿತಿಯನ್ನು ಜಾಗ್ರತೆಯಿಂದ ಪರಿಶೀಲಿಸಿ."
        else:
            header = "ಸೂಚನೆ: ವೆಬ್‌ಸೈಟ್ ಅನ್ನು ಅಧಿಕೃತ ಎಂದು ದೃಢೀಕರಿಸಲು ಸಾಧ್ಯವಾಗಲಿಲ್ಲ"
            summary = "ಈ ವೆಬ್‌ಸೈಟ್ ಅಧಿಕೃತ ಸರ್ಕಾರಿ ಪೋರ್ಟಲ್ ಎಂದು ಖಚಿತಪಡಿಸಲಾಗಿಲ್ಲ. ಕಡಿಮೆ ಅಪಾಯದ ಅಂಕವಿದ್ದರೂ ಅದನ್ನು ನಿಜವೆಂದು ಭಾವಿಸಬೇಡಿ."

        lines = [
            header,
            f"URL: {url}",
            f"ತೀರ್ಮಾನ: {verdict_text}",
            f"ಅಪಾಯದ ಅಂಕ: {score}/100 ({level_text})",
            summary,
        ]
        if signs:
            lines.append("ಪ್ರಮುಖ ಎಚ್ಚರಿಕೆ ಚಿಹ್ನೆಗಳು:")
            lines.extend(f"- {s}" for s in signs[:5])
        lines.append("ಸಲಹೆ: india.gov.in ಅಥವಾ myscheme.gov.in ನಂತಹ ಅಧಿಕೃತ ಸರ್ಕಾರಿ ತಾಣಗಳಲ್ಲಿ ಮಾತ್ರ ಪರಿಶೀಲಿಸಿ.")
        return "\n".join(lines)

    if lang == "hi":
        if category == "likely_suspicious":
            header = "चेतावनी: संदिग्ध सरकारी योजना वेबसाइट मिली"
            summary = "इस लिंक में धोखाधड़ी के चेतावनी संकेत मिले हैं। आधिकारिक पुष्टि के बिना पैसे, OTP, PIN या बैंक विवरण साझा न करें।"
        elif category == "verified_official":
            header = "सूचना: आधिकारिक सरकारी डोमेन जाँच"
            summary = f"यह डोमेन आधिकारिक सूची ({result.get('verified_domain', '')}) से मेल खाता है। फिर भी योजना और पेज की जानकारी ध्यान से जाँचें।"
        else:
            header = "सूचना: वेबसाइट को आधिकारिक रूप से सत्यापित नहीं किया जा सका"
            summary = "इस वेबसाइट की आधिकारिक सरकारी पोर्टल के रूप में पुष्टि नहीं हो सकी। कम जोखिम स्कोर को प्रमाण न मानें।"

        lines = [
            header,
            f"URL: {url}",
            f"निष्कर्ष: {verdict_text}",
            f"जोखिम स्कोर: {score}/100 ({level_text})",
            summary,
        ]
        if signs:
            lines.append("मुख्य चेतावनी संकेत:")
            lines.extend(f"- {s}" for s in signs[:5])
        lines.append("सलाह: केवल india.gov.in या myscheme.gov.in जैसे आधिकारिक पोर्टल पर ही योजना की पुष्टि करें।")
        return "\n".join(lines)

    # Default English message
    if category == "likely_suspicious":
        header = "CAUTION: Suspicious Government Scheme Website Detected"
        summary = "Warning signs were detected on this link. Do not share OTP, PIN, passwords, bank details, or pay any fee without official verification."
    elif category == "verified_official":
        header = "NOTICE: Official Government Domain Match"
        summary = f"This domain matches the verified allowlist ({result.get('verified_domain', '')}). Always verify the specific scheme details on the page carefully."
    else:
        header = "NOTICE: Website Could Not Be Verified as Official"
        summary = "This website could not be confirmed as an official government domain. Even a low risk score does not guarantee authenticity."

    lines = [
        header,
        f"Scanned URL: {url}",
        f"Verdict: {verdict_text}",
        f"Risk Score: {score}/100 ({level_text})",
        summary,
    ]
    if signs:
        lines.append("Key Warning Signs:")
        lines.extend(f"- {s}" for s in signs[:5])
    lines.append("Advice: Check schemes only on official portals such as india.gov.in or myscheme.gov.in.")
    return "\n".join(lines)


def whatsapp_share_url(message: str) -> str:
    """Return a properly percent-encoded WhatsApp click-to-chat URL."""
    return "https://wa.me/?text=" + quote(message or "", safe="")
