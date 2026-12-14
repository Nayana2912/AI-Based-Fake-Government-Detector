def calculate(keywords, patterns, probability, https, url_flags=(), traps=()):
    """Heuristic 0-100 score (not a probability of fraud)."""
    parts = {
        "keywords": min(len(keywords) * 10, 25),
        "url": min(len(url_flags) * 8, 15),
        "content": min(len(patterns) * 10, 30),
        "traps": min(len(traps) * 12, 35),
        # Only the model's lean towards 'suspicious' adds points.
        "ml": round(max((probability or 0) - 0.5, 0) * 40),
        "https": 0 if https else 10,
    }
    score = max(0, min(sum(parts.values()), 100))
    level = "low" if score < 35 else "medium" if score < 65 else "high"
    return score, level, parts
