
"""Rule-based explanation engine (no generative AI)."""


def explain(t, result):
    lines = []

    # Official domain verification
    if result.get("domain_verified"):
        lines.append(
            f"{t['verified_domain_msg']} "
            f"({result.get('verified_domain', '')})"
        )
    else:
        lines.append(t["not_verified_domain"])

    # Suspicious keywords
    if result["keywords"]:
        lines.append(
            t["why_keywords"] + " " + ", ".join(result["keywords"])
        )

    # Payment, OTP and form traps
    for trap in result.get("traps", []):
        msg = t.get("why_" + trap)
        if msg and msg not in lines:
            lines.append(msg)

    # Suspicious content patterns
    for name in result["patterns"]:
        msg = t.get("why_" + name)
        if msg and msg not in lines:
            lines.append(msg)

    # URL warning flags
    lines += [
        t[name]
        for name in result["url_flags"]
        if name in t
    ]

    # Machine learning explanation
    probability = result["probability"]

    lines.append(
        t["ml_missing"]
        if probability is None
        else t["why_ml_bad"]
        if probability >= 0.5
        else t["why_ml_ok"]
    )

    # HTTPS status
    lines.append(
        t["https_yes"] if result["https"] else t["https_no"]
    )

    # Missing website content
    if not result["has_text"]:
        lines.append(t["no_text"])

    # Safety recommendations
    advice = [t["adv_verify"], t["adv_private"]]

    payment_traps = {
        "trap_reg_fee",
        "trap_proc_fee",
        "trap_advance_pay",
        "trap_upi",
        "trap_urgent_pay",
    }

    if (
        "payment" in result["patterns"]
        or "registration fee" in result["keywords"]
        or any(
            trap in payment_traps
            for trap in result.get("traps", [])
        )
    ):
        advice.append(t["adv_pay"])

    return lines, advice


def verdict(result):
    """
    Determine the verdict using the calculated risk level
    and available website information.
    """

    # Medium and high risk websites are suspicious.
    if result["level"] in ("medium", "high"):
        return "v_suspicious"

    # Verified official domains are not classified as suspicious
    # based on a low-risk result.
    if result.get("domain_verified"):
        return "v_none"

    # Low-risk, unverified websites are not confirmed genuine.
    return "v_unknown"
