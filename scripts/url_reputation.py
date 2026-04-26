def check_url_reputation(url):
    suspicious_tlds = [".ru", ".cn", ".tk", ".ml", ".ga", ".me"]
    phishing_keywords = ["login", "verify", "secure", "update", "account"]

    verdict = "Benign"
    reasons = []

    # TLD check
    for tld in suspicious_tlds:
        if url.endswith(tld) or tld in url:
            verdict = "Suspicious"
            reasons.append(f"Suspicious TLD detected ({tld})")

    # Keyword check
    for word in phishing_keywords:
        if word in url.lower():
            verdict = "Malicious"
            reasons.append(f"Phishing keyword detected ({word})")

    # Length check
    if len(url) > 75:
        verdict = "Suspicious"
        reasons.append("URL length is unusually long")

    return verdict, reasons
