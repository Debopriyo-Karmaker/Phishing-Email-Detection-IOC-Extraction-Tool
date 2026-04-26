from scripts.url_reputation import check_url_reputation


def extract_iocs(headers, urls):
    malicious_domains = set()
    suspicious_ips = set()
    auth_issues = []

    # ---- Extract sender IP ----
    sender_ip = headers.get("X-Sender-IP")
    if sender_ip:
        suspicious_ips.add(sender_ip)

    # ---- Authentication failures ----
    auth_result = headers.get("Authentication-Results", "").lower()

    if "spf=fail" in auth_result or "spf=temperror" in auth_result:
        auth_issues.append("SPF: Failed")

    if "dkim=none" in auth_result or "dkim=fail" in auth_result:
        auth_issues.append("DKIM: Missing or Failed")

    if "dmarc=fail" in auth_result or "dmarc=temperror" in auth_result:
        auth_issues.append("DMARC: Failed")

    # ---- Extract domains from URLs ----
    for url in urls:
        try:
            domain = url.split("//")[1].split("/")[0]

            # Ignore known benign domains
            if not domain.endswith(("googleapis.com", "gstatic.com")):
                malicious_domains.add(domain)
        except:
            pass

    return malicious_domains, suspicious_ips, auth_issues


def generate_report(headers, urls, attachments, output_file):
    malicious_domains, suspicious_ips, auth_issues = extract_iocs(headers, urls)

    verdict = "PHISHING" if malicious_domains or auth_issues else "SUSPICIOUS"

    with open(output_file, "w", encoding="utf-8") as f:
        f.write("PHISHING ANALYSIS REPORT\n")
        f.write("=" * 50 + "\n\n")

        # -------- HEADERS --------
        f.write("[HEADERS]\n")
        for k, v in headers.items():
            f.write(f"{k}: {v}\n")

        # -------- URL ANALYSIS --------
        f.write("\n[URLS]\n")
        if urls:
            for url in urls:
                verdict_url, reasons = check_url_reputation(url)
                f.write(f"{url}\n")
                f.write(f"  Reputation: {verdict_url}\n")
                for r in reasons:
                    f.write(f"  - {r}\n")
        else:
            f.write("No URLs found\n")

        # -------- ATTACHMENTS --------
        f.write("\n[ATTACHMENTS]\n")
        if attachments:
            for att in attachments:
                f.write(f"{att['filename']} | SHA256: {att['sha256']}\n")
        else:
            f.write("No attachments found\n")

        # -------- IOC SUMMARY --------
        f.write("\n[IOC SUMMARY]\n")

        f.write("\nMalicious Domains:\n")
        if malicious_domains:
            for d in malicious_domains:
                f.write(f"- {d}\n")
        else:
            f.write("None\n")

        f.write("\nSuspicious IPs:\n")
        if suspicious_ips:
            for ip in suspicious_ips:
                f.write(f"- {ip}\n")
        else:
            f.write("None\n")

        f.write("\nAuthentication Issues:\n")
        if auth_issues:
            for issue in auth_issues:
                f.write(f"- {issue}\n")
        else:
            f.write("None\n")

        f.write("\nVerdict:\n")
        f.write(verdict + "\n")


import json

def generate_json_report(headers, urls, attachments, output_file):
    malicious_domains, suspicious_ips, auth_issues = extract_iocs(headers, urls)

    verdict = "PHISHING" if malicious_domains or auth_issues else "SUSPICIOUS"

    data = {
        "verdict": verdict,
        "malicious_domains": list(malicious_domains),
        "suspicious_ips": list(suspicious_ips),
        "authentication_issues": auth_issues,
        "urls": [],
        "attachments": attachments
    }

    for url in urls:
        rep, reasons = check_url_reputation(url)
        data["urls"].append({
            "url": url,
            "reputation": rep,
            "reasons": reasons
        })

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)