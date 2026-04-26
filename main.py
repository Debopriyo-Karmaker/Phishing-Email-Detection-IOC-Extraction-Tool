import os
import email

from scripts.extract_headers import extract_headers
from scripts.extract_urls import extract_urls
from scripts.extract_attachments import hash_attachment
from scripts.ioc_report import generate_report, generate_json_report


SAMPLES_DIR = "samples"
REPORTS_DIR = "reports"


def analyze_email(eml_path):
    with open(eml_path, "rb") as f:
        msg = email.message_from_binary_file(f)

    headers = extract_headers(eml_path)

    body = ""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()

            # ---- Extract email body ----
            if content_type in ["text/plain", "text/html"]:
                payload = part.get_payload(decode=True)
                if payload:
                    body += payload.decode(errors="ignore")

            # ---- Extract attachments ----
            if part.get_filename():
                payload = part.get_payload(decode=True)
                if payload:
                    attachments.append({
                        "filename": part.get_filename(),
                        "sha256": hash_attachment(payload)
                    })
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode(errors="ignore")

    urls = extract_urls(body)

    return headers, urls, attachments


def main():
    print("[+] Starting bulk phishing email analysis...")

    os.makedirs(REPORTS_DIR, exist_ok=True)

    for file in os.listdir(SAMPLES_DIR):
        if not file.lower().endswith(".eml"):
            continue

        eml_path = os.path.join(SAMPLES_DIR, file)

        txt_report_path = os.path.join(
            REPORTS_DIR, file.replace(".eml", "_report.txt")
        )

        json_report_path = os.path.join(
            REPORTS_DIR, file.replace(".eml", ".json")
        )

        print(f"[+] Analyzing: {file}")

        headers, urls, attachments = analyze_email(eml_path)

        # ---- Generate TXT report ----
        generate_report(headers, urls, attachments, txt_report_path)

        # ---- Generate JSON report (for HTML dashboard) ----
        generate_json_report(headers, urls, attachments, json_report_path)

        print(f"[+] TXT Report:  {txt_report_path}")
        print(f"[+] JSON Report: {json_report_path}\n")

    print("[+] All emails analyzed successfully!")


if __name__ == "__main__":
    main()
