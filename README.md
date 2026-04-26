# Phishing Email Detection & IOC Extraction

## Description
This project analyzes phishing emails and extracts Indicators of Compromise (IOCs)
including headers, malicious URLs, and attachment hashes.

## Features
- Header analysis
- URL extraction
- Attachment hashing
- Automated IOC report generation

## Tools Used
- Python
- Regex
- Email module
- Hashlib

## How to Run
1. Install dependencies
2. Place phishing `.eml` files in samples/
3. Run `python main.py`

## Sample Output
See `reports/phishing_report.txt`

## IOC Summary
The tool automatically extracts Indicators of Compromise (IOCs) such as:
- Malicious domains
- Suspicious sender IPs
- Email authentication failures (SPF, DKIM, DMARC)

## Bulk Email Analysis
The tool automatically analyzes all `.eml` files in the samples directory and
generates individual phishing reports.

## URL Reputation Analysis
Each extracted URL is evaluated for phishing characteristics using:
- TLD analysis
- Keyword detection
- URL length heuristics

## HTML Dashboard
The project includes a lightweight HTML dashboard that visualizes phishing
analysis results using JSON reports. The dashboard allows analysts to quickly
review verdicts, IOCs, and URL reputation without using the command line.


## Author
Debopriyo Karmaker
