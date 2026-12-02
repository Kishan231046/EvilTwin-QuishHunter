# EvilTwin-QuishHunter
ffensive-inspired cybersecurity threat inspector built with Python &amp; Streamlit to detect Quishing (malicious QR codes), IDN Homograph/Punycode spoofing, and multi-hop HTTP redirect chains with WHOIS, SSL, and heuristic risk scoring.

# EvilTwin & QuishHunter: Malicious QR & Homograph Payload Inspector

An offensive-inspired cybersecurity threat inspection tool built with **Python** and **Streamlit** to detect advanced phishing vectors—specifically **Quishing** (malicious QR codes), **IDN Homograph / Punycode spoofing**, and **multi-hop HTTP redirect chains**.

## Problem Statement
Modern social engineering campaigns bypass traditional URL and email filters by embedding obfuscated payloads inside QR codes, registering visually identical Unicode lookalike domains (Punycode spoofing), and chaining multiple HTTP redirects to hide credential-harvesting pages. **EvilTwin & QuishHunter** extracts QR payloads, unrolls redirect paths, audits domain age and SSL certificates, and computes a real-time forensic threat score.

## Key Features
* **Quishing Payload Extractor:** Decodes single or multiple hidden URLs from uploaded QR code images using OpenCV (`cv2.QRCodeDetector`).
* **Redirect Chain Unroller:** Safely traces HTTP `301`/`302` redirects without executing JavaScript to expose the true final landing page.
* **Homograph & Brand Spoofing Engine:** Detects `xn--` Punycode domains, non-ASCII Unicode lookalike characters, and typosquatting against major brands.
* **Domain & SSL Forensics:** Checks WHOIS registration age (flagging newly created domains) and verifies SSL/TLS certificate validity.
* **Weighted Risk Scoring & Forensic Logs:** Assigns a `0–100` threat score (`SAFE`, `SUSPICIOUS`, `CRITICAL PHISHING`) and logs all scans into SQLite with CSV export support.

## Tech Stack
* **Language:** Python 3.10+
* **Frontend Dashboard:** Streamlit
* **Computer Vision / QR Decoding:** OpenCV (`opencv-python-headless`), Pillow
* **Network & Domain Intelligence:** `requests`, `python-whois`, `tldextract`, `idna`, `ssl`, `socket`
* **Database:** SQLite3

## Installation & Usage

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/EvilTwin-QuishHunter.git](https://github.com/YOUR_USERNAME/EvilTwin-QuishHunter.git)
   cd EvilTwin-QuishHunter
