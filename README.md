# RANA-OSINT

🔍 RANA OSINT

Open-Source Intelligence Toolkit | Python

RANA OSINT is a Python-based Open-Source Intelligence (OSINT) toolkit designed to help security researchers and investigators collect and analyze publicly available information.

Built with Python and Rich terminal interface, RANA provides multiple intelligence-gathering modules in one command-line application.

---

🚀 Features

🌐 Domain & DNS Intelligence

- Domain DNS resolution
- A, AAAA, MX, NS, TXT and CNAME records
- RDAP domain information
- Certificate Transparency subdomain discovery
- SSL/TLS certificate inspection
- HTTP security headers
- robots.txt and sitemap inspection

🌍 IP Intelligence

- IPv4 and IPv6 validation
- IP geolocation lookup
- ISP and ASN information
- Reverse DNS lookup
- Public IP intelligence references

👤 Username Enumeration

- Username availability checks
- Multiple social platform URL checks
- Public profile discovery candidates

📧 Email Intelligence

- Email syntax validation
- MX record inspection
- SPF record checks
- DMARC record checks

🖼️ Image Metadata Analysis

- EXIF metadata extraction
- Camera information
- Image properties
- GPS metadata extraction (when available)

🔐 File Hash Analyzer

- MD5
- SHA1
- SHA256

🛡️ Threat Intelligence References

- VirusTotal
- AbuseIPDB
- URLhaus
- Shodan
- AlienVault OTX

---

📱 Platform Compatibility

- Android (Termux)
- Linux
- Windows
- macOS (Python environment)

---

📦 Installation

Install Python dependencies:

pip install rich aiohttp dnspython pillow

For Termux:

pkg update && pkg upgrade
pkg install python
pip install rich aiohttp dnspython pillow

---

▶️ Usage

Run the application:

python rana-intel.py

Follow the interactive terminal menu to select an intelligence module.

---

⚙️ Requirements

- Python 3.10 or newer
- Internet connection for online intelligence lookups
- Required Python packages: Rich, aiohttp, dnspython
- Pillow for image metadata extraction

---

⚠️ Disclaimer

RANA OSINT is intended for educational purposes, cybersecurity research, and authorized investigations.

- Only investigate information you are legally permitted to access.
- Respect privacy, applicable laws, and platform terms of service.
- Public username checks are indicators, not proof of identity or account ownership.
- IP geolocation is approximate and does not reveal a person's exact physical location.
- RANA does not guarantee the accuracy or availability of third-party intelligence services.

The developer is not responsible for misuse of this software.

---

👨‍💻 Project

Project Name: RANA OSINT
Language: Python
Interface: Rich CLI
Platform: Cross-platform

---

⭐ Support

If you find RANA OSINT useful, consider giving this repository a ⭐ Star on GitHub.

RANA — Open Source Intelligence Toolkit.
