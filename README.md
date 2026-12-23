🔍 RANA OSINT

Open-Source Intelligence Toolkit | Python

<p align="center">
  **A Lightweight Python-Based OSINT Toolkit**
</p>RANA OSINT is a Python-based Open-Source Intelligence toolkit designed for security researchers, cybersecurity enthusiasts, and investigators.

It combines domain intelligence, DNS analysis, IP information, username discovery, email verification checks, image metadata extraction, and file hash analysis in a single interactive command-line application.

Built with Python and Rich terminal UI, RANA aims to make publicly available intelligence information easier to collect and analyze.

---

🚀 Features

🌐 1. Domain & DNS Intelligence

- Domain DNS resolution
- A and AAAA records
- MX, NS, TXT and CNAME records
- RDAP domain information
- Certificate Transparency-based subdomain discovery
- SSL/TLS certificate inspection
- HTTP security header inspection
- robots.txt inspection
- sitemap.xml inspection
- security.txt inspection

🌍 2. IP Intelligence

- IPv4 and IPv6 validation
- IP geolocation lookup (approximate)
- ISP information
- ASN information (when available)
- Reverse DNS lookup
- Public IP intelligence references

👤 3. Username Enumeration

- Username format checks
- Public profile URL checks
- Multiple social platform references
- Candidate profile discovery

Note: Public profile URL responses are not definitive proof that an account exists or belongs to a particular person.

📧 4. Email Intelligence

- Email syntax validation
- MX record inspection
- SPF record checks
- DMARC record checks
- Basic email domain configuration analysis

Note: These checks do not verify mailbox ownership or guarantee email deliverability.

🖼️ 5. Image Metadata Analysis

- EXIF metadata extraction
- Camera information
- Image properties
- GPS metadata extraction (when available)
- Image metadata inspection

🔐 6. File Hash Analyzer

Generate file hashes using:

- MD5
- SHA1
- SHA256

Useful for file identification and integrity comparison.

🛡️ 7. External Threat Intelligence References

Quick access to public threat intelligence services:

- VirusTotal
- AbuseIPDB
- URLhaus
- Shodan
- AlienVault OTX

Note: These are external lookup references, not built-in API-based threat scanning integrations.

---

📱 Platform Compatibility

RANA OSINT is designed for:

- Android (Termux)
- Linux
- Windows
- macOS

Python and the required dependencies must be installed.

---

📦 Installation

Option 1: Download ZIP

1. Open the GitHub repository.
2. Select Code → Download ZIP.
3. Extract the downloaded ZIP file.
4. Open a terminal inside the project directory.

Option 2: Clone using Git

git clone https://github.com/biplabranadutta/RANA-OSINT.git
cd RANA-OSINT

---

⚙️ Requirements

- Python 3.10 or newer
- Internet connection for online lookups
- Rich
- aiohttp
- dnspython
- Pillow (for image metadata extraction)

Install dependencies

pip install rich aiohttp dnspython pillow

---

📲 Termux Installation (Android)

Update Termux packages:

pkg update && pkg upgrade
pkg install python git

Clone the repository:

git clone https://github.com/biplabranadutta/RANA-OSINT.git
cd RANA-OSINT

Install Python dependencies:

pip install rich aiohttp dnspython pillow

Run RANA:

python rana-intel.py

---

▶️ Usage

Start the application:

python rana-intel.py

After launching, use the interactive terminal menu to select the required intelligence module.

Enter the requested domain, IP address, username, email address, image path, or file path when prompted.

---

🔎 Example Targets

For educational testing, you can use:

Module| Example
Domain| example.com
IP| 8.8.8.8
Username| exampleuser
Email| user@example.com
File Hash| sample.txt
Image Metadata| photo.jpg

Only investigate targets you are authorized to analyze.

---

⚠️ Important Limitations

- IP geolocation is approximate and does not reveal an individual's exact physical address.
- IPv6 geolocation availability may vary.
- Username URL checks are indicators, not identity verification.
- Email DNS checks cannot confirm that a mailbox exists.
- EXIF GPS information is available only when the image contains GPS metadata.
- External threat intelligence services may require separate accounts or API keys for advanced functionality.
- Results depend on network availability and third-party service responses.

---

🔒 Privacy & Security

- Use RANA only for lawful and authorized investigations.
- Do not use the toolkit to harass, stalk, or compromise others.
- Avoid sharing sensitive investigation data publicly.
- Respect privacy laws and third-party service terms.
- Do not enter passwords, private tokens, or API secrets into public repositories.

---

⚖️ Disclaimer

RANA OSINT is provided for educational purposes, cybersecurity research, and authorized open-source intelligence investigations.

The software collects or references publicly available information and does not guarantee the accuracy, completeness, or availability of third-party data.

The developer is not responsible for any misuse, unlawful activity, or damage caused by the use of this software.

By using RANA OSINT, you agree to use it responsibly and in accordance with applicable laws.

---

👨‍💻 Project Information

Information| Details
Project| RANA OSINT
Language| Python
Interface| Rich CLI
Platform| Cross-platform
Category| Open-Source Intelligence
Repository| "GitHub" (https://github.com/biplabranadutta/RANA-OSINT)

---

⭐ Support the Project

If you find RANA OSINT useful:

- Give the repository a ⭐ Star.
- Share the project with cybersecurity enthusiasts.
- Report bugs and suggest improvements.
- Contribute to future development.

---

<p align="center">🔍 RANA OSINT

Open Source Intelligence. Simplified.

Made for learning, research, and responsible cybersecurity.

</p>
