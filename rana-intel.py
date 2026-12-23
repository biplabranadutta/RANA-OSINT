import asyncio
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Any

import aiohttp
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

try:
    import dns.resolver
except ImportError:
    dns = None

try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
except ImportError:
    Image = None
    TAGS, GPSTAGS = {}, {}

console = Console()
HTTP_TIMEOUT = 12
USER_AGENT = "Mozilla/5.0 (compatible; RANA/2.1; passive research)"


# -------------------------------------------------------------------
# Core OSINT Engine
# -------------------------------------------------------------------

async def fetch_ip_info(ip: str) -> Dict[str, Any]:
    """Fetch approximate public IP geolocation and network information."""
    url = (
        f"http://ip-api.com/json/{ip}"
        "?fields=status,message,country,countryCode,regionName,city,zip,"
        "lat,lon,timezone,isp,org,as,query"
    )
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=8) as resp:
                if resp.status == 200:
                    return await resp.json()
    except Exception as e:
        return {"status": "fail", "message": str(e)}
    return {"status": "fail", "message": "Request failed"}


async def check_username_platform(
    session: aiohttp.ClientSession,
    platform: str,
    url_template: str,
    username: str
) -> Dict[str, Any]:
    """Check a public profile URL. HTTP status is only a candidate signal."""
    url = url_template.format(urllib.parse.quote(username))
    try:
        async with session.get(
            url, timeout=8, allow_redirects=True,
            headers={"User-Agent": USER_AGENT}
        ) as resp:
            found = resp.status == 200
            return {
                "platform": platform,
                "url": str(resp.url),
                "status": resp.status,
                "found": found
            }
    except Exception as e:
        return {
            "platform": platform, "url": url,
            "status": "Unavailable", "found": False,
            "error": str(e)
        }


async def scan_usernames(username: str) -> List[Dict[str, Any]]:
    """Scan public profile URL candidates concurrently."""
    platforms = {
        "GitHub": "https://github.com/{}",
        "Twitter/X": "https://x.com/{}",
        "Instagram": "https://www.instagram.com/{}/",
        "Reddit": "https://www.reddit.com/user/{}/",
        "Pinterest": "https://www.pinterest.com/{}/",
        "Medium": "https://medium.com/@{}",
        "Dev.to": "https://dev.to/{}",
        "HackerNews": "https://news.ycombinator.com/user?id={}",
        "GitLab": "https://gitlab.com/{}",
        "Keybase": "https://keybase.io/{}",
        "Twitch": "https://www.twitch.tv/{}",
        "Mastodon.social": "https://mastodon.social/@{}",
    }
    headers = {"User-Agent": USER_AGENT}
    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(headers=headers, timeout=timeout) as session:
        tasks = [
            check_username_platform(session, p, url, username)
            for p, url in platforms.items()
        ]
        return await asyncio.gather(*tasks)


def resolve_domain(domain: str) -> Dict[str, Any]:
    """Perform basic DNS A resolution."""
    try:
        ip = socket.gethostbyname(domain)
        return {"domain": domain, "ip": ip, "status": "Success"}
    except socket.gaierror:
        return {"domain": domain, "ip": None, "status": "Failed to resolve"}


def normalize_domain(value: str) -> str:
    value = value.strip()
    if "://" in value:
        value = urllib.parse.urlparse(value).hostname or ""
    value = value.split("/")[0].split(":")[0].strip(".").lower()
    if not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
        value
    ):
        raise ValueError("Invalid domain. Example: example.com")
    return value


def dns_records(domain: str) -> Dict[str, List[str]]:
    """Query common DNS records with Android/Termux-safe resolver setup."""
    result: Dict[str, List[str]] = {}
    if dns is None:
        return {"INFO": ["Install dnspython: pip install dnspython"]}

    resolver = None
    detected = []

    # Android exposes DNS servers through system properties. Termux may not
    # have /etc/resolv.conf, so avoid dnspython's default config-file reader.
    try:
        import subprocess
        for prop in ("net.dns1", "net.dns2", "net.dns3", "net.dns4"):
            try:
                value = subprocess.check_output(
                    ["getprop", prop], text=True, stderr=subprocess.DEVNULL,
                    timeout=2
                ).strip()
                if value:
                    ipaddress.ip_address(value)
                    detected.append(value)
            except Exception:
                pass
    except Exception:
        pass

    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(dict.fromkeys(
            detected + ["1.1.1.1", "8.8.8.8"]
        ))
        resolver.timeout = 4
        resolver.lifetime = 8
        resolver.retry_servfail = True
    except Exception as exc:
        return {"ERROR": [f"Could not initialize DNS resolver: {exc}"]}

    for record in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA", "SOA"):
        try:
            answers = resolver.resolve(domain, record, raise_on_no_answer=False)
            if answers.rrset is None:
                result[record] = ["No record"]
            else:
                result[record] = [
                    str(item).replace('" "', '') for item in answers
                ]
        except dns.resolver.NXDOMAIN:
            result[record] = ["Domain does not exist (NXDOMAIN)"]
        except dns.resolver.NoAnswer:
            result[record] = ["No record"]
        except dns.resolver.NoNameservers:
            result[record] = ["DNS servers did not return an answer"]
        except dns.exception.Timeout:
            result[record] = ["DNS query timed out"]
        except Exception as exc:
            result[record] = [f"Lookup error: {type(exc).__name__}"]

    return result


def http_get(url: str, limit: int = 1500000):
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            body = response.read(limit).decode("utf-8", errors="replace")
            return response.status, dict(response.headers), body
    except Exception as exc:
        return None, {}, str(exc)


def rdap_lookup(domain: str) -> Dict[str, Any]:
    url = "https://rdap.org/domain/" + urllib.parse.quote(domain)
    status, _, body = http_get(url)
    if status != 200:
        return {"error": body}
    try:
        data = json.loads(body)
        return {
            "Domain": data.get("ldhName"),
            "Handle": data.get("handle"),
            "Status": ", ".join(data.get("status", [])),
            "Nameservers": ", ".join(
                x.get("ldhName", "") for x in data.get("nameservers", [])
            ),
            "Events": "; ".join(
                f"{x.get('eventAction')}: {x.get('eventDate')}"
                for x in data.get("events", [])
            )
        }
    except Exception as exc:
        return {"error": str(exc)}


def certificate_transparency(domain: str) -> List[str]:
    url = "https://crt.sh/?q=%25." + urllib.parse.quote(domain) + "&output=json"
    status, _, body = http_get(url, limit=5000000)
    if status != 200:
        return []
    try:
        entries = json.loads(body)
        names = set()
        for item in entries:
            for name in item.get("name_value", "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name == domain or name.endswith("." + domain):
                    names.add(name)
        return sorted(names)
    except Exception:
        return []


def tls_certificate(domain: str) -> Dict[str, Any]:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as secure:
                cert = secure.getpeercert()
                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                sans = [
                    value for kind, value in cert.get("subjectAltName", [])
                    if kind == "DNS"
                ]
                return {
                    "TLS version": secure.version(),
                    "Cipher": secure.cipher(),
                    "Subject": subject.get("commonName"),
                    "Issuer": issuer.get("commonName"),
                    "Valid from": cert.get("notBefore"),
                    "Valid until": cert.get("notAfter"),
                    "DNS names": ", ".join(sans[:30])
                }
    except Exception as exc:
        return {"Error": str(exc)}


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "No PTR record / unavailable"


def extract_exif(image_path: str) -> Dict[str, str]:
    """Extract EXIF metadata, including a best-effort GPS coordinate."""
    exif_data = {}
    if Image is None:
        return {"Error": "Pillow is not installed. Install with: pip install pillow"}
    try:
        with Image.open(image_path) as img:
            exif = img.getexif()
            exif_data["Image format"] = str(img.format)
            exif_data["Dimensions"] = f"{img.width} x {img.height}"
            exif_data["Mode"] = str(img.mode)
            for tag, value in exif.items():
                decoded = TAGS.get(tag, tag)
                if decoded == "GPSInfo":
                    try:
                        gps_raw = exif.get_ifd(34853)
                        gps = {GPSTAGS.get(k, k): v for k, v in gps_raw.items()}

                        def rational(v):
                            return float(v[0]) / float(v[1])

                        def coordinate(values):
                            return (
                                rational(values[0])
                                + rational(values[1]) / 60
                                + rational(values[2]) / 3600
                            )

                        lat = coordinate(gps["GPSLatitude"])
                        lon = coordinate(gps["GPSLongitude"])
                        if gps.get("GPSLatitudeRef") == "S":
                            lat = -lat
                        if gps.get("GPSLongitudeRef") == "W":
                            lon = -lon
                        exif_data["GPS Coordinates"] = f"{lat:.6f}, {lon:.6f}"
                    except Exception:
                        exif_data["GPS"] = "GPS fields present; unable to decode"
                else:
                    if isinstance(value, bytes):
                        value = value.decode(errors="replace")
                    exif_data[str(decoded)] = str(value)
    except Exception as e:
        exif_data["Error"] = str(e)
    return exif_data


def file_hashes(file_path: str) -> Dict[str, str]:
    hashes = {
        "MD5": hashlib.md5(),
        "SHA1": hashlib.sha1(),
        "SHA256": hashlib.sha256()
    }
    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            for digest in hashes.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in hashes.items()}


# -------------------------------------------------------------------
# Terminal UI Views — original visual style and banner retained
# -------------------------------------------------------------------

def render_banner():
    """Display original CLI Banner."""
    banner = """
    [bold cyan]
    ██████╗  █████╗ ███╗   ██╗ █████╗
    ██╔══██╗██╔══██╗████╗  ██║██╔══██╗
    ██████╔╝███████║██╔██╗ ██║███████║
    ██╔══██╗██╔══██║██║╚██╗██║██╔══██║
    ██║  ██║██║  ██║██║ ╚████║██║  ██║
    ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝
    [/bold cyan]
    [dim]RANA | Terminal Open-Source Intelligence Suite | Ubuntu CLI Edition[/dim]
    """
    console.print(Panel(banner, border_style="bold blue", expand=False))


def show_dict_table(title: str, data: Dict[str, Any]):
    table = Table(title=title, box=box.ROUNDED)
    table.add_column("Property", style="bold cyan")
    table.add_column("Value", style="white", overflow="fold")
    for key, value in data.items():
        table.add_row(str(key), str(value) if value not in (None, "") else "Not available")
    console.print(table)


def run_domain_module():
    console.print("\n[bold yellow]=== Domain & DNS Intelligence ===[/bold yellow]")
    try:
        domain = normalize_domain(
            Prompt.ask("[bold white]Enter target domain[/bold white] (e.g., example.com)")
        )
    except ValueError as exc:
        console.print(f"[bold red]{exc}[/bold red]")
        return

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        progress.add_task(description="Resolving DNS...", total=None)
        res = resolve_domain(domain)

    if not res["ip"]:
        console.print(f"[bold red]Could not resolve domain {domain}[/bold red]")
        return

    console.print(f"\n[bold green]✓[/bold green] Resolved [bold cyan]{domain}[/bold cyan] -> [bold gold1]{res['ip']}[/bold gold1]")

    records = dns_records(domain)
    table = Table(title="DNS Records", box=box.ROUNDED)
    table.add_column("Record", style="bold cyan")
    table.add_column("Values", style="white", overflow="fold")
    for record, values in records.items():
        table.add_row(record, "\n".join(values) if values else "No record / unavailable")
    console.print(table)

    if Confirm.ask("Fetch public RDAP domain registration information?", default=True):
        show_dict_table("Domain RDAP", rdap_lookup(domain))

    if Confirm.ask("Discover names from Certificate Transparency logs?", default=True):
        names = certificate_transparency(domain)
        table = Table(title=f"Certificate Transparency — {domain}", box=box.ROUNDED)
        table.add_column("Hostname", style="cyan")
        table.add_column("Current DNS", style="white")
        for name in names[:300]:
            try:
                resolved = socket.gethostbyname(name)
            except Exception:
                resolved = "Not currently resolving"
            table.add_row(name, resolved)
        console.print(table)
        console.print(f"[dim]Unique names returned: {len(names)}. CT entries do not prove a host is active.[/dim]")

    if Confirm.ask("Inspect HTTPS/TLS certificate?", default=True):
        show_dict_table("TLS Certificate", tls_certificate(domain))

    if Confirm.ask("Inspect public HTTP headers and standard files?", default=True):
        url = "https://" + domain
        status, headers, body = http_get(url)
        if status is None:
            url = "http://" + domain
            status, headers, body = http_get(url)
        rows = {"URL": url, "HTTP Status": status}
        lower = {k.lower(): v for k, v in headers.items()}
        for key in (
            "server", "content-type", "date", "last-modified",
            "strict-transport-security", "content-security-policy",
            "x-frame-options", "x-content-type-options", "referrer-policy",
            "permissions-policy"
        ):
            rows[key] = lower.get(key)
        show_dict_table("HTTP & Security Headers", rows)
        for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
            code, _, content = http_get(urllib.parse.urljoin(url, path), limit=200000)
            console.print(f"[cyan]{path}[/cyan] — HTTP {code or 'Unavailable'}")
            if code == 200:
                console.print(content[:500].replace("\n", " "))

    console.print("\n[bold yellow]Passive Lookup References:[/bold yellow]")
    console.print(f" • VirusTotal:     https://www.virustotal.com/gui/domain/{domain}")
    console.print(f" • Shodan Host:    https://www.shodan.io/host/{res['ip']}")
    console.print(f" • CRT Subdomains: https://crt.sh/?q={domain}")
    console.print("[dim]Network geolocation and passive records may be approximate or stale.[/dim]")


def run_ip_module():
    console.print("\n[bold yellow]=== IP Geolocation & Network Lookup ===[/bold yellow]")
    ip_input = Prompt.ask("[bold white]Enter target IP address[/bold white]").strip()
    try:
        parsed = ipaddress.ip_address(ip_input)
    except ValueError:
        console.print("[bold red]Invalid IPv4 or IPv6 address.[/bold red]")
        return

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        progress.add_task(description="Querying public IP registry...", total=None)
        ip_data = asyncio.run(fetch_ip_info(ip_input))

    if ip_data.get("status") == "success":
        table = Table(title=f"Results for {ip_input}", box=box.ROUNDED)
        table.add_column("Property", style="bold cyan")
        table.add_column("Value", style="white")
        table.add_row("Address type", "IPv6" if parsed.version == 6 else "IPv4")
        for key, label in (
            ("country", "Country"), ("countryCode", "Country Code"),
            ("regionName", "Region"), ("city", "City"), ("zip", "ZIP Code"),
            ("isp", "ISP"), ("org", "Organization"), ("as", "ASN"),
            ("timezone", "Timezone"), ("lat", "Latitude"), ("lon", "Longitude")
        ):
            table.add_row(label, str(ip_data.get(key, "Not available")))
        table.add_row("Reverse DNS", reverse_dns(ip_input))
        table.add_row("Accuracy note", "Approximate network location, not a person's address")
        console.print(table)
        console.print(f" • AbuseIPDB: https://www.abuseipdb.com/check/{ip_input}")
        console.print(f" • Shodan: https://www.shodan.io/host/{ip_input}")
        console.print(f" • VirusTotal: https://www.virustotal.com/gui/ip-address/{ip_input}")
    else:
        console.print(f"[bold red]✗ Lookup failed: {ip_data.get('message', 'Invalid IP')}[/bold red]")


def run_username_module():
    console.print("\n[bold yellow]=== Social Media Username Finder ===[/bold yellow]")
    username = Prompt.ask("[bold white]Enter target handle / username[/bold white]").strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,50}", username):
        console.print("[bold red]Invalid username format.[/bold red]")
        return

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        progress.add_task(description=f"Checking public profile URLs for '{username}'...", total=None)
        results = asyncio.run(scan_usernames(username))

    table = Table(title=f"Username Search: {username}", box=box.ROUNDED)
    table.add_column("Platform", style="bold white")
    table.add_column("HTTP", style="bold")
    table.add_column("Interpretation", style="yellow")
    table.add_column("Profile URL", style="underline blue", overflow="fold")
    for item in results:
        status = item.get("status")
        if status == 200:
            meaning = "[bold green]CANDIDATE — verify manually[/bold green]"
        elif status == 404:
            meaning = "[dim red]Not found response[/dim red]"
        else:
            meaning = "[yellow]Blocked / inconclusive[/yellow]"
        table.add_row(item["platform"], str(status), meaning, item["url"])
    console.print(table)
    console.print("[yellow]HTTP 200 does not prove identity or account ownership.[/yellow]")


def run_email_module():
    console.print("\n[bold yellow]=== Email & Domain Configuration Intelligence ===[/bold yellow]")
    email = Prompt.ask("[bold white]Enter email address[/bold white]").strip()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
        console.print("[bold red]Invalid email syntax.[/bold red]")
        return
    domain = email.rsplit("@", 1)[1].lower()
    console.print(f"[green]Basic syntax valid.[/green] Mailbox existence is not verified.")
    table = Table(title=f"Email Domain: {domain}", box=box.ROUNDED)
    table.add_column("Check", style="cyan")
    table.add_column("Result", style="white")
    records = dns_records(domain)
    for record in ("MX", "TXT"):
        table.add_row(record, "\n".join(records.get(record, [])) or "No record / unavailable")
    txt = " ".join(records.get("TXT", [] )).lower()
    table.add_row("SPF indicator", "Present" if "v=spf1" in txt else "Not detected in TXT response")
    table.add_row("DMARC", "Query _dmarc separately; see note below")
    console.print(table)
    dmarc = dns_records("_dmarc." + domain)
    console.print(f"[cyan]DMARC TXT:[/cyan] {dmarc.get('TXT', [])}")
    console.print("Public breach reference: https://haveibeenpwned.com/")
    console.print("[dim]Do not treat DNS checks as proof that an email inbox exists.[/dim]")


def run_exif_module():
    console.print("\n[bold yellow]=== Image EXIF Metadata Extractor ===[/bold yellow]")
    image_path = Prompt.ask("[bold white]Enter full path to image file[/bold white] (JPEG/TIFF)")
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        progress.add_task(description="Extracting metadata...", total=None)
        exif_info = extract_exif(image_path.strip())

    if not exif_info:
        console.print("[bold red]No EXIF metadata found or unable to read file.[/bold red]")
    elif "Error" in exif_info:
        console.print(f"[bold red]Error: {exif_info['Error']}[/bold red]")
    else:
        show_dict_table(f"EXIF Metadata: {image_path}", exif_info)


def run_hash_module():
    console.print("\n[bold yellow]=== File Hash & Evidence Fingerprinting ===[/bold yellow]")
    file_path = Prompt.ask("[bold white]Enter full path to file[/bold white]").strip()
    if not Path(file_path).is_file():
        console.print("[bold red]File not found.[/bold red]")
        return
    try:
        hashes = file_hashes(file_path)
        show_dict_table("File Fingerprints", {
            "File": Path(file_path).name,
            "Size": f"{Path(file_path).stat().st_size:,} bytes",
            **hashes
        })
        console.print("[dim]Hashes help identify file integrity; they do not prove a file is safe or malicious.[/dim]")
    except Exception as exc:
        console.print(f"[red]Hashing failed: {exc}[/red]")


def run_threat_module():
    console.print("\n[bold yellow]=== Public Threat Intelligence References ===[/bold yellow]")
    target = Prompt.ask("[bold white]Enter domain, IP, URL or file hash[/bold white]").strip()
    encoded = urllib.parse.quote(target, safe="")
    console.print(Panel(
        f"VirusTotal: https://www.virustotal.com/gui/search/{encoded}\n"
        f"AbuseIPDB: https://www.abuseipdb.com/check/{encoded}\n"
        f"URLhaus: https://urlhaus.abuse.ch/browse.php?search={encoded}\n"
        f"Shodan: https://www.shodan.io/search?query={encoded}\n"
        f"AlienVault OTX: https://otx.alienvault.com/browse/global/pulses?q={encoded}",
        title="Passive public lookup links", border_style="blue"
    ))
    console.print("[dim]These are reference links, not automated verdicts. Respect service terms and API limits.[/dim]")


def main():
    console.clear()
    render_banner()

    while True:
        console.print("\n[bold white]Select Module:[/bold white]")
        console.print("[bold cyan]1.[/bold cyan] Domain & DNS Intelligence")
        console.print("[bold cyan]2.[/bold cyan] IP Geolocation & ASN Lookup")
        console.print("[bold cyan]3.[/bold cyan] Username Enumeration")
        console.print("[bold cyan]4.[/bold cyan] Image EXIF Metadata Extractor")
        console.print("[bold cyan]5.[/bold cyan] Email & DNS Security Intelligence")
        console.print("[bold cyan]6.[/bold cyan] File Hash & Evidence Fingerprinting")
        console.print("[bold cyan]7.[/bold cyan] Threat Intelligence References")
        console.print("[bold cyan]8.[/bold cyan] Exit")

        choice = Prompt.ask(
            "\n[bold yellow]Option[/bold yellow]",
            choices=["1", "2", "3", "4", "5", "6", "7", "8"],
            default="1"
        )

        if choice == "1":
            run_domain_module()
        elif choice == "2":
            run_ip_module()
        elif choice == "3":
            run_username_module()
        elif choice == "4":
            run_exif_module()
        elif choice == "5":
            run_email_module()
        elif choice == "6":
            run_hash_module()
        elif choice == "7":
            run_threat_module()
        elif choice == "8":
            console.print("[bold blue]Shutting down OSINT CLI...[/bold blue]")
            sys.exit(0)

        if not Confirm.ask("\n[dim]Return to main menu?[/dim]", default=True):
            console.print("[bold blue]Shutting down OSINT CLI...[/bold blue]")
            break


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold red]Interrupted by user. Exiting.[/bold red]")
        sys.exit(0)
