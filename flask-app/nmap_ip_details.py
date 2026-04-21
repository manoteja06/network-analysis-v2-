#!/usr/bin/env python3

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from urllib.parse import urlparse

try:
    import requests
except Exception:
    requests = None

try:
    import dns.resolver
except Exception:
    dns = None

try:
    import nmap
except Exception:
    nmap = None

try:
    from ipwhois import IPWhois
except Exception:
    IPWhois = None

try:
    import nvdlib
except Exception:
    nvdlib = None
try:
    from pydnsbl import DNSBLIpChecker
except Exception:
    DNSBLIpChecker = None

try:
    import whois as domain_whois
except Exception:
    domain_whois = None

# -------------------------
# GEO (your existing module)
# -------------------------
from geo_ip import lookup_ip_geolocation

if requests is not None:
    try:
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
    except Exception:
        pass

HTTP_PORT_SCHEMES = {
    80: "http",
    443: "https",
    8080: "http",
    8443: "https",
}

CONTENT_TYPE_HINTS = {
    "text/html": "html",
    "text/plain": "text",
    "application/json": "json",
    "application/xml": "xml",
    "text/xml": "xml",
    "image/jpeg": "jpeg",
    "image/jpg": "jpeg",
    "image/png": "png",
    "image/gif": "gif",
    "application/pdf": "pdf",
    "application/zip": "zip",
    "application/x-gzip": "gzip",
}

NVD_API_KEY = os.getenv('NVD_API_KEY')

_APP_NMAP_SCANNER = None
_APP_NMAP_CACHE = {}
_APP_WHOIS_CACHE = {}
_APP_VULN_CACHE = {}
_APP_DOMAIN_WHOIS_CACHE = {}
_APP_DNSBL_CACHE = {}


# -------------------------
# DNS PROBE
# -------------------------
def get_dns_info(ip):
    result = {
        "reverse_dns": None,
        "answers": [],
    }

    try:
        result["reverse_dns"] = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass

    hostname = result.get("reverse_dns")
    if hostname and dns is not None:
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            query = resolver.resolve(hostname, "A")
            for record in query:
                result["answers"].append(str(record))
        except Exception:
            pass

    return result


# -------------------------
# HTTP PROBE
# -------------------------
def get_http_info(ip, port):
    if requests is None:
        return {}

    scheme = HTTP_PORT_SCHEMES.get(port, "http")
    port_suffix = "" if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f":{port}"
    url = f"{scheme}://{ip}{port_suffix}"

    try:
        r = requests.get(url, timeout=(2, 4), allow_redirects=True, verify=False)
        body = r.text[:50000]

        return {
            "url": url,
            "status": r.status_code,
            "headers": dict(r.headers),
            "final_url": r.url,
            "title": extract_title(body),
            "body_hash": hashlib.sha256(body.encode(errors="ignore")).hexdigest(),
            "server": r.headers.get("Server"),
            "powered_by": r.headers.get("X-Powered-By"),
            "content_type": r.headers.get("Content-Type"),
            "file_types": guess_file_types(r.url, r.headers),
        }
    except Exception:
        return {}


def extract_title(html):
    try:
        match = re.search(r"<title>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
        return match.group(1).strip() if match else None
    except Exception:
        return None


def guess_file_types(url, headers):
    file_types = []
    content_type = (headers or {}).get("Content-Type", "")
    content_type_main = content_type.split(";")[0].strip().lower()
    if content_type_main in CONTENT_TYPE_HINTS:
        file_types.append(CONTENT_TYPE_HINTS[content_type_main])

    path = (urlparse(url or "").path or "").lower()
    ext_map = {
        ".html": "html",
        ".htm": "html",
        ".php": "php",
        ".asp": "asp",
        ".aspx": "aspx",
        ".jsp": "jsp",
        ".json": "json",
        ".xml": "xml",
        ".txt": "text",
        ".jpg": "jpeg",
        ".jpeg": "jpeg",
        ".png": "png",
        ".gif": "gif",
        ".pdf": "pdf",
        ".zip": "zip",
    }
    for ext, label in ext_map.items():
        if path.endswith(ext):
            file_types.append(label)
            break

    if not file_types and content_type_main:
        file_types.append(content_type_main)

    return sorted(set(file_types))


# -------------------------
# TLS PROBE
# -------------------------
def get_tls_info(ip, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()

                return {
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": cert.get("subjectAltName"),
                }
    except Exception:
        return {}


# -------------------------
# NMAP SCAN
# -------------------------
def scan_ports(ip, top_ports=200, include_scripts=False, include_os=False):
    scanner = nmap.PortScanner()

    args = [
        "-sT",
        "-sV",
        "--version-light",
        "-T4",
        "--max-retries", "1",
        "--host-timeout", "30s",
        "--top-ports", str(top_ports),
    ]
    if include_scripts:
        args.append("-sC")
    if include_os and hasattr(os, "geteuid") and os.geteuid() == 0:
        args.extend(["-O", "--osscan-guess"])

    data = scanner.scan(ip, arguments=" ".join(args))

    return {
        "host": data.get("scan", {}).get(ip, {}),
        "scaninfo": scanner.scaninfo(),
        "command_line": scanner.command_line(),
        "arguments": args,
    }


_CVE_CACHE = {}


def has_actual_cpe(cpe_value):
    """
    Check if a CPE was actually provided by nmap (not generated).
    
    Args:
        cpe_value: CPE string from nmap
    
    Returns:
        bool: True if valid CPE from nmap exists
    """
    if not cpe_value:
        return False
    
    cpe_str = str(cpe_value).strip()
    if not cpe_str or cpe_str in {'', 'n/a', 'unknown', 'none'}:
        return False
    
    # Valid CPE should start with cpe:/ or cpe:2.3:
    if cpe_str.startswith('cpe:/') or cpe_str.startswith('cpe:2.3:'):
        return True
    
    return False


# -------------------------
# CVE LOOKUP
# -------------------------
def get_cves(cpe_from_nmap):
    """
    Search for vulnerabilities using only a real CPE provided by nmap.
    Returns a list of CVEs for the supplied CPE, or an empty list when no valid CPE exists.
    """
    has_cpe = has_actual_cpe(cpe_from_nmap)
    if not has_cpe:
        return []
    
    key = str(cpe_from_nmap).strip().lower()
    if key in _CVE_CACHE:
        return _CVE_CACHE[key]

    try:
        search_kwargs = {
            'cpeName': cpe_from_nmap,
            'isVulnerable': True,
            'limit': 10,
        }
        if NVD_API_KEY:
            search_kwargs['key'] = NVD_API_KEY

        res = nvdlib.searchCVE(**search_kwargs)
        results = []
        for r in res:
            cve_entry = {
                "id": r.id,
                "description": r.descriptions[0].value if r.descriptions else None,
                "score": r.impact.baseMetricV3.cvssV3.baseScore if r.impact and r.impact.baseMetricV3 else None,
                "severity": r.impact.baseMetricV3.cvssV3.baseSeverity if r.impact and r.impact.baseMetricV3 else None,
                "cpe_match": cpe_from_nmap,
                "matched_cpes": [str(cpe) for cpe in (getattr(r, 'cpe', None) or [])],
                "cpe_source": "nmap",
            }
            results.append(cve_entry)
        
        _CVE_CACHE[key] = results
        return results
        
    except Exception:
        _CVE_CACHE[key] = []
        return []


# -------------------------
# WHOIS
# -------------------------
def get_whois(ip):
    try:
        data = IPWhois(ip).lookup_rdap()
        return {
            "asn": data.get("asn"),
            "org": data.get("asn_description"),
            "cidr": data.get("network", {}).get("cidr"),
        }
    except Exception:
        return {}


def get_os_details(scan_host):
    os_matches = scan_host.get("osmatch") or []
    os_classes = scan_host.get("osclass") or []
    if not os_matches and not os_classes:
        return {}

    best_match = os_matches[0] if os_matches else {}
    return {
        "best_match": best_match.get("name"),
        "accuracy": best_match.get("accuracy"),
        "line": best_match.get("line"),
        "osclasses": os_classes,
        "osmatches": os_matches[:3],
        "ports_used": scan_host.get("portsused", []),
    }


def get_protocols(service_refs):
    return sorted({svc.get("protocol") for svc in service_refs if svc.get("protocol")})


def get_metadata_summary(ip, geo, dns_info, whois, scan_host, service_refs, scan_result):
    return {
        "ip": ip,
        "hostnames": scan_host.get("hostnames", []),
        "protocols": get_protocols(service_refs),
        "geo_location": {
            "country": (geo or {}).get("country"),
            "city": (geo or {}).get("city"),
            "latitude": (geo or {}).get("latitude"),
            "longitude": (geo or {}).get("longitude"),
        },
        "service_provider": {
            "isp": (geo or {}).get("isp"),
            "org": (whois or {}).get("org"),
            "asn": (whois or {}).get("asn"),
            "cidr": (whois or {}).get("cidr"),
        },
        "network": {
            "reverse_dns": (dns_info or {}).get("reverse_dns"),
            "dns_answers": (dns_info or {}).get("answers", []),
        },
        "os_details": get_os_details(scan_host),
        "browser": None,
        "browser_note": "Browser details are not reliably derivable from an IP scan alone; they require captured HTTP traffic or user-agent logs.",
        "application_file_types": sorted({
            ft
            for svc in service_refs
            for ft in (svc.get("http") or {}).get("file_types", [])
        }),
        "other_metadata": {
            "scan_command": (scan_result or {}).get("command_line"),
            "status_reason": (scan_host.get("status") or {}).get("reason") if isinstance(scan_host.get("status"), dict) else None,
        },
    }


def _is_scanable_external_ipv4(ip):
    try:
        ip_obj = ipaddress.ip_address(str(ip))
        return (
            ip_obj.version == 4
            and not ip_obj.is_private
            and not ip_obj.is_loopback
            and not ip_obj.is_multicast
            and not ip_obj.is_link_local
            and not ip_obj.is_reserved
        )
    except Exception:
        return False


def _get_nmap_scanner():
    global _APP_NMAP_SCANNER
    if _APP_NMAP_SCANNER is not None:
        return _APP_NMAP_SCANNER

    if nmap is None:
        return None

    try:
        _APP_NMAP_SCANNER = nmap.PortScanner()
    except Exception:
        _APP_NMAP_SCANNER = None
    return _APP_NMAP_SCANNER


def scan_external_ip_with_nmap(ip):
    cached = _APP_NMAP_CACHE.get(ip)
    if cached and cached.get('status') not in {'no_port_data', 'error'}:
        return cached

    default_result = {
        'hostname': None,
        'hostnames': [],
        'os': None,
        'open_ports': [],
        'filtered_ports': [],
        'services': [],
        'status': 'not_scanned',
    }

    if not _is_scanable_external_ipv4(ip):
        result = {**default_result, 'status': 'skipped'}
        _APP_NMAP_CACHE[ip] = result
        return result

    scanner = _get_nmap_scanner()
    if scanner is None:
        result = {**default_result, 'status': 'nmap_unavailable'}
        _APP_NMAP_CACHE[ip] = result
        return result

    try:
        state_scan = scanner.scan(
            hosts=str(ip),
            arguments='-Pn -sT -T4 --max-retries 1 --host-timeout 20s -F',
        )
    except Exception as error:
        result = {**default_result, 'status': 'error', 'error': str(error)}
        _APP_NMAP_CACHE[ip] = result
        return result

    host = (((state_scan or {}).get('scan') or {}).get(str(ip)) or {})
    hostnames = host.get('hostnames') or []
    hostname = next((item.get('name') for item in hostnames if item.get('name')), None)

    os_match = None
    for match in (host.get('osmatch') or []):
        name = match.get('name')
        if name:
            accuracy = match.get('accuracy')
            os_match = f"{name} ({accuracy}%)" if accuracy else name
            break

    open_ports = []
    open_port_numbers = []
    filtered_ports = []
    services = []
    for proto in ('tcp', 'udp'):
        for port, details in (host.get(proto) or {}).items():
            state = str((details or {}).get('state', '')).lower()
            if state == 'filtered':
                filtered_ports.append(f'{port}/{proto}')
                continue

            if state != 'open':
                continue

            service = (details or {}).get('name') or ''
            product = (details or {}).get('product') or ''
            version = (details or {}).get('version') or ''
            cpe = (details or {}).get('cpe') or ''
            description = ' '.join(part for part in [service, product, version] if part).strip()
            if description:
                open_ports.append(f'{port}/{proto} ({description})')
            else:
                open_ports.append(f'{port}/{proto}')
            if proto == 'tcp':
                open_port_numbers.append(int(port))
            services.append({
                'port': int(port),
                'protocol': proto,
                'service': service or None,
                'product': product or None,
                'version': version or None,
                'cpe': cpe or None,
                'state': state,
            })

    if open_port_numbers:
        try:
            port_list = ','.join(str(port) for port in sorted(set(open_port_numbers)))
            detail_scan = scanner.scan(
                hosts=str(ip),
                arguments=f'-Pn -sT -sV --version-light -T4 --max-retries 1 --host-timeout 25s -p {port_list}',
            )
            detail_host = (((detail_scan or {}).get('scan') or {}).get(str(ip)) or {})

            detailed_services = []
            detailed_open_ports = []
            for proto in ('tcp', 'udp'):
                for port, details in (detail_host.get(proto) or {}).items():
                    state = str((details or {}).get('state', '')).lower()
                    if state != 'open':
                        continue
                    service = (details or {}).get('name') or ''
                    product = (details or {}).get('product') or ''
                    version = (details or {}).get('version') or ''
                    cpe = (details or {}).get('cpe') or ''
                    description = ' '.join(part for part in [service, product, version] if part).strip()
                    if description:
                        detailed_open_ports.append(f'{port}/{proto} ({description})')
                    else:
                        detailed_open_ports.append(f'{port}/{proto}')
                    detailed_services.append({
                        'port': int(port),
                        'protocol': proto,
                        'service': service or None,
                        'product': product or None,
                        'version': version or None,
                        'cpe': cpe or None,
                        'state': state,
                    })

            if detailed_services:
                services = detailed_services
                open_ports = detailed_open_ports
        except Exception:
            pass

    result = {
        'hostname': hostname,
        'hostnames': sorted({item.get('name') for item in hostnames if item.get('name')}),
        'os': os_match,
        'open_ports': sorted(open_ports),
        'filtered_ports': sorted(filtered_ports),
        'services': sorted(services, key=lambda item: (item.get('protocol') or '', item.get('port') or 0)),
        'status': 'ok' if (host.get('tcp') or host.get('udp')) else 'no_port_data',
    }
    _APP_NMAP_CACHE[ip] = result
    return result


def lookup_ip_whois(ip):
    if ip in _APP_WHOIS_CACHE:
        return _APP_WHOIS_CACHE[ip]

    fallback = {
        'status': 'unavailable',
        'asn': None,
        'asn_description': None,
        'asn_registry': None,
        'network_name': None,
        'cidr': None,
        'country': None,
        'city': None,
        'assigned': None,
        'network_owner': None,
        'owner_info': {},
    }

    if IPWhois is None:
        result = {**fallback, 'status': 'ipwhois_unavailable'}
        _APP_WHOIS_CACHE[ip] = result
        return result

    try:
        data = IPWhois(ip).lookup_rdap(depth=1)
    except Exception as error:
        result = {**fallback, 'status': 'error', 'error': str(error)}
        _APP_WHOIS_CACHE[ip] = result
        return result

    network = data.get('network') or {}
    country = network.get('country')
    city = None
    owner_info = {
        'IP-Address': ip,
        'abuse-mailbox': None,
        'address': [],
        'country': country,
        'created': [],
        'e-mail': None,
        'org-name': None,
        'origin': f"AS{data.get('asn')}" if data.get('asn') else None,
        'phone': None,
        'role': None,
        'roles': [],
        'role_contacts': {},
        'status': ', '.join(network.get('status') or []) if isinstance(network.get('status'), list) else network.get('status'),
    }

    assigned = None
    for event in (network.get('events') or []):
        if not isinstance(event, dict):
            continue
        ts = event.get('timestamp')
        if ts:
            owner_info['created'].append(ts)
        if str(event.get('action') or '').lower() in {'registration', 'assigned', 'allocation'}:
            assigned = event.get('timestamp')
            if assigned:
                break

    if not assigned and (network.get('events') or []):
        first_event = (network.get('events') or [])[0]
        if isinstance(first_event, dict):
            assigned = first_event.get('timestamp')

    for handle, obj in (data.get('objects') or {}).items():
        if not isinstance(obj, dict):
            continue

        roles = {str(role or '').lower() for role in (obj.get('roles') or [])}
        if roles:
            owner_info['roles'].extend(sorted(roles))
        else:
            roles = {'other'}
            owner_info['roles'].append('other')

        contact = obj.get('contact') or {}
        candidate_city = contact.get('city')
        if not city and isinstance(candidate_city, str) and candidate_city.strip():
            city = candidate_city.strip()

        addresses = contact.get('address') or []
        for addr in addresses:
            if not isinstance(addr, dict):
                continue
            value = str(addr.get('value') or '').strip()
            if not value:
                continue
            parts = [part.strip() for part in value.replace('\r', '\n').split('\n') if part.strip()]
            if parts:
                if not city:
                    city = parts[-1]
                owner_info['address'].extend(parts)
                break

        emails = contact.get('email') or []
        phones = contact.get('phone') or []
        role_name = contact.get('name')

        all_emails = []
        for email in emails:
            value = email.get('value') if isinstance(email, dict) else str(email)
            value = str(value or '').strip()
            if value:
                all_emails.append(value)

        all_phones = []
        for phone in phones:
            value = phone.get('value') if isinstance(phone, dict) else str(phone)
            value = str(value or '').strip()
            if value:
                all_phones.append(value)

        address_lines = []
        for addr in addresses:
            if not isinstance(addr, dict):
                continue
            value = str(addr.get('value') or '').strip()
            if not value:
                continue
            address_lines.extend([line.strip() for line in value.replace('\r', '\n').split('\n') if line.strip()])

        for role in roles:
            entry = owner_info['role_contacts'].setdefault(role, {
                'object_handles': [],
                'names': [],
                'emails': [],
                'phones': [],
                'addresses': [],
            })

            if handle and handle not in entry['object_handles']:
                entry['object_handles'].append(handle)
            if role_name and role_name not in entry['names']:
                entry['names'].append(role_name)
            for value in all_emails:
                if value not in entry['emails']:
                    entry['emails'].append(value)
            for value in all_phones:
                if value not in entry['phones']:
                    entry['phones'].append(value)
            for value in address_lines:
                if value not in entry['addresses']:
                    entry['addresses'].append(value)

        first_email = None
        for value in all_emails:
            if value:
                first_email = str(value)
                break

        first_phone = None
        for value in all_phones:
            if value:
                first_phone = str(value)
                break

        if 'abuse' in roles:
            if first_email and not owner_info.get('abuse-mailbox'):
                owner_info['abuse-mailbox'] = first_email
            if role_name and not owner_info.get('role'):
                owner_info['role'] = role_name
            if first_phone and not owner_info.get('phone'):
                owner_info['phone'] = first_phone

        if 'administrative' in roles:
            if first_email and not owner_info.get('e-mail'):
                owner_info['e-mail'] = first_email
            if role_name and not owner_info.get('org-name'):
                owner_info['org-name'] = role_name
            if first_phone and not owner_info.get('phone'):
                owner_info['phone'] = first_phone

        if 'registrant' in roles:
            role_name_normalized = str(role_name or '').strip()
            if role_name_normalized and '-mnt' not in role_name_normalized.lower() and not owner_info.get('org-name'):
                owner_info['org-name'] = role_name_normalized
            if first_email and not owner_info.get('e-mail'):
                owner_info['e-mail'] = first_email
            if first_phone and not owner_info.get('phone'):
                owner_info['phone'] = first_phone

        if 'technical' in roles:
            if first_email and not owner_info.get('e-mail'):
                owner_info['e-mail'] = first_email
            if first_phone and not owner_info.get('phone'):
                owner_info['phone'] = first_phone

        owner_info['address'].extend(address_lines)

        events = obj.get('events') or []
        for event in events:
            if not isinstance(event, dict):
                continue
            ts = event.get('timestamp')
            if ts:
                owner_info['created'].append(ts)

    owner_info['address'] = sorted({line for line in owner_info.get('address') or [] if line})
    owner_info['roles'] = sorted({role for role in owner_info.get('roles') or [] if role})
    owner_info['created'] = sorted({value for value in owner_info.get('created') or [] if value})

    result = {
        'status': 'ok',
        'asn': data.get('asn'),
        'asn_description': data.get('asn_description'),
        'asn_registry': data.get('asn_registry') or network.get('rir'),
        'network_name': network.get('name'),
        'cidr': network.get('cidr'),
        'network_owner': data.get('asn_description'),
        'assigned': assigned,
        'country': country,
        'city': city,
        'owner_info': owner_info,
    }
    _APP_WHOIS_CACHE[ip] = result
    return result


def _extract_base_domain(value):
    text = str(value or '').strip().strip('.')
    if not text:
        return None

    text = text.lower()
    if re.match(r'^\d+\.\d+\.\d+\.\d+$', text):
        return None

    parts = [part for part in text.split('.') if part]
    if len(parts) < 2:
        return None
    return '.'.join(parts[-2:])


def guess_company_domain(reverse_dns, whois):
    candidates = []

    rdns_domain = _extract_base_domain(reverse_dns)
    if rdns_domain:
        candidates.append(rdns_domain)

    asn_description = str((whois or {}).get('asn_description') or '')
    candidates.extend(re.findall(r'\b([a-z0-9][a-z0-9-]*\.[a-z]{2,})\b', asn_description.lower()))

    owner_info = (whois or {}).get('owner_info') or {}
    for key in ('abuse-mailbox', 'e-mail'):
        email = str(owner_info.get(key) or '').strip()
        if '@' in email:
            candidates.append(email.split('@', 1)[1].lower())

    for item in candidates:
        base = _extract_base_domain(item)
        if base:
            return base
    return None


def lookup_domain_whois(domain):
    domain = _extract_base_domain(domain)
    if not domain:
        return {'status': 'no_domain', 'domain': None, 'registrar': None}

    if domain in _APP_DOMAIN_WHOIS_CACHE:
        return _APP_DOMAIN_WHOIS_CACHE[domain]

    if domain_whois is None:
        result = {
            'status': 'whois_library_unavailable',
            'domain': domain,
            'registrar': None,
        }
        _APP_DOMAIN_WHOIS_CACHE[domain] = result
        return result

    try:
        data = domain_whois.whois(domain)
        registrar = data.registrar if hasattr(data, 'registrar') else None
        if isinstance(registrar, list):
            registrar = next((item for item in registrar if item), None)

        result = {
            'status': 'ok',
            'domain': domain,
            'registrar': registrar,
        }
    except Exception as error:
        result = {
            'status': 'lookup_failed',
            'domain': domain,
            'registrar': None,
            'error': str(error),
        }

    _APP_DOMAIN_WHOIS_CACHE[domain] = result
    return result


def reverse_dns_lookup(ip):
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return {'status': 'ok', 'name': host}
    except Exception as error:
        return {'status': 'lookup_failed', 'name': None, 'error': str(error)}


def dnsbl_check(ip):
    if ip in _APP_DNSBL_CACHE:
        return _APP_DNSBL_CACHE[ip]

    if DNSBLIpChecker is None:
        result = {
            'status': 'pydnsbl_unavailable',
            'listed': None,
            'total_listings': 0,
            'providers': [],
        }
        _APP_DNSBL_CACHE[ip] = result
        return result

    loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        checker = DNSBLIpChecker(loop=loop, timeout=4, tries=1, concurrency=100)
        check_result = checker.check(ip)
        detected_by = check_result.detected_by or {}
        providers = [
            {'provider': str(name), 'response': str(code)}
            for name, code in detected_by.items()
        ]
        result = {
            'status': 'ok',
            'listed': bool(check_result.blacklisted),
            'total_listings': len(providers),
            'providers': providers,
        }
    except Exception as error:
        result = {
            'status': 'error',
            'listed': None,
            'total_listings': 0,
            'providers': [],
            'error': str(error),
        }
    finally:
        asyncio.set_event_loop(None)
        loop.close()

    _APP_DNSBL_CACHE[ip] = result
    return result


def _get_cve_description(cve):
    try:
        descriptions = getattr(cve, 'descriptions', None) or []
        if descriptions:
            first = descriptions[0]
            return getattr(first, 'value', None) or str(first)
    except Exception:
        pass
    return ''


def _get_cve_severity(cve):
    try:
        score = getattr(cve, 'score', None)
        if isinstance(score, (list, tuple)) and len(score) >= 2:
            return score[1]
    except Exception:
        pass

    for attr in ('v31severity', 'v30severity', 'v2severity', 'severity'):
        try:
            value = getattr(cve, attr, None)
            if value:
                return value
        except Exception:
            continue
    return 'N/A'


def _normalize_query(value):
    return ' '.join(str(value or '').strip().split())


def _has_actual_cpe(cpe_value):
    if not cpe_value:
        return False

    cpe_str = str(cpe_value).strip()
    if not cpe_str or cpe_str in {'', 'n/a', 'unknown', 'none'}:
        return False

    if cpe_str.startswith('cpe:/') or cpe_str.startswith('cpe:2.3:'):
        return True

    return False


def get_vulnerabilities(service, limit=5):
    if nvdlib is None:
        return {
            'status': 'nvdlib_unavailable',
            'query': None,
            'vulnerabilities': [],
        }

    svc = service if isinstance(service, dict) else {}
    cpe = _normalize_query(svc.get('cpe'))
    has_actual_cpe = _has_actual_cpe(cpe)
    if not has_actual_cpe:
        return {
            'status': 'no_cpe',
            'query': None,
            'search_type': 'none',
            'reason': 'No real CPE was provided by nmap',
            'vulnerabilities': [],
        }

    cache_key = cpe.lower()
    cached = _APP_VULN_CACHE.get(cache_key)
    if cached:
        return {
            'status': 'ok_cached',
            'query': cpe,
            'search_type': 'cpe',
            'cpe_source': 'nmap',
            'vulnerabilities': list(cached),
        }

    max_items = max(1, int(limit))
    vulns = []
    try:
        search_kwargs = {
            'cpeName': cpe,
            'isVulnerable': True,
            'limit': max_items,
        }
        if NVD_API_KEY:
            search_kwargs['key'] = NVD_API_KEY

        results = nvdlib.searchCVE(**search_kwargs)
        for cve in results or []:
            cve_id = getattr(cve, 'id', None)
            if not cve_id:
                continue
            matched_cpes = [str(item) for item in (getattr(cve, 'cpe', None) or [])]
            vulns.append({
                'cve_id': cve_id,
                'description': _get_cve_description(cve),
                'severity': _get_cve_severity(cve),
                'url': f'https://nvd.nist.gov/vuln/detail/{cve_id}',
                'cpe_matches': matched_cpes,
            })
    except Exception as error:
        return {
            'status': 'lookup_failed',
            'query': cpe,
            'search_type': 'cpe',
            'cpe_source': 'nmap',
            'error': str(error),
            'vulnerabilities': [],
        }

    if vulns:
        _APP_VULN_CACHE[cache_key] = vulns
        return {
            'status': 'ok',
            'query': cpe,
            'search_type': 'cpe',
            'cpe_source': 'nmap',
            'vulnerabilities': vulns,
        }

    return {
        'status': 'no_matches',
        'query': cpe,
        'search_type': 'cpe',
        'cpe_source': 'nmap',
        'vulnerabilities': [],
    }


# -------------------------
# MAIN PROFILE BUILDER
# -------------------------
def build_profile(ip, top_ports=200, include_scripts=False, include_cves=True, max_cve_lookups=5, include_os=False):
    t0 = time.perf_counter()

    with ThreadPoolExecutor(max_workers=4) as pool:
        future_geo = pool.submit(lookup_ip_geolocation, ip)
        future_dns = pool.submit(get_dns_info, ip)
        future_whois = pool.submit(get_whois, ip)
        future_scan = pool.submit(scan_ports, ip, top_ports, include_scripts, include_os)

        geo = future_geo.result()
        dns_info = future_dns.result()
        whois = future_whois.result()
        scan_result = future_scan.result()

    profile = {
        "ip": ip,
        "geo": geo,
        "dns": dns_info,
        "whois": whois,
        "scan": {
            "command_line": scan_result.get("command_line"),
            "scaninfo": scan_result.get("scaninfo"),
            "arguments": scan_result.get("arguments"),
        },
        "services": [],
    }

    scan = scan_result.get("host") or {}
    service_refs = []

    for proto in ("tcp", "udp"):
        for port, d in (scan.get(proto) or {}).items():
            service = {
                "port": port,
                "protocol": proto,
                "service": d.get("name"),
                "product": d.get("product"),
                "version": d.get("version"),
                "state": d.get("state"),
                "reason": d.get("reason"),
                "cves": [],
                "scripts": d.get("script", {}),
            }
            if d.get("name"):
                service["application"] = d.get("name")
            profile["services"].append(service)
            service_refs.append(service)

    with ThreadPoolExecutor(max_workers=6) as pool:
        http_jobs = {}
        tls_jobs = {}

        for svc in service_refs:
            port = int(svc.get("port"))
            if port in HTTP_PORT_SCHEMES:
                http_jobs[pool.submit(get_http_info, ip, port)] = svc
            if port in (443, 8443):
                tls_jobs[pool.submit(get_tls_info, ip, port)] = svc

        for future in as_completed(http_jobs):
            svc = http_jobs[future]
            try:
                svc["http"] = future.result() or {}
            except Exception:
                svc["http"] = {}

        for future in as_completed(tls_jobs):
            svc = tls_jobs[future]
            try:
                svc["tls"] = future.result() or {}
            except Exception:
                svc["tls"] = {}

    if include_cves:
        looked_up = 0
        seen_queries = set()
        for svc in service_refs:
            if looked_up >= max_cve_lookups:
                break
            cpe_from_nmap = svc.get("cpe")  # Get CPE provided by nmap
            # Create unique query key with all fields
            query_key = str(cpe_from_nmap or '').strip().lower()
            if query_key in seen_queries:
                continue
            seen_queries.add(query_key)
            # Pass all fields including CPE from nmap for proper validation
            svc["cves"] = get_cves(cpe_from_nmap)
            looked_up += 1

    profile["details"] = get_metadata_summary(ip, geo, dns_info, whois, scan, service_refs, scan_result)

    profile["timing_seconds"] = round(time.perf_counter() - t0, 3)
    profile["service_count"] = len(service_refs)

    return profile


# -------------------------
# RUN
# -------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ip")
    parser.add_argument("--top-ports", type=int, default=200)
    parser.add_argument("--scripts", action="store_true", help="Enable nmap -sC scripts (slower)")
    parser.add_argument("--os", action="store_true", help="Try OS fingerprinting if running as root")
    parser.add_argument("--no-cves", action="store_true", help="Skip NVD CVE lookups for faster output")
    parser.add_argument("--max-cve-lookups", type=int, default=5, help="Limit number of CVE queries")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    result = build_profile(
        args.ip,
        top_ports=max(1, args.top_ports),
        include_scripts=args.scripts,
        include_cves=not args.no_cves,
        max_cve_lookups=max(0, args.max_cve_lookups),
        include_os=args.os,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        from pprint import pprint
        pprint(result)