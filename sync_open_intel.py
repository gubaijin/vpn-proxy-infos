#!/usr/bin/env python3
"""Sync open-source VPN / Tor intelligence feeds into normalized mirror files.

Zero third-party dependencies (Python 3.11+ stdlib only). Designed to run inside
GitHub Actions (or any outbound-capable host) and publish clean snapshots to a
domestic CDN / OSS / COS / GitCode origin for Watchtower Cloud to pull.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import socket
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

USER_AGENT = "Watchtower-OpenIntelMirror/1.0"
MAX_FETCH_BYTES = 10 * 1024 * 1024
WEB_PORTS = {80, 443, 8080, 8081, 8443}
_GLOBAL_IPV6_NET = ipaddress.ip_network("2000::/3")
_DOMAIN_RE = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z"
)
_DISALLOWED_TLDS = frozenset({"local", "localhost", "internal", "onion", "test", "example", "invalid", "arpa"})
_PLACEHOLDER_SERVERS = frozenset({
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
    "114.114.114.114", "223.5.5.5", "223.6.6.6", "119.29.29.29",
    "180.76.76.76", "208.67.222.222", "208.67.220.220",
    "127.0.0.1", "0.0.0.0", "localhost",
    "baidu.com", "www.baidu.com", "google.com", "www.google.com",
    "cloudflare.com", "www.cloudflare.com", "qq.com", "www.qq.com",
})
_SHARED_CDN_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # Cloudflare IPv4 & IPv6 ranges (https://www.cloudflare.com/ips/)
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)
_SCHEME_ALIASES = {"hy2": "hysteria2", "socks": "socks5", "wg": "wireguard"}
_TCP_PROTOCOLS = frozenset({"vless", "vmess", "trojan", "ss", "ssr", "socks5", "anytls"})
_UDP_PROTOCOLS = frozenset({"hysteria", "hysteria2", "tuic", "wireguard"})


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _public_ip(raw: str) -> str | None:
    text = (raw or "").strip()
    if not text:
        return None
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return None
        if net.prefixlen != net.max_prefixlen:
            return None
        text = str(net.network_address)
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if (
        not addr.is_global
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_loopback
        or addr.is_link_local
        or getattr(addr, "scope_id", None)
        or getattr(addr, "sixtofour", None)
        or getattr(addr, "teredo", None)
        or (addr.version == 6 and addr not in _GLOBAL_IPV6_NET)
    ):
        return None
    return str(addr)


def _country(code: object) -> str | None:
    if isinstance(code, str) and re.fullmatch(r"[A-Za-z]{2}", code.strip()):
        return code.strip().upper()
    return None


def _http_get(url: str, timeout: int = 25) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, text/csv, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_FETCH_BYTES + 1)
    if len(data) > MAX_FETCH_BYTES:
        raise ValueError(f"response exceeds {MAX_FETCH_BYTES} bytes")
    return data


def _extract_plain_ips(body: bytes) -> list[str]:
    seen: set[str] = set()
    items: list[str] = []
    for raw_line in body.decode("utf-8-sig", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        for marker in ("#", ";"):
            if marker in line:
                line = line.split(marker, 1)[0].strip()
        if not line:
            continue
        port_suffix = ""
        if ":" in line and line.count(":") == 1:
            host_part, port_part = line.split(":", 1)
            if port_part.isdigit() and 1 <= int(port_part) <= 65535:
                line = host_part
                port_suffix = f":{int(port_part)}"
        ip = _public_ip(line)
        if ip:
            entry = f"{ip}{port_suffix}"
            if entry not in seen:
                seen.add(entry)
                items.append(entry)
    return items


def _openvpn_endpoint(encoded: str, csv_ip: str) -> tuple[int, str] | None:
    if not encoded or len(encoded) > 65536:
        return None
    try:
        text = base64.b64decode(encoded, validate=True).decode("utf-8-sig")
    except (ValueError, UnicodeError, binascii.Error):
        return None
    protocol = ""
    remotes: list[list[str]] = []
    inline = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if inline:
            if line == f"</{inline}>":
                inline = ""
            continue
        tag = re.fullmatch(r"<([A-Za-z0-9_-]+)>", line)
        if tag:
            if tag[1] == "connection":
                return None
            inline = tag[1]
            continue
        directive = line.split(maxsplit=1)
        if not directive or directive[0] not in ("remote", "proto"):
            continue
        try:
            parts = shlex.split(line, comments=True)
        except ValueError:
            return None
        if parts[0] == "proto" and len(parts) == 2 and not protocol:
            protocol = parts[1].lower()
        elif parts[0] == "remote" and len(parts) in (3, 4):
            remotes.append(parts[1:])
        else:
            return None
    if inline or len(remotes) != 1:
        return None
    remote = remotes[0]
    ip = _public_ip(remote[0])
    if ip != csv_ip:
        return None
    try:
        port = int(remote[1])
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    proto = remote[2].lower() if len(remote) == 3 else protocol
    if proto in ("udp", "udp4", "udp6"):
        return port, "udp"
    if proto in ("tcp", "tcp-client", "tcp4", "tcp4-client", "tcp6", "tcp6-client"):
        return port, "tcp"
    return None


def sync_vpngate(body: bytes) -> dict[str, tuple[bytes, int]]:
    lines = body.decode("utf-8-sig").strip().splitlines(keepends=True)
    if len(lines) < 4 or lines[0].strip() != "*vpn_servers" or lines[-1].strip() != "*":
        raise ValueError("invalid vpngate csv")
    header = lines[1].lstrip("#")
    rows = csv.DictReader(io.StringIO(header + "".join(lines[2:-1])), strict=True)
    if not {"IP", "CountryShort", "OpenVPN_ConfigData_Base64"}.issubset(rows.fieldnames or ()):
        raise ValueError("invalid vpngate header")
    nodes = []
    for rec in rows:
        ip = _public_ip(rec.get("IP", ""))
        if not ip:
            continue
        ep = _openvpn_endpoint(rec.get("OpenVPN_ConfigData_Base64", ""), ip)
        if not ep:
            continue
        port, transport = ep
        nodes.append(
            {
                "server": ip,
                "ip": ip,
                "port": port,
                "protocol": "openvpn",
                "transport": transport,
                "country": _country(rec.get("CountryShort")),
            }
        )
    if not nodes:
        raise ValueError("empty vpngate nodes")
    json_bytes = (
        json.dumps({"source": "vpn_gate", "updated_at": _utcnow_iso(), "nodes": nodes}, ensure_ascii=False, indent=2)
        + "\n"
    ).encode("utf-8")
    return {
        "vpngate.csv": (body, len(nodes)),
        "vpngate.json": (json_bytes, len(nodes)),
    }


def sync_mullvad(body: bytes) -> dict[str, tuple[bytes, int]]:
    data = json.loads(body.decode("utf-8-sig"))
    relays = (data.get("wireguard") or {}).get("relays")
    if not isinstance(relays, list):
        raise ValueError("invalid mullvad json")
    sanitized = []
    ip_count = 0
    for relay in relays:
        if not isinstance(relay, dict) or not isinstance(relay.get("active"), bool):
            continue
        clean = {
            k: relay[k]
            for k in ("active", "hostname", "location", "ipv4_addr_in", "ipv6_addr_in", "owned", "provider")
            if k in relay
        }
        sanitized.append(clean)
        if relay["active"]:
            for field in ("ipv4_addr_in", "ipv6_addr_in"):
                if _public_ip(str(relay.get(field) or "")):
                    ip_count += 1
    if not ip_count:
        raise ValueError("empty mullvad relays")
    out = {
        "wireguard": {
            "port_ranges": (data.get("wireguard") or {}).get("port_ranges") or [],
            "relays": sanitized,
        }
    }
    return {"mullvad.json": ((json.dumps(out, ensure_ascii=False) + "\n").encode("utf-8"), ip_count)}


def sync_protonvpn(body: bytes) -> dict[str, tuple[bytes, int]]:
    data = json.loads(body.decode("utf-8-sig"))
    logicals = data.get("LogicalServers")
    if not isinstance(logicals, list):
        raise ValueError("invalid protonvpn json")
    seen: set[str] = set()
    nodes = []
    for srv in logicals:
        if not isinstance(srv, dict) or int(srv.get("Status") or 0) == 0:
            continue
        country = _country(srv.get("ExitCountry") or srv.get("EntryCountry"))
        name = srv.get("Name") if isinstance(srv.get("Name"), str) else ""
        candidates = []
        for sub in srv.get("Servers") or ():
            if isinstance(sub, dict) and int(sub.get("Status", 1) or 0) != 0:
                candidates.extend(sub.get(k) for k in ("ExitIP", "EntryIP"))
        if not candidates:
            candidates.extend(srv.get(k) for k in ("ExitIP", "EntryIP"))
        for raw_ip in candidates:
            ip = _public_ip(str(raw_ip or ""))
            if not ip or ip in seen:
                continue
            seen.add(ip)
            nodes.append({"ip": ip, "country": country, "name": name[:80]})
    if not nodes:
        raise ValueError("empty protonvpn nodes")
    payload = json.dumps({"source": "protonvpn", "updated_at": _utcnow_iso(), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n"
    return {"protonvpn.json": (payload.encode("utf-8"), len(nodes))}


def _is_shared_cdn_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _SHARED_CDN_NETWORKS)


def _is_valid_domain(host: str) -> str | None:
    try:
        name = (host or "").strip().rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if not _DOMAIN_RE.fullmatch(name):
        return None
    if name in _PLACEHOLDER_SERVERS or name.split(".")[-1] in _DISALLOWED_TLDS:
        return None
    return name


def _decode_base64_flex(raw: bytes) -> bytes:
    cleaned = re.sub(rb"\s+", b"", raw)
    if not cleaned:
        raise ValueError("empty base64")
    padded = cleaned + b"=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except binascii.Error:
        return base64.b64decode(padded, altchars=b"-_", validate=True)


def _resolve_domain_ips(host: str) -> list[str]:
    ips: set[str] = set()
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip = _public_ip(str(sockaddr[0]))
        if ip:
            ips.add(ip)
    return sorted(ips)


def _resolve_domains_batch(
    domains: list[str], *, max_workers: int = 32, max_seconds: float = 45.0
) -> dict[str, list[str]]:
    if not domains:
        return {}
    results: dict[str, list[str]] = {}
    deadline = time.monotonic() + max_seconds
    executor = ThreadPoolExecutor(max_workers=min(max_workers, len(domains)))
    try:
        future_map = {executor.submit(_resolve_domain_ips, dom): dom for dom in domains}
        pending = set(future_map.keys())
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            done, pending = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
            if not done:
                break
            for fut in done:
                dom = future_map[fut]
                try:
                    results[dom] = fut.result()
                except Exception:
                    results[dom] = []
        for fut in pending:
            fut.cancel()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return results


def _parse_port(raw_port: object) -> int | None:
    if isinstance(raw_port, bool) or raw_port is None:
        return None
    text = str(raw_port).strip()
    if not re.fullmatch(r"[0-9]{1,5}", text):
        return None
    port = int(text)
    return port if 1 <= port <= 65535 else None


def _parse_proxy_uri(line: str) -> tuple[str, bool, int, str, str] | None:
    """Parse one proxy share URI into (server, is_literal_ip, port, protocol, transport) without credentials."""
    if not line or len(line) > 16384 or "://" not in line:
        return None
    scheme, _, body = line.partition("://")
    protocol = _SCHEME_ALIASES.get(scheme.lower(), scheme.lower())
    if protocol not in _TCP_PROTOCOLS and protocol not in _UDP_PROTOCOLS:
        return None

    host_raw: object = None
    port_raw: object = None
    transport = "udp" if protocol in _UDP_PROTOCOLS else "tcp"

    try:
        if protocol == "vmess":
            head = body.partition("#")[0].partition("?")[0]
            if "@" not in head:
                data = json.loads(_decode_base64_flex(head.encode("ascii")))
                if not isinstance(data, dict):
                    return None
                host_raw = data.get("add")
                port_raw = data.get("port")
                net = str(data.get("net") or "").strip().lower()
                if net in ("quic", "kcp"):
                    transport = "udp"
            else:
                parsed = urlsplit(f"vmess://{body}")
                host_raw = parsed.hostname
                port_raw = parsed.port
                args = parse_qs(parsed.query, max_num_fields=80)
                net = str((args.get("type") or args.get("net") or [""])[0]).strip().lower()
                if net in ("quic", "kcp"):
                    transport = "udp"
        elif protocol == "ssr":
            decoded = _decode_base64_flex(body.partition("#")[0].encode("ascii")).decode("utf-8")
            address, _, _ = decoded.partition("/?")
            fields = address.rsplit(":", 5)
            if len(fields) != 6:
                return None
            host_raw = fields[0].strip("[]")
            port_raw = fields[1]
        else:
            if protocol == "ss":
                before_hash = body.partition("#")[0]
                head, has_q, query_part = before_hash.partition("?")
                if "@" not in head:
                    decoded = _decode_base64_flex(head.encode("ascii")).decode("utf-8")
                    body = decoded + (("?" + query_part) if has_q else "")
            elif protocol == "wireguard" and "@" not in body.partition("#")[0]:
                return None
            parsed = urlsplit(f"{protocol}://{body}")
            host_raw = parsed.hostname
            port_raw = parsed.port
            if protocol == "vless":
                args = parse_qs(parsed.query, max_num_fields=80)
                net = str((args.get("type") or args.get("net") or [""])[0]).strip().lower()
                if net in ("quic", "kcp"):
                    transport = "udp"
    except (ValueError, UnicodeError, binascii.Error, json.JSONDecodeError):
        return None

    port = _parse_port(port_raw)
    if port is None or not isinstance(host_raw, str):
        return None
    host_clean = host_raw.strip().strip("[]")
    if not host_clean or host_clean.lower() in _PLACEHOLDER_SERVERS:
        return None

    try:
        ipaddress.ip_address(host_clean)
    except ValueError:
        domain = _is_valid_domain(host_clean)
        if not domain:
            return None
        return domain, False, port, protocol, transport

    ip_str = _public_ip(host_clean)
    if not ip_str or ip_str in _PLACEHOLDER_SERVERS:
        return None
    return ip_str, True, port, protocol, transport


def sync_tgparse(body: bytes) -> dict[str, tuple[bytes, int]]:
    """Decode and normalize Surfboardv2ray/TGParse subscription lines into credential-free JSON."""
    text = body.decode("utf-8-sig", errors="replace").strip()
    if not text:
        raise ValueError("empty tgparse payload")
    if "://" not in text:
        try:
            text = _decode_base64_flex(text.encode("ascii", errors="strict")).decode("utf-8-sig", errors="replace")
        except (ValueError, UnicodeError, binascii.Error) as exc:
            raise ValueError("invalid tgparse base64") from exc

    raw_lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    parsed_entries: list[tuple[str, bool, int, str, str]] = []
    rejected = 0
    for line in raw_lines:
        parsed = _parse_proxy_uri(line)
        if parsed is None:
            rejected += 1
            continue
        parsed_entries.append(parsed)

    domains = sorted({server for server, is_literal, _, _, _ in parsed_entries if not is_literal})
    resolved_map = _resolve_domains_batch(domains)
    resolved_domains = sum(1 for dom in domains if resolved_map.get(dom))
    unresolved_domains = len(domains) - resolved_domains

    dedup: dict[tuple[str, int, str, str], str] = {}
    filtered_cdn = 0
    for server, is_literal, port, protocol, transport in parsed_entries:
        ips = [server] if is_literal else resolved_map.get(server, [])
        for ip_str in ips:
            if ip_str in _PLACEHOLDER_SERVERS:
                rejected += 1
                continue
            if _is_shared_cdn_ip(ip_str):
                filtered_cdn += 1
                continue
            key = (ip_str, port, protocol, transport)
            prev = dedup.get(key)
            if prev is None or (not is_literal and (prev == ip_str or server < prev)):
                dedup[key] = server

    nodes = [
        {
            "ip": ip_str,
            "port": port,
            "protocol": protocol,
            "transport": transport,
            "server": server,
        }
        for (ip_str, port, protocol, transport), server in sorted(dedup.items())
    ]
    if not nodes:
        raise ValueError("empty tgparse nodes")

    payload = (
        json.dumps(
            {
                "source": "tgparse",
                "updated_at": _utcnow_iso(),
                "stats": {
                    "raw_lines": len(raw_lines),
                    "parsed_uris": len(parsed_entries),
                    "unique_domains": len(domains),
                    "resolved_domains": resolved_domains,
                    "unresolved_domains": unresolved_domains,
                    "filtered_cdn": filtered_cdn,
                    "rejected": rejected,
                },
                "nodes": nodes,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    ).encode("utf-8")
    return {"tgparse.json": (payload, len(nodes))}


def _sync_plain_source(filename: str):
    def _runner(body: bytes) -> dict[str, tuple[bytes, int]]:
        ips = _extract_plain_ips(body)
        if not ips:
            raise ValueError(f"empty {filename}")
        out = ("\n".join(ips) + "\n").encode("utf-8")
        return {filename: (out, len(ips))}

    return _runner


SOURCES = {
    "vpngate": ("https://www.vpngate.net/api/iphone/", sync_vpngate),
    "mullvad": ("https://api.mullvad.net/app/v1/relays", sync_mullvad),
    "protonvpn": ("https://raw.githubusercontent.com/tn3w/ProtonVPN-IPs/master/protonvpn_logicals.json", sync_protonvpn),
    "nordvpn": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/nordvpn.txt", _sync_plain_source("nordvpn.txt")),
    "ivpn": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/ivpn.txt", _sync_plain_source("ivpn.txt")),
    "windscribe": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/windscribe.txt", _sync_plain_source("windscribe.txt")),
    "surfshark": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/surfshark.txt", _sync_plain_source("surfshark.txt")),
    "pia": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/pia.txt", _sync_plain_source("pia.txt")),
    "airvpn": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/airvpn.txt", _sync_plain_source("airvpn.txt")),
    "ovpn": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/ovpn.txt", _sync_plain_source("ovpn.txt")),
    "riseupvpn": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/riseupvpn.txt", _sync_plain_source("riseupvpn.txt")),
    "tor_exit": ("https://check.torproject.org/torbulkexitlist", _sync_plain_source("tor_exit.txt")),
    "tor_nodes": ("https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-nodes.lst", _sync_plain_source("tor_nodes.txt")),
    "x4bnet_vpn_ipv4": ("https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt", _sync_plain_source("x4bnet_vpn_ipv4.txt")),
    "firehol_socks": ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/socks_proxy.ipset", _sync_plain_source("firehol_socks.txt")),
    "firehol_sslproxies": ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/sslproxies.ipset", _sync_plain_source("firehol_sslproxies.txt")),
    "thespeedx_socks5": ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", _sync_plain_source("thespeedx_socks5.txt")),
    "tgparse": ("https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed", sync_tgparse),
}


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    tmp.replace(path)


def run_sync(out_dir: Path, selected: list[str], timeout: int = 25) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "manifest.json"
    previous_manifest = {}
    if manifest_path.exists():
        try:
            previous_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous_manifest = {}

    results = dict(previous_manifest.get("sources") or {})
    succeeded = 0
    failed = 0
    for name in selected:
        url, handler = SOURCES[name]
        try:
            raw = _http_get(url, timeout=timeout)
            files = handler(raw)
            written = {}
            for filename, (content, count) in files.items():
                _atomic_write(out_dir / filename, content)
                written[filename] = {
                    "count": count,
                    "bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
            results[name] = {
                "ok": True,
                "updated_at": _utcnow_iso(),
                "files": written,
            }
            succeeded += 1
            print(f"[OK] {name}: " + ", ".join(f"{fn}={meta['count']}" for fn, meta in written.items()))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError) as exc:
            failed += 1
            prev = results.get(name) if isinstance(results.get(name), dict) else {}
            results[name] = {
                **prev,
                "ok": False,
                "last_error": f"{type(exc).__name__}: {exc}",
                "last_attempt_at": _utcnow_iso(),
            }
            print(f"[WARN] {name} failed (kept previous snapshot if any): {exc}", file=sys.stderr)

    manifest = {
        "generated_at": _utcnow_iso(),
        "succeeded": succeeded,
        "failed": failed,
        "sources": results,
    }
    _atomic_write(manifest_path, (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="feeds", help="Output directory for mirror files")
    parser.add_argument(
        "--sources",
        default=",".join(SOURCES.keys()),
        help=f"Comma-separated sources (available: {', '.join(SOURCES.keys())})",
    )
    parser.add_argument("--timeout", type=int, default=25, help="HTTP request timeout in seconds")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if every selected source fails")
    args = parser.parse_args()

    selected = [s.strip() for s in args.sources.split(",") if s.strip()]
    unknown = [s for s in selected if s not in SOURCES]
    if unknown:
        parser.error(f"unknown sources: {', '.join(unknown)}")
    manifest = run_sync(Path(args.out), selected, timeout=args.timeout)
    if args.strict and manifest["succeeded"] == 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
