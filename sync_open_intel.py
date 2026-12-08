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
import html
import io
import ipaddress
import json
import os
import re
import shlex
import socket
import sys
import textwrap
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs

USER_AGENT = "Watchtower-OpenIntelMirror/1.2"
MAX_FETCH_BYTES = 10 * 1024 * 1024
WEB_PORTS = {80, 443, 8080, 8081, 8443}
MIN_SHRINK_RATIO = 0.5
MIN_SHRINK_FLOOR = 20
GOIDA_MAX_NODES = 20_000
GOIDA_FETCH_WORKERS = 8
GOIDA_DNS_MAX_SECONDS = 35.0
GOIDA_DNS_MAX_DOMAINS = 2000
GOIDA_MIN_SUBLISTS_OK = 3
GOIDA_MIRROR_BASE = "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/refs/heads/main/githubmirror"
# Sublists 1..25 from aneek0/goida-vpn-configs (explicitly excluding 26.txt RU whitelist bypass list).
GOIDA_MIRROR_LISTS: tuple[tuple[int, str], ...] = (
    (1, "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt"),
    (2, "https://raw.githubusercontent.com/sevcator/5ubscrpt10n/main/protocols/vl.txt"),
    (3, "https://raw.githubusercontent.com/yitong2333/proxy-minging/refs/heads/main/v2ray.txt"),
    (4, "https://raw.githubusercontent.com/acymz/AutoVPN/refs/heads/main/data/V2.txt"),
    (5, "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/refs/heads/main/sub.txt"),
    (6, "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt"),
    (7, "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt"),
    (8, "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/refs/heads/main/configs/vless.txt"),
    (9, "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/refs/heads/main/category/vless.txt"),
    (10, "https://raw.githubusercontent.com/mheidari98/.proxy/refs/heads/main/vless"),
    (11, "https://raw.githubusercontent.com/youfoundamin/V2rayCollector/main/mixed_iran.txt"),
    (12, "https://raw.githubusercontent.com/VOID-Anonymity/V.O.I.D-VPN_Bypass/refs/heads/main/url_work.txt"),
    (13, "https://raw.githubusercontent.com/cbusifabcap/daily_free_vpn/refs/heads/main/Z.txt"),
    (14, "https://raw.githubusercontent.com/LalatinaHub/Mineral/refs/heads/master/result/nodes"),
    (15, "https://raw.githubusercontent.com/miladtahanian/Config-Collector/refs/heads/main/mixed_iran.txt"),
    (16, "https://raw.githubusercontent.com/Pawdroid/Free-servers/refs/heads/main/sub"),
    (17, "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector_Py/refs/heads/main/sub/Mix/mix.txt"),
    (18, "https://raw.githubusercontent.com/free18/v2ray/refs/heads/main/v.txt"),
    (19, "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/refs/heads/main/sub/mix"),
    (20, "https://raw.githubusercontent.com/Argh94/Proxy-List/refs/heads/main/All_Config.txt"),
    (21, "https://raw.githubusercontent.com/shabane/kamaji/master/hub/merged.txt"),
    (22, "https://raw.githubusercontent.com/wuqb2i4f/xray-config-toolkit/main/output/base64/mix-uri"),
    (23, "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt"),
    (24, "https://raw.githubusercontent.com/Mr-Meshky/vify/refs/heads/main/configs/vless.txt"),
    (25, "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/refs/heads/main/Config/vless.txt"),
)
# Explicitly excluding WHITE-* RU whitelist bypass lists.
IGARECK_BLACK_URLS: tuple[str, ...] = (
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
)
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
_RESTRICTED_DOMAIN_SUFFIXES = (
    "gov.cn",
    "edu.cn",
    "mil.cn",
    "ac.cn",
    "gov",
    "edu",
    "mil",
)
_SPOOFED_WHITE_DOMAINS = frozenset({
    "baidu.com",
    "qq.com",
    "weixin.qq.com",
    "taobao.com",
    "tmall.com",
    "jd.com",
    "alipay.com",
    "aliyun.com",
    "163.com",
    "sina.com.cn",
    "weibo.com",
    "douyin.com",
    "bilibili.com",
    "microsoft.com",
    "apple.com",
    "icloud.com",
    "office.com",
    "windowsupdate.com",
    "google.com",
    "cloudflare.com",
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
        # Fastly Anycast IPv4 & IPv6 ranges (https://api.fastly.com/public-ip-list)
        "151.101.0.0/16",
        "199.232.0.0/16",
        "23.235.32.0/20",
        "43.249.72.0/22",
        "103.244.50.0/24",
        "103.245.222.0/23",
        "103.245.224.0/24",
        "104.156.80.0/20",
        "140.248.64.0/18",
        "140.248.128.0/17",
        "146.75.0.0/17",
        "157.52.64.0/18",
        "167.82.0.0/17",
        "167.82.128.0/20",
        "167.82.160.0/20",
        "167.82.224.0/20",
        "172.111.64.0/18",
        "185.31.16.0/22",
        "199.27.72.0/21",
        "2a04:4e40::/32",
        "2a04:4e42::/32",
        # Amazon CloudFront global edge Anycast ranges
        "13.32.0.0/15",
        "13.35.0.0/16",
        "13.224.0.0/14",
        "18.64.0.0/14",
        "52.84.0.0/15",
        "54.182.0.0/16",
        "54.192.0.0/16",
        "54.230.0.0/16",
        "65.8.0.0/16",
        "65.9.0.0/17",
        "99.84.0.0/16",
        "99.86.0.0/16",
        "108.138.0.0/15",
        "108.156.0.0/14",
        "130.176.0.0/16",
        "143.204.0.0/16",
        "144.220.0.0/16",
        "204.246.164.0/22",
        "204.246.168.0/22",
        "204.246.172.0/24",
        "204.246.174.0/23",
        "204.246.176.0/20",
        "205.251.192.0/19",
        "216.137.32.0/19",
        "2600:9000::/28",
        # Gcore CDN core Anycast ranges
        "92.223.84.0/24",
        "92.38.148.0/24",
        "93.190.136.0/23",
        "95.85.92.0/24",
        "185.104.208.0/24",
        "199.207.253.0/24",
        "2a03:90c0::/32",
    )
)
_SCHEME_ALIASES = {
    "hy2": "hysteria2",
    "socks": "socks5",
    "socks5h": "socks5",
    "wg": "wireguard",
    "shadowsocks": "ss",
    "shadowsocksr": "ssr",
}
_YAML_PROTOCOL_ALIASES = {**_SCHEME_ALIASES, "https": "http"}
_TCP_PROTOCOLS = frozenset({"vless", "vmess", "trojan", "ss", "ssr", "socks5", "anytls"})
_YAML_EXTRA_TCP_PROTOCOLS = frozenset({"http"})
_UDP_PROTOCOLS = frozenset({"hysteria", "hysteria2", "tuic", "wireguard"})

PROXY_AGGREGATOR_SOURCES = (
    "tgparse",
    "barry_far",
    "mahdibland",
    "epodonios",
    "ripaojiedian",
    "aiboboxx",
)
AGGREGATED_PROXY_FILENAME = "tg_aggregated.json"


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


def _is_shared_cdn_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in _SHARED_CDN_NETWORKS)


def _is_poisoned_server_domain(host: str) -> bool:
    try:
        name = (host or "").strip().rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return True
    if not name or name in _PLACEHOLDER_SERVERS:
        return True
    if any(name == suffix or name.endswith("." + suffix) for suffix in _RESTRICTED_DOMAIN_SUFFIXES):
        return True
    if any(name == dom or name.endswith("." + dom) for dom in _SPOOFED_WHITE_DOMAINS):
        return True
    return False


def _is_valid_domain(host: str) -> str | None:
    try:
        name = (host or "").strip().rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if not _DOMAIN_RE.fullmatch(name):
        return None
    if name.split(".")[-1] in _DISALLOWED_TLDS or _is_poisoned_server_domain(name):
        return None
    return name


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
        port_num: int | None = None
        if line.startswith("[") and "]:" in line:
            m = re.fullmatch(r"\[([^\]]+)\]:(\d{1,5})", line)
            if not m:
                continue
            p_val = int(m.group(2))
            if not 1 <= p_val <= 65535:
                continue
            line = m.group(1)
            port_num = p_val
        elif ":" in line and line.count(":") == 1:
            host_part, port_part = line.split(":", 1)
            if port_part.isdigit() and 1 <= int(port_part) <= 65535:
                line = host_part
                port_num = int(port_part)
        ip = _public_ip(line)
        if not ip or ip in _PLACEHOLDER_SERVERS or _is_shared_cdn_ip(ip):
            continue
        if port_num is not None:
            entry = f"[{ip}]:{port_num}" if ":" in ip else f"{ip}:{port_num}"
        else:
            entry = ip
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
        if not ip or ip in _PLACEHOLDER_SERVERS or _is_shared_cdn_ip(ip):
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
            if not ip or ip in seen or ip in _PLACEHOLDER_SERVERS or _is_shared_cdn_ip(ip):
                continue
            seen.add(ip)
            nodes.append({"ip": ip, "country": country, "name": name[:80]})
    if not nodes:
        raise ValueError("empty protonvpn nodes")
    payload = json.dumps({"source": "protonvpn", "updated_at": _utcnow_iso(), "nodes": nodes}, ensure_ascii=False, indent=2) + "\n"
    return {"protonvpn.json": (payload.encode("utf-8"), len(nodes))}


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
    domains: list[str],
    *,
    max_workers: int = 32,
    max_seconds: float = 45.0,
    cache: dict[str, list[str]] | None = None,
) -> dict[str, list[str]]:
    if not domains:
        return {}
    results: dict[str, list[str]] = {}
    missing: list[str] = []
    for dom in domains:
        if cache is not None and dom in cache:
            results[dom] = cache[dom]
        else:
            missing.append(dom)
    if not missing:
        return results

    deadline = time.monotonic() + max_seconds
    executor = ThreadPoolExecutor(max_workers=min(max_workers, len(missing)))
    try:
        future_map = {executor.submit(_resolve_domain_ips, dom): dom for dom in missing}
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
                    resolved = fut.result()
                except Exception:
                    resolved = []
                results[dom] = resolved
                if cache is not None:
                    cache[dom] = resolved
        for fut in pending:
            fut.cancel()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return results


def _probe_tcp_endpoint(ip: str, port: int, timeout: float = 1.5) -> bool:
    """Attempt a bounded TCP connect handshake to (ip, port) without sending payload."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _probe_tcp_endpoints_batch(
    endpoints: list[tuple[str, int]],
    *,
    timeout: float = 1.5,
    max_workers: int = 48,
    max_seconds: float = 180.0,
    cache: dict[tuple[str, int], bool] | None = None,
) -> dict[tuple[str, int], bool]:
    unique_eps = sorted(set(endpoints))
    if not unique_eps:
        return {}
    results: dict[tuple[str, int], bool] = {}
    missing: list[tuple[str, int]] = []
    for ep in unique_eps:
        if cache is not None and ep in cache:
            results[ep] = cache[ep]
        else:
            missing.append(ep)
    if not missing:
        return results

    eff_timeout = max(0.05, float(timeout))
    workers = max(1, min(int(max_workers), len(missing), 256))
    deadline = time.monotonic() + max_seconds
    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        future_map = {
            executor.submit(_probe_tcp_endpoint, ip, port, eff_timeout): (ip, port)
            for ip, port in missing
        }
        pending = set(future_map.keys())
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            done, pending = wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
            if not done:
                break
            for fut in done:
                ep = future_map[fut]
                try:
                    alive = bool(fut.result())
                except Exception:
                    alive = False
                results[ep] = alive
                if cache is not None:
                    cache[ep] = alive
        for fut in pending:
            ep = future_map[fut]
            results.setdefault(ep, False)
            fut.cancel()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return results


def _parse_port(raw_port: object) -> int | None:
    if isinstance(raw_port, bool) or raw_port is None:
        return None
    if isinstance(raw_port, int):
        return raw_port if 1 <= raw_port <= 65535 else None
    text = str(raw_port).strip()
    if not re.fullmatch(r"[0-9]{1,5}", text):
        return None
    port = int(text)
    return port if 1 <= port <= 65535 else None


def _normalize_server_endpoint(
    host_raw: object,
    port_raw: object,
    protocol: str,
    transport: str,
) -> tuple[str, bool, int, str, str] | None:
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


def _split_authority_host_port(head: str) -> tuple[str, int] | None:
    hostport_and_path = head.rpartition("@")[2] if "@" in head else head
    hostport = hostport_and_path.partition("/")[0].strip()
    if not hostport:
        return None
    if hostport.startswith("["):
        m = re.fullmatch(r"\[([^\]]+)\]:([0-9]{1,5})", hostport)
        if not m:
            return None
        port = _parse_port(m.group(2))
        return (m.group(1), port) if port is not None else None
    if hostport.count(":") != 1:
        return None
    host_part, port_part = hostport.rsplit(":", 1)
    port = _parse_port(port_part)
    if port is None or not host_part:
        return None
    return host_part, port


def _parse_proxy_uri(line: str) -> tuple[str, bool, int, str, str] | None:
    """Parse one proxy share URI into (server, is_literal_ip, port, protocol, transport) without credentials."""
    text = html.unescape((line or "").strip()).strip()
    if not text or len(text) > 16384 or "://" not in text:
        return None
    scheme, _, body = text.partition("://")
    protocol = _SCHEME_ALIASES.get(scheme.lower(), scheme.lower())
    if protocol not in _TCP_PROTOCOLS and protocol not in _UDP_PROTOCOLS:
        return None

    host_raw: object = None
    port_raw: object = None
    transport = "udp" if protocol in _UDP_PROTOCOLS else "tcp"

    try:
        before_hash = body.partition("#")[0].strip()
        if not before_hash:
            return None

        if protocol == "vmess":
            head, _, query_part = before_hash.partition("?")
            if "@" not in head:
                raw_b64 = head.encode("ascii")
                try:
                    decoded_bytes = _decode_base64_flex(raw_b64)
                except (ValueError, binascii.Error):
                    decoded_bytes = _decode_base64_flex(head.rstrip("/").encode("ascii"))
                decoded_text = decoded_bytes.decode("utf-8-sig")
                if decoded_text.lstrip().startswith("{"):
                    data = json.loads(decoded_text)
                    if not isinstance(data, dict):
                        return None
                    host_raw = data.get("add")
                    port_raw = data.get("port")
                    net = str(data.get("net") or data.get("network") or "").strip().lower()
                    if net in ("quic", "kcp"):
                        transport = "udp"
                else:
                    hp = _split_authority_host_port(decoded_text)
                    if hp is None:
                        return None
                    host_raw, port_raw = hp
                    args = parse_qs(query_part, max_num_fields=80)
                    net = str((args.get("type") or args.get("net") or args.get("obfs") or [""])[0]).strip().lower()
                    if net in ("quic", "kcp"):
                        transport = "udp"
            else:
                hp = _split_authority_host_port(head)
                if hp is None:
                    return None
                host_raw, port_raw = hp
                args = parse_qs(query_part, max_num_fields=80)
                net = str((args.get("type") or args.get("net") or [""])[0]).strip().lower()
                if net in ("quic", "kcp"):
                    transport = "udp"
        elif protocol == "ssr":
            head = before_hash.rstrip("/") if before_hash.endswith("=/") else before_hash
            decoded = _decode_base64_flex(head.encode("ascii")).decode("utf-8")
            address, _, _ = decoded.partition("/?")
            fields = address.rsplit(":", 5)
            if len(fields) != 6:
                return None
            host_raw = fields[0].strip("[]")
            port_raw = fields[1]
        else:
            head, _, query_part = before_hash.partition("?")
            hp = _split_authority_host_port(head)
            if hp is None and protocol in ("ss", "socks5") and "@" not in head:
                try:
                    decoded = _decode_base64_flex(head.encode("ascii")).decode("utf-8")
                except (ValueError, binascii.Error):
                    decoded = _decode_base64_flex(head.rstrip("/").encode("ascii")).decode("utf-8")
                dec_head, dec_has_q, dec_query = decoded.partition("?")
                hp = _split_authority_host_port(dec_head)
                if dec_has_q and not query_part:
                    query_part = dec_query
            if hp is None:
                return None
            host_raw, port_raw = hp
            if protocol == "vless" and query_part:
                args = parse_qs(query_part, max_num_fields=80)
                net = str((args.get("type") or args.get("net") or [""])[0]).strip().lower()
                if net in ("quic", "kcp"):
                    transport = "udp"
    except (ValueError, UnicodeError, binascii.Error, json.JSONDecodeError):
        return None

    return _normalize_server_endpoint(host_raw, port_raw, protocol, transport)


def _strip_yaml_comment_outside_quotes(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    idx = 0
    length = len(line)
    while idx < length:
        ch = line[idx]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if idx + 1 < length and line[idx + 1] == "'":
                    idx += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx].rstrip()
        idx += 1
    return line


def _unquote_yaml_scalar(raw: str) -> str:
    val = _strip_yaml_comment_outside_quotes(raw).strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            unquoted = json.loads(val)
            if isinstance(unquoted, str):
                return unquoted
        except json.JSONDecodeError:
            pass
        return val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    return val


def _yaml_structure_delta(fragment: str, open_ch: str, close_ch: str) -> int:
    clean = _strip_yaml_comment_outside_quotes(fragment)
    in_single = False
    in_double = False
    escaped = False
    delta = 0
    idx = 0
    length = len(clean)
    while idx < length:
        ch = clean[idx]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if idx + 1 < length and clean[idx + 1] == "'":
                    idx += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == open_ch:
                delta += 1
            elif ch == close_ch:
                delta -= 1
        idx += 1
    return delta


def _split_yaml_key_value(entry: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    brace_depth = 0
    bracket_depth = 0
    idx = 0
    length = len(entry)
    while idx < length:
        ch = entry[idx]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if idx + 1 < length and entry[idx + 1] == "'":
                    idx += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == ":" and brace_depth == 0 and bracket_depth == 0:
                key = _unquote_yaml_scalar(entry[:idx])
                val = _unquote_yaml_scalar(entry[idx + 1 :])
                return (key, val) if key else None
        idx += 1
    return None


def _parse_yaml_flow_mapping(flow_text: str) -> dict[str, str] | None:
    stripped = _strip_yaml_comment_outside_quotes(flow_text).strip()
    if len(stripped) < 2 or stripped[0] != "{" or stripped[-1] != "}":
        return None
    inner = stripped[1:-1]
    parts: list[str] = []
    start = 0
    in_single = False
    in_double = False
    escaped = False
    brace_depth = 0
    bracket_depth = 0
    idx = 0
    length = len(inner)
    while idx < length:
        ch = inner[idx]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if idx + 1 < length and inner[idx + 1] == "'":
                    idx += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "," and brace_depth == 0 and bracket_depth == 0:
                parts.append(inner[start:idx])
                start = idx + 1
        idx += 1
    parts.append(inner[start:])

    mapping: dict[str, str] = {}
    for part in parts:
        token = part.strip()
        if not token:
            continue
        kv = _split_yaml_key_value(token)
        if kv is None:
            continue
        k, v = kv
        mapping[k] = v
    return mapping


def _extract_flow_mappings_from_sequence(seq_text: str) -> list[dict[str, str] | None]:
    stripped = seq_text.strip()
    if len(stripped) < 2 or stripped[0] != "[" or stripped[-1] != "]":
        return []
    inner = stripped[1:-1]
    items: list[dict[str, str] | None] = []
    in_single = False
    in_double = False
    escaped = False
    brace_depth = 0
    obj_start: int | None = None
    idx = 0
    length = len(inner)
    while idx < length:
        ch = inner[idx]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if idx + 1 < length and inner[idx + 1] == "'":
                    idx += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "{":
                if brace_depth == 0:
                    obj_start = idx
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
                if brace_depth == 0 and obj_start is not None:
                    items.append(_parse_yaml_flow_mapping(inner[obj_start : idx + 1]))
                    obj_start = None
        idx += 1
    return items


def _parse_clash_proxy_dict(item: dict[str, object]) -> tuple[str, bool, int, str, str] | None:
    """Project a Clash proxy mapping into credential-free (server, is_literal_ip, port, protocol, transport)."""
    raw_type = str(item.get("type") or "").strip().lower()
    protocol = _YAML_PROTOCOL_ALIASES.get(raw_type, raw_type)
    allowed_tcp = _TCP_PROTOCOLS | _YAML_EXTRA_TCP_PROTOCOLS
    if protocol not in allowed_tcp and protocol not in _UDP_PROTOCOLS:
        return None
    transport = "udp" if protocol in _UDP_PROTOCOLS else "tcp"
    if protocol in ("vmess", "vless"):
        network = str(item.get("network") or item.get("net") or "").strip().lower()
        if network in ("quic", "kcp"):
            transport = "udp"
    return _normalize_server_endpoint(item.get("server"), item.get("port"), protocol, transport)


def _yaml_root_indent(lines: list[str]) -> int:
    indents: list[int] = []
    for raw in lines:
        expanded = raw.replace("\t", "  ")
        stripped = expanded.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        indents.append(len(expanded) - len(stripped))
    return min(indents) if indents else 0


def _has_clash_proxies_section(text: str) -> bool:
    dedented = textwrap.dedent(text)
    if dedented.lstrip().startswith("{"):
        try:
            obj = json.loads(dedented)
            return isinstance(obj, dict) and isinstance(obj.get("proxies"), list)
        except json.JSONDecodeError:
            return False
    lines = dedented.splitlines()
    root_indent = _yaml_root_indent(lines)
    for raw_line in lines:
        expanded = raw_line.replace("\t", "  ")
        clean_top = _strip_yaml_comment_outside_quotes(expanded)
        m = re.match(r"^(\s*)proxies\s*:", clean_top)
        if m and len(m.group(1)) <= root_indent:
            return True
    return False


def _parse_clash_yaml_proxies(text: str) -> tuple[list[tuple[str, bool, int, str, str]], int, int]:
    """Parse Clash YAML/JSON `proxies:` section using stdlib only (no PyYAML)."""
    dedented = textwrap.dedent(text)
    parsed_entries: list[tuple[str, bool, int, str, str]] = []
    total_items = 0
    rejected = 0

    def _consume_dict(mapping: dict[str, object] | None) -> None:
        nonlocal total_items, rejected
        total_items += 1
        if not isinstance(mapping, dict):
            rejected += 1
            return
        parsed = _parse_clash_proxy_dict(mapping)
        if parsed is None:
            rejected += 1
        else:
            parsed_entries.append(parsed)

    if dedented.lstrip().startswith("{"):
        try:
            obj = json.loads(dedented)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("proxies"), list):
            for entry in obj["proxies"]:
                _consume_dict(entry if isinstance(entry, dict) else None)
            return parsed_entries, total_items, rejected

    lines = dedented.splitlines()
    root_indent = _yaml_root_indent(lines)
    idx = 0
    num_lines = len(lines)
    while idx < num_lines:
        raw_line = lines[idx].replace("\t", "  ")
        clean_top = _strip_yaml_comment_outside_quotes(raw_line)
        m_header = re.match(r"^(\s*)proxies\s*:(.*)$", clean_top)
        if not m_header or len(m_header.group(1)) > root_indent:
            idx += 1
            continue

        proxies_indent = len(m_header.group(1))
        rest = m_header.group(2).strip()
        idx += 1
        if rest.startswith("["):
            seq_buf = [rest]
            seq_depth = _yaml_structure_delta(rest, "[", "]")
            while seq_depth > 0 and idx < num_lines:
                nxt = _strip_yaml_comment_outside_quotes(lines[idx].replace("\t", "  ")).strip()
                if nxt:
                    seq_buf.append(nxt)
                    seq_depth += _yaml_structure_delta(nxt, "[", "]")
                idx += 1
            for flow_item in _extract_flow_mappings_from_sequence(" ".join(seq_buf)):
                _consume_dict(flow_item)
            continue

        seq_indent: int | None = None
        current_block: dict[str, object] | None = None
        block_key_indent: int | None = None
        flow_buf: list[str] | None = None
        flow_depth = 0

        while idx < num_lines:
            cur_raw = lines[idx].replace("\t", "  ")
            if flow_buf is not None:
                cleaned_flow = _strip_yaml_comment_outside_quotes(cur_raw).strip()
                if cleaned_flow:
                    flow_buf.append(cleaned_flow)
                    flow_depth += _yaml_structure_delta(cleaned_flow, "{", "}")
                idx += 1
                if flow_depth <= 0:
                    _consume_dict(_parse_yaml_flow_mapping(" ".join(flow_buf)))
                    flow_buf = None
                    flow_depth = 0
                continue

            if not cur_raw.strip() or cur_raw.lstrip(" ").startswith("#"):
                idx += 1
                continue

            indent = len(cur_raw) - len(cur_raw.lstrip(" "))
            stripped = cur_raw.lstrip(" ")
            is_dash = stripped == "-" or stripped.startswith("- ") or stripped.startswith("-{")

            if indent < proxies_indent or (indent == proxies_indent and not is_dash):
                break

            if is_dash and (seq_indent is None or indent == seq_indent):
                if current_block is not None:
                    _consume_dict(current_block)
                    current_block = None
                    block_key_indent = None
                if seq_indent is None:
                    seq_indent = indent
                after_dash = stripped[1:]
                spaces_after = len(after_dash) - len(after_dash.lstrip(" "))
                after_dash_stripped = after_dash.lstrip(" ")
                after_dash_clean = _strip_yaml_comment_outside_quotes(after_dash_stripped).strip()
                idx += 1
                if not after_dash_clean:
                    current_block = {}
                    block_key_indent = None
                elif after_dash_clean.startswith("{"):
                    depth = _yaml_structure_delta(after_dash_clean, "{", "}")
                    if depth <= 0:
                        _consume_dict(_parse_yaml_flow_mapping(after_dash_clean))
                    else:
                        flow_buf = [after_dash_clean]
                        flow_depth = depth
                else:
                    current_block = {}
                    block_key_indent = indent + 1 + spaces_after
                    kv = _split_yaml_key_value(after_dash_clean)
                    if kv is not None:
                        current_block[kv[0]] = kv[1]
                continue

            if current_block is not None:
                if block_key_indent is None and indent > (seq_indent or 0):
                    block_key_indent = indent
                if block_key_indent is not None and indent == block_key_indent:
                    kv = _split_yaml_key_value(_strip_yaml_comment_outside_quotes(stripped))
                    if kv is not None:
                        current_block[kv[0]] = kv[1]
            idx += 1

        if flow_buf is not None:
            _consume_dict(_parse_yaml_flow_mapping(" ".join(flow_buf)))
        if current_block is not None:
            _consume_dict(current_block)

    return parsed_entries, total_items, rejected


def _decode_proxy_text(body: bytes, *, source_name: str) -> str:
    text = body.decode("utf-8-sig", errors="replace").strip()
    if not text:
        raise ValueError(f"empty {source_name} payload")
    if not _has_clash_proxies_section(text) and "://" not in text:
        try:
            text = _decode_base64_flex(text.encode("ascii", errors="strict")).decode("utf-8-sig", errors="replace")
        except (ValueError, UnicodeError, binascii.Error) as exc:
            raise ValueError(f"invalid {source_name} base64") from exc
    return text


def _extract_proxy_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def _normalize_parsed_proxy_entries(
    parsed_entries: list[tuple[str, bool, int, str, str]],
    *,
    raw_count: int,
    rejected: int,
    exclude_web_ports: bool = False,
    dns_max_seconds: float = 45.0,
    dns_max_workers: int = 32,
    dns_max_domains: int | None = None,
    max_nodes: int | None = None,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Filter, DNS-resolve, deduplicate, and optionally TCP-probe parsed proxy endpoints."""
    filtered_cdn = 0
    filtered_web_port = 0
    surviving_entries: list[tuple[str, bool, int, str, str]] = []
    domain_counts: Counter[str] = Counter()

    for server, is_literal, port, protocol, transport in parsed_entries:
        if is_literal:
            if server in _PLACEHOLDER_SERVERS:
                rejected += 1
                continue
            if _is_shared_cdn_ip(server):
                filtered_cdn += 1
                continue
        if exclude_web_ports and port in WEB_PORTS:
            filtered_web_port += 1
            continue
        surviving_entries.append((server, is_literal, port, protocol, transport))
        if not is_literal:
            domain_counts[server] += 1

    all_domains = sorted(domain_counts.keys())
    if dns_max_domains is not None and len(all_domains) > dns_max_domains:
        domains_to_resolve = [
            dom
            for dom, _ in sorted(domain_counts.items(), key=lambda item: (-item[1], item[0]))[:dns_max_domains]
        ]
    else:
        domains_to_resolve = all_domains

    resolved_map = _resolve_domains_batch(
        domains_to_resolve,
        max_workers=dns_max_workers,
        max_seconds=dns_max_seconds,
        cache=dns_cache,
    )
    resolved_domains = sum(1 for dom in all_domains if resolved_map.get(dom))
    unresolved_domains = len(all_domains) - resolved_domains

    dedup: dict[tuple[str, int, str, str], str] = {}
    hit_counts: Counter[tuple[str, int, str, str]] = Counter()
    for server, is_literal, port, protocol, transport in surviving_entries:
        ips = [server] if is_literal else resolved_map.get(server, [])
        for ip_str in ips:
            if ip_str in _PLACEHOLDER_SERVERS:
                rejected += 1
                continue
            if _is_shared_cdn_ip(ip_str):
                filtered_cdn += 1
                continue
            key = (ip_str, port, protocol, transport)
            hit_counts[key] += 1
            prev = dedup.get(key)
            if prev is None or (not is_literal and (prev == ip_str or server < prev)):
                dedup[key] = server

    filtered_dead_tcp = 0
    selected_items = sorted(dedup.items())
    if probe_tcp:
        tcp_pairs = sorted({(ip_str, port) for (ip_str, port, _, transport) in dedup if transport == "tcp"})
        probe_results = _probe_tcp_endpoints_batch(
            tcp_pairs,
            timeout=probe_timeout,
            max_workers=probe_workers,
            cache=probe_cache,
        )
        alive_items: list[tuple[tuple[str, int, str, str], str, str]] = []
        for key, server in selected_items:
            ip_str, port, protocol, transport = key
            if transport == "tcp":
                if not probe_results.get((ip_str, port), False):
                    filtered_dead_tcp += 1
                    continue
                liveness = "tcp_alive"
            else:
                liveness = "unprobed_udp"
            alive_items.append((key, server, liveness))
        if max_nodes is not None and len(alive_items) > max_nodes:
            alive_items.sort(key=lambda item: (-hit_counts[item[0]], item[0]))
            alive_items = sorted(alive_items[:max_nodes], key=lambda item: item[0])
        nodes: list[dict[str, object]] = [
            {
                "ip": ip_str,
                "port": port,
                "protocol": protocol,
                "transport": transport,
                "server": server,
                "liveness": liveness,
            }
            for (ip_str, port, protocol, transport), server, liveness in alive_items
        ]
    else:
        if max_nodes is not None and len(selected_items) > max_nodes:
            selected_items.sort(key=lambda item: (-hit_counts[item[0]], item[0]))
            selected_items = sorted(selected_items[:max_nodes], key=lambda item: item[0])
        nodes = [
            {
                "ip": ip_str,
                "port": port,
                "protocol": protocol,
                "transport": transport,
                "server": server,
            }
            for (ip_str, port, protocol, transport), server in selected_items
        ]

    stats: dict[str, object] = {
        "raw_lines": raw_count,
        "parsed_uris": len(parsed_entries),
        "unique_domains": len(all_domains),
        "resolved_domains": resolved_domains,
        "unresolved_domains": unresolved_domains,
        "filtered_cdn": filtered_cdn,
        "filtered_web_port": filtered_web_port,
        "filtered_dead_tcp": filtered_dead_tcp,
        "rejected": rejected,
        "total_nodes": len(nodes),
    }
    return nodes, stats


def _normalize_proxy_uris(
    lines: Iterable[str],
    *,
    exclude_web_ports: bool = False,
    dns_max_seconds: float = 45.0,
    dns_max_workers: int = 32,
    dns_max_domains: int | None = None,
    max_nodes: int | None = None,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Parse raw proxy URI lines (with html.unescape) and normalize them into credential-free endpoints."""
    parsed_entries: list[tuple[str, bool, int, str, str]] = []
    raw_count = 0
    rejected = 0
    for raw_line in lines:
        line = (raw_line or "").strip()
        if not line or line.startswith("#"):
            continue
        raw_count += 1
        parsed = _parse_proxy_uri(line)
        if parsed is None:
            rejected += 1
            continue
        parsed_entries.append(parsed)
    return _normalize_parsed_proxy_entries(
        parsed_entries,
        raw_count=raw_count,
        rejected=rejected,
        exclude_web_ports=exclude_web_ports,
        dns_max_seconds=dns_max_seconds,
        dns_max_workers=dns_max_workers,
        dns_max_domains=dns_max_domains,
        max_nodes=max_nodes,
        probe_tcp=probe_tcp,
        probe_timeout=probe_timeout,
        probe_workers=probe_workers,
        dns_cache=dns_cache,
        probe_cache=probe_cache,
    )


def _serialize_proxy_json(
    source_name: str,
    nodes: list[dict[str, object]],
    stats: dict[str, object],
    *,
    max_bytes: int = MAX_FETCH_BYTES,
) -> tuple[bytes, int]:
    """Serialize proxy feed payload to UTF-8 JSON while staying strictly below max_bytes."""
    doc_stats = dict(stats)
    doc_stats["total_nodes"] = len(nodes)
    updated_at = _utcnow_iso()
    payload = (
        json.dumps(
            {"source": source_name, "updated_at": updated_at, "stats": doc_stats, "nodes": nodes},
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    ).encode("utf-8")
    if len(payload) < max_bytes:
        return payload, len(nodes)

    compact_nodes = list(nodes)
    payload = (
        json.dumps(
            {"source": source_name, "updated_at": updated_at, "stats": doc_stats, "nodes": compact_nodes},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
    while len(payload) >= max_bytes and len(compact_nodes) > 1:
        trim_to = max(1, int(len(compact_nodes) * (max_bytes * 0.9) / len(payload)))
        if trim_to >= len(compact_nodes):
            trim_to = len(compact_nodes) - 1
        compact_nodes = compact_nodes[:trim_to]
        doc_stats["total_nodes"] = len(compact_nodes)
        payload = (
            json.dumps(
                {"source": source_name, "updated_at": updated_at, "stats": doc_stats, "nodes": compact_nodes},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
    return payload, len(compact_nodes)


def sync_proxy_subscription(
    body: bytes,
    *,
    source_name: str = "tgparse",
    filename: str | None = None,
    exclude_web_ports: bool = False,
    dns_max_seconds: float = 45.0,
    dns_max_domains: int | None = None,
    max_nodes: int | None = None,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
) -> dict[str, tuple[bytes, int]]:
    """Decode and normalize URI / Base64 / Clash YAML proxy subscription feeds into credential-free JSON."""
    out_filename = filename or f"{source_name}.json"
    text = _decode_proxy_text(body, source_name=source_name)

    if _has_clash_proxies_section(text):
        parsed_entries, raw_count, rejected = _parse_clash_yaml_proxies(text)
        nodes, stats = _normalize_parsed_proxy_entries(
            parsed_entries,
            raw_count=raw_count,
            rejected=rejected,
            exclude_web_ports=exclude_web_ports,
            dns_max_seconds=dns_max_seconds,
            dns_max_domains=dns_max_domains,
            max_nodes=max_nodes,
            probe_tcp=probe_tcp,
            probe_timeout=probe_timeout,
            probe_workers=probe_workers,
            dns_cache=dns_cache,
            probe_cache=probe_cache,
        )
    else:
        nodes, stats = _normalize_proxy_uris(
            _extract_proxy_lines(text),
            exclude_web_ports=exclude_web_ports,
            dns_max_seconds=dns_max_seconds,
            dns_max_domains=dns_max_domains,
            max_nodes=max_nodes,
            probe_tcp=probe_tcp,
            probe_timeout=probe_timeout,
            probe_workers=probe_workers,
            dns_cache=dns_cache,
            probe_cache=probe_cache,
        )

    if not nodes:
        raise ValueError(f"empty {source_name} nodes")

    payload, count = _serialize_proxy_json(source_name, nodes, stats)
    return {out_filename: (payload, count)}


def _fetch_sublist_with_fallback(
    mirror_url: str,
    fallback_url: str | None = None,
    *,
    timeout: int = 25,
) -> tuple[bytes | None, bool, str | None]:
    """Fetch a sublist URL with optional upstream fallback if the primary mirror errors or returns empty."""
    primary_err = ""
    try:
        data = _http_get(mirror_url, timeout=timeout)
        if data.strip():
            return data, False, None
        primary_err = "empty response"
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        primary_err = f"{type(exc).__name__}: {exc}"

    if fallback_url:
        try:
            data = _http_get(fallback_url, timeout=timeout)
            if data.strip():
                return data, True, None
            return None, True, f"primary={primary_err}; fallback=empty response"
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return None, True, f"primary={primary_err}; fallback={type(exc).__name__}: {exc}"
    return None, False, primary_err


def _sync_multi_sublist_proxies(
    targets: list[tuple[str, str | None]],
    *,
    source_name: str,
    filename: str,
    timeout: int = 25,
    fetch_workers: int = GOIDA_FETCH_WORKERS,
    min_sublists_ok: int = GOIDA_MIN_SUBLISTS_OK,
    exclude_web_ports: bool = True,
    dns_max_seconds: float = GOIDA_DNS_MAX_SECONDS,
    dns_max_domains: int | None = GOIDA_DNS_MAX_DOMAINS,
    max_nodes: int | None = GOIDA_MAX_NODES,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
) -> dict[str, tuple[bytes, int]]:
    if not targets:
        raise ValueError(f"no sublists configured for {source_name}")

    workers = max(1, min(fetch_workers, len(targets)))
    sublists_ok = 0
    sublists_failed = 0
    sublists_fallback = 0
    raw_bodies: list[bytes] = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(_fetch_sublist_with_fallback, primary_url, fallback_url, timeout=timeout)
            for primary_url, fallback_url in targets
        ]
        for fut in futs:
            try:
                body, used_fallback, _err = fut.result()
            except Exception:
                body, used_fallback = None, False
            if body is not None:
                sublists_ok += 1
                if used_fallback:
                    sublists_fallback += 1
                raw_bodies.append(body)
            else:
                sublists_failed += 1

    required_ok = max(1, min(min_sublists_ok, len(targets)))
    if sublists_ok < required_ok:
        raise ValueError(
            f"{source_name} fetched too few sublists ({sublists_ok}/{len(targets)}, need >= {required_ok})"
        )

    uri_lines: list[str] = []
    yaml_entries: list[tuple[str, bool, int, str, str]] = []
    yaml_raw_count = 0
    yaml_rejected = 0

    for body in raw_bodies:
        try:
            text = _decode_proxy_text(body, source_name=source_name)
        except ValueError:
            sublists_ok -= 1
            sublists_failed += 1
            continue
        if _has_clash_proxies_section(text):
            entries, r_cnt, rej = _parse_clash_yaml_proxies(text)
            yaml_entries.extend(entries)
            yaml_raw_count += r_cnt
            yaml_rejected += rej
        else:
            uri_lines.extend(_extract_proxy_lines(text))

    if sublists_ok < required_ok:
        raise ValueError(
            f"{source_name} decoded too few valid sublists ({sublists_ok}/{len(targets)}, need >= {required_ok})"
        )

    if yaml_entries:
        parsed_entries = list(yaml_entries)
        raw_count = yaml_raw_count
        rejected = yaml_rejected
        for line in uri_lines:
            raw_count += 1
            parsed = _parse_proxy_uri(line)
            if parsed is None:
                rejected += 1
            else:
                parsed_entries.append(parsed)
        nodes, stats = _normalize_parsed_proxy_entries(
            parsed_entries,
            raw_count=raw_count,
            rejected=rejected,
            exclude_web_ports=exclude_web_ports,
            dns_max_seconds=dns_max_seconds,
            dns_max_domains=dns_max_domains,
            max_nodes=max_nodes,
            probe_tcp=probe_tcp,
            probe_timeout=probe_timeout,
            probe_workers=probe_workers,
            dns_cache=dns_cache,
            probe_cache=probe_cache,
        )
    else:
        nodes, stats = _normalize_proxy_uris(
            uri_lines,
            exclude_web_ports=exclude_web_ports,
            dns_max_seconds=dns_max_seconds,
            dns_max_domains=dns_max_domains,
            max_nodes=max_nodes,
            probe_tcp=probe_tcp,
            probe_timeout=probe_timeout,
            probe_workers=probe_workers,
            dns_cache=dns_cache,
            probe_cache=probe_cache,
        )

    if not nodes:
        raise ValueError(f"empty {source_name} nodes")

    full_stats: dict[str, object] = {
        "sublists_ok": sublists_ok,
        "sublists_failed": sublists_failed,
        "sublists_fallback": sublists_fallback,
        **stats,
    }
    payload, count = _serialize_proxy_json(source_name, nodes, full_stats)
    return {filename: (payload, count)}


def sync_goida_proxies(
    *,
    timeout: int = 25,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
    sublists: tuple[tuple[int, str], ...] = GOIDA_MIRROR_LISTS,
    fetch_workers: int = GOIDA_FETCH_WORKERS,
    min_sublists_ok: int = GOIDA_MIN_SUBLISTS_OK,
    dns_max_seconds: float = GOIDA_DNS_MAX_SECONDS,
    dns_max_domains: int | None = GOIDA_DNS_MAX_DOMAINS,
    max_nodes: int | None = GOIDA_MAX_NODES,
) -> dict[str, tuple[bytes, int]]:
    """Fetch aneek0/goida-vpn-configs 1..25 (skipping 26 RU whitelist) with per-list upstream fallback."""
    targets = [
        (f"{GOIDA_MIRROR_BASE}/{idx}.txt", fallback_url)
        for idx, fallback_url in sublists
        if idx != 26
    ]
    return _sync_multi_sublist_proxies(
        targets,
        source_name="goida_proxies",
        filename="goida_proxies.json",
        timeout=timeout,
        fetch_workers=fetch_workers,
        min_sublists_ok=min_sublists_ok,
        exclude_web_ports=True,
        dns_max_seconds=dns_max_seconds,
        dns_max_domains=dns_max_domains,
        max_nodes=max_nodes,
        probe_tcp=probe_tcp,
        probe_timeout=probe_timeout,
        probe_workers=probe_workers,
        dns_cache=dns_cache,
        probe_cache=probe_cache,
    )


def sync_igareck_black(
    *,
    timeout: int = 25,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
    urls: tuple[str, ...] = IGARECK_BLACK_URLS,
    fetch_workers: int = 2,
    min_sublists_ok: int = 1,
    dns_max_seconds: float = 25.0,
    dns_max_domains: int | None = GOIDA_DNS_MAX_DOMAINS,
    max_nodes: int | None = GOIDA_MAX_NODES,
) -> dict[str, tuple[bytes, int]]:
    """Fetch igareck/vpn-configs-for-russia BLACK lists (skipping WHITE-* lists) into non-web-port JSON."""
    targets = [(url, None) for url in urls if "WHITE-" not in url.upper()]
    return _sync_multi_sublist_proxies(
        targets,
        source_name="igareck_black",
        filename="igareck_black.json",
        timeout=timeout,
        fetch_workers=fetch_workers,
        min_sublists_ok=min_sublists_ok,
        exclude_web_ports=True,
        dns_max_seconds=dns_max_seconds,
        dns_max_domains=dns_max_domains,
        max_nodes=max_nodes,
        probe_tcp=probe_tcp,
        probe_timeout=probe_timeout,
        probe_workers=probe_workers,
        dns_cache=dns_cache,
        probe_cache=probe_cache,
    )


def sync_tgparse(
    body: bytes,
    *,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
) -> dict[str, tuple[bytes, int]]:
    """Decode and normalize Surfboardv2ray/TGParse subscription lines into credential-free JSON."""
    return sync_proxy_subscription(
        body,
        source_name="tgparse",
        filename="tgparse.json",
        probe_tcp=probe_tcp,
        probe_timeout=probe_timeout,
        probe_workers=probe_workers,
        dns_cache=dns_cache,
        probe_cache=probe_cache,
    )


def _sync_proxy_source(source_name: str, filename: str | None = None):
    out_name = filename or f"{source_name}.json"

    def _runner(
        body: bytes,
        *,
        probe_tcp: bool = False,
        probe_timeout: float = 1.5,
        probe_workers: int = 48,
        dns_cache: dict[str, list[str]] | None = None,
        probe_cache: dict[tuple[str, int], bool] | None = None,
    ) -> dict[str, tuple[bytes, int]]:
        return sync_proxy_subscription(
            body,
            source_name=source_name,
            filename=out_name,
            probe_tcp=probe_tcp,
            probe_timeout=probe_timeout,
            probe_workers=probe_workers,
            dns_cache=dns_cache,
            probe_cache=probe_cache,
        )

    return _runner


def build_aggregated_proxy_feed(
    feed_payloads: dict[str, list[dict[str, object]]],
    *,
    probe_tcp: bool = False,
) -> tuple[bytes, int]:
    """Merge nodes from multiple proxy aggregator feeds with cross-source corroboration metadata."""
    merged: dict[tuple[str, int, str, str], dict[str, object]] = {}
    total_input_nodes = 0
    active_feeds: list[str] = []

    for source_name, nodes in feed_payloads.items():
        if not nodes:
            continue
        active_feeds.append(source_name)
        for rec in nodes:
            ip_str = str(rec.get("ip") or "").strip()
            port = _parse_port(rec.get("port"))
            protocol = str(rec.get("protocol") or "").strip().lower()
            transport = str(rec.get("transport") or "").strip().lower()
            server = str(rec.get("server") or ip_str).strip() or ip_str
            if not ip_str or port is None or not protocol or transport not in ("tcp", "udp"):
                continue
            total_input_nodes += 1
            key = (ip_str, port, protocol, transport)
            bucket = merged.get(key)
            if bucket is None:
                bucket = {
                    "server": server,
                    "sources": {source_name},
                    "liveness": rec.get("liveness"),
                }
                merged[key] = bucket
            else:
                prev_srv = str(bucket["server"])
                if server != ip_str and (prev_srv == ip_str or server < prev_srv):
                    bucket["server"] = server
                src_set = bucket["sources"]
                if isinstance(src_set, set):
                    src_set.add(source_name)
                if rec.get("liveness") == "tcp_alive" or not bucket.get("liveness"):
                    if rec.get("liveness"):
                        bucket["liveness"] = rec.get("liveness")

    ranked_items: list[dict[str, object]] = []
    for (ip_str, port, protocol, transport), meta in merged.items():
        sources_sorted = sorted(meta["sources"]) if isinstance(meta["sources"], set) else []
        node_out: dict[str, object] = {
            "ip": ip_str,
            "port": port,
            "protocol": protocol,
            "transport": transport,
            "server": meta["server"],
            "source_count": len(sources_sorted),
            "sources": sources_sorted,
        }
        if meta.get("liveness"):
            node_out["liveness"] = meta["liveness"]
        ranked_items.append(node_out)

    ranked_items.sort(
        key=lambda item: (
            -int(item["source_count"]),
            str(item["ip"]),
            int(item["port"]),
            str(item["protocol"]),
            str(item["transport"]),
        )
    )
    if not ranked_items:
        raise ValueError("empty tg_aggregated nodes")

    corroborated = sum(1 for item in ranked_items if int(item["source_count"]) >= 2)
    payload_obj = {
        "source": "tg_aggregated",
        "updated_at": _utcnow_iso(),
        "stats": {
            "feeds_succeeded": active_feeds,
            "feed_count": len(active_feeds),
            "total_input_nodes": total_input_nodes,
            "unique_nodes": len(ranked_items),
            "corroborated_nodes": corroborated,
            "max_source_count": max((int(item["source_count"]) for item in ranked_items), default=0),
            "probe_tcp": bool(probe_tcp),
        },
        "nodes": ranked_items,
    }
    content = (json.dumps(payload_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    return content, len(ranked_items)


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
    "barry_far": ("https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt", _sync_proxy_source("barry_far", "barry_far.json")),
    "mahdibland": ("https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity", _sync_proxy_source("mahdibland", "mahdibland.json")),
    "epodonios": ("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt", _sync_proxy_source("epodonios", "epodonios.json")),
    "ripaojiedian": ("https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub", _sync_proxy_source("ripaojiedian", "ripaojiedian.json")),
    "aiboboxx": ("https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2", _sync_proxy_source("aiboboxx", "aiboboxx.json")),
    "goida_proxies": (None, sync_goida_proxies),
    "igareck_black": (None, sync_igareck_black),
}
OPTIONAL_SOURCES = frozenset({"igareck_black"})
DEFAULT_SOURCES = tuple(name for name in SOURCES if name not in OPTIONAL_SOURCES)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    tmp.replace(path)


def _inspect_snapshot_count(path: Path) -> int | None:
    if not path.exists():
        return None
    try:
        if path.suffix == ".json":
            doc = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                if isinstance(doc.get("nodes"), list):
                    return len(doc["nodes"])
                relays = (doc.get("wireguard") or {}).get("relays")
                if isinstance(relays, list):
                    return sum(
                        1
                        for r in relays
                        if isinstance(r, dict) and r.get("active") is True
                        for k in ("ipv4_addr_in", "ipv6_addr_in")
                        if _public_ip(str(r.get(k) or ""))
                    )
        elif path.suffix == ".txt":
            return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    return None


def _previous_file_count(out_dir: Path, filename: str, prev_files_meta: dict | None) -> int | None:
    target_path = out_dir / filename
    if not target_path.exists():
        return None
    if isinstance(prev_files_meta, dict):
        file_meta = prev_files_meta.get(filename)
        if isinstance(file_meta, dict) and isinstance(file_meta.get("count"), int):
            return int(file_meta["count"])
    return _inspect_snapshot_count(target_path)


def _check_shrink_guard(
    out_dir: Path,
    files: dict[str, tuple[bytes, int]],
    prev_source_meta: dict | None,
) -> str | None:
    prev_files = prev_source_meta.get("files") if isinstance(prev_source_meta, dict) else None
    for filename, (_content, new_count) in files.items():
        prev_count = _previous_file_count(out_dir, filename, prev_files)
        if prev_count is not None and prev_count >= MIN_SHRINK_FLOOR and new_count < prev_count * MIN_SHRINK_RATIO:
            return (
                f"{filename} shrunk from {prev_count} to {new_count} "
                f"(< {int(MIN_SHRINK_RATIO * 100)}% of previous snapshot; kept last-known-good)"
            )
    return None


def run_sync(
    out_dir: Path,
    selected: list[str],
    timeout: int = 25,
    *,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "manifest.json"
    previous_manifest = {}
    if manifest_path.exists():
        try:
            previous_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous_manifest = {}

    results = dict(previous_manifest.get("sources") or {})
    aggregated_meta = dict(previous_manifest.get("aggregated") or {})
    dns_cache: dict[str, list[str]] = {}
    probe_cache: dict[tuple[str, int], bool] = {}
    proxy_feed_nodes: dict[str, list[dict[str, object]]] = {}

    succeeded = 0
    failed = 0
    for name in selected:
        url, handler = SOURCES[name]
        try:
            if url is None:
                files = handler(
                    timeout=timeout,
                    probe_tcp=probe_tcp,
                    probe_timeout=probe_timeout,
                    probe_workers=probe_workers,
                    dns_cache=dns_cache,
                    probe_cache=probe_cache,
                )
            else:
                raw = _http_get(url, timeout=timeout)
                if name in PROXY_AGGREGATOR_SOURCES:
                    files = handler(
                        raw,
                        probe_tcp=probe_tcp,
                        probe_timeout=probe_timeout,
                        probe_workers=probe_workers,
                        dns_cache=dns_cache,
                        probe_cache=probe_cache,
                    )
                else:
                    files = handler(raw)

            prev = results.get(name) if isinstance(results.get(name), dict) else {}
            shrink_reason = _check_shrink_guard(out_dir, files, prev)
            if shrink_reason is not None:
                failed += 1
                results[name] = {
                    **prev,
                    "ok": False,
                    "last_error": f"ShrinkGuardError: {shrink_reason}",
                    "last_attempt_at": _utcnow_iso(),
                }
                print(f"[WARN] {name} blocked by shrink guard: {shrink_reason}", file=sys.stderr)
                continue

            written = {}
            for filename, (content, count) in files.items():
                _atomic_write(out_dir / filename, content)
                written[filename] = {
                    "count": count,
                    "bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
                if name in PROXY_AGGREGATOR_SOURCES and filename.endswith(".json"):
                    doc = json.loads(content.decode("utf-8"))
                    if isinstance(doc, dict) and isinstance(doc.get("nodes"), list):
                        proxy_feed_nodes[name] = doc["nodes"]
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

    if proxy_feed_nodes:
        ordered_payloads = {
            feed_key: proxy_feed_nodes[feed_key]
            for feed_key in PROXY_AGGREGATOR_SOURCES
            if feed_key in proxy_feed_nodes
        }
        for extra_key, extra_nodes in proxy_feed_nodes.items():
            ordered_payloads.setdefault(extra_key, extra_nodes)
        agg_bytes, agg_count = build_aggregated_proxy_feed(ordered_payloads, probe_tcp=probe_tcp)
        prev_agg = aggregated_meta.get(AGGREGATED_PROXY_FILENAME)
        prev_agg_count = (
            int(prev_agg["count"])
            if (out_dir / AGGREGATED_PROXY_FILENAME).exists()
            and isinstance(prev_agg, dict)
            and isinstance(prev_agg.get("count"), int)
            else _inspect_snapshot_count(out_dir / AGGREGATED_PROXY_FILENAME)
        )
        if (
            prev_agg_count is not None
            and prev_agg_count >= MIN_SHRINK_FLOOR
            and agg_count < prev_agg_count * MIN_SHRINK_RATIO
        ):
            agg_reason = (
                f"{AGGREGATED_PROXY_FILENAME} shrunk from {prev_agg_count} to {agg_count} "
                f"(< {int(MIN_SHRINK_RATIO * 100)}% of previous snapshot; kept last-known-good)"
            )
            aggregated_meta[AGGREGATED_PROXY_FILENAME] = {
                **(prev_agg if isinstance(prev_agg, dict) else {}),
                "ok": False,
                "last_error": f"ShrinkGuardError: {agg_reason}",
                "last_attempt_at": _utcnow_iso(),
            }
            print(f"[WARN] tg_aggregated blocked by shrink guard: {agg_reason}", file=sys.stderr)
        else:
            _atomic_write(out_dir / AGGREGATED_PROXY_FILENAME, agg_bytes)
            aggregated_meta[AGGREGATED_PROXY_FILENAME] = {
                "ok": True,
                "updated_at": _utcnow_iso(),
                "count": agg_count,
                "feeds": list(ordered_payloads.keys()),
                "bytes": len(agg_bytes),
                "sha256": hashlib.sha256(agg_bytes).hexdigest(),
            }
            print(f"[OK] tg_aggregated: {AGGREGATED_PROXY_FILENAME}={agg_count} (from {', '.join(ordered_payloads)})")

    manifest: dict[str, object] = {
        "generated_at": _utcnow_iso(),
        "succeeded": succeeded,
        "failed": failed,
        "sources": results,
    }
    if aggregated_meta:
        manifest["aggregated"] = aggregated_meta
    _atomic_write(manifest_path, (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return manifest


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="feeds", help="Output directory for mirror files")
    parser.add_argument(
        "--sources",
        default=",".join(DEFAULT_SOURCES),
        help=f"Comma-separated sources (default excludes optional: {', '.join(sorted(OPTIONAL_SOURCES))}; available: {', '.join(SOURCES.keys())})",
    )
    parser.add_argument("--timeout", type=int, default=25, help="HTTP request timeout in seconds")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if every selected source fails")
    parser.add_argument(
        "--probe-tcp",
        action="store_true",
        help="Probe unique TCP (ip, port) endpoints on proxy-URI feeds and drop dead TCP endpoints",
    )
    parser.add_argument(
        "--probe-timeout",
        type=float,
        default=1.5,
        help="Per-endpoint TCP connect timeout in seconds when --probe-tcp is enabled (default: 1.5)",
    )
    parser.add_argument(
        "--probe-workers",
        type=int,
        default=48,
        help="Max concurrent worker threads for TCP liveness probing (default: 48)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.probe_timeout <= 0:
        parser.error("--probe-timeout must be > 0")
    if args.probe_workers < 1:
        parser.error("--probe-workers must be >= 1")

    selected = [s.strip() for s in args.sources.split(",") if s.strip()]
    unknown = [s for s in selected if s not in SOURCES]
    if unknown:
        parser.error(f"unknown sources: {', '.join(unknown)}")
    manifest = run_sync(
        Path(args.out),
        selected,
        timeout=args.timeout,
        probe_tcp=args.probe_tcp,
        probe_timeout=args.probe_timeout,
        probe_workers=args.probe_workers,
    )
    if args.strict and manifest["succeeded"] == 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
