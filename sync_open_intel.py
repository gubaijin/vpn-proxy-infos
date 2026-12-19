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
import random
import re
import shlex
import socket
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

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
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "114.114.114.114", "114.114.115.115", "223.5.5.5", "223.6.6.6",
    "119.29.29.29", "119.28.28.28", "180.76.76.76",
    "208.67.222.222", "208.67.220.220", "1.2.4.8", "210.2.4.8", "101.226.4.6",
    "1.2.3.4", "1.2.3.5", "4.3.2.1",
    "0.0.0.0", "255.255.255.255", "127.0.0.1",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:fe::9", "2400:3200::1", "2400:3200:baba::1",
    "::", "::1", "localhost",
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
    "gov.hk",
    "edu.hk",
    "gov.tw",
    "edu.tw",
    "gov.mo",
    "edu.mo",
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
    "126.com",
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
    "facebook.com",
    "fbcdn.net",
    "twitter.com",
    "x.com",
    "twimg.com",
})
_GFW_POISONED_SINKHOLE_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # Meta / Facebook
        "31.13.64.0/18",
        "31.13.24.0/21",
        "66.220.144.0/20",
        "69.63.176.0/20",
        "69.171.224.0/19",
        "157.240.0.0/16",
        "173.252.64.0/18",
        "179.60.192.0/22",
        "185.60.216.0/22",
        # Twitter / X
        "199.16.156.0/22",
        "199.59.148.0/22",
        "104.244.42.0/24",
        "192.133.77.0/24",
    )
)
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
        # Akamai CDN Anycast ranges
        "2.16.0.0/13",
        "23.32.0.0/11",
        "23.192.0.0/11",
        "104.64.0.0/10",
        "184.24.0.0/13",
        "184.50.0.0/15",
        "184.84.0.0/14",
        "2600:1400::/24",
        "2a02:26f0::/32",
        # Azure Front Door / Microsoft Edge Anycast
        "147.243.0.0/16",
        "2603:1061:2000::/36",
        # Google Front End / Cloud CDN Anycast
        "34.96.0.0/12",
        "34.112.0.0/12",
        "130.211.0.0/16",
        "2600:1901::/32",
        # Shopify Anycast CDN & Cloudflare BYOIP / WP Engine shared edge
        "23.227.38.0/24",
        "141.193.213.0/24",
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
    "clashgithub",
)
# Human-facing origin annotations for sources whose clean fetch URL differs from the site given by frontline.
SOURCE_METADATA: dict[str, dict[str, str]] = {
    "clashgithub": {
        "display_name": "clashgithub.com (free-nodes/v2rayfree)",
        "origin_url": "https://clashgithub.com/",
        "upstream_url": "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
        "note": "站内 .txt/.yml 当前失效或占位且正文 vless 受 Cloudflare 邮箱混淆影响，实际采集同源上游 free-nodes/v2rayfree/sub；建议以 pending（待审核）消费",
    },
}
AGGREGATED_PROXY_FILENAME = "tg_aggregated.json"


def _source_origins_meta(source_keys: Iterable[str]) -> dict[str, dict[str, str]]:
    origins: dict[str, dict[str, str]] = {}
    for key in sorted(set(source_keys)):
        meta = SOURCE_METADATA.get(key)
        if meta:
            origins[key] = {
                k: meta[k] for k in ("display_name", "origin_url", "upstream_url") if k in meta
            }
    return origins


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


def _is_forbidden_node_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    if ip_str in _PLACEHOLDER_SERVERS:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if str(addr) in _PLACEHOLDER_SERVERS:
        return True
    if addr.version == 4 and any(addr in net for net in _GFW_POISONED_SINKHOLE_NETWORKS):
        return True
    return False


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
        if not ip or _is_forbidden_node_ip(ip) or _is_shared_cdn_ip(ip):
            continue
        if port_num is not None:
            entry = f"[{ip}]:{port_num}" if ":" in ip else f"{ip}:{port_num}"
        else:
            entry = ip
        if ip not in seen:
            seen.add(ip)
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
    seen_ips: set[str] = set()
    nodes = []
    for rec in rows:
        ip = _public_ip(rec.get("IP", ""))
        if not ip or ip in seen_ips or _is_forbidden_node_ip(ip) or _is_shared_cdn_ip(ip):
            continue
        ep = _openvpn_endpoint(rec.get("OpenVPN_ConfigData_Base64", ""), ip)
        if not ep:
            continue
        seen_ips.add(ip)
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
            if not ip or ip in seen or _is_forbidden_node_ip(ip) or _is_shared_cdn_ip(ip):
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


_DNS_CACHE_LOCK = threading.Lock()
_PROBE_CACHE_LOCK = threading.Lock()
_GITHUB_RATE_LOCK = threading.Lock()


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
        if cache is not None:
            with _DNS_CACHE_LOCK:
                if dom in cache:
                    results[dom] = cache[dom]
                    continue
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
                    with _DNS_CACHE_LOCK:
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
    mark_incomplete_false: bool = True,
) -> dict[tuple[str, int], bool]:
    unique_eps = sorted(set(endpoints))
    if not unique_eps:
        return {}
    results: dict[tuple[str, int], bool] = {}
    missing: list[tuple[str, int]] = []
    for ep in unique_eps:
        if cache is not None:
            with _PROBE_CACHE_LOCK:
                if ep in cache:
                    results[ep] = cache[ep]
                    continue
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
                    with _PROBE_CACHE_LOCK:
                        cache[ep] = alive
        for fut in pending:
            ep = future_map[fut]
            if mark_incomplete_false:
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
    if not ip_str or _is_forbidden_node_ip(ip_str):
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


def _proxy_candidate_rank(
    key: tuple[str, int, str, str],
    server: str,
    hit_count: int,
    liveness: str | None = None,
) -> tuple[int, int, int, int, str, str, str]:
    """Deterministic rank (smaller wins) when collapsing multiple endpoints for the same IP."""
    ip_str, port, protocol, transport = key
    liveness_rank = 0 if liveness == "tcp_alive" else (1 if liveness else 2)
    server_rank = 0 if server != ip_str else 1
    return (liveness_rank, server_rank, -hit_count, port, protocol, transport, server)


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
            if _is_forbidden_node_ip(server):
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
            if _is_forbidden_node_ip(ip_str):
                rejected += 1
                continue
            if _is_shared_cdn_ip(ip_str):
                filtered_cdn += 1
                continue
            key = (ip_str, port, protocol, transport)
            hit_counts[key] += 1
            prev = dedup.get(key)
            if prev is None or (server != ip_str and (prev == ip_str or server < prev)):
                dedup[key] = server

    filtered_dead_tcp = 0
    selected_items = sorted(dedup.items())
    candidates: list[tuple[tuple[str, int, str, str], str, str | None]] = []
    if probe_tcp:
        tcp_pairs = sorted({(ip_str, port) for (ip_str, port, _, transport) in dedup if transport == "tcp"})
        probe_results = _probe_tcp_endpoints_batch(
            tcp_pairs,
            timeout=probe_timeout,
            max_workers=probe_workers,
            cache=probe_cache,
        )
        for key, server in selected_items:
            ip_str, port, protocol, transport = key
            if transport == "tcp":
                if not probe_results.get((ip_str, port), False):
                    filtered_dead_tcp += 1
                    continue
                liveness = "tcp_alive"
            else:
                liveness = "unprobed_udp"
            candidates.append((key, server, liveness))
    else:
        candidates = [(key, server, None) for key, server in selected_items]

    # Collapse to at most 1 representative record per unique public IP.
    by_ip: dict[str, tuple[tuple[str, int, str, str], str, str | None]] = {}
    ip_hits: Counter[str] = Counter()
    for key, server, liveness in candidates:
        ip_str = key[0]
        ep_hits = hit_counts[key]
        ip_hits[ip_str] += ep_hits
        prev_choice = by_ip.get(ip_str)
        if prev_choice is None:
            by_ip[ip_str] = (key, server, liveness)
        else:
            prev_key, prev_server, prev_liveness = prev_choice
            if _proxy_candidate_rank(key, server, ep_hits, liveness) < _proxy_candidate_rank(
                prev_key, prev_server, hit_counts[prev_key], prev_liveness
            ):
                by_ip[ip_str] = (key, server, liveness)

    deduped_same_ip = len(candidates) - len(by_ip)
    collapsed_items = sorted(by_ip.values(), key=lambda item: item[0])
    if max_nodes is not None and len(collapsed_items) > max_nodes:
        collapsed_items.sort(key=lambda item: (-ip_hits[item[0][0]], item[0]))
        collapsed_items = sorted(collapsed_items[:max_nodes], key=lambda item: item[0])

    if probe_tcp:
        nodes: list[dict[str, object]] = [
            {
                "ip": ip_str,
                "port": port,
                "protocol": protocol,
                "transport": transport,
                "server": server,
                "liveness": liveness,
            }
            for (ip_str, port, protocol, transport), server, liveness in collapsed_items
        ]
    else:
        nodes = [
            {
                "ip": ip_str,
                "port": port,
                "protocol": protocol,
                "transport": transport,
                "server": server,
            }
            for (ip_str, port, protocol, transport), server, _liveness in collapsed_items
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
        "deduped_same_ip": deduped_same_ip,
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
    compact: bool = False,
    extra_meta: dict[str, object] | None = None,
) -> tuple[bytes, int]:
    """Serialize proxy feed payload to UTF-8 JSON while staying strictly below max_bytes."""
    doc_stats = dict(stats)
    doc_stats["total_nodes"] = len(nodes)
    updated_at = _utcnow_iso()
    envelope_meta = dict(extra_meta) if extra_meta else {}
    if not compact:
        payload = (
            json.dumps(
                {"source": source_name, **envelope_meta, "updated_at": updated_at, "stats": doc_stats, "nodes": nodes},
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
            {"source": source_name, **envelope_meta, "updated_at": updated_at, "stats": doc_stats, "nodes": compact_nodes},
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
        if "unique_nodes" in doc_stats:
            doc_stats["unique_nodes"] = len(compact_nodes)
            doc_stats["corroborated_nodes"] = sum(
                1 for item in compact_nodes if int(item.get("source_count") or 0) >= 2
            )
            doc_stats["max_source_count"] = max(
                (int(item.get("source_count") or 0) for item in compact_nodes),
                default=0,
            )
        payload = (
            json.dumps(
                {"source": source_name, **envelope_meta, "updated_at": updated_at, "stats": doc_stats, "nodes": compact_nodes},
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

    payload, count = _serialize_proxy_json(
        source_name,
        nodes,
        stats,
        extra_meta=SOURCE_METADATA.get(source_name),
    )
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
    max_bytes: int = MAX_FETCH_BYTES,
) -> tuple[bytes, int]:
    """Merge nodes from multiple proxy aggregator feeds by unique IP with cross-source corroboration metadata."""
    merged: dict[str, dict[str, object]] = {}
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
            liveness_raw = rec.get("liveness")
            liveness = str(liveness_raw).strip() if isinstance(liveness_raw, str) and liveness_raw.strip() else None
            if not ip_str or port is None or not protocol or transport not in ("tcp", "udp"):
                continue
            total_input_nodes += 1
            bucket = merged.get(ip_str)
            if bucket is None:
                bucket = {
                    "sources": {source_name},
                    "endpoints": {},
                }
                merged[ip_str] = bucket
            else:
                src_set = bucket["sources"]
                if isinstance(src_set, set):
                    src_set.add(source_name)

            ep_key = (port, protocol, transport)
            endpoints = bucket["endpoints"]
            assert isinstance(endpoints, dict)
            ep_meta = endpoints.get(ep_key)
            if ep_meta is None:
                endpoints[ep_key] = {
                    "server": server,
                    "sources": {source_name},
                    "liveness": liveness,
                }
            else:
                prev_srv = str(ep_meta["server"])
                if server != ip_str and (prev_srv == ip_str or server < prev_srv):
                    ep_meta["server"] = server
                ep_sources = ep_meta["sources"]
                if isinstance(ep_sources, set):
                    ep_sources.add(source_name)
                if liveness == "tcp_alive" or (liveness and not ep_meta.get("liveness")):
                    ep_meta["liveness"] = liveness

    ranked_items: list[dict[str, object]] = []
    for ip_str, meta in merged.items():
        sources_sorted = sorted(meta["sources"]) if isinstance(meta["sources"], set) else []
        endpoints = meta["endpoints"]
        assert isinstance(endpoints, dict)
        best_choice: tuple[tuple[int, int, int, int, str, str, str], int, str, str, str, str | None] | None = None
        for (port, protocol, transport), ep_meta in endpoints.items():
            ep_server = str(ep_meta["server"])
            ep_sources = ep_meta["sources"]
            ep_hits = len(ep_sources) if isinstance(ep_sources, set) else 1
            ep_liveness = ep_meta.get("liveness")
            ep_liveness_str = str(ep_liveness) if isinstance(ep_liveness, str) and ep_liveness else None
            rank = _proxy_candidate_rank((ip_str, port, protocol, transport), ep_server, ep_hits, ep_liveness_str)
            if best_choice is None or rank < best_choice[0]:
                best_choice = (rank, port, protocol, transport, ep_server, ep_liveness_str)
        assert best_choice is not None
        _, port, protocol, transport, rep_server, rep_liveness = best_choice
        node_out: dict[str, object] = {
            "ip": ip_str,
            "port": port,
            "protocol": protocol,
            "transport": transport,
            "server": rep_server,
            "source_count": len(sources_sorted),
            "sources": sources_sorted,
        }
        if rep_liveness:
            node_out["liveness"] = rep_liveness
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
    agg_stats: dict[str, object] = {
        "feeds_succeeded": active_feeds,
        "feed_count": len(active_feeds),
        "total_input_nodes": total_input_nodes,
        "unique_nodes": len(ranked_items),
        "corroborated_nodes": corroborated,
        "max_source_count": max((int(item["source_count"]) for item in ranked_items), default=0),
        "probe_tcp": bool(probe_tcp),
    }
    origins = _source_origins_meta(active_feeds)
    return _serialize_proxy_json(
        "tg_aggregated",
        ranked_items,
        agg_stats,
        max_bytes=max_bytes,
        extra_meta={"source_origins": origins} if origins else None,
    )


# ---------------------------------------------------------------------------
# Multi-format Recursive Extractor & Automated Multi-Channel Discovery
# ---------------------------------------------------------------------------

DISCOVERY_STATE_FILENAME = "discovery_state.json"
DISCOVERY_CACHE_FILENAME = "discovery_cache.json"
IP_PERSISTENCE_FILENAME = "ip_persistence.json"
AUTO_DISCOVERED_ALL_FILENAME = "auto_discovered_all.json"
AUTO_VERIFIED_FORMAL_FILENAME = "auto_verified_formal.json"
AUTO_PENDING_DELTA_FILENAME = "auto_pending_delta.json"
AUTO_DISCOVERED_MAX_NODES = 45_000
AUTO_VERIFIED_MAX_NODES = 35_000
AUTO_PENDING_DELTA_MAX_NODES = 35_000
AUTO_OUTPUT_MAX_BYTES = int(9.5 * 1024 * 1024)
MAX_DISCOVERY_SOURCES = 8000
MAX_DISCOVERY_DEPTH = 3
MAX_FILES_PER_REPO = 6
MAX_BLOB_BYTES = 5 * 1024 * 1024
MAX_BASE64_DEPTH = 3
POISON_RATIO_THRESHOLD = 0.05
POISON_MIN_COUNT = 10
AUTO_PROBE_MAX_ENDPOINTS = 4500
AUTO_PROBE_MAX_SECONDS = 55.0
AUTO_PROBE_TIMEOUT = 1.2
AUTO_PROBE_WORKERS = 64
MAX_PERSISTENCE_IPS = 150_000
PERSISTENCE_PROMOTE_MIN_RUNS = 3
PERSISTENCE_PROMOTE_MIN_HOURS = 24.0
FIXED_DELTA_EXCLUDE_SOURCES: tuple[str, ...] = (
    "tor_nodes",
    "tor_exit",
    "goida_proxies",
    "vpngate",
    "mullvad",
    "protonvpn",
    "nordvpn",
    "ivpn",
    "windscribe",
    "surfshark",
    "pia",
    "airvpn",
    "ovpn",
    "riseupvpn",
    "x4bnet_vpn_ipv4",
    "firehol_socks",
    "firehol_sslproxies",
    "thespeedx_socks5",
    "tgparse",
)

TELEGRAM_SEED_CHANNELS: tuple[str, ...] = (
    "v2rayfree",
    "freev2raym",
    "v2rayng_org",
    "v2ray_configs_pool",
    "FreeV2rays",
    "freenode",
    "clashnode",
    "v2ray_free_conf",
    "PrivateVPNs",
    "DirectVPN",
    "ProxyMTProto",
    "v2ray_configs_free",
    "ShadowsocksM",
    "OutlineVpnOfficial",
    "V2rayNGn",
    "free_proxy_001",
    "v2rayng_vpnrog",
    "v2ray_outlineir",
    "v2rayng_fast",
    "free_v2rayyy",
    "vmessorg",
    "V2ray_Alpha",
    "v2rayngcloud",
    "v2rayng_fa2",
    "v2rayng_city",
    "free4allVPN",
    "ConfigsHUB",
    "v2ray_swhil",
    "v2rayng_v",
    "Outline_Vpn",
    "Hope_Net",
    "VlessConfig",
    "v2ray_collector",
    "FreeSSR",
    "clash_free",
    "free_clash_nodes",
    "v2ray_sub",
    "DailyV2RY",
    "v2rayng_vpnn",
)

# Keep each query <= 5 boolean operators (AND/OR/NOT) per GitHub Search API rules.
GITHUB_DISCOVERY_QUERIES: tuple[tuple[str, int], ...] = (
    ("v2ray free", 14),
    ("clash free node", 14),
    ("sing-box free OR sub", 21),
    ("hysteria2 free OR sub", 30),
    ("vless reality free", 21),
    ("免费节点 clash", 21),
    ("公益节点", 30),
    ("免费订阅 v2ray OR clash", 21),
    ("topic:v2ray-configs", 30),
    ("topic:free-proxy", 30),
    ("topic:clash-config", 30),
    ("topic:free-nodes", 30),
    ("topic:v2ray-sub", 30),
    ("shadowsocks free sub", 30),
    ("free-nodes OR freenode clash", 21),
    ("socks5 proxy list free", 14),
    ("wireguard config free OR wg", 30),
    ("openvpn ovpn free OR config", 30),
    ("mihomo OR clash-meta free node", 21),
    ("topic:socks5-proxy", 30),
    ("topic:wireguard-config", 30),
    ("topic:openvpn-configs", 30),
)

_SKIP_DISCOVERY_REPOS = frozenset({
    "gubaijin/vpn-proxy-infos",
    "barry-far/v2ray-configs",
    "mahdibland/v2rayaggregator",
    "epodonios/v2ray-configs",
    "ripaojiedian/freenode",
    "aiboboxx/v2rayfree",
    "free-nodes/v2rayfree",
    "surfboardv2ray/tgparse",
    "secops-institute/tor-ip-addresses",
    "joe12387/open-source-vpn-ip-lists",
    "x4bnet/lists_vpn",
    "firehol/blocklist-ipsets",
    "thespeedx/proxy-list",
    "tn3w/protonvpn-ips",
})

OFFICIAL_STRUCTURED_DISCOVERY_SEEDS: tuple[tuple[str, str, str], ...] = (
    ("web:tor_onionoo", "official_api", "https://onionoo.torproject.org/summary?type=relay&running=true"),
    ("web:ivpn_official", "official_api", "https://api.ivpn.net/v5/servers.json"),
    ("web:surfshark_official", "official_api", "https://api.surfshark.com/v4/server/clusters"),
)

MULTI_PLATFORM_DISCOVERY_SEEDS: tuple[tuple[str, str, str], ...] = (
    ("gh:hookzof/socks5_list:proxy.txt", "github_raw", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"),
    ("gh:monosans/proxy-list:proxies/socks5.txt", "github_raw", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
    ("gh:proxifly/free-proxy-list:proxies/protocols/socks5/data.txt", "github_raw", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt"),
    ("gh:peasoft/nomorewalls:list.txt", "github_raw", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt"),
    ("gh:yebekhe/tvc:subscriptions/xray/normal/mix", "github_raw", "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/mix"),
    ("gh:soroushmirzaei/telegram-configs-collector:protocols/vless", "github_raw", "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless"),
    ("gh:au1rxx/free-vpn-subscriptions:output/v2ray-base64.txt", "github_raw", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"),
    ("gh:au1rxx/free-vpn-subscriptions:output/all-verified/v2ray-base64-0001.txt", "github_raw", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0001.txt"),
    ("gh:au1rxx/free-vpn-subscriptions:output/all-verified/v2ray-base64-0002.txt", "github_raw", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0002.txt"),
    ("gh:au1rxx/free-vpn-subscriptions:output/all-verified/v2ray-base64-0003.txt", "github_raw", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0003.txt"),
    ("gh:au1rxx/free-vpn-subscriptions:output/all-verified/v2ray-base64-0004.txt", "github_raw", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0004.txt"),
    ("gh:au1rxx/free-vpn-subscriptions:output/all-verified/v2ray-base64-0005.txt", "github_raw", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/all-verified/v2ray-base64-0005.txt"),
    ("gh:passionsu-su/free-nodes:v2ray/all.txt", "github_raw", "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/v2ray/all.txt"),
    ("gh:sunmiao4458/free-proxy-airport:output/clash.yaml", "github_raw", "https://raw.githubusercontent.com/sunmiao4458/free-proxy-airport/main/output/clash.yaml"),
    ("gh:ermaozi/get_subscribe:subscribe/v2ray.txt", "github_raw", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
    ("gh:snakem982/proxypool:source/v2ray-2.txt", "github_raw", "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt"),
    ("gh:haiwanai/free-nodes:sub.txt", "github_raw", "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.txt"),
)

_GITHUB_TREE_INCLUDE_RE = re.compile(
    r"(?:^|/)(?:sub|node|nodes|clash|mihomo|sing-?box|v2ray|xray|mix|mixed|all|free|proxy|proxies|vless|vmess|trojan|hy2|hysteria|ss|ssr|eternity|socks|socks5|wg|wireguard|ovpn|openvpn)"
    r"[^/]*?(?:\.(?:txt|ya?ml|json|conf|ovpn|sub|list))?$|^(?:sub|v2|nodes|mixed|Eternity)$",
    re.IGNORECASE,
)
_GITHUB_TREE_EXCLUDE_RE = re.compile(
    r"(?:^|/)(?:white[-_]|26\.txt$|rule-?provider|rulesets?|geosite|geoip|readme|license|changelog|\.github(?!/workflows)|docs/|assets/|images?/|screenshots?/)"
    r"|\.(?:srs|mrs|png|jpe?g|gif|svg|webp|ico|pdf|zip|tar|gz|exe|apk|dmg|md|py|js|ts|go|rs|sh)$",
    re.IGNORECASE,
)
_PROXY_URI_FIND_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls|wireguard|wg|socks5h|socks5|socks)://[^\s<>\"'`\u3000-\u303f\uff00-\uffef]+",
    re.IGNORECASE,
)
_HTTP_URL_FIND_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_TG_HANDLE_RE = re.compile(r"(?:https?://)?(?:t|telegram)\.me/(?:s/)?([A-Za-z0-9_]{5,32})(?:/(\d+))?", re.IGNORECASE)
_TG_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_.-])@([A-Za-z][A-Za-z0-9_]{4,31})\b")
_TG_EXCLUDED_HANDLES = frozenset({
    "addstickers", "joinchat", "share", "proxy", "socks", "iv", "login", "setlanguage", "bg", "addtheme", "contact",
})
_TG_PROXY_KEYWORD_RE = re.compile(
    r"(?:vless|vmess|trojan|clash|mihomo|sing-?box|hysteria|hy2|tuic|wireguard|shadowsocks|ssr|sub|订阅|节点|代理|免费|vpn|proxy|config)",
    re.IGNORECASE,
)
_EXCLUDED_NON_PROXY_DOMAINS = frozenset({
    "github.com", "avatars.githubusercontent.com", "user-images.githubusercontent.com",
    "shields.io", "img.shields.io", "badge.fury.io", "t.me", "telegram.me", "telegram.org",
    "youtube.com", "youtu.be", "twitter.com", "x.com", "facebook.com", "instagram.com",
    "reddit.com", "discord.gg", "discord.com", "wikipedia.org", "cloudflare.com",
    "microsoft.com", "apple.com", "google.com", "baidu.com", "qq.com", "bilibili.com",
    "gnu.org", "opensource.org", "creativecommons.org", "w3.org",
})
_RULE_PROVIDER_URL_RE = re.compile(
    r"(?:rule-?provider|ruleset|geosite|geoip|direct|reject|apple|google|china|lan|private|\.srs$|\.mrs$)",
    re.IGNORECASE,
)
_CAPTCHA_MARKER_RE = re.compile(
    r"(?:cf-turnstile|g-recaptcha|hcaptcha|just a moment\.\.\.|attention required!\s*\|\s*cloudflare|challenge-platform)",
    re.IGNORECASE,
)
_FENCED_BLOCK_RE = re.compile(r"```[A-Za-z0-9_-]*\s*\n(.*?)```", re.DOTALL)
_DATED_FEED_LINK_RE = re.compile(
    r"(?:\.(?:ya?ml|txt|json|sub|conf|ovpn|xml)(?:\?|$)|/\d{6,8}\.|/(?:sub|feed|rss|atom)(?:\?|/|$)|subscribe|sitemap)",
    re.IGNORECASE,
)


def _http_get_conditional(
    url: str,
    *,
    timeout: int = 25,
    etag: str | None = None,
    last_modified: str | None = None,
    headers: dict[str, str] | None = None,
    max_bytes: int = MAX_BLOB_BYTES,
) -> tuple[int, bytes | None, dict[str, str]]:
    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, text/html, application/xml, text/xml, */*",
    }
    if etag:
        req_headers["If-None-Match"] = etag
    if last_modified:
        req_headers["If-Modified-Since"] = last_modified
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()} if resp.headers else {}
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError(f"response exceeds {max_bytes} bytes")
            return status, data, resp_headers
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        if exc.code == 304:
            return 304, None, resp_headers
        raise


def _github_api_get_json(
    url: str,
    *,
    timeout: int = 25,
    rate_state: dict[str, int] | None = None,
    min_remaining: int = 10,
) -> tuple[object, dict[str, str]]:
    if rate_state is not None:
        with _GITHUB_RATE_LOCK:
            low = rate_state.get("remaining", 999) < min_remaining
        if low:
            raise ValueError("github_rate_limit_low")
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    status, body, resp_headers = _http_get_conditional(url, timeout=timeout, headers=headers, max_bytes=MAX_FETCH_BYTES)
    if rate_state is not None and "x-ratelimit-remaining" in resp_headers:
        try:
            rem = int(resp_headers["x-ratelimit-remaining"])
            with _GITHUB_RATE_LOCK:
                rate_state["remaining"] = rem
        except ValueError:
            pass
    if body is None or status == 304:
        return {}, resp_headers
    return json.loads(body.decode("utf-8-sig")), resp_headers


def _looks_structured_text(text: str) -> bool:
    stripped = text.lstrip()
    if not stripped:
        return True
    if "://" in text or _has_clash_proxies_section(text):
        return True
    if stripped.startswith(("{", "[")) and ('"outbounds"' in text or '"servers"' in text or '"proxies"' in text):
        return True
    if "[Peer]" in text and "Endpoint" in text:
        return True
    if re.search(r"(?m)^\s*remote\s+\S+", text):
        return True
    if stripped.startswith("<") and any(tag in stripped[:512].lower() for tag in ("<rss", "<feed", "<urlset", "<html", "<!doctype")):
        return True
    return False


def _unwrap_base64_layers(body: bytes, max_depth: int = MAX_BASE64_DEPTH) -> str:
    text = body.decode("utf-8-sig", errors="replace").strip()
    for _ in range(max_depth):
        if not text or _looks_structured_text(text):
            break
        compact = re.sub(r"\s+", "", text)
        if len(compact) < 12 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
            break
        try:
            decoded = _decode_base64_flex(compact.encode("ascii")).decode("utf-8-sig", errors="strict").strip()
        except (ValueError, UnicodeError, binascii.Error):
            break
        if not decoded or decoded == text:
            break
        text = decoded
    return text


def _is_poisoned_or_bogon_reason(host_raw: object) -> bool:
    if not isinstance(host_raw, str):
        return False
    clean = host_raw.strip().strip("[]")
    if not clean:
        return False
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return _is_poisoned_server_domain(clean)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if _is_forbidden_node_ip(str(addr)):
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return True
    return False


def _parse_singbox_outbounds(obj: dict) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int] | None:
    outbounds = obj.get("outbounds")
    if not isinstance(outbounds, list):
        return None
    # Distinguish Sing-box (flat `type` + `server`/`server_port` or `peers`) vs Xray (`protocol` + `settings`)
    is_singbox = any(
        isinstance(ob, dict) and ("server" in ob or "peers" in ob or ob.get("type") in {"direct", "block", "dns", "selector", "urltest"})
        for ob in outbounds
    )
    if not is_singbox:
        return None
    skip_types = {"direct", "block", "dns", "selector", "urltest"}
    parsed: list[tuple[str, bool, int, str, str]] = []
    raw_count = rejected = poison_count = 0
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        raw_type = str(ob.get("type") or "").strip().lower()
        if raw_type in skip_types:
            continue
        if raw_type == "wireguard" and isinstance(ob.get("peers"), list):
            for peer in ob["peers"]:
                if not isinstance(peer, dict):
                    continue
                raw_count += 1
                srv, prt = peer.get("server"), peer.get("server_port")
                ep = _normalize_server_endpoint(srv, prt, "wireguard", "udp")
                if ep is None:
                    rejected += 1
                    if _is_poisoned_or_bogon_reason(srv):
                        poison_count += 1
                else:
                    parsed.append(ep)
            continue
        protocol = _YAML_PROTOCOL_ALIASES.get(raw_type, raw_type)
        if protocol == "shadowtls":
            protocol = "anytls"
        if protocol not in (_TCP_PROTOCOLS | _YAML_EXTRA_TCP_PROTOCOLS | _UDP_PROTOCOLS):
            continue
        raw_count += 1
        transport = "udp" if protocol in _UDP_PROTOCOLS else "tcp"
        tr_obj = ob.get("transport")
        if isinstance(tr_obj, dict) and protocol in ("vmess", "vless"):
            if str(tr_obj.get("type") or "").strip().lower() in ("quic", "kcp"):
                transport = "udp"
        srv = ob.get("server")
        prt = ob.get("server_port")
        ep = _normalize_server_endpoint(srv, prt, protocol, transport)
        if ep is None:
            rejected += 1
            if _is_poisoned_or_bogon_reason(srv):
                poison_count += 1
        else:
            parsed.append(ep)
    return parsed, raw_count, rejected, poison_count


def _parse_xray_outbounds(obj: dict) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int] | None:
    outbounds = obj.get("outbounds")
    if not isinstance(outbounds, list):
        return None
    skip_protocols = {"freedom", "blackhole", "dns"}
    parsed: list[tuple[str, bool, int, str, str]] = []
    raw_count = rejected = poison_count = 0
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        raw_proto = str(ob.get("protocol") or "").strip().lower()
        if not raw_proto or raw_proto in skip_protocols:
            continue
        protocol = _YAML_PROTOCOL_ALIASES.get(raw_proto, raw_proto)
        if protocol not in (_TCP_PROTOCOLS | _YAML_EXTRA_TCP_PROTOCOLS | _UDP_PROTOCOLS):
            continue
        settings = ob.get("settings")
        if not isinstance(settings, dict):
            continue
        stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
        net_type = str(stream.get("network") or "").strip().lower()
        transport = "udp" if protocol in _UDP_PROTOCOLS or (protocol in ("vmess", "vless") and net_type in ("quic", "kcp")) else "tcp"
        for list_key in ("vnext", "servers"):
            items = settings.get(list_key)
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                raw_count += 1
                srv = item.get("address") or item.get("server")
                prt = item.get("port")
                ep = _normalize_server_endpoint(srv, prt, protocol, transport)
                if ep is None:
                    rejected += 1
                    if _is_poisoned_or_bogon_reason(srv):
                        poison_count += 1
                else:
                    parsed.append(ep)
    if raw_count == 0 and not parsed:
        return None
    return parsed, raw_count, rejected, poison_count


def _parse_sip008_json(obj: dict) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int] | None:
    servers = obj.get("servers")
    if not isinstance(servers, list):
        return None
    parsed: list[tuple[str, bool, int, str, str]] = []
    raw_count = rejected = poison_count = 0
    for srv_obj in servers:
        if not isinstance(srv_obj, dict):
            continue
        raw_count += 1
        srv = srv_obj.get("server")
        prt = srv_obj.get("server_port")
        ep = _normalize_server_endpoint(srv, prt, "ss", "tcp")
        if ep is None:
            rejected += 1
            if _is_poisoned_or_bogon_reason(srv):
                poison_count += 1
        else:
            parsed.append(ep)
    return parsed, raw_count, rejected, poison_count


def _parse_wireguard_conf(text: str) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int] | None:
    if "[Peer]" not in text or "Endpoint" not in text:
        return None
    parsed: list[tuple[str, bool, int, str, str]] = []
    raw_count = rejected = poison_count = 0
    in_peer = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_peer = line.lower() == "[peer]"
            continue
        if in_peer and "=" in line:
            key, _, val = line.partition("=")
            if key.strip().lower() == "endpoint":
                raw_count += 1
                hp = _split_authority_host_port(val.strip())
                if hp is None:
                    rejected += 1
                else:
                    ep = _normalize_server_endpoint(hp[0], hp[1], "wireguard", "udp")
                    if ep is None:
                        rejected += 1
                        if _is_poisoned_or_bogon_reason(hp[0]):
                            poison_count += 1
                    else:
                        parsed.append(ep)
    return (parsed, raw_count, rejected, poison_count) if raw_count > 0 else None


def _parse_ovpn_config(text: str) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int] | None:
    if not re.search(r"(?m)^\s*remote\s+\S+", text):
        return None
    protocol = "udp"
    remotes: list[tuple[str, int, str | None]] = []
    inline = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if inline:
            if line == f"</{inline}>":
                inline = ""
            continue
        tag = re.fullmatch(r"<([A-Za-z0-9_-]+)>", line)
        if tag:
            inline = tag[1]
            continue
        try:
            parts = shlex.split(line, comments=True)
        except ValueError:
            continue
        if not parts:
            continue
        cmd = parts[0].lower()
        if cmd == "proto" and len(parts) >= 2:
            p = parts[1].lower()
            protocol = "tcp" if p.startswith("tcp") else "udp"
        elif cmd == "remote" and len(parts) >= 2:
            if len(remotes) >= 8:
                continue
            host_val = parts[1]
            port_val = _parse_port(parts[2]) if len(parts) >= 3 else 1194
            if port_val is None:
                port_val = 1194
            r_proto = None
            if len(parts) >= 4:
                rp = parts[3].lower()
                r_proto = "tcp" if rp.startswith("tcp") else ("udp" if rp.startswith("udp") else None)
            remotes.append((host_val, port_val, r_proto))
    if not remotes:
        return None
    parsed: list[tuple[str, bool, int, str, str]] = []
    raw_count = rejected = poison_count = 0
    for host_val, port_val, r_proto in remotes:
        raw_count += 1
        ep = _normalize_server_endpoint(host_val, port_val, "openvpn", r_proto or protocol)
        if ep is None:
            rejected += 1
            if _is_poisoned_or_bogon_reason(host_val):
                poison_count += 1
        else:
            parsed.append(ep)
    return parsed, raw_count, rejected, poison_count


def _clean_extracted_uri(raw_uri: str) -> str:
    uri = html.unescape(raw_uri).strip()
    while uri and uri[-1] in ("'", '"', "`", ",", ";", ")", "]", "}", "<", ">"):
        uri = uri[:-1]
    return uri


def _extract_mixed_text_entries(text: str) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int]:
    """Scan mixed text/Markdown/HTML + fenced code blocks for proxy URIs and Clash/JSON configs."""
    parsed: list[tuple[str, bool, int, str, str]] = []
    raw_count = rejected = poison_count = 0
    unescaped = html.unescape(text)

    for block_match in _FENCED_BLOCK_RE.finditer(unescaped):
        block = block_match.group(1).strip()
        if not block:
            continue
        if _has_clash_proxies_section(block):
            b_entries, b_raw, b_rej = _parse_clash_yaml_proxies(block)
            parsed.extend(b_entries)
            raw_count += b_raw
            rejected += b_rej
        elif block.lstrip().startswith("{"):
            try:
                obj = json.loads(block)
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict):
                res = _parse_singbox_outbounds(obj) or _parse_xray_outbounds(obj) or _parse_sip008_json(obj)
                if res is not None:
                    b_entries, b_raw, b_rej, b_pois = res
                    parsed.extend(b_entries)
                    raw_count += b_raw
                    rejected += b_rej
                    poison_count += b_pois

    seen_uris: set[str] = set()
    for m in _PROXY_URI_FIND_RE.finditer(unescaped):
        uri = _clean_extracted_uri(m.group(0))
        if not uri or uri in seen_uris:
            continue
        seen_uris.add(uri)
        raw_count += 1
        ep = _parse_proxy_uri(uri)
        if ep is None:
            rejected += 1
            scheme_body = uri.partition("://")[2].partition("#")[0].partition("?")[0]
            hp = _split_authority_host_port(scheme_body)
            if hp and _is_poisoned_or_bogon_reason(hp[0]):
                poison_count += 1
        else:
            parsed.append(ep)

    return parsed, raw_count, rejected, poison_count


_PLAIN_IP_PORT_RE = re.compile(r"^(?:\[([^\]]+)\]|([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)):([0-9]{1,5})$")


def _parse_plain_ip_port_lines(text: str) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int] | None:
    """Parse plain `ip:port` proxy lists (e.g. SOCKS5 lists) when >= 5 lines and >= 60% valid."""
    stripped = text.lstrip()
    if not stripped or stripped.startswith("<") or "://" in text:
        return None
    parsed: list[tuple[str, bool, int, str, str]] = []
    raw_count = rejected = poison_count = 0
    for raw_line in text.splitlines()[:50_000]:
        line = raw_line.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        for marker in ("#", ";"):
            if marker in line:
                line = line.split(marker, 1)[0].strip()
        if not line:
            continue
        raw_count += 1
        m = _PLAIN_IP_PORT_RE.fullmatch(line)
        if not m:
            rejected += 1
            continue
        host = m.group(1) or m.group(2)
        port_str = m.group(3)
        ep = _normalize_server_endpoint(host, port_str, "socks5", "tcp")
        if ep is None:
            rejected += 1
            if _is_poisoned_or_bogon_reason(host):
                poison_count += 1
        else:
            parsed.append(ep)
    if raw_count < 5 or len(parsed) < raw_count * 0.6:
        return None
    return parsed, raw_count, rejected, poison_count


def _extract_entries_from_any_payload(body: bytes) -> tuple[list[tuple[str, bool, int, str, str]], int, int, int]:
    """Extract credential-free proxy endpoints from Base64/YAML/Sing-box/Xray/SIP008/WG/OVPN/mixed text."""
    text = _unwrap_base64_layers(body)
    if not text:
        return [], 0, 0, 0
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            if isinstance(obj.get("proxies"), list):
                p_entries, p_raw, p_rej = _parse_clash_yaml_proxies(text)
                return p_entries, p_raw, p_rej, 0
            res = _parse_singbox_outbounds(obj) or _parse_xray_outbounds(obj) or _parse_sip008_json(obj)
            if res is not None:
                return res
    if _has_clash_proxies_section(text):
        p_entries, p_raw, p_rej = _parse_clash_yaml_proxies(text)
        return p_entries, p_raw, p_rej, 0
    wg_res = _parse_wireguard_conf(text)
    if wg_res is not None:
        return wg_res
    ovpn_res = _parse_ovpn_config(text)
    if ovpn_res is not None:
        return ovpn_res
    mixed_res = _extract_mixed_text_entries(text)
    if mixed_res[0] or mixed_res[1] > 0:
        return mixed_res
    ip_port_res = _parse_plain_ip_port_lines(text)
    if ip_port_res is not None:
        return ip_port_res
    return mixed_res


def _normalize_any_proxy_payload(
    body: bytes,
    *,
    exclude_web_ports: bool = False,
    dns_max_seconds: float = 25.0,
    dns_max_workers: int = 24,
    dns_max_domains: int | None = 1000,
    max_nodes: int | None = 10_000,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    parsed_entries, raw_count, rejected, poison_count = _extract_entries_from_any_payload(body)
    if not parsed_entries and raw_count == 0:
        return [], {"raw_lines": 0, "parsed_uris": 0, "rejected": 0, "poison_count": 0, "total_nodes": 0}
    nodes, stats = _normalize_parsed_proxy_entries(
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
    stats["poison_count"] = poison_count
    return nodes, stats


def _unwrap_subconverter_urls(url: str) -> list[str]:
    """If URL is a subconverter endpoint with ?url=..., extract inner upstream URLs directly."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return [url]
    if "url=" not in (parts.query or ""):
        return [url]
    qs = parse_qs(parts.query, max_num_fields=40)
    raw_vals = qs.get("url") or []
    unwrapped: list[str] = []
    for raw_val in raw_vals:
        for piece in unquote(raw_val).split("|"):
            candidate = piece.strip()
            if candidate.startswith(("http://", "https://")) and "url=" not in candidate:
                unwrapped.append(candidate)
    return unwrapped or [url]


def _canonicalize_discovered_link(raw_url: str) -> tuple[str, str, str] | None:
    """Classify an external link into (source_id, channel_type, fetch_url) or None if non-proxy/excluded."""
    clean = _clean_extracted_uri(raw_url)
    if not clean.startswith(("http://", "https://")):
        return None
    try:
        parts = urlsplit(clean)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host or any(host == dom or host.endswith("." + dom) for dom in _EXCLUDED_NON_PROXY_DOMAINS):
        if host not in ("t.me", "telegram.me", "github.com", "gist.github.com"):
            return None
    if _RULE_PROVIDER_URL_RE.search(clean) or _is_poisoned_server_domain(host):
        return None
    if host in ("t.me", "telegram.me"):
        m = _TG_HANDLE_RE.match(clean)
        if not m:
            return None
        handle = m.group(1).lower()
        if handle in _TG_EXCLUDED_HANDLES or handle.endswith("bot"):
            return None
        return f"tg:{handle}", "tg_channel", f"https://t.me/s/{handle}"
    if host == "raw.githubusercontent.com":
        segs = [s for s in parts.path.split("/") if s]
        if len(segs) < 4:
            return None
        owner, repo = segs[0], segs[1]
        if segs[2] == "refs" and len(segs) >= 6 and segs[3] in ("heads", "tags"):
            branch = segs[4]
            fpath = "/".join(segs[5:])
        else:
            branch = segs[2]
            fpath = "/".join(segs[3:])
        if not fpath or _GITHUB_TREE_EXCLUDE_RE.search(fpath):
            return None
        raw_u = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{fpath}"
        return f"gh:{owner.lower()}/{repo.lower()}:{fpath}", "github_raw", raw_u
    if host == "gist.github.com":
        segs = [s for s in parts.path.split("/") if s]
        if len(segs) >= 2 and re.fullmatch(r"[0-9a-f]{16,40}", segs[1], re.IGNORECASE):
            user, gist_id = segs[0], segs[1]
            fname = "/".join(segs[3:]) if len(segs) >= 4 and segs[2] == "raw" else "raw"
            if _GITHUB_TREE_EXCLUDE_RE.search(fname):
                return None
            raw_u = f"https://gist.githubusercontent.com/{user}/{gist_id}/raw" + (f"/{fname}" if fname != "raw" else "")
            return f"gist:{user.lower()}/{gist_id}:{fname}", "github_raw", raw_u
        return None
    if host == "gist.githubusercontent.com":
        segs = [s for s in parts.path.split("/") if s]
        if len(segs) >= 3 and segs[2] == "raw":
            user, gist_id = segs[0], segs[1]
            tail = segs[3:]
            if len(tail) >= 2 and re.fullmatch(r"[0-9a-f]{7,40}", tail[0], re.IGNORECASE):
                tail = tail[1:]
            fname = "/".join(tail) if tail else "raw"
            if _GITHUB_TREE_EXCLUDE_RE.search(fname):
                return None
            return f"gist:{user.lower()}/{gist_id}:{fname}", "github_raw", clean
        return None
    if host in ("cdn.jsdelivr.net", "fastly.jsdelivr.net") and parts.path.startswith("/gh/"):
        gh_path = parts.path[len("/gh/"):].strip("/")
        segs = [s for s in gh_path.split("/") if s]
        if len(segs) >= 3 and "@" in segs[1]:
            owner = segs[0]
            repo, _, ref = segs[1].partition("@")
            fpath = "/".join(segs[2:])
            if owner and repo and ref and fpath and not _GITHUB_TREE_EXCLUDE_RE.search(fpath):
                raw_u = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{fpath}"
                return f"gh:{owner.lower()}/{repo.lower()}:{fpath}", "github_raw", raw_u
        return None
    if host == "github.com":
        segs = [s for s in parts.path.split("/") if s]
        if len(segs) >= 5 and segs[2] in ("blob", "raw"):
            owner, repo = segs[0], segs[1]
            if segs[3] == "refs" and len(segs) >= 7 and segs[4] in ("heads", "tags"):
                branch = segs[5]
                fpath = "/".join(segs[6:])
            else:
                branch = segs[3]
                fpath = "/".join(segs[4:])
            if not fpath or _GITHUB_TREE_EXCLUDE_RE.search(fpath):
                return None
            raw_u = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{fpath}"
            return f"gh:{owner.lower()}/{repo.lower()}:{fpath}", "github_raw", raw_u
        return None
    if host == "telegra.ph":
        slug = parts.path.strip("/")
        if not slug:
            return None
        return f"web:https://telegra.ph/{slug}", "web_page", f"https://telegra.ph/{slug}"
    if host == "rentry.co":
        slug = parts.path.strip("/").split("/")[0]
        if not slug:
            return None
        raw_u = f"https://rentry.co/{slug}/raw"
        return f"web:{raw_u}", "web_page", raw_u
    if host == "pastebin.com":
        segs = [s for s in parts.path.split("/") if s]
        slug = segs[-1] if segs else ""
        if not slug:
            return None
        raw_u = f"https://pastebin.com/raw/{slug}"
        return f"web:{raw_u}", "web_page", raw_u
    if host == "gitlab.com":
        if "/-/raw/" in parts.path or "/raw/" in parts.path:
            if _GITHUB_TREE_EXCLUDE_RE.search(parts.path):
                return None
            return f"web:{clean}", "web_page", clean
        if "/-/blob/" in parts.path:
            raw_path = parts.path.replace("/-/blob/", "/-/raw/", 1)
            if _GITHUB_TREE_EXCLUDE_RE.search(raw_path):
                return None
            raw_u = f"https://gitlab.com{raw_path}"
            return f"web:{raw_u}", "web_page", raw_u
        return None
    if host == "codeberg.org":
        if "/raw/branch/" in parts.path or "/raw/" in parts.path:
            if _GITHUB_TREE_EXCLUDE_RE.search(parts.path):
                return None
            return f"web:{clean}", "web_page", clean
        if "/src/branch/" in parts.path:
            raw_path = parts.path.replace("/src/branch/", "/raw/branch/", 1)
            if _GITHUB_TREE_EXCLUDE_RE.search(raw_path):
                return None
            raw_u = f"https://codeberg.org{raw_path}"
            return f"web:{raw_u}", "web_page", raw_u
        return None
    if host in ("gitee.com", "gitcode.com"):
        if "/raw/" in parts.path and not _GITHUB_TREE_EXCLUDE_RE.search(parts.path):
            return f"web:{clean}", "web_page", clean
        if "/blob/" in parts.path:
            raw_path = parts.path.replace("/blob/", "/raw/", 1)
            if _GITHUB_TREE_EXCLUDE_RE.search(raw_path):
                return None
            raw_u = f"https://{host}{raw_path}"
            return f"web:{raw_u}", "web_page", raw_u
        return None
    if _DATED_FEED_LINK_RE.search(clean):
        return f"web:{clean}", "web_page", clean
    return None


def _harvest_links_from_text(text: str) -> list[tuple[str, str, str]]:
    """Extract canonicalized child sources from Markdown/HTML/plain text (unwrapping subconverters)."""
    discovered: dict[str, tuple[str, str, str]] = {}
    for m in _HTTP_URL_FIND_RE.finditer(html.unescape(text)):
        raw_u = _clean_extracted_uri(m.group(0))
        for target_u in _unwrap_subconverter_urls(raw_u):
            item = _canonicalize_discovered_link(target_u)
            if item is not None:
                discovered.setdefault(item[0], item)
    return list(discovered.values())


def _load_discovery_state(out_dir: Path) -> dict[str, object]:
    path = out_dir / DISCOVERY_STATE_FILENAME
    if path.exists():
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("sources"), dict):
                return doc
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    return {"version": 1, "updated_at": _utcnow_iso(), "query_cursor": 0, "sources": {}}


def _save_discovery_state(out_dir: Path, state: dict[str, object]) -> None:
    sources = state.get("sources")
    if isinstance(sources, dict) and len(sources) > MAX_DISCOVERY_SOURCES:
        # Prune dead/cooldown oldest entries first, preserving active & blacklisted records.
        ranked = sorted(
            sources.items(),
            key=lambda kv: (
                0 if kv[1].get("status") == "dead" else (1 if kv[1].get("status") == "cooldown" else 2),
                str(kv[1].get("last_fetched_at") or kv[1].get("first_seen_at") or ""),
            ),
        )
        drop_count = len(sources) - MAX_DISCOVERY_SOURCES
        for sid, _meta in ranked[:drop_count]:
            sources.pop(sid, None)
    state["version"] = 1
    state["updated_at"] = _utcnow_iso()
    _atomic_write(out_dir / DISCOVERY_STATE_FILENAME, (json.dumps(state, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def _load_discovery_cache(out_dir: Path) -> dict[str, list[dict[str, object]]]:
    path = out_dir / DISCOVERY_CACHE_FILENAME
    if path.exists():
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return {str(k): v for k, v in doc.items() if isinstance(v, list)}
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    return {}


def _save_discovery_cache(out_dir: Path, cache: dict[str, list[dict[str, object]]], valid_ids: set[str]) -> None:
    trimmed = {k: v[:2000] for k, v in cache.items() if k in valid_ids and v}
    payload = (json.dumps(trimmed, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > 8 * 1024 * 1024:
        # Keep highest-yield sources if cache ever exceeds 8 MiB
        by_len = sorted(trimmed.items(), key=lambda kv: -len(kv[1]))
        kept: dict[str, list[dict[str, object]]] = {}
        approx = 2
        for sid, items in by_len:
            item_bytes = len(json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + len(sid) + 8
            if approx + item_bytes > 8 * 1024 * 1024:
                break
            kept[sid] = items
            approx += item_bytes
        payload = (json.dumps(kept, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    _atomic_write(out_dir / DISCOVERY_CACHE_FILENAME, payload)


def _is_skipped_discovery_source_id(source_id: str) -> bool:
    if not source_id.startswith("gh:"):
        return False
    repo_part = source_id[3:].split(":", 1)[0].strip().lower()
    return repo_part in _SKIP_DISCOVERY_REPOS


def _enqueue_discovery_candidate(
    state: dict[str, object],
    *,
    source_id: str,
    channel_type: str,
    url: str,
    discovered_via: str,
    depth: int,
) -> bool:
    if depth > MAX_DISCOVERY_DEPTH or _is_skipped_discovery_source_id(source_id):
        return False
    sources = state.setdefault("sources", {})
    assert isinstance(sources, dict)
    if source_id in sources:
        return False
    sources[source_id] = {
        "channel_type": channel_type,
        "url": url,
        "discovered_via": discovered_via,
        "depth": depth,
        "status": "candidate",
        "etag": None,
        "last_modified": None,
        "last_msg_id": 0,
        "commit_oid": None,
        "yield_count": 0,
        "total_yield": 0,
        "consecutive_failures": 0,
        "consecutive_zero_yield": 0,
        "poison_strikes": 0,
        "first_seen_at": _utcnow_iso(),
        "last_fetched_at": None,
        "last_yield_at": None,
    }
    return True


def _update_source_after_fetch(
    meta: dict[str, object],
    *,
    yield_count: int,
    child_count: int,
    raw_count: int,
    poison_count: int,
    failed: bool = False,
) -> bool:
    """Update source state machine; returns True if snapshot should be accepted (False if poisoned/failed)."""
    now_iso = _utcnow_iso()
    meta["last_fetched_at"] = now_iso
    status = str(meta.get("status") or "candidate")
    if failed:
        fails = int(meta.get("consecutive_failures") or 0) + 1
        meta["consecutive_failures"] = fails
        if fails >= 5:
            meta["status"] = "cooldown"
        return False

    meta["consecutive_failures"] = 0
    if poison_count >= POISON_MIN_COUNT and (poison_count / max(1, raw_count)) > POISON_RATIO_THRESHOLD:
        strikes = int(meta.get("poison_strikes") or 0) + 1
        meta["poison_strikes"] = strikes
        meta["status"] = "blacklisted" if strikes >= 2 else "cooldown"
        return False

    meta["yield_count"] = yield_count
    meta["total_yield"] = int(meta.get("total_yield") or 0) + yield_count
    if yield_count > 0:
        meta["consecutive_zero_yield"] = 0
        meta["last_yield_at"] = now_iso
    else:
        meta["consecutive_zero_yield"] = int(meta.get("consecutive_zero_yield") or 0) + 1

    if status in ("candidate", "probation"):
        if yield_count >= 3 or child_count >= 1:
            meta["status"] = "active"
        elif int(meta["consecutive_zero_yield"]) >= 2:
            meta["status"] = "dead"
        else:
            meta["status"] = "probation"
    elif status == "cooldown":
        if yield_count > 0 or child_count > 0:
            meta["status"] = "active"
    elif status == "active":
        last_y = str(meta.get("last_yield_at") or meta.get("first_seen_at") or "")
        if yield_count == 0 and last_y:
            try:
                last_dt = datetime.fromisoformat(last_y.replace("Z", "+00:00"))
                if datetime.now(timezone.utc) - last_dt >= timedelta(days=14):
                    meta["status"] = "dead"
            except ValueError:
                pass
    return True


def _discover_github_sources(
    state: dict[str, object],
    *,
    timeout: int = 25,
    max_discover_repos: int = 80,
    rate_state: dict[str, int] | None = None,
    pace_seconds: float = 0.2,
) -> int:
    """Query GitHub Search API + /git/trees + README.md to discover free proxy config files."""
    search_rate = rate_state if rate_state is not None else {"remaining": 30}
    core_rate = rate_state if rate_state is not None else {"remaining": 1000}
    cursor = int(state.get("query_cursor") or 0)
    queries_per_run = min(10, len(GITHUB_DISCOVERY_QUERIES))
    added_candidates = 0
    seen_repos: set[str] = set()
    discovered_repos: list[tuple[str, str]] = []

    for offset in range(queries_per_run):
        if offset > 0 and pace_seconds > 0:
            time.sleep(pace_seconds)
        q_template, days = GITHUB_DISCOVERY_QUERIES[(cursor + offset) % len(GITHUB_DISCOVERY_QUERIES)]
        since_date = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
        full_q = f"{q_template} pushed:>={since_date}"
        url = (
            "https://api.github.com/search/repositories?q="
            + urllib.request.quote(full_q, safe="")
            + "&sort=updated&order=desc&per_page=50"
        )
        try:
            doc, _ = _github_api_get_json(url, timeout=timeout, rate_state=search_rate, min_remaining=2)
        except urllib.error.HTTPError as exc:
            print(f"[WARN] github search query HTTP {exc.code}: {q_template}", file=sys.stderr)
            if exc.code in (403, 429):
                break
            continue
        except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"[WARN] github search query failed ({exc}): {q_template}", file=sys.stderr)
            if str(exc) == "github_rate_limit_low":
                break
            continue
        items = doc.get("items") if isinstance(doc, dict) else None
        if not isinstance(items, list):
            continue
        for repo in items:
            if not isinstance(repo, dict):
                continue
            full_name = str(repo.get("full_name") or "").strip()
            default_branch = str(repo.get("default_branch") or "main").strip() or "main"
            lower_name = full_name.lower()
            if not full_name or "/" not in full_name or lower_name in seen_repos or lower_name in _SKIP_DISCOVERY_REPOS:
                continue
            seen_repos.add(lower_name)
            discovered_repos.append((full_name, default_branch))
            if len(discovered_repos) >= max_discover_repos:
                break
        if len(discovered_repos) >= max_discover_repos:
            break

    state["query_cursor"] = (cursor + queries_per_run) % len(GITHUB_DISCOVERY_QUERIES)

    targets = discovered_repos[:max_discover_repos]
    if not targets:
        return added_candidates

    state_lock = threading.Lock()

    def _inspect_repo(full_name: str, default_branch: str) -> list[tuple[str, str, str, str, int]]:
        candidates: list[tuple[str, str, str, str, int]] = []
        with _GITHUB_RATE_LOCK:
            low_core = core_rate.get("remaining", 999) < 20
        if not low_core:
            tree_url = f"https://api.github.com/repos/{full_name}/git/trees/{default_branch}?recursive=1"
            try:
                tree_doc, _ = _github_api_get_json(tree_url, timeout=timeout, rate_state=core_rate, min_remaining=20)
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
                tree_doc = None
            tree = tree_doc.get("tree") if isinstance(tree_doc, dict) else None
            if isinstance(tree, list):
                chosen_paths: list[str] = []
                for entry in tree:
                    if not isinstance(entry, dict) or entry.get("type") != "blob":
                        continue
                    size = int(entry.get("size") or 0)
                    fpath = str(entry.get("path") or "").strip()
                    if not fpath or size <= 0 or size > MAX_BLOB_BYTES:
                        continue
                    if _GITHUB_TREE_EXCLUDE_RE.search(fpath):
                        continue
                    if _GITHUB_TREE_INCLUDE_RE.search(fpath):
                        chosen_paths.append(fpath)
                chosen_paths.sort(key=lambda p: (p.count("/"), len(p), p))
                for fpath in chosen_paths[:MAX_FILES_PER_REPO]:
                    raw_url = f"https://raw.githubusercontent.com/{full_name}/{default_branch}/{fpath}"
                    sid = f"gh:{full_name.lower()}:{fpath}"
                    candidates.append((sid, "github_raw", raw_url, "github_search", 1))

        # Zero-REST-quota README crawl to mine referenced raw/TG/paste upstream links
        readme_url = f"https://raw.githubusercontent.com/{full_name}/{default_branch}/README.md"
        try:
            _st, readme_bytes, _hdrs = _http_get_conditional(readme_url, timeout=min(timeout, 12), max_bytes=512 * 1024)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            readme_bytes = None
        if readme_bytes:
            for c_sid, c_type, c_url in _harvest_links_from_text(readme_bytes.decode("utf-8-sig", errors="replace")):
                candidates.append((c_sid, c_type, c_url, f"readme:{full_name}", 2))
        return candidates

    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        futs = [pool.submit(_inspect_repo, full_name, branch) for full_name, branch in targets]
        for fut in futs:
            try:
                repo_candidates = fut.result()
            except Exception:
                continue
            with state_lock:
                for c_sid, c_type, c_url, via, depth in repo_candidates:
                    if _enqueue_discovery_candidate(
                        state, source_id=c_sid, channel_type=c_type, url=c_url, discovered_via=via, depth=depth
                    ):
                        added_candidates += 1
    return added_candidates


def _discover_multiplatform_sources(
    state: dict[str, object],
    *,
    timeout: int = 25,
    state_lock: threading.Lock | None = None,
) -> int:
    """Discover free node/proxy configs from GitHub Gist, GitLab, and Codeberg public APIs."""
    added = 0
    discovered: list[tuple[str, str, str, str, int]] = []

    # 1. Codeberg public repo search (Gitea-compatible API)
    for query in ("v2ray", "clash", "socks5"):
        cb_url = f"https://codeberg.org/api/v1/repos/search?q={urllib.request.quote(query)}&sort=updated&limit=15"
        try:
            _st, body, _hdrs = _http_get_conditional(cb_url, timeout=min(timeout, 15))
            doc = json.loads(body.decode("utf-8-sig")) if body else {}
        except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
            continue
        repos = doc.get("data") if isinstance(doc, dict) else None
        if not isinstance(repos, list):
            continue
        for repo in repos[:10]:
            if not isinstance(repo, dict):
                continue
            full_name = str(repo.get("full_name") or "").strip()
            branch = str(repo.get("default_branch") or "main").strip() or "main"
            if not full_name or "/" not in full_name or full_name.lower() in _SKIP_DISCOVERY_REPOS:
                continue
            tree_url = f"https://codeberg.org/api/v1/repos/{full_name}/git/trees/{branch}?recursive=1"
            try:
                _tst, tbody, _thdrs = _http_get_conditional(tree_url, timeout=min(timeout, 15))
                tdoc = json.loads(tbody.decode("utf-8-sig")) if tbody else {}
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
                continue
            tree = tdoc.get("tree") if isinstance(tdoc, dict) else None
            if not isinstance(tree, list):
                continue
            chosen = []
            for entry in tree:
                if not isinstance(entry, dict) or entry.get("type") != "blob":
                    continue
                fpath = str(entry.get("path") or "").strip()
                size = int(entry.get("size") or 0)
                if not fpath or size <= 0 or size > MAX_BLOB_BYTES or _GITHUB_TREE_EXCLUDE_RE.search(fpath):
                    continue
                if _GITHUB_TREE_INCLUDE_RE.search(fpath):
                    chosen.append(fpath)
            chosen.sort(key=lambda p: (p.count("/"), len(p), p))
            for fpath in chosen[:MAX_FILES_PER_REPO]:
                raw_u = f"https://codeberg.org/{full_name}/raw/branch/{branch}/{fpath}"
                discovered.append((f"web:{raw_u}", "web_page", raw_u, "codeberg_search", 1))

    # 2. GitLab public project search
    for query in ("v2ray", "free proxy", "wireguard"):
        gl_url = f"https://gitlab.com/api/v4/projects?search={urllib.request.quote(query)}&order_by=last_activity_at&per_page=15"
        try:
            _st, body, _hdrs = _http_get_conditional(gl_url, timeout=min(timeout, 15))
            projects = json.loads(body.decode("utf-8-sig")) if body else []
        except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
            continue
        if not isinstance(projects, list):
            continue
        for proj in projects[:8]:
            if not isinstance(proj, dict):
                continue
            pid = proj.get("id")
            p_path = str(proj.get("path_with_namespace") or "").strip()
            branch = str(proj.get("default_branch") or "main").strip() or "main"
            if not pid or not p_path:
                continue
            tree_url = f"https://gitlab.com/api/v4/projects/{pid}/repository/tree?recursive=1&per_page=40"
            try:
                _tst, tbody, _thdrs = _http_get_conditional(tree_url, timeout=min(timeout, 15))
                tree_items = json.loads(tbody.decode("utf-8-sig")) if tbody else []
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
                continue
            if not isinstance(tree_items, list):
                continue
            chosen = []
            for entry in tree_items:
                if not isinstance(entry, dict) or entry.get("type") != "blob":
                    continue
                fpath = str(entry.get("path") or "").strip()
                if not fpath or _GITHUB_TREE_EXCLUDE_RE.search(fpath):
                    continue
                if _GITHUB_TREE_INCLUDE_RE.search(fpath):
                    chosen.append(fpath)
            chosen.sort(key=lambda p: (p.count("/"), len(p), p))
            for fpath in chosen[:MAX_FILES_PER_REPO]:
                raw_u = f"https://gitlab.com/{p_path}/-/raw/{branch}/{fpath}"
                discovered.append((f"web:{raw_u}", "web_page", raw_u, "gitlab_search", 1))

    # 3. GitHub public Gists scan for proxy keywords
    try:
        gists, _ = _github_api_get_json("https://api.github.com/gists/public?per_page=30", timeout=min(timeout, 15), min_remaining=5)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
        gists = []
    if isinstance(gists, list):
        for gist in gists:
            if not isinstance(gist, dict):
                continue
            desc = str(gist.get("description") or "")
            files = gist.get("files")
            if not isinstance(files, dict):
                continue
            desc_match = bool(_TG_PROXY_KEYWORD_RE.search(desc))
            for fname, fmeta in files.items():
                if not isinstance(fmeta, dict):
                    continue
                raw_u = str(fmeta.get("raw_url") or "")
                size = int(fmeta.get("size") or 0)
                if not raw_u or size <= 0 or size > MAX_BLOB_BYTES or _GITHUB_TREE_EXCLUDE_RE.search(str(fname)):
                    continue
                if desc_match or _GITHUB_TREE_INCLUDE_RE.search(str(fname)):
                    item = _canonicalize_discovered_link(raw_u)
                    if item is not None:
                        discovered.append((item[0], item[1], item[2], "github_gist_public", 1))

    def _apply() -> int:
        cnt = 0
        for c_sid, c_type, c_url, via, depth in discovered:
            if _enqueue_discovery_candidate(state, source_id=c_sid, channel_type=c_type, url=c_url, discovered_via=via, depth=depth):
                cnt += 1
        return cnt

    if state_lock is not None:
        with state_lock:
            added = _apply()
    else:
        added = _apply()
    return added


def _extract_telegram_prev_url(channel_handle: str, html_bytes: bytes) -> str | None:
    """Extract oldest-page '?before=<msg_id>' pagination URL from t.me/s/<channel> HTML."""
    raw_html = html.unescape(html_bytes.decode("utf-8", errors="replace"))
    pattern = re.compile(rf'href="/s/{re.escape(channel_handle)}\?before=(\d+)"', re.IGNORECASE)
    match = pattern.search(raw_html)
    if not match:
        return None
    return f"https://t.me/s/{channel_handle}?before={match.group(1)}"


def _parse_telegram_channel_html(
    channel_handle: str,
    html_bytes: bytes,
    *,
    last_msg_id: int = 0,
    depth: int = 0,
) -> tuple[bytes, int, list[tuple[str, str, str]], int]:
    """Parse https://t.me/s/<channel> HTML into proxy payload bytes, max_msg_id, and snowballed sources."""
    raw_html = html_bytes.decode("utf-8", errors="replace")
    # Extract channel description for context keyword checking
    bio_match = re.search(r'<div class="tgme_channel_info_description"[^>]*>(.*?)</div>', raw_html, re.DOTALL)
    channel_bio = html.unescape(re.sub(r"<[^>]+>", " ", bio_match.group(1))) if bio_match else ""
    bio_has_kw = bool(_TG_PROXY_KEYWORD_RE.search(channel_bio))

    # Split message widgets via data-post="<channel>/<msg_id>"
    post_matches = list(re.finditer(r'data-post="([^"/]+)/(\d+)"', raw_html))
    max_msg_id = last_msg_id
    msg_chunks: list[str] = []
    snowballed: dict[str, tuple[str, str, str]] = {}

    for idx, pm in enumerate(post_matches):
        msg_id = int(pm.group(2))
        if msg_id <= last_msg_id:
            continue
        if msg_id > max_msg_id:
            max_msg_id = msg_id
        start = pm.start()
        end = post_matches[idx + 1].start() if idx + 1 < len(post_matches) else min(len(raw_html), start + 32768)
        block = raw_html[start:end]

        # Extract visible text & code blocks
        plain_block = re.sub(r"<br\s*/?>", "\n", block, flags=re.IGNORECASE)
        plain_block = html.unescape(re.sub(r"<[^>]+>", " ", plain_block))
        msg_chunks.append(plain_block)

        # Snowballing 1: forwarded-from links inside widget (highest precision)
        if depth < MAX_DISCOVERY_DEPTH:
            for fwd_m in re.finditer(r'class="tgme_widget_message_forwarded_from_name"[^>]*href="([^"]+)"', block):
                cand = _canonicalize_discovered_link(fwd_m.group(1))
                if cand is not None and cand[0] != f"tg:{channel_handle.lower()}":
                    snowballed.setdefault(cand[0], cand)

            # Snowballing 2: URLs (sub, raw.githubusercontent, telegra.ph, rentry, t.me)
            for item in _harvest_links_from_text(block):
                if item[0] != f"tg:{channel_handle.lower()}":
                    snowballed.setdefault(item[0], item)

            # Snowballing 3: @channel mentions when message or channel bio has proxy keywords
            if bio_has_kw or _TG_PROXY_KEYWORD_RE.search(plain_block):
                for ment in _TG_MENTION_RE.finditer(plain_block):
                    handle = ment.group(1).lower()
                    if handle in _TG_EXCLUDED_HANDLES or handle.endswith("bot") or handle == channel_handle.lower():
                        continue
                    sid = f"tg:{handle}"
                    snowballed.setdefault(sid, (sid, "tg_channel", f"https://t.me/s/{handle}"))

    combined_text = "\n".join(msg_chunks)
    return combined_text.encode("utf-8"), max_msg_id, list(snowballed.values()), len(msg_chunks)


def _fetch_structured_official_api(source_id: str, url: str, *, timeout: int = 25) -> tuple[list[dict[str, object]], int]:
    """Parse Tor Onionoo / IVPN / Surfshark public server APIs into clean credential-free nodes."""
    _status, body, _hdrs = _http_get_conditional(url, timeout=timeout)
    if not body:
        return [], 0
    doc = json.loads(body.decode("utf-8-sig"))
    nodes: list[dict[str, object]] = []
    seen_ips: set[str] = set()
    if source_id == "web:tor_onionoo" and isinstance(doc, dict):
        for relay in doc.get("relays") or ():
            if not isinstance(relay, dict):
                continue
            for raw_addr in relay.get("a") or ():
                ip = _public_ip(str(raw_addr or ""))
                if not ip or ip in seen_ips or _is_forbidden_node_ip(ip) or _is_shared_cdn_ip(ip):
                    continue
                seen_ips.add(ip)
                nodes.append({"ip": ip, "port": 9001, "protocol": "tor", "transport": "tcp", "server": ip})
    elif source_id == "web:ivpn_official" and isinstance(doc, dict):
        for wg in doc.get("wireguard") or ():
            if not isinstance(wg, dict):
                continue
            for host_obj in wg.get("hosts") or ():
                if not isinstance(host_obj, dict):
                    continue
                ip = _public_ip(str(host_obj.get("host") or ""))
                if not ip or ip in seen_ips or _is_forbidden_node_ip(ip) or _is_shared_cdn_ip(ip):
                    continue
                seen_ips.add(ip)
                nodes.append({"ip": ip, "port": 2049, "protocol": "wireguard", "transport": "udp", "server": str(host_obj.get("hostname") or ip)})
    elif source_id == "web:surfshark_official" and isinstance(doc, list):
        domains = [
            str(item.get("connectionName") or "").strip().lower()
            for item in doc
            if isinstance(item, dict) and item.get("connectionName")
        ]
        valid_domains = [d for d in domains if _is_valid_domain(d)][:400]
        resolved = _resolve_domains_batch(valid_domains, max_workers=16, max_seconds=15.0)
        for dom in valid_domains:
            for ip in resolved.get(dom, []):
                if ip in seen_ips or _is_forbidden_node_ip(ip) or _is_shared_cdn_ip(ip):
                    continue
                seen_ips.add(ip)
                nodes.append({"ip": ip, "port": 51820, "protocol": "wireguard", "transport": "udp", "server": dom})
    return nodes, len(nodes)


def _extract_feed_links_from_xml(xml_bytes: bytes, base_url: str) -> list[tuple[str, str, str]]:
    """Extract subscription/node links from RSS, Atom, or Sitemap XML feeds."""
    try:
        root = ET.fromstring(xml_bytes.decode("utf-8-sig", errors="replace"))
    except ET.ParseError:
        return []
    candidates: list[str] = []
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1].lower()
        if tag in ("link", "loc", "guid"):
            href = (elem.attrib.get("href") or elem.text or "").strip()
            if href.startswith(("http://", "https://")):
                candidates.append(href)
        elif tag == "enclosure":
            href = (elem.attrib.get("url") or "").strip()
            if href.startswith(("http://", "https://")):
                candidates.append(href)
        elif tag in ("description", "summary", "content", "encoded") and elem.text:
            for m in _HTTP_URL_FIND_RE.finditer(html.unescape(elem.text)):
                candidates.append(m.group(0))
    out: dict[str, tuple[str, str, str]] = {}
    for u in candidates:
        for unwrapped in _unwrap_subconverter_urls(urljoin(base_url, u)):
            item = _canonicalize_discovered_link(unwrapped)
            if item is not None:
                out.setdefault(item[0], item)
    return list(out.values())


def run_discovery_cycle(
    out_dir: Path,
    *,
    discover_github: bool = False,
    discover_telegram: bool = False,
    discover_web: bool = False,
    timeout: int = 25,
    max_discover_repos: int = 80,
    max_active_github: int = 600,
    max_active_telegram: int = 120,
    max_active_web: int = 120,
    probe_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    dns_cache: dict[str, list[str]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
    pace_seconds: float = 0.2,
) -> tuple[dict[str, list[dict[str, object]]], dict[str, str], dict[str, object]]:
    """Run automated multi-channel source discovery & extraction, updating discovery_state.json."""
    state = _load_discovery_state(out_dir)
    cache = _load_discovery_cache(out_dir)
    sources = state.setdefault("sources", {})
    assert isinstance(sources, dict)
    for stale_sid in [sid for sid in list(sources.keys()) if _is_skipped_discovery_source_id(str(sid))]:
        sources.pop(stale_sid, None)
        cache.pop(stale_sid, None)
    data_lock = threading.Lock()
    tg_lock = threading.Lock()
    new_candidates = 0

    if discover_telegram:
        for handle in TELEGRAM_SEED_CHANNELS:
            clean_h = handle.strip().lower()
            if _enqueue_discovery_candidate(
                state,
                source_id=f"tg:{clean_h}",
                channel_type="tg_channel",
                url=f"https://t.me/s/{clean_h}",
                discovered_via="seed:telegram",
                depth=0,
            ):
                new_candidates += 1

    if discover_web:
        for sid, ch_type, seed_url in OFFICIAL_STRUCTURED_DISCOVERY_SEEDS:
            if _enqueue_discovery_candidate(
                state,
                source_id=sid,
                channel_type=ch_type,
                url=seed_url,
                discovered_via="seed:official",
                depth=0,
            ):
                new_candidates += 1

    seed_github_sids: set[str] = set()
    if discover_github:
        for sid, ch_type, seed_url in MULTI_PLATFORM_DISCOVERY_SEEDS:
            seed_github_sids.add(sid)
            if _enqueue_discovery_candidate(
                state,
                source_id=sid,
                channel_type=ch_type,
                url=seed_url,
                discovered_via="seed:multiplatform",
                depth=0,
            ):
                new_candidates += 1
            else:
                existing_meta = sources.get(sid)
                if isinstance(existing_meta, dict) and existing_meta.get("status") not in ("blacklisted", "dead"):
                    existing_meta["channel_type"] = ch_type
                    existing_meta["url"] = seed_url
                    existing_meta["discovered_via"] = "seed:multiplatform"
                    existing_meta["depth"] = 0
        new_candidates += _discover_github_sources(
            state,
            timeout=timeout,
            max_discover_repos=max_discover_repos,
            pace_seconds=pace_seconds,
        )

    if discover_github or discover_web:
        new_candidates += _discover_multiplatform_sources(state, timeout=timeout, state_lock=data_lock)

    def _pick_targets(
        channel_types: set[str],
        limit: int,
        *,
        exclude: set[str] | None = None,
        priority_sids: set[str] | None = None,
    ) -> list[tuple[str, dict[str, object]]]:
        excluded = exclude or set()
        prioritized = priority_sids or set()
        with data_lock:
            eligible = [
                (sid, meta)
                for sid, meta in sources.items()
                if isinstance(meta, dict)
                and sid not in excluded
                and meta.get("channel_type") in channel_types
                and meta.get("status") not in ("dead", "blacklisted")
            ]
            # Prioritize curated seeds (when given), then untested candidates, then active sources by oldest fetch
            eligible.sort(
                key=lambda kv: (
                    0 if kv[0] in prioritized else 1,
                    0 if kv[1].get("status") == "candidate" else (1 if kv[1].get("status") == "probation" else 2),
                    str(kv[1].get("last_fetched_at") or ""),
                    kv[0],
                )
            )
            return eligible[: max(0, limit)]

    discovered_nodes: dict[str, list[dict[str, object]]] = {}
    channel_of_source: dict[str, str] = {}

    # 1. Fetch Telegram t.me/s/<channel> first in two waves (light concurrency=3, jitter + 5-failure breaker)
    if discover_telegram and max_active_telegram > 0:
        tg_breaker_failures = 0
        fetched_tg_sids: set[str] = set()

        def _fetch_tg_target(sid: str, meta: dict[str, object]) -> None:
            nonlocal tg_breaker_failures, new_candidates
            with tg_lock:
                if tg_breaker_failures >= 5:
                    return
            with data_lock:
                channel_of_source[sid] = "telegram"
                url = str(meta.get("url") or "")
                prev_msg_id = int(meta.get("last_msg_id") or 0)
                depth = int(meta.get("depth") or 0)
            handle = sid.removeprefix("tg:")
            try:
                _status, body, _hdrs = _http_get_conditional(url, timeout=timeout)
                with tg_lock:
                    tg_breaker_failures = 0
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                with tg_lock:
                    tg_breaker_failures += 1
                with data_lock:
                    _update_source_after_fetch(meta, yield_count=0, child_count=0, raw_count=0, poison_count=0, failed=True)
                return

            if not body:
                with data_lock:
                    _update_source_after_fetch(meta, yield_count=0, child_count=0, raw_count=0, poison_count=0)
                return
            p1_bytes, new_max_id, snowballed, new_msg_count = _parse_telegram_channel_html(
                handle, body, last_msg_id=prev_msg_id, depth=depth
            )
            payload_parts = [p1_bytes] if p1_bytes else []
            snowballed_map: dict[str, tuple[str, str, str]] = {item[0]: item for item in snowballed}

            if prev_msg_id == 0:
                cur_body = body
                visited_pages = {url}
                for _page in range(2):
                    prev_url = _extract_telegram_prev_url(handle, cur_body)
                    if not prev_url or prev_url in visited_pages:
                        break
                    visited_pages.add(prev_url)
                    if pace_seconds > 0:
                        time.sleep(pace_seconds * random.uniform(0.4, 0.8))
                    try:
                        _pst, cur_body, _phdrs = _http_get_conditional(prev_url, timeout=timeout)
                    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                        break
                    if not cur_body:
                        break
                    pg_bytes, pg_max_id, pg_snow, pg_msgs = _parse_telegram_channel_html(
                        handle, cur_body, last_msg_id=0, depth=depth
                    )
                    if pg_max_id > new_max_id:
                        new_max_id = pg_max_id
                    new_msg_count += pg_msgs
                    if pg_bytes:
                        payload_parts.append(pg_bytes)
                    for item in pg_snow:
                        snowballed_map.setdefault(item[0], item)

            with data_lock:
                if new_max_id > int(meta.get("last_msg_id") or 0):
                    meta["last_msg_id"] = new_max_id

                child_added = 0
                for c_sid, c_type, c_url in snowballed_map.values():
                    if _enqueue_discovery_candidate(
                        state, source_id=c_sid, channel_type=c_type, url=c_url, discovered_via=sid, depth=depth + 1
                    ):
                        child_added += 1
                        new_candidates += 1

                cached_list = list(cache[sid]) if (new_msg_count == 0 and sid in cache and cache[sid]) else None
                if cached_list is not None:
                    if _update_source_after_fetch(meta, yield_count=len(cached_list), child_count=child_added, raw_count=len(cached_list), poison_count=0):
                        discovered_nodes[sid] = cached_list
            if cached_list is None:
                payload_bytes = b"\n".join(payload_parts)
                nodes, stats = _normalize_any_proxy_payload(
                    payload_bytes,
                    dns_max_seconds=12.0,
                    dns_max_domains=400,
                    probe_tcp=probe_tcp,
                    probe_timeout=probe_timeout,
                    probe_workers=probe_workers,
                    dns_cache=dns_cache,
                    probe_cache=probe_cache,
                )
                with data_lock:
                    accepted = _update_source_after_fetch(
                        meta,
                        yield_count=len(nodes),
                        child_count=child_added,
                        raw_count=int(stats.get("raw_lines") or 0),
                        poison_count=int(stats.get("poison_count") or 0),
                    )
                    if accepted and nodes:
                        cache[sid] = nodes
                        discovered_nodes[sid] = nodes
            if pace_seconds > 0:
                time.sleep(pace_seconds * random.uniform(0.5, 1.5))

        def _run_tg_wave(targets: list[tuple[str, dict[str, object]]]) -> None:
            if not targets:
                return
            tg_workers = min(3, len(targets))
            with ThreadPoolExecutor(max_workers=tg_workers) as pool:
                pending_futs = set()
                idx = 0
                while idx < len(targets) or pending_futs:
                    with tg_lock:
                        tripped = tg_breaker_failures >= 5
                    while not tripped and idx < len(targets) and len(pending_futs) < tg_workers:
                        sid, meta = targets[idx]
                        idx += 1
                        fetched_tg_sids.add(sid)
                        pending_futs.add(pool.submit(_fetch_tg_target, sid, meta))
                        with tg_lock:
                            tripped = tg_breaker_failures >= 5
                    if tripped and idx < len(targets):
                        idx = len(targets)
                    if not pending_futs:
                        break
                    done, pending_futs = wait(pending_futs, return_when=FIRST_COMPLETED)
                    for fut in done:
                        try:
                            fut.result()
                        except Exception:
                            pass

        wave1_limit = max(1, max_active_telegram // 2) if max_active_telegram > 1 else max_active_telegram
        _run_tg_wave(_pick_targets({"tg_channel"}, wave1_limit))

        wave2_budget = max_active_telegram - len(fetched_tg_sids)
        with tg_lock:
            wave2_ok = tg_breaker_failures < 5
        if wave2_budget > 0 and wave2_ok:
            _run_tg_wave(_pick_targets({"tg_channel"}, wave2_budget, exclude=fetched_tg_sids))

    # 2. Fetch active/candidate GitHub raw sources concurrently (max_workers=12)
    if discover_github:
        gh_targets = _pick_targets({"github_raw"}, max_active_github, priority_sids=seed_github_sids)

        def _fetch_gh_target(sid: str, meta: dict[str, object]) -> None:
            nonlocal new_candidates
            with data_lock:
                channel_of_source[sid] = "github"
                url = str(meta.get("url") or "")
                has_cached = sid in cache and len(cache[sid]) > 0
                etag = str(meta.get("etag")) if (has_cached and meta.get("etag")) else None
                last_mod = str(meta.get("last_modified")) if (has_cached and meta.get("last_modified")) else None
                depth = int(meta.get("depth") or 1)
            try:
                status, body, resp_hdrs = _http_get_conditional(
                    url,
                    timeout=timeout,
                    etag=etag,
                    last_modified=last_mod,
                )
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                with data_lock:
                    _update_source_after_fetch(meta, yield_count=0, child_count=0, raw_count=0, poison_count=0, failed=True)
                return

            if status == 304 and has_cached:
                with data_lock:
                    cached_list = list(cache.get(sid) or [])
                    if cached_list and _update_source_after_fetch(meta, yield_count=len(cached_list), child_count=0, raw_count=len(cached_list), poison_count=0):
                        discovered_nodes[sid] = cached_list
                return

            with data_lock:
                if resp_hdrs.get("etag"):
                    meta["etag"] = resp_hdrs["etag"]
                if resp_hdrs.get("last-modified"):
                    meta["last_modified"] = resp_hdrs["last-modified"]
                if not body:
                    _update_source_after_fetch(meta, yield_count=0, child_count=0, raw_count=0, poison_count=0)
                    return

            text_sample = body.decode("utf-8-sig", errors="replace")
            harvested = _harvest_links_from_text(text_sample) if depth < MAX_DISCOVERY_DEPTH else []
            nodes, stats = _normalize_any_proxy_payload(
                body,
                dns_max_seconds=12.0,
                dns_max_domains=400,
                probe_tcp=probe_tcp,
                probe_timeout=probe_timeout,
                probe_workers=probe_workers,
                dns_cache=dns_cache,
                probe_cache=probe_cache,
            )
            with data_lock:
                child_added = 0
                for c_sid, c_type, c_url in harvested:
                    if _enqueue_discovery_candidate(
                        state, source_id=c_sid, channel_type=c_type, url=c_url, discovered_via=sid, depth=depth + 1
                    ):
                        child_added += 1
                        new_candidates += 1
                accepted = _update_source_after_fetch(
                    meta,
                    yield_count=len(nodes),
                    child_count=child_added,
                    raw_count=int(stats.get("raw_lines") or 0),
                    poison_count=int(stats.get("poison_count") or 0),
                )
                if accepted and nodes:
                    cache[sid] = nodes
                    discovered_nodes[sid] = nodes

        if gh_targets:
            with ThreadPoolExecutor(max_workers=min(16, len(gh_targets))) as pool:
                futs = [pool.submit(_fetch_gh_target, sid, meta) for sid, meta in gh_targets]
                for fut in futs:
                    try:
                        fut.result()
                    except Exception:
                        pass

    # 3. Fetch Official structured APIs unconditionally first (max_workers=3), then Web / RSS / Paste (max_workers=8)
    if discover_web:
        official_budget = max(10, len(OFFICIAL_STRUCTURED_DISCOVERY_SEEDS) + 5)
        official_targets = _pick_targets({"official_api"}, official_budget)

        def _fetch_official_target(sid: str, meta: dict[str, object]) -> None:
            with data_lock:
                channel_of_source[sid] = "official"
                url = str(meta.get("url") or "")
            try:
                nodes, raw_cnt = _fetch_structured_official_api(sid, url, timeout=timeout)
            except (urllib.error.URLError, TimeoutError, ValueError, OSError, json.JSONDecodeError):
                with data_lock:
                    _update_source_after_fetch(meta, yield_count=0, child_count=0, raw_count=0, poison_count=0, failed=True)
                return
            with data_lock:
                if _update_source_after_fetch(meta, yield_count=len(nodes), child_count=0, raw_count=raw_cnt, poison_count=0) and nodes:
                    cache[sid] = nodes
                    discovered_nodes[sid] = nodes

        if official_targets:
            with ThreadPoolExecutor(max_workers=min(3, len(official_targets))) as pool:
                futs = [pool.submit(_fetch_official_target, sid, meta) for sid, meta in official_targets]
                for fut in futs:
                    try:
                        fut.result()
                    except Exception:
                        pass

        web_targets = _pick_targets({"web_page"}, max_active_web)

        def _fetch_web_target(sid: str, meta: dict[str, object]) -> None:
            nonlocal new_candidates
            with data_lock:
                channel_of_source[sid] = "web"
                url = str(meta.get("url") or "")
                depth = int(meta.get("depth") or 1)
            try:
                _status, body, _hdrs = _http_get_conditional(url, timeout=timeout)
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                with data_lock:
                    _update_source_after_fetch(meta, yield_count=0, child_count=0, raw_count=0, poison_count=0, failed=True)
                return
            if not body:
                with data_lock:
                    _update_source_after_fetch(meta, yield_count=0, child_count=0, raw_count=0, poison_count=0)
                return
            text_body = body.decode("utf-8-sig", errors="replace")
            if _CAPTCHA_MARKER_RE.search(text_body[:8192]):
                with data_lock:
                    meta["status"] = "cooldown"
                    meta["last_fetched_at"] = _utcnow_iso()
                return

            stripped_body = text_body.lstrip()
            if stripped_body.startswith("<") and any(t in stripped_body[:512].lower() for t in ("<rss", "<feed", "<urlset")):
                xml_links = _extract_feed_links_from_xml(body, url) if depth < MAX_DISCOVERY_DEPTH else []
                with data_lock:
                    child_added = 0
                    for c_sid, c_type, c_url in xml_links:
                        if _enqueue_discovery_candidate(
                            state, source_id=c_sid, channel_type=c_type, url=c_url, discovered_via=sid, depth=depth + 1
                        ):
                            child_added += 1
                            new_candidates += 1
                    _update_source_after_fetch(meta, yield_count=0, child_count=child_added, raw_count=0, poison_count=0)
                return

            if stripped_body.startswith("<") and "<html" in stripped_body[:512].lower():
                clean_text = re.sub(r"<br\s*/?>", "\n", text_body, flags=re.IGNORECASE)
                clean_text = html.unescape(re.sub(r"<[^>]+>", "\n", clean_text))
                payload_bytes = clean_text.encode("utf-8")
            else:
                payload_bytes = body

            nodes, stats = _normalize_any_proxy_payload(
                payload_bytes,
                dns_max_seconds=12.0,
                dns_max_domains=400,
                probe_tcp=probe_tcp,
                probe_timeout=probe_timeout,
                probe_workers=probe_workers,
                dns_cache=dns_cache,
                probe_cache=probe_cache,
            )
            with data_lock:
                accepted = _update_source_after_fetch(
                    meta,
                    yield_count=len(nodes),
                    child_count=0,
                    raw_count=int(stats.get("raw_lines") or 0),
                    poison_count=int(stats.get("poison_count") or 0),
                )
                if accepted and nodes:
                    cache[sid] = nodes
                    discovered_nodes[sid] = nodes

        if web_targets:
            with ThreadPoolExecutor(max_workers=min(10, len(web_targets))) as pool:
                futs = [pool.submit(_fetch_web_target, sid, meta) for sid, meta in web_targets]
                for fut in futs:
                    try:
                        fut.result()
                    except Exception:
                        pass

    active_count = sum(1 for m in sources.values() if isinstance(m, dict) and m.get("status") == "active")
    by_channel: dict[str, int] = Counter()
    for m in sources.values():
        if isinstance(m, dict):
            by_channel[str(m.get("channel_type") or "unknown")] += 1

    _save_discovery_state(out_dir, state)
    _save_discovery_cache(out_dir, cache, set(sources.keys()))
    summary: dict[str, object] = {
        "discovered_sources_total": len(sources),
        "active_sources": active_count,
        "new_candidates": new_candidates,
        "fetched_with_yield": len(discovered_nodes),
        "by_channel": dict(sorted(by_channel.items())),
    }
    return discovered_nodes, channel_of_source, summary


def _load_ip_persistence(out_dir: Path) -> dict[str, dict[str, object]]:
    path = out_dir / IP_PERSISTENCE_FILENAME
    if not path.exists():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return {}
    raw_ips = doc.get("ips") if isinstance(doc, dict) else None
    if not isinstance(raw_ips, dict):
        return {}
    clean: dict[str, dict[str, object]] = {}
    for k, v in raw_ips.items():
        ip_str = _public_ip(str(k))
        if not ip_str or not isinstance(v, dict):
            continue
        first_seen = str(v.get("first_seen_at") or "").strip()
        last_seen = str(v.get("last_seen_at") or first_seen).strip()
        try:
            seen_runs = max(1, int(v.get("seen_runs") or 1))
        except (TypeError, ValueError):
            seen_runs = 1
        if first_seen:
            clean[ip_str] = {
                "first_seen_at": first_seen,
                "last_seen_at": last_seen or first_seen,
                "seen_runs": seen_runs,
            }
    return clean


def _update_ip_persistence(
    persistence: dict[str, dict[str, object]],
    seen_ips: Iterable[str],
    *,
    now_iso: str | None = None,
) -> dict[str, dict[str, object]]:
    stamp = now_iso or _utcnow_iso()
    updated = dict(persistence)
    for raw_ip in seen_ips:
        ip_str = _public_ip(str(raw_ip or ""))
        if not ip_str or _is_forbidden_node_ip(ip_str) or _is_shared_cdn_ip(ip_str):
            continue
        prev = updated.get(ip_str)
        if isinstance(prev, dict):
            updated[ip_str] = {
                "first_seen_at": str(prev.get("first_seen_at") or stamp),
                "last_seen_at": stamp,
                "seen_runs": max(1, int(prev.get("seen_runs") or 0)) + 1,
            }
        else:
            updated[ip_str] = {
                "first_seen_at": stamp,
                "last_seen_at": stamp,
                "seen_runs": 1,
            }
    return updated


def _save_ip_persistence(out_dir: Path, persistence: dict[str, dict[str, object]]) -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    kept: dict[str, dict[str, object]] = {}
    for ip_str, rec in persistence.items():
        if not isinstance(rec, dict):
            continue
        last_seen = str(rec.get("last_seen_at") or rec.get("first_seen_at") or "")
        if last_seen:
            try:
                last_dt = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
                if last_dt < cutoff:
                    continue
            except ValueError:
                pass
        kept[ip_str] = rec
    if len(kept) > MAX_PERSISTENCE_IPS:
        ranked = sorted(
            kept.items(),
            key=lambda kv: (int(kv[1].get("seen_runs") or 0), str(kv[1].get("last_seen_at") or "")),
            reverse=True,
        )
        kept = dict(ranked[:MAX_PERSISTENCE_IPS])
    doc = {"version": 1, "updated_at": _utcnow_iso(), "ips": kept}
    payload = (json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    _atomic_write(out_dir / IP_PERSISTENCE_FILENAME, payload)


def _is_persistent_alive(
    ip_str: str,
    persistence: dict[str, dict[str, object]] | None,
    *,
    now_dt: datetime | None = None,
) -> bool:
    if not persistence:
        return False
    rec = persistence.get(ip_str)
    if not isinstance(rec, dict):
        return False
    try:
        seen_runs = int(rec.get("seen_runs") or 0)
    except (TypeError, ValueError):
        seen_runs = 0
    if seen_runs >= PERSISTENCE_PROMOTE_MIN_RUNS:
        return True
    first_seen = str(rec.get("first_seen_at") or "").strip()
    if first_seen:
        try:
            first_dt = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
            ref_dt = now_dt or datetime.now(timezone.utc)
            if (ref_dt - first_dt) >= timedelta(hours=PERSISTENCE_PROMOTE_MIN_HOURS):
                return True
        except ValueError:
            pass
    return False


def _probe_auto_discovered_endpoints(
    all_source_payloads: dict[str, list[dict[str, object]]],
    *,
    goida_nodes: list[dict[str, object]] | None = None,
    probe_cache: dict[tuple[str, int], bool] | None = None,
    probe_timeout: float = AUTO_PROBE_TIMEOUT,
    probe_workers: int = AUTO_PROBE_WORKERS,
    probe_max_seconds: float = AUTO_PROBE_MAX_SECONDS,
    probe_max_endpoints: int = AUTO_PROBE_MAX_ENDPOINTS,
) -> dict[tuple[str, int], bool]:
    """Bounded TCP liveness probe over up to 3,000 uncached non-official TCP endpoints (non-web ports first)."""
    ep_hits: Counter[tuple[str, int]] = Counter()

    def _collect(nodes: list[dict[str, object]]) -> None:
        for rec in nodes:
            ip_str = _public_ip(str(rec.get("ip") or ""))
            port = _parse_port(rec.get("port"))
            transport = str(rec.get("transport") or "").strip().lower()
            if not ip_str or port is None or transport != "tcp":
                continue
            if _is_forbidden_node_ip(ip_str) or _is_shared_cdn_ip(ip_str):
                continue
            ep_hits[(ip_str, port)] += 1

    for nodes in all_source_payloads.values():
        if nodes:
            _collect(nodes)
    if goida_nodes:
        _collect(goida_nodes)

    results: dict[tuple[str, int], bool] = {}
    uncached: list[tuple[str, int]] = []
    for ep in ep_hits:
        if probe_cache is not None:
            with _PROBE_CACHE_LOCK:
                if ep in probe_cache:
                    results[ep] = probe_cache[ep]
                    continue
        uncached.append(ep)

    if uncached and probe_max_endpoints > 0:
        # Prioritize non-web-port endpoints and higher-frequency endpoints within the 3,000 cap
        uncached.sort(key=lambda ep: (1 if ep[1] in WEB_PORTS else 0, -ep_hits[ep], ep[0], ep[1]))
        to_probe = uncached[:probe_max_endpoints]
        probed = _probe_tcp_endpoints_batch(
            to_probe,
            timeout=probe_timeout,
            max_workers=probe_workers,
            max_seconds=probe_max_seconds,
            cache=probe_cache,
            mark_incomplete_false=False,
        )
        results.update(probed)
    return results


def _collect_fixed_source_ips(
    out_dir: Path,
    extra_payloads: dict[str, list[dict[str, object]]] | None = None,
) -> set[str]:
    """Collect all public IPs belonging to the standalone fixed SOURCES feeds."""
    fixed_ips: set[str] = set()
    extras = extra_payloads or {}

    def _add_ip(raw_val: object) -> None:
        ip_str = _public_ip(str(raw_val or ""))
        if ip_str:
            fixed_ips.add(ip_str)

    for src_name in FIXED_DELTA_EXCLUDE_SOURCES:
        mem_nodes = extras.get(src_name)
        if mem_nodes:
            for rec in mem_nodes:
                _add_ip(rec.get("ip"))

        if src_name == "mullvad":
            path = out_dir / "mullvad.json"
            if path.exists():
                try:
                    doc = json.loads(path.read_text(encoding="utf-8"))
                    relays = (doc.get("wireguard") or {}).get("relays") if isinstance(doc, dict) else None
                    if isinstance(relays, list):
                        for relay in relays:
                            if isinstance(relay, dict):
                                _add_ip(relay.get("ipv4_addr_in"))
                                _add_ip(relay.get("ipv6_addr_in"))
                except (OSError, ValueError, json.JSONDecodeError):
                    pass
        elif src_name in ("goida_proxies", "vpngate", "protonvpn", "tgparse"):
            path = out_dir / f"{src_name}.json"
            for rec in _load_cached_nodes_list(path):
                _add_ip(rec.get("ip"))
        else:
            path = out_dir / f"{src_name}.txt"
            if path.exists():
                try:
                    for raw_line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                        line = raw_line.strip()
                        if not line or line.startswith(("#", "//", ";")):
                            continue
                        if line.startswith("[") and "]:" in line:
                            line = line[1:].split("]:", 1)[0]
                        elif ":" in line and line.count(":") == 1:
                            line = line.split(":", 1)[0]
                        _add_ip(line)
                except OSError:
                    pass
    return fixed_ips


def build_auto_tiered_outputs(
    all_source_payloads: dict[str, list[dict[str, object]]],
    *,
    channel_of_source: dict[str, str] | None = None,
    goida_nodes: list[dict[str, object]] | None = None,
    official_nodes: dict[str, list[dict[str, object]]] | None = None,
    probe_tcp: bool = False,
    probe_auto_tcp: bool = False,
    probe_cache: dict[tuple[str, int], bool] | None = None,
    auto_probe_results: dict[tuple[str, int], bool] | None = None,
    auto_probe_timeout: float = AUTO_PROBE_TIMEOUT,
    auto_probe_workers: int = AUTO_PROBE_WORKERS,
    auto_probe_max_seconds: float = AUTO_PROBE_MAX_SECONDS,
    auto_probe_max_endpoints: int = AUTO_PROBE_MAX_ENDPOINTS,
    persistence_records: dict[str, dict[str, object]] | None = None,
    fixed_source_ips: set[str] | None = None,
    max_output_bytes: int = AUTO_OUTPUT_MAX_BYTES,
) -> tuple[tuple[bytes, int], tuple[bytes, int] | None, tuple[bytes, int]]:
    """Build auto_discovered_all.json, auto_verified_formal.json, and auto_pending_delta.json."""
    channel_map = channel_of_source or {}
    merged: dict[str, dict[str, object]] = {}
    eff_probe_results = auto_probe_results
    if probe_auto_tcp and eff_probe_results is None:
        eff_probe_results = _probe_auto_discovered_endpoints(
            all_source_payloads,
            goida_nodes=goida_nodes,
            probe_cache=probe_cache,
            probe_timeout=auto_probe_timeout,
            probe_workers=auto_probe_workers,
            probe_max_seconds=auto_probe_max_seconds,
            probe_max_endpoints=auto_probe_max_endpoints,
        )
    now_dt = datetime.now(timezone.utc)

    def _ingest_bucket(src_key: str, ch_type: str, nodes: list[dict[str, object]], *, is_goida: bool = False, is_official: bool = False) -> None:
        for rec in nodes:
            ip_str = _public_ip(str(rec.get("ip") or ""))
            port = _parse_port(rec.get("port"))
            protocol = str(rec.get("protocol") or "").strip().lower()
            transport = str(rec.get("transport") or "").strip().lower()
            server = str(rec.get("server") or ip_str or "").strip()
            if not ip_str or _is_forbidden_node_ip(ip_str) or _is_shared_cdn_ip(ip_str):
                continue
            if not is_official and (port is None or not protocol or transport not in ("tcp", "udp")):
                continue
            if server and server != ip_str and _is_poisoned_server_domain(server):
                server = ip_str
            liveness_raw = rec.get("liveness")
            liveness = str(liveness_raw).strip() if isinstance(liveness_raw, str) and liveness_raw.strip() else None

            if not is_official and probe_auto_tcp and eff_probe_results is not None and transport == "tcp" and port is not None:
                ep_pair = (ip_str, port)
                if ep_pair in eff_probe_results:
                    if not eff_probe_results[ep_pair]:
                        continue
                    liveness = "tcp_alive"

            bucket = merged.get(ip_str)
            if bucket is None:
                bucket = {
                    "sources": {src_key},
                    "channels": {ch_type},
                    "goida": is_goida,
                    "official": is_official,
                    "endpoints": {},
                }
                merged[ip_str] = bucket
            else:
                bucket["sources"].add(src_key)
                bucket["channels"].add(ch_type)
                if is_goida:
                    bucket["goida"] = True
                if is_official:
                    bucket["official"] = True

            eff_port = port if port is not None else 0
            eff_proto = protocol or "vpn"
            eff_trans = transport if transport in ("tcp", "udp") else "any"
            ep_key = (eff_port, eff_proto, eff_trans)
            ep_meta = bucket["endpoints"].get(ep_key)
            if ep_meta is None:
                bucket["endpoints"][ep_key] = {"server": server or ip_str, "sources": {src_key}, "liveness": liveness}
            else:
                if server and server != ip_str and (ep_meta["server"] == ip_str or server < ep_meta["server"]):
                    ep_meta["server"] = server
                ep_meta["sources"].add(src_key)
                if liveness == "tcp_alive" or (liveness and not ep_meta.get("liveness")):
                    ep_meta["liveness"] = liveness

    for src_key, nodes in all_source_payloads.items():
        if nodes:
            _ingest_bucket(src_key, channel_map.get(src_key, "github"), nodes)
    if goida_nodes:
        _ingest_bucket("goida_proxies", "github", goida_nodes, is_goida=True)
    for off_key, off_list in (official_nodes or {}).items():
        if off_list:
            _ingest_bucket(off_key, "official", off_list, is_official=True)

    all_items: list[dict[str, object]] = []
    formal_items: list[dict[str, object]] = []

    for ip_str, meta in merged.items():
        sources_sorted = sorted(meta["sources"])
        channels_sorted = sorted(meta["channels"])
        endpoints = meta["endpoints"]
        # Pick best representative endpoint (prefer non-web-port when available)
        nonweb_eps = [(ep, em) for ep, em in endpoints.items() if ep[0] not in WEB_PORTS and ep[0] > 0]
        pool_eps = nonweb_eps if nonweb_eps else list(endpoints.items())
        best_choice = None
        for ep_key, ep_meta in pool_eps:
            ep_port, ep_proto, ep_trans = ep_key
            ep_srv = str(ep_meta["server"])
            ep_hits = len(ep_meta["sources"])
            ep_live = ep_meta.get("liveness")
            rank = _proxy_candidate_rank((ip_str, ep_port, ep_proto, ep_trans), ep_srv, ep_hits, ep_live)
            if best_choice is None or rank < best_choice[0]:
                best_choice = (rank, ep_port, ep_proto, ep_trans, ep_srv, ep_live)
        assert best_choice is not None
        _, rep_port, rep_proto, rep_trans, rep_srv, rep_live = best_choice

        src_cnt = len(sources_sorted)
        ch_cnt = len(channels_sorted)
        is_nonweb = rep_port > 0 and rep_port not in WEB_PORTS
        is_corroborated = src_cnt >= 2 or ch_cnt >= 2
        if is_corroborated and is_nonweb:
            tier = "corroborated_nonweb"
        elif is_corroborated:
            tier = "corroborated_webport"
        else:
            tier = "single_source"

        node_obj: dict[str, object] = {
            "ip": ip_str,
            "protocol": rep_proto,
            "transport": rep_trans,
            "server": rep_srv,
            "source_count": src_cnt,
            "sources": [s[:48] for s in sources_sorted[:3]],
            "channel_types": channels_sorted,
            "verification_tier": tier,
        }
        if rep_port > 0:
            node_obj["port"] = rep_port
        if rep_live:
            node_obj["liveness"] = rep_live
        all_items.append(node_obj)

        is_persistent = (
            not is_corroborated
            and not meta["goida"]
            and not meta["official"]
            and is_nonweb
            and rep_live == "tcp_alive"
            and _is_persistent_alive(ip_str, persistence_records, now_dt=now_dt)
        )

        socks5_probed_blocked = (
            probe_auto_tcp
            and rep_proto == "socks5"
            and not meta["official"]
            and not meta["goida"]
            and rep_live != "tcp_alive"
        )
        # Formal auto_approve eligibility: corroborated non-web-port (tcp_alive required for socks5 when probing) OR persistent_alive OR goida_proxies non-web-port OR official non-CDN
        if (is_corroborated and is_nonweb and not socks5_probed_blocked) or is_persistent or (meta["goida"] and is_nonweb) or meta["official"]:
            formal_obj = dict(node_obj)
            if meta["official"]:
                formal_obj["verification_tier"] = "official"
            elif is_corroborated and is_nonweb:
                formal_obj["verification_tier"] = "corroborated_nonweb"
            elif is_persistent:
                formal_obj["verification_tier"] = "persistent_alive"
            elif meta["goida"]:
                formal_obj["verification_tier"] = "goida_nonweb"
            formal_items.append(formal_obj)

    def _sort_key(item: dict[str, object]) -> tuple[int, int, int, str]:
        tier = str(item.get("verification_tier") or "")
        tier_rank_map = {
            "corroborated_nonweb": 0,
            "persistent_alive": 1,
            "goida_nonweb": 2,
            "official": 3,
            "corroborated_webport": 4,
        }
        tier_rank = tier_rank_map.get(tier, 5)
        live_rank = 0 if item.get("liveness") == "tcp_alive" else 1
        return (tier_rank, -int(item.get("source_count") or 0), live_rank, str(item["ip"]))

    all_items.sort(key=_sort_key)
    all_items = all_items[:AUTO_DISCOVERED_MAX_NODES]
    formal_items.sort(key=_sort_key)
    formal_items = formal_items[:AUTO_VERIFIED_MAX_NODES]

    def _origins_for_items(items: list[dict[str, object]]) -> dict[str, object] | None:
        used: list[str] = []
        for item in items:
            srcs = item.get("sources")
            if isinstance(srcs, list):
                used.extend(str(s) for s in srcs)
        origins = _source_origins_meta(used)
        return {"source_origins": origins} if origins else None

    all_stats: dict[str, object] = {
        "unique_nodes": len(all_items),
        "corroborated_nodes": sum(1 for item in all_items if int(item.get("source_count") or 0) >= 2),
        "corroborated_nonweb_nodes": sum(1 for item in all_items if item.get("verification_tier") == "corroborated_nonweb"),
        "max_source_count": max((int(item.get("source_count") or 0) for item in all_items), default=0),
        "probe_tcp": bool(probe_tcp or probe_auto_tcp),
    }
    all_out = _serialize_proxy_json(
        "auto_discovered_all",
        all_items,
        all_stats,
        max_bytes=max_output_bytes,
        compact=True,
        extra_meta=_origins_for_items(all_items),
    )

    formal_out: tuple[bytes, int] | None = None
    kept_formal_count = 0
    if formal_items:
        formal_stats: dict[str, object] = {
            "unique_nodes": len(formal_items),
            "corroborated_nonweb_nodes": sum(1 for item in formal_items if item.get("verification_tier") == "corroborated_nonweb"),
            "persistent_alive_nodes": sum(1 for item in formal_items if item.get("verification_tier") == "persistent_alive"),
            "official_nodes": sum(1 for item in formal_items if item.get("verification_tier") == "official"),
            "goida_nonweb_nodes": sum(1 for item in formal_items if item.get("verification_tier") == "goida_nonweb"),
            "probe_tcp": bool(probe_tcp or probe_auto_tcp),
        }
        formal_out = _serialize_proxy_json(
            "auto_verified_formal",
            formal_items,
            formal_stats,
            max_bytes=max_output_bytes,
            compact=True,
            extra_meta=_origins_for_items(formal_items),
        )
        kept_formal_count = int(formal_out[1])

    formal_ips = {str(item["ip"]) for item in formal_items[:kept_formal_count]}
    excluded_fixed_ips = fixed_source_ips or set()
    delta_items = [
        dict(item)
        for item in all_items
        if str(item["ip"]) not in formal_ips
        and str(item["ip"]) not in excluded_fixed_ips
        and int(item.get("port") or 0) > 0
        and not _is_forbidden_node_ip(str(item["ip"]))
        and not _is_shared_cdn_ip(str(item["ip"]))
    ]
    delta_items.sort(key=_sort_key)
    delta_items = delta_items[:AUTO_PENDING_DELTA_MAX_NODES]

    delta_stats: dict[str, object] = {
        "unique_nodes": len(delta_items),
        "corroborated_nodes": sum(1 for item in delta_items if int(item.get("source_count") or 0) >= 2),
        "max_source_count": max((int(item.get("source_count") or 0) for item in delta_items), default=0),
        "probe_tcp": bool(probe_tcp or probe_auto_tcp),
    }
    delta_out = _serialize_proxy_json(
        "auto_pending_delta",
        delta_items,
        delta_stats,
        max_bytes=max_output_bytes,
        compact=True,
        extra_meta=_origins_for_items(delta_items),
    )

    return all_out, formal_out, delta_out


def build_auto_tiered_feeds(
    all_source_payloads: dict[str, list[dict[str, object]]],
    *,
    channel_of_source: dict[str, str] | None = None,
    goida_nodes: list[dict[str, object]] | None = None,
    official_nodes: dict[str, list[dict[str, object]]] | None = None,
    probe_tcp: bool = False,
) -> tuple[tuple[bytes, int], tuple[bytes, int] | None]:
    """Build auto_discovered_all.json (full pool) and auto_verified_formal.json (auto_approve-ready)."""
    all_out, formal_out, _delta_out = build_auto_tiered_outputs(
        all_source_payloads,
        channel_of_source=channel_of_source,
        goida_nodes=goida_nodes,
        official_nodes=official_nodes,
        probe_tcp=probe_tcp,
    )
    return all_out, formal_out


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
    "clashgithub": ("https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub", _sync_proxy_source("clashgithub", "clashgithub.json")),
    "goida_proxies": (None, sync_goida_proxies),
    "igareck_black": (None, sync_igareck_black),
}
OPTIONAL_SOURCES = frozenset({"igareck_black", "barry_far", "epodonios", "aiboboxx"})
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


def _write_guarded_aggregated_file(
    out_dir: Path,
    filename: str,
    payload: bytes,
    count: int,
    aggregated_meta: dict,
    extra_meta: dict[str, object] | None = None,
) -> None:
    prev_entry = aggregated_meta.get(filename)
    prev_count = (
        int(prev_entry["count"])
        if (out_dir / filename).exists()
        and isinstance(prev_entry, dict)
        and isinstance(prev_entry.get("count"), int)
        else _inspect_snapshot_count(out_dir / filename)
    )
    if (
        prev_count is not None
        and prev_count >= MIN_SHRINK_FLOOR
        and count < prev_count * MIN_SHRINK_RATIO
    ):
        reason = (
            f"{filename} shrunk from {prev_count} to {count} "
            f"(< {int(MIN_SHRINK_RATIO * 100)}% of previous snapshot; kept last-known-good)"
        )
        aggregated_meta[filename] = {
            **(prev_entry if isinstance(prev_entry, dict) else {}),
            "ok": False,
            "last_error": f"ShrinkGuardError: {reason}",
            "last_attempt_at": _utcnow_iso(),
        }
        print(f"[WARN] {filename} blocked by shrink guard: {reason}", file=sys.stderr)
        return

    _atomic_write(out_dir / filename, payload)
    meta_out: dict[str, object] = {
        "ok": True,
        "updated_at": _utcnow_iso(),
        "count": count,
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    if extra_meta:
        meta_out.update(extra_meta)
    aggregated_meta[filename] = meta_out
    print(f"[OK] {filename}={count}")


def _load_cached_nodes_list(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("nodes"), list):
            return doc["nodes"]
    except (OSError, ValueError, json.JSONDecodeError):
        pass
    return []


def run_sync(
    out_dir: Path,
    selected: list[str],
    timeout: int = 25,
    *,
    probe_tcp: bool = False,
    probe_auto_tcp: bool = False,
    probe_timeout: float = 1.5,
    probe_workers: int = 48,
    discover_github: bool = False,
    discover_telegram: bool = False,
    discover_web: bool = False,
    max_discover_repos: int = 80,
    max_active_github: int = 600,
    max_active_telegram: int = 120,
    max_active_web: int = 120,
    pace_seconds: float = 0.2,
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
    synced_special_nodes: dict[str, list[dict[str, object]]] = {}

    succeeded = 0
    failed = 0
    for name in selected:
        url, handler = SOURCES[name]
        source_meta = SOURCE_METADATA.get(name) or {}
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
                    **source_meta,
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
                if filename.endswith(".json"):
                    doc = json.loads(content.decode("utf-8"))
                    if isinstance(doc, dict) and isinstance(doc.get("nodes"), list):
                        if name in PROXY_AGGREGATOR_SOURCES:
                            proxy_feed_nodes[name] = doc["nodes"]
                        elif name in ("goida_proxies", "vpngate", "protonvpn"):
                            synced_special_nodes[name] = doc["nodes"]
            results[name] = {
                **source_meta,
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
                **source_meta,
                "ok": False,
                "last_error": f"{type(exc).__name__}: {exc}",
                "last_attempt_at": _utcnow_iso(),
            }
            print(f"[WARN] {name} failed (kept previous snapshot if any): {exc}", file=sys.stderr)

    ordered_payloads: dict[str, list[dict[str, object]]] = {}
    if proxy_feed_nodes:
        selected_set = set(selected)
        for feed_key in PROXY_AGGREGATOR_SOURCES:
            if feed_key in proxy_feed_nodes:
                ordered_payloads[feed_key] = proxy_feed_nodes[feed_key]
            elif feed_key in selected_set:
                cached_nodes = _load_cached_nodes_list(out_dir / f"{feed_key}.json")
                if cached_nodes:
                    ordered_payloads[feed_key] = cached_nodes
        for extra_key, extra_nodes in proxy_feed_nodes.items():
            ordered_payloads.setdefault(extra_key, extra_nodes)
        agg_bytes, agg_count = build_aggregated_proxy_feed(ordered_payloads, probe_tcp=probe_tcp)
        _write_guarded_aggregated_file(
            out_dir,
            AGGREGATED_PROXY_FILENAME,
            agg_bytes,
            agg_count,
            aggregated_meta,
            extra_meta={"feeds": list(ordered_payloads.keys())},
        )

    discovery_summary: dict[str, object] | None = None
    if discover_github or discover_telegram or discover_web:
        disc_nodes, disc_channels, discovery_summary = run_discovery_cycle(
            out_dir,
            discover_github=discover_github,
            discover_telegram=discover_telegram,
            discover_web=discover_web,
            timeout=timeout,
            max_discover_repos=max_discover_repos,
            max_active_github=max_active_github,
            max_active_telegram=max_active_telegram,
            max_active_web=max_active_web,
            probe_tcp=probe_tcp,
            probe_timeout=probe_timeout,
            probe_workers=probe_workers,
            dns_cache=dns_cache,
            probe_cache=probe_cache,
            pace_seconds=pace_seconds,
        )
        # Merge fixed proxy aggregators + newly discovered sources
        combined_payloads: dict[str, list[dict[str, object]]] = dict(ordered_payloads)
        combined_channels: dict[str, str] = {k: "github" for k in ordered_payloads}
        official_buckets: dict[str, list[dict[str, object]]] = {}
        for off_key in ("vpngate", "protonvpn"):
            off_list = synced_special_nodes.get(off_key) or _load_cached_nodes_list(out_dir / f"{off_key}.json")
            if off_list:
                official_buckets[off_key] = off_list
        for sid, s_nodes in disc_nodes.items():
            ch = disc_channels.get(sid, "web")
            if ch == "official":
                official_buckets[sid] = s_nodes
            else:
                combined_payloads[sid] = s_nodes
                combined_channels[sid] = ch
        goida_list = synced_special_nodes.get("goida_proxies") or _load_cached_nodes_list(out_dir / "goida_proxies.json")

        if combined_payloads or goida_list or official_buckets:
            persistence = _load_ip_persistence(out_dir)
            auto_probe_results: dict[tuple[str, int], bool] | None = None
            if probe_auto_tcp:
                auto_probe_results = _probe_auto_discovered_endpoints(
                    combined_payloads,
                    goida_nodes=goida_list,
                    probe_cache=probe_cache,
                )

            surviving_ips: set[str] = set()
            for bucket_nodes in list(combined_payloads.values()) + ([goida_list] if goida_list else []):
                for rec in bucket_nodes or ():
                    ip_str = _public_ip(str(rec.get("ip") or ""))
                    port = _parse_port(rec.get("port"))
                    transport = str(rec.get("transport") or "").strip().lower()
                    if not ip_str or port is None or transport not in ("tcp", "udp"):
                        continue
                    if _is_forbidden_node_ip(ip_str) or _is_shared_cdn_ip(ip_str):
                        continue
                    if probe_auto_tcp and auto_probe_results is not None and transport == "tcp":
                        ep = (ip_str, port)
                        if ep in auto_probe_results and not auto_probe_results[ep]:
                            continue
                    surviving_ips.add(ip_str)

            persistence = _update_ip_persistence(persistence, surviving_ips)
            fixed_ips = _collect_fixed_source_ips(
                out_dir,
                extra_payloads={**proxy_feed_nodes, **synced_special_nodes},
            )
            all_out, formal_out, delta_out = build_auto_tiered_outputs(
                combined_payloads,
                channel_of_source=combined_channels,
                goida_nodes=goida_list,
                official_nodes=official_buckets,
                probe_tcp=probe_tcp,
                probe_auto_tcp=probe_auto_tcp,
                probe_cache=probe_cache,
                auto_probe_results=auto_probe_results,
                persistence_records=persistence,
                fixed_source_ips=fixed_ips,
            )
            _save_ip_persistence(out_dir, persistence)
            _write_guarded_aggregated_file(
                out_dir,
                AUTO_DISCOVERED_ALL_FILENAME,
                all_out[0],
                all_out[1],
                aggregated_meta,
            )
            if formal_out is not None:
                _write_guarded_aggregated_file(
                    out_dir,
                    AUTO_VERIFIED_FORMAL_FILENAME,
                    formal_out[0],
                    formal_out[1],
                    aggregated_meta,
                )
            _write_guarded_aggregated_file(
                out_dir,
                AUTO_PENDING_DELTA_FILENAME,
                delta_out[0],
                delta_out[1],
                aggregated_meta,
            )

    manifest: dict[str, object] = {
        "generated_at": _utcnow_iso(),
        "succeeded": succeeded,
        "failed": failed,
        "sources": results,
    }
    if aggregated_meta:
        manifest["aggregated"] = aggregated_meta
    if discovery_summary is not None:
        manifest["discovery"] = discovery_summary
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
        "--probe-auto-tcp",
        action="store_true",
        help="Bounded TCP probe on up to 4,500 uncached non-official endpoints in auto-discovery pool",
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
    parser.add_argument("--discover-all", action="store_true", help="Enable automated GitHub + Telegram + Web discovery")
    parser.add_argument("--discover-github", action="store_true", help="Enable GitHub repository/tree/README discovery")
    parser.add_argument("--discover-telegram", action="store_true", help="Enable Telegram t.me/s/ scraping and snowballing")
    parser.add_argument("--discover-web", action="store_true", help="Enable open web/RSS/Telegraph/Rentry/official API discovery")
    parser.add_argument("--max-discover-repos", type=int, default=80, help="Max new GitHub repos to inspect per run (default: 80)")
    parser.add_argument("--max-active-github", type=int, default=600, help="Max GitHub raw sources to poll per run (default: 600)")
    parser.add_argument("--max-active-telegram", type=int, default=120, help="Max Telegram channels to poll per run (default: 120)")
    parser.add_argument("--max-active-web", type=int, default=120, help="Max open web/RSS/official sources to poll per run (default: 120)")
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
    d_gh = bool(args.discover_all or args.discover_github)
    d_tg = bool(args.discover_all or args.discover_telegram)
    d_web = bool(args.discover_all or args.discover_web)
    manifest = run_sync(
        Path(args.out),
        selected,
        timeout=args.timeout,
        probe_tcp=args.probe_tcp,
        probe_auto_tcp=args.probe_auto_tcp,
        probe_timeout=args.probe_timeout,
        probe_workers=args.probe_workers,
        discover_github=d_gh,
        discover_telegram=d_tg,
        discover_web=d_web,
        max_discover_repos=args.max_discover_repos,
        max_active_github=args.max_active_github,
        max_active_telegram=args.max_active_telegram,
        max_active_web=args.max_active_web,
    )
    disc_yield = int((manifest.get("discovery") or {}).get("fetched_with_yield") or 0)
    if args.strict and manifest["succeeded"] == 0 and disc_yield == 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
