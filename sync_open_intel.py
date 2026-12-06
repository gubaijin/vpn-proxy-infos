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
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

USER_AGENT = "Watchtower-OpenIntelMirror/1.0"
MAX_FETCH_BYTES = 10 * 1024 * 1024
WEB_PORTS = {80, 443, 8080, 8081, 8443}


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
    if not addr.is_global or addr.is_multicast:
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
        ip = _public_ip(line)
        if ip and ip not in seen:
            seen.add(ip)
            items.append(ip)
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
    "protonvpn": ("https://api.protonmail.ch/vpn/logicals", sync_protonvpn),
    "nordvpn": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/main/nordvpn.txt", _sync_plain_source("nordvpn.txt")),
    "ivpn": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/main/ivpn.txt", _sync_plain_source("ivpn.txt")),
    "windscribe": ("https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/main/windscribe.txt", _sync_plain_source("windscribe.txt")),
    "tor_exit": ("https://check.torproject.org/torbulkexitlist", _sync_plain_source("tor_exit.txt")),
    "az0_vpn_ip": ("https://raw.githubusercontent.com/az0/vpn_ip/main/ip.txt", _sync_plain_source("az0_vpn_ip.txt")),
    "x4bnet_vpn_ipv4": ("https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt", _sync_plain_source("x4bnet_vpn_ipv4.txt")),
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
