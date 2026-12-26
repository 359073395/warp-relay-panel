"""Cloudflare WARP 免费账号注册与优选端点池生成（纯 Python 零额外加密依赖）。"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import random
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# RFC 7748 Curve25519 常量
_P = (1 << 255) - 19
_A24 = 121665

# NIST P-256 (secp256r1) 常量，用于生成 MASQUE 设备密钥对（零第三方加密依赖）
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_P256_SEC1_HEAD = bytes.fromhex("30770201010420")
_P256_SEC1_MID = bytes.fromhex("a00a06082a8648ce3d030107a144034200")

# 来自 Cloudflare WARP / CMToolbox WARP.yaml 的优选端点网段
WARP_IPV4_CIDRS = [
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "8.6.112.0/24",
    "8.34.70.0/24",
    "8.34.146.0/24",
    "8.35.211.0/24",
    "8.39.125.0/24",
    "8.39.204.0/24",
    "8.39.214.0/24",
    "8.47.69.0/24",
]

WARP_PORTS = [2408, 500, 1701, 4500, 894, 908, 942, 1018]

MASQUE_H2_CIDRS = ["162.159.198.0/24", "162.159.199.0/24"]
MASQUE_H2_PORTS = [443, 4443, 8443, 8095, 500, 1701, 4500]
MASQUE_H3_HOSTS = ["162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"]
MASQUE_H3_PORTS = [443, 4443, 8443, 8095]

DEFAULT_WARP_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
MASQUE_EDGE_URI = "https://cloudflareaccess.com"
MASQUE_EDGE_PUBKEY_FALLBACK = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w=="
)
MASQUE_SNI_POOL = (
    "www.temu.com",
    "us.temu.com",
    "eu.temu.com",
    "www.cloudflare.com",
    "www.shopify.com",
    "www.canva.com",
    "www.paypal.com",
    "www.digitalocean.com",
    "www.shein.com",
)
AWG_I1_PROFILES = (
    ("www.cloudflare.com", ("104.16.123.96", "104.16.124.96")),
    ("www.ifanr.com", ("172.66.132.166", "172.66.140.72")),
    ("www.made-in-china.com", ("104.18.15.186", "104.18.14.186")),
    ("www.shopify.com", ("104.18.42.163", "172.64.145.93")),
    ("www.canva.com", ("104.16.102.112", "104.16.103.112")),
    ("www.udemy.com", ("104.16.142.237", "104.16.143.237")),
    ("www.paypal.com", ("104.18.6.168", "104.18.7.168")),
    ("www.digitalocean.com", ("104.19.174.68", "104.19.173.68")),
    ("www.namecheap.com", ("104.19.251.10", "104.19.250.10")),
    ("www.gitlab.com", ("172.65.251.78",)),
    ("www.shein.com", ("104.18.0.237", "104.18.1.237")),
)
AWG_I1_TTL = (60, 120, 300, 600, 900, 1800, 3600)


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    dummy = swap * ((x_2 ^ x_3) & ((1 << 256) - 1))
    return x_2 ^ dummy, x_3 ^ dummy


def _x25519(k_bytes: bytes, u_bytes: bytes) -> bytes:
    k_list = bytearray(k_bytes)
    k_list[0] &= 248
    k_list[31] &= 127
    k_list[31] |= 64
    k = int.from_bytes(k_list, "little")

    u_list = bytearray(u_bytes)
    u_list[31] &= 127
    u = int.from_bytes(u_list, "little") % _P

    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        a = (x_2 + z_2) % _P
        aa = (a * a) % _P
        b = (x_2 - z_2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x_3 + z_3) % _P
        d = (x_3 - z_3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x_3 = pow((da + cb) % _P, 2, _P)
        z_3 = (x_1 * pow((da - cb) % _P, 2, _P)) % _P
        x_2 = (aa * bb) % _P
        z_2 = (e * ((aa + _A24 * e) % _P)) % _P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    res = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def generate_wg_keypair() -> tuple[str, str]:
    priv = bytearray(os.urandom(32))
    priv[0] &= 248
    priv[31] &= 127
    priv[31] |= 64
    priv_bytes = bytes(priv)
    basepoint = (9).to_bytes(32, "little")
    pub_bytes = _x25519(priv_bytes, basepoint)
    return base64.b64encode(priv_bytes).decode("ascii"), base64.b64encode(pub_bytes).decode("ascii")


def _p256_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, _P256_P - 2, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P256_P - 2, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def generate_masque_keypair() -> tuple[str, str]:
    """生成 NIST P-256 密钥对，返回 (SEC1 私钥 Base64, SPKI 公钥 Base64)。"""
    d = (int.from_bytes(os.urandom(32), "big") % (_P256_N - 1)) + 1
    res: tuple[int, int] | None = None
    cur: tuple[int, int] | None = (_P256_GX, _P256_GY)
    k = d
    while k:
        if k & 1:
            res = _p256_add(res, cur)
        cur = _p256_add(cur, cur)
        k >>= 1
    assert res is not None
    x, y = res
    seed32 = d.to_bytes(32, "big")
    point65 = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    spki = _P256_SPKI_PREFIX + point65
    sec1 = _P256_SEC1_HEAD + seed32 + _P256_SEC1_MID + point65
    return base64.b64encode(sec1).decode("ascii"), base64.b64encode(spki).decode("ascii")


def parse_wg_reserved(client_id: str | None) -> list[int]:
    if not isinstance(client_id, str) or not client_id.strip():
        return [0, 0, 0]
    try:
        raw = base64.b64decode(client_id.strip())
        if len(raw) == 3:
            return [raw[0], raw[1], raw[2]]
    except Exception:
        pass
    return [0, 0, 0]


def _pem_to_b64_der(pem: str | None) -> str:
    if not pem:
        return ""
    if "-----" not in pem:
        return "".join(pem.split())
    lines = [ln.strip() for ln in pem.splitlines() if ln.strip() and not ln.strip().startswith("-----")]
    return "".join(lines)


def derive_awg_obfs(private_key: str, host: str, port: int) -> dict[str, Any]:
    """基于设备私钥与端点派生稳定的 AmneziaWG 混淆参数与 DNS 伪装包。"""
    seed = hashlib.md5(f"{private_key}|{host}|{port}|awg-obfs".encode("utf-8")).hexdigest()

    def _pick(start: int, span: int) -> int:
        return int(seed[start:start + 4], 16) % span

    jc = 4 + _pick(0, 3)
    jmin = 10 + _pick(4, 41)
    jmax = jmin + 20 + _pick(8, max(1, 81 - jmin))

    domain, ips = AWG_I1_PROFILES[_pick(12, len(AWG_I1_PROFILES))]
    ip_parts = [int(x) for x in ips[_pick(16, len(ips))].split(".")]
    ttl = AWG_I1_TTL[_pick(20, len(AWG_I1_TTL))]

    pkt = bytearray([0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
    for label in domain.split("."):
        enc = label.encode("ascii")
        pkt.append(len(enc))
        pkt.extend(enc)
    pkt.extend([0x00, 0x00, 0x01, 0x00, 0x01])
    pkt.extend([0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01])
    pkt.extend(ttl.to_bytes(4, "big"))
    pkt.extend([0x00, 0x04, ip_parts[0], ip_parts[1], ip_parts[2], ip_parts[3]])
    return {
        "jc": jc,
        "jmin": jmin,
        "jmax": jmax,
        "s1": 0,
        "s2": 0,
        "h1": 1,
        "h2": 2,
        "h3": 3,
        "h4": 4,
        "i1": f"<r 2><b 0x{pkt.hex()}>",
    }


def _http_json(url: str, method: str, payload: dict[str, Any], token: str = "", proxy_url: str | None = None) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "CF-Client-Version": "a-6.11-2223",
        "User-Agent": "okhttp/3.12.1",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    handlers = []
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(req, timeout=12) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _reg_payload(pub_key: str) -> dict[str, Any]:
    from datetime import datetime, timezone
    return {
        "key": pub_key,
        "install_id": "",
        "fcm_token": "",
        "tos": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "model": "PC",
        "serial_number": os.urandom(8).hex(),
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
        "warp_enabled": True,
    }


def register_masque_account(proxy_url: str | None = None) -> dict[str, Any]:
    """注册并升级为 Cloudflare WARP MASQUE（secp256r1）设备凭证。"""
    _, throwaway_pub = generate_wg_keypair()
    sec1_priv, spki_pub = generate_masque_keypair()
    endpoints = [
        "https://api.cloudflareclient.com/v0a4005/reg",
        "https://edge-client-api.vercel.app/v0a4005/reg",
    ]
    proxies_to_try = [proxy_url, None] if proxy_url else [None]
    last_err: Exception | None = None
    for base in endpoints:
        for px in proxies_to_try:
            try:
                reg1 = _http_json(base, "POST", _reg_payload(throwaway_pub), proxy_url=px)
                reg2 = _http_json(
                    f"{base}/{reg1['id']}",
                    "PATCH",
                    {"key": spki_pub, "key_type": "secp256r1", "tunnel_type": "masque"},
                    token=reg1["token"],
                    proxy_url=px,
                )
                cfg = reg2.get("config", {})
                peer = (cfg.get("peers") or [{}])[0]
                addrs = cfg.get("interface", {}).get("addresses", {})
                edge_pub = _pem_to_b64_der(peer.get("public_key")) or MASQUE_EDGE_PUBKEY_FALLBACK
                return {
                    "id": reg2.get("id") or reg1["id"],
                    "private_key": sec1_priv,
                    "public_key": edge_pub,
                    "ipv4": addrs.get("v4", "172.16.0.2"),
                    "ipv6": addrs.get("v6", ""),
                }
            except Exception as exc:
                last_err = exc
    raise RuntimeError(f"MASQUE 账号注册失败: {last_err}")


def register_warp_account(proxy_url: str | None = None) -> dict[str, Any]:
    priv, pub = generate_wg_keypair()
    endpoints = [
        "https://api.cloudflareclient.com/v0a4005/reg",
        "https://edge-client-api.vercel.app/v0a4005/reg",
    ]
    proxies_to_try = [proxy_url, None] if proxy_url else [None]

    last_err: Exception | None = None
    for base in endpoints:
        for px in proxies_to_try:
            try:
                reg = _http_json(base, "POST", _reg_payload(pub), proxy_url=px)
                acc_id = reg["id"]
                token = reg["token"]
                if not reg.get("warp_enabled"):
                    try:
                        _http_json(f"{base}/{acc_id}", "PATCH", {"warp_enabled": True}, token=token, proxy_url=px)
                    except Exception:
                        pass
                cfg = reg.get("config", {})
                peers = cfg.get("peers") or [{}]
                addrs = cfg.get("interface", {}).get("addresses", {})
                acct: dict[str, Any] = {
                    "id": acc_id,
                    "token": token,
                    "private_key": priv,
                    "peer_public_key": peers[0].get("public_key", DEFAULT_WARP_PUBKEY),
                    "reserved": parse_wg_reserved(cfg.get("client_id")),
                    "ipv4": addrs.get("v4", "172.16.0.2"),
                    "ipv6": addrs.get("v6", ""),
                }
                try:
                    acct["masque"] = register_masque_account(proxy_url=px)
                except Exception:
                    pass
                return acct
            except Exception as exc:
                last_err = exc
    raise RuntimeError(f"WARP 账号注册失败: {last_err}")


def ensure_warp_account(account_file: Path, proxy_url: str | None = None) -> dict[str, Any]:
    if account_file.exists():
        try:
            data = json.loads(account_file.read_text(encoding="utf-8"))
            if data.get("private_key") and data.get("peer_public_key"):
                masque = data.get("masque")
                if not isinstance(masque, dict) or not masque.get("private_key"):
                    try:
                        data["masque"] = register_masque_account(proxy_url=proxy_url)
                        account_file.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
                    except Exception:
                        pass
                return data
        except Exception:
            pass
    acct = register_warp_account(proxy_url=proxy_url)
    account_file.parent.mkdir(parents=True, exist_ok=True)
    account_file.write_text(json.dumps(acct, indent=2, ensure_ascii=False), encoding="utf-8")
    return acct


def sample_warp_endpoints(count: int = 12) -> list[tuple[str, int]]:
    """从 Cloudflare 多段 WARP IPv4 池中抽样生成不重复的候选端点列表。"""
    candidates: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    cidrs = list(WARP_IPV4_CIDRS)
    random.shuffle(cidrs)
    attempts = 0
    while len(candidates) < count and attempts < count * 5:
        idx = attempts
        attempts += 1
        net = ipaddress.ip_network(cidrs[idx % len(cidrs)])
        host_offset = random.randint(1, net.num_addresses - 2)
        ip_str = str(net.network_address + host_offset)
        port = WARP_PORTS[idx % len(WARP_PORTS)]
        pair = (ip_str, port)
        if pair not in seen:
            seen.add(pair)
            candidates.append(pair)
    return candidates


def sample_warp_pool(wg_count: int = 8, h2_count: int = 4, h3_count: int = 2) -> list[dict[str, Any]]:
    """同时抽样 WG/AWG 端点与 MASQUE(H2/H3) 端点，避免 UDP 被限流或阻断时全军覆没。"""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    for ip, port in sample_warp_endpoints(wg_count):
        if ("wg", ip, port) not in seen:
            seen.add(("wg", ip, port))
            out.append({"ip": ip, "port": port, "mode": "wg", "delay_ms": None, "speed_mbps": None})

    h2_cidrs = list(MASQUE_H2_CIDRS)
    attempts = 0
    added_h2 = 0
    while added_h2 < h2_count and attempts < h2_count * 10:
        idx = attempts
        attempts += 1
        net = ipaddress.ip_network(h2_cidrs[idx % len(h2_cidrs)])
        ip_str = str(net.network_address + random.randint(2, net.num_addresses - 2))
        port = MASQUE_H2_PORTS[idx % len(MASQUE_H2_PORTS)]
        if ("masque_h2", ip_str, port) not in seen:
            seen.add(("masque_h2", ip_str, port))
            out.append({"ip": ip_str, "port": port, "mode": "masque_h2", "delay_ms": None, "speed_mbps": None})
            added_h2 += 1

    h3_pairs = [(h, p) for p in MASQUE_H3_PORTS for h in MASQUE_H3_HOSTS]
    random.shuffle(h3_pairs)
    for ip_str, port in h3_pairs[:h3_count]:
        if ("masque_h3", ip_str, port) not in seen:
            seen.add(("masque_h3", ip_str, port))
            out.append({"ip": ip_str, "port": port, "mode": "masque_h3", "delay_ms": None, "speed_mbps": None})

    return out


def normalize_warp_endpoints(raw_eps: list[Any]) -> list[dict[str, Any]]:
    """兼容旧版 [ip, port] 列表与新版 {ip, port, mode, delay_ms, speed_mbps} 字典列表。"""
    out: list[dict[str, Any]] = []
    for item in raw_eps or []:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            out.append({"ip": str(item[0]), "port": int(item[1]), "delay_ms": None, "speed_mbps": None})
        elif isinstance(item, dict) and item.get("ip") and item.get("port"):
            delay = item.get("delay_ms")
            speed = item.get("speed_mbps")
            row: dict[str, Any] = {
                "ip": str(item["ip"]),
                "port": int(item["port"]),
                "delay_ms": int(delay) if isinstance(delay, (int, float)) else None,
                "speed_mbps": round(float(speed), 2) if isinstance(speed, (int, float)) else None,
            }
            if item.get("mode") in ("wg", "masque_h2", "masque_h3"):
                row["mode"] = item["mode"]
            out.append(row)
    return out


def assign_endpoint_names(endpoints: list[dict[str, Any]], use_awg: bool = True) -> list[str]:
    """统一为 WG/AWG 与 MASQUE H2/H3 端点分配展示名，保证前后端与内核完全一致。"""
    counts = {"wg": 0, "masque_h2": 0, "masque_h3": 0}
    names: list[str] = []
    for ep in endpoints:
        mode = ep.get("mode") if isinstance(ep, dict) else "wg"
        if mode not in counts:
            mode = "wg"
        counts[mode] += 1
        if mode == "masque_h2":
            nm = f"WARP-H2-{counts[mode]:02d}"
        elif mode == "masque_h3":
            nm = f"WARP-H3-{counts[mode]:02d}"
        else:
            nm = f"WARP-{'AWG' if use_awg else 'WG'}-{counts[mode]:02d}"
        if isinstance(ep, dict):
            ep["name"] = nm
            ep.setdefault("mode", mode)
        names.append(nm)
    return names


def build_warp_proxies_indexed(
    account: dict[str, Any], endpoints: list[Any], use_awg: bool = True
) -> list[tuple[int, dict[str, Any]]]:
    proxies: list[tuple[int, dict[str, Any]]] = []
    masque = account.get("masque") if isinstance(account.get("masque"), dict) else None
    has_masque = bool(masque and masque.get("private_key"))
    reserved = account.get("reserved")
    if not (isinstance(reserved, list) and len(reserved) == 3):
        reserved = [0, 0, 0]

    counts = {"wg": 0, "masque_h2": 0, "masque_h3": 0}
    for orig_idx, ep in enumerate(endpoints):
        if isinstance(ep, (list, tuple)):
            host, port = str(ep[0]), int(ep[1])
            mode = "wg"
        elif isinstance(ep, dict):
            host, port = str(ep["ip"]), int(ep["port"])
            mode = ep.get("mode") or "wg"
        else:
            continue

        if mode in ("masque_h2", "masque_h3"):
            if not has_masque:
                continue
            counts[mode] += 1
            is_h2 = mode == "masque_h2"
            nm = f"WARP-{'H2' if is_h2 else 'H3'}-{counts[mode]:02d}"
            sni_seed = int(hashlib.md5(f"{masque['private_key']}|{host}|{port}".encode("utf-8")).hexdigest()[:6], 16)
            mp: dict[str, Any] = {
                "name": nm,
                "type": "masque",
                "server": host,
                "port": port,
                "uri": MASQUE_EDGE_URI,
                "sni": MASQUE_SNI_POOL[sni_seed % len(MASQUE_SNI_POOL)],
                "private-key": masque["private_key"],
                "public-key": masque.get("public_key") or MASQUE_EDGE_PUBKEY_FALLBACK,
                "ip": f"{str(masque.get('ipv4') or '172.16.0.2').split('/')[0]}/32",
                "congestion-controller": "bbr",
                "ip-stack": {"mode": "auto"},
                "handshake-timeout": 5,
                "mtu": 1280,
                "udp": True,
                "remote-dns-resolve": True,
                "dns": ["1.1.1.1", "8.8.8.8"],
            }
            if is_h2:
                mp["network"] = "h2"
            proxies.append((orig_idx, mp))
            continue

        counts["wg"] += 1
        peer: dict[str, Any] = {
            "server": host,
            "port": port,
            "public-key": account.get("peer_public_key", DEFAULT_WARP_PUBKEY),
            "reserved": reserved,
            "allowed-ips": ["0.0.0.0/0"],
            "persistent-keepalive": 25,
        }
        p: dict[str, Any] = {
            "name": f"WARP-{'AWG' if use_awg else 'WG'}-{counts['wg']:02d}",
            "type": "wireguard",
            "private-key": account["private_key"],
            "ip": account.get("ipv4", "172.16.0.2"),
            "peers": [peer],
            "mtu": 1280,
            "udp": True,
            "remote-dns-resolve": True,
            "dns": ["1.1.1.1", "1.0.0.1", "8.8.8.8"],
        }
        if use_awg:
            p["amnezia-wg-option"] = derive_awg_obfs(account["private_key"], host, port)
        proxies.append((orig_idx, p))
    return proxies


def build_warp_proxies(account: dict[str, Any], endpoints: list[Any], use_awg: bool = True) -> list[dict[str, Any]]:
    return [px for _, px in build_warp_proxies_indexed(account, endpoints, use_awg=use_awg)]
