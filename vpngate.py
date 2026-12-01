#!/usr/bin/env python3
"""
VPN Gate SSTP 节点检测与优选域名轮换流水线
==========================================
流程:
  1. 多源合并获取 VPN Gate 原始节点 (官方 api/iphone CSV + GitHub 预解析镜像合并去重)
  2. 只保留「带 TCP 入口」的中继 = SSTP 可用节点
  3. 按 host:port 与 ip:port 双重去重
  4. 并发调用 Cloudflare Worker 检测真实可用性 (支持失败自动重试，降低误杀)
  5. 并发对候选优选域名池做 TCP/TLS 探活，剔除失效域名并按多端口交替排序
  6. 住宅节点与低延迟节点分配多条不同优选入口轮换，生成完整页面与订阅清单
"""

import base64
import csv
import io
import json
import os
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import quote

import requests

# 保证日志在任何控制台编码下都能输出
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 配置 (均可用环境变量覆盖)
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

VPNGATE_API = os.environ.get("VPNGATE_API", "http://www.vpngate.net/api/iphone/")
VPNGATE_MIRROR = os.environ.get(
    "VPNGATE_MIRROR",
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json",
)

# 已部署的 Cloudflare Worker 检测接口
RAW_WORKER_URL = os.environ.get("WORKER_CHECK_URL", "").strip().rstrip("/")
if RAW_WORKER_URL and not RAW_WORKER_URL.endswith("check?proxyip="):
    if "?" in RAW_WORKER_URL:
        WORKER_CHECK_URL = RAW_WORKER_URL
    else:
        WORKER_CHECK_URL = f"{RAW_WORKER_URL}/check?proxyip="
else:
    WORKER_CHECK_URL = RAW_WORKER_URL

# edgetunnel 完整订阅 (vless://) 配置
EDT_UUID = os.environ.get("UUID", "").strip()
EDT_DOMAIN = (
    os.environ.get("DOMAIN", "")
    .replace("https://", "")
    .replace("http://", "")
    .strip("/")
    .strip()
)
EDT_FINGERPRINT = os.environ.get("EDT_FINGERPRINT", "chrome")

CONCURRENCY = max(1, int(os.environ.get("CHECK_CONCURRENCY", "20")))
CHECK_RETRIES = max(0, int(os.environ.get("CHECK_RETRIES", "1")))
CHECK_TIMEOUT = float(os.environ.get("CHECK_TIMEOUT", "60"))
MAX_CHECK_NODES = int(os.environ.get("MAX_CHECK_NODES", "0"))
HTTP_TIMEOUT = int(os.environ.get("HTTP_TIMEOUT", "60"))

# 优选域名轮换扩量策略
EDGE_PER_NODE = max(1, int(os.environ.get("EDGE_PER_NODE", "2")))         # 优质节点分配几个优选入口
FAST_LATENCY_MS = int(os.environ.get("FAST_LATENCY_MS", "1500"))          # 低于此延迟视为快节点
EDGE_PROBE_TIMEOUT = float(os.environ.get("EDGE_PROBE_TIMEOUT", "3.5"))   # 优选域名探活超时(秒)
EDGE_HOSTS_URL = os.environ.get("EDGE_HOSTS_URL", "").strip()             # 可选: 远程优选域名/IP 列表 URL

PUBLIC_DIR = os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public"))
TEMPLATE_HTML = os.path.join(REPO_DIR, "web", "index.html")

CHAIN_URL = os.environ.get("CHAIN_URL", "https://jerylihub.github.io/gate/chains.txt")
HOSTS_URL = os.environ.get("HOSTS_URL", "https://jerylihub.github.io/gate/hosts.txt")
NODES_URL = os.environ.get("NODES_URL", "https://jerylihub.github.io/gate/nodes.txt")
SUB_URL = os.environ.get("SUB_URL", "https://jerylihub.github.io/gate/sub.txt")

# 默认优选域名池: 保留原有 22 个 8443 优选域名 + 补充高稳 443 优选域名
DEFAULT_EDGE_HOSTS = (
    "bbs.alipansou.com:8443,img.856518.xyz:8443,auto.dolby.dpdns.org:8443,m.iyf.tv:8443,"
    "openai.com:8443,cf2.996616.xyz:8443,ali.nonull.pp.ua:8443,ahrefs.com:8443,"
    "hzytjy.cn:8443,vps.cheng2001.top:8443,cf.468123.xyz:8443,fn.130519.xyz:8443,"
    "www.giannidelprete.it:8443,cdn.7zz.cn:8443,jellyfin.roddy.eu.cc:8443,saas.sin.fan:8443,"
    "www.wto.org:8443,cf.vvhan.com:8443,www.dbs.com.sg:8443,ikankeji.com:8443,"
    "tt.78607323.xyz:8443,lt.1930812.xyz:8443,"
    "www.visa.com.sg:443,www.shopify.com:443,icook.hk:443,www.wto.org:443,"
    "time.is:443,www.visa.com.tw:443,www.gov.ua:443,cdn.7zz.cn:443,"
    "saas.sin.fan:443,cf.vvhan.com:443"
)

EDGE_HOSTS = [
    h.strip()
    for h in os.environ.get("EDGE_HOSTS", DEFAULT_EDGE_HOSTS).split(",")
    if h.strip()
]

NON_TLS_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASWEB",
]
RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
_section = None


def log(section, msg=""):
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


def die(msg):
    log("FATAL", f"[失败] {msg}")
    sys.exit(1)


# ---------------------------------------------------------------------------
# 第 1 步: 多源合并获取 VPN Gate 原始节点
# ---------------------------------------------------------------------------
def fetch_vpngate():
    """同时拉取官方 API 与 GitHub 镜像并合并，任一成功即可继续，全部失败才退出。"""
    combined = []
    sources = []

    # --- 主源: 官方 CSV ---
    try:
        log("VPN GATE", f"获取官方 API: {VPNGATE_API}")
        resp = requests.get(
            VPNGATE_API,
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"},
        )
        resp.raise_for_status()
        rows = parse_csv(resp.text)
        if rows:
            log("VPN GATE", f"主源(官方 API) 获取到 {len(rows)} 个原始节点")
            combined.extend(rows)
            sources.append("vpngate.net/api/iphone")
        else:
            log("VPN GATE", "主源(官方 API) 返回 0 行数据")
    except Exception as exc:
        log("VPN GATE", f"官方 API 获取失败: {exc}")

    # --- 补充源: GitHub 预解析镜像 (合并以扩大有效节点池) ---
    try:
        log("VPN GATE", f"获取补充镜像: {VPNGATE_MIRROR}")
        resp = requests.get(
            VPNGATE_MIRROR,
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        resp.raise_for_status()
        rows = parse_mirror_json(resp.json())
        if rows:
            log("VPN GATE", f"补充源(镜像) 获取到 {len(rows)} 个原始节点")
            combined.extend(rows)
            sources.append("github-mirror")
    except Exception as exc:
        log("VPN GATE", f"补充镜像获取失败(忽略继续): {exc}")

    if not combined:
        die("VPN Gate 官方 API 与回退镜像均不可用, 数据源完全失败")

    return combined, " + ".join(sources)


def parse_csv(text):
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, ln in enumerate(lines):
        if ln.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = lines[header_idx].lstrip("#").split(",")
    data_lines = lines[header_idx + 1:]
    idx = {}
    for col in ("hostname", "ip", "countrylong", "countryshort", "openvpn_configdata_base64"):
        for i, h in enumerate(header):
            if h.strip().lstrip("*").lower() == col:
                idx[col] = i
                break
    if "openvpn_configdata_base64" not in idx:
        for i, h in enumerate(header):
            if "base64" in h.lower():
                idx["openvpn_configdata_base64"] = i
                break
    pos = {
        "hostname": idx.get("hostname", 0),
        "ip": idx.get("ip", 1),
        "countrylong": idx.get("countrylong", 5),
        "countryshort": idx.get("countryshort", 6),
        "openvpn_configdata_base64": idx.get("openvpn_configdata_base64", len(header) - 1),
    }

    rows = []
    for ln in data_lines:
        fields = next(csv.reader(io.StringIO(ln)))
        if len(fields) < 7:
            continue
        host = fields[pos["hostname"]].strip()
        ip = fields[pos["ip"]].strip()
        if not host or not ip:
            continue
        rows.append({
            "host": host,
            "ip": ip,
            "country_long": fields[pos["countrylong"]].strip(),
            "country_short": fields[pos["countryshort"]].strip(),
            "config_b64": fields[pos["openvpn_configdata_base64"]].strip(),
        })
    return rows


def parse_mirror_json(data):
    servers = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict):
            servers.append(item)
    rows = []
    for s in servers:
        host = str(s.get("hostname") or s.get("host") or "").strip()
        ip = str(s.get("ip") or "").strip()
        if not host or not ip:
            continue
        rows.append({
            "host": host,
            "ip": ip,
            "country_long": str(s.get("countrylong") or s.get("country_long") or s.get("country") or "").strip(),
            "country_short": str(s.get("countryshort") or s.get("country_short") or "").strip(),
            "config_b64": str(s.get("openvpn_configdata_base64") or s.get("config_b64") or "").strip(),
        })
    return rows


# ---------------------------------------------------------------------------
# 第 2 步: 筛选 SSTP 节点 + 去重
# ---------------------------------------------------------------------------
_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+\S+\s+(\d+)", re.M)


def to_sstp_nodes(rows):
    nodes = []
    for r in rows:
        cfg = ""
        if r["config_b64"]:
            try:
                cfg = base64.b64decode(r["config_b64"], validate=False).decode("utf-8", "replace")
            except Exception:
                cfg = ""
        if not _PROTO_TCP_RE.search(cfg):
            continue
        m = _REMOTE_RE.search(cfg)
        if not m:
            continue
        port = int(m.group(1))
        if not (1 <= port <= 65535):
            continue
        host = r["host"]
        if not host.endswith(".opengw.net"):
            host = f"{host}.opengw.net"
        nodes.append({
            "host": host,
            "port": port,
            "ip": r["ip"],
            "country": r["country_long"],
            "country_code": r["country_short"],
        })
    return nodes


def dedupe(nodes):
    """按 host:port 与 ip:port 双重去重，避免多源合并后重复检测同一台服务器。"""
    seen_host = set()
    seen_ip = set()
    out = []
    for n in nodes:
        hkey = (n["host"].lower(), n["port"])
        ikey = (n["ip"], n["port"])
        if hkey in seen_host or (n["ip"] and ikey in seen_ip):
            continue
        seen_host.add(hkey)
        if n["ip"]:
            seen_ip.add(ikey)
        out.append(n)
    return out


# ---------------------------------------------------------------------------
# 第 3 步: 并发调用 Cloudflare Worker (带失败重试)
# ---------------------------------------------------------------------------
def classify_network(host, exit_org, is_datacenter=None):
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"

    org = (exit_org or "").upper()
    if org:
        if any(k in org for k in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(k in org for k in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"

    h = host.lower()
    if h.startswith("public-vpn"):
        return "datacenter"
    if re.match(r"^vpn\d{5,}", h) or re.match(r"^vpnv\d+", h):
        return "residential"
    return "unknown"


def _check_once(node, session):
    url = WORKER_CHECK_URL + quote(f"{node['host']}:{node['port']}", safe="")
    out = dict(node)
    out["protocol"] = "sstp"
    out["link"] = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
    out["status"] = "failed"
    out["success"] = False
    out["checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out["exit"] = None
    out["residential"] = "unknown"
    try:
        r = session.get(url, timeout=CHECK_TIMEOUT, headers={"User-Agent": "Mozilla/5.0 (gate-checker)"})
        if r.status_code != 200:
            out["error"] = f"HTTP {r.status_code}"
            out["worker_error"] = True
            return out
        j = r.json()
        ok = bool(j.get("success"))
        out["success"] = ok
        out["status"] = "success" if ok else "failed"
        out["latency_ms"] = j.get("responseTime")
        out["colo"] = j.get("colo")
        out["error"] = None if ok else (j.get("error") or j.get("message") or "check failed")

        exit_info = j.get("exit") or {}
        if exit_info:
            asn = exit_info.get("asn") or {}
            org = asn.get("org") or asn.get("name") or ""
            out["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_info.get("country_code"),
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "type": asn.get("type"),
                "is_datacenter": exit_info.get("is_datacenter"),
            }
            out["residential"] = classify_network(out["host"], org, exit_info.get("is_datacenter"))
        else:
            out["residential"] = classify_network(out["host"], None, None)
        return out
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        out["worker_error"] = True
        return out


def check_one(node, session):
    """支持失败重试的单节点检测。"""
    res = None
    for attempt in range(CHECK_RETRIES + 1):
        res = _check_once(node, session)
        if res.get("success"):
            return res
        if attempt < CHECK_RETRIES:
            time.sleep(1.5)
    return res


def check_all(nodes, session):
    results = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        futures = [pool.submit(check_one, n, session) for n in nodes]
        for fut in as_completed(futures):
            results.append(fut.result())
    return results


# ---------------------------------------------------------------------------
# 第 4 步: 优选域名池加载 + TCP/TLS 探活 + 多端口交替排序
# ---------------------------------------------------------------------------
def parse_host_port(entry, default_port=443):
    s = entry.strip().split("#")[0].strip()
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", s)
        if m:
            return m.group(1), int(m.group(2) or default_port)
    if ":" in s:
        h, p = s.rsplit(":", 1)
        if p.isdigit():
            return h.strip(), int(p)
    return s, default_port


def load_candidate_edges(session):
    """合并环境变量、内置列表与可选远程优选列表并去重。"""
    raw = []
    _entry = os.environ.get("HOSTS_ENTRY", "").strip()
    if _entry:
        raw.extend(e.strip() for e in _entry.split(",") if e.strip())
    else:
        raw.extend(EDGE_HOSTS)

    if EDGE_HOSTS_URL:
        try:
            r = session.get(EDGE_HOSTS_URL, timeout=15, headers={"User-Agent": "Mozilla/5.0"})
            r.raise_for_status()
            for line in r.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                addr = line.split("#")[0].strip().split()[0].strip()
                if addr:
                    h, p = parse_host_port(addr, 443)
                    raw.append(f"{h}:{p}")
        except Exception as exc:
            log("EDGE HOSTS", f"拉取远程优选列表失败(忽略继续): {exc}")

    seen = set()
    uniq = []
    for item in raw:
        h, p = parse_host_port(item, 443)
        if not h:
            continue
        norm = f"[{h}]:{p}" if ":" in h else f"{h}:{p}"
        key = norm.lower()
        if key not in seen:
            seen.add(key)
            uniq.append(norm)
    return uniq


def probe_one_edge(entry):
    """对优选域名执行真实 TCP/TLS 握手探活，剔除已失效或被重置的入口。"""
    host, port = parse_host_port(entry, 443)
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=EDGE_PROBE_TIMEOUT) as sock:
            sock.settimeout(EDGE_PROBE_TIMEOUT)
            if port not in NON_TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(sock, server_hostname=host):
                    pass
            ms = int((time.monotonic() - t0) * 1000)
            return entry, port, True, ms
    except Exception:
        return entry, port, False, None


def get_alive_edges(session):
    """并发探活优选域名，并将 443 与 8443/其他端口交替排列以最大化线路多样性。"""
    candidates = load_candidate_edges(session)
    if not candidates:
        fallback = f"{EDT_DOMAIN}:443" if EDT_DOMAIN else "www.wto.org:443"
        return [fallback], 1

    alive_443 = []
    alive_other = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        for entry, port, ok, ms in pool.map(probe_one_edge, candidates):
            if ok:
                if port == 443:
                    alive_443.append((ms, entry))
                else:
                    alive_other.append((ms, entry))

    alive_443.sort(key=lambda x: x[0])
    alive_other.sort(key=lambda x: x[0])

    # 交替排列 (8443 / 443 / 8443 / 443...)，确保同一优质节点拿到的双入口走不同端口与域名
    interleaved = []
    i = j = 0
    while i < len(alive_other) or j < len(alive_443):
        if i < len(alive_other):
            interleaved.append(alive_other[i][1])
            i += 1
        if j < len(alive_443):
            interleaved.append(alive_443[j][1])
            j += 1

    if not interleaved:
        log("EDGE HOSTS", "所有候选优选域名探活失败，回退使用原始列表")
        return candidates, len(candidates)

    log(
        "EDGE HOSTS",
        f"优选域名探活完成: 候选 {len(candidates)} -> 可用 {len(interleaved)} "
        f"(443端口 {len(alive_443)} / 其他端口 {len(alive_other)})",
    )
    return interleaved, len(candidates)


# ---------------------------------------------------------------------------
# 第 5 步: 生成网页数据与导出文件
# ---------------------------------------------------------------------------
def build_outputs(results, raw_count, sstp_count, source, edge_total, edge_alive):
    available = [r for r in results if r.get("success")]
    countries = {}
    for n in available:
        c = n["country"] or "未知"
        countries.setdefault(c, {"code": n["country_code"] or "?", "nodes": []})["nodes"].append(n)

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n["residential"] == "residential"),
        "datacenter_est": sum(1 for n in available if n["residential"] == "datacenter"),
        "edge_total": edge_total,
        "edge_alive": edge_alive,
    }

    by_country = {}
    for name, grp in countries.items():
        grp["count"] = len(grp["nodes"])
        grp["residential"] = sum(1 for n in grp["nodes"] if n["residential"] == "residential")
        grp["datacenter"] = sum(1 for n in grp["nodes"] if n["residential"] == "datacenter")
        grp["nodes"].sort(key=lambda n: (n.get("latency_ms") is None, n.get("latency_ms") or 0, n["host"]))
        by_country[name] = grp

    data = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "worker": WORKER_CHECK_URL,
        "stats": stats,
        "countries": by_country,
        "available": available,
    }
    return data


def _sorted_country_nodes(grp):
    return sorted(
        grp["nodes"],
        key=lambda n: (
            0 if n.get("residential") == "residential" else 1,
            n.get("latency_ms") is None,
            n.get("latency_ms") or 0,
            n.get("host") or "",
        ),
    )


def build_chains_text(data):
    countries = data["countries"]
    lines = [
        "# VPN Gate SSTP 节点 -> edgetunnel 链式代理清单",
        f"# 自动更新: {data['generated_at']}",
        f"# 固定地址: {CHAIN_URL}",
        "# 用法: 在 edgetunnel 节点备注里直接粘贴下面任意一行",
        "# 账号密码固定 vpn:vpn ; 端口必须保留",
        "# ========================================================",
    ]
    ordered = sorted(
        countries.items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for cname, grp in ordered:
        code = str(grp.get("code") or "?").upper()
        zh = COUNTRY_ZH.get(code) or (code if code and code != "?" else cname)
        nodes = _sorted_country_nodes(grp)
        lines.append("")
        lines.append(
            f"# ---- {zh} {code} · {grp['count']} 节点 (住宅 {grp['residential']} / 机房 {grp['datacenter']}) ----"
        )
        res_nodes = [n for n in nodes if n.get("residential") == "residential"]
        dc_nodes = [n for n in nodes if n.get("residential") != "residential"]
        for i, n in enumerate(res_nodes, 1):
            lines.append(f"{zh}-住宅-{i:02d}$sstp://vpn:vpn@{n['host']}:{n['port']}")
        for i, n in enumerate(dc_nodes, 1):
            lines.append(f"{zh}-机房-{i:02d}$sstp://vpn:vpn@{n['host']}:{n['port']}")
    return "\n".join(lines) + "\n"


def build_hosts_text(data, alive_edges):
    """生成优选入口轮换清单: 住宅/低延迟出口分配多优选入口互为备份，普通机房分配单入口。"""
    countries = data["countries"]
    edge = alive_edges or ["www.wto.org:443"]

    lines = [
        "# edgetunnel「自定义优选IP」清单 (已对优选域名探活并按多端口轮换分配)",
        f"# 自动更新: {data['generated_at']}",
        f"# 固定地址: {HOSTS_URL}",
        f"# 可用优选入口: {len(edge)} 个 | 优质节点入口倍数: x{EDGE_PER_NODE}",
        "# 每行 = 优选入口:端口#名字$sstp://vpn:vpn@节点:端口",
        "# ========================================================",
    ]
    idx = 0
    exported_count = 0
    ordered = sorted(
        countries.items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for cname, grp in ordered:
        code = str(grp.get("code") or "?").upper()
        zh = COUNTRY_ZH.get(code) or (code if code and code != "?" else cname)
        nodes = _sorted_country_nodes(grp)
        lines.append("")
        lines.append(
            f"# ---- {zh} {code} · {grp['count']} 出口 (住宅 {grp['residential']} / 机房 {grp['datacenter']}) ----"
        )
        res_nodes = [n for n in nodes if n.get("residential") == "residential"]
        dc_nodes = [n for n in nodes if n.get("residential") != "residential"]

        for kind, group_nodes in (("住宅", res_nodes), ("机房", dc_nodes)):
            for i, n in enumerate(group_nodes, 1):
                is_fast = n.get("latency_ms") is not None and n["latency_ms"] <= FAST_LATENCY_MS
                copies = EDGE_PER_NODE if (kind == "住宅" or is_fast) else 1
                copies = min(copies, len(edge))
                for k in range(1, copies + 1):
                    entry = edge[idx % len(edge)]
                    idx += 1
                    exported_count += 1
                    suffix = f"-线{k}" if copies > 1 else ""
                    lines.append(
                        f"{entry}#{zh}-{kind}-{i:02d}{suffix}$sstp://vpn:vpn@{n['host']}:{n['port']}"
                    )

    data["stats"]["exported_nodes"] = exported_count
    return "\n".join(lines) + "\n"


def _b64_secret_encode(plaintext, secret):
    data = plaintext.encode("utf-8")
    if not secret:
        return base64.b64encode(data).decode("ascii")
    key = secret.encode("utf-8")
    if not key:
        return base64.b64encode(data).decode("ascii")
    mixed = bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))
    return base64.b64encode(mixed).decode("ascii")


def _socks5_account(address, default_port=80):
    address = re.sub(r"^(socks5|http|https|turn|sstp)://", "", address.strip(), flags=re.I).split("#")[0].strip()
    at = address.rfind("@")
    auth, hostpart = (address[:at], address[at + 1:]) if at != -1 else ("", address)
    hostpart = hostpart.split("/")[0]
    username = password = None
    if auth:
        if ":" not in auth:
            try:
                auth = base64.b64decode(auth + "=" * (-len(auth) % 4)).decode("utf-8")
            except Exception:
                pass
        parts = auth.split(":", 1)
        username = parts[0]
        password = parts[1] if len(parts) > 1 else None
    hostname, port = hostpart, default_port
    if hostpart.count(":") == 1 and not hostpart.startswith("["):
        h, p = hostpart.rsplit(":", 1)
        if p.isdigit():
            hostname, port = h, int(p)
    return {"username": username, "password": password, "hostname": hostname, "port": port}


def build_sub_text(data, alive_edges):
    """生成 edgetunnel 完整 vless:// 订阅，并同步轮换活跃优选域名作为连接入口。"""
    countries = data["countries"]
    edge = alive_edges or ([f"{EDT_DOMAIN}:443"] if EDT_DOMAIN else ["www.wto.org:443"])

    lines = [
        "# edgetunnel 完整订阅 (vless://) —— 填进后台「订阅链接」URL",
        f"# 自动更新: {data['generated_at']}",
        f"# 固定地址: {SUB_URL}",
        f"# 节点伪装域名: {EDT_DOMAIN} (ws / TLS / fp={EDT_FINGERPRINT})",
        "# ========================================================",
    ]
    idx = 0
    ordered = sorted(
        countries.items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for cname, grp in ordered:
        code = str(grp.get("code") or "?").upper()
        zh = COUNTRY_ZH.get(code) or (code if code and code != "?" else cname)
        nodes = _sorted_country_nodes(grp)
        for i, n in enumerate(nodes, 1):
            is_fast = n.get("latency_ms") is not None and n["latency_ms"] <= FAST_LATENCY_MS
            copies = EDGE_PER_NODE if (n.get("residential") == "residential" or is_fast) else 1
            copies = min(copies, len(edge))

            chain = {"type": "sstp", **_socks5_account(f"vpn:vpn@{n['host']}:{n['port']}", 443)}
            chain_json = json.dumps(chain, separators=(",", ":"))
            enc = _b64_secret_encode(chain_json, EDT_UUID)
            path = quote("/video/" + enc, safe="")

            for k in range(1, copies + 1):
                entry = edge[idx % len(edge)]
                idx += 1
                eh, ep = parse_host_port(entry, 443)
                conn_host = f"[{eh}]" if ":" in eh else eh
                suffix = f"-线{k}" if copies > 1 else ""
                name = f"{zh}-{i:02d}{suffix}"
                link = (
                    f"vless://{EDT_UUID}@{conn_host}:{ep}?security=tls&type=ws"
                    f"&host={EDT_DOMAIN}&fp={EDT_FINGERPRINT}&sni={EDT_DOMAIN}"
                    f"&path={path}&encryption=none#{quote(name, safe='')}"
                )
                lines.append(link)
    return "\n".join(lines) + "\n"


def get_default_html_template():
    """现代化响应式 HTML 备用模板（已修复 JS 模板字符串转义问题）"""
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VPN Gate SSTP 节点状态 Dashboard</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
  <style>
    body { background-color: #0f172a; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .card { background-color: #1e293b; border: 1px solid #334155; border-radius: 12px; }
    .stat-card { background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%); border: 1px solid #334155; }
    .badge-res { background-color: #10b981; color: #fff; }
    .badge-dc { background-color: #6366f1; color: #fff; }
    .table-custom { color: #cbd5e1; }
    .table-custom th { color: #94a3b8; font-weight: 600; border-bottom-color: #334155; }
    .table-custom td { border-bottom-color: #1e293b; vertical-align: middle; }
    .btn-copy { background-color: #3b82f6; color: #fff; border: none; }
    .btn-copy:hover { background-color: #2563eb; color: #fff; }
  </style>
</head>
<body class="py-4">
  <div class="container">
    <div class="d-flex justify-content-between align-items-center mb-4">
      <div>
        <h2 class="fw-bold mb-1">VPN Gate SSTP 节点看板</h2>
        <p class="text-secondary mb-0" id="gen-time">正在加载检测数据...</p>
      </div>
      <span class="badge bg-success px-3 py-2 fs-6" id="source-tag">状态: 节点加载中</span>
    </div>

    <div class="row g-3 mb-4" id="stats-row">
      <div class="col-md-3"><div class="card p-3 stat-card"><div class="text-secondary small">SSTP(TCP)去重数</div><div class="fs-3 fw-bold text-info" id="stat-sstp">-</div></div></div>
      <div class="col-md-3"><div class="card p-3 stat-card"><div class="text-secondary small">可用 SSTP 出口</div><div class="fs-3 fw-bold text-success" id="stat-success">-</div></div></div>
      <div class="col-md-3"><div class="card p-3 stat-card"><div class="text-secondary small">轮换后导出节点</div><div class="fs-3 fw-bold text-light" id="stat-exported">-</div></div></div>
      <div class="col-md-3"><div class="card p-3 stat-card"><div class="text-secondary small">活跃优选域名</div><div class="fs-3 fw-bold text-warning" id="stat-edges">-</div></div></div>
    </div>

    <div class="card p-3 mb-4">
      <h5 class="card-title fs-6 text-secondary mb-3">订阅与配置文件速取</h5>
      <div class="d-flex flex-wrap gap-2">
        <a href="nodes.txt" class="btn btn-sm btn-outline-light" target="_blank">优选 IP 节点 (nodes.txt)</a>
        <a href="hosts.txt" class="btn btn-sm btn-outline-light" target="_blank">带备注优选 (hosts.txt)</a>
        <a href="chains.txt" class="btn btn-sm btn-outline-light" target="_blank">链式代理 (chains.txt)</a>
        <a href="sub.txt" class="btn btn-sm btn-outline-light" target="_blank">edgetunnel 订阅 (sub.txt)</a>
        <a href="data.json" class="btn btn-sm btn-outline-primary" target="_blank">原始 JSON 数据</a>
      </div>
    </div>

    <div class="card p-3">
      <h5 class="card-title fs-6 text-secondary mb-3">按国家分组节点明细</h5>
      <div id="countries-list">
        <div class="text-center py-5 text-secondary">数据加载中，请稍候...</div>
      </div>
    </div>
  </div>

  <script>
    fetch('data.json')
      .then(r => r.json())
      .then(data => {
        document.getElementById('gen-time').textContent = '自动更新时间: ' + data.generated_at;
        document.getElementById('source-tag').textContent = '数据源: ' + data.source;

        const s = data.stats || {};
        document.getElementById('stat-sstp').textContent = s.checked || s.sstp_nodes || 0;
        document.getElementById('stat-success').textContent = s.success || 0;
        document.getElementById('stat-exported').textContent = s.exported_nodes || s.success || 0;
        document.getElementById('stat-edges').textContent = (s.edge_alive || 0) + ' / ' + (s.edge_total || 0);

        const container = document.getElementById('countries-list');
        container.innerHTML = '';

        if (!data.countries || Object.keys(data.countries).length === 0) {
          container.innerHTML = '<div class="alert alert-warning">暂无有效可用节点</div>';
          return;
        }

        for (const [cname, grp] of Object.entries(data.countries)) {
          const section = document.createElement('div');
          section.className = 'mb-4';
          section.innerHTML = `
            <div class="d-flex align-items-center gap-2 mb-2">
              <h6 class="mb-0 fw-bold text-info">${cname} (${grp.code})</h6>
              <span class="badge bg-secondary">${grp.count} 个出口</span>
              <span class="badge badge-res">住宅 ${grp.residential}</span>
              <span class="badge badge-dc">机房 ${grp.datacenter}</span>
            </div>
            <div class="table-responsive">
              <table class="table table-custom align-middle">
                <thead>
                  <tr>
                    <th>主机地址 (Host)</th>
                    <th>端口</th>
                    <th>网络类型</th>
                    <th>延迟</th>
                    <th>节点链接</th>
                  </tr>
                </thead>
                <tbody>
                  ${grp.nodes.map(n => `
                    <tr>
                      <td class="font-monospace">${n.host}</td>
                      <td><span class="badge bg-dark">${n.port}</span></td>
                      <td>
                        <span class="badge ${n.residential === 'residential' ? 'badge-res' : 'badge-dc'}">
                          ${n.residential === 'residential' ? '住宅 IP' : '机房 IP'}
                        </span>
                      </td>
                      <td>${n.latency_ms ? n.latency_ms + ' ms' : '-'}</td>
                      <td>
                        <button class="btn btn-sm btn-copy py-0 px-2" onclick="navigator.clipboard.writeText('${n.link}')">复制</button>
                      </td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          `;
          container.appendChild(section);
        }
      })
      .catch(e => {
        document.getElementById('countries-list').innerHTML = `<div class="alert alert-danger">数据解析失败: ${e}</div>`;
      });
  </script>
</body>
</html>
"""


def write_outputs(data, alive_edges):
    os.makedirs(PUBLIC_DIR, exist_ok=True)

    # 先构建 hosts.txt，以便把 exported_nodes 统计写进 data.json
    hosts_text = build_hosts_text(data, alive_edges)

    data_path = os.path.join(PUBLIC_DIR, "data.json")
    with open(data_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)

    html_path = os.path.join(PUBLIC_DIR, "index.html")
    if os.path.exists(TEMPLATE_HTML):
        with open(TEMPLATE_HTML, "r", encoding="utf-8") as f:
            html = f.read()
    else:
        html = get_default_html_template()
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    chains_path = os.path.join(PUBLIC_DIR, "chains.txt")
    with open(chains_path, "w", encoding="utf-8") as f:
        f.write(build_chains_text(data))

    hosts_path = os.path.join(PUBLIC_DIR, "hosts.txt")
    with open(hosts_path, "w", encoding="utf-8") as f:
        f.write(hosts_text)

    nodes_path = os.path.join(PUBLIC_DIR, "nodes.txt")
    nodes_lines = [ln for ln in hosts_text.split("\n") if ln and not ln.startswith("#")]
    with open(nodes_path, "w", encoding="utf-8") as f:
        f.write("\n".join(nodes_lines) + ("\n" if nodes_lines else ""))

    sub_path = os.path.join(PUBLIC_DIR, "sub.txt")
    with open(sub_path, "w", encoding="utf-8") as f:
        f.write(build_sub_text(data, alive_edges))

    return data_path, html_path, chains_path, hosts_path, nodes_path, sub_path


# ---------------------------------------------------------------------------
# main 入口
# ---------------------------------------------------------------------------
def main():
    session = requests.Session()

    # 1) 多源合并获取节点
    rows, source = fetch_vpngate()
    raw_count = len(rows)
    if raw_count == 0:
        die("VPN Gate 返回 0 个原始节点 (数据源异常)")

    # 2) SSTP 筛选 + 去重
    sstp_nodes = to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        die(f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")
    uniq = dedupe(sstp_nodes)

    if MAX_CHECK_NODES > 0:
        uniq = uniq[:MAX_CHECK_NODES]

    log("VPN GATE", f"合并原始节点: {raw_count}")
    log("VPN GATE", f"SSTP 节点: {sstp_count}")
    log("VPN GATE", f"双重去重后: {len(uniq)}")

    # 3) Worker 并发检测 (含重试)
    log(
        "CLOUDFLARE WORKER",
        f"提交检测: {len(uniq)} (并发 {CONCURRENCY}, 重试 {CHECK_RETRIES}, 超时 {CHECK_TIMEOUT}s)",
    )
    t0 = time.time()
    results = check_all(uniq, session)
    elapsed = time.time() - t0

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]

    log("CLOUDFLARE WORKER", f"检测成功: {len(success)}")
    log(
        "CLOUDFLARE WORKER",
        f"检测失败: {len(failed)}" + (f" (其中 Worker 异常 {len(worker_errors)})" if worker_errors else ""),
    )
    log("CLOUDFLARE WORKER", f"耗时: {elapsed:.1f}s")

    if uniq and not success and len(worker_errors) == len(uniq):
        die("Worker 全部请求异常, 检测服务不可用")

    # 4) 优选域名探活与排序
    alive_edges, edge_total = get_alive_edges(session)

    # 5) 组装数据与写入文件
    data = build_outputs(results, raw_count, sstp_count, source, edge_total, len(alive_edges))
    data_path, html_path, chains_path, hosts_path, nodes_path, sub_path = write_outputs(data, alive_edges)

    log("RESULT", f"可用 SSTP 出口: {len(success)}")
    log("RESULT", f"轮换后导出节点: {data['stats'].get('exported_nodes', len(success))}")
    log("RESULT", f"国家数量: {data['stats']['countries']}")
    log("WEBSITE", f"生成 {os.path.relpath(data_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(html_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(chains_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(hosts_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(nodes_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(sub_path, REPO_DIR)}")
    log("USAGE", f"自动轮换地址: {NODES_URL}")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        die(f"程序异常: {type(exc).__name__}: {exc}")
