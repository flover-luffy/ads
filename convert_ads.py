"""从本地 domains.txt 生成多格式去广告规则。

域名来源：国内小说/阅读 App 广告 SDK 域名清单（见 domains.txt）。
输出：
  ads.json       -> sing-box rule-set {"version":1,"rules":[{"domain_suffix":[...]}]}
  ads.srs        -> sing-box rule-set compile 产物
  ads.conf       -> dnsmasq 配置（address=/domain/，与 anti-ad 格式一致）
  ads-ip.txt     -> passwall 用 IP 段（自动解析域名 A 记录并分级）
"""
import concurrent.futures
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from datetime import datetime, timezone

SINGBOX_VERSION = "1.10.1"
SOURCE_FILE = "domains.txt"
OUTPUT_JSON = "ads.json"
OUTPUT_SRS = "ads.srs"
OUTPUT_DNSMASQ = "ads.conf"
OUTPUT_QX = "ads.qx.list"
OUTPUT_IP = "ads-ip.txt"

# 共享/高风险域名模式：这些域名的 IP 与其他正常业务共用，
# 自动生成的 IP 段默认注释掉，避免 passwall 误伤。
# CDN / 云厂商 / 大厂主域 / 搜索与门户 一律视为高风险。
SHARED_PATTERNS = [
    # 云厂商与 CDN
    "cloudflare", "aws", "amazonaws", "azure", "akamai", "fastly",
    # 大厂主域/内容域（广告与正常业务共用 IP）
    "youku.com", "snssdk.com", "douyin.com", "toutiao.com", "bytedance.com",
    "zijieapi.com", "toutiaocloud.com", "volces.com", "bytescm.com",
    "douyinpic.com", "gtimg.com", "qq.com", "taobao.com", "alicdn.com",
    "bcebos.com", "baidu.com", "baidustatic.com", "jd.com", "meituan.com",
    "kuaishou.cn", "gifshow.com", "sm.cn", "uc.cn", "alimama.com", "tanx.com",
    # 穿山甲/巨量官方域：解析到 111.13.104.x / 221.179.220.x，与百度搜索共用
    "csjplatform.com", "oceanengine.com", "pangle.cn", "pangle.io",
    # 友盟/风控：阿里云 IP，与大量正常业务共用
    "umeng.com", "umengcloud.com", "fengkongcloud.com",
    # Google 全线（国内出口节点与搜索共用）
    "google", "doubleclick", "googlesyndication", "googleadservices",
    "google-analytics", "app-measurement",
    # 明确标注的共享 CDN 域名
    "pangolin-x.com", "gromore.com", "mintegral.com", "mintegral.net",
    "mobvista.com", "toponad.com",
    # 字节 HTTPDNS 服务：解析结果是移动/CDN 调度 IP（如 120.233.65.x），
    # 与大量正常业务共用；精确硬编码段 101.36.166.16/30 见 STATIC_CIDRS
    "dig.bdurl.net", "dig.zjurl.cn",
]

# 静态补充段：历史验证过的精确广告段，自动解析拿不到时仍保留。
# (CIDR, 说明)
STATIC_CIDRS = [
    ("106.75.39.16/28", "美数/1RTB/AdMate 共用段（1rtb.cn/.com/.net、admate.cn、admatex.cn、adxdata.com、atdplus.cn）"),
    ("101.36.166.16/30", "字节 HTTPDNS 服务 dig.bdurl.net / dig.zjurl.cn 硬编码 IP（TTNet ttnet_http_dns_addr）；同 IP 还承载 tnc3-bjlgy.bytedance.com，误伤极小"),
]

# 只解析这些专职广告域名的 IP；共享域名解析出的 IP 一律进注释区。
DNS_TIMEOUT = 3
MAX_WORKERS = 24


def read_domains(path):
    """读取本地域名清单，忽略注释与空行，去重后排序。"""
    domains = set()
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # 去掉行内注释
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            if not line or " " in line:
                continue
            domains.add(line.lower())
    return sorted(domains)


def is_shared_domain(domain):
    """判断域名是否属于共享/高风险域名（其 IP 可能被正常业务共用）。"""
    d = domain.lower()
    return any(p in d for p in SHARED_PATTERNS)


def resolve_ipv4(domain):
    """解析单个域名的 IPv4 地址，返回 (domain, set(ip))。"""
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        return domain, {i[4][0] for i in infos}
    except Exception:
        return domain, set()


def to_cidr(ip):
    """把单个 IP 归并到 /24（广告服务通常按 C 段分配）。
    跳过内网/保留地址（如 log.bytedance.net 解析到 10.8.7.220），它们不可路由，拦了没意义。"""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return None


def resolve_ad_ips(domains):
    """解析所有专职广告域名，返回 (专用段 dict, 共享段 dict)。
    dict: cidr -> 命中的域名集合
    """
    dedicated = {}
    shared = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        results = list(ex.map(resolve_ipv4, domains))

    for domain, ips in results:
        for ip in ips:
            cidr = to_cidr(ip)
            if not cidr:
                continue
            bucket = shared if is_shared_domain(domain) else dedicated
            bucket.setdefault(cidr, set()).add(domain)

    # 保守优先：只要某个 CIDR 被共享域名命中，就整体移到共享段（注释）
    for cidr in list(dedicated):
        if cidr in shared:
            shared[cidr].update(dedicated.pop(cidr))
    return dedicated, shared


def write_ip_list(dedicated, shared):
    """生成供 passwall 使用的 IP 段清单，共享段默认注释。"""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    with open(OUTPUT_IP, "w", encoding="utf-8") as f:
        f.write("# ============================================================\n")
        f.write("# 广告服务商 IP 段清单 —— 供 passwall / iptables / ipset 使用\n")
        f.write(f"# 由 convert_ads.py 自动生成于 {generated}\n")
        f.write("# ============================================================\n")
        f.write("#\n")
        f.write("# ⚠️ 风险提示：\n")
        f.write("# 1. 广告服务商普遍使用 CDN，IP 会变动，本清单每日自动刷新。\n")
        f.write("# 2. 【共享段】IP 与正常业务共用，默认注释，开启前请确认影响范围。\n")
        f.write("# 3. DNS 层（ads.conf）已拦绝大多数广告；本清单只兜底\n")
        f.write("#    App 硬编码 IP / HTTPDNS 直连这类绕过 DNS 的请求。\n")
        f.write("#\n\n")

        f.write("# ---------- A. 静态验证段（放心拦）----------\n")
        for cidr, note in STATIC_CIDRS:
            f.write(f"{cidr}\t# {note}\n")
        f.write("\n")

        f.write("# ---------- B. 专职广告段（自动解析，建议启用）----------\n")
        for cidr in sorted(dedicated):
            note = ", ".join(sorted(dedicated[cidr])[:4])
            f.write(f"{cidr}\t# {note}\n")
        f.write("\n")

        f.write("# ---------- C. 共享/高风险段（默认注释，按需开启）----------\n")
        for cidr in sorted(shared):
            note = ", ".join(sorted(shared[cidr])[:4])
            f.write(f"# {cidr}\t# {note}\n")
        f.write("\n")

    print(f"Generated {OUTPUT_IP} (dedicated={len(dedicated)}, shared={len(shared)})")


def get_singbox_info():
    platform = sys.platform
    arch = "amd64"
    if platform == "win32":
        os_name, ext, exe = "windows", ".zip", "sing-box.exe"
    elif platform == "linux":
        os_name, ext, exe = "linux", ".tar.gz", "sing-box"
    elif platform == "darwin":
        os_name, ext, exe = "darwin", ".tar.gz", "sing-box"
    else:
        return None, None, None
    url = (
        f"https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VERSION}/"
        f"sing-box-{SINGBOX_VERSION}-{os_name}-{arch}{ext}"
    )
    return url, exe, ext


def download_file(url, target_path):
    print(f"Downloading {url} ...")
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
            },
        )
        with urllib.request.urlopen(req, timeout=120) as response, open(target_path, "wb") as out:
            shutil.copyfileobj(response, out)
        print(f"Downloaded to {target_path}")
        return True
    except Exception as e:
        print(f"Error downloading {url}: {e}")
        return False


def install_singbox():
    url, exe_name, ext = get_singbox_info()
    if not url:
        print(f"Unsupported platform: {sys.platform}")
        return False
    if os.path.exists(exe_name):
        print(f"{exe_name} already exists.")
        return True

    archive = f"sing-box{ext}"
    if not download_file(url, archive):
        return False
    try:
        print("Extracting sing-box ...")
        found = None
        if ext == ".zip":
            with zipfile.ZipFile(archive) as z:
                for name in z.namelist():
                    if name.endswith(exe_name):
                        found = name
                        break
                if found:
                    with z.open(found) as src, open(exe_name, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        else:
            with tarfile.open(archive, "r:gz") as tar:
                for member in tar.getmembers():
                    if member.name.endswith(exe_name):
                        found = member.name
                        break
                if found:
                    src = tar.extractfile(found)
                    with open(exe_name, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        if os.path.exists(exe_name):
            if sys.platform != "win32":
                st = os.stat(exe_name)
                os.chmod(exe_name, st.st_mode | 0o111)
            return True
        print(f"{exe_name} not found in archive.")
    except Exception as e:
        print(f"Error extracting sing-box: {e}")
    finally:
        if os.path.exists(archive):
            os.remove(archive)
    return False


def main():
    if not os.path.exists(SOURCE_FILE):
        print(f"Missing {SOURCE_FILE}")
        sys.exit(1)

    domains = read_domains(SOURCE_FILE)
    print(f"Loaded {len(domains)} domains from {SOURCE_FILE}")

    rule_set = {"version": 1, "rules": [{"domain_suffix": domains}]}
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(rule_set, f, indent=2, ensure_ascii=False)
    print(f"Generated {OUTPUT_JSON}")

    # dnsmasq: address=/domain/  —— 与 anti-ad 格式一致（通配符匹配域名及所有子域）
    with open(OUTPUT_DNSMASQ, "w", encoding="utf-8") as f:
        f.write("#TITLE=novel-adblock\n")
        f.write("#URL=https://github.com/flover-luffy/ads\n")
        f.write(f"#TOTAL_LINES={len(domains)}\n")
        for domain in domains:
            f.write(f"address=/{domain}/\n")
    print(f"Generated {OUTPUT_DNSMASQ} ({len(domains)} entries)")

    # Quantumult X filter_remote / filter_local 规则（与官方 sample.conf 一致的小写语法）
    with open(OUTPUT_QX, "w", encoding="utf-8") as f:
        f.write("# TITLE=novel-adblock\n")
        f.write("# URL=https://github.com/flover-luffy/ads\n")
        f.write(f"# TOTAL={len(domains)}\n")
        for domain in domains:
            f.write(f"host-suffix, {domain}, reject\n")
    print(f"Generated {OUTPUT_QX} ({len(domains)} entries)")

    # 自动解析专职广告域名 -> IP 段清单（供 passwall）
    print("\nResolving IPv4 for ad domains ...")
    dedicated, shared = resolve_ad_ips(domains)
    write_ip_list(dedicated, shared)

    if install_singbox():
        print("\nCompiling to SRS ...")
        try:
            _, exe_name, _ = get_singbox_info()
            cmd = [os.path.abspath(exe_name), "rule-set", "compile", OUTPUT_JSON, "-o", OUTPUT_SRS]
            subprocess.run(cmd, check=True)
            print(f"Successfully compiled to {OUTPUT_SRS}")
        except subprocess.CalledProcessError as e:
            print(f"Error compiling SRS: {e}")
        except Exception as e:
            print(f"Error running sing-box: {e}")
    else:
        print("\nCould not install sing-box; skipped SRS compilation.")


if __name__ == "__main__":
    main()
