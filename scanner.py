#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
netscan.py — asyncio tabanlı çoklu hedef port tarayıcı
=======================================================
Yetkili olduğunuz ağlarda kullanın.

Özellikler:
  * Semaphore ile kontrollü eşzamanlılık (bağlantı tablosu taşmasını önler)
  * Port başına timeout + isteğe bağlı yeniden deneme
  * Banner grabbing (HTTP / SMTP / SSH / generic) -> servis tespiti
  * Port aralığı / liste / hazır preset ("top100", "web")
  * Çoklu hedef, hostname çözümleme (IPv4 + IPv6)
  * Canlı ilerleme + süreli özet, JSON / CSV çıktı
  * Ctrl+C ile temiz iptal

Örnekler:
  python netscan.py 192.168.1.1
  python netscan.py 192.168.1.1 -p 1-1024 --retries 2
  python netscan.py 192.168.1.1,192.168.1.10 -p top100 -c 200 -t 1.5
  python netscan.py example.com -p 22,80,443,8000-8100 -o rapor.json
  python netscan.py 192.168.1.1 -p 1-65535 -c 512 -q --no-banner
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import ipaddress
import json
import socket
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Iterable, Sequence

# --------------------------------------------------------------------------- #
#  Sabitler
# --------------------------------------------------------------------------- #

# nmap'in en sık açık bulduğu portlar (kısa liste, hızlı ön tarama için)
TOP_PORTS = [
    21, 22, 23, 25, 53, 67, 69, 80, 88, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 179, 389, 443, 445, 465, 514, 515, 548, 587, 631, 636,
    873, 990, 993, 995, 1080, 1433, 1521, 1723, 2049, 2082, 2083, 2181,
    2375, 2376, 3000, 3128, 3260, 3306, 3389, 4444, 5000, 5432, 5601, 5672,
    5900, 5985, 5986, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8086, 8443,
    8888, 9000, 9090, 9200, 9300, 10000, 11211, 27017, 27018, 50000,
]

WEB_PORTS = [
    80, 81, 443, 591, 3000, 3001, 4443, 5000, 5601, 7001, 8000, 8008,
    8009, 8010, 8043, 8069, 8080, 8081, 8088, 8090, 8181, 8443, 8880,
    8888, 9000, 9043, 9080, 9090, 9443, 10000,
]

DB_PORTS = [1433, 1521, 2375, 3306, 5432, 5601, 6379, 9042, 9200, 11211, 27017]

PRESETS: dict[str, list[int]] = {
    "top100": TOP_PORTS,
    "web": WEB_PORTS,
    "db": DB_PORTS,
}

# Bilinen portların kısa etiketleri (servis tespiti banner'dan yapılamazsa yedek)
PORT_HINTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 514: "syslog", 587: "submission", 631: "ipp",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
    3000: "grafana/dev", 3128: "squid", 3306: "mysql", 3389: "rdp",
    5432: "postgres", 5672: "amqp", 5900: "vnc", 5985: "winrm", 6443: "k8s-api",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 9000: "php-fpm",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

# Riski yüksek / genelde açık bırakılmaması gereken portlar (uyarı için)
HIGH_RISK = {23, 445, 1433, 2375, 3260, 3306, 3389, 5432, 5900, 6379, 11211, 27017}


# --------------------------------------------------------------------------- #
#  Veri modeli
# --------------------------------------------------------------------------- #

@dataclass
class PortResult:
    host: str
    ip: str
    port: int
    state: str = "open"          # open | closed | filtered | error
    service: str = ""
    banner: str = ""
    latency_ms: float | None = None
    error: str = ""

    @property
    def risky(self) -> bool:
        return self.port in HIGH_RISK


@dataclass
class ScanStats:
    hosts: int = 0
    ports_total: int = 0
    open: int = 0
    closed: int = 0
    filtered: int = 0
    errors: int = 0
    started: float = field(default_factory=time.perf_counter)

    @property
    def elapsed(self) -> float:
        return time.perf_counter() - self.started


# --------------------------------------------------------------------------- #
#  Yardımcılar
# --------------------------------------------------------------------------- #

def parse_ports(spec: str) -> list[int]:
    """'1-1024', '22,80,443', 'top100', '1-100,443' gibi ifadeleri port listesine çevirir."""
    ports: set[int] = set()
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        key = chunk.lower()
        if key in PRESETS:
            ports.update(PRESETS[key])
            continue
        if "-" in key:
            lo_s, _, hi_s = key.partition("-")
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(key))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Geçersiz port numarası: {bad[:5]}")
    return sorted(ports)


async def resolve(target: str) -> list[str]:
    """Hostname -> IPv4/IPv6 adres listesi. IP verilmişse aynen döner."""
    try:
        ipaddress.ip_address(target)
        return [target]
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    if not seen:
        raise OSError(f"{target} çözümlenemedi")
    return seen


def service_label(port: int) -> str:
    """Banner yoksa bilinen servis adını döndürür."""
    if port in PORT_HINTS:
        return PORT_HINTS[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "?"


async def grab_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    port: int,
    timeout: float,
) -> str:
    """
    Acik porttan kisa bir banner okumaya calisir.
    Bazi servisler (HTTP, SMTP, Redis, Memcached) once istemciden veri bekler;
    onlara portuna uygun kucuk bir probe gonderiyoruz. Bilinmeyen portlarda
    generic HTTP HEAD denenir - web sunucusu ise cevap verir, degilse sessiz kalir.
    """
    probes: dict[int, bytes | None] = {
        443: None,    # TLS handshake gerekir, duz metin banner anlamsiz
        8443: None,
        25: b"EHLO scan.local\r\n",
        587: b"EHLO scan.local\r\n",
        110: b"CAPA\r\n",
        143: b"a1 CAPABILITY\r\n",
        6379: b"INFO server\r\n",
        11211: b"version\r\n",
    }
    generic_http = (
        b"HEAD / HTTP/1.0\r\nHost: scan.local\r\n"
        b"User-Agent: netscan/1.0\r\nConnection: close\r\n\r\n"
    )

    if port in probes:
        probe = probes[port]
        if probe is None:
            return ""          # TLS portu, atla
    else:
        probe = generic_http   # bilinmeyen port: generic HTTP dene

    try:
        if probe:
            writer.write(probe)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
        raw = await asyncio.wait_for(reader.read(512), timeout=timeout)
        return _clean_banner(raw)
    except (asyncio.TimeoutError, OSError):
        return ""



def _clean_banner(raw: bytes) -> str:
    if not raw:
        return ""
    text = raw.decode("utf-8", "replace")
    # Kontrol karakterlerini temizle, tek satıra indir
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    text = " ".join(text.split())
    return text[:180]


def guess_service(port: int, banner: str) -> str:
    """Banner içeriğinden servis tahmini; yoksa port ipucuna düşer."""
    b = banner.lower()
    checks = [
        ("ssh-", "ssh"),
        ("http/", "http"),
        ("smtp", "smtp"),
        ("ftp", "ftp"),
        ("mysql", "mysql"),
        ("mariadb", "mysql"),
        ("postgresql", "postgres"),
        ("redis", "redis"),
        ("memcached", "memcached"),
        ("elasticsearch", "elasticsearch"),
        ("mongodb", "mongodb"),
        ("microsoft", "http/win"),
        ("rdp", "rdp"),
        ("vnc", "vnc"),
        ("telnet", "telnet"),
        ("docker", "docker"),
        ("amqp", "amqp"),
    ]
    for needle, name in checks:
        if needle in b:
            return name
    return service_label(port)


# --------------------------------------------------------------------------- #
#  Tarama çekirdeği
# --------------------------------------------------------------------------- #

async def scan_port(
    target: str,
    ip: str,
    port: int,
    *,
    timeout: float,
    retries: int,
    banner: bool,
    sem: asyncio.Semaphore,
    stats: ScanStats,
) -> PortResult | None:
    """
    Tek bir portu dener. Sadece anlamlı sonuçları döndürür
    (kapalı portlar --verbose değilse None olarak elenir).
    """
    res = PortResult(host=target, ip=ip, port=port)

    async with sem:
        for attempt in range(retries + 1):
            t0 = time.perf_counter()
            writer = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=timeout,
                )
                res.latency_ms = (time.perf_counter() - t0) * 1000
                if banner:
                    res.banner = await grab_banner(reader, writer, port, timeout)
                res.service = guess_service(port, res.banner)
                res.state = "open"
                return res

            except asyncio.TimeoutError:
                # Bağlantı kurulmadı ama reddedilmedi ya da zaman aşımı:
                # filtrelenmiş olarak işaretle (firewall sessizce düşürüyor olabilir)
                res.state = "filtered"
                if attempt < retries:
                    continue
                stats.filtered += 1
                return res

            except (ConnectionRefusedError, ConnectionResetError) as exc:
                res.state = "closed"
                res.error = exc.__class__.__name__
                stats.closed += 1
                return res

            except OSError as exc:
                res.state = "error"
                res.error = f"{exc.__class__.__name__}: {exc}"
                if attempt < retries:
                    await asyncio.sleep(0.15 * (attempt + 1))
                    continue
                stats.errors += 1
                return res

            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=1)
                    except Exception:
                        pass

    return None


async def scan_host(
    target: str,
    ports: Sequence[int],
    *,
    concurrency: int,
    timeout: float,
    retries: int,
    banner: bool,
    verbose: bool,
    quiet: bool,
    stats: ScanStats,
) -> list[PortResult]:
    """Bir hedefin tüm portlarını tarar; açık olanları canlı basar."""
    try:
        ips = await resolve(target)
    except OSError as exc:
        print(f"[!] {target}: {exc}", file=sys.stderr)
        return []

    ip = ips[0]
    extra = f" ({len(ips)-1} ek adres yok sayıldı)" if len(ips) > 1 else ""
    if not quiet:
        print(f"\n[*] Hedef: {target} -> {ip}{extra}")
        print(f"[*] {len(ports)} port, eşzamanlılık={concurrency}, "
              f"timeout={timeout}s, retry={retries}")

    stats.hosts += 1
    stats.ports_total += len(ports)

    sem = asyncio.Semaphore(concurrency)
    tasks = [
        asyncio.create_task(
            scan_port(target, ip, p,
                      timeout=timeout, retries=retries, banner=banner,
                      sem=sem, stats=stats)
        )
        for p in ports
    ]

    results: list[PortResult] = []
    done = 0
    # Sonuçlar tamamlandıkça topla -> canlı çıktı ve hızlı iptal
    for coro in asyncio.as_completed(tasks):
        res = await coro
        done += 1
        if res is None:
            continue
        if res.state == "open":
            stats.open += 1
            results.append(res)
            if not quiet:
                svc = res.service or "?"
                line = f"  [+] {ip}:{res.port:<5} açık  {svc:<14} {res.latency_ms:6.1f} ms"
                if res.risky:
                    line += "  <-- riskli port"
                print(line)
                if res.banner:
                    print(f"      banner: {res.banner}")
        elif verbose:
            results.append(res)
            if not quiet:
                print(f"  [-] {ip}:{res.port:<5} {res.state:<9} {res.error}")

        if not quiet and sys.stdout.isatty() and done % 64 == 0:
            pct = done * 100 // len(ports)
            print(f"      ... {pct:3d}% ({done}/{len(ports)})", end="\r")

    results.sort(key=lambda r: r.port)
    return results


# --------------------------------------------------------------------------- #
#  Çıktı
# --------------------------------------------------------------------------- #

def write_json(path: str, all_results: list[PortResult], stats: ScanStats) -> None:
    payload = {
        "tool": "netscan.py",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "elapsed_sec": round(stats.elapsed, 2),
        "stats": {
            "hosts": stats.hosts,
            "ports_scanned": stats.ports_total,
            "open": stats.open,
            "closed": stats.closed,
            "filtered": stats.filtered,
            "errors": stats.errors,
        },
        "results": [
            {**asdict(r), "risky": r.risky}
            for r in sorted(all_results, key=lambda x: (x.host, x.port))
        ],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    print(f"\n[+] JSON yazıldı: {path}")


def write_csv(path: str, all_results: list[PortResult]) -> None:
    cols = ["host", "ip", "port", "state", "service", "latency_ms", "risky", "banner"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in sorted(all_results, key=lambda x: (x.host, x.port)):
            row = asdict(r)
            row["risky"] = r.risky
            row.pop("error", None)
            w.writerow({k: row.get(k, "") for k in cols})
    print(f"[+] CSV yazıldı: {path}")


def print_summary(all_results: list[PortResult], stats: ScanStats) -> None:
    open_ports = [r for r in all_results if r.state == "open"]
    print("\n" + "=" * 62)
    print(" ÖZET")
    print("=" * 62)
    print(f" Hedef sayısı        : {stats.hosts}")
    print(f" Taranan port        : {stats.ports_total}")
    print(f" Açık                : {stats.open}")
    print(f" Kapalı              : {stats.closed}")
    print(f" Filtreli/timeout    : {stats.filtered}")
    print(f" Hata                : {stats.errors}")
    print(f" Süre                : {stats.elapsed:.2f} sn")
    if stats.ports_total:
        rate = stats.ports_total / max(stats.elapsed, 1e-6)
        print(f" Hız                 : {rate:,.0f} port/sn")
    if open_ports:
        print("\n Açık portlar:")
        for r in sorted(open_ports, key=lambda x: (x.host, x.port)):
            flag = "  (!)" if r.risky else ""
            print(f"   {r.host} ({r.ip}):{r.port}/tcp  {r.service}{flag}")
    else:
        print("\n Açık port bulunamadı.")
    print("=" * 62)


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netscan.py",
        description="asyncio tabanlı çoklu hedef port tarayıcı (yetkili kullanım için).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("targets", nargs="+",
                   help="Hedef IP/hostname. Virgülle birden fazla: '192.168.1.1,host.local'")
    p.add_argument("-p", "--ports", default="top100",
                   help="Portlar: '1-1024', '22,80,443', 'top100' | 'web' | 'db'. Varsayılan: top100")
    p.add_argument("-c", "--concurrency", type=int, default=200,
                   help="Eşzamanlı bağlantı sayısı (varsayılan 200; geniş taramada 400-800)")
    p.add_argument("-t", "--timeout", type=float, default=1.5,
                   help="Port başına timeout, saniye (varsayılan 1.5)")
    p.add_argument("-r", "--retries", type=int, default=1,
                   help="Başarısız denemede yeniden deneme sayısı (varsayılan 1)")
    p.add_argument("--no-banner", action="store_true",
                   help="Banner grabbing'i kapat (daha hızlı, daha az gürültülü)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Kapalı/filtreli portları da göster")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Sadece özeti yaz (dosya çıktısı için)")
    p.add_argument("-o", "--output", help="Sonuçları JSON dosyasına yaz")
    p.add_argument("--csv", help="Sonuçları CSV dosyasına yaz")
    return p


async def run(args: argparse.Namespace) -> int:
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"[!] Port aralığı hatası: {exc}", file=sys.stderr)
        return 2
    if not ports:
        print("[!] Taranacak port yok.", file=sys.stderr)
        return 2

    targets: list[str] = []
    for raw in args.targets:
        targets.extend(t.strip() for t in raw.split(",") if t.strip())

    stats = ScanStats()
    all_results: list[PortResult] = []

    if not args.quiet:
        print("=" * 62)
        print(" netscan.py — asyncio port tarayıcı")
        print(" UYARI: Yalnızca yetkili olduğunuz sistemleri tarayın.")
        print("=" * 62)

    try:
        for target in targets:
            res = await scan_host(
                target, ports,
                concurrency=max(1, args.concurrency),
                timeout=max(0.05, args.timeout),
                retries=max(0, args.retries),
                banner=not args.no_banner,
                verbose=args.verbose,
                quiet=args.quiet,
                stats=stats,
            )
            all_results.extend(res)
    except asyncio.CancelledError:
        raise
    except KeyboardInterrupt:
        pass

    print_summary(all_results, stats)

    if args.output:
        write_json(args.output, all_results, stats)
    if args.csv:
        write_csv(args.csv, all_results)

    return 0


def main() -> int:
    args = build_parser().parse_args()
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        print("\n[!] Tarama kullanıcı tarafından durduruldu.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
