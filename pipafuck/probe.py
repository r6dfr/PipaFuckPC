"""Замеры: собственный DNS-клиент (UDP), HTTPS-проверки с настоящим SNI, группы целей и оценка."""
import math
import random
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor

GOOGLE = ("142.250.", "142.251.", "172.217.", "216.58.", "74.125.", "64.233.", "173.194.",
          "209.85.", "108.177.", "172.253.", "192.178.", "216.239.", "66.249.", "142.247.")

# Яндекс DNS исключён по просьбе владельца
EXCLUDED_PREFIX = ("77.88.",)

DNS_CANDIDATES = [
    # Cloudflare, Google
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
    # Quad9 (разные профили)
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
    # AdGuard (без фильтрации и с ней)
    "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141",
    # OpenDNS, DNS.SB, Mullvad, Control D, CleanBrowsing, DNS0.eu
    "208.67.222.222", "208.67.220.220", "185.222.222.222", "45.11.45.11", "194.242.2.2",
    "76.76.2.0", "76.76.10.0", "185.228.168.9", "185.228.169.9", "193.110.81.0", "185.253.5.0",
    # Lumen/Level3, Verisign, Neustar, Dyn, Hurricane Electric
    "4.2.2.1", "4.2.2.2", "4.2.2.3", "4.2.2.4", "209.244.0.3", "209.244.0.4", "64.6.64.6", "64.6.65.6",
    "156.154.70.1", "156.154.71.1", "216.146.35.35", "216.146.36.36", "74.82.42.42",
    # Comodo, SafeDNS, Alternate DNS, Freenom, FreeDNS, GreenTeam
    "8.26.56.26", "8.20.247.20", "195.46.39.39", "195.46.39.40", "198.101.242.72", "23.253.163.53",
    "80.80.80.80", "80.80.81.81", "37.235.1.174", "37.235.1.177", "81.218.119.11", "209.88.198.133",
    # Европа и независимые: DNS.WATCH, UncensoredDNS, LibreDNS, Digitale Gesellschaft, CIRA, Applied Privacy, Switch, puntCAT
    "84.200.69.80", "84.200.70.40", "91.239.100.100", "89.233.43.71", "116.202.176.26",
    "185.95.218.42", "185.95.218.43", "149.112.121.10", "149.112.122.10", "146.255.56.98",
    "130.59.31.248", "130.59.31.251", "109.69.8.51",
    # Азия: Quad101, AliDNS (отсеются, если подменяют ответы)
    "101.101.101.101", "101.102.103.104", "223.5.5.5", "223.6.6.6",
    # NextDNS, Alternate (Cloudflare-совместимые)
    "45.90.28.0", "45.90.30.0", "76.76.19.19", "76.223.122.150",
    # Comss.one: часть сервисов подменяет на свои прокси — выбирается только если действительно быстрейший
    "83.220.169.155", "212.109.195.93",
]


def is_excluded(ip):
    return ip.startswith(EXCLUDED_PREFIX)


# ---------------------------------------------------------------- DNS по UDP

def _skip_name(b, i):
    while i < len(b):
        n = b[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += n + 1
    return i


def dns_query(server, name, timeout=1.5):
    """Список IPv4-адресов, [] если ответ пустой/ошибка имени, None при таймауте/сбое."""
    qid = random.randint(0, 0xFFFF)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(2048)
    except Exception:  # noqa: BLE001
        return None
    finally:
        s.close()
    try:
        if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
            return None
        flags, qd, an = struct.unpack(">H", data[2:4])[0], *struct.unpack(">HH", data[4:8])
        if flags & 0xF:
            return []
        i = 12
        for _ in range(qd):
            i = _skip_name(data, i) + 4
        ips = []
        for _ in range(an):
            i = _skip_name(data, i)
            typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            if typ == 1 and rdlen == 4:
                ips.append(".".join(str(x) for x in data[i:i + 4]))
            i += rdlen
        return ips
    except Exception:  # noqa: BLE001
        return None


def _public(ip):
    return not ip.startswith(("0.", "127.", "10.", "192.168.", "169.254."))


def resolve_a(server, name):
    """Первый публичный IPv4 через указанный DNS (None — системный резолвер), две попытки."""
    if server is None:
        try:
            return socket.gethostbyname(name)
        except OSError:
            return None
    for _ in range(2):
        ips = dns_query(server, name)
        if ips:
            for ip in ips:
                if _public(ip):
                    return ip
    return None


def resolve_many(server, hosts):
    with ThreadPoolExecutor(max_workers=16) as ex:
        res = list(ex.map(lambda h: resolve_a(server, h), hosts))
    return dict(zip(hosts, res))


CHECK_NAMES = ("www.youtube.com", "i.ytimg.com", "www.google.com")


def _dns_score(server):
    """Медиана задержки (мс) или None. Сервер должен отдавать адреса Google для имён Google/YouTube
    и честный NXDOMAIN для несуществующего имени (иначе это перехват/редирект провайдера)."""
    times = []
    for name in CHECK_NAMES:
        for _ in range(2):
            t0 = time.perf_counter()
            ips = dns_query(server, name)
            dt = (time.perf_counter() - t0) * 1000
            if ips and any(ip.startswith(GOOGLE) for ip in ips):
                times.append(dt)
                break
        else:
            return None
    fake = dns_query(server, "nx%d-pipafuck.example.com" % random.randint(10 ** 6, 10 ** 9), timeout=1.2)
    if fake:                      # вернул адрес для несуществующего домена
        return None
    times.sort()
    return times[len(times) // 2]


def dns_rank(current=()):
    """[(сервер, мс)] рабочих DNS (отдают адреса Google для YouTube), быстрейшие первыми."""
    cands = [c for c in dict.fromkeys(list(DNS_CANDIDATES) + list(current)) if c and not is_excluded(c)]
    with ThreadPoolExecutor(max_workers=24) as ex:
        scores = list(ex.map(_dns_score, cands))
    ranked = [(c, int(s)) for c, s in zip(cands, scores) if s is not None]
    ranked.sort(key=lambda x: x[1])
    return ranked


# ---------------------------------------------------------------- группы целей

GROUPS = {
    "youtube": ["www.youtube.com", "i.ytimg.com", "youtubei.googleapis.com", "yt3.ggpht.com",
                "manifest.googlevideo.com", "redirector.googlevideo.com"],
    # kws*.web.telegram.org — домены, через которые tg-ws-proxy проводит трафик Telegram
    "telegram": ["web.telegram.org", "t.me", "telegram.org", "kws1.web.telegram.org", "kws2.web.telegram.org",
                 "kws4.web.telegram.org"],
    "discord": ["discord.com", "gateway.discord.gg", "cdn.discordapp.com", "media.discordapp.net", "discord.gg"],
    "other": ["www.instagram.com", "www.facebook.com", "x.com", "www.linkedin.com", "medium.com",
              "soundcloud.com", "www.notion.so", "www.bbc.com"],
}
WEIGHTS = {"youtube": 3, "telegram": 2, "discord": 2, "other": 1}
TITLES = {"youtube": "YouTube", "telegram": "Telegram", "discord": "Discord", "other": "Прочее"}
# Образец зарубежных сайтов для проверки режима «обход для всех»
FOREIGN_SAMPLE = ["www.instagram.com", "www.facebook.com", "x.com", "www.linkedin.com", "medium.com", "soundcloud.com",
                  "www.notion.so", "www.bbc.com", "www.reddit.com", "www.twitch.tv", "www.patreon.com", "archive.org",
                  "www.theguardian.com", "www.dw.com", "www.spotify.com", "vimeo.com"]


def check_hosts(dns, hosts, timeout=6.0):
    """{host: ok} — разрешает через dns (None — системный) и проверяет TLS+HTTP."""
    resolved = resolve_many(dns, hosts)
    with ThreadPoolExecutor(max_workers=16) as ex:
        res = list(ex.map(lambda h: https_probe(h, resolved.get(h), timeout)[0], hosts))
    return dict(zip(hosts, res))


def all_hosts():
    return [h for hs in GROUPS.values() for h in hs]


def group_of_label(label):
    for g, hs in GROUPS.items():
        if label in hs:
            return g
    return None


def https_probe(host, ip, timeout=6.0):
    """(ok, мс): TLS с SNI=host к IP и получен HTTP-ответ любого статуса."""
    if not ip:
        return False, 0
    t0 = time.perf_counter()
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout)
        try:
            raw.settimeout(timeout)
            s = _CTX.wrap_socket(raw, server_hostname=host)
            try:
                s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n"
                           "Connection: close\r\n\r\n" % host).encode())
                data = s.recv(32)
            finally:
                s.close()
        finally:
            raw.close()
        return data.startswith(b"HTTP/"), int((time.perf_counter() - t0) * 1000)
    except Exception:  # noqa: BLE001
        return False, 0


def tcp_probe(ip, port=443, timeout=4.0):
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        return True, int((time.perf_counter() - t0) * 1000)
    except Exception:  # noqa: BLE001
        return False, 0


_CTX = ssl.create_default_context()


SCREEN_PER_GROUP = {"youtube": ["www.youtube.com", "i.ytimg.com", "manifest.googlevideo.com"],
                    "telegram": ["web.telegram.org", "kws2.web.telegram.org"],
                    "discord": ["discord.com", "gateway.discord.gg"],
                    "other": ["www.instagram.com", "www.facebook.com", "x.com"]}


def active_groups(weights=None):
    w = weights or WEIGHTS
    return [g for g in GROUPS if w.get(g, 0) > 0]


def screen_hosts(weights=None):
    """Короткая выборка (≈10 сайтов) для быстрого отсева стратегий — только по важным группам."""
    return [h for g in active_groups(weights) for h in SCREEN_PER_GROUP[g]]


def full_hosts(weights=None):
    return [h for g in active_groups(weights) for h in GROUPS[g]]


def measure(resolved, timeout=6.0, workers=24, hosts=None):
    """{метка: (ok, мс)}; hosts — подмножество (по умолчанию все цели). resolved: {host: ip|None}."""
    want = hosts if hosts is not None else all_hosts()
    jobs = [(h, (lambda h=h: https_probe(h, resolved.get(h), timeout))) for h in want]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda j: j[1](), jobs))
    return {j[0]: r for j, r in zip(jobs, results)}


def measure_repeated(resolved, n=2, timeout=6.0, hosts=None, workers=24):
    """n замеров подряд. Цель считается открытой, только если открылась во ВСЕХ замерах (нестабильное = провал).
    Второй замер пропускается, если первый открыл меньше половины — такая стратегия всё равно проиграет."""
    first = measure(resolved, timeout, workers, hosts)
    merged = {k: [v] for k, v in first.items()}
    if len(first) and sum(1 for ok, _ in first.values() if ok) * 2 >= len(first):
        for _ in range(n - 1):
            for k, v in measure(resolved, timeout, workers, hosts).items():
                merged[k].append(v)
    out = {}
    for k, vs in merged.items():
        oks = [ms for ok, ms in vs if ok]
        out[k] = (len(oks) == len(vs) and len(vs) >= 1 and bool(oks), sum(oks) // len(oks) if oks else 0)
    return out


def reach_of(measures):
    """Метки, открывшиеся хотя бы в одном замере («потолок достижимости»)."""
    out = set()
    for m in measures:
        out.update(k for k, (ok, _ms) in m.items() if ok)
    return out


def group_scores(m, reach, weights=None):
    """({группа: % или None}, взвешенный итог %, среднее время мс).
    Учитываются только замеренные цели и группы с ненулевым весом; недостижимые никем цели провалом не считаются."""
    w = weights or WEIGHTS
    per = {}
    for g, hosts in GROUPS.items():
        labels = [l for l in hosts if l in m]
        if not labels or w.get(g, 0) <= 0:
            per[g] = None
            continue
        ok = sum(1 for l in labels if m[l][0])
        reach_g = sum(1 for l in labels if l in reach)
        denom = max(reach_g, math.ceil(len(labels) * 0.6), 1)
        per[g] = min(100, ok * 100 // denom)
    act = [g for g in per if per[g] is not None]
    wsum = sum(w[g] for g in act)
    total = sum(per[g] * w[g] for g in act) // wsum if wsum else 0
    times = [ms for ok, ms in m.values() if ok]
    return per, total, (sum(times) // len(times) if times else 10 ** 9)


# ---------------------------------------------------------------- замеры под симптомы (YouTube)

VIDEO_HOSTS = ["manifest.googlevideo.com", "redirector.googlevideo.com", "www.youtube.com",
               "youtubei.googleapis.com", "yt3.ggpht.com", "i.ytimg.com"]
IMG_HOST = "i.ytimg.com"
IMG_PATH = "/vi/dQw4w9WgXcQ/maxresdefault.jpg"


def _pct(sorted_vals, p):
    return sorted_vals[min(len(sorted_vals) - 1, len(sorted_vals) * p // 100)] if sorted_vals else 0


def download_probe(ip, timeout=15.0):
    """(ok, байт, мс, подвисаний): скачивание картинки целиком; подвисание — пауза между чтениями > 1,2 с."""
    if not ip:
        return False, 0, 0, 0
    t0 = time.perf_counter()
    try:
        raw = socket.create_connection((ip, 443), timeout=6)
        raw.settimeout(timeout)
        s = _CTX.wrap_socket(raw, server_hostname=IMG_HOST)
        try:
            s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
                       % (IMG_PATH, IMG_HOST)).encode())
            total, stalls, status_ok, last = 0, 0, None, time.perf_counter()
            while time.perf_counter() - t0 < timeout:
                chunk = s.recv(16384)
                now = time.perf_counter()
                if not chunk:
                    return (status_ok is True and total > 20000), total, int((now - t0) * 1000), stalls
                if status_ok is None:
                    status_ok = b" 200" in chunk[:16]
                if status_ok is not True:
                    return False, total, int((now - t0) * 1000), stalls
                if total > 0 and now - last > 1.2:
                    stalls += 1
                last = now
                total += len(chunk)
            return False, total, int(timeout * 1000), stalls
        finally:
            s.close()
    except Exception:  # noqa: BLE001
        return False, 0, int((time.perf_counter() - t0) * 1000), 0


def probe_problem(kind, resolved):
    """Результат: dict(ok, median, p90, stalls, mbps). kind: forever | stutter | highq."""
    hosts = [h for h in VIDEO_HOSTS if resolved.get(h)] or VIDEO_HOSTS
    ex = ThreadPoolExecutor(max_workers=24)

    def ttfb_round(n):
        futs = [ex.submit(https_probe, hosts[i % len(hosts)], resolved.get(hosts[i % len(hosts)]), 5.0) for i in range(n)]
        return [f.result() for f in futs]

    try:
        img_ip = resolved.get(IMG_HOST)
        if kind == "forever":
            res = ttfb_round(len(hosts)) + ttfb_round(len(hosts))
            ok = sorted(ms for o, ms in res if o)
            return dict(ok=len(ok) * 100 // len(res), median=_pct(ok, 50), p90=_pct(ok, 90), stalls=0, mbps=0.0)
        if kind == "stutter":
            res = []
            for _ in range(3):
                res += ttfb_round(len(hosts))
            dls = [download_probe(img_ip) for _ in range(3)]
            ok = sorted(ms for o, ms in res if o)
            total = len(res) + len(dls)
            okall = len(ok) + sum(1 for d in dls if d[0])
            stalls = sum(d[3] for d in dls) + sum(1 for d in dls if not d[0])
            return dict(ok=okall * 100 // total, median=_pct(ok, 50), p90=_pct(ok, 90), stalls=stalls, mbps=0.0)
        # highq
        load = ttfb_round(16)
        nbytes, wall, dl_ok, dl_total = 0, 0.0, 0, 0
        for _ in range(2):
            t0 = time.perf_counter()
            futs = [ex.submit(download_probe, img_ip, 20.0) for _ in range(6)]
            dls = [f.result() for f in futs]
            wall += time.perf_counter() - t0
            nbytes += sum(d[1] for d in dls if d[0])
            dl_ok += sum(1 for d in dls if d[0])
            dl_total += len(dls)
        ok = sorted(ms for o, ms in load if o)
        mbps = nbytes * 8 / wall / 1e6 if wall > 0 else 0.0
        return dict(ok=(len(ok) + dl_ok) * 100 // (len(load) + dl_total), median=_pct(ok, 50), p90=_pct(ok, 90),
                    stalls=0, mbps=mbps)
    finally:
        ex.shutdown(wait=False)
