"""Пакет zapret (winws.exe + пресеты general*.bat) от Flowseal: загрузка, поиск, разбор пресетов, списки."""
import json
import os
import re
import shutil
import tempfile
import urllib.request
import zipfile

from . import config

API = "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest"
UA = "PipaFuckPC/2.0"

# Диапазоны Telegram (официальный список сети Telegram)
TG_CIDRS = [
    "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22",
    "91.108.56.0/22", "95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24",
]
TG_DOMAINS = [
    "telegram.org", "t.me", "telegram.me", "telegram.dog", "tx.me", "telesco.pe", "telegra.ph",
    "web.telegram.org", "api.telegram.org", "core.telegram.org", "cdn-telegram.org", "tg.dev",
    "td.telegram.org", "desktop.telegram.org", "updates.tdesktop.com",
]


def _open(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    return urllib.request.urlopen(req, timeout=timeout)


def latest_release():
    """(tag, url_zip, size) последнего релиза."""
    with _open(API) as r:
        data = json.loads(r.read().decode("utf-8"))
    asset = next((a for a in data.get("assets", []) if a["name"].lower().endswith(".zip")), None)
    if asset is None:
        raise RuntimeError("В последнем релизе нет zip-архива")
    return data["tag_name"], asset["browser_download_url"], int(asset.get("size", 0))


def find_root(base):
    """Папка, в которой лежит bin\\winws.exe."""
    for dirpath, _dirs, files in os.walk(base):
        if any(f.lower() == "winws.exe" for f in files) and os.path.basename(dirpath).lower() == "bin":
            return os.path.dirname(dirpath)
    return None


def install_zip(zip_path, tag):
    dest = os.path.join(config.APPDIR, "zapret", re.sub(r"[^\w.\-]", "_", tag) or "manual")
    if os.path.isdir(dest):
        shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(dest)
    root = find_root(dest)
    if root is None:
        raise RuntimeError("В архиве не найден bin\\winws.exe")
    # удаляем старые версии
    parent = os.path.dirname(dest)
    for name in os.listdir(parent):
        p = os.path.join(parent, name)
        if os.path.isdir(p) and os.path.abspath(p) != os.path.abspath(dest):
            shutil.rmtree(p, ignore_errors=True)
    config.update(bundle_root=root, bundle_tag=tag)
    return root


def download_latest(progress=lambda done, total: None):
    tag, url, size = latest_release()
    fd, tmp = tempfile.mkstemp(suffix=".zip")
    os.close(fd)
    try:
        with _open(url, timeout=60) as r, open(tmp, "wb") as f:
            total = size or int(r.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                progress(done, total)
        return install_zip(tmp, tag), tag
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def current_root():
    root = config.load().get("bundle_root") or ""
    if root and os.path.isfile(os.path.join(root, "bin", "winws.exe")):
        return root
    return None


# ---------------------------------------------------------------- разбор пресетов general*.bat

def split_args(s):
    """Делит строку аргументов по пробелам с учётом кавычек (кавычки убираются)."""
    out, cur, quoted, has = [], [], False, False
    for ch in s:
        if ch == '"':
            quoted = not quoted
            has = True
            continue
        if ch.isspace() and not quoted:
            if has or cur:
                out.append("".join(cur))
                cur, has = [], False
            continue
        cur.append(ch)
        has = True
    if has or cur:
        out.append("".join(cur))
    return out


def _read_text(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    for enc in ("utf-8-sig", "cp866", "cp1251"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def parse_bat(path, root):
    """Аргументы winws.exe из пресета .bat (список токенов) или None, если разобрать не удалось."""
    lines = _read_text(path).splitlines()
    start = next((i for i, l in enumerate(lines)
                  if re.search(r'winws\.exe"?\s*(--|\^\s*$)', l, re.I)
                  and not l.lstrip().lower().startswith(("rem", "::", "echo"))), None)
    if start is None:
        return None
    buf, j = [], start
    while j < len(lines):
        l = lines[j].rstrip()
        cont = l.endswith("^")
        buf.append(l[:-1] if cont else l)
        j += 1
        if not cont:
            break
    joined = " ".join(buf)
    m = re.search(r'winws\.exe"?\s*', joined, re.I)
    rest = joined[m.end():]

    bin_dir = os.path.join(root, "bin") + os.sep
    lists_dir = os.path.join(root, "lists") + os.sep
    table = {"bin": bin_dir, "lists": lists_dir, "~dp0": root + os.sep,
             "gamefilter": "12", "gamefiltertcp": "12", "gamefilterudp": "12"}
    bad = []

    def sub(mm):
        key = mm.group(1).lower()
        if key in table:
            return table[key]
        bad.append(key)
        return mm.group(0)

    rest = re.sub(r"%([^%\s]+)%", sub, rest.replace("%%", "\0")).replace("\0", "%")
    if bad:
        return None
    tokens = split_args(rest)
    tokens = [t for t in tokens if not t.startswith((">", "2>", "<"))]
    if not tokens or not any(t.startswith(("--wf-", "--filter-")) for t in tokens):
        return None
    return tokens


def load_strategies(root):
    """Все пресеты general*.bat: [{"name", "args"}]."""
    out = []
    for f in sorted(os.listdir(root), key=lambda x: x.lower().rsplit(".", 1)[0]):
        if f.lower().startswith("general") and f.lower().endswith(".bat"):
            args = parse_bat(os.path.join(root, f), root)
            if args:
                out.append({"name": f[:-4], "args": args})
    return out


# ---------------------------------------------------------------- пользовательские списки (Telegram)

def _rewrite(path, drop, add):
    lines = []
    if os.path.isfile(path):
        lines = [l.rstrip("\r\n") for l in _read_text(path).splitlines()]
    dropset = {d.lower() for d in drop}
    kept = [l for l in lines if l.strip().lower() not in dropset]
    while kept and not kept[-1].strip():
        kept.pop()
    kept += add
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\r\n") as f:
        f.write("\n".join(kept) + "\n")


def ensure_telegram_rules(root, enabled):
    """Добавляет/убирает домены и диапазоны Telegram в пользовательские списки zapret."""
    lists = os.path.join(root, "lists")
    _rewrite(os.path.join(lists, "list-general-user.txt"), TG_DOMAINS, TG_DOMAINS if enabled else [])
    ipset = os.path.join(lists, "ipset-all.txt")
    if os.path.isfile(ipset) or enabled:
        _rewrite(ipset, TG_CIDRS, TG_CIDRS if enabled else [])
