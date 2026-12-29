"""Память подбора (JSON в %LOCALAPPDATA%\\PipaFuck\\knowledge.json).

Что запоминается:
  * по каждой сети (шлюз + имя профиля): какие стратегии уже пробовали и как они сработали;
  * «банк генов» — параметры стратегий (--lua-desync=…, --out-range=…) со средней оценкой: чем лучше работали,
    тем чаще они попадают в новые стратегии.
Пути к папке пакета при сохранении заменяются на <ROOT>, чтобы память переживала обновление пакета.
"""
import hashlib
import json
import os
import threading
import time

from . import config, genome

MAX_TRIED = 4000
MAX_HISTORY = 30
ROOT_TAG = "<ROOT>"
_lock = threading.Lock()


def _path():
    return os.path.join(config.APPDIR, "knowledge.json")


def _norm(args, root):
    return [a.replace(root, ROOT_TAG) for a in args] if root else list(args)


def _denorm(args, root):
    return [a.replace(ROOT_TAG, root) for a in args] if root else list(args)


def arg_hash(args, root=""):
    return hashlib.sha1("\0".join(_norm(args, root)).encode("utf-8", "replace")).hexdigest()[:12]


def load():
    with _lock:
        try:
            with open(_path(), "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:  # noqa: BLE001
            data = {}
    data.setdefault("networks", {})
    data.setdefault("genes", {})
    return data


def save(data):
    with _lock:
        os.makedirs(config.APPDIR, exist_ok=True)
        tmp = _path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, _path())


def reset():
    save({"networks": {}, "genes": {}})


def _net(data, fp, label=""):
    n = data["networks"].setdefault(fp, {"label": label, "history": [], "tried": []})
    if label:
        n["label"] = label
    return n


def history(fp, root, limit=5):
    """Лучшие стратегии этой сети: [{"name", "args", "total", "dns"}], лучшие первыми."""
    n = load()["networks"].get(fp)
    if not n:
        return []
    out = []
    for h in sorted(n["history"], key=lambda x: -x["total"])[:limit]:
        out.append({"name": h["name"], "args": _denorm(h["args"], root), "total": h["total"], "dns": h.get("dns")})
    return out


def tried_hashes(fp):
    n = load()["networks"].get(fp)
    return set(n["tried"]) if n else set()


def stats():
    data = load()
    return {"networks": len(data["networks"]),
            "tried": sum(len(n["tried"]) for n in data["networks"].values()),
            "genes": len(data["genes"])}


def record(fp, label, root, entries, tried_args):
    """entries: [{"name","args","total","dns"}] — результаты глубоких замеров; tried_args — все проверенные аргументы."""
    data = load()
    n = _net(data, fp, label)
    now = int(time.time())
    by_hash = {h["hash"]: h for h in n["history"]}
    for e in entries:
        h = arg_hash(e["args"], root)
        rec = {"hash": h, "name": e["name"], "args": _norm(e["args"], root), "total": int(e["total"]),
               "dns": e.get("dns"), "ts": now}
        if h not in by_hash or by_hash[h]["total"] <= rec["total"]:
            by_hash[h] = rec
    n["history"] = sorted(by_hash.values(), key=lambda x: -x["total"])[:MAX_HISTORY]
    seen = list(dict.fromkeys(n["tried"] + [arg_hash(a, root) for a in tried_args]))
    n["tried"] = seen[-MAX_TRIED:]
    # банк генов: скользящее среднее оценки по каждому параметру
    for e in entries:
        for tok in genome.gene_tokens(e["args"]):
            cnt, total = data["genes"].get(tok, [0, 0])
            cnt, total = cnt + 1, total + int(e["total"])
            if cnt > 40:                         # забываем старое: храним «скользящее» среднее
                total, cnt = total * 39 // 40, 39
            data["genes"][tok] = [cnt, total]
    if len(data["genes"]) > 3000:               # не даём файлу расти бесконечно
        keep = sorted(data["genes"].items(), key=lambda kv: -kv[1][0])[:2500]
        data["genes"] = dict(keep)
    save(data)


def gene_means():
    """{параметр: средняя оценка 0..100} — для взвешенного выбора при генерации."""
    return {tok: total / cnt for tok, (cnt, total) in load()["genes"].items() if cnt > 0}
