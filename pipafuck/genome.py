"""Генерация новых стратегий winws из параметров уже известных пресетов (без выдумывания синтаксиса)."""
import random

NUM_KEYS = {
    "--dpi-desync-repeats": (1, 12),
    "--dpi-desync-autottl": (1, 5),
    "--dpi-desync-ttl": (1, 12),
    "--dpi-desync-split-seqovl": (1, 1000),
}
# параметры UDP/QUIC/Discord/игр не трогаем — они общие для всех стратегий
SKIP = ("--dpi-desync-fake-quic", "--dpi-desync-fake-discord", "--dpi-desync-fake-stun",
        "--dpi-desync-fake-unknown-udp", "--dpi-desync-any-protocol", "--dpi-desync-cutoff")


def kv(tok):
    if tok.startswith("--") and "=" in tok:
        k, v = tok.split("=", 1)
        return k, v
    return tok, None


def blocks(args):
    out, cur = [], []
    for t in args:
        if t == "--new":
            out.append(cur)
            cur = []
        else:
            cur.append(t)
    out.append(cur)
    return out


def join(bl):
    out = []
    for i, b in enumerate(bl):
        if i:
            out.append("--new")
        out += b
    return out


def _is_tcp_desync(b):
    return any(t.startswith("--filter-tcp") for t in b) and any(t.startswith("--dpi-desync=") for t in b)


def _tunable(tok):
    k, v = kv(tok)
    return v is not None and k.startswith("--dpi-desync") and k not in SKIP


def build_pool(strategies):
    pool = {}
    for s in strategies:
        for t in s["args"]:
            if _tunable(t):
                k, v = kv(t)
                pool.setdefault(k, set()).add(v)
    return pool


def mutate(args, pool, rnd=random):
    bl = [list(b) for b in blocks(args)]
    idx = [i for i, b in enumerate(bl) if _is_tcp_desync(b)]
    if not idx:
        return None
    for _ in range(rnd.choice([1, 1, 2, 3])):
        b = bl[rnd.choice(idx)]
        keys = [i for i, t in enumerate(b) if _tunable(t)]
        op = rnd.random()
        if op < 0.45 and keys:
            i = rnd.choice(keys)
            k, _v = kv(b[i])
            vals = sorted(pool.get(k, []))
            if vals:
                b[i] = "%s=%s" % (k, rnd.choice(vals))
        elif op < 0.70 and keys:
            i = rnd.choice(keys)
            k, v = kv(b[i])
            if k in NUM_KEYS and v.lstrip("-").isdigit():
                lo, hi = NUM_KEYS[k]
                b[i] = "%s=%d" % (k, min(hi, max(lo, int(v) + rnd.choice([-2, -1, 1, 2]))))
        elif op < 0.88:
            present = {kv(t)[0] for t in b}
            cand = [k for k in pool if k not in present]
            if cand:
                k = rnd.choice(cand)
                b.append("%s=%s" % (k, rnd.choice(sorted(pool[k]))))
        else:
            opt = [i for i in keys if kv(b[i])[0] != "--dpi-desync"]
            if opt:
                b.pop(rnd.choice(opt))
    return join(bl)


def generate(parents, pool, tried, n, rnd=random):
    """parents: [(args, вес)] → до n новых уникальных аргументов."""
    out, seen = [], set(tried)
    weights = [max(1, w) ** 2 for _a, w in parents]
    attempts = 0
    while len(out) < n and attempts < n * 40 and parents:
        attempts += 1
        parent = rnd.choices(parents, weights=weights)[0][0]
        child = mutate(parent, pool, rnd)
        if child is None:
            continue
        key = tuple(child)
        if key not in seen:
            seen.add(key)
            out.append(child)
    return out
