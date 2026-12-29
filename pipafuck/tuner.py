"""Подбор: пресеты Flowseal + генетический поиск новых стратегий + пары «стратегия × DNS» + донастройка под симптомы."""
import os
import threading
import time

from . import bundle, config, genome, knowledge, probe, tgproxy, winws

TARGET = 86
MAX_ROUNDS = 7
EVO_PER_ROUND = 12
EVO_BUDGET_SEC = 12 * 60
EXPLORE_WARM = 4      # новых стратегий за запуск, если прежняя настройка ещё работает
EXPLORE_QUICK = 8     # ... при быстром подборе
EXPLORE_FULL = 14     # ... при полном переборе
DEEP_TOP = 8          # сколько лучших после отсева проверять полным набором сайтов дважды


class Cancelled(Exception):
    pass


def fmt_groups(per):
    return " · ".join("%s %d%%" % (probe.TITLES[g], per[g]) for g in probe.GROUPS if per.get(g) is not None)


def args_usable(args):
    """Аргументы ссылаются на lua-файлы, которые ещё существуют (после обновления пакета старые пути пропадают)."""
    for t in args:
        if t.startswith("--lua-init=@") and not os.path.isfile(t[len("--lua-init=@"):].replace("\\", os.sep)):
            return False
    return True


class Tuner:
    def __init__(self):
        self.busy = False
        self.cancelled = False
        self.progress = ""
        self.done = 0
        self.total = 0
        self.log_lines = []
        self.log_seq = 0
        self._lock = threading.Lock()
        self._service_was = False
        self._seen_errors = set()

    # ------------------------------------------------------------ вспомогательное
    def log(self, text):
        with self._lock:
            self.log_lines.append("%s  %s" % (time.strftime("%H:%M:%S"), text))
            self.log_seq += 1
            del self.log_lines[:-300]

    def set_progress(self, text, done=0, total=0):
        self.progress, self.done, self.total = text, done, total

    def status(self, text):
        config.update(last_status="%s — %s" % (time.strftime("%d.%m %H:%M"), text))
        self.log(text)

    def cancel(self):
        if self.busy:
            self.cancelled = True
            self.set_progress("Останавливаю…")

    def _check(self):
        if self.cancelled:
            raise Cancelled()

    def run_job(self, fn, *args):
        """Запускает задачу в защищённом режиме (один подбор одновременно)."""
        if self.busy:
            return False
        self.busy, self.cancelled = True, False
        threading.Thread(target=self._job, args=(fn,) + args, daemon=True).start()
        return True

    def _job(self, fn, *args):
        try:
            fn(*args)
        except Cancelled:
            self.status("Подбор остановлен")
            self._start_best_quiet()
        except Exception as e:  # noqa: BLE001
            self.status("Ошибка: %s" % e)
            self._start_best_quiet()
        finally:
            self.busy = False
            self.set_progress("")

    # ------------------------------------------------------------ подготовка
    def _prepare(self):
        root = bundle.current_root()
        if not root:
            self.set_progress("Скачиваю пакет zapret…")
            self.log("Скачиваю последний пакет zapret (Flowseal)…")
            root, tag = bundle.download_latest(lambda d, t: self.set_progress("Скачиваю пакет zapret…", d, t))
            self.log("Установлен пакет %s" % tag)
        created = bundle.ensure_user_lists(root)
        if created:
            self.log("Созданы служебные списки (как делает service.bat): %s" % ", ".join(created))
        bundle.ensure_telegram_rules(root, False)   # свои правила Telegram убираем: они мешают tg-ws-proxy и ничего не дают
        for problem in bundle.check_files(root):
            self.log("⚠ %s" % problem)
        if not winws.bfe_running():
            self.log("⚠ Служба Base Filtering Engine (BFE) не запущена — без неё обход не работает")
        if winws.ensure_tcp_timestamps():
            self.log("Включены TCP timestamps (нужны стратегиям с tcp_ts/fooling=ts)")
        if winws.service_running():
            self.log("Остановлена служба zapret (чтобы не мешала проверкам)")
            winws.stop_service()
        winws.kill_winws()
        if winws.cleanup_windivert():
            self.log("Удалена зависшая служба WinDivert")
        return root

    def _start_best_quiet(self):
        try:
            self.start_best()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------ DNS
    def _dns_context(self, cur_dns=None):
        iface = winws.primary_iface()
        cur = cur_dns if cur_dns is not None else (winws.get_dns(iface) if iface else [])
        self.set_progress("Проверяю DNS-серверы…")
        rank = probe.dns_rank(cur)
        servers = [s for s, _ in rank]
        return iface, cur, rank, servers

    def _apply_dns(self, iface, servers):
        if not iface or not servers:
            return False
        cfg = config.load()
        if cfg.get("prev_dns") is None:
            config.update(prev_dns={"iface": iface, "servers": winws.get_dns(iface)})
        ok, out = winws.set_dns(iface, servers[:2])
        if not ok:
            self.log("Не удалось сменить DNS: %s" % out.strip()[:200])
        return ok

    def restore_dns(self):
        prev = config.load().get("prev_dns")
        if not prev:
            self.log("Прежний DNS не сохранялся")
            return
        if prev["servers"]:
            winws.set_dns(prev["iface"], prev["servers"])
        else:
            winws.reset_dns(prev["iface"])
        config.update(prev_dns=None)
        self.log("DNS возвращён как был: %s" % (", ".join(prev["servers"]) or "автоматически"))

    # ------------------------------------------------------------ запуск/остановка обхода
    def start_best(self):
        root = bundle.current_root()
        best = config.load().get("best")
        if not root or not best:
            return False
        winws.kill_winws()
        proc = winws.start_winws(root, best["args"], detached=True)
        if proc is None:
            self.log("Обход не запустился — %s" % (winws.LAST_ERROR or "причина неизвестна"))
        return proc is not None

    def stop(self):
        winws.kill_winws()

    def apply(self, name, args, dns, second_dns=None):
        """Сохраняет лучшую пару, меняет DNS системы и запускает обход. True, если всё применилось."""
        config.update(best={"name": name, "args": args, "dns": dns})
        ok_dns = True
        if dns:
            iface = winws.primary_iface()
            servers = [dns] + ([second_dns] if second_dns and second_dns != dns else [])
            ok_dns = self._apply_dns(iface, servers)
        ok_run = self.start_best()
        return ok_dns and ok_run

    # ------------------------------------------------------------ замер стратегии
    def _start_logged(self, root, args, name):
        proc = winws.start_winws(root, args)
        if proc is None:
            winws.kill_winws()
            err = winws.LAST_ERROR or "причина неизвестна"
            key = err[:120]
            if key not in self._seen_errors:       # одинаковую ошибку выводим один раз
                self._seen_errors.add(key)
                self.log("%s: движок не запустился — %s" % (name, err))
            else:
                self.log("%s: не запустился (та же причина)" % name)
        return proc

    def _measure_strategy(self, root, args, resolved, name="?", hosts=None, repeat=1):
        proc = self._start_logged(root, args, name)
        if proc is None:
            return None
        try:
            if repeat > 1:
                return probe.measure_repeated(resolved, repeat, hosts=hosts)
            return probe.measure(resolved, hosts=hosts)
        finally:
            winws.kill_winws()

    @staticmethod
    def _rank(entries, reach, weights=None):
        """entries: [dict(name,args,dns,m)] → лучшие первыми; у каждого добавлены per/total/ms."""
        for e in entries:
            e["per"], e["total"], e["ms"] = probe.group_scores(e["m"], reach, weights)
        return sorted(entries, key=lambda e: (-e["total"], e["ms"]))

    def _weights(self):
        prio = config.load().get("prio") or {}
        return {g: (w if prio.get(g, True) else 0) for g, w in probe.WEIGHTS.items()}

    @staticmethod
    def _weakest_group(per, weights):
        cand = [(v, g) for g, v in per.items() if v is not None and weights.get(g, 0) > 0]
        if not cand:
            return None
        v, g = min(cand)
        return g if v < 90 else None

    # ------------------------------------------------------------ основной подбор
    def tune(self, full=True):
        """Ступени: прежние настройки (память сети) → отсев пресетов на коротком наборе сайтов → всегда новые
        стратегии → глубокая проверка лучших (дважды, строго) → целевая эволюция под слабую группу → финал × DNS."""
        root = self._prepare()
        cfg = config.load()
        weights = self._weights()
        errors = []
        strategies = bundle.load_strategies(root, errors)
        if bundle.IGNORED_VARS:
            self.log("Опциональные переменные пресетов считаются пустыми: %s" %
                     ", ".join("%" + v + "%" for v in sorted(bundle.IGNORED_VARS)))
        for e in errors[:6]:
            self.log("Пресет пропущен — %s" % e)
        if not strategies:
            raise RuntimeError("Не удалось разобрать ни один пресет general*.bat. %s" % ("; ".join(errors[:3]) or ""))
        self.log("Найдено пресетов: %d" % len(strategies))

        fp, net_label = winws.network_id()
        hist = knowledge.history(fp, root, 5)
        tried_h = knowledge.tried_hashes(fp)
        self.log("Сеть «%s»: в памяти %d проверенных стратегий" % (net_label, len(tried_h)))
        best_cfg = cfg.get("best")
        self._check()

        iface, cur_dns, rank, servers = self._dns_context()
        if servers:
            self.log("Рабочих DNS: %d, быстрейшие: %s" % (len(servers), ", ".join("%s (%d мс)" % r for r in rank[:3])))
        dns_list = servers[:8] or [None]
        base_dns = next((c for c in cur_dns if c in servers), dns_list[0])
        if base_dns not in dns_list and base_dns is not None:
            dns_list.append(base_dns)
        self._check()

        hosts_full, hosts_screen = probe.full_hosts(weights), probe.screen_hosts(weights)
        self.set_progress("Резолвлю адреса…")
        resolved = {d: probe.resolve_many(d, probe.all_hosts()) for d in dns_list}
        self.set_progress("Замер без обхода…")
        m0 = probe.measure(resolved[base_dns], hosts=hosts_full)
        self.log("Без обхода открывается %d из %d целей" % (sum(1 for ok, _ in m0.values() if ok), len(m0)))
        self._check()

        hasher = lambda a: knowledge.arg_hash(a, root)  # noqa: E731
        pool = genome.build_pool(strategies, knowledge.gene_means())
        tried, screened, deep_entries = set(), [], []
        reach = lambda: probe.reach_of([m0] + [e["m"] for e in screened + deep_entries])  # noqa: E731

        def screen(cands, title):
            out = []
            for i, c in enumerate(cands):
                self._check()
                self.set_progress("%s: %d из %d — %s" % (title, i + 1, len(cands), c["name"]), i, len(cands))
                tried.add(tuple(c["args"]))
                m = self._measure_strategy(root, c["args"], resolved[base_dns], c["name"], hosts=hosts_screen)
                if m is not None:
                    out.append(dict(c, dns=base_dns, m=m))
            screened.extend(out)
            return out

        def deepen(cands, title, repeat=2):
            out = []
            for i, c in enumerate(cands):
                self._check()
                self.set_progress("%s: %d из %d — %s" % (title, i + 1, len(cands), c["name"]), i, len(cands))
                tried.add(tuple(c["args"]))
                m = self._measure_strategy(root, c["args"], resolved[base_dns], c["name"], hosts=hosts_full, repeat=repeat)
                if m is not None:
                    out.append({k: c.get(k) for k in ("name", "args", "bat", "ws")} | {"dns": base_dns, "m": m})
            deep_entries.extend(out)
            return out

        def parents(n=6):
            src = deep_entries or screened
            return [(e["args"], e["total"]) for e in self._rank(list(src), reach(), weights)[:n]]

        # ---- ступень 0: прежние настройки этой сети (память) — самый быстрый путь
        warm, seen = [], set()
        for h in ([best_cfg] if best_cfg else []) + hist:
            if h and tuple(h["args"]) not in seen and args_usable(h["args"]):
                seen.add(tuple(h["args"]))
                warm.append({"name": h["name"], "args": h["args"], "bat": None, "ws": None})
        warm = warm[:4]
        warm_ok = False
        if warm:
            deepen(warm, "Проверяю прежние настройки")
            top = self._rank(list(deep_entries), reach(), weights)
            if top:
                warm_ok = top[0]["total"] >= TARGET
                self.log("Прежние настройки: лучшая %s — %d%%%s" % (
                    top[0]["name"], top[0]["total"], " (достаточно, полный поиск не нужен)" if warm_ok and not full else ""))

        # ---- ступень 1: отсев пресетов на коротком наборе сайтов
        if full or not warm_ok:
            screen(strategies, "Отсев пресетов")
            if not screened and not deep_entries:
                raise RuntimeError("Движок не запускается ни с одним пресетом. Последняя причина: %s. Проверьте права "
                                   "администратора и антивирус (WinDivert)." % (winws.LAST_ERROR or "неизвестна"))
            ranked = self._rank(list(screened), reach(), weights)
            if ranked:
                self.log("Лучшая после отсева: %s — %d%% (%s)" % (ranked[0]["name"], ranked[0]["total"], fmt_groups(ranked[0]["per"])))

        # ---- ступень 2: ВСЕГДА новые стратегии (даже если обновлений пакета нет)
        n_new = EXPLORE_FULL if full else (EXPLORE_WARM if warm_ok else EXPLORE_QUICK)
        par = parents()
        fresh = genome.generate(par, pool, tried, n_new, tried_hashes=tried_h, hasher=hasher) if par else []
        if fresh:
            self.log("Придумано новых стратегий: %d (ещё не проверялись в этой сети)" % len(fresh))
            screen([{"name": "gen-" + hasher(a)[:6], "args": a, "bat": None, "ws": None} for a in fresh], "Новые стратегии")

        # ---- ступень 3: глубокая проверка лучших (полный набор сайтов, дважды, строго)
        done_args = {tuple(e["args"]) for e in deep_entries}
        pending = [e for e in self._rank(list(screened), reach(), weights) if tuple(e["args"]) not in done_args]
        deepen(pending[:(DEEP_TOP if (full or not warm_ok) else 4)], "Глубокая проверка")
        if not deep_entries:
            raise RuntimeError("Ни одна стратегия не прошла проверку (движок запускался, но сайты не открылись)")

        # режимы YouTube WS (профиль googlevideo) для двух лучших пресетов
        for e in [x for x in self._rank(list(deep_entries), reach(), weights) if x.get("bat")][:2]:
            for mode in [m for m in bundle.WS_MODES if m != e.get("ws")]:
                self._check()
                args = bundle.parse_bat(os.path.join(root, e["bat"]), root, None, mode)
                if not args or tuple(args) in tried:
                    continue
                deepen([{"name": "%s [%s]" % (e["name"].split(" [")[0], mode), "args": args, "bat": e["bat"], "ws": mode}],
                       "YouTube WS", repeat=1)

        # ---- ступень 4: целевая эволюция под самую слабую группу
        rank_deep = lambda: self._rank(list(deep_entries), reach(), weights)  # noqa: E731
        best_total, rnd_no, stale, t0 = rank_deep()[0]["total"], 1, 0, time.time()
        while best_total < TARGET and rnd_no < MAX_ROUNDS and stale < 2 and time.time() - t0 < EVO_BUDGET_SEC:
            self._check()
            rnd_no += 1
            top = rank_deep()[:6]
            focus = self._weakest_group(top[0]["per"], weights)
            fresh = genome.generate([(e["args"], e["total"]) for e in top], pool, tried, EVO_PER_ROUND, focus=focus,
                                    tried_hashes=tried_h, hasher=hasher)
            if not fresh:
                break
            self.log("Раунд %d: лучшее %d%% < %d%% — %d новых стратегий%s" % (
                rnd_no, best_total, TARGET, len(fresh), " (целимся в %s)" % probe.TITLES[focus] if focus else ""))
            got = screen([{"name": "gen-" + hasher(a)[:6], "args": a, "bat": None, "ws": None} for a in fresh],
                         "Раунд %d (поиск)" % rnd_no)
            winners = self._rank(list(got), reach(), weights)[:3]
            if winners:
                deepen(winners, "Раунд %d (проверка)" % rnd_no)
            nb = rank_deep()[0]["total"]
            stale = 0 if nb > best_total else stale + 1
            best_total = max(best_total, nb)

        # ---- ступень 5: финал — лучшие × DNS, строгие повторные замеры
        finalists = rank_deep()[:3]
        dns_final = dns_list[:5]
        final = []
        for i, f in enumerate(finalists):
            self._check()
            self.set_progress("Финал: стратегия %d из %d × %d DNS" % (i + 1, len(finalists), len(dns_final)), i, len(finalists))
            proc = self._start_logged(root, f["args"], f["name"])
            if proc is None:
                continue
            try:
                for d in dns_final:
                    self._check()
                    final.append({"name": f["name"], "args": f["args"], "bat": f.get("bat"), "ws": f.get("ws"), "dns": d,
                                  "m": probe.measure_repeated(resolved[d], 2, hosts=hosts_full)})
            finally:
                winws.kill_winws()
        if not final:
            raise RuntimeError("Финальная проверка не удалась")
        final = self._rank(final, reach(), weights)
        best = final[0]

        # ---- память и итог
        mem_entries = [{"name": e["name"], "args": e["args"], "total": e["total"], "dns": e.get("dns")}
                       for e in (final[:5] + rank_deep()[:10])]
        knowledge.record(fp, net_label, root, mem_entries, [list(a) for a in tried])
        top, names = [], set()
        for e in final + rank_deep():
            if e["name"] not in names:
                names.add(e["name"])
                top.append({"name": e["name"], "args": e["args"]})
        config.update(top=top[:6], last_matrix="\n".join(
            "• %d%% · %s · DNS %s" % (e["total"], e["name"], e["dns"] or "системный") for e in final[:3]))

        unreachable = len(m0) - len(reach() & set(m0))
        note = ", недоступно ни с чем: %d" % unreachable if unreachable > 0 else ""
        tail = "" if best["total"] >= TARGET else ", цель %d%% не достигнута" % TARGET
        second = next((d for d in dns_final if d != best["dns"]), None)
        ok = self.apply(best["name"], best["args"], best["dns"], second)
        self.status("%s: %s, итог %d%% (%s), DNS %s; проверено стратегий: %d%s%s" % (
            "ПРИМЕНЕНО" if ok else "НЕ УДАЛОСЬ ПРИМЕНИТЬ", best["name"], best["total"], fmt_groups(best["per"]),
            best["dns"] or "системный", len(tried), note, tail))

    # ------------------------------------------------------------ свои сайты и режим «все сайты»
    def _ensure_running(self):
        if winws.winws_running():
            return True
        if not config.load().get("best"):
            self.log("Сначала выполните подбор («Подобрать (быстро)»): обходу нужна рабочая стратегия")
            return False
        return self.start_best()

    def _restart_bypass(self):
        winws.kill_winws()
        return self.start_best()

    def add_site(self, text):
        domain = bundle.normalize_domain(text)
        if not domain:
            self.log("«%s» не похоже на домен. Пример: example.com" % text)
            return
        root = bundle.current_root()
        if not root:
            self.log("Пакет zapret не скачан — сначала запустите подбор")
            return
        if not self._ensure_running():
            return
        dns = (config.load().get("best") or {}).get("dns")
        hosts = [domain, "www." + domain]
        self.set_progress("Проверяю %s до добавления…" % domain)
        before = probe.check_hosts(dns, hosts)
        added = bundle.add_user_site(root, domain)
        self.set_progress("Перезапускаю обход со списком…")
        self._restart_bypass()
        after = probe.check_hosts(dns, hosts)
        ok_b, ok_a = any(before.values()), any(after.values())
        config.update(my_sites=sorted(set(config.load().get("my_sites", [])) | {domain}))
        if ok_a and not ok_b:
            self.status("%s: теперь открывается (раньше — нет). Сайт добавлен в обход" % domain)
        elif ok_a and ok_b:
            self.status("%s: открывается (и до добавления тоже — возможно, он и так не блокировался)" % domain)
        elif not ok_a and not ok_b:
            self.status("%s: не открывается и с обходом. Причины: блокировка по IP или региону (обходом не лечится), "
                        "опечатка в домене или сайт использует ещё и другие домены" % domain)
        else:
            self.status("%s: после добавления стал открываться хуже — удалите его из списка" % domain)
        if not added:
            self.log("(домен уже был в списке)")

    def remove_site(self, text):
        domain = bundle.normalize_domain(text)
        root = bundle.current_root()
        if not domain or not root:
            self.log("Введите домен, который нужно убрать из списка")
            return
        if bundle.remove_user_site(root, domain):
            config.update(my_sites=[d for d in config.load().get("my_sites", []) if d != domain])
            if winws.winws_running():
                self._restart_bypass()
            self.status("%s убран из списка обхода" % domain)
        else:
            self.log("%s в списке не найден" % domain)

    def list_sites(self):
        sites = config.load().get("my_sites", [])
        self.log("Мои сайты в обходе: %s" % (", ".join(sites) if sites else "список пуст"))
        root = bundle.current_root()
        if root:
            self.log("Режим «все сайты» (IPset): %s" % {"any": "ВКЛЮЧЁН", "none": "выключен", "loaded": "список Flowseal"}[bundle.ipset_mode(root)])

    def set_all_sites(self, enabled):
        root = bundle.current_root()
        if not root:
            self.log("Пакет zapret не скачан — сначала запустите подбор")
            return
        if not self._ensure_running():
            return
        dns = (config.load().get("best") or {}).get("dns")
        self.set_progress("Проверяю зарубежные сайты до переключения…")
        before = probe.check_hosts(dns, probe.FOREIGN_SAMPLE)
        bundle.set_ipset_mode(root, "any" if enabled else "none")
        self.set_progress("Перезапускаю обход…")
        self._restart_bypass()
        after = probe.check_hosts(dns, probe.FOREIGN_SAMPLE)
        nb, na = sum(before.values()), sum(after.values())
        opened = [h for h in after if after[h] and not before[h]]
        closed = [h for h in after if before[h] and not after[h]]
        if opened:
            self.log("Стали открываться: %s" % ", ".join(opened))
        if closed:
            self.log("Перестали открываться: %s" % ", ".join(closed))
        self.status("Режим «все сайты» %s: зарубежных сайтов открывается %d → %d из %d" % (
            "ВКЛЮЧЁН" if enabled else "выключен", nb, na, len(probe.FOREIGN_SAMPLE)))
        if enabled and na < nb:
            self.log("⚠ С этим режимом открывается меньше сайтов — лучше выключить его")

    # ------------------------------------------------------------ Telegram (отдельный локальный прокси)
    def tg_start(self):
        if not tgproxy.installed():
            self.set_progress("Скачиваю TG WS Proxy…")
            self.log("Скачиваю tg-ws-proxy (Flowseal, лицензия MIT)…")
            tgproxy.download(lambda d, t: self.set_progress("Скачиваю TG WS Proxy…", d, t))
            self.log("TG WS Proxy сохранён: %s" % tgproxy.exe_path())
        if tgproxy.running():
            self.log("TG WS Proxy уже запущен (значок в трее, возле часов)")
        else:
            tgproxy.start()
            self.log("TG WS Proxy запущен")
        cfg = tgproxy.read_config(wait=8)
        if cfg:
            self.log("Прокси слушает %s:%s (MTProto). Подключить Telegram: правый клик по значку TG WS Proxy в трее → "
                     "«Открыть в Telegram» (или кнопка в окне первого запуска)." % (cfg.get("host", "127.0.0.1"), cfg.get("port", 1443)))
        else:
            self.log("Окно/значок TG WS Proxy должны появиться в трее. Если ничего нет — антивирус мог заблокировать exe "
                     "(он собран PyInstaller и часто даёт ложные срабатывания). Файл: %s" % tgproxy.exe_path())
        self.status("Telegram: прокси запущен — подключите Telegram через значок в трее («Открыть в Telegram»)")

    def tg_stop(self):
        tgproxy.stop()
        self.log("TG WS Proxy остановлен")

    def check_telegram(self):
        self.set_progress("Проверяю доступ к серверам Telegram (WebSocket)…")
        res = tgproxy.check_ws(None)
        ok = [h for h, c in res.items() if c == 101]
        for h, c in res.items():
            meaning = {101: "WebSocket доступен", 302: "WS закрыт (302) — прокси переключится на запасной путь"}.get(
                c, "нет ответа" if c is None else "код %s" % c)
            self.log("%s: %s" % (h, meaning))
        if ok:
            self.status("Telegram: WebSocket-доступ есть на %d из %d серверов — tg-ws-proxy должен работать" % (len(ok), len(res)))
        elif any(c is not None for c in res.values()):
            self.status("Telegram: серверы отвечают, но WebSocket закрыт — прокси будет работать через запасной путь (медленнее)")
        else:
            self.status("Telegram: серверы kws*.web.telegram.org недоступны напрямую. Запустите подбор (обход) и повторите проверку")

    # ------------------------------------------------------------ только DNS
    def tune_dns(self):
        iface, cur, rank, servers = self._dns_context()
        if not rank:
            self.status("DNS: ни один сервер не ответил")
            return
        top3 = ", ".join("%s %d мс" % r for r in rank[:3])
        best = rank[0]
        cur_ms = next((ms for s, ms in rank if s in cur), None)
        if cur_ms is not None and cur_ms <= best[1] * 1.3 + 10:
            self.status("DNS без изменений (%s)" % top3)
            return
        ok = self._apply_dns(iface, [rank[0][0], rank[1][0] if len(rank) > 1 else rank[0][0]])
        cfg = config.load()
        if cfg.get("best"):
            cfg["best"]["dns"] = rank[0][0]
            config.save(cfg)
        self.status("DNS %s: %s (%s)" % ("ПРИМЕНЁН" if ok else "НЕ ПРИМЕНЁН", rank[0][0], top3))

    # ------------------------------------------------------------ донастройка под симптом
    @staticmethod
    def _problem_key(kind, r):
        if kind == "forever":
            return (-(r["ok"] // 5), r["median"])
        if kind == "stutter":
            return (-(r["ok"] // 5), r["stalls"], r["p90"])
        return (0 if r["ok"] >= 90 else 1, -r["mbps"], -r["ok"])

    @staticmethod
    def _improved(kind, n, b):
        if kind == "forever":
            return n["ok"] >= b["ok"] + 5 or (n["ok"] >= b["ok"] - 2 and n["median"] * 100 <= b["median"] * 75)
        if kind == "stutter":
            return n["ok"] >= b["ok"] + 3 or (n["ok"] >= b["ok"] - 2 and (n["stalls"] < b["stalls"] or n["p90"] * 100 <= b["p90"] * 75))
        return (n["ok"] >= 90 and b["ok"] < 90) or (n["ok"] >= b["ok"] - 5 and n["mbps"] > 0.3 and n["mbps"] >= b["mbps"] * 1.2)

    @staticmethod
    def _describe(kind, r):
        if kind == "forever":
            return "успех %d%%, отклик %d мс" % (r["ok"], r["median"])
        if kind == "stutter":
            return "стабильность %d%%, подвисаний %d, p90 %d мс" % (r["ok"], r["stalls"], r["p90"])
        return "≈%.1f Мбит/с, успех %d%%" % (r["mbps"], r["ok"])

    def problem(self, kind):
        titles = {"forever": "Грузится вечно", "stutter": "Идёт рывками", "highq": "Тормозит в высоком качестве"}
        title = "«%s»" % titles[kind]
        root = self._prepare()
        cfg = config.load()
        best_cfg = cfg.get("best")
        strategies = bundle.load_strategies(root)
        iface, cur_dns, rank, servers = self._dns_context()
        dns_list = servers[:6] or [None]
        base_dns = (best_cfg or {}).get("dns") if (best_cfg or {}).get("dns") in dns_list else dns_list[0]
        hosts = list(dict.fromkeys(probe.VIDEO_HOSTS + [probe.IMG_HOST]))
        resolved = {d: probe.resolve_many(d, hosts) for d in dns_list}
        self._check()

        pool_args = []
        if best_cfg:
            pool_args.append({"name": best_cfg["name"], "args": best_cfg["args"]})
        pool_args += cfg.get("top", [])
        known = {tuple(p["args"]) for p in pool_args}
        gpool = genome.build_pool(strategies)
        fresh = genome.generate([(p["args"], 50) for p in pool_args], gpool, known, 8)
        cands = (pool_args + [{"name": "gen-%d" % (i + 1), "args": a} for i, a in enumerate(fresh)])
        if not cands:
            cands = strategies[:10]
        seen, uniq = set(), []
        for c in cands:
            if tuple(c["args"]) not in seen:
                seen.add(tuple(c["args"]))
                uniq.append(c)
        cands = uniq[:20]

        res1 = []
        for i, c in enumerate(cands):
            self._check()
            self.set_progress("%s: проверяю вариант %d из %d" % (title, i + 1, len(cands)), i, len(cands))
            proc = self._start_logged(root, c["args"], c["name"])
            if proc is None:
                continue
            try:
                r = probe.probe_problem(kind, resolved[base_dns])
            finally:
                winws.kill_winws()
            res1.append({"name": c["name"], "args": c["args"], "dns": base_dns, "r": r})
        if not res1:
            raise RuntimeError("%s: проверка не удалась" % title)
        res1.sort(key=lambda e: self._problem_key(kind, e["r"]))

        finalists = res1[:4]
        if best_cfg and all(f["args"] != best_cfg["args"] for f in finalists):
            cur = next((e for e in res1 if e["args"] == best_cfg["args"]), None)
            if cur:
                finalists.append(cur)
        res2 = []
        for i, f in enumerate(finalists):
            self._check()
            self.set_progress("%s, финал: стратегия %d из %d × %d DNS" % (title, i + 1, len(finalists), len(dns_list)), i, len(finalists))
            proc = self._start_logged(root, f["args"], f["name"])
            if proc is None:
                continue
            try:
                for d in dns_list:
                    self._check()
                    res2.append({"name": f["name"], "args": f["args"], "dns": d, "r": probe.probe_problem(kind, resolved[d])})
            finally:
                winws.kill_winws()
        measured = res2 or res1
        measured.sort(key=lambda e: self._problem_key(kind, e["r"]))
        best = measured[0]
        base = next((e for e in measured if best_cfg and e["args"] == best_cfg["args"] and e["dns"] == best_cfg.get("dns")), None) \
            or next((e for e in res1 if best_cfg and e["args"] == best_cfg["args"]), None)

        config.update(top=([{"name": best["name"], "args": best["args"]}] +
                           [t for t in cfg.get("top", []) if t["args"] != best["args"]])[:6],
                      last_matrix="\n".join("• %s · %s · DNS %s" % (self._describe(kind, e["r"]), e["name"], e["dns"] or "системный")
                                            for e in measured[:3]))
        if base is not None and not self._improved(kind, best["r"], base["r"]):
            self.status("%s: текущий вариант уже лучший (%s). Скорее всего, причина не в стратегии (провайдер, Wi-Fi, сам ПК)." % (
                title, self._describe(kind, base["r"])))
            self._start_best_quiet()
            return
        if best["r"]["ok"] < 40:
            self.status("%s: ничего подходящего (лучшее: %s)" % (title, self._describe(kind, best["r"])))
            self._start_best_quiet()
            return
        second = next((d for d in dns_list if d != best["dns"]), None)
        ok = self.apply(best["name"], best["args"], best["dns"], second)
        before = self._describe(kind, base["r"]) if base else "нет замера"
        self.status("%s: %s — было [%s] → стало [%s], DNS %s" % (
            title, "ПРИМЕНЕНО" if ok else "НЕ УДАЛОСЬ ПРИМЕНИТЬ", before, self._describe(kind, best["r"]), best["dns"] or "системный"))
