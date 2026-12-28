import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

TMP = tempfile.mkdtemp()
os.environ["LOCALAPPDATA"] = TMP
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pipafuck import bundle, config, genome, probe, tuner, winws  # noqa: E402

GENERAL = r'''@echo off
chcp 65001 > nul
cd /d "%~dp0"
call service.bat status_zapret
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
cd /d %BIN%

start "zapret: %~n0" /min "%BIN%winws.exe" --wf-tcp=80,443,2053,%GameFilterTCP% --wf-udp=443,19294-19344,%GameFilterUDP% ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt" --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
--filter-tcp=80 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-autottl=2 --dpi-desync-fooling=md5sig --new ^
--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=multisplit --dpi-desync-split-seqovl=681 --dpi-desync-split-pos=1 --dpi-desync-split-seqovl-pattern="%BIN%tls_clienthello_www_google_com.bin"
'''
GENERAL_ALT = GENERAL.replace("multisplit --dpi-desync-split-seqovl=681", "fake,fakedsplit --dpi-desync-fooling=ts --dpi-desync-repeats=8 --dpi-desync-split-seqovl=681")


def make_bundle():
    root = os.path.join(TMP, "zapret", "v1")
    os.makedirs(os.path.join(root, "bin"), exist_ok=True)
    os.makedirs(os.path.join(root, "lists"), exist_ok=True)
    open(os.path.join(root, "bin", "winws.exe"), "wb").write(b"MZ")
    open(os.path.join(root, "lists", "list-general.txt"), "w").write("youtube.com\n")
    open(os.path.join(root, "general.bat"), "w", encoding="utf-8").write(GENERAL)
    open(os.path.join(root, "general (ALT).bat"), "w", encoding="utf-8").write(GENERAL_ALT)
    open(os.path.join(root, "service.bat"), "w").write("@echo off\n")
    return root


class ParserTests(unittest.TestCase):
    def test_split_args(self):
        self.assertEqual(bundle.split_args('--a=1 --b="C:\\x y\\z.txt" --new'), ["--a=1", "--b=C:\\x y\\z.txt", "--new"])

    def test_parse_preset(self):
        root = make_bundle()
        args = bundle.parse_bat(os.path.join(root, "general.bat"), root)
        self.assertIsNotNone(args)
        self.assertEqual(args[0], "--wf-tcp=80,443,2053,12")
        self.assertEqual(args[1], "--wf-udp=443,19294-19344,12")
        self.assertIn("--new", args)
        self.assertTrue(any(a.startswith("--hostlist=") and a.endswith("list-general-user.txt") for a in args))
        self.assertTrue(all("%" not in a for a in args))
        self.assertFalse(any(a == "^" or a.endswith("^") for a in args))
        names = [s["name"] for s in bundle.load_strategies(root)]
        self.assertEqual(names, ["general", "general (ALT)"])

    def test_unknown_variable_rejected(self):
        root = make_bundle()
        p = os.path.join(root, "weird.bat")
        open(p, "w").write('start /min "%BIN%winws.exe" --wf-tcp=%MYSTERY%\n')
        self.assertIsNone(bundle.parse_bat(p, root))

    def test_telegram_rules_idempotent(self):
        root = make_bundle()
        for _ in range(2):
            bundle.ensure_telegram_rules(root, True)
        txt = open(os.path.join(root, "lists", "list-general-user.txt")).read().splitlines()
        self.assertEqual(txt.count("t.me"), 1)
        ip = open(os.path.join(root, "lists", "ipset-all.txt")).read().splitlines()
        self.assertEqual(ip.count("149.154.160.0/20"), 1)
        bundle.ensure_telegram_rules(root, False)
        self.assertNotIn("t.me", open(os.path.join(root, "lists", "list-general-user.txt")).read())


class GenomeTests(unittest.TestCase):
    def test_generate_valid_unique(self):
        root = make_bundle()
        strategies = bundle.load_strategies(root)
        pool = genome.build_pool(strategies)
        self.assertIn("--dpi-desync-fooling", pool)
        self.assertNotIn("--dpi-desync-fake-quic", pool)
        parents = [(s["args"], 50) for s in strategies]
        tried = {tuple(s["args"]) for s in strategies}
        out = genome.generate(parents, pool, tried, 10)
        self.assertGreaterEqual(len(out), 5)
        self.assertEqual(len({tuple(o) for o in out}), len(out))
        for o in out:
            self.assertFalse(tuple(o) in tried)
            self.assertIn("--new", o)
            # UDP/QUIC блок не тронут
            self.assertIn("--dpi-desync-fake-quic=" + os.path.join(root, "bin") + os.sep + "quic_initial_www_google_com.bin", o)
            self.assertEqual(o[0], "--wf-tcp=80,443,2053,12")


class DnsTests(unittest.TestCase):
    def test_dns_query_against_fake_server(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            srv.bind(("127.0.0.1", 53))
        except PermissionError:
            self.skipTest("нет прав на порт 53")
        srv.settimeout(3)

        def serve():
            for _ in range(2):
                try:
                    data, addr = srv.recvfrom(512)
                except Exception:
                    return
                q = data[12:]
                resp = data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x01\x00\x00\x00\x00" + q
                resp += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([142, 250, 74, 14])
                srv.sendto(resp, addr)
        threading.Thread(target=serve, daemon=True).start()
        ips = probe.dns_query("127.0.0.1", "www.youtube.com", timeout=2)
        srv.close()
        self.assertEqual(ips, ["142.250.74.14"])

    def test_excluded_yandex(self):
        self.assertTrue(probe.is_excluded("77.88.8.8"))
        self.assertFalse(any(probe.is_excluded(c) for c in probe.DNS_CANDIDATES))


class TlsProbeTest(unittest.TestCase):
    def test_https_probe_and_download(self):
        cert, key = os.path.join(TMP, "c.pem"), os.path.join(TMP, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=test"], capture_output=True, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", 443))
        except PermissionError:
            self.skipTest("нет прав на порт 443")
        srv.listen(8)

        def serve():
            for _ in range(2):
                c, _ = srv.accept()
                try:
                    s = ctx.wrap_socket(c, server_side=True)
                    s.recv(1024)
                    body = b"x" * 60000
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 60000\r\n\r\n" + body)
                    s.close()
                except Exception:
                    pass
        threading.Thread(target=serve, daemon=True).start()
        old = probe._CTX
        c2 = ssl.create_default_context()
        c2.check_hostname = False
        c2.verify_mode = ssl.CERT_NONE
        probe._CTX = c2
        try:
            ok, ms = probe.https_probe("example.test", "127.0.0.1", 3)
            self.assertTrue(ok)
            ok2, nbytes, _ms, stalls = probe.download_probe("127.0.0.1", 5)
            self.assertTrue(ok2)
            self.assertGreater(nbytes, 50000)
            self.assertEqual(stalls, 0)
        finally:
            probe._CTX = old
            srv.close()
        self.assertEqual(probe.https_probe("x", None), (False, 0))


class FakeProc:
    pass


class TunerFlowTest(unittest.TestCase):
    """Полный цикл подбора на подменённых замерах: качество стратегии зависит от её параметров."""

    def setUp(self):
        self.root = make_bundle()
        config.save(dict(config.DEFAULTS, bundle_root=self.root, bundle_tag="v1"))
        self.current = []
        self.started = []

        def fake_start(root, args, detached=False, settle=0):
            self.current = list(args)
            self.started.append((list(args), detached))
            return FakeProc()
        winws.start_winws = fake_start
        winws.kill_winws = lambda: setattr(self, "current", [])
        winws.service_running = lambda: False
        winws.primary_iface = lambda: 7
        winws.get_dns = lambda i: ["192.168.0.1"]
        self.dns_set = []
        winws.set_dns = lambda i, s: (self.dns_set.append((i, list(s))) or (True, ""))
        winws.winws_running = lambda: bool(self.current)
        probe.dns_rank = lambda cur=(): [("1.1.1.1", 20), ("8.8.8.8", 25), ("9.9.9.9", 30)]
        probe.resolve_many = lambda d, hosts: {h: "10.%d.0.1" % (i % 200 + 1) for i, h in enumerate(hosts)}

        def fake_measure(resolved, timeout=6.0, workers=24):
            args = self.current
            quality = 0
            if any(a.startswith("--dpi-desync=") and "fakedsplit" in a for a in args):
                quality += 3
            if "--dpi-desync-fooling=ts" in args:
                quality += 3
            if "--dpi-desync-repeats=8" in args:
                quality += 2
            labels = probe.all_hosts() + [l for l, _ in probe.TG_DC]
            res = {}
            for i, l in enumerate(labels):
                ok = bool(args) and (i % 10) < quality + 1
                res[l] = (ok, 50 + i)
            if self.current == []:
                res = {l: (False, 0) for l in labels}
            return res
        probe.measure = fake_measure
        tuner.EVO_PER_ROUND = 12

    def test_full_tune_applies_best(self):
        t = tuner.Tuner()
        t.tune(True)
        cfg = config.load()
        self.assertIsNotNone(cfg["best"])
        self.assertIn("ПРИМЕНЕНО", cfg["last_status"])
        self.assertEqual(cfg["best"]["dns"], "1.1.1.1")
        self.assertTrue(self.dns_set and self.dns_set[-1][1][0] == "1.1.1.1")
        # winws запущен лучшей стратегией отсоединённо
        args, detached = self.started[-1]
        self.assertTrue(detached)
        self.assertEqual(args, cfg["best"]["args"])
        # ALT лучше базового
        self.assertTrue(any("fakedsplit" in a for a in cfg["best"]["args"]) or cfg["best"]["name"].startswith("gen"))
        self.assertTrue(cfg["top"])

    def test_problem_button(self):
        t = tuner.Tuner()
        t.tune(True)
        calls = []

        def fake_problem(kind, resolved):
            calls.append(kind)
            good = any("fakedsplit" in a for a in self.current)
            return dict(ok=95 if good else 60, median=80 if good else 400, p90=120 if good else 900, stalls=0 if good else 3,
                        mbps=12.0 if good else 2.0)
        probe.probe_problem = fake_problem
        # ухудшим текущую пару, чтобы было что улучшать
        cfg = config.load()
        base = [s for s in bundle.load_strategies(self.root) if s["name"] == "general"][0]
        cfg["best"] = {"name": "general", "args": base["args"], "dns": "1.1.1.1"}
        config.save(cfg)
        t.problem("highq")
        st = config.load()["last_status"]
        self.assertIn("ПРИМЕНЕНО", st)
        self.assertTrue(calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
