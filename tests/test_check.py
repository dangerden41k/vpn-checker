"""Тесты логики check.py: без сети, на подставных данных. Запуск: pytest -q tests"""
import importlib.util
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def c():
    spec = importlib.util.spec_from_file_location(
        "check", os.path.join(ROOT, "scripts", "check.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    import time
    monkeypatch.setattr(time, "sleep", lambda x: None)


# ---------------------------------------------------------------- YouTube
def _page(gl="DE", ok=True, ads=False, sign=False):
    h = ""
    if gl:
        h += '"INNERTUBE_CONTEXT_GL":"%s",' % gl
    h += "ytInitialPlayerResponse = {"
    h += '"playabilityStatus":{"status":"OK"},' if ok else '"status":"LOGIN_REQUIRED",'
    if ads:
        h += '"adPlacements":[{"adPlacementRenderer":{}}],'
    if sign:
        h += "Sign in to confirm you're not a bot"
    return h.encode()


@pytest.mark.parametrize("buf,exp", [
    (_page("DE"), ("clean", "DE")),
    (_page("DE", ads=True), ("ads", "DE")),   # реклама — массив, а не объект
    (_page("US", sign=True), ("fail", "US")),
    (_page("US", ok=False), ("fail", "US")),
    (b"<html>consent</html>", (None, None)),
])
def test_yt_classify(c, buf, exp):
    assert c._yt_classify(buf) == exp


@pytest.mark.parametrize("fetched,exp", [
    (("clean", "RU"), ("clean", "RU")),    # YouTube видит Россию -> ✨
    (("clean", "DE"), ("geo", "DE")),      # регион известен и не РФ -> без значка
    (("clean", None), (None, None)),       # региона нет -> доказательств нет
    (("ads", "PL"), ("ads", "PL")),
])
def test_yt_check_rule(c, monkeypatch, fetched, exp):
    monkeypatch.setattr(c, "_yt_fetch", lambda *a: fetched)
    assert c.yt_check(0, 0) == exp


# ---------------------------------------------------------------- оценка и отбор
def test_pick_score_order(c):
    blocked = {"ping": 40, "ru": False, "streak": 20, "mbps": 80}
    good = {"ping": 220, "ru": True, "streak": 12, "mbps": 30}
    newbie = {"ping": 90, "ru": None, "streak": 1, "mbps": None}
    order = sorted([blocked, good, newbie], key=lambda s: -c.pick_score(s))
    assert order == [good, newbie, blocked]   # «не виден из РФ» — всегда последний


def _srv(i, city, **kw):
    d = {"host": f"h{i}", "port": 443, "name": f"🇳🇱 Нидерланды — {city}",
         "ping": 50, "streak": 1, "mbps": 10.0}
    d.update(kw)
    return d


def test_select_best_caps_city_and_size(c):
    pool = [_srv(i, "Амстердам") for i in range(100)]
    pool += [_srv(1000 + i, f"Город{i}") for i in range(40)]
    out = c.select_best(pool, n=50, per_city=8)
    assert len(out) == 50
    # 8 по лимиту + до 2 «доборов», когда других городов не хватает
    assert sum(1 for s in out if "Амстердам" in s["name"]) <= 10
    assert all(s in pool for s in out)
    assert [s["host"] for s in out] == [s["host"] for s in pool if s in out]  # порядок сохранён


def test_select_best_small_pool_untouched(c):
    pool = [_srv(i, "Париж") for i in range(10)]
    assert c.select_best(pool, n=250) == pool


def test_select_best_prefers_ru_visible(c):
    bad = [_srv(i, f"А{i}", ru=False) for i in range(30)]
    good = [_srv(100 + i, f"Б{i}", ru=True) for i in range(30)]
    out = c.select_best(bad + good, n=30, per_city=8)
    assert {s["host"] for s in out} == {s["host"] for s in good}


# ---------------------------------------------------------------- JSON-подписка
def _vless(enc="none"):
    q = f"vless://e82fb509-5254-438d-a724-cbc2c8e79adc@h.example.com:443?security=reality&encryption={enc}&pbk=AAAA&fp=chrome&type=tcp&sni=www.example.com&sid=ab#x"
    return c_parse(q)


def c_parse(link):
    spec = importlib.util.spec_from_file_location(
        "check2", os.path.join(ROOT, "scripts", "check.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m, m.parse_link(link)


def test_json_outbound_skips_mlkem(c):
    m, s = _vless("none")
    assert m.json_outbound(s["out"]) is not None
    m, s = _vless("mlkem768x25519plus.native.0rtt.AAAA")
    assert m.json_outbound(s["out"]) is None


def test_auto_nodes_capped(c):
    m, s = _vless("none")
    group = []
    for i in range(150):
        g = dict(s)
        g.update(name=f"n{i}", ping=10 + i, streak=1, host=f"h{i}")
        group.append(g)
    assert len(m.auto_nodes(group)) <= m.AUTO_MAX


def test_description_fits_happ_limit(c):
    assert len(c.sub_description("14.12.2026 12:00")) <= 30


# ---------------------------------------------------------------- проверка из РФ
class _R:
    def __init__(self, o):
        self.b = json.dumps(o).encode()

    def read(self):
        return self.b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def _api(mode, ids):
    def f(req, timeout=0):
        u = req.full_url
        if u.endswith("/nodes/hosts"):
            return _R({"nodes": {"ru1.node.check-host.net": {"location": ["ru"]},
                                 "ru2.node.check-host.net": {"location": ["ru"]}}})
        if mode["m"] == "429":
            raise urllib.error.HTTPError(u, 429, "Too Many Requests", {}, None)
        if "/check-tcp?" in u:
            q = urllib.parse.parse_qs(urllib.parse.urlparse(u).query)
            rid = f"i{len(ids)}"
            ids[rid] = int(q["host"][0].rsplit(":", 1)[1])
            return _R({"ok": 1, "request_id": rid})
        good = ids[u.rsplit("/", 1)[1]] % 2 == 0
        item = [{"time": .03}] if good else [{"error": "timeout"}]
        return _R({"ru1.node.check-host.net": item, "ru2.node.check-host.net": item})
    return f


def _servers(n, base=3000):
    return [{"host": f"h{i}.ex", "port": base + i, "ping": i} for i in range(n)]


def test_ru_probe_cache_and_throttle(c, monkeypatch):
    mode, ids = {"m": "ok"}, {}
    monkeypatch.setattr(c.urllib.request, "urlopen", _api(mode, ids))
    r1 = c.ru_probe(_servers(10))
    assert (r1["new"], r1["ok"], r1["bad"]) == (10, 5, 5)
    n = len(ids)
    r2 = c.ru_probe(_servers(10), cache=r1["cache"])     # всё из кеша — API не трогаем
    assert r2["new"] == 0 and r2["cached"] == 10 and len(ids) == n
    mode["m"] = "429"                                    # сервис режет
    S = _servers(30, base=5000)
    r3 = c.ru_probe(S, cache=r1["cache"])
    assert r3["new"] == 0 and r3["err"] == "HTTP 429"
    assert all(s.get("ru") is None for s in S)           # fail-open: ничего не удаляем
    assert len(r3["cache"]) == len(r1["cache"])


# ---------------------------------------------------------------- прочее
def test_mask_link_hides_credentials(c):
    out = c.mask_link("vless://secret-uuid@host.example:443?x=1")
    assert "secret-uuid" not in out and "host.example" in out


def test_disable_sources_script(tmp_path):
    src, dis = tmp_path / "sources.txt", tmp_path / "dis.txt"
    src.write_text("# c\nhttps://a.example/x :: Живой\nhttps://b.example/y :: Мёртвый\n", encoding="utf-8")
    dis.write_text("Мёртвый\n", encoding="utf-8")
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "disable_sources.py"),
                    str(src), str(dis)], check=True, capture_output=True)
    live = [l for l in src.read_text(encoding="utf-8").split("\n") if l and not l.startswith("#")]
    assert live == ["https://a.example/x :: Живой"]
    assert "# https://b.example/y :: Мёртвый" in src.read_text(encoding="utf-8")


# ---------------------------------------------------------------- серверы в России
RANGES = [(0x4D580000, 0x4D58FFFF), (0x5FD50000, 0x5FD5FFFF)]   # 77.88.0.0/16, 95.213.0.0/16


def test_is_ru_ip(c):
    assert c.is_ru_ip("77.88.8.8", RANGES) is True
    assert c.is_ru_ip("8.8.8.8", RANGES) is False
    assert c.is_ru_ip("example.com", RANGES) is None      # домен — не IPv4


def test_rescue_limit_and_priority(c):
    pool = [{"host": f"h{i}", "alive": False, "ru_hosted": True, "port_ok": i % 2 == 0}
            for i in range(10)]
    pool += [{"host": "ok", "alive": True, "ru_hosted": True},
             {"host": "foreign", "alive": False}]
    n = c.rescue_ru_hosted(pool, RANGES, limit=4)
    rescued = [s for s in pool if s.get("rescued")]
    assert n == 4 and len(rescued) == 4
    assert all(s["port_ok"] for s in rescued)          # сперва те, у кого порт открыт
    assert not pool[-1].get("rescued") and not pool[-1]["alive"]   # не российский — не трогаем


def test_select_best_ru_quota(c):
    foreign = [_srv(i, f"Ч{i}", ru=True, ping=10, streak=20, mbps=50.0) for i in range(60)]
    ruhost = [_srv(500 + i, f"Р{i}", ru_hosted=True, name=f"🇷🇺 Россия — Р{i}") for i in range(80)]
    out = c.select_best(foreign + ruhost, n=100, per_city=8)
    n_ru = sum(1 for s in out if s.get("ru_hosted"))
    assert len(out) == 100 and n_ru == c.RU_QUOTA


def _node(i, net="tcp", sni="a.com", ru_hosted=False):
    srv = {"host": f"n{i}", "ping": 10 + i, "streak": 1, "mbps": 5.0, "ru_hosted": ru_hosted}
    out = {"streamSettings": {"network": net, "security": "reality",
                              "realitySettings": {"serverName": sni}}}
    return (srv, out)


def test_pick_diverse_limits_one_kind(c):
    nodes = [_node(i, sni="same.com") for i in range(40)] + \
            [_node(100 + i, net="grpc", sni=f"s{i}.com") for i in range(30)]
    out = c.pick_diverse(nodes, total=30, ru_min=0, per_kind=5)
    same = sum(1 for so in out if so[1]["streamSettings"]["realitySettings"]["serverName"] == "same.com")
    assert len(out) == 30 and same <= 5


def test_pick_diverse_keeps_ru_nodes(c):
    nodes = [_node(i) for i in range(50)] + [_node(900 + i, ru_hosted=True) for i in range(30)]
    out = c.pick_diverse(nodes, total=40, ru_min=20, per_kind=5)
    assert sum(1 for so in out if so[0]["ru_hosted"]) == 20 and len(out) == 40


def test_bootstrap_private_moves_snapshot(tmp_path):
    (tmp_path / "sources.txt").write_text(
        "# Список источников\nhttps://a.example/x :: Внешний\n"
        "https://raw.githubusercontent.com/dangerden41k/vpn-checker/data-cache/own_list.txt :: Свой снимок\n",
        encoding="utf-8")
    (tmp_path / "own_list.txt").write_text("vless://x@h:1#a\n", encoding="utf-8")
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "bootstrap_private.py"),
                    str(tmp_path)], check=True, capture_output=True)
    txt = (tmp_path / "sources.txt").read_text(encoding="utf-8")
    assert "file:snapshot.txt :: Свой снимок" in txt and "raw.githubusercontent" not in txt
    assert "https://a.example/x :: Внешний" in txt
    assert (tmp_path / "snapshot.txt").exists() and not (tmp_path / "own_list.txt").exists()


# ---------------------------------------------------------------- сервисы и скорость
def test_svc_check_interprets_statuses(c, monkeypatch):
    answers = {"www.gstatic.com": 204, "api.telegram.org": 302, "api.openai.com": 403}
    monkeypatch.setattr(c, "_https_status", lambda lp, host, path, timeout=5.0: answers[host])
    assert c.svc_check(0) == {"google": True, "tg": True, "ai": False}   # 403 у OpenAI — регион не тот
    monkeypatch.setattr(c, "_https_status", lambda lp, host, path, timeout=5.0: None)
    assert c.svc_check(0) == {"google": None, "tg": None, "ai": None}    # нет ответа — «не знаем»
    answers["api.openai.com"] = 401
    monkeypatch.setattr(c, "_https_status", lambda lp, host, path, timeout=5.0: answers[host])
    assert c.svc_check(0)["ai"] is True


def test_speed_check_falls_back_to_next_source(c, monkeypatch):
    calls = []

    def once(lp, host, path):
        calls.append(host)
        return None if host == c.SPEED_SOURCES[0][0] else 12.3
    monkeypatch.setattr(c, "_speed_once", once)
    assert c.speed_check(0) == 12.3 and calls == [c.SPEED_SOURCES[0][0], c.SPEED_SOURCES[1][0]]


def test_pick_score_rewards_services(c):
    base = {"ping": 100, "streak": 1, "mbps": 10.0}
    full = dict(base, svc={"google": True, "tg": True, "ai": True})
    none = dict(base, svc={"google": False, "tg": False, "ai": False})
    assert c.pick_score(full) > c.pick_score(none) + 20


# ---------------------------------------------------------------- метки источников, агент, защита
def test_source_flags(c):
    assert c.source_flags("Универсалка (zieng2)", "https://raw.githubusercontent.com/zieng2/wl/main/x.txt")[1] is True
    assert c.source_flags("Пиздюк (wl)", "https://h/x")[1] is True
    assert c.source_flags("Mixer", "https://raw.githubusercontent.com/a/b/main/mix.txt")[1] is False
    nm, wl, trial = c.source_flags("Новый [trial]", "https://h/x")
    assert (nm, wl, trial) == ("Новый", False, True)


def test_classify_white_by_source(c):
    srv = {"host": "1.2.3.4", "proto": "vless", "wl_src": True}
    assert c.classify(srv) == "white"
    assert c.classify({"host": "1.2.3.4", "proto": "vless"}) == "black"


def test_near_countries_bonus(c):
    a = {"name": "🇪🇪 Эстония — Таллин", "ping": 100, "streak": 1, "mbps": 10.0}
    b = {"name": "🇺🇸 США — Нью-Йорк", "ping": 100, "streak": 1, "mbps": 10.0}
    assert c.pick_score(a) > c.pick_score(b)


def test_ru_agent_load_apply_rescue(c, tmp_path):
    now = 1_800_000_000
    f = tmp_path / "ru_agent.json"
    f.write_text(json.dumps({"t": now - 3600, "ok": {"a:1": 80}, "bad": ["b:2"]}), encoding="utf-8")
    ag = c.load_ru_agent(str(f), now=now)
    assert ag and ag["ok"] == {"a:1": 80}
    assert c.load_ru_agent(str(f), now=now + 3 * 86400) is None            # устарел
    assert c.load_ru_agent(str(tmp_path / "нет.json")) is None
    S = [{"host": "a", "port": 1, "alive": False}, {"host": "b", "port": 2, "alive": True},
         {"host": "x", "port": 9, "alive": False}]
    assert c.apply_ru_agent(S, ag) == (1, 1)
    assert c.rescue_verified(S) == 1 and S[0]["alive"] and S[0]["ru_verified"]
    assert not S[2]["alive"]                                               # неизвестный — не трогаем
    assert c.pick_score(dict(S[1])) < c.pick_score({"ping": 100, "streak": 1})   # «не работает из РФ» — вниз


def test_rescue_skips_agent_bad(c):
    pool = [{"host": "h", "alive": False, "ru_hosted": True, "port_ok": True, "ru_real": False}]
    assert c.rescue_ru_hosted(pool, RANGES) == 0


def test_agent_targets_prioritize_ru_hosted(c):
    S = [{"host": f"h{i}", "port": 1, "uri": f"vless://u{i}@h{i}:1", "ping": 10, "streak": 5} for i in range(5)]
    S.append({"host": "ru", "port": 1, "uri": "vless://ru@ru:1", "ru_hosted": True})
    S.append({"host": "tr", "port": 1, "uri": "vless://t@tr:1", "trial": True})
    out = c.build_agent_targets(S, limit=3)
    assert out[0] == "vless://ru@ru:1" and len(out) == 3 and not any("tr:1" in u for u in out)
