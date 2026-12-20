"""Тесты агента проверки из РФ и разведчика источников (без сети)."""
import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture(scope="module")
def ag():
    return _load("ru_agent", "agent/ru_agent.py")


@pytest.fixture(scope="module")
def sc():
    return _load("scout", "scripts/scout.py")


VLESS = "vless://e82fb509-5254-438d-a724-cbc2c8e79adc@{h}:443?security=reality&encryption=none&pbk=AAAA&fp=chrome&type=tcp&sni=www.ozon.ru&sid=ab#x"


def test_xray_asset_by_platform(ag, monkeypatch):
    for system, mach, exp in [("Windows", "AMD64", ("Xray-windows-64.zip", "xray.exe")),
                              ("Linux", "x86_64", ("Xray-linux-64.zip", "xray")),
                              ("Darwin", "arm64", ("Xray-macos-arm64-v8a.zip", "xray"))]:
        monkeypatch.setattr(ag.platform, "system", lambda s=system: s)
        monkeypatch.setattr(ag.platform, "machine", lambda m=mach: m)
        assert ag.xray_asset() == exp
    monkeypatch.setattr(ag.platform, "machine", lambda: "mips")
    with pytest.raises(RuntimeError):
        ag.xray_asset()


def test_run_checks_aggregates_and_dedups(ag, monkeypatch):
    links = [VLESS.format(h=f"h{i}.example.com") for i in range(6)] + [VLESS.format(h="h0.example.com")]
    verdict = {"h0.example.com": ("ok", 80), "h1.example.com": ("bad", None), "h2.example.com": ("skip", None)}
    monkeypatch.setattr(ag, "probe", lambda s, xray, pool, budget=12.0: verdict.get(s["host"], ("bad", None)))
    res = ag.run_checks(links, "xray", workers=2)
    assert res["ok"] == {"h0.example.com:443": 80}
    assert "h1.example.com:443" in res["bad"] and res["skipped"] == 1
    assert len(res["ok"]) + len(res["bad"]) + res["skipped"] == 6      # дубль h0 не посчитан дважды


def test_upload_puts_json_with_sha(ag, monkeypatch):
    calls = []

    def fake_http(url, token=None, data=None, method=None, accept="*/*", timeout=40):
        calls.append((method or "GET", url, data))
        return json.dumps({"sha": "abc123"}).encode()
    monkeypatch.setattr(ag, "http", fake_http)
    ag.upload("tok", {"t": 1, "ok": {"a:1": 5}, "bad": []})
    put = [c for c in calls if c[0] == "PUT"][0]
    body = json.loads(put[2])
    assert body["sha"] == "abc123" and json.loads(__import__("base64").b64decode(body["content"]))["ok"] == {"a:1": 5}


def test_main_refuses_without_ru_connection(ag, monkeypatch):
    monkeypatch.setattr(ag, "my_country", lambda: "NL")
    monkeypatch.setenv("RU_AGENT_TOKEN", "t")
    assert ag.main(["--dry-run"]) == 3          # VPN включён — результат был бы ложным


def test_main_needs_token(ag, monkeypatch, tmp_path):
    monkeypatch.delenv("RU_AGENT_TOKEN", raising=False)
    monkeypatch.setattr(ag, "HERE", str(tmp_path))
    assert ag.main([]) == 2


def test_scout_candidate_files(sc):
    tree = {"tree": [
        {"type": "blob", "path": "README.md", "size": 9000},
        {"type": "blob", "path": "sub/vless_all.txt", "size": 50_000},
        {"type": "blob", "path": "other.txt", "size": 20_000},
        {"type": "blob", "path": "tiny.txt", "size": 100},
        {"type": "blob", "path": "bad :: name.txt", "size": 20_000},
        {"type": "blob", "path": "a/b/c/d.txt", "size": 20_000},
        {"type": "blob", "path": "main.py", "size": 20_000},
    ]}
    got = sc.candidate_files(tree)
    assert got[0] == "sub/vless_all.txt" and "other.txt" in got
    assert not any(x in got for x in ("README.md", "tiny.txt", "main.py", "bad :: name.txt", "a/b/c/d.txt"))


def test_scout_evaluate_novelty(sc):
    check = sc.load_check()
    text = "\n".join(VLESS.format(h=f"n{i}.example.com") for i in range(40))
    pool_all = {f"n{i}.example.com:443" for i in range(40)}
    assert sc.evaluate(check, text, pool=set()) is not None                 # всё новое
    assert sc.evaluate(check, text, pool=pool_all) is None                  # всё уже есть
    assert sc.evaluate(check, "vless://x", pool=set()) is None              # слишком мало


def test_scout_known_keys(sc, tmp_path):
    f = tmp_path / "s.txt"
    f.write_text("https://raw.githubusercontent.com/Own/Repo/main/a.txt :: A\n"
                 "# https://raw.githubusercontent.com/Old/Gone/main/b.txt :: B\n"
                 "https://raw.githubusercontent.com/New/One/main/c.txt :: C [trial]\n", encoding="utf-8")
    keys, trials = sc.known_keys(str(f))
    assert keys == {"own/repo", "old/gone", "new/one"} and trials == 1
