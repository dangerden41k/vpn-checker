#!/usr/bin/env python3
"""Агент проверки из России.

Запускается на ВАШЕМ компьютере в российской сети (без включённого VPN) и
проверяет серверы настоящим туннелем: поднимает xray на каждый сервер и
ходит через него в интернет. Результат (только host:port работает / не
работает) кладёт в приватный репозиторий как ru_agent.json; облачная проверка
подмешивает его в выбор серверов — это единственная честная проверка «из РФ».

  python agent/ru_agent.py            # обычный запуск
  python agent/ru_agent.py --dry-run  # без отправки результата
  python agent/ru_agent.py --limit 20 # проверить только 20 серверов

Токен: переменная RU_AGENT_TOKEN или файл agent/token.txt (fine-grained токен
с правом Contents: Read and write ТОЛЬКО на vpn-checker-private).
Работает на Windows / Linux / macOS, только стандартная библиотека Python.
"""
import argparse
import base64
import concurrent.futures as cf
import io
import json
import os
import platform
import subprocess
import sys
import time
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
import check  # noqa: E402  (общий разбор ссылок и сборка конфигов xray)

XRAY_VERSION = os.environ.get("XRAY_VERSION", "v26.11.9")
PRIVATE_REPO = "dangerden41k/vpn-checker-private"
PUBLIC_LIST = "https://raw.githubusercontent.com/dangerden41k/vpn-checker/main/all_plain.txt"
UA = "vpn-ru-agent/1.0"
LOG = os.path.join(HERE, "agent.log")


def log(msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    print(line, flush=True)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def get_token():
    t = os.environ.get("RU_AGENT_TOKEN", "").strip()
    if not t:
        try:
            with open(os.path.join(HERE, "token.txt"), encoding="utf-8") as f:
                t = f.read().strip()
        except OSError:
            t = ""
    return t


def http(url, token=None, data=None, method=None, accept="*/*", timeout=40):
    h = {"User-Agent": UA, "Accept": accept}
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ---------------------------------------------------------------- xray
def xray_asset():
    sysname = platform.system().lower()
    mach = platform.machine().lower()
    osn = {"windows": "windows", "linux": "linux", "darwin": "macos"}.get(sysname)
    arch = "arm64-v8a" if mach in ("arm64", "aarch64") else ("64" if mach in ("amd64", "x86_64") else None)
    if not osn or not arch:
        raise RuntimeError(f"неподдерживаемая система: {sysname}/{mach}")
    return f"Xray-{osn}-{arch}.zip", ("xray.exe" if osn == "windows" else "xray")


def ensure_xray(bin_dir):
    asset, exe = xray_asset()
    path = os.path.join(bin_dir, exe)
    if os.path.isfile(path):
        return path
    os.makedirs(bin_dir, exist_ok=True)
    url = f"https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/{asset}"
    log(f"скачиваю xray {XRAY_VERSION} ({asset})")
    data = http(url, timeout=180)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        z.extractall(bin_dir)
    if not os.path.isfile(path):
        raise RuntimeError("в архиве нет xray")
    os.chmod(path, 0o755)
    return path


# ---------------------------------------------------------------- где мы
def my_country(timeout=15):
    """Страна, из которой идёт этот компьютер (прямое соединение)."""
    for url, key in (("https://ipwho.is/?fields=country_code,success", "country_code"),
                     ("https://api.country.is/", "country")):
        try:
            d = json.loads(http(url, timeout=timeout).decode("utf-8", "replace"))
            if d.get(key):
                return str(d[key]).upper()
        except Exception:
            continue
    return None


# ---------------------------------------------------------------- цели
def fetch_targets(token):
    """Список ссылок для проверки: из приватного репозитория, иначе публичный."""
    if token:
        try:
            raw = http(f"https://api.github.com/repos/{PRIVATE_REPO}/contents/agent_targets.txt",
                       token=token, accept="application/vnd.github.raw+json")
            lines = [l.strip() for l in raw.decode("utf-8", "replace").split("\n") if "://" in l]
            if lines:
                log(f"цели из приватного репозитория: {len(lines)}")
                return lines
        except Exception as e:
            log(f"приватный список недоступен ({type(e).__name__}) — беру публичный")
    raw = http(PUBLIC_LIST).decode("utf-8", "replace")
    lines = check.links_from_body(raw)
    log(f"цели из публичного списка: {len(lines)}")
    return lines


# ---------------------------------------------------------------- проверка
def probe(srv, xray, pool, budget=12.0):
    """-> ("ok", мс) | ("bad", None) | ("skip", None): skip — xray не запустился."""
    port = pool.acquire()
    if port is None:
        return "skip", None
    proc = cfg = None
    try:
        import tempfile
        cfg_obj = check.build_full_config("xray", srv, port)
        fd, cfg = tempfile.mkstemp(suffix=".json", prefix="ruagent_")
        with os.fdopen(fd, "w") as f:
            json.dump(cfg_obj, f)
        flags = 0x08000000 if os.name == "nt" else 0          # без окна консоли
        proc = subprocess.Popen([xray, "run", "-c", cfg], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, creationflags=flags)
        t0 = time.time()
        ready = False
        while time.time() < t0 + 5.0:
            if proc.poll() is not None:
                return "skip", None
            try:
                import socket
                with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                    ready = True
                    break
            except OSError:
                time.sleep(0.25)
        if not ready:
            return "skip", None
        deadline = time.time() + budget
        dur = check.http_via_socks(port, deadline)
        if dur is None and time.time() < deadline - 3:
            dur = check.http_via_socks(port, deadline)         # одна повторная попытка
        return ("ok", round(dur * 1000)) if dur is not None else ("bad", None)
    except Exception:
        return "skip", None
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if cfg:
            try:
                os.unlink(cfg)
            except OSError:
                pass
        pool.release(port)


def run_checks(links, xray, workers=8, limit=0):
    servers, seen = [], set()
    for ln in links:
        s = check.parse_link(ln)
        if not s or s.get("engine") != "xray":
            continue
        k = f"{s['host']}:{s['port']}"
        if k in seen:
            continue
        seen.add(k)
        servers.append(s)
    if limit:
        servers = servers[:limit]
    log(f"проверяю {len(servers)} серверов, потоков {workers}")
    pool = check.PortPool(21000, workers)
    ok, bad, skipped = {}, [], 0
    with cf.ThreadPoolExecutor(workers) as ex:
        futs = {ex.submit(probe, s, xray, pool): s for s in servers}
        for i, f in enumerate(cf.as_completed(futs), 1):
            s = futs[f]
            k = f"{s['host']}:{s['port']}"
            status, ms = f.result()
            if status == "ok":
                ok[k] = ms
            elif status == "bad":
                bad.append(k)
            else:
                skipped += 1
            if i % 50 == 0:
                log(f"  … {i}/{len(servers)} (работает {len(ok)})")
    return {"t": time.time(), "ok": ok, "bad": bad, "skipped": skipped}


# ---------------------------------------------------------------- отправка
def upload(token, result):
    url = f"https://api.github.com/repos/{PRIVATE_REPO}/contents/ru_agent.json"
    sha = None
    try:
        sha = json.loads(http(url, token=token, accept="application/vnd.github+json")).get("sha")
    except Exception:
        pass
    body = {"message": "agent: " + time.strftime("%Y-%m-%d %H:%M"),
            "content": base64.b64encode(json.dumps(result, ensure_ascii=False).encode()).decode()}
    if sha:
        body["sha"] = sha
    http(url, token=token, data=json.dumps(body).encode(), method="PUT",
         accept="application/vnd.github+json")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="не отправлять результат")
    ap.add_argument("--force", action="store_true", help="не проверять, что мы в России")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--targets", help="файл со ссылками вместо скачивания")
    a = ap.parse_args(argv)
    token = get_token()
    if not token and not a.dry_run:
        log("нет токена (RU_AGENT_TOKEN или agent/token.txt) — результат отправить не смогу")
        return 2
    if not a.force:
        cc = my_country()
        if cc != "RU":
            log(f"страна подключения: {cc or 'не определена'}, а нужна RU — похоже, включён VPN "
                "или нет сети. Отключите VPN (Happ) и запустите снова (или --force).")
            return 3
    xray = ensure_xray(os.path.join(HERE, "bin"))
    if a.targets:
        with open(a.targets, encoding="utf-8") as f:
            links = [l.strip() for l in f if "://" in l]
    else:
        links = fetch_targets(token)
    res = run_checks(links, xray, a.workers, a.limit)
    log(f"итог: работает {len(res['ok'])}, не работает {len(res['bad'])}, пропущено {res['skipped']}")
    if not res["ok"] and not res["bad"]:
        log("результатов нет — ничего не отправляю")
        return 4
    if a.dry_run:
        log("--dry-run: результат не отправлен")
        return 0
    upload(token, res)
    log("результат отправлен в приватный репозиторий")
    return 0


if __name__ == "__main__":
    sys.exit(main())
