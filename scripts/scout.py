#!/usr/bin/env python3
"""Разведчик источников: ищет на GitHub публичные списки прокси-ссылок.

Использование:
  scout.py --known sources.txt --pool all_plain.txt --out new.txt
           [--max-new 5] [--max-trials 10] [--days 3]

Что делает: ищет недавно обновлявшиеся репозитории по темам v2ray/vless/xray,
находит в них файлы со списками ссылок, проверяет, что ссылок достаточно и
что в них есть НОВЫЕ серверы (которых нет в нашем пуле), и пишет строки для
sources.txt с меткой [trial]. Пробный источник проверяется и попадает в
отчёт, но в подписки не публикуется: решение «брать» принимает человек
(убрать [trial]). Имена и адреса в лог не печатаются — репозиторий публичный.
Токен берётся из GH_TOKEN (в Actions — secrets.GITHUB_TOKEN).
"""
import argparse
import importlib.util
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

API = "https://api.github.com"
UA = "vpn-scout/1.0"
GOOD_NAME = re.compile(r"(?i)vless|vmess|trojan|sub|all|mix|config|proxy|v2ray|xray|link|server|free")
BAD_NAME = re.compile(r"(?i)readme|license|changelog|\.md$|\.py$|\.js$|\.yml$|\.yaml$|\.png|\.jpg|\.zip|\.gz|package|\.lock")
QUERIES = ["topic:v2ray", "topic:vless", "topic:xray", "vless subscription in:readme,description",
           "free v2ray configs in:readme,description"]


def load_check():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location("check", os.path.join(here, "check.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def http_get(url, token=None, timeout=30, raw=False, max_bytes=3_000_000):
    h = {"User-Agent": UA, "Accept": "application/vnd.github+json" if "api.github" in url else "*/*"}
    if token and "api.github" in url:
        h["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("слишком большой файл")
    return data.decode("utf-8", "replace") if raw else json.loads(data.decode("utf-8", "replace"))


def known_keys(path):
    """Что уже есть в sources.txt (включая закомментированные): owner/repo и url."""
    keys, trials = set(), 0
    with open(path, encoding="utf-8") as f:
        for ln in f:
            body = ln.strip().lstrip("#").strip()
            m = re.match(r"https://raw\.githubusercontent\.com/([^/]+/[^/]+)/", body)
            if m:
                keys.add(m.group(1).lower())
            if ln.strip() and not ln.strip().startswith("#") and "[trial]" in ln:
                trials += 1
    return keys, trials


def pool_keys(check, path):
    out = set()
    try:
        with open(path, encoding="utf-8") as f:
            for ln in f:
                s = check.parse_link(ln.strip()) if "://" in ln else None
                if s:
                    out.add(f"{s['host']}:{s['port']}")
    except OSError:
        pass
    return out


def candidate_files(tree, limit=3):
    files = []
    for t in tree.get("tree", []):
        path = t.get("path", "")
        if t.get("type") != "blob" or path.count("/") > 2 or BAD_NAME.search(path):
            continue
        if " :: " in path or "#" in path or "\n" in path:
            continue            # сломали бы формат строки sources.txt
        size = t.get("size") or 0
        if not (2_000 <= size <= 3_000_000):
            continue
        files.append((0 if GOOD_NAME.search(path) else 1, -size, path))
    files.sort()
    return [p for _, _, p in files[:limit]]


def evaluate(check, raw_text, pool, min_links=25, max_links=6000, min_new=0.30):
    """-> (ссылок, доля новых серверов) или None, если не подходит."""
    lines = check.links_from_body(raw_text)
    if not (min_links <= len(lines) <= max_links):
        return None
    parsed = [check.parse_link(l) for l in lines[:400]]
    parsed = [s for s in parsed if s]
    if len(parsed) < min_links * 0.6:
        return None
    new = sum(1 for s in parsed if f"{s['host']}:{s['port']}" not in pool)
    frac = new / len(parsed)
    return (len(lines), frac) if frac >= min_new else None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--known", required=True)
    ap.add_argument("--pool", default="all_plain.txt")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-new", type=int, default=5)
    ap.add_argument("--max-trials", type=int, default=10)
    ap.add_argument("--days", type=int, default=3)
    ap.add_argument("--max-repos", type=int, default=60)
    a = ap.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    check = load_check()
    known, trials = known_keys(a.known)
    if trials >= a.max_trials:
        print(f"[scout] пробных источников уже {trials} (лимит {a.max_trials}) — новых не ищу")
        open(a.out, "w").close()
        return 0
    pool = pool_keys(check, a.pool)
    since = time.strftime("%Y-%m-%d", time.gmtime(time.time() - a.days * 86400))
    repos, seen = [], set()
    for q in QUERIES:
        url = f"{API}/search/repositories?q={urllib.parse.quote(q + f' pushed:>={since} stars:>=2')}&sort=updated&per_page=30"
        try:
            for r in http_get(url, token).get("items", []):
                fn = r["full_name"].lower()
                if fn not in seen and fn not in known and not r.get("archived") and not r.get("fork"):
                    seen.add(fn)
                    repos.append(r)
        except Exception as e:
            print(f"[scout] поиск не удался: {type(e).__name__}")
        time.sleep(2.5)
    print(f"[scout] найдено новых репозиториев: {len(repos)}, в пуле серверов: {len(pool)}")
    found, checked = [], 0
    for r in repos[:a.max_repos]:
        if len(found) >= min(a.max_new, a.max_trials - trials):
            break
        branch = r.get("default_branch") or "main"
        try:
            tree = http_get(f"{API}/repos/{r['full_name']}/git/trees/{branch}?recursive=1", token)
        except Exception:
            continue
        for path in candidate_files(tree):
            checked += 1
            raw_url = "https://raw.githubusercontent.com/%s/%s/%s" % (
                r["full_name"], branch, urllib.parse.quote(path))
            try:
                res = evaluate(check, http_get(raw_url, raw=True), pool)
            except Exception:
                continue
            if res:
                n, frac = res
                found.append(f"{raw_url} :: Авто {r['full_name']}/{path} [trial]")
                print(f"[scout] кандидат: {n} ссылок, новых {frac:.0%}")
                break          # одного файла на репозиторий хватит
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("\n".join(found) + ("\n" if found else ""))
    print(f"[scout] проверено файлов: {checked}, принято кандидатов: {len(found)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
