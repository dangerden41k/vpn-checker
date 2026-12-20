#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VPN Checker (DangerVPN) — проверялка серверов из публичных подписок.

Как работает:
 1. Скачивает источники из sources.txt (обычный текст или base64).
 2. Парсит ссылки: vless, vmess, trojan, ss, ssr, hysteria2, tuic, anytls, socks/http.
 3. Дедуплицирует (одинаковый сервер в разных списках остаётся один раз).
 4. Этап 1 — TCP-проверка host:port (быстро отсекает мёртвые).
 5. Этап 2 (--deep) — реальный тест: поднимает Xray-core или sing-box с
    тестируемым сервером и качает через него тестовую страницу.
 6. Классифицирует серверы на две категории:
      «Белый» — сервер прячется за доменом/CDN (Cloudflare и т.п.) и/или
      использует нестандартный UDP-протокол (hysteria2/tuic) — теоретически
      способен работать в режиме «белых списков» (когда обычный интернет
      заблокирован, а разрешены только отдельные адреса);
      «ЧС» (чёрный список) — обычные TCP-серверы на «серых» IP без домена:
      работают, когда интернет не заблокирован (обычные Wi-Fi/LTE).
 7. Определяет страну и город каждого живого сервера через ipwho.is (API
    сервиса ipwhois.io, без ключа, с кешем на 14 дней в ip_cache.json).
 8. Пишет подписки с простыми именами «🇬🇧 Британия — Лондон» (флаг +
    страна — город; протокол, бренд и счёт не пишем — клиент показывает
    протокол сам). Основные подписки — JSON-массивы конфигов Xray:
    sub (всё вместе), white (только «Белый»), black (только «ЧС»).
    Первым элементом каждой — «⚡ Авто-выбор»: один конфиг со всеми
    серверами этой подписки и живым балансировщиком (самый быстрый из
    доступных), за ним — по конфигу на каждый сервер. Те же серверы
    списком ссылок — *_plain.txt и *_base64.txt (там «⚡ Авто-выбор» —
    сервер с лучшим пингом прогона, перед ним инфо-строки: время
    обновления по МСК и расшифровка значка ✨ = YouTube без рекламы).
    Отдельно авто-выбор одним конфигом: sub_auto, white_auto, black_auto.
    В конце обновляется блок статистики в README.md.

Зависимости: только стандартная библиотека Python 3.8+.
"""

import argparse
import base64
import gzip
import json
import ipaddress
import bisect
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 vpn-checker/1.0"

# голый IPv4 / IPv6-адрес?
HOST_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$")

LINK_RE = re.compile(
    r"^(vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|anytls|"
    r"socks5?|https?|wireguard|naive|snell|mieru)://", re.I)

# Тестовые цели (HTTP, чтобы не зависеть от TLS): (host, port, path)
TEST_URLS = [
    ("connectivitycheck.gstatic.com", 80, "/generate_204"),
    ("cp.cloudflare.com", 80, "/generate_204"),
    ("www.gstatic.com", 80, "/generate_204"),
]

# --- проверка YouTube через туннель (значок ✨) ---
YT_HOST = "www.youtube.com"
YT_VIDEO = "9bZkp7q19f0"  # монетизированный ролик: «грязным» IP показывается реклама
WEB_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

# --- подписки в формате JSON (конфиги Xray) ---
#
# Каждая подписка (sub / white / black) — JSON-массив конфигов Xray. Первым
# элементом идёт «⚡ Авто-выбор»: ОДИН конфиг со ВСЕМИ серверами этой
# подписки внутри и балансировщиком, за ним — по конфигу на каждый сервер
# (ручной выбор страны, как раньше в списке ссылок). Клиент запускает такой
# конфиг «как есть», поэтому авто-выбор в нём — живой балансировщик; в
# списке ссылок живой балансировщик невозможен.
#
# Набор полей и протоколов повторяет рабочий конфиг авто-выбора из экспорта
# Happ и не добавляет ничего сверх него: с лишними протоколами клиент
# профиль отклонял — подключение висело, пинг показывался, трафик стоял на
# нуле. В JSON попадают только vless (tcp+reality, tcp+tls, ws+tls, grpc,
# xhttp) и trojan+tls. Shadowsocks и vmess остаются в текстовых списках
# (*_plain.txt).

# Локальные входы — как в рабочем образце: socks 127.0.0.1:10808 с
# логином/паролем happ/happ и http 127.0.0.1:10809 (порты клиента Happ).
JSON_INBOUNDS = [
    {"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
     "settings": {"accounts": [{"user": "happ", "pass": "happ"}],
                  "auth": "password", "udp": True},
     "sniffing": {"destOverride": ["http", "tls", "quic"], "enabled": True,
                  "routeOnly": False},
     "tag": "socks-in"},
    {"listen": "127.0.0.1", "port": 10809, "protocol": "http",
     "settings": {}, "tag": "http-in"},
]

# Российские сайты (.ru, .su, .рф и зарубежные домены российских сервисов),
# торренты и локальная сеть идут напрямую, мимо VPN
DIRECT_RULES = [
    {"type": "field", "outboundTag": "direct", "domain": [
        "domain:ru", "domain:su", "domain:xn--p1ai",
        "domain:yandex.com", "domain:yandex.net", "domain:yastatic.net",
        "domain:sberbank.com", "domain:sber.com", "domain:vk.com"]},
    {"type": "field", "outboundTag": "direct", "protocol": ["bittorrent"]},
    {"type": "field", "outboundTag": "direct",
     "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7",
            "fe80::/10"]},
]

# Счётчики трафика профиля: стандартный набор Xray — сборщик stats + gRPC-API
# на локальном входе с тегом «api». Клиент читает счётчики («Пропускная
# способность прокси», B/s) именно через этот вход; без него JSON-профили
# всегда показывают 0.0 B/s, даже когда страницы грузятся.
JSON_API_INBOUND = {"listen": "127.0.0.1", "port": 15490,
                    "protocol": "dokodemo-door",
                    "settings": {"address": "127.0.0.1"}, "tag": "api"}
API_RULE = {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
# без этих флагов ядро вообще не считает байты по входам/выходам — и
# счётчики остаются на нуле, хотя трафик ходит
JSON_POLICY = {"levels": {"0": {"statsUserUplink": True,
                                "statsUserDownlink": True}},
               "system": {"statsInboundUplink": True,
                          "statsInboundDownlink": True,
                          "statsOutboundUplink": True,
                          "statsOutboundDownlink": True}}

# AsIs: при выборе маршрута ядро не обращается к DNS (на телефоне у ядра
# своего резолвера нет): домены матчатся по имени, подсети — только для
# соединений по буквальному IP. Правило api — первым: запросы счётчиков
# не должны уходить в балансировщик.
ONE_ROUTING = {"domainStrategy": "AsIs", "rules": [API_RULE] + DIRECT_RULES}
AUTO_ROUTING = {
    "domainStrategy": "AsIs",
    # балансировщик leastLoad: из живых нод держит самую быструю.
    # maxRTT — потолок, выше которого нода считается негодной. Замер идёт
    # с самого устройства и включает установку соединения (TCP + REALITY/TLS
    # + запрос), поэтому с телефона в мобильной сети он легко превышает
    # 1200 мс даже у рабочих серверов. Когда негодными оказываются ВСЕ,
    # балансировщик уходит в fallbackTag — один-единственный сервер: именно
    # так «авто-выбор» превращался в «один сервер». Потолок равен таймауту
    # пробы (4 с): годной считается любая нода, которая вообще ответила.
    "balancers": [{
        "fallbackTag": "auto-node-1",
        "selector": ["auto-node-"],
        "strategy": {"type": "leastLoad",
                     "settings": {"baselines": ["150ms", "300ms", "500ms",
                                                "800ms", "1200ms", "2000ms",
                                                "3000ms"],
                                  "expected": 1, "maxRTT": "4000ms",
                                  "tolerance": 0.02}},
        "tag": "balancer-auto-all"}],
    "rules": [API_RULE] + DIRECT_RULES + [
        {"type": "field", "balancerTag": "balancer-auto-all",
         "network": "tcp,udp"}],
}

# наблюдатель: каждые 30 с проверяет все ноды авто-выбора через туннель
BURST_OBSERVATORY = {
    "pingConfig": {"destination": "http://cp.cloudflare.com/generate_204",
                   "interval": "30s", "sampling": 1, "timeout": "4s"},
    "subjectSelector": ["auto-node-"],
}

# отпечатки uTLS из рабочего образца; прочие заменяем на chrome
SAFE_FINGERPRINTS = ("chrome", "edge", "firefox", "ios", "random", "safari")


def safe_fingerprint(fp):
    fp = (fp or "chrome").lower()
    return fp if fp in SAFE_FINGERPRINTS else "chrome"


def json_outbound(o):
    """Outbound проверки в виде, который клиент заведомо загружает.

    Возвращает None, если сервер в этот набор не входит (shadowsocks, vmess,
    транспорт без TLS и т. п., а также серверы без outbound вообще —
    пережившие только по открытому порту, и vless с шифрованием
    mlkem768x25519plus: клиент Happ такой encryption может не знать и
    отвергнуть профиль целиком, а подставить вместо него "none" нельзя —
    сервер его не примет). Такие серверы остаются в текстовых списках.
    Значения — из outbound'а, которым сервер прошёл проверку; меняется
    только оформление.
    """
    if not o or o.get("protocol") not in ("vless", "trojan"):
        return None
    st = o.get("streamSettings") or {}
    net = st.get("network") or "tcp"
    sec = st.get("security") or ""
    if o["protocol"] == "vless":
        if (net, sec) not in (("tcp", "reality"), ("tcp", "tls"), ("ws", "tls"),
                              ("grpc", "tls"), ("grpc", "reality"),
                              ("xhttp", "tls"), ("xhttp", "reality")):
            return None
        v = o["settings"]["vnext"][0]
        user = v["users"][0]
        if (user.get("encryption") or "none").lower() != "none":
            return None  # vless encryption (mlkem…): в JSON не публикуем
        addr = v["address"]
        settings = {"vnext": [{"address": addr, "port": v["port"],
                               "users": [{"id": user["id"],
                                          "encryption": "none",
                                          "flow": user.get("flow") or None}]}]}
    else:
        if (net, sec) != ("tcp", "tls"):
            return None
        s = o["settings"]["servers"][0]
        addr = s["address"]
        settings = {"servers": [{"address": addr, "port": s["port"],
                                 "password": s["password"]}]}
    stream = {"network": net, "security": sec}
    if sec == "reality":
        r = st["realitySettings"]
        stream["realitySettings"] = {
            "serverName": r.get("serverName") or addr,
            "fingerprint": safe_fingerprint(r.get("fingerprint")),
            "publicKey": r["publicKey"],
            "shortId": r.get("shortId") or "",
            "show": False,
            "spiderX": r.get("spiderX") or "/"}
    else:
        t = st.get("tlsSettings") or {}
        ts = {"serverName": t.get("serverName") or addr,
              "fingerprint": safe_fingerprint(t.get("fingerprint")),
              # сертификат не проверяем — так же сервер проверялся при тесте
              "allowInsecure": True}
        if t.get("alpn"):
            ts["alpn"] = t["alpn"]
        stream["tlsSettings"] = ts
    if net == "ws":
        w = st["wsSettings"]
        stream["wsSettings"] = {
            "path": w.get("path") or "/",
            "headers": {"Host": (w.get("headers") or {}).get("Host") or addr}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": st["grpcSettings"]["serviceName"]}
    elif net == "xhttp":
        x = st["xhttpSettings"]
        stream["xhttpSettings"] = {"path": x.get("path") or "/",
                                   "host": x.get("host") or addr,
                                   "mode": x.get("mode") or "auto"}
    return {"protocol": o["protocol"], "settings": settings,
            "streamSettings": stream}


def json_config(outs, remarks, routing, description=None, observatory=False):
    """Полный конфиг Xray для JSON-подписки.

    description — строка под именем сервера (meta.serverDescription):
    там живёт время обновления, чтобы не засорять имя; observatory —
    наблюдатель пинга для балансера.
    """
    cfg = {"api": {"services": ["StatsService"], "tag": "api"}}
    if observatory:
        cfg["burstObservatory"] = BURST_OBSERVATORY
    cfg["inbounds"] = JSON_INBOUNDS + [JSON_API_INBOUND]
    cfg["log"] = {"loglevel": "warning"}
    cfg["meta"] = {"serverDescription": description} if description else None
    cfg["outbounds"] = outs + [{"protocol": "freedom", "tag": "direct"},
                               {"protocol": "blackhole", "tag": "block"}]
    cfg["policy"] = JSON_POLICY
    cfg["remarks"] = remarks
    cfg["routing"] = routing
    cfg["stats"] = {}
    return cfg


def load_ru_ranges(timeout=30):
    """Диапазоны IPv4-адресов России: [(начало, конец), ...] или None."""
    try:
        req = urllib.request.Request(RU_NETS_URL, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
        out = []
        for ln in text.split("\n"):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "/" in ln:
                net = ipaddress.ip_network(ln, strict=False)
                out.append((int(net.network_address), int(net.broadcast_address)))
        out.sort()
        return out or None
    except Exception as e:
        log(f"[i] список российских подсетей недоступен ({type(e).__name__}) — "
            "спасение российских серверов пропущено")
        return None


def is_ru_ip(ip, ranges):
    """True, если IPv4-адрес из российских диапазонов; None — не IPv4."""
    try:
        v = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return None
    i = bisect.bisect_right(ranges, (v, 1 << 40)) - 1
    return i >= 0 and ranges[i][0] <= v <= ranges[i][1]


def mark_ru_hosted(servers, ranges, resolve_budget=60.0):
    """s["ru_hosted"] = True для серверов, чей адрес (в том числе домен после
    разрешения) лежит в России. Домены разрешаются параллельно, не дольше
    resolve_budget секунд; не разрешился — просто не отмечаем."""
    hosts = sorted({s["host"] for s in servers})
    ips = {}

    def resolve(h):
        if is_ru_ip(h, ranges) is not None:
            return h, h
        try:
            return h, socket.getaddrinfo(h, None, socket.AF_INET)[0][4][0]
        except Exception:
            return h, None

    ex = ThreadPoolExecutor(32)
    try:
        futs = [ex.submit(resolve, h) for h in hosts]
        t0 = time.time()
        for f in futs:
            left = max(resolve_budget - (time.time() - t0), 0.1)
            try:
                h, ip = f.result(timeout=left)
                ips[h] = ip
            except Exception:
                pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    n = 0
    for s in servers:
        ip = ips.get(s["host"])
        if ip and is_ru_ip(ip, ranges):
            s["ru_hosted"] = True
            n += 1
    return n


def rescue_ru_hosted(servers, ranges, limit=None):
    """Спасти от отбраковки серверы в России.

    Проверка идёт с машины GitHub за рубежом, а серверы в РФ часто не пускают
    зарубежные адреса — и «не проходят» проверку, хотя из России работают.
    Такие серверы (адрес в российских подсетях, формат разобран, из-за
    рубежа не подтвердились) остаются в подписке как «не проверены»:
    альтернативу, увы, не проверить; реально их проверит балансировщик
    авто-выбора на самом устройстве. Сперва берём тех, у кого порт открыт
    (сервер жив, не прошёл только туннель), затем остальных; всего не более
    limit. Возвращает число спасённых.
    """
    limit = RESCUE_MAX if limit is None else limit
    cand = [s for s in servers if not s["alive"] and s.get("ru_hosted")
            and not s.get("trial") and s.get("ru_real") is not False]
    cand.sort(key=lambda s: (not s.get("port_ok"), s["host"]))
    for s in cand[:limit]:
        s["alive"], s["rescued"] = True, True
    return min(len(cand), limit)


# Эвристика: из России ближние страны обычно дают меньше задержки и реже
# режутся. Не истина, а поправка к оценке; правится здесь.
NEAR_BONUS = {"Эстония": 12, "Финляндия": 12, "Латвия": 10, "Литва": 8,
              "Польша": 6, "Германия": 5, "Нидерланды": 4, "Швеция": 4,
              "Казахстан": 6, "Армения": 4, "Грузия": 4, "Турция": 3}
RU_AGENT_MAX_AGE = 48 * 3600   # результат агента с ПК старше двух суток не берём


def country_of(s):
    ex = s.get("exit") or {}
    if ex.get("c"):
        return ex["c"]
    m = re.match(r"^\S+\s+(.+?)\s+—", s.get("name") or "")
    return m.group(1) if m else ""


def load_ru_agent(path, now=None):
    """Результат агента, который гоняет туннель-тест из российской сети.

    Файл ru_agent.json: {"t": время, "ok": {"host:port": мс}, "bad": [...]}.
    Устаревший (>48 ч) или битый файл игнорируется — вернём None.
    """
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        now = time.time() if now is None else now
        if now - float(d.get("t", 0)) > RU_AGENT_MAX_AGE:
            return None
        return {"ok": dict(d.get("ok") or {}), "bad": set(d.get("bad") or []),
                "t": float(d["t"])}
    except Exception:
        return None


def apply_ru_agent(servers, ag):
    """s["ru_real"] = True/False по результату агента. Возвращает (ok, bad)."""
    n_ok = n_bad = 0
    for s in servers:
        k = f"{s['host']}:{s['port']}"
        if k in ag["ok"]:
            s["ru_real"], s["ru_ms"] = True, ag["ok"][k]
            n_ok += 1
        elif k in ag["bad"]:
            s["ru_real"] = False
            n_bad += 1
    return n_ok, n_bad


def rescue_verified(servers, limit=150):
    """Серверы, не прошедшие проверку из-за рубежа, но прошедшие из России
    (агент): они ровно то, что нужно. Возвращаем в подписку, как проверенные."""
    cand = [s for s in servers if not s["alive"] and s.get("ru_real") is True
            and not s.get("trial")]
    cand.sort(key=lambda s: s.get("ru_ms") or 10 ** 9)
    for s in cand[:limit]:
        s["alive"], s["rescued"], s["ru_verified"] = True, True, True
    return min(len(cand), limit)


def build_agent_targets(servers, limit=400):
    """Ссылки для агента (проверка из РФ): сперва серверы на российских
    адресах, затем лучшие по оценке; дубли по host:port убраны."""
    pool = [s for s in servers if not s.get("trial") and s.get("uri")]
    pool.sort(key=lambda s: (not s.get("ru_hosted"), -pick_score(s)))
    out, seen = [], set()
    for s in pool:
        k = (s["host"], s["port"])
        if k in seen:
            continue
        seen.add(k)
        out.append(s["uri"])
        if len(out) >= limit:
            break
    return out


def pick_score(s):
    """Оценка сервера для «⚡ Авто-Выбор» (больше — лучше).

    Пинг мерит машина GitHub за рубежом, поэтому он весит мало. Главное:
    виден ли сервер с российских узлов (+40 / −150: «не виден» всегда
    хуже «неизвестно»), сколько прогонов подряд
    он жив (до +40) и какую скорость показал туннель (до +50).
    """
    sc = 0.0
    ru = s.get("ru")
    sc += 40 if ru is True else (-150 if ru is False else 0)
    # настоящая проверка туннеля из российской сети (агент) весит больше всего
    rr = s.get("ru_real")
    sc += 80 if rr is True else (-200 if rr is False else 0)
    sc += NEAR_BONUS.get(country_of(s), 0)
    sc += min(s.get("streak") or 0, 20) * 2
    sc += min(s.get("mbps") or 0, 50)
    svc = s.get("svc") or {}
    sc += 8 * (svc.get("google") is True) + 8 * (svc.get("tg") is True)         + 6 * (svc.get("ai") is True)
    sc -= (s.get("ping") or 500) / 20.0
    return sc


TRIAL_MAX_LINKS = 300   # сколько ссылок берём у пробного источника
RU_NETS_URL = ("https://raw.githubusercontent.com/ipverse/rir-ip/master/"
               "country/ru/ipv4-aggregated.txt")
RESCUE_MAX = 60       # сколько «российских» серверов спасаем от отбраковки
BEST_N = 250          # сколько лучших серверов идёт в основные подписки
BEST_PER_CITY = 8     # не больше стольких с одного города (не 82 Амстердама)
RU_QUOTA = 50         # серверов в России в основной подписке — вне очереди
AUTO_RU = 20          # и столько же минимум в авто-выборе (проверит клиент)
AUTO_DIV = 5          # не больше стольких нод одного «вида» (транспорт+SNI)
AUTO_MAX = 60         # в балансировщик авто-выбора — только лучшие


def select_best(servers, n=BEST_N, per_city=BEST_PER_CITY):
    """Лучшие n серверов для основной подписки.

    Оценка — pick_score (виден из РФ, давно живёт, быстрый) плюс бонус за ✨
    и за серверы в России (для белых списков). Не больше per_city с одного
    города, чтобы список не состоял из одного Амстердама; если из-за этого
    не набирается n — добираем лучшими из оставшихся. Порядок исходного
    списка сохраняется.
    """
    if len(servers) <= n:
        return list(servers)

    def score(s):
        sc = pick_score(s)
        if s.get("yt") == "clean":
            sc += 10
        if "Россия" in (s.get("name") or ""):
            sc += 12
        return sc

    def city(s):
        return re.sub(r"\s*✨\s*$", "", s.get("name") or "")

    ranked = sorted(servers, key=lambda x: -score(x))
    # серверы в России (в том числе не проверенные из-за рубежа) — вперёд:
    # из РФ именно они чаще всего и работают; не больше RU_QUOTA
    chosen = [s for s in ranked if s.get("ru_hosted")][:RU_QUOTA]
    per = Counter(city(s) for s in chosen)
    for s in ranked:
        if len(chosen) >= n:
            break
        if s in chosen:
            continue
        if per[city(s)] < per_city:
            per[city(s)] += 1
            chosen.append(s)
    if len(chosen) < n:
        ids = {id(x) for x in chosen}
        chosen += [s for s in ranked if id(s) not in ids][: n - len(chosen)]
    keep = {id(x) for x in chosen}
    return [s for s in servers if id(s) in keep]


def auto_nodes(group):
    """Серверы группы, годные для JSON, — от лучшего пинга к худшему."""
    nodes = [(s, json_outbound(s.get("out"))) for s in group]
    nodes = [(s, o) for s, o in nodes if o]
    nodes.sort(key=lambda so: -pick_score(so[0]))
    # «не виден из РФ» в авто-выбор не берём, пока годных хватает
    seen_ru = [so for so in nodes if so[0].get("ru") is not False]
    if len(seen_ru) >= AUTO_MIN_RU_OK:
        nodes = seen_ru
    return pick_diverse(nodes)


def _div_key(o):
    """«Вид» ноды: транспорт + защита + SNI. Одинаковые по виду режутся вместе."""
    st = (o or {}).get("streamSettings") or {}
    sec = st.get("security") or ""
    sni = ((st.get("realitySettings") or {}).get("serverName")
           or (st.get("tlsSettings") or {}).get("serverName") or "")
    return (st.get("network") or "", sec, sni)


def pick_diverse(nodes, total=AUTO_MAX, ru_min=AUTO_RU, per_kind=AUTO_DIV):
    """Нод в авто-выбор — не более total.

    Проверяет их сам клиент, с российской сети (это единственная честная
    проверка «из России»), поэтому важно разнообразие: если все ноды одного
    вида (один SNI и транспорт), блокировка по этому признаку убьёт весь
    набор. Берём: до ru_min российских серверов, затем лучших по оценке, но
    не больше per_kind нод одного вида; нехватку добираем лучшими из
    оставшихся. Порядок — по оценке (первая нода идёт в fallbackTag).
    """
    ru = [so for so in nodes if so[0].get("ru_hosted")][:ru_min]
    chosen = list(ru)
    kinds = Counter(_div_key(so[1]) for so in chosen)
    for so in nodes:
        if len(chosen) >= total:
            break
        if any(so is c for c in chosen):
            continue
        k = _div_key(so[1])
        if kinds[k] < per_kind:
            kinds[k] += 1
            chosen.append(so)
    if len(chosen) < total:
        for so in nodes:
            if len(chosen) >= total:
                break
            if not any(so is c for c in chosen):
                chosen.append(so)
    chosen.sort(key=lambda so: -pick_score(so[0]))
    return chosen


def auto_config(nodes, remarks, description=None):
    """Конфиг авто-выбора: все ноды группы + балансировщик.

    Первая нода — сервер с лучшим проверенным пингом: она же запасной выход
    балансировщика (fallbackTag) и адрес, который клиент пингует у профиля.
    """
    outs = [dict(o, tag=f"auto-node-{i}") for i, (_, o) in enumerate(nodes, 1)]
    return json_config(outs, remarks, AUTO_ROUTING, description=description,
                       observatory=True)


AUTO_NAME = "Авто-Выбор"


def sub_description(msk):
    """Строка под именем сервера в JSON-подписке (meta.serverDescription).

    Happ показывает под именем сервера не больше 30 символов (остальное
    обрезается многоточием), поэтому здесь только время обновления:
    «♻️ Обновлено 14.12 12:00 МСК». Полное описание из трёх строк
    (announce_text) бывает только в текстовых подписках: там оно идёт
    в #announce, а JSON-подписке заголовки для профиля взять негде."""
    short = msk[:5] + msk[10:] if len(msk) >= 16 else msk  # без года
    return f"♻️ Обновлено {short} МСК"


def announce_text(msk, kind="sub"):
    """Описание подписки (#announce и meta.serverDescription) — три строки,
    одинаковые во всех подписках (kind оставлен для совместимости вызовов)."""
    return "\n".join([f"♻️ Обновлено {msk} МСК",
                      "🔄 Проверка серверов каждые 3 часа",
                      "✨ — YouTube без рекламы"])


def numbered_names(group):
    """Имена серверов группы; одинаковые различаем номером («… 2», «… 3»)."""
    seen, names = {}, []
    for s in group:
        n = seen.get(s["name"], 0) + 1
        seen[s["name"]] = n
        names.append(s["name"] + f" {n}" if n > 1 else s["name"])
    return names


def json_subscription(group, name, msk):
    """JSON-массив подписки: [профиль подписки, сервер, сервер, ...].

    Первый элемент — авто-выбор («Авто-Выбор»): внутри все серверы группы
    и живой балансировщик. Имя — remarks, строка под именем —
    meta.serverDescription (sub_description). Название самой подписки
    в Happ для JSON задаётся ссылкой (#DangerVPN после адреса) или
    переименованием в приложении: из файла его не передать.
    Дальше — те же серверы по одному.
    """
    nodes = auto_nodes(group)
    entries = []
    if nodes:
        entries.append(auto_config(nodes, AUTO_NAME,
                                   description=sub_description(msk)))
    for s, srv_name in zip(group, numbered_names(group)):
        o = json_outbound(s.get("out"))
        if o:
            # ✨-серверам — расшифровка значка в описании под именем
            desc = ("✨ = YouTube без рекламы" if "✨" in srv_name else None)
            entries.append(json_config([dict(o, tag="proxy")], srv_name,
                                       ONE_ROUTING, description=desc))
    return entries



# ---------------------------------------------------------------------------
# Имя подписки и категории.
#
# «Белый» (работает, когда интернет заблокирован / режим белых списков):
#   - адрес сервера — домен, а не голый IP: в периметре ТСПУ/DPI выживает
#     только трафик к «разрешённым» адресам, и единственный реальный шанс —
#     когда VPN спрятан за доменом из CDN (Cloudflare и т.п.) или за доменом
#     крупного сервиса, который не могут вырезать из белого списка целиком;
#   - и/или протокол на UDP с нестандартным поведением (hysteria2/tuic):
#     их сигнатуры DPI пока распознаёт хуже классического TLS-over-TCP.
#   Гарантии нет — белые списки у каждого оператора свои, это лишь
#   «претенденты»: нужно пробовать на месте.
# «ЧС» (чёрный список; работает при обычном Wi-Fi/LTE, когда интернет НЕ
#   заблокирован): обычные TCP-серверы на голых IP — при включении белых
#   списков такой трафик до сервера просто не дойдёт.
# ---------------------------------------------------------------------------

BRAND = "DangerVPN"

# домены, под которыми чаще всего прячут CDN-fronted серверы
CDN_DOMAIN_RE = re.compile(
    r"\.(cloudflare|cdnflare|cf\.\w+|trycloudflare|jsdelivr|fastly|"
    r"cloudfront|azureedge|akamai|gc\.googleusercontent|workers\.dev|"
    r"pages\.dev|vercel\.app|netlify\.app|herokuapp\.com|"
    r"ddns\.net|duckdns\.org|no-ip\.org|hopto\.org|zapto\.org|"
    r"serveminecraft\.biz|sytes\.net|myftp\.org|myftp\.biz|"
    r"dynu\.com|dynu\.net|freedns\.afraid\.org"
    r")($|\.)", re.I)

# протоколы поверх UDP — DPI в режиме белых списков их пока вырезает хуже
UDP_PROTOS = {"hysteria2", "tuic"}


def domain_root(host):
    """'a.b.example.com' -> 'example.com' (грубая эвристика для 2-3 уровней)."""
    if not host or HOST_IP_RE.match(host):
        return None
    # вырезаем порт, если вдруг прилетел
    host = host.split(":")[0].strip("[]")
    parts = host.strip(".").split(".")
    if len(parts) >= 3 and len(parts[-2]) <= 3:  # co.uk, com.ru и т.п.
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def source_flags(name, url):
    """Метки источника -> (имя без меток, белый?, пробный?).

    «Белый» (wl) — источник собирает серверы под режим белых списков: по
    метке wl в имени или по пути /wl в адресе. «[trial]» — пробный источник:
    его серверы проверяются и попадают в отчёт, но в подписки не
    публикуются, пока человек не снимет метку.
    """
    nm = name or ""
    trial = "[trial]" in nm
    clean = nm.replace("[trial]", "").strip() or None
    white = bool(re.search(r"(?i)\bwl\b|белы|white", clean or "")) or \
        bool(re.search(r"/wl(?:[/.\-_]|$)", url or ""))
    return clean, white, trial


def classify(srv):
    """'white' | 'black' — категория сервера (см. комментарий выше)."""
    if srv.get("wl_src"):
        return "white"          # источник сам собирает серверы под белые списки
    host = srv["host"]
    if host and not HOST_IP_RE.match(host):
        root = domain_root(host) or ""
        # домен за CDN / динамическим DNS — главный кандидат в «Белый»
        if CDN_DOMAIN_RE.search(root) or CDN_DOMAIN_RE.search(host):
            return "white"
        # любой другой домен: DNS-имя может указывать в CDN или на
        # «неудобный для блокировки» адрес — оставляем в «Белом»
        return "white"
    # hysteria2/tuic на голом IP всё равно заносим в «Белый»: UDP+обфускация
    if srv["proto"].lower() in UDP_PROTOS:
        return "white"
    return "black"


# ---------------------------------------------------------------------------
# Геолокация IP (ipwho.is — открытый API сервиса ipwhois.io, без ключа).
# Результаты кешируются в ip_cache.json: у API лимит ~10k запросов/мес,
# а проверка ходит каждые 3 часа. Свежими считаем записи младше 14 дней.
# ---------------------------------------------------------------------------

GEO_API = "https://ipwho.is/{ip}?lang=ru"   # lang=ru: город сразу по-русски
GEO_CACHE = "ip_cache.json"
GEO_MAX_AGE_DAYS = 14

# Русские названия стран по ISO-коду (что не найдём — оставим английское из API)
COUNTRY_RU = {
    "Taiwan": "Тайвань",
    "AU": "Австралия", "AT": "Австрия", "AZ": "Азербайджан", "AL": "Албания",
    "DZ": "Алжир", "AR": "Аргентина", "AM": "Армения", "BS": "Багамы",
    "BD": "Бангладеш", "BY": "Беларусь", "BE": "Бельгия", "BG": "Болгария",
    "BA": "Босния и Герцеговина", "BR": "Бразилия", "GB": "Британия",
    "HU": "Венгрия", "VE": "Венесуэла", "VN": "Вьетнам", "GA": "Габон",
    "GE": "Грузия", "DE": "Германия", "HK": "Гонконг", "GR": "Греция",
    "DK": "Дания", "DO": "Доминикана", "EG": "Египет", "IL": "Израиль",
    "IN": "Индия", "ID": "Индонезия", "JO": "Иордания", "IQ": "Ирак",
    "IR": "Иран", "IE": "Ирландия", "IS": "Исландия", "ES": "Испания",
    "IT": "Италия", "KZ": "Казахстан", "KH": "Камбоджа", "CA": "Канада",
    "QA": "Катар", "CY": "Кипр", "KG": "Кыргызстан", "CN": "Китай",
    "CO": "Колумбия", "CR": "Коста-Рика", "XK": "Косово", "KW": "Кувейт",
    "LV": "Латвия", "LT": "Литва", "LI": "Лихтенштейн", "LU": "Люксембург",
    "MY": "Малайзия", "MT": "Мальта", "MA": "Марокко", "MX": "Мексика",
    "MD": "Молдова", "MN": "Монголия", "AE": "ОАЭ", "NZ": "Новая Зеландия",
    "NO": "Норвегия", "PA": "Панама", "PY": "Парагвай", "NL": "Нидерланды",
    "NP": "Непал", "NG": "Нигерия", "PK": "Пакистан", "PE": "Перу",
    "PL": "Польша", "PT": "Португалия", "RU": "Россия", "RO": "Румыния",
    "SA": "Саудовская Аравия", "MK": "Северная Македония", "SG": "Сингапур",
    "SI": "Словения", "SK": "Словакия", "US": "США", "TH": "Таиланд",
    "TZ": "Танзания", "TN": "Тунис", "TM": "Туркменистан", "TR": "Турция",
    "UG": "Уганда", "UZ": "Узбекистан", "UA": "Украина", "PH": "Филиппины",
    "FI": "Финляндия", "FR": "Франция", "HR": "Хорватия", "ME": "Черногория",
    "CZ": "Чехия", "CL": "Чили", "CH": "Швейцария", "SE": "Швеция",
    "LK": "Шри-Ланка", "EE": "Эстония", "ET": "Эфиопия", "ZA": "ЮАР",
    "KR": "Южная Корея", "JM": "Ямайка", "JP": "Япония",
}

# Города по английскому написанию (как отдаёт ipwhois). Чего нет в словаре —
# останется по-английски, это не страшно.
CITY_RU = {
    "Tambaram": "Тамбарам",
    # Россия
    "Moscow": "Москва", "Saint Petersburg": "Санкт-Петербург",
    "St Petersburg": "Санкт-Петербург", "Novosibirsk": "Новосибирск",
    "Yekaterinburg": "Екатеринбург", "Kazan": "Казань",
    "Nizhny Novgorod": "Нижний Новгород", "Chelyabinsk": "Челябинск",
    "Samara": "Самара", "Omsk": "Омск", "Rostov-on-Don": "Ростов-на-Дону",
    "Krasnodar": "Краснодар", "Voronezh": "Воронеж", "Perm": "Пермь",
    "Volgograd": "Волгоград", "Saratov": "Саратов", "Tyumen": "Тюмень",
    "Ufa": "Уфа", "Irkutsk": "Иркутск", "Khabarovsk": "Хабаровск",
    "Vladivostok": "Владивосток", "Tolyatti": "Тольятти",
    "Izhevsk": "Ижевск", "Barnaul": "Барнаул", "Kemerovo": "Кемерово",
    "Ryazan": "Рязань", "Penza": "Пенза", "Lipetsk": "Липецк",
    "Tula": "Тула", "Kirov": "Киров", "Cheboksary": "Чебоксары",
    "Khimki": "Химки", "Krasnoturinsk": "Краснотурьинск",
    "Mirninsky Ulus": "Мирнинский район",
    "Kaliningrad": "Калининград", "Stavropol": "Ставрополь",
    "Simferopol": "Симферополь", "Sevastopol": "Севастополь",
    # Германия
    "Frankfurt": "Франкфурт", "Frankfurt am Main": "Франкфурт",
    "Berlin": "Берлин", "Munich": "Мюнхен", "Nuremberg": "Нюрнберг",
    "Hamburg": "Гамбург", "Falkenstein": "Фалькенштайн",
    "Cologne": "Кёльн", "Stuttgart": "Штутгарт", "Düsseldorf": "Дюссельдорф",
    "Dusseldorf": "Дюссельдорф", "Duesseldorf": "Дюссельдорф",
    "Leipzig": "Лейпциг", "Dortmund": "Дортмунд", "Essen": "Эссен",
    "Bremen": "Бремен", "Dresden": "Дрезден", "Hanover": "Ганновер",
    "Karlsruhe": "Карлсруэ", "Wiesbaden": "Висбаден", "Augsburg": "Аугсбург",
    # Нидерланды
    "Amsterdam": "Амстердам", "Naaldwijk": "Наалдвейк",
    "Rotterdam": "Роттердам", "The Hague": "Гаага", "Haarlem": "Харлем",
    "Utrecht": "Утрехт", "Eindhoven": "Эйндховен", "Meppel": "Меппель",
    "Groningen": "Гронинген", "Alblasserdam": "Альблассердам",
    "Kerkrade": "Керкраде", "Gemeente Aa en Hunze": "А-эн-Хюнзе",
    # Япония / Корея / Азия
    "Tokyo": "Токио", "Osaka": "Осака", "Yokohama": "Иокогама",
    "Nagoya": "Нагоя", "Sapporo": "Саппоро", "Fukuoka": "Фукуока",
    "Seoul": "Сеул", "Hong Kong": "Гонконг", "Singapore": "Сингапур",
    "Taipei": "Тайбэй", "Bangkok": "Бангкок", "Hanoi": "Ханой",
    "Ho Chi Minh City": "Хошимин", "Jakarta": "Джакарта",
    "Kuala Lumpur": "Куала-Лумпур", "Manila": "Манила",
    "Phnom Penh": "Пномпень", "Mumbai": "Мумбаи", "Delhi": "Дели",
    "New Delhi": "Нью-Дели", "Bangalore": "Бангалор", "Chennai": "Ченнаи",
    "Hyderabad": "Хайдарабад", "Pune": "Пуна", "Kolkata": "Калькутта",
    "Karachi": "Карачи", "Lahore": "Лахор", "Dhaka": "Дака",
    "Kathmandu": "Катманду", "Colombo": "Коломбо", "Beijing": "Пекин",
    "Shanghai": "Шанхай", "Guangzhou": "Гуанчжоу", "Shenzhen": "Шэньчжэнь",
    "Dubai": "Дубай", "Abu Dhabi": "Абу-Даби", "Sharjah": "Шарджа",
    "Doha": "Доха", "Riyadh": "Эр-Рияд", "Tehran": "Тегеран",
    "Baghdad": "Багдад", "Baku": "Баку", "Tbilisi": "Тбилиси",
    "Batumi": "Батуми", "Yerevan": "Ереван", "Almaty": "Алматы",
    "Astana": "Астана", "Tashkent": "Ташкент", "Bishkek": "Бишкек",
    "Minsk": "Минск", "Ulaanbaatar": "Улан-Батор",
    # Северная Европа
    "Oslo": "Осло", "Bergen": "Берген", "Trondheim": "Тронхейм",
    "Stavanger": "Ставангер", "Sandefjord": "Сандефьорд",
    "Helsinki": "Хельсинки", "Espoo": "Эспоо", "Tampere": "Тампере",
    "Oulu": "Оулу", "Tuusula": "Туусула", "Stockholm": "Стокгольм",
    "Gothenburg": "Гётеборг", "Malmo": "Мальмё", "Copenhagen": "Копенгаген",
    "Reykjavik": "Рейкьявик", "Riga": "Рига", "Vilnius": "Вильнюс",
    "Kaunas": "Каунас", "Tallinn": "Таллин", "Tartu": "Тарту",
    # Британия / Ирландия
    "London": "Лондон", "Manchester": "Манчестер", "Glasgow": "Глазго",
    "Edinburgh": "Эдинбург", "Leeds": "Лидс", "Slough": "Слау",
    "Maidenhead": "Мейденхед", "Portsmouth": "Портсмут", "Dublin": "Дублин",
    # США / Канада
    "New York": "Нью-Йорк", "Los Angeles": "Лос-Анджелес",
    "Chicago": "Чикаго", "Houston": "Хьюстон", "Phoenix": "Финикс",
    "Dallas": "Даллас", "San Francisco": "Сан-Франциско", "Seattle": "Сиэтл",
    "Denver": "Денвер", "Miami": "Майами", "Ashburn": "Ашберн",
    "Hillsboro": "Хиллсборо", "Santa Clara": "Санта-Клара",
    "Council Bluffs": "Каунсил-Блафс", "Mountain View": "Маунтин-Вью",
    "Salt Lake City": "Солт-Лейк-Сити", "Kansas City": "Канзас-Сити",
    "Atlanta": "Атланта", "Boston": "Бостон", "Philadelphia": "Филадельфия",
    "Washington": "Вашингтон", "Las Vegas": "Лас-Вегас",
    "Portland": "Портленд", "Austin": "Остин", "Toronto": "Торонто",
    "Columbus": "Колумбус", "Lewes": "Льюис", "Provo-Orem": "Прово",
    "Montreal": "Монреаль", "Vancouver": "Ванкувер", "Ottawa": "Оттава",
    "Beauharnois": "Боарнуа",
    # Европа остальная
    "Paris": "Париж", "Marseille": "Марсель", "Lyon": "Лион",
    "Toulouse": "Тулуза", "Bordeaux": "Бордо", "Lille": "Лилль",
    "Strasbourg": "Страсбург", "Roubaix": "Рубе", "Gravelines": "Гравелин",
    "Vienna": "Вена", "Graz": "Грац", "Linz": "Линц", "Zurich": "Цюрих",
    "Geneva": "Женева", "Bern": "Берн", "Lausanne": "Лозанна",
    "Milan": "Милан", "Rome": "Рим", "Naples": "Неаполь", "Turin": "Турин",
    "Florence": "Флоренция", "Madrid": "Мадрид", "Barcelona": "Барселона",
    "Valencia": "Валенсия", "Seville": "Севилья", "Lisbon": "Лиссабон",
    "Porto": "Порту", "Brussels": "Брюссель", "Antwerp": "Антверпен",
    "Luxembourg": "Люксембург", "Amsterdam-Zuidoost": "Амстердам",
    "Warsaw": "Варшава", "Krakow": "Краков", "Gdansk": "Гданьск",
    "Wroclaw": "Вроцлав", "Poznan": "Познань", "Prague": "Прага",
    "Brno": "Брно", "Ostrava": "Острава", "Plzen": "Пльзень",
    "Budapest": "Будапешт", "Miskolc": "Мишкольц", "Bucharest": "Бухарест",
    "Cluj-Napoca": "Клуж-Напока", "Timisoara": "Тимишоара",
    "Sofia": "София", "Varna": "Варна", "Belgrade": "Белград",
    "Zagreb": "Загреб", "Sarajevo": "Сараево", "Podgorica": "Подгорица",
    "Skopje": "Скопье", "Pristina": "Приштина", "Ljubljana": "Любляна",
    "Bratislava": "Братислава", "Tirana": "Тирана", "Athens": "Афины",
    "Kyiv": "Киев", "Kharkiv": "Харьков", "Odesa": "Одесса",
    "Dnipro": "Днепр", "Lviv": "Львов", "Chisinau": "Кишинёв",
    "Centru": "Центр",
    "Limassol": "Лимасол", "Nicosia": "Никосия", "Valletta": "Валлетта",
    "Tel Aviv": "Тель-Авив", "Haifa": "Хайфа", "Jerusalem": "Иерусалим",
    "Petah Tikva": "Петах-Тиква", "Rehovot": "Реховот",
    # прочее
    "Istanbul": "Стамбул", "Ankara": "Анкара", "Izmir": "Измир",
    "Sydney": "Сидней", "Melbourne": "Мельбурн", "Brisbane": "Брисбен",
    "Auckland": "Окленд", "São Paulo": "Сан-Паулу", "Sao Paulo": "Сан-Паулу",
    "Buenos Aires": "Буэнос-Айрес", "Mexico City": "Мехико",
    "Beauharnois-Salaberry": "Боарнуа",
    "Santiago": "Сантьяго", "Bogotá": "Богота", "Johannesburg": "Йоханнесбург",
    "Cape Town": "Кейптаун", "Casablanca": "Касабланка", "Tunis": "Тунис",
    "Cairo": "Каир", "Nairobi": "Найроби", "Lagos": "Лагос",
}


def geo_lookup(hosts, cache_path):
    """Список хостов -> {host: {"c": страна, "f": флаг, "ct": город}} с кешем."""
    cache = {}
    if os.path.exists(cache_path):
        try:
            with open(cache_path, encoding="utf-8") as f:
                cache = json.load(f)
        except Exception:
            cache = {}
    # города из старого кеша могли остаться английскими: прогоняем через
    # словарь ещё раз — пополнение CITY_RU чинит кеш без новых запросов к API
    touched = False
    for e in cache.values():
        ct = e.get("ct")
        if ct and ct in CITY_RU:
            e["ct"] = CITY_RU[ct]
            touched = True
    if touched:
        try:
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(cache, f, ensure_ascii=False)
        except Exception:
            pass
    now = time.time()
    # «ct» (город) появился не сразу: записи кеша без него считаем устаревшими
    def stale(h):
        e = cache.get(h)
        if not e or "ct" not in e or now - e["t"] >= GEO_MAX_AGE_DAYS * 86400:
            return True
        # запись с английским городом, полученная до lang=ru, — обновить
        return bool(e.get("v") != 2 and re.search(
            r"[A-Za-z]", (e.get("ct") or "") + (e.get("c") or "")))

    todo = [h for h in hosts if stale(h)]
    if todo:
        log(f"[i] Гео ipwho.is: проверяю {len(todo)} адресов "
            f"(из кеша: {len(hosts) - len(todo)})")

        def one(h):
            ip = h
            if not HOST_IP_RE.match(h):
                try:
                    infos = socket.getaddrinfo(h, None, socket.AF_INET)
                    ip = infos[0][4][0]
                except Exception:
                    try:
                        infos = socket.getaddrinfo(h, None, socket.AF_INET6)
                        ip = infos[0][4][0]
                    except Exception:
                        return h, None
            try:
                req = urllib.request.Request(GEO_API.format(ip=ip),
                                             headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=12) as resp:
                    d = json.loads(resp.read().decode("utf-8", "replace"))
                if d.get("success"):
                    cc = d.get("country_code") or ""
                    city_en = (d.get("city") or "").strip()
                    return h, {
                        "c": COUNTRY_RU.get(cc, d.get("country") or ""),
                        "f": (d.get("flag") or {}).get("emoji") or "",
                        "ct": CITY_RU.get(city_en, city_en),
                        "cc": cc, "t": time.time(), "v": 2}
            except Exception:
                pass
            return h, None

        with ThreadPoolExecutor(8) as ex:
            for h, e in ex.map(one, todo):
                if e:
                    cache[h] = e
        try:
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(cache, f, ensure_ascii=False)
        except Exception as e:
            log(f"  [!] кеш гео не записан: {e}")
    return cache


def relabel(srv, cat, idx, geo):
    """Проставляет имя «🇬🇧 Британия — Лондон».

    Приоритет — реальный выход туннеля (srv["exit"] с deep-этапа, ipwho.is
    через сам туннель): у хостеров домен может смотреть в несколько IP,
    и имя по домену выходит враньём. Нет выхода — гео-база по адресу.

    У vless/trojan/ss/hysteria2/… имя живёт в #фрагменте ссылки, и мы
    просто заменяем его. У vmess и ssr клиент имя из фрагмента НЕ читает —
    оно зашито внутри base64-полезной нагрузки (поле ps / remarks), поэтому
    для них пересобираем payload с новым именем.
    """
    g = srv.get("exit") or (geo.get(srv["host"]) or {})
    place = g.get("c", "")
    if g.get("ct"):
        place += " — " + g["ct"]
    elif not place:
        place = srv["host"]
    name = (g.get("f", "") + " " + place).strip()
    if srv.get("yt") == "clean":
        name += " ✨"  # значок: YouTube работает через сервер без рекламы
    srv["uri"] = set_uri_name(srv["uri"], name)
    srv["name"] = name


def set_uri_name(uri, name):
    """Возвращает uri с именем name (fragment или ps/remarks внутри base64)."""
    if uri.startswith("vmess://"):
        # vmess: base64-JSON, имя в поле ps; '?params' и '#name' отбрасываем —
        # клиент их не читает
        payload = uri[len("vmess://"):].split("#")[0].split("?")[0]
        j = b64d(payload)
        if j:
            try:
                cfg = json.loads(j)
                cfg["ps"] = name
                b = base64.b64encode(
                    json.dumps(cfg, ensure_ascii=False,
                               separators=(",", ":")).encode()).decode()
                return "vmess://" + b
            except Exception:
                pass
        return uri  # не получилось декодировать — оставляем как есть
    if uri.startswith("ssr://"):
        # ssr: base64 'host:port:proto:method:obfs:b64pass/?params', имя —
        # параметр remarks (base64) в хвосте
        dec = b64d(uri[len("ssr://"):])
        if dec and "/?" in dec:
            main, tail = dec.split("/?", 1)
            kv = {}
            for part in tail.split("&"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    kv[k] = v
            kv["remarks"] = base64.b64encode(name.encode()).decode()
            tail = "&".join(f"{k}={v}" for k, v in kv.items())
            return "ssr://" + b64e(main + "/?" + tail)
    # остальные протоколы: имя в #фрагменте
    if "#" in uri:
        uri = uri.split("#", 1)[0]
    return uri + "#" + name


def b64e(s):
    """str -> обычный base64 без переносов строк."""
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def log(msg):
    print(msg, flush=True)


# ----------------------------------------------------------------------------- base64

def b64d(s):
    """Base64 (обычный/URL-safe, без паддинга) -> str или None."""
    s = re.sub(r"\s+", "", s).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "replace")
    except Exception:
        return None


# ----------------------------------------------------------------------------- сеть: скачивание

def outbound_uri(o):
    """Outbound из JSON-подписки -> ссылка vless:// / vmess:// / trojan:// /
    ss://. Понимает оба формата: Xray-core (protocol/settings/streamSettings,
    как у части провайдеров на workers.dev) и sing-box (type/tls/transport)."""
    if "protocol" in o:  # Xray-core
        proto = (o.get("protocol") or "").lower()
        st = o.get("settings") or {}
        ss = o.get("streamSettings") or {}
        net = (ss.get("network") or "tcp").lower()
        sec = (ss.get("security") or "none").lower()
        addr = port = uid = flow = password = method = None
        if proto in ("vless", "vmess"):
            v = (st.get("vnext") or [{}])[0]
            addr, port = v.get("address"), v.get("port")
            u = (v.get("users") or [{}])[0]
            uid, flow = u.get("id"), u.get("flow")
        elif proto in ("trojan", "shadowsocks"):
            s = (st.get("servers") or [{}])[0]
            addr, port = s.get("address"), s.get("port")
            password = s.get("password")
            method = s.get("method")
        else:
            return None
        if not addr or not port:
            return None
        q = {}
        tls_s = ss.get("tlsSettings") or {}
        real_s = ss.get("realitySettings") or {}
        if sec == "reality":
            q["security"] = "reality"
            for k, src in (("pbk", "publicKey"), ("sid", "shortId"),
                           ("sni", "serverName"), ("fp", "fingerprint")):
                if real_s.get(src):
                    q[k] = real_s[src]
        elif sec == "tls":
            q["security"] = "tls"
            if tls_s.get("serverName"):
                q["sni"] = tls_s["serverName"]
            if tls_s.get("alpn"):
                q["alpn"] = ",".join(tls_s["alpn"])
            if tls_s.get("fingerprint"):
                q["fp"] = tls_s["fingerprint"]
            if tls_s.get("allowInsecure"):
                q["allowInsecure"] = "1"
        for k, src in (("path", "path"), ("host", "host")):
            if net == "ws" and (ss.get("wsSettings") or {}).get(src):
                v = (ss["wsSettings"].get("headers") or {}).get("Host") \
                    if src == "host" else ss["wsSettings"].get("path")
                if v:
                    q[k] = v[0] if isinstance(v, list) else v
        if net == "grpc" and (ss.get("grpcSettings") or {}).get("serviceName"):
            q["type"], q["serviceName"] = "grpc", \
                ss["grpcSettings"]["serviceName"]
        elif net == "httpupgrade":
            hu = ss.get("httpupgradeSettings") or {}
            q["type"] = "httpupgrade"
            if hu.get("path"):
                q["path"] = hu["path"]
            if hu.get("host"):
                q["host"] = hu["host"]
        else:
            q.setdefault("type", "tcp" if net in ("tcp", "") else net)
        tag = o.get("tag") or f"{addr}:{port}"
        if proto == "vless":
            q.setdefault("encryption", "none")
            if flow:
                q["flow"] = flow
            return f"vless://{uid}@{addr}:{port}?{urlencode(q)}#{quote(tag)}"
        if proto == "vmess":
            v = {"v": "2", "ps": tag, "add": str(addr), "port": str(port),
                 "id": uid, "aid": "0", "scy": "auto",
                 "net": q.get("type", "tcp"), "type": "none",
                 "host": q.get("host", ""), "path": q.get("path", ""),
                 "tls": "tls" if q.get("security") else "",
                 "sni": q.get("sni", ""), "fp": q.get("fp", ""),
                 "alpn": q.get("alpn", "")}
            return "vmess://" + base64.b64encode(
                json.dumps(v, ensure_ascii=False).encode()).decode()
        if proto == "trojan":
            return (f"trojan://{quote(password or '')}@{addr}:{port}?"
                    f"{urlencode(q)}#{quote(tag)}")
        userinfo = base64.urlsafe_b64encode(
            f"{method}:{password}".encode()).decode().rstrip("=")
        return f"ss://{userinfo}@{addr}:{port}#{quote(tag)}"

    # sing-box
    t = (o.get("type") or "").lower()
    host, port = o.get("server"), o.get("server_port")
    if not host or not port or \
            t not in ("vless", "vmess", "trojan", "shadowsocks"):
        return None
    tag = o.get("tag") or f"{host}:{port}"
    tls, tr = o.get("tls") or {}, o.get("transport") or {}
    q = {}
    if tls.get("enabled"):
        real = tls.get("reality") or {}
        if real.get("enabled"):
            q["security"] = "reality"
            if real.get("public_key"):
                q["pbk"] = real["public_key"]
            if real.get("short_id"):
                q["sid"] = real["short_id"]
        else:
            q["security"] = "tls"
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("alpn"):
            q["alpn"] = ",".join(tls["alpn"])
        ut = tls.get("utls") or {}
        if ut.get("fingerprint"):
            q["fp"] = ut["fingerprint"]
        if tls.get("insecure"):
            q["allowInsecure"] = "1"
    tt = tr.get("type")
    if tt in ("ws", "http", "httpupgrade"):
        q["type"] = "httpupgrade" if tt == "httpupgrade" else \
            ("http" if tt == "http" else "ws")
        if tr.get("path"):
            q["path"] = tr["path"]
        hs = (tr.get("headers") or {}).get("Host")
        if isinstance(hs, list):
            hs = hs[0] if hs else None
        if hs:
            q["host"] = hs
    elif tt == "grpc":
        q["type"] = "grpc"
        if tr.get("service_name"):
            q["serviceName"] = tr["service_name"]
    else:
        q.setdefault("type", "tcp")
    if t == "vless":
        q.setdefault("encryption", "none")
        if o.get("flow"):
            q["flow"] = o["flow"]
        return (f"vless://{o.get('uuid')}@{host}:{port}?"
                f"{urlencode(q)}#{quote(tag)}")
    if t == "vmess":
        v = {"v": "2", "ps": tag, "add": str(host), "port": str(port),
             "id": o.get("uuid"), "aid": str(o.get("alter_id", 0) or 0),
             "scy": o.get("cipher") or "auto", "net": q.get("type", "tcp"),
             "type": "none", "host": q.get("host", ""),
             "path": q.get("path", ""),
             "tls": "tls" if q.get("security") else "",
             "sni": q.get("sni", ""), "fp": q.get("fp", ""),
             "alpn": q.get("alpn", "")}
        return "vmess://" + base64.b64encode(
            json.dumps(v, ensure_ascii=False).encode()).decode()
    if t == "trojan":
        return (f"trojan://{quote(o.get('password') or '')}@{host}:{port}?"
                f"{urlencode(q)}#{quote(tag)}")
    userinfo = base64.urlsafe_b64encode(
        f"{o.get('method')}:{o.get('password')}".encode()).decode().rstrip("=")
    return f"ss://{userinfo}@{host}:{port}#{quote(tag)}"


SB_SKIP_TYPES = {"selector", "urltest", "direct", "block", "dns",
                 "socks", "http"}
XRAY_SKIP_PROTOCOLS = {"freedom", "blackhole", "dns", "loopback",
                       "wireguard", "socks", "http"}


def json_links(body):
    """JSON-подписка (Xray-core или sing-box, массив или один объект) ->
    список ссылок."""
    try:
        data = json.loads(body)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for cfg in data if isinstance(data, list) else []:
        obs = cfg.get("outbounds") if isinstance(cfg, dict) else None
        if not isinstance(obs, list):
            continue
        for ob in obs:
            if not isinstance(ob, dict):
                continue
            if (ob.get("type") or "").lower() in SB_SKIP_TYPES:
                continue
            if (ob.get("protocol") or "").lower() in XRAY_SKIP_PROTOCOLS:
                continue
            u = outbound_uri(ob)
            if u:
                out.append(u)
    return out


def links_from_body(body):
    """Тело подписки (plain или base64) -> список ссылок."""
    body = body.strip().lstrip("\ufeff")
    # JSON-подписка (часть провайдеров на workers.dev отдаёт Xray-core JSON) -> сами
    # собираем ссылки из outbound'ов
    if body[:1] in "[{":
        sb = json_links(body)
        if sb:
            return sb
    # Целый файл в base64? (нет "://" в начале, но есть после декодирования)
    if body and "://" not in body[:4096]:
        dec = b64d(body)
        if dec and "://" in dec:
            body = dec
    out = []
    for ln in body.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or ln.startswith("//"):
            continue
        if LINK_RE.match(ln):
            out.append(ln)
    return out


def fetch_lines(url, timeout=45, src_no=0):
    """Скачивает источник, возвращает список ссылок.

    src_no — номер источника для лога: сами URL нигде не печатаем,
    логи Actions в публичном репозитории видны всем.
    """
    last_err = None
    for _ in range(2):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
                if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
                    data = gzip.decompress(data)
            return links_from_body(data.decode("utf-8", "replace"))
        except Exception as e:
            last_err = e
            time.sleep(2)
    log(f"  [!] источник #{src_no}: недоступен ({type(last_err).__name__})")
    return []


# ----------------------------------------------------------------------------- утилиты парсинга

def qparams(query):
    """Разбор query-строки БЕЗ превращения '+' в пробел (важно для reality pbk)."""
    q = {}
    for part in (query or "").split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        q[unquote(k)] = unquote(v)
    return q


def split_hostport(s):
    """'host:port' или '[ipv6]:port' -> (host, port). Иначе (None, None)."""
    s = (s or "").strip()
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", s)
        return (m.group(1), int(m.group(2))) if m else (None, None)
    if ":" in s:
        h, p = s.rsplit(":", 1)
        if p.isdigit():
            return (h.strip("[]"), int(p))
    return (None, None)


def make(proto, uri, host, port, cred, engine, out):
    return {"proto": proto, "uri": uri, "host": host, "port": port,
            "cred": cred or "", "engine": engine, "out": out,
            "alive": False, "src": None, "cat": None}


def build_stream_xray(q, host, default_sec=""):
    """Собирает streamSettings для Xray по параметрам ссылки. None -> не тестировать."""
    net = (q.get("type") or q.get("network") or "tcp").lower()
    if net == "h2":
        net = "http"
    if net in ("kcp", "quic", "domainsocket", "unix"):
        return None
    if (q.get("headerType") or "").lower() not in ("", "none"):
        return None  # tcp с http-заголовками и прочее — не тестируем
    sec = (q.get("security") or default_sec or "").lower()
    if not sec and q.get("sni"):
        sec = "tls"  # sni без security почти всегда tls
    stream = {"network": net}
    if sec == "reality":
        if not q.get("pbk"):
            return None
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": q.get("sni") or host,
            "fingerprint": q.get("fp") or "chrome",
            "publicKey": q["pbk"],
            "shortId": q.get("sid") or "",
            "spiderX": unquote(q.get("spx") or "/"),
        }
    elif sec == "tls":
        stream["security"] = "tls"
        ts = {"allowInsecure": True, "serverName": q.get("sni") or q.get("host") or host}
        if q.get("alpn"):
            ts["alpn"] = [a for a in q["alpn"].split(",") if a]
        if q.get("fp"):
            ts["fingerprint"] = q["fp"]
        stream["tlsSettings"] = ts
    elif sec in ("", "none"):
        pass
    else:
        return None
    path = unquote(q.get("path") or "/")
    qhost = q.get("host") or host
    if net == "ws":
        stream["wsSettings"] = {"path": path or "/", "headers": {"Host": qhost}}
    elif net == "grpc":
        sn = q.get("serviceName") or q.get("path") or ""
        if not sn:
            return None
        stream["grpcSettings"] = {"serviceName": sn}
    elif net == "http":
        stream["httpSettings"] = {"host": [qhost], "path": path}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": path or "/", "host": qhost}
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {"path": path or "/", "host": qhost,
                                   "mode": q.get("mode") or "auto"}
    elif net == "tcp":
        pass
    else:
        return None
    return stream


# ----------------------------------------------------------------------------- парсеры протоколов

def parse_vless(link):
    u = urlparse(link)
    host = (u.hostname or "").strip("[]")
    uuid = unquote(u.username or "")
    try:
        port = u.port
    except ValueError:
        return None
    if not host or not port or not uuid:
        return None
    q = qparams(u.query)
    stream = build_stream_xray(q, host)
    user = {"id": uuid, "encryption": q.get("encryption") or "none"}
    if q.get("flow"):
        user["flow"] = q["flow"]
    out = {"tag": "proxy", "protocol": "vless",
           "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}}
    if stream:
        out["streamSettings"] = stream
    return make("vless", link, host, port, uuid, "xray" if stream else None, out)


def parse_vmess(link):
    # хвост '?params' и '#name' — не часть base64 (некоторые клиенты добавляют '?fp=...')
    payload = link[len("vmess://"):].split("#")[0].split("?")[0]
    j = b64d(payload)
    if not j:
        return None
    try:
        cfg = json.loads(j)
    except Exception:
        return None
    host = str(cfg.get("add") or "").strip().strip("[]")
    try:
        port = int(cfg.get("port"))
    except Exception:
        return None
    cid = str(cfg.get("id") or "").strip()
    if not host or not port or not cid:
        return None
    try:
        aid = int(cfg.get("aid") or 0)
    except Exception:
        aid = 0
    net = str(cfg.get("net") or "tcp").lower()
    q = {
        "type": net,
        "security": "tls" if str(cfg.get("tls") or "").lower() == "tls" else "",
        "sni": str(cfg.get("sni") or ""),
        "host": str(cfg.get("host") or ""),
        "path": str(cfg.get("path") or ""),
        "alpn": str(cfg.get("alpn") or ""),
        "fp": str(cfg.get("fp") or ""),
    }
    if net in ("tcp", "kcp"):
        t = str(cfg.get("type") or "")
        if t and t.lower() != "none":
            q["headerType"] = t
    stream = build_stream_xray(q, host)
    out = {"tag": "proxy", "protocol": "vmess",
           "settings": {"vnext": [{"address": host, "port": port, "users": [
               {"id": cid, "alterId": aid, "security": str(cfg.get("scy") or "auto")}]}]}}
    if stream:
        out["streamSettings"] = stream
    return make("vmess", link, host, port, cid, "xray" if stream else None, out)


def parse_trojan(link):
    u = urlparse(link)
    host = (u.hostname or "").strip("[]")
    pwd = unquote(u.username or "")
    try:
        port = u.port
    except ValueError:
        return None
    if not host or not port or not pwd:
        return None
    q = qparams(u.query)
    stream = build_stream_xray(q, host, default_sec="tls")
    out = {"tag": "proxy", "protocol": "trojan",
           "settings": {"servers": [{"address": host, "port": port, "password": pwd}]}}
    if stream:
        out["streamSettings"] = stream
    return make("trojan", link, host, port, pwd, "xray" if stream else None, out)


def parse_ss(link):
    body = link[len("ss://"):]
    main = body.split("#")[0]
    if "?" in main:
        main, qs = main.split("?", 1)
        q = qparams(qs)
    else:
        q = {}
    main = main.split("/")[0]
    if "@" in main:
        userinfo, hostport = main.rsplit("@", 1)
        host, port = split_hostport(hostport)
        mdpw = b64d(userinfo)
        if mdpw and ":" in mdpw:
            method, password = mdpw.split(":", 1)
        elif ":" in userinfo:
            method, password = (unquote(x) for x in userinfo.split(":", 1))
        else:
            return None
    else:
        dec = b64d(main)
        if not dec or "@" not in dec:
            return None
        userinfo, hostport = dec.rsplit("@", 1)
        host, port = split_hostport(hostport)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)
    if not host or not port or not method or password is None:
        return None
    cred = f"{method}:{password}"
    if q.get("plugin"):
        return make("ss", link, host, port, cred, None, None)  # плагины не тестируем
    out = {"tag": "proxy", "protocol": "shadowsocks",
           "settings": {"servers": [{"address": host, "port": port,
                                     "method": method, "password": password}]}}
    return make("ss", link, host, port, cred, "xray", out)


def parse_ssr(link):
    dec = b64d(link[len("ssr://"):])
    if not dec:
        return None
    main = dec.split("/")[0].split("?")[0]
    parts = main.split(":")
    if len(parts) < 6:
        return None
    host = parts[0].strip("[]")
    if not parts[1].isdigit():
        return None
    return make("ssr", link, host, int(parts[1]), "", None, None)


def parse_hysteria2(link):
    rest = link.split("://", 1)[1]
    main = rest.split("#")[0]
    if "?" in main:
        main, qs = main.split("?", 1)
        q = qparams(qs)
    else:
        q = {}
    if "@" not in main:
        return None
    userinfo, hostport = main.rsplit("@", 1)
    host, port = split_hostport(hostport)
    pwd = unquote(userinfo)
    if not host or not port or not pwd:
        return None
    out = {"type": "hysteria2", "tag": "proxy", "server": host,
           "server_port": port, "password": pwd}
    tls = {"enabled": True, "server_name": q.get("sni") or host,
           "insecure": q.get("insecure", "1") != "0"}
    if q.get("alpn"):
        tls["alpn"] = [a for a in q["alpn"].split(",") if a]
    out["tls"] = tls
    if q.get("obfs") and q["obfs"] != "none" and q.get("obfs-password"):
        out["obfs"] = {"type": q["obfs"], "password": q["obfs-password"]}
    return make("hysteria2", link, host, port, pwd, "singbox", out)


def parse_tuic(link):
    rest = link.split("://", 1)[1]
    main = rest.split("#")[0]
    if "?" in main:
        main, qs = main.split("?", 1)
        q = qparams(qs)
    else:
        q = {}
    if "@" not in main:
        return None
    userinfo, hostport = main.rsplit("@", 1)
    host, port = split_hostport(hostport)
    if not host or not port or ":" not in userinfo:
        return None  # tuic v4 без пароля не тестируем
    uuid, pwd = (unquote(x) for x in userinfo.split(":", 1))
    if not uuid or not pwd:
        return None
    out = {"type": "tuic", "tag": "proxy", "server": host, "server_port": port,
           "uuid": uuid, "password": pwd,
           "congestion_control": q.get("congestion_control") or "bbr",
           "udp_relay_mode": q.get("udp_relay_mode") or "native"}
    out["tls"] = {"enabled": True, "server_name": q.get("sni") or host,
                  "insecure": (q.get("allow_insecure") or q.get("insecure") or "1") != "0"}
    return make("tuic", link, host, port, uuid, "singbox", out)


def parse_anytls(link):
    rest = link.split("://", 1)[1]
    main = rest.split("#")[0]
    if "?" in main:
        main, qs = main.split("?", 1)
        q = qparams(qs)
    else:
        q = {}
    if "@" not in main:
        return None
    userinfo, hostport = main.rsplit("@", 1)
    host, port = split_hostport(hostport)
    pwd = unquote(userinfo)
    if not host or not port or not pwd:
        return None
    out = {"type": "anytls", "tag": "proxy", "server": host, "server_port": port,
           "password": pwd,
           "tls": {"enabled": True, "server_name": q.get("sni") or host,
                   "insecure": (q.get("allow_insecure") or q.get("insecure") or "1") != "0"}}
    return make("anytls", link, host, port, pwd, "singbox", out)


def parse_generic(link):
    """socks/http/прочее — только адрес для проверки порта."""
    try:
        u = urlparse(link)
        host = (u.hostname or "").strip("[]")
        port = u.port
    except ValueError:
        return None
    if not host or not port:
        return None
    proto = link.split("://", 1)[0].lower()
    return make(proto, link, host, port, "", None, None)


def parse_link(link):
    scheme = link.split("://", 1)[0].lower()
    if scheme == "hy2":
        scheme = "hysteria2"
    parser = {
        "vless": parse_vless, "vmess": parse_vmess, "trojan": parse_trojan,
        "ss": parse_ss, "ssr": parse_ssr, "hysteria2": parse_hysteria2,
        "tuic": parse_tuic, "anytls": parse_anytls,
    }.get(scheme)
    try:
        srv = parser(link) if parser else parse_generic(link)
    except Exception:
        srv = None
    if srv is None:
        # даже нераспознанную ссылку попробуем проверить по порту
        try:
            srv = parse_generic(link)
        except Exception:
            srv = None
    return srv


def srv_key(srv):
    h = ""
    if srv["out"]:
        h = re.sub(r"\W+", "", json.dumps(srv["out"], sort_keys=True))[:12]
    return f"{srv['proto']}|{srv['host']}|{srv['port']}|{srv['cred']}|{h}"


# ----------------------------------------------------------------------------- этап 1: порт

def tcp_check(host, port, timeout, cache, lock):
    key = (host, port)
    with lock:
        if key in cache:
            return cache[key]
    ok = False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ok = True
    except OSError:
        ok = False
    with lock:
        cache[key] = ok
    return ok


# ----------------------------------------------------------------------------- SOCKS5-клиент (stdlib)

def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise IOError("socks: eof")
        buf += c
    return buf


def socks5_connect(proxy_port, dst_host, dst_port, timeout):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    resp = recv_exact(s, 2)
    if resp[0] != 5 or resp[1] != 0:
        raise IOError("socks: handshake failed")
    addr = dst_host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(addr)]) + addr +
              dst_port.to_bytes(2, "big"))
    resp = recv_exact(s, 4)
    if resp[1] != 0:
        raise IOError(f"socks: connect rejected ({resp[1]})")
    atyp = resp[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 3:
        ln = recv_exact(s, 1)[0]
        recv_exact(s, ln + 2)
    elif atyp == 4:
        recv_exact(s, 18)
    return s


def http_via_socks(local_port, deadline):
    """Качает тестовую страницу через локальный SOCKS.

    Возвращает время успешного запроса в секундах (оценка пинга) или None.
    """
    for host, port, path in TEST_URLS:
        remaining = deadline - time.time()
        if remaining <= 1.5:
            return None
        tmo = min(10.0, remaining)
        s = None
        try:
            t_req = time.time()
            s = socks5_connect(local_port, host, port, timeout=tmo)
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   f"User-Agent: {UA}\r\nConnection: close\r\n\r\n")
            s.sendall(req.encode())
            s.settimeout(tmo)
            data = s.recv(2048)
            line = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
            if re.match(r"^HTTP/\S+\s+\d{3}\b", line):
                return time.time() - t_req  # любой валидный HTTP-ответ = туннель работает
        except Exception:
            continue
        finally:
            if s:
                try:
                    s.close()
                except Exception:
                    pass
    return None


def _read_http_body(sock, cap=1_000_000):
    """Читает тело HTTP-ответа до EOF (не более cap байт), распаковывая chunked."""
    data = b""
    while len(data) < cap:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    if "transfer-encoding: chunked" in head.decode("latin1", "replace").lower():
        out, rest = b"", body
        while True:
            e = rest.find(b"\r\n")
            if e < 0:
                break
            try:
                sz = int(rest[:e].split(b";")[0].strip(), 16)
            except ValueError:
                break
            if sz == 0:
                break
            out += rest[e + 2: e + 2 + sz]
            rest = rest[e + 2 + sz + 2:]
        body = out
    return body


YT_VIDEOS = ["9bZkp7q19f0", "kJQP7kiw5Fk"]  # два разных монетизированных ролика
# реклама в ответе плеера — непустые массивы (раньше искали объект «{» и
# пропускали настоящую рекламу в виде массива)
YT_AD_RE = re.compile(rb'"(?:adPlacements|adSlots|playerAds)"\s*:\s*\[\s*\{')
YT_GL_RE = re.compile(rb'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Za-z]{2})"')
YT_COOKIE = "SOCS=CAI; CONSENT=YES+1"  # пропустить стену согласия (серверы из ЕС)


def _yt_classify(buf):
    """Разбор страницы ролика -> (вердикт, страна по версии YouTube).

    Вердикт: "clean" (плеер отдан, рекламы нет), "ads" (реклама есть),
    "fail" (бот-проверка / не играет), None (плеер не отдали).
    Страна — INNERTUBE_CONTEXT_GL: то, как YouTube сам определяет регион IP
    (по нему он решает, показывать ли рекламу).
    """
    m = YT_GL_RE.search(buf)
    gl = m.group(1).decode().upper() if m else None
    if b"ytInitialPlayerResponse" not in buf:
        return None, gl
    if b"Sign in to confirm" in buf or b'"status":"OK"' not in buf:
        return "fail", gl
    if YT_AD_RE.search(buf):
        return "ads", gl
    return "clean", gl


def _yt_fetch(local_port, video, deadline):
    remaining = deadline - time.time()
    if remaining <= 6.0:
        return None, None
    tmo = min(14.0, remaining)
    s = None
    try:
        s = socks5_connect(local_port, YT_HOST, 443, timeout=tmo)
        ss = ssl.create_default_context().wrap_socket(s, server_hostname=YT_HOST)
        req = (f"GET /watch?v={video}&hl=en HTTP/1.1\r\n"
               f"Host: {YT_HOST}\r\nUser-Agent: {WEB_UA}\r\n"
               f"Cookie: {YT_COOKIE}\r\n"
               "Accept-Language: en-US,en;q=0.9\r\n"
               "Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
        ss.sendall(req.encode())
        ss.settimeout(tmo)
        # читаем с ранним выходом: нужные маркеры лежат в начале страницы
        buf = b""
        while len(buf) < 2_000_000:
            try:
                chunk = ss.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if b"ytInitialPlayerResponse" in buf and (
                    b'"status":"OK"' in buf
                    or b"Sign in to confirm" in buf
                    or YT_AD_RE.search(buf)):
                if YT_GL_RE.search(buf) or len(buf) > 900_000:
                    break
        return _yt_classify(buf)
    except Exception:
        return None, None
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass


def yt_check(local_port, deadline):
    """YouTube через туннель: работает и без рекламы? -> (вердикт, страна).

    Значок ✨ — только если YouTube сам видит IP сервера в России
    (INNERTUBE_CONTEXT_GL = RU): там реклама отключена. Реклама в ответе
    плеера на практике не видна ни на одном сервере, так что «чисто» само
    по себе ничего не доказывает. Регион известен и он не РФ — вердикт
    "geo", без значка; регион не определился — None.
    """
    st, gl = _yt_fetch(local_port, YT_VIDEOS[0], deadline)
    if st != "clean":
        return st, gl
    if gl == "RU":
        return "clean", gl
    if gl:
        # YouTube определил регион, и это не Россия: «чисто» на этой странице
        # — случайность выдачи, а не отсутствие рекламы у пользователя
        return "geo", gl
    # регион не определился — доказательств нет: рекламу на странице ролика
    # проверка не видит ни на одном сервере (по данным отчётов), поэтому
    # «чисто» без региона значка не даёт
    return None, gl


def exit_geo(local_port, deadline):
    """Страна и город РЕАЛЬНОГО выхода туннеля.

    ipwho.is отвечает за IP того, кто спросил; запрос идёт через туннель,
    значит это выходной IP сервера, а не резолв домена (у хостеров домены
    часто смотрят в несколько IP с разной гео-регистрацией — по домену
    выходит вран вроде «Gemeente Oldambt» у амстердамского IP). Квоты
    ipwho.is не трогаем: каждый запрос приходит со своего уникального
    выходного IP. Возврат {"c": страна ру, "f": флаг, "ct": город,
    "ip": IP} или None — тогда имя будет по гео-базе адреса сервера.
    """
    remaining = deadline - time.time()
    if remaining <= 4.0:
        return None
    tmo = min(9.0, remaining)
    s = ss = None
    try:
        s = socks5_connect(local_port, "ipwho.is", 443, timeout=tmo)
        ss = ssl.create_default_context().wrap_socket(
            s, server_hostname="ipwho.is")
        req = ("GET /?lang=ru HTTP/1.1\r\nHost: ipwho.is\r\nUser-Agent: " + UA +
               "\r\nAccept: application/json\r\nConnection: close\r\n\r\n")
        ss.sendall(req.encode())
        ss.settimeout(tmo)
        buf = b""
        while len(buf) < 200_000:
            try:
                chunk = ss.recv(16384)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        head, _, body = buf.partition(b"\r\n\r\n")
        if b" 200 " not in head.split(b"\r\n", 1)[0]:
            return None
        j = json.loads(body.decode("utf-8", "replace"))
        if not j.get("success") or not j.get("ip"):
            return None
        cc = j.get("country_code") or ""
        city = j.get("city") or ""
        return {"c": COUNTRY_RU.get(cc, j.get("country") or ""),
                "f": (j.get("flag") or {}).get("emoji", ""),
                "ct": CITY_RU.get(city, city), "ip": j["ip"]}
    except Exception:
        return None
    finally:
        for x in (ss, s):
            if x:
                try:
                    x.close()
                except Exception:
                    pass


# Несколько источников тестового файла (если один недоступен с выхода сервера,
# пробуем следующий): Cloudflare и крупные хостинги с открытыми 100-МБ файлами.
SPEED_SOURCES = [("speed.cloudflare.com", "/__down?bytes=600000"),
                 ("ash-speed.hetzner.com", "/100MB.bin"),
                 ("hkg.download.datapacket.com", "/100mb.bin")]
SPEED_BYTES = 600_000


def _speed_once(local_port, host, path):
    s = ss = None
    try:
        s = socks5_connect(local_port, host, 443, timeout=8)
        ss = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        ss.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
                    "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
                    ).encode())
        t_req = time.time()
        ss.settimeout(6)
        data, body, head_done = b"", 0, False
        while time.time() - t_req < 7.0:
            try:
                chunk = ss.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            if not head_done:
                data += chunk
                i = data.find(b"\r\n\r\n")
                if i < 0:
                    continue
                if b" 200 " not in data.split(b"\r\n", 1)[0]:
                    return None
                head_done, body = True, len(data) - i - 4
            else:
                body += len(chunk)
            if body >= SPEED_BYTES:
                break
        elapsed = max(time.time() - t_req, 0.05)
        if not head_done or body < 100_000:
            return None
        return round(min(body * 8 / elapsed / 1e6, 500.0), 1)
    except Exception:
        return None
    finally:
        for x in (ss, s):
            if x:
                try:
                    x.close()
                except Exception:
                    pass


def speed_check(local_port):
    """Эффективная скорость скачивания через туннель, Мбит/с (или None).

    Качаем ~600 КБ и считаем со всеми накладными (TLS, разгон) — то, что
    ощутит пользователь на обычной странице. Источники пробуем по очереди:
    если с выхода сервера недоступен один (бывает у Cloudflare), берём
    следующий. Не больше ~7 секунд на источник; сбой = None, сервер из-за
    этого не отбраковывается.
    """
    for host, path in SPEED_SOURCES:
        v = _speed_once(local_port, host, path)
        if v is not None:
            return v
    return None


# Доступ к сервисам через туннель: сервер, который открывает только Cloudflare,
# но не Google/Telegram/ИИ, подходит не «всем». Любой сбой = None (не знаем).
SVC_TESTS = {
    "google": ("www.gstatic.com", "/generate_204", lambda st: st == 204),
    "tg": ("api.telegram.org", "/", lambda st: st < 500),
    # 401 — регион поддерживается (нужен ключ), 403 — «страна не поддерживается»
    "ai": ("api.openai.com", "/v1/models", lambda st: st == 401),
}


def _https_status(local_port, host, path, timeout=5.0):
    s = ss = None
    try:
        s = socks5_connect(local_port, host, 443, timeout=timeout)
        ss = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        ss.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
                    "Accept: */*\r\nConnection: close\r\n\r\n").encode())
        ss.settimeout(timeout)
        head = b""
        while b"\r\n" not in head and len(head) < 4096:
            chunk = ss.recv(1024)
            if not chunk:
                break
            head += chunk
        m = re.match(rb"HTTP/\d(?:\.\d)? (\d{3})", head)
        return int(m.group(1)) if m else None
    except Exception:
        return None
    finally:
        for x in (ss, s):
            if x:
                try:
                    x.close()
                except Exception:
                    pass


def svc_check(local_port):
    """Что открывается через туннель: {"google": bool|None, "tg": ..., "ai": ...}.

    Три проверки идут параллельно (не дольше ~5 с в сумме). True — получен
    ожидаемый ответ, False — получен другой (например, 403 у OpenAI из
    неподдерживаемой страны), None — ответа нет (таймаут/сбой): не знаем.
    """
    out = {}

    def one(name):
        host, path, ok = SVC_TESTS[name]
        st = _https_status(local_port, host, path)
        return name, (None if st is None else bool(ok(st)))

    with ThreadPoolExecutor(len(SVC_TESTS)) as ex:
        for name, v in ex.map(one, list(SVC_TESTS)):
            out[name] = v
    return out


# ----------------------------------------------------------------------------- этап 2: реальный тест

class PortPool:
    def __init__(self, base, size):
        self.free = [base + i for i in range(size)]
        self.lock = threading.Lock()

    def acquire(self):
        with self.lock:
            return self.free.pop() if self.free else None

    def release(self, p):
        with self.lock:
            self.free.append(p)


def build_full_config(engine, srv, local_port):
    if engine == "xray":
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": local_port,
                          "protocol": "socks",
                          "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [srv["out"], {"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "outboundTag": "proxy",
                                   "network": "tcp,udp"}]},
        }
    return {
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1",
                      "listen_port": local_port}],
        "outbounds": [srv["out"], {"type": "direct", "tag": "direct"}],
    }


def deep_test(srv, binary, engine, pool, budget, debug, dbg_counter):
    local_port = pool.acquire()
    if local_port is None:
        return False
    proc = None
    cfgpath = None
    ok = False
    try:
        cfg = build_full_config(engine, srv, local_port)
        fd, cfgpath = tempfile.mkstemp(suffix=".json", prefix="vpncheck_")
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f)
        argv = [binary, "run", "-c", cfgpath]
        err = subprocess.DEVNULL
        if debug and dbg_counter[0] < 15:
            dbg_counter[0] += 1
            err = open(f"/tmp/deep_dbg_{dbg_counter[0]}.log", "wb")
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=err)
        t0 = time.time()
        deadline = t0 + budget
        ready = False
        while time.time() < t0 + 5.0:
            if proc.poll() is not None:
                break  # процесс упал (битый конфиг)
            try:
                with socket.create_connection(("127.0.0.1", local_port), timeout=0.4):
                    ready = True
                    break
            except OSError:
                time.sleep(0.25)
        if ready:
            dur = http_via_socks(local_port, deadline)
            ok = dur is not None
            if ok:
                srv["ping"] = round(dur * 1000)
                srv["yt"], srv["yt_gl"] = yt_check(local_port, deadline)
                # честная геолокация: страна/город по выходному IP туннеля
                srv["exit"] = exit_geo(local_port, deadline)
                # скорость: сколько реально тянет туннель (Мбит/с)
                srv["mbps"] = speed_check(local_port)
                # доступ к Google / Telegram / ИИ через этот сервер
                srv["svc"] = svc_check(local_port)
    except Exception:
        ok = False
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
        if cfgpath:
            try:
                os.unlink(cfgpath)
            except Exception:
                pass
        pool.release(local_port)
    return ok


# ----------------------------------------------------------------------------- статистика / README

def render_stats(stats):
    # Внутренний отчёт (stats_report.md -> приватный репозиторий): воронка
    # серверов, расклад по протоколам/странам, отчёт по источникам (с
    # именами, без URL) и счётчики отбраковки. Наружу это не публикуем:
    # имена источников и счётчики — внутренняя кухня, в публичном README
    # ей не место.
    lines = ["## 📊 Отчёт о последней проверке", "",
             f"**Время проверки:** {stats['time']} МСК", "",
             "| Метрика | Значение |", "| --- | --- |",
             f"| Источников скачано | {stats.get('src_ok', 0)}/"
             f"{stats.get('src_total', 0)} |",
             f"| Ссылок получено | {stats.get('links', 0)} |",
             f"| Уникальных серверов | {stats['unique']} |",
             f"| Порт открыт (этап 1) | {stats['port_ok']} |",
             f"| Прошли реальный тест (этап 2) | {stats['deep_ok']} |",
             f"| Прошли только по порту | {stats['port_only_ok']} |",
             f"| ✨ YouTube без рекламы | {stats.get('yt_clean', 0)} |",
             f"| **Итого в подписке** | **{stats['final']}** |",
             f"| 🤍 «Белый» (для блокировок) | {stats['white']} |",
             f"| 🖤 «ЧС» (обычный интернет) | {stats['black']} |", ""]
    if not stats.get("first_run"):
        delta = stats["final"] - stats.get("prev_alive", stats["final"])
        dsign = "+" if delta >= 0 else "−"
        lines += [f"**Динамика за последние 3 часа:** умерло "
                  f"{stats.get('died', 0)}, появилось новых "
                  f"{stats.get('fresh', 0)} — {stats.get('prev_alive', '?')} → "
                  f"{stats['final']} ({dsign}{abs(delta)})", ""]
    if stats["proto"]:
        lines += ["### По протоколам", "",
                  "| Протокол | Серверов | В подписке | Белый | ЧС |",
                  "| --- | --- | --- | --- | --- |"]
        for p, tot in sorted(stats["proto"].items(), key=lambda x: -x[1]):
            lines.append(f"| {p} | {tot} | {stats['proto_alive'].get(p, 0)} | "
                         f"{stats['proto_white'].get(p, 0)} | "
                         f"{stats['proto_black'].get(p, 0)} |")
        lines.append("")
    if stats["countries"]:
        lines += ["### По странам", "",
                  "| Страна | В подписке |", "| --- | --- |"]
        for c, n in sorted(stats["countries"].items(), key=lambda x: -x[1]):
            lines.append(f"| {c} | {n} |")
        lines.append("")
    names = stats.get("src_names") or []
    if names:
        lines += ["### По источникам", "",
                  "| Источник | Ссылок | Серверов | В подписке |",
                  "| --- | --- | --- | --- |"]
        counts = stats.get("src_counts") or []
        src_stats = stats.get("src_stats") or {}
        for i, name in enumerate(names):
            label = name or f"источник #{i + 1}"
            total, alive_n = src_stats.get(i, (0, 0))
            cnt = counts[i] if i < len(counts) else 0
            lines.append(f"| {i + 1}. {label} | {cnt} | {total} | {alive_n} |")
        lines.append("")
    lines += ["### ❌ Не попали в подписку", "",
              f"Порт закрыт: **{stats.get('drop_port', 0)}** · "
              f"туннель не прошёл: **{stats.get('drop_deep', 0)}**"
              + (f" · нераспознанных ссылок: **{stats.get('bad', 0)}**"
                 if stats.get("bad") else ""),
              "", "Значок ✨ у имени сервера — YouTube через него работает "
              "без рекламы.", ""]
    return "\n".join(lines)


def write_report(path, stats):
    """Внутренний отчёт — только в приватный репозиторий, в README не идёт."""
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_stats(stats) + "\n")



# ----------------------------------------------------------------------------- виден ли сервер из России

CH_API = "https://check-host.net"
SRC_DEAD_RUNS = 5     # столько прогонов подряд «мёртвый» источник — отключаем
AUTO_MIN_RU_OK = 25   # не выкидывать «не виден из РФ» из авто-выбора, если годных меньше


RU_TTL = 24 * 3600        # сколько живёт результат проверки из РФ
RU_GAP = 2.0              # пауза между запросами к check-host, с


def ru_probe(servers, cache=None, budget=420.0, workers=2):
    """Мягкая проверка «достучится ли до сервера российский узел».

    Проверка серверов идёт с машины GitHub за рубежом, а часть серверов
    режется на стороне РФ (блокировки по IP). check-host.net открыто даёт
    TCP-проверку с российских узлов: открывается ли порт оттуда.
    s["ru"] = True (виден), False (не виден ни одному из узлов) или None
    (нет данных). Это НЕ замена туннель-теста и не гарантия (датацентр ≠
    мобильный оператор), поэтому серверы не удаляются: «не виден» уходит в
    конец и не попадает в авто-выбор, пока есть из чего выбирать.

    Сервис быстро режет частые запросы, поэтому: пауза между запросами,
    откат при ошибках, и результаты копятся между прогонами (cache из
    state.json, живут сутки) — за несколько прогонов покрываются все.
    Любая ошибка API = «не знаем», подписка не страдает.
    Возвращает словарь со счётчиками и обновлённым кешем или None.
    """
    t0 = time.time()
    now = time.time()
    hdr = {"Accept": "application/json", "User-Agent": UA}
    cache = {k: v for k, v in (cache or {}).items()
             if isinstance(v, dict) and now - v.get("t", 0) < 3 * 86400}

    def jget(path):
        req = urllib.request.Request(CH_API + path, headers=hdr)
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    # результаты прошлых прогонов — сразу на серверы
    def key_of(x):
        return f"{x['host']}:{x['port']}"

    fresh = 0
    for s in servers:
        e = cache.get(key_of(s))
        if e and now - e["t"] < RU_TTL:
            s["ru"] = e["v"]

    # что ещё не проверено: сперва годные для авто-выбора, и быстрые первыми
    order, seen = [], set()
    ranked = sorted(servers, key=lambda x: (not json_outbound(x.get("out")),
                                            x.get("ping") is None,
                                            x.get("ping") or 0))
    for s in ranked:
        k = key_of(s)
        if k in seen:
            continue
        seen.add(k)
        e = cache.get(k)
        if e and now - e["t"] < RU_TTL:
            fresh += 1
        else:
            order.append((s["host"], s["port"]))

    def summary(new_ok, new_bad, err, aborted=False, nodes=()):
        ok = sum(1 for s in servers if s.get("ru") is True)
        bad = sum(1 for s in servers if s.get("ru") is False)
        log(f"[i] RU-проверка ({', '.join(nodes) or '—'}): новых проверок "
            f"{new_ok + new_bad} (виден {new_ok}, не виден {new_bad}), из кеша "
            f"{fresh}; итого виден {ok}, не виден {bad} из {len(seen)}"
            + (" · остановлена" if aborted else "")
            + (f" · ошибка: {err}" if err else "")
            + f" · {time.time() - t0:.0f}s")
        return {"probed": ok + bad, "ok": ok, "bad": bad, "new": new_ok + new_bad,
                "cached": fresh, "total": len(seen), "nodes": list(nodes),
                "err": err, "cache": cache}

    if not order:
        return summary(0, 0, None, nodes=())

    try:
        nodes = jget("/nodes/hosts").get("nodes") or {}
    except Exception as e:
        log(f"[i] RU-проверка: узлы check-host недоступны "
            f"({type(e).__name__}) — пропуск")
        return None if not cache else summary(0, 0, f"узлы: {type(e).__name__}")
    ru_nodes = sorted(n for n, v in nodes.items()
                      if str((v.get("location") or [""])[0]).lower() == "ru")[:3]
    if not ru_nodes:
        log("[i] RU-проверка: российских узлов у check-host нет — пропуск")
        return None if not cache else summary(0, 0, "нет RU-узлов")

    lock = threading.Lock()
    st = {"last": 0.0, "errs": 0, "err": None}
    abort = threading.Event()

    def throttle():
        with lock:
            wait = st["last"] + RU_GAP - time.time()
            st["last"] = max(time.time(), st["last"] + RU_GAP)
        if wait > 0:
            time.sleep(wait)

    def failed(msg):
        """Ошибка API: откат 5→10→20→40 с; шесть подряд — останавливаемся."""
        with lock:
            st["errs"] += 1
            n = st["errs"]
            if st["err"] is None:
                st["err"] = msg[:160]
        if n >= 6:
            abort.set()
        else:
            time.sleep(min(5 * 2 ** (n - 1), 40))

    def probe(key):
        if abort.is_set() or time.time() - t0 > budget:
            return key, None
        host, port = key
        hp = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        try:
            throttle()
            r = jget("/check-tcp?host=" + quote(hp, safe="[]:")
                     + "".join("&node=" + n for n in ru_nodes))
            rid = r.get("request_id")
            if not r.get("ok") or not rid:
                failed(f"ответ без request_id: {json.dumps(r, ensure_ascii=False)[:100]}")
                return key, None
            res = {}
            for _ in range(8):
                time.sleep(2.5)
                res = jget("/check-result/" + rid)
                if all(res.get(n) is not None for n in ru_nodes):
                    break
            ok = bad = 0
            for n in ru_nodes:
                v = res.get(n)
                first = v[0] if isinstance(v, list) and v else None
                if isinstance(first, dict):
                    if "time" in first:
                        ok += 1
                    elif "error" in first:
                        bad += 1
            with lock:
                st["errs"] = 0
            if ok:
                return key, True
            if bad >= min(2, len(ru_nodes)):
                return key, False
            return key, None
        except urllib.error.HTTPError as e:
            failed(f"HTTP {e.code}")
        except Exception as e:
            failed(f"{type(e).__name__}: {str(e)[:80]}")
        return key, None

    new_ok = new_bad = 0
    with ThreadPoolExecutor(workers) as ex:
        for k, v in ex.map(probe, order):
            if v is None:
                continue
            cache[f"{k[0]}:{k[1]}"] = {"v": v, "t": time.time()}
            if v:
                new_ok += 1
            else:
                new_bad += 1
    for s in servers:
        e = cache.get(key_of(s))
        if e and time.time() - e["t"] < RU_TTL:
            s["ru"] = e["v"]
    return summary(new_ok, new_bad, st["err"], aborted=abort.is_set(),
                   nodes=[n.split(".")[0] for n in ru_nodes])


def mask_link(ln):
    """Ссылка для отчёта об ошибках: без логина/UUID, не длиннее ~110 знаков."""
    scheme = ln.split("://", 1)[0] if "://" in ln else ""
    if scheme.lower() in ("vmess", "ssr"):
        return f"{scheme}://… ({len(ln)} симв.)"
    return re.sub(r"//[^@/\s]+@", "//***@", ln)[:110]


def write_sources_report(path, ctx):
    """sources_report.md — для человека: какой источник что дал и что не
    разобралось. Лежит в приватном репозитории рядом с sources.txt (там же его
    и правят: # в начале строки отключает источник)."""
    names, n = ctx["names"], len(ctx["names"])
    ru = ctx.get("ru")
    head = ("| # | Источник | Скачано | Не разобрано | Уникальных | "
            "Живых | Порт закрыт | Туннель не прошёл |")
    sep = "| --- | --- | --- | --- | --- | --- | --- | --- |"
    if ru:
        head += " Виден из РФ |"
        sep += " --- |"
    head += " Адрес в РФ (спасено) |"
    sep += " --- |"
    head += " Статус |"
    sep += " --- |"
    lines = [f"# Отчёт по источникам — {ctx['time']} МСК", "",
             "**Как убрать источник:** открой `sources.txt` в этом репозитории "
             "(кнопка ✏️), поставь `#` в начале его строки, сохрани — со "
             "следующего прогона источник не используется. Чтобы вернуть — "
             "убери `#`.", "",
             f"Всего скачано ссылок: **{ctx['links']}**, уникальных "
             f"серверов: **{ctx['unique']}**, рабочих: "
             f"**{ctx['final']}** (в основной подписке — лучшие "
             f"{BEST_N}), не разобрано: **{ctx['bad']}**.", "",
             head, sep]
    for i in range(n):
        dl = ctx["src_counts"][i] if i < len(ctx["src_counts"]) else 0
        uniq, alive_n = ctx["src_stats"].get(i, (0, 0))
        dp = ctx["drop_port_by"].get(i, 0)
        dd = ctx["drop_deep_by"].get(i, 0)
        nm = names[i] or f"источник #{i + 1}"
        trial = (ctx.get("src_trial") or [False] * n)[i]
        if trial:
            status = "🧪 пробный (не публикуется)"
            if alive_n >= 30 and uniq and alive_n / uniq >= 0.4:
                status += " ⭐ можно в основные: убрать [trial]"
        elif dl == 0:
            status = "⚠️ не скачался"
        elif uniq and alive_n / uniq < 0.05:
            status = "🪦 почти всё мёртвое"
        elif alive_n == 0:
            status = "🔁 всё уже есть в других"
        else:
            status = "✅"
        row = (f"| {i + 1} | {nm} | {dl} | {ctx['bad_by'].get(i, 0)} | "
               f"{uniq} | {alive_n} | {dp} | {dd} |")
        if ru:
            row += f" {ctx['ru_by'].get(i, 0)} |"
        row += (f" {ctx.get('ru_host_by', {}).get(i, 0)} "
                f"({ctx.get('resc_by', {}).get(i, 0)}) |")
        lines.append(row + f" {status} |")
    lines += ["", "«Уникальных» — серверы, которые источник принёс первым "
              "(дубли из других источников записаны на первый).", "",
              "«Адрес в РФ (спасено)» — серверы на российских IP; в скобках — "
              "сколько из них не прошли проверку из-за рубежа (российские "
              "серверы часто не пускают зарубежные адреса), но оставлены в "
              "подписке: их проверит балансировщик на вашем устройстве.", ""]
    if ru:
        lines += [f"**Виден из РФ:** есть результат у {ru['probed']} из "
                  f"{ru['total']} серверов (виден {ru['ok']}, не виден "
                  f"{ru['bad']}); в этом прогоне новых проверок "
                  f"{ru.get('new', 0)}, из кеша {ru.get('cached', 0)}. "
                  "Это TCP-проверка с российских узлов check-host.net, не "
                  "гарантия для мобильных сетей. Результаты копятся между "
                  "прогонами." + (f" Последняя ошибка API: `{ru['err']}`."
                                  if ru.get("err") else ""), ""]
    if ctx.get("svc_line"):
        lines += [ctx["svc_line"], ""]
    yt = ctx.get("yt_rows")
    if yt:
        lines += ["## YouTube: что показала проверка", "",
                  "«✨» — YouTube видит IP в России и реклама не отдаётся; "
                  "«чисто не РФ» — рекламы в ответе нет, но регион не Россия "
                  "(значка нет); «реклама» — реклама есть; «ошибка» — бот-"
                  "проверка или ролик не играет; «нет данных» — плеер не "
                  "отдан или проверка не дошла.", "",
                  "| Страна выхода | ✨ | чисто не РФ | реклама | ошибка | нет данных |",
                  "| --- | --- | --- | --- | --- | --- |"]
        lines += yt
        lines += ["", f"Регион по версии YouTube (топ): {ctx.get('yt_gl', '—')}", ""]
    bs = ctx["bad_samples"]
    lines += ["## Не разобрано", ""]
    if not bs:
        lines += ["Всё разобралось ✅", ""]
    else:
        lines += [f"Показаны первые {len(bs)} из {ctx['bad']}.", ""]
        for src, txt in bs:
            nm = names[src] if src < n and names[src] else f"#{src + 1}"
            lines.append(f"- {nm}: `{txt}`")
        lines.append("")
    lines += ["## Не попали в подписку", "",
              "Построчный список (причина · протокол · адрес · источник) — "
              "в файле `dropped.txt` рядом.", ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


# ----------------------------------------------------------------------------- watchdog

def watchdog_main(args):
    """Быстрая проверка только ⚡ Авто-выбора (режим --watchdog).

    Читает «⚡ Авто-выбор»-строку каждой подписки из *_plain.txt и проверяет
    её сервер (порт + настоящий туннель, короткий бюджет):
      все живы    -> выход 0: ничего не меняем, полный прогон не нужен;
      кто-то умер -> выход 10: workflow сразу запускает полный прогон, и ⚡
                     переезжает на следующий живой сервер с лучшим пингом
                     (переезд «умер — сразу поменяли»).
    Если ⚡-строки нет вообще (битые/пустые подписки) — тоже 10.
    """
    autos, broken, empty = {}, [], []
    for name in ("sub", "white", "black"):
        path = os.path.join(args.out_dir, name + "_plain.txt")
        if not os.path.exists(path):
            broken.append(name)
            continue
        uri, srv_lines = None, 0
        with open(path, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if "#⚡" in ln and LINK_RE.match(ln):
                    uri = ln
                elif LINK_RE.match(ln) and "info@127.0.0.1" not in ln:
                    srv_lines += 1
        if not srv_lines:
            empty.append(name)          # группа пустая — это норма
        elif uri is None:
            broken.append(name)         # серверы есть, а ⚡-строки нет — сломано
        else:
            autos[name] = uri
    if broken:
        log(f"[watchdog] нет ⚡-строки в подписках: {', '.join(broken)} "
            f"— нужен полный прогон")
        return 10
    if not autos:
        log("[watchdog] все группы пустые — нужен полный прогон")
        return 10

    bins = {"xray": os.path.join(args.bin_dir, "xray"),
            "singbox": os.path.join(args.bin_dir, "sing-box")}
    have = {e: b for e, b in bins.items() if os.path.exists(b)}
    if not have:
        log("[watchdog] нет бинарников — сверяю только порт")
    pool = PortPool(args.base_port, 4)
    lock = threading.Lock()
    dead = []
    for name, uri in autos.items():
        srv = parse_link(uri)
        alive, mark = False, uri.split("#", 1)[-1][:40]
        if not srv:
            alive = True  # не разобрали ссылку — не триггерим прогон зря
            mark += " (не разобрали, считаем живым)"
        elif tcp_check(srv["host"], srv["port"], args.port_timeout, {}, lock):
            if srv["engine"] and srv["engine"] in have:
                alive = deep_test(srv, have[srv["engine"]], srv["engine"],
                                  pool, args.watchdog_timeout, False, [0])
                mark += " · туннель " + (f"ок, {srv.get('ping')} ms"
                                         if alive else "не прошёл")
            else:
                alive = True  # движка нет — открытого порта достаточно
        else:
            mark += " · порт закрыт"
        log(f"[watchdog] {name}: {mark} -> {'ЖИВ' if alive else 'УМЕР'}")
        if not alive:
            dead.append(name)
    if not dead:
        log("[watchdog] ⚡ Авто-выбор жив во всех подписках — ничего не делаем")
        return 0
    log(f"[watchdog] ⚡ умер в подписках: {', '.join(dead)} — полный прогон")
    return 10


# ----------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="VPN server checker")
    ap.add_argument("--watchdog", action="store_true",
                    help="проверить только ⚡-серверы подписок; "
                         "выход 10 = кто-то умер, нужен полный прогон")
    ap.add_argument("--watchdog-timeout", type=float, default=12.0,
                    help="бюджет туннель-теста ⚡ в watchdog-режиме")
    ap.add_argument("--sources", default="sources.txt")
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--report", default="stats_report.md")
    ap.add_argument("--bin-dir", default="bin")
    ap.add_argument("--deep", action="store_true", help="этап 2: реальный тест")
    ap.add_argument("--no-deep", dest="deep", action="store_false")
    ap.add_argument("--port-timeout", type=float, default=8.0)
    ap.add_argument("--deep-timeout", type=float, default=18.0)
    ap.add_argument("--port-workers", type=int, default=200)
    ap.add_argument("--deep-workers", type=int, default=20)
    ap.add_argument("--base-port", type=int, default=20000)
    ap.add_argument("--limit", type=int, default=0, help="для отладки: не более N серверов")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()

    if args.watchdog:
        sys.exit(watchdog_main(args))

    t_start = time.time()

    # --- источники ---
    # формат строки: URL или URL :: Имя (имя попадает только во внутренний
    # отчёт stats_report.md, сам URL нигде не печатается — репо публичный)
    sources, src_names, src_white, src_trial = [], [], [], []
    with open(args.sources, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            url, _, name = ln.partition(" :: ")
            nm, wl, trial = source_flags(name.strip(), url.strip())
            sources.append(url.strip())
            src_names.append(nm)
            src_white.append(wl)
            src_trial.append(trial)
    log(f"[i] Источников в списке: {len(sources)}")

    def src_label(i):
        # имя источника в лог не печатаем: логи Actions у публичного репо
        # публичны, имена живут только в внутреннем отчёте (stats_report.md)
        return f"#{i + 1}"

    raw_links = []
    src_ok = 0
    src_counts = []
    for i, url in enumerate(sources):
        if url.startswith("file:"):
            try:
                with open(url[5:], encoding="utf-8") as f:
                    lines = links_from_body(f.read())
            except OSError:
                lines = []
            kind = "файл"
        else:
            lines = fetch_lines(url, src_no=i + 1)
            kind = "источник"
        if src_trial[i]:
            lines = lines[:TRIAL_MAX_LINKS]   # пробному источнику — не больше
        src_counts.append(len(lines))
        if lines:
            src_ok += 1
        else:
            log(f"  [!] {kind} {src_label(i)} не дал серверов")
        log(f"  [{i + 1}/{len(sources)}] {kind} {src_label(i)} -> "
            f"{len(lines)} ссылок")
        for ln in lines:
            raw_links.append((i, ln))
    log(f"[i] Всего ссылок скачано: {len(raw_links)}")
    empty = [src_label(i) for i, c in enumerate(src_counts) if c == 0]
    if empty:
        # имена/номера без URL: логи публичного репозитория видны всем
        log("[i] Не дали серверов: источники "
            + ", ".join(sorted(empty)))

    # --- парсинг + дедуп ---
    servers, seen, bad = [], set(), 0
    bad_by, bad_samples = Counter(), []
    for src, ln in raw_links:
        srv = parse_link(ln)
        if not srv:
            bad += 1
            bad_by[src] += 1
            if len(bad_samples) < 60:
                bad_samples.append((src, mask_link(ln)))
            continue
        if args.limit and len(seen) >= args.limit:
            break
        k = srv_key(srv)
        if k in seen:
            continue
        seen.add(k)
        srv["src"] = src
        srv["wl_src"] = src_white[src]
        srv["trial"] = src_trial[src]
        servers.append(srv)
    log(f"[i] Уникальных серверов: {len(servers)}"
        + (f" (нераспознано: {bad})" if bad else ""))

    if not servers:
        log("[!] Ни одного сервера — проверяй sources.txt")
        return

    # --- этап 1: порты ---
    log(f"[Этап 1] Проверка портов: {len(servers)} серверов, "
        f"{args.port_workers} потоков, таймаут {args.port_timeout}s")
    cache, lock = {}, threading.Lock()
    done = 0
    with ThreadPoolExecutor(args.port_workers) as ex:
        futs = {ex.submit(tcp_check, s["host"], s["port"], args.port_timeout,
                          cache, lock): s for s in servers}
        for fut in as_completed(futs):
            s = futs[fut]
            if fut.result():
                s["port_ok"] = True
            done += 1
            if done % 250 == 0:
                log(f"  … {done}/{len(servers)}")
    port_alive = [s for s in servers if s.get("port_ok")]
    log(f"[Этап 1] Порт открыт: {len(port_alive)}/{len(servers)}")

    # --- этап 2: реальный тест ---
    deep_list = [s for s in port_alive if s["engine"]]
    port_only = [s for s in port_alive if not s["engine"]]
    for s in port_only:
        s["alive"] = True
    deep_ok = 0
    if args.deep and deep_list:
        bins = {"xray": os.path.join(args.bin_dir, "xray"),
                "singbox": os.path.join(args.bin_dir, "sing-box")}
        missing = [e for e, b in bins.items() if not os.path.exists(b)]
        if missing:
            log(f"[!] Нет бинарников {missing} — эти протоколы пойдут только по порту")
            for s in deep_list:
                if s["engine"] in missing:
                    s["engine"], s["alive"] = None, True
            deep_list = [s for s in port_alive if s["engine"]]
        if deep_list:
            log(f"[Этап 2] Реальный тест: {len(deep_list)} серверов "
                f"({args.deep_workers} потоков, бюджет {args.deep_timeout}s)")
            pool = PortPool(args.base_port, args.deep_workers + 4)
            done = 0
            dbg = [0]
            with ThreadPoolExecutor(args.deep_workers) as ex:
                futs = {ex.submit(deep_test, s, bins[s["engine"]], s["engine"],
                                  pool, args.deep_timeout, args.debug, dbg): s
                        for s in deep_list}
                for fut in as_completed(futs):
                    s = futs[fut]
                    if fut.result():
                        s["alive"] = True
                        deep_ok += 1
                    done += 1
                    if done % 25 == 0 or done == len(deep_list):
                        log(f"  … {done}/{len(deep_list)} (живых: {deep_ok})")
    elif not args.deep:
        log("[i] Этап 2 выключен (--no-deep): берём все с открытым портом")
        for s in deep_list:
            s["alive"] = True

    # --- проверка из России (агент на ПК): настоящая, если свежая ---
    agent_stats = None
    ag = load_ru_agent(os.path.join(args.out_dir, "ru_agent.json"))
    if ag:
        n_ok, n_bad = apply_ru_agent(servers, ag)
        v = rescue_verified(servers) if args.deep else 0
        agent_stats = {"ok": n_ok, "bad": n_bad, "verified": v,
                       "age_h": round((time.time() - ag["t"]) / 3600, 1)}
        log(f"[i] Агент (проверка из РФ, {agent_stats['age_h']} ч назад): "
            f"работает {n_ok}, не работает {n_bad}, возвращено в подписку {v}")
    else:
        log("[i] Агент проверки из РФ: свежих данных нет — работаю без них")

    # --- серверы в России: не отбрасывать за то, что из-за рубежа не видны ---
    ru_ranges = load_ru_ranges()
    rescued = 0
    if ru_ranges:
        try:
            n_ru = mark_ru_hosted(servers, ru_ranges)
            if args.deep:
                rescued = rescue_ru_hosted(servers, ru_ranges)
            log(f"[i] Серверов с российским адресом: {n_ru}; спасено от "
                f"отбраковки (не проверены из-за рубежа): {rescued}")
        except Exception as e:
            log(f"[!] Определение серверов в России упало, пропускаю: "
                f"{type(e).__name__}: {e}")

    # --- итоги ---
    alive = [s for s in servers if s["alive"] and not s.get("trial")]
    log(f"[i] Итог в подписке: {len(alive)} серверов "
        f"(реальный тест: {deep_ok}, только порт: {len(port_only)}, "
        f"спасено в РФ: {rescued})")

    # --- виден ли из России (мягко: сбой = «не знаем», ничего не удаляем) ---
    ru_stats = None
    ru_cache_prev = {}
    try:
        with open(os.path.join(args.out_dir, "state.json"), encoding="utf-8") as f:
            ru_cache_prev = json.load(f).get("ru") or {}
    except Exception:
        ru_cache_prev = {}
    # check-host даёт мало пользы (96% «видны», а у пользователя работает
    # единицы) и часто режется 429: оставлен как опция, RU_PROBE=1 включает
    if os.environ.get("RU_PROBE", "0") == "1" and alive:
        try:
            ru_stats = ru_probe(alive, cache=ru_cache_prev)
        except Exception as e:
            log(f"[!] RU-проверка упала, пропускаю: {type(e).__name__}: {e}")

    # --- история: сколько прогонов подряд сервер жив; мёртвые источники ---
    state_file = os.path.join(args.out_dir, "state.json")
    prev_state = {}
    try:
        with open(state_file, encoding="utf-8") as f:
            prev_state = json.load(f)
    except Exception:
        prev_state = {}
    prev_final = int(prev_state.get("final", 0) or 0)
    hist_prev = prev_state.get("hist") or {}
    new_hist, alive_keys = {}, set()
    for s in alive:
        k = f"{s['host']}:{s['port']}"
        alive_keys.add(k)
        s["streak"] = int((hist_prev.get(k) or {}).get("streak", 0)) + 1
        new_hist[k] = {"streak": s["streak"], "miss": 0}
    for k, h in hist_prev.items():
        if k not in alive_keys and int(h.get("miss", 0)) + 1 < 6:
            new_hist[k] = {"streak": 0, "miss": int(h.get("miss", 0)) + 1}

    src_prev = prev_state.get("src") or {}
    src_new, to_disable = dict(src_prev), []
    tot_by, alive_by = Counter(), Counter()
    for s in servers:
        tot_by[s["src"]] += 1
        alive_by[s["src"]] += 1 if s["alive"] else 0
    # если не скачался НИ ОДИН источник — это сбой сети раннера, не вина источников
    if args.deep and any(c > 0 for c in src_counts):
        for i, nm in enumerate(src_names):
            if not nm:
                continue
            dl = src_counts[i] if i < len(src_counts) else 0
            uniq, al = tot_by.get(i, 0), alive_by.get(i, 0)
            dead = dl == 0 or (uniq >= 15 and al / uniq < 0.10) \
                or (src_trial[i] and uniq < 5)
            src_new[nm] = int(src_prev.get(nm, 0)) + 1 if dead else 0
            # локальные файлы (личные снимки) сами не отключаем
            if src_new[nm] >= SRC_DEAD_RUNS and not sources[i].startswith("file:"):
                to_disable.append(nm)
    dis_path = os.path.join(args.out_dir, "sources_disable.txt")
    if to_disable:
        with open(dis_path, "w", encoding="utf-8") as f:
            f.write("\n".join(to_disable) + "\n")
        log(f"[!] Мёртвых источников ({SRC_DEAD_RUNS}+ прогонов подряд): "
            f"{len(to_disable)} — будут отключены (имена только в приватном отчёте)")
    elif os.path.exists(dis_path):
        os.unlink(dis_path)

    # --- кто не попал в подписку (локальный отчёт; в публичный репозиторий
    #     НЕ публикуется — в логах только счётчики) ---
    drop_port = drop_deep = 0
    dropped_lines = []
    for s in servers:
        if s["alive"]:
            continue
        if not s.get("port_ok"):
            reason, drop_port = "порт закрыт", drop_port + 1
        else:
            reason, drop_deep = "туннель не прошёл", drop_deep + 1
        dropped_lines.append(f"{reason} | {s['proto']} | {s['host']}:{s['port']}"
                             f" | источник #{(s.get('src') or 0) + 1}")
    with open(os.path.join(args.out_dir, "dropped.txt"), "w",
              encoding="utf-8") as f:
        f.write(f"# Серверы, НЕ попавшие в подписку "
                f"({time.strftime('%Y-%m-%d %H:%M', time.gmtime())} UTC)\n")
        f.write("# формат: причина | протокол | host:port | номер источника\n")
        if dropped_lines:
            f.write("\n".join(dropped_lines[:500]) + "\n")
            if len(dropped_lines) > 500:
                f.write(f"# … и ещё {len(dropped_lines) - 500} строк\n")
    log(f"[i] Не попали в подписку: порт закрыт {drop_port}, "
        f"туннель не прошёл {drop_deep}")

    # --- классификация Белый/ЧС + гео + имена DangerVPN ---
    for s in alive:
        s["cat"] = classify(s)
    white = [s for s in alive if s["cat"] == "white"]
    black = [s for s in alive if s["cat"] == "black"]
    log(f"[i] Категории: «Белый» {len(white)}, «ЧС» {len(black)}")

    geo = geo_lookup(sorted({s["host"] for s in alive}),
                     os.path.join(args.out_dir, GEO_CACHE))

    # --- подписки ---
    #
    # sub / white / black — JSON-массивы (см. json_subscription): первым
    # элементом профиль «DangerVPN 🚀» — конфиг со всеми серверами подписки
    # и живым балансировщиком, за ним по конфигу на каждый сервер. Имя и
    # описание (время обновления по МСК, «обновление каждые 3 часа»,
    # расшифровка ✨) — у первого профиля (remarks + meta.serverDescription).
    # sub_plain.txt / white_plain.txt / black_plain.txt (+ *_base64.txt) —
    # те же серверы списком ссылок. В списке ссылок живой балансировщик
    # невозможен, поэтому первой там идёт «⚡ Авто-выбор» — сервер с лучшим
    # пингом прогона (за границей). Название и описание подписки — в
    # заголовках profile-title/announce в начале файла (см. prof_meta);
    # в описании только время обновления, период и расшифровка ✨ — страны
    # и динамика серверов (+N/-M) лежат в README репозитория, в подписке
    # их нет.
    msk = time.strftime("%d.%m.%Y %H:%M", time.gmtime(time.time() + 3 * 3600))

    def auto_uri_for(group):
        """Ссылка на самый быстрый сервер группы под именем «⚡ Авто-выбор».

        Для списка ссылок: живой балансировщик туда не вставить, поэтому
        «Авто-выбор» там — один сервер. Берём его из тех же серверов, что
        входят в JSON-авто-выбор (vless/trojan с REALITY/TLS, замаскированные
        под обычный HTTPS): голые ss на сырых IP из России часто недоступны,
        даже если из-за рубежа они пингуются лучше всех. Если таких нет —
        просто самый быстрый из живых.
        """
        cands = [s for s in group
                 if json_outbound(s.get("out")) and s.get("ping")]
        cands = [s for s in cands if s.get("ru") is not False] or cands
        if not cands:
            cands = [s for s in group if s.get("ping")] or list(group)
        if not cands:
            return None
        best = max(cands, key=pick_score)
        # это ОДИН сервер, а не авто-выбор: живой балансировщик есть только
        # в JSON-подписках (sub/white/black), в списке ссылок его не бывает
        label = "⚡ Авто-выбор"
        return set_uri_name(best["uri"], label)

    def prof_meta(brand, kind="sub"):
        """Служебные заголовки текстовой подписки (Happ, v2rayNG, Hiddify,
        Streisand): название и описание. raw.githubusercontent — статический
        хост и не отдаёт HTTP-заголовки profile-title/announce, поэтому
        клиенты читают их из комментариев в теле текстовой подписки; в
        base64-варианте они оказываются внутри кода. В описании — только
        время обновления, период и расшифровка ✨ (sub_description)."""
        def b64(s):
            return base64.b64encode(s.encode()).decode("ascii")
        return "\n".join([
            f"#profile-title: base64:{b64(brand)}",
            "#profile-update-interval: 3",
            "#profile-web-page-url: "
            "https://github.com/dangerden41k/vpn-checker",
            "#announce: base64:" + b64(announce_text(msk, kind)),
        ])

    def write_subs(name, group, brand):
        # одинаковые имена внутри одного файла различаем номером:
        # «🇩🇪 Германия — Франкфурт», «… — Франкфурт 2», «… — Франкфурт 3»
        # (set_uri_name знает, куда имя писать: fragment или внутрь base64)
        srv_uris = [set_uri_name(s["uri"], n) if n != s["name"] else s["uri"]
                    for s, n in zip(group, numbered_names(group))]
        # никаких псевдо-серверов с инфо-строками: в клиенте только
        # настоящие серверы; время обновления и расшифровка ✨ — в описании
        # подписки (announce), страны и динамика (+N/-M) — в README
        auto = auto_uri_for(group)
        uris = ([auto] if auto else []) + srv_uris
        plain = prof_meta(brand, name) + "\n\n" + "\n".join(uris) + "\n"
        with open(os.path.join(args.out_dir, name + "_plain.txt"), "w",
                  encoding="utf-8") as f:
            f.write(plain)
        with open(os.path.join(args.out_dir, name + "_base64.txt"), "w",
                  encoding="utf-8") as f:
            f.write(base64.b64encode(plain.encode()).decode("ascii"))

    os.makedirs(args.out_dir, exist_ok=True)

    # --- динамика: кто умер и кто появился с прошлого прогона ---
    # state.json хранит хосты живого набора с прошлого раза; разница
    # попадает в README (блок «Последний прогон»), а смена набора и есть
    # «замена умерших». Считаем ДО записи подписок.
    state_path = os.path.join(args.out_dir, "state.json")
    prev_hosts, first_run = set(), True
    if os.path.exists(state_path):
        try:
            with open(state_path, encoding="utf-8") as f:
                prev_hosts = set(json.load(f).get("hosts") or [])
                first_run = False
        except Exception:
            prev_hosts, first_run = set(), True
    cur_hosts = {s["host"] for s in alive}
    died = prev_hosts - cur_hosts
    fresh = cur_hosts - prev_hosts
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump({"hosts": sorted(cur_hosts),
                   "hist": new_hist, "src": src_new,
                   "final": len(alive),
                   "ru": (ru_stats or {}).get("cache", ru_cache_prev),
                   "t": time.strftime("%Y-%m-%d %H:%M", time.gmtime())}, f)
    log(f"[i] Динамика: умерло {len(died)}, новых {len(fresh)} "
        f"({len(prev_hosts)} → {len(cur_hosts)})")

    def eff_geo(s):
        """Гео сервера для имён/сортировки/счётчиков: реальный выход
        туннеля (deep-этап, ipwho.is через туннель) или, если выход
        определить не удалось, гео-база по адресу сервера."""
        return s.get("exit") or geo.get(s["host"]) or {}

    # сортировка: страны по алфавиту (по русскому названию), внутри — по городу
    def sort_key(s):
        eg = eff_geo(s)
        return (eg.get("c") or "яя", eg.get("ct") or "", s["host"], s["port"])

    white.sort(key=sort_key)
    black.sort(key=sort_key)
    for i, s in enumerate(white, 1):
        relabel(s, "white", i, geo)
    for i, s in enumerate(black, 1):
        relabel(s, "black", i, geo)
    # общий sub: сначала весь «Белый», за ним «ЧС» — обе группы уже отсортированы
    alive[:] = white + black
    # основные подписки — лучшие BEST_N (иначе тысячи строк, 700+ КБ JSON и
    # «Нидерланды — Амстердам 82»); все рабочие — отдельным списком all_*
    featured = select_best(alive)
    # защита публикации: при резком провале проверки не затираем хорошую
    # подписку плохой — workflow видит publish_blocked.txt и не коммитит
    blocked = None
    if args.deep:
        if prev_final >= 100 and len(alive) < prev_final * 0.5:
            blocked = f"рабочих серверов {len(alive)} (прошлый раз {prev_final})"
        elif len(featured) < 50:
            blocked = f"в основной подписке только {len(featured)} серверов"
    block_path = os.path.join(args.out_dir, "publish_blocked.txt")
    if blocked:
        with open(block_path, "w", encoding="utf-8") as f:
            f.write(blocked + "\n")
        log(f"[!] ПУБЛИКАЦИЯ ЗАБЛОКИРОВАНА защитой: {blocked}")
    elif os.path.exists(block_path):
        os.unlink(block_path)
    try:
        with open(os.path.join(args.out_dir, "agent_targets.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(build_agent_targets(servers)) + "\n")
    except Exception as e:
        log(f"[!] agent_targets.txt не записан: {type(e).__name__}: {e}")
    # база для защиты: при блокировке прошлое значение не затираем
    try:
        with open(os.path.join(args.out_dir, "state.json"), encoding="utf-8") as f:
            _st = json.load(f)
        _st["final"] = prev_final if blocked else len(alive)
        with open(os.path.join(args.out_dir, "state.json"), "w", encoding="utf-8") as f:
            json.dump(_st, f)
    except Exception:
        pass
    # Списки ссылок (plain/base64) — ВСЕ рабочие серверы: отбор «лучших» убрал
    # у людей нужные серверы (в т.ч. из «Белого»). Ограничение по лучшим —
    # только для JSON-профиля (авто-выбор на телефоне не потянет сотни нод).
    f_white = select_best(white)
    f_black = select_best(black)
    log(f"[i] Списки: все рабочие серверы ({len(alive)}); в JSON-профиле — "
        f"лучшие: основной {len(featured)}, белый {len(f_white)}, чёрный {len(f_black)}")
    write_subs("sub", alive, "DangerVPN 🚀")
    write_subs("white", white, "DangerVPN БС 🤍")
    write_subs("black", black, "DangerVPN ЧС 🖤")
    write_subs("all", alive, "DangerVPN · все серверы")

    for fname, group, name in (
            ("sub", featured, "DangerVPN 🚀"),
            ("white", f_white, "DangerVPN БС 🤍"),
            ("black", f_black, "DangerVPN ЧС 🖤")):
        entries = json_subscription(group, name, msk)
        with open(os.path.join(args.out_dir, fname), "w",
                  encoding="utf-8") as f:
            # компактно: подписка качается клиентом с ограничением по времени
            json.dump(entries, f, ensure_ascii=False, separators=(",", ":"))
        n_auto = len(entries[0]["outbounds"]) - 2 if entries else 0
        log(f"[i] {fname}: авто-выбор из {n_auto} серверов + "
            f"{len(entries) - 1} отдельных конфигов")

    # запасной вариант: только авто-выбор, одним конфигом (та же нода, что
    # первым элементом лежит в подписке)
    wrote_auto = []
    for fname, group, name in (
            ("sub_auto", featured, "DangerVPN 🚀"),
            ("white_auto", f_white, "DangerVPN БС 🤍"),
            ("black_auto", f_black, "DangerVPN ЧС 🖤")):
        nodes = auto_nodes(group)
        if not nodes:
            log(f"[!] {fname}: нет подходящих серверов — файл не обновлён")
            continue
        with open(os.path.join(args.out_dir, fname), "w",
                  encoding="utf-8") as f:
            json.dump(auto_config(nodes, AUTO_NAME,
                                  description=sub_description(msk)),
                      f, ensure_ascii=False, indent=1)
        wrote_auto.append(f"{fname} ({len(nodes)})")
    if wrote_auto:
        log("[i] Авто-выбор отдельным конфигом (запас): "
            + ", ".join(wrote_auto))

    log("[i] Записано: sub/white/black (JSON: авто-выбор + конфиги "
        "серверов), sub_auto/white_auto/black_auto, *_plain.txt, "
        "*_base64.txt, dropped.txt; внутренний отчёт: stats_report.md")

    # --- статистика: приватный отчёт + блок «Последний прогон» в README ---
    src_stats = {}
    for s in servers:
        t, a = src_stats.get(s["src"], (0, 0))
        src_stats[s["src"]] = (t + 1, a + (1 if s["alive"] else 0))
    stats = {
        # время прогона по МСК (UTC+3): пользователь ориентируется по Москве
        "time": time.strftime("%d.%m.%Y %H:%M", time.gmtime(time.time() + 3 * 3600)),
        "src_ok": src_ok, "src_total": len(sources),
        "links": len(raw_links), "unique": len(servers),
        "src_names": src_names, "src_counts": src_counts,
        "src_stats": src_stats,
        "drop_port": drop_port, "drop_deep": drop_deep, "bad": bad,
        "port_ok": len(port_alive), "deep_ok": deep_ok,
        "port_only_ok": len(port_only), "final": len(alive),
        "white": len(white), "black": len(black),
        "proto": Counter(s["proto"] for s in servers),
        "proto_alive": Counter(s["proto"] for s in alive if s["proto"]),
        "proto_white": Counter(s["proto"] for s in white if s["proto"]),
        "proto_black": Counter(s["proto"] for s in black if s["proto"]),
        "countries": Counter(
            (eff_geo(s).get("f", "") + " " + eff_geo(s).get("c", "")).strip()
            for s in alive if eff_geo(s).get("c")),
        "died": len(died), "fresh": len(fresh),
        "prev_alive": len(prev_hosts), "first_run": first_run,
        "yt_clean": sum(1 for s in alive if s.get("yt") == "clean"),
        "ru": ru_stats,
        "featured": len(featured),
        "ru_hosted": sum(1 for s in alive if s.get("ru_hosted")),
        "agent": agent_stats,
        "rescued": rescued,
    }
    report_path = os.path.join(args.out_dir, args.report)
    write_report(report_path, stats)

    drop_port_by, drop_deep_by, ru_by = Counter(), Counter(), Counter()
    for s in servers:
        if s["alive"]:
            if s.get("ru") is True:
                ru_by[s["src"]] += 1
        elif not s.get("port_ok"):
            drop_port_by[s["src"]] += 1
        else:
            drop_deep_by[s["src"]] += 1
    ru_host_by, resc_by = Counter(), Counter()
    for s in servers:
        if s["alive"] and s.get("ru_hosted"):
            ru_host_by[s["src"]] += 1
        if s.get("rescued"):
            resc_by[s["src"]] += 1
    yt_tab, gl_cnt = {}, Counter()
    for s in alive:
        c_name = (s.get("exit") or geo.get(s["host"]) or {}).get("c") or "?"
        row = yt_tab.setdefault(c_name, Counter())
        v = s.get("yt")
        row[{"clean": "clean", "geo": "geo", "ads": "ads", "fail": "fail"}.get(v, "none")] += 1
        if s.get("yt_gl"):
            gl_cnt[s["yt_gl"]] += 1
    yt_rows = [f"| {n} | {r['clean']} | {r['geo']} | {r['ads']} | {r['fail']} | {r['none']} |"
               for n, r in sorted(yt_tab.items(), key=lambda kv: -sum(kv[1].values()))[:14]]
    yt_gl = ", ".join(f"{k} {v}" for k, v in gl_cnt.most_common(10)) or "не определён ни у одного"
    tested = [s for s in alive if s.get("svc")]
    svc_line = ""
    if tested:
        cnt = lambda k: sum(1 for s in tested if s["svc"].get(k) is True)
        svc_line = (f"**Доступ через туннель** (проверено {len(tested)} серверов): "
                    f"Google {cnt('google')}, Telegram {cnt('tg')}, "
                    f"ИИ (OpenAI) {cnt('ai')}.")
    try:
        write_sources_report(
            os.path.join(args.out_dir, "sources_report.md"),
            {"time": stats["time"], "names": src_names,
             "src_counts": src_counts, "src_stats": src_stats,
             "links": len(raw_links), "unique": len(servers),
             "final": len(alive), "bad": bad, "bad_by": bad_by,
             "bad_samples": bad_samples, "drop_port_by": drop_port_by,
             "drop_deep_by": drop_deep_by, "ru": ru_stats, "ru_by": ru_by,
             "yt_rows": yt_rows, "yt_gl": yt_gl,
             "ru_host_by": ru_host_by, "resc_by": resc_by, "svc_line": svc_line,
             "src_trial": src_trial})
    except Exception as e:
        log(f"[!] sources_report.md не записан: {type(e).__name__}: {e}")

    # Публичный README: обновляем только блок «Последний прогон» между
    # маркерами stats:start/stats:end; блок живёт в самом низу README,
    # статические разделы (какие ссылки, что такое Белый/ЧС) лежат выше
    # и правятся руками.
    def write_readme(path, st):
        # все страны — полной таблицей: страна и сколько её серверов
        ctry = sorted(st["countries"].items(), key=lambda kv: (-kv[1], kv[0]))
        rows = "\n".join(f"| {name} | {n} |" for name, n in ctry)
        if st["first_run"]:
            dyn = "первый прогон"
        else:
            dyn = f"появилось новых **+{st['fresh']}**, пропало **{st['died']}**"
        block = "\n".join([
            "<!-- stats:start -->",
            "## 📊 Последний прогон",
            "",
            f"- 🕒 {st['time']} МСК · серверов в подписке **{st['final']}** "
            f"({dyn}); в JSON-профиле (авто-выбор) — лучшие **{st['featured']}**",
            f"- 🤍 «Белый»: **{st['white']}** · 🖤 «ЧС»: **{st['black']}**",
            f"- ✨ YouTube без рекламы: **{st['yt_clean']}**",
        ] + ([f"- 🇷🇺 Проверено с российской сети: **{st['agent']['ok'] + st['agent']['bad']}**, "
              f"работает **{st['agent']['ok']}**"] if st.get("agent") else []) + \
        ([f"- 🇷🇺 Серверов на российских адресах: **{st['ru_hosted']}** "
              f"(из них не проверено из-за рубежа: {st['rescued']})"]
             if st.get("ru_hosted") else []) + ([f"- 🇷🇺 Виден с российских узлов: **{st['ru']['ok']}** из "
              f"{st['ru']['probed']} проверенных"] if st.get("ru") else []) + [
            "",
            "| Страна | Рабочих серверов |",
            "| --- | --- |",
            rows,
            "",

            "<!-- stats:end -->",
        ])
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                text = f.read()
            text = re.sub(r"<!-- stats:start -->.*?<!-- stats:end -->\n?",
                          "", text, flags=re.S)
        else:
            text = ("# DangerVPN 🚀\n\nАвтоматическая VPN-подписка: серверы "
                    "проверяются сами каждые 3 часа.\n")
        # блок «Последний прогон» — в самом низу README
        text = text.rstrip("\n") + "\n\n" + block + "\n"
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    readme_path = os.path.join(args.out_dir, "README.md")
    write_readme(readme_path, stats)
    log(f"[i] Внутренний отчёт: {report_path} (уходит в приватный репозиторий)")
    log(f"[i] README: обновлён блок «Последний прогон» ({readme_path})")
    log(f"[i] Готово за {time.time() - t_start:.0f}s")


if __name__ == "__main__":
    main()
