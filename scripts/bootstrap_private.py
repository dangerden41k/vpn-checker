#!/usr/bin/env python3
"""Первичное наполнение приватного хранилища из старой служебной ветки.

Использование: bootstrap_private.py <папка приватного репо>

В папку уже скопированы все файлы старой ветки (sources.txt, state.json и
прочие). Источник, который лежал ссылкой на файл в этом же репозитории
(личный снимок), превращается в локальный файл snapshot.txt рядом с
sources.txt: публичной ссылки на него больше нет.
"""
import os
import re
import sys

OWN = re.compile(r"\s*https://raw\.githubusercontent\.com/dangerden41k/vpn-checker/[^/]+/(\S+)")


def main(priv):
    src = os.path.join(priv, "sources.txt")
    out = ["# ПРИВАТНО. Список источников — по одному на строку: адрес :: Имя.",
           "# Строка, начинающаяся с #, отключена. Вернуть источник — убери «# » перед адресом.",
           "# Имя видно только здесь и в приватном отчёте sources_report.md.", ""]
    with open(src, encoding="utf-8") as f:
        lines = f.read().split("\n")
    for ln in lines:
        if ln.startswith("# Список источников") or ln.startswith("# После «::»") \
                or ln.startswith("# Строки, начинающиеся") or ln.startswith("# ПРИВАТНО"):
            continue
        m = OWN.match(ln)
        if m and not ln.lstrip().startswith("#"):
            name = ln.split(" :: ", 1)[1].strip() if " :: " in ln else "Личный снимок"
            fn = os.path.join(priv, m.group(1))
            if os.path.isfile(fn):
                os.replace(fn, os.path.join(priv, "snapshot.txt"))
                ln = f"file:snapshot.txt :: {name}"
        out.append(ln)
    while len(out) > 4 and out[4] == "":
        out.pop(4)
    with open(src, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    with open(os.path.join(priv, "README.md"), "w", encoding="utf-8") as f:
        f.write("# vpn-checker-private\n\nПриватные данные проекта: источники, состояние, отчёты.\n"
                "Файлы обновляет публичный репозиторий через секрет `PRIVATE_PAT`. "
                "Не делай этот репозиторий публичным.\n")


if __name__ == "__main__":
    main(sys.argv[1])
