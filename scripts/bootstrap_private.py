#!/usr/bin/env python3
"""Первичное наполнение приватного хранилища из старой служебной ветки.

Использование: bootstrap_private.py <папка приватного репо> <sources.txt старый>

Копирует список источников в приватное хранилище. Источник, который лежал
ссылкой на файл в этом же репозитории (личный снимок), превращается в
локальный файл snapshot.txt рядом с sources.txt: публичной ссылки на него
больше нет.
"""
import re
import sys


def main(priv_dir, old_sources):
    out = ["# ПРИВАТНО. Список источников — по одному на строку: адрес :: Имя.",
           "# Строка, начинающаяся с #, отключена. Вернуть источник — убери «# » перед адресом.",
           "# Имя видно только здесь и во внутреннем отчёте sources_report.md.", ""]
    with open(old_sources, encoding="utf-8") as f:
        for ln in f.read().split("\n"):
            if ln.startswith("# Список источников") or ln.startswith("# После «::»") \
                    or ln.startswith("# Строки, начинающиеся"):
                continue
            if re.match(r"\s*https://raw\.githubusercontent\.com/dangerden41k/vpn-checker/", ln):
                ln = "file:snapshot.txt :: Личный снимок"
            out.append(ln)
    while len(out) > 4 and out[4] == "":
        out.pop(4)
    with open(f"{priv_dir}/sources.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    with open(f"{priv_dir}/README.md", "w", encoding="utf-8") as f:
        f.write("# vpn-checker-private\n\nПриватные данные проекта: источники, состояние, отчёты.\n"
                "Файлы обновляет публичный репозиторий через секрет `PRIVATE_PAT`. "
                "Не делай этот репозиторий публичным.\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
