#!/usr/bin/env python3
"""Закомментировать в sources.txt источники, которые check.py признал мёртвыми.

Использование: disable_sources.py <sources.txt> <sources_disable.txt>

В sources_disable.txt — имена источников (по одному в строке). Строка
источника «адрес :: Имя» превращается в «# адрес :: Имя», а строкой выше
остаётся пометка с датой. Вернуть источник: убрать «# » у строки с адресом.
"""
import sys
import time


def main(src_path, names_path):
    with open(names_path, encoding="utf-8") as f:
        names = {ln.strip() for ln in f if ln.strip()}
    with open(src_path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    today = time.strftime("%d.%m.%Y", time.gmtime())
    out, hit = [], []
    for ln in lines:
        st = ln.strip()
        if st and not st.startswith("#"):
            name = st.partition(" :: ")[2].strip()
            if name in names:
                out.append(f"# [авто-отключён {today}: источник мёртв несколько "
                           "прогонов подряд; вернуть — убрать «# » ниже]")
                out.append("# " + st)
                hit.append(name)
                continue
        out.append(ln)
    if hit:
        with open(src_path, "w", encoding="utf-8") as f:
            f.write("\n".join(out))
    print("отключено:", ", ".join(hit) if hit else "ничего")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
