"""Sürüm karşılaştırma yardımcıları.

Farklı ürünlerin sürüm biçimlerini (8.1.29, 10.0.17763.5329, 2.4.49,
1.1.1k, 7.0u3, 8.0rc1 ...) makul bir şekilde karşılaştırır.
"""
from __future__ import annotations

import re
from functools import total_ordering

# Ön sürüm (pre-release) etiketleri: normal sürümden küçük sayılır.
_PRE = {"dev": -4, "alpha": -3, "beta": -2, "pre": -1, "preview": -1, "rc": -1}
_SINGLE_PRE = {"a": -3, "b": -2}

_TOKEN_RE = re.compile(r"\d+|[a-z]+")


def _tokens(v: str):
    v = (v or "").strip().lower()
    v = re.sub(r"^v(?=\d)", "", v)
    raw = _TOKEN_RE.findall(v)
    out = []
    for i, p in enumerate(raw):
        if p.isdigit():
            out.append((1, int(p), ""))
        elif p in _PRE:
            out.append((0, _PRE[p], p))
        elif p in _SINGLE_PRE and i + 1 < len(raw) and raw[i + 1].isdigit():
            # 1.0a1 / 1.0b2 -> alpha/beta. (1.1.1a gibi tek harf ise yama sayılır)
            out.append((0, _SINGLE_PRE[p], p))
        else:
            # 7.0u3, 1.1.1k, 9.4p1 -> sürüm sonrası ekler: sürümden büyük
            out.append((2, 0, p))
    return out


_PAD = (1, 0, "")


def compare(a: str, b: str) -> int:
    """a<b -> -1, a==b -> 0, a>b -> 1"""
    ta, tb = _tokens(a), _tokens(b)
    n = max(len(ta), len(tb))
    for i in range(n):
        x = ta[i] if i < len(ta) else _PAD
        y = tb[i] if i < len(tb) else _PAD
        if x != y:
            return -1 if x < y else 1
    return 0


@total_ordering
class Version:
    def __init__(self, s: str):
        self.s = s

    def __eq__(self, other):
        return compare(self.s, str(other)) == 0

    def __lt__(self, other):
        return compare(self.s, str(other)) < 0

    def __str__(self):
        return self.s

    def __repr__(self):
        return f"Version({self.s!r})"


def is_valid(v: str | None) -> bool:
    return bool(v) and v not in ("*", "-") and bool(re.search(r"\d", v))


def in_range(version: str, start_incl=None, start_excl=None, end_incl=None, end_excl=None) -> bool:
    if start_incl and compare(version, start_incl) < 0:
        return False
    if start_excl and compare(version, start_excl) <= 0:
        return False
    if end_incl and compare(version, end_incl) > 0:
        return False
    if end_excl and compare(version, end_excl) >= 0:
        return False
    return True


_UPDATE_RE = re.compile(r"^\s*(\d[\d.]*?)\s*(?:u|update|-update|\s)\s*_?(\d+[a-z]?)\s*$", re.I)


def split_update(version: str):
    """'8.0 U2c' -> ('8.0', 'update2c'); '7.0u3' -> ('7.0', 'update3').

    vCenter / ESXi gibi NVD'de "update" alanı ayrı tutulan ürünler için.
    """
    if not version:
        return version, None
    m = _UPDATE_RE.match(version)
    if m:
        return m.group(1).rstrip("."), "update" + m.group(2).lower()
    return version.strip(), None


def normalize_update(u: str | None) -> str | None:
    if u is None:
        return None
    u = u.strip().lower().replace("_", "").replace(" ", "")
    if u.startswith("u") and not u.startswith("update") and u[1:2].isdigit():
        u = "update" + u[1:]
    return u
