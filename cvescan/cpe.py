"""CPE 2.3 ayrıştırma ve NVD cpeMatch kriterlerinin envanter bileşenleriyle eşleştirilmesi."""
from __future__ import annotations

from . import versions as V

FIELDS = ["part", "vendor", "product", "version", "update", "edition", "language",
          "sw_edition", "target_sw", "target_hw", "other"]


def _split(s: str):
    parts, cur, esc = [], [], False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def parse(cpe: str) -> dict:
    p = _split(cpe.strip())
    if len(p) < 5 or p[0] != "cpe":
        raise ValueError(f"Geçersiz CPE: {cpe}")
    vals = p[2:] + ["*"] * (len(FIELDS) - len(p[2:]))
    return {k: (vals[i] or "*").lower() for i, k in enumerate(FIELDS)}


def build(part: str, vendor: str, product: str, version: str = "*", update: str = "*") -> str:
    def esc(x):
        return (x or "*").replace("&", "\\&").replace(":", "\\:")
    return f"cpe:2.3:{part or '*'}:{esc(vendor)}:{esc(product)}:{esc(version)}:{esc(update)}:*:*:*:*:*:*"


def _any(x):
    return x in ("*", "", None)


def match_component(match: dict, comp) -> bool | None:
    """Bir NVD cpeMatch girdisini bir bileşenle karşılaştırır.

    True  -> eşleşiyor (etkilenmiş)
    None  -> ürün eşleşiyor fakat sürüm/update bilinmediği için kesin değil
    False -> eşleşmiyor
    """
    crit = parse(match["criteria"])
    if not _any(crit["part"]) and comp.part and crit["part"] != comp.part:
        return False
    if (crit["vendor"], crit["product"]) not in comp.cpe_ids():
        return False

    ranges = {k: match.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                        "versionEndIncluding", "versionEndExcluding")}
    has_range = any(ranges.values())
    cver, cupd = crit["version"], crit["update"]

    if not V.is_valid(comp.version):
        return None if (has_range or V.is_valid(cver)) else True

    if has_range:
        ok = V.in_range(comp.version,
                        start_incl=ranges["versionStartIncluding"],
                        start_excl=ranges["versionStartExcluding"],
                        end_incl=ranges["versionEndIncluding"],
                        end_excl=ranges["versionEndExcluding"])
        if not ok:
            return False
        if V.is_valid(cver) and V.compare(comp.version, cver) != 0:
            return False
        return True

    if cver == "-":
        return False if V.is_valid(comp.version) else None
    if not _any(cver) and V.compare(comp.version, cver) != 0:
        return False

    # update alanı (ör. vCenter 7.0 update1c)
    if not _any(cupd):
        cu = V.normalize_update(comp.update)
        if cupd == "-":
            if cu is None:
                return None
            return cu in ("-", "ga")
        if cu is None:
            return None
        return V.normalize_update(cupd) == cu
    return True


def match_platform(match: dict, comp) -> bool:
    """vulnerable=false (platform/"running on") girdileri için gevşek eşleşme.

    'cpe:...:microsoft:windows:-' gibi genel platform kriterleri,
    windows_server_2019 gibi daha özel ürünlerle de eşleşir.
    """
    crit = parse(match["criteria"])
    for vendor, product in comp.cpe_ids():
        if vendor != crit["vendor"]:
            continue
        if product == crit["product"] or product.startswith(crit["product"] + "_"):
            if V.is_valid(crit["version"]) and V.is_valid(comp.version) \
                    and product == crit["product"] \
                    and V.compare(comp.version, crit["version"]) != 0:
                continue
            return True
    return False


def fix_hint(match: dict) -> str | None:
    if match.get("versionEndExcluding"):
        return f">= {match['versionEndExcluding']}"
    if match.get("versionEndIncluding"):
        return f"> {match['versionEndIncluding']}"
    return None
