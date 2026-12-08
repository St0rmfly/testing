"""Envanter yükleme ve ürün adı -> CPE normalizasyonu.

Desteklenen biçimler:
  * CSV  (her satır bir sunucu/uygulama bileşeni; aynı asset_id/hostname satırları birleşir)
  * JSON / YAML (assets: [{asset_id, hostname, ip, team, components: [{product, version}]}])
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from . import cpe as CPE
from . import versions as V


def _slug(s: str) -> str:
    return re.sub(r"\s+", "_", (s or "").strip().lower())


def _norm_name(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def load_aliases(extra: dict | None = None) -> dict:
    data = json.loads(resources.files("cvescan.data").joinpath("product_aliases.json").read_text("utf-8"))
    data.pop("_aciklama", None)
    for k, v in (extra or {}).items():
        data[_norm_name(k)] = v
    return {_norm_name(k): v for k, v in data.items()}


@dataclass
class Component:
    name: str
    version: str | None = None
    update: str | None = None
    vendor: str | None = None
    part: str | None = None
    cpes: list[tuple[str, str]] = field(default_factory=list)
    source: str = "envanter"  # envanter | kesif (discovery)
    note: str | None = None

    def cpe_ids(self) -> set[tuple[str, str]]:
        return set(self.cpes)

    def display(self) -> str:
        v = self.version or "?"
        if self.update:
            v += f" {self.update}"
        return f"{self.name} {v}"

    def to_dict(self):
        return {"name": self.name, "version": self.version, "update": self.update,
                "vendor": self.vendor, "part": self.part,
                "cpes": [f"{a}:{b}" for a, b in self.cpes], "source": self.source, "note": self.note}


@dataclass
class Asset:
    asset_id: str
    hostname: str = ""
    ip: str = ""
    team: str | None = None
    category: str = ""
    criticality: str = "orta"
    tags: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    notes: str = ""

    def has_part(self, part: str) -> bool:
        return any(c.part == part for c in self.components)

    def label(self) -> str:
        return self.hostname or self.asset_id


def make_component(product: str, version: str | None, aliases: dict, vendor: str | None = None,
                   explicit_cpe: str | None = None, update: str | None = None,
                   source: str = "envanter") -> Component:
    product = (product or "").strip()
    version = (version or "").strip() or None
    comp = Component(name=product, version=version, vendor=vendor, source=source,
                     update=V.normalize_update(update) if update else None)

    if explicit_cpe:
        c = CPE.parse(explicit_cpe)
        comp.part = c["part"] if c["part"] != "*" else None
        comp.cpes = [(c["vendor"], c["product"])]
        if not comp.version and V.is_valid(c["version"]):
            comp.version = c["version"]
        if not comp.update and c["update"] not in ("*", ""):
            comp.update = c["update"]
        return comp

    alias = None
    for key in filter(None, [_norm_name(product),
                             _norm_name(f"{vendor} {product}") if vendor else None,
                             re.sub(r"^microsoft ", "", _norm_name(product))]):
        if key in aliases:
            alias = aliases[key]
            break
    if alias:
        comp.cpes = [tuple(x.lower().split(":", 1)) for x in alias["cpe"]]
        comp.part = alias.get("part")
        if alias.get("split_update") and comp.version and not comp.update:
            comp.version, comp.update = V.split_update(comp.version)
    else:
        if vendor:
            comp.cpes = [(_slug(vendor), _slug(product))]
        else:
            # vendor yoksa ürün adını vendor olarak da dener (php:php, redis:redis vb.)
            comp.cpes = [(_slug(product), _slug(product))]
        comp.note = "Ürün CPE eşlemesi tahmini; gerekirse envantere 'cpe' sütunu ekleyin."
    return comp


def _split_list(s) -> list[str]:
    if not s:
        return []
    if isinstance(s, list):
        return [str(x).strip() for x in s if str(x).strip()]
    return [x.strip() for x in re.split(r"[;,|]", str(s)) if x.strip()]


def _asset_from_row(key: str, row: dict) -> Asset:
    return Asset(asset_id=key, hostname=(row.get("hostname") or "").strip(),
                 ip=(row.get("ip") or "").strip(),
                 team=(row.get("team") or "").strip() or None,
                 category=(row.get("category") or "").strip().lower(),
                 criticality=(row.get("criticality") or "orta").strip().lower(),
                 tags=[t.lower() for t in _split_list(row.get("tags"))],
                 targets=_split_list(row.get("targets")),
                 notes=(row.get("notes") or "").strip())


def load(path: str | Path, aliases: dict) -> list[Asset]:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return _load_csv(path, aliases)
    text = path.read_text("utf-8")
    if suffix in (".yaml", ".yml"):
        import yaml  # type: ignore
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    items = data.get("assets", data) if isinstance(data, dict) else data
    assets = []
    for i, a in enumerate(items):
        key = str(a.get("asset_id") or a.get("hostname") or a.get("ip") or f"asset-{i+1}")
        asset = _asset_from_row(key, {k: v for k, v in a.items() if k != "components"})
        for c in a.get("components", []):
            asset.components.append(make_component(c.get("product", ""), c.get("version"), aliases,
                                                   vendor=c.get("vendor"), explicit_cpe=c.get("cpe"),
                                                   update=c.get("update")))
        assets.append(asset)
    return assets


def _load_csv(path: Path, aliases: dict) -> list[Asset]:
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        # Türkçe Windows/Excel "CSV (virgülle ayrılmış)" kaydı Windows-1254 kodlamasıyla gelir
        text = raw.decode("cp1254", errors="replace")
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(text.splitlines(), dialect=dialect)
    assets: dict[str, Asset] = {}
    for i, row in enumerate(reader):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        key = row.get("asset_id") or row.get("hostname") or row.get("ip") or f"asset-{i+1}"
        asset = assets.get(key)
        if asset is None:
            asset = assets[key] = _asset_from_row(key, row)
        else:
            # Ek satırlardaki hedef/etiketleri birleştir
            for t in _split_list(row.get("targets")):
                if t not in asset.targets:
                    asset.targets.append(t)
            for t in _split_list(row.get("tags")):
                if t.lower() not in asset.tags:
                    asset.tags.append(t.lower())
            if not asset.team and row.get("team"):
                asset.team = row["team"]
        if row.get("product") or row.get("cpe"):
            asset.components.append(make_component(row.get("product", ""), row.get("version"), aliases,
                                                   vendor=row.get("vendor") or None,
                                                   explicit_cpe=row.get("cpe") or None,
                                                   update=row.get("update") or None))
    return list(assets.values())


CSV_FIELDS = ["asset_id", "hostname", "ip", "category", "team", "criticality", "tags",
              "targets", "vendor", "product", "version", "update", "cpe", "source", "notes"]


def write_csv(assets: list[Asset], path: str | Path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        for a in assets:
            base = {"asset_id": a.asset_id, "hostname": a.hostname, "ip": a.ip, "category": a.category,
                    "team": a.team or "", "criticality": a.criticality, "tags": ";".join(a.tags),
                    "targets": ";".join(a.targets), "notes": a.notes}
            if not a.components:
                w.writerow(base)
            for c in a.components:
                cpe = CPE.build(c.part or "*", *c.cpes[0]) if len(c.cpes) == 1 else ""
                w.writerow({**base, "vendor": c.vendor or "", "product": c.name, "version": c.version or "",
                            "update": c.update or "", "cpe": cpe, "source": c.source})
