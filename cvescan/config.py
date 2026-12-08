"""Yapılandırma dosyası (YAML veya JSON) yükleme."""
from __future__ import annotations

import json
from pathlib import Path

DEFAULTS = {
    "organization": "Kurum",
    "data_dir": ".cvescan",
    "nvd": {"api_key_env": "NVD_API_KEY", "date_field": "lastMod"},
    "smtp": {"host": "localhost", "port": 25, "starttls": True, "from": "cvescan@localhost"},
    "notify": {"renotify_days": 14, "subject_prefix": "[Zafiyet Bildirimi]"},
    "teams": {},
    "routing": [],
    "always_notify": [],
    "default_team": None,
    "aliases": {},
    "priority": {"epss_high": 0.1},
    "active": {"allowed_networks": [], "allowed_hosts": [], "verify_tls": False, "timeout": 8,
               "checks_dir": "checks", "nuclei": {"binary": "nuclei", "templates_dir": None}},
}


def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in (b or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load(path: str | Path | None) -> dict:
    if not path:
        return dict(DEFAULTS)
    p = Path(path)
    text = p.read_text("utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as e:
            raise SystemExit("YAML config için 'pip install pyyaml' gerekli (veya JSON config kullanın)") from e
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text)
    cfg = _merge(DEFAULTS, data)
    for t, tc in cfg["teams"].items():
        if not tc.get("emails"):
            raise SystemExit(f"Config hatası: '{t}' ekibi için 'emails' tanımlı değil")
    for r in cfg["routing"] + cfg["always_notify"]:
        if r.get("team") not in cfg["teams"]:
            raise SystemExit(f"Config hatası: yönlendirme kuralındaki ekip tanımsız: {r.get('team')}")
    if cfg["default_team"] and cfg["default_team"] not in cfg["teams"]:
        raise SystemExit(f"Config hatası: default_team tanımsız: {cfg['default_team']}")
    return cfg
