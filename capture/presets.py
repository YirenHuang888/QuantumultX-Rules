import json
import os
import re
from datetime import datetime
from pathlib import Path

from ruamel.yaml import YAML


SCRIPT_DIR = Path(__file__).resolve().parent
PRESETS_FILE = SCRIPT_DIR / "app_presets.yaml"
LOCAL_ROOT = Path(os.environ.get("LOCALAPPDATA", ".")) / "iPhoneCapture"
ACTIVE_PRESET_FILE = LOCAL_ROOT / "active_preset.txt"
DEFAULT_PRESET = "zhihu"
_YAML = YAML(typ="safe")


def _domain_to_regex(domain):
    return rf"(?:[^:]+\.)?{re.escape(domain)}"


def load_preset_config(path=PRESETS_FILE):
    data = _YAML.load(Path(path).read_text(encoding="utf-8")) or {}
    probe_domains = [str(d).strip().lower() for d in data.get("probe_domains", []) if str(d).strip()]
    ad_domains = [str(d).strip().lower() for d in data.get("third_party_ad_domains", []) if str(d).strip()]
    presets = data.get("presets", {}) or {}
    return {
        "probe_domains": probe_domains,
        "third_party_ad_domains": ad_domains,
        "presets": presets,
    }


def _build_scope_tables():
    cfg = load_preset_config()
    ad_patterns = tuple(_domain_to_regex(d) for d in cfg["third_party_ad_domains"])
    ad_scope = "|".join(ad_patterns)
    probe_scope = "|".join(re.escape(d) for d in cfg["probe_domains"])

    scope_presets = {}
    for name, item in cfg["presets"].items():
        if item.get("allow_all"):
            scope_presets[name] = ""
            continue
        parts = [_domain_to_regex(str(d).strip().lower()) for d in item.get("domains", []) if str(d).strip()]
        if item.get("include_ads_sdk") and ad_scope:
            parts.append(ad_scope)
        if item.get("include_probe") and probe_scope:
            parts.append(probe_scope)
        scope_presets[name] = rf"^(?:{'|'.join(parts)})(?::\d+)?$" if parts else ""

    return ad_patterns, ad_scope, re.compile(rf"^(?:{ad_scope})(?::\d+)?$", re.I), scope_presets


THIRD_PARTY_AD_PATTERNS, THIRD_PARTY_AD_SCOPE, THIRD_PARTY_AD_HOST_RE, SCOPE_PRESETS = _build_scope_tables()


def save_active_preset(preset_name):
    LOCAL_ROOT.mkdir(parents=True, exist_ok=True)
    ACTIVE_PRESET_FILE.write_text(str(preset_name).strip(), encoding="utf-8")


def get_active_preset(default=DEFAULT_PRESET):
    cfg = load_preset_config()
    presets = cfg["presets"]
    current_json = LOCAL_ROOT / "current.json"
    if current_json.is_file():
        try:
            state = json.loads(current_json.read_text(encoding="utf-8"))
            preset = str(state.get("preset", "")).strip()
            if preset in presets:
                return preset
        except (OSError, json.JSONDecodeError):
            pass
    if ACTIVE_PRESET_FILE.is_file():
        try:
            preset = ACTIVE_PRESET_FILE.read_text(encoding="utf-8").strip()
            if preset in presets:
                return preset
        except OSError:
            pass
    return default if default in presets else next(iter(presets), default)


def preset_app_name(preset_name):
    cfg = load_preset_config()
    item = cfg["presets"].get(preset_name, {})
    return str(item.get("app") or preset_name).strip().lower()


def render_qx_capture_scope(preset_name=None, policy="PC-Mitmproxy"):
    cfg = load_preset_config()
    presets = cfg["presets"]
    name = (preset_name or get_active_preset()).strip()
    if name not in presets:
        raise ValueError(f"未知的抓包预设：{name}（可选：{', '.join(sorted(presets))}）")

    item = presets[name]
    label = item.get("label", name)
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    lines = [
        f"# PC-Lab 动态抓包范围（预设：{name} / {label}）",
        f"# 生成时间：{now}",
    ]

    if item.get("allow_all"):
        lines.append("# 当前为全流量摸底模式（all）：请直接在 QX 底部将运行模式切为「全部代理 -> PC-Mitmproxy」进行抓包。")
        return "\n".join(lines) + "\n", name, []

    domains = []
    for d in item.get("domains", []):
        dom = str(d).strip().lower()
        if dom and dom not in domains:
            domains.append(dom)

    ad_domains = []
    if item.get("include_ads_sdk"):
        for d in cfg["third_party_ad_domains"]:
            if d not in domains and d not in ad_domains:
                ad_domains.append(d)

    if domains:
        lines.append(f"# --- {label} 目标域名 ---")
        for dom in domains:
            lines.append(f"host-suffix, {dom}, {policy}")

    if ad_domains:
        lines.append("# --- 常见第三方广告 SDK 域名 ---")
        for dom in ad_domains:
            lines.append(f"host-suffix, {dom}, {policy}")

    return "\n".join(lines) + "\n", name, domains + ad_domains
