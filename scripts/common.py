"""Shared helpers: load sources.yaml, fetch sources, parse rule lines."""
import os
import time
import urllib.request

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_DIR = os.path.join(ROOT, ".cache")

# Rule types Surge accepts inside a RULE-SET file. Anything else fails the build
# instead of being dropped silently.
KNOWN_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-SET",
    "IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP",
    "USER-AGENT", "URL-REGEX", "PROCESS-NAME",
    "DEST-PORT", "SRC-PORT", "IN-PORT", "SRC-IP", "PROTOCOL",
    "HOSTNAME-TYPE", "SUBNET", "DEVICE-NAME", "MAC-ADDRESS",
    "CELLULAR-RADIO", "CELLULAR-CARRIER",
    "AND", "OR", "NOT", "SCRIPT",
}
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}


def load_config():
    with open(os.path.join(ROOT, "sources.yaml"), encoding="utf-8") as f:
        return yaml.safe_load(f)


def rulesets(cfg):
    return [r for r in cfg["rules"] if "sources" in r]


def source_spec(src):
    """Return (id, fmt) for a sources entry (string or {src, format})."""
    if isinstance(src, dict):
        return src["src"], src.get("format", "rule-set")
    return src, "rule-set"


def source_url(cfg, sid):
    alias, _, path = sid.partition(":")
    if alias == "local":
        return None, os.path.join(ROOT, "local", path)
    if alias not in cfg["upstreams"]:
        raise ValueError(f"unknown upstream alias in {sid!r}")
    return cfg["upstreams"][alias] + path, None


def cache_path(sid):
    safe = sid.replace(":", "__").replace("/", "__")
    return os.path.join(CACHE_DIR, safe)


def fetch(cfg, sid, use_cache_only=False):
    """Return the raw text of a source. Remote sources are cached in .cache/."""
    url, local = source_url(cfg, sid)
    if local:
        with open(local, encoding="utf-8") as f:
            return f.read()
    cp = cache_path(sid)
    if use_cache_only:
        with open(cp, encoding="utf-8") as f:
            return f.read()
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "rules-sync/1.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                text = r.read().decode("utf-8", errors="replace")
            os.makedirs(CACHE_DIR, exist_ok=True)
            with open(cp, "w", encoding="utf-8") as f:
                f.write(text)
            return text
        except Exception as e:  # noqa: BLE001 - report any network failure
            last = e
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"fetch failed for {sid}: {last}")


def parse(text, fmt):
    """Yield normalized rule lines (comments/blank removed, DOMAIN-SET converted)."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if fmt == "domain-set":
            if line.startswith("."):
                yield f"DOMAIN-SUFFIX,{line[1:]}"
            else:
                yield f"DOMAIN,{line}"
            continue
        rtype = line.split(",", 1)[0].strip()
        if rtype not in KNOWN_TYPES:
            raise ValueError(f"unknown rule type {rtype!r} in line: {line}")
        yield line


def domain_rule(line):
    """Return (type, value) for domain rules without extra options, else None."""
    parts = [p.strip() for p in line.split(",")]
    if parts[0] in DOMAIN_TYPES and len(parts) == 2:
        return parts[0], parts[1].lower().lstrip(".")
    return None


def dedupe_key(line):
    parts = [p.strip() for p in line.split(",")]
    if parts[0] in DOMAIN_TYPES:
        parts[1] = parts[1].lower().lstrip(".")
    return ",".join(parts)
