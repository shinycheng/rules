"""Fetch upstream rule lists, merge them per sources.yaml entry, write dist/.

Safety rules:
- A source that cannot be fetched or parsed keeps the previous output file.
- An output that shrinks by more than SHRINK_LIMIT keeps the previous file.
Both cases are listed as warnings in build-report.md (CI opens an issue).
"""
import os
import sys

from common import (ROOT, dedupe_key, domain_rule, fetch, load_config, parse,
                    rulesets, source_spec)

SHRINK_LIMIT = 0.7  # new output must keep at least 70% of the previous rule count
TYPE_ORDER = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
              "IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"]


def covered(rtype, value, suffixes, keywords):
    """True if a DOMAIN / DOMAIN-SUFFIX entry is already matched by another entry."""
    labels = value.split(".")
    start = 1 if rtype == "DOMAIN-SUFFIX" else 0
    for i in range(start, len(labels)):
        if ".".join(labels[i:]) in suffixes:
            return True
    return any(k in value for k in keywords)


def merge(lines, excludes):
    seen, out = set(), []
    for line in lines:
        key = dedupe_key(line)
        if key in seen or key in excludes:
            continue
        seen.add(key)
        out.append(line)
    suffixes = {d[1] for d in map(domain_rule, out) if d and d[0] == "DOMAIN-SUFFIX"}
    keywords = [d[1] for d in map(domain_rule, out) if d and d[0] == "DOMAIN-KEYWORD"]
    result = []
    for line in out:
        d = domain_rule(line)
        if d and d[0] in ("DOMAIN", "DOMAIN-SUFFIX") and covered(d[0], d[1], suffixes, keywords):
            continue
        result.append(line)

    def sort_key(line):
        t = line.split(",", 1)[0]
        rank = TYPE_ORDER.index(t) if t in TYPE_ORDER else len(TYPE_ORDER)
        return (rank, t, dedupe_key(line))
    return sorted(result, key=sort_key)


def count_rules(path):
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as f:
        return sum(1 for l in f if l.strip() and not l.startswith("#"))


def render(rs, lines):
    counts = {}
    for l in lines:
        t = l.split(",", 1)[0]
        counts[t] = counts.get(t, 0) + 1
    head = [f"# NAME: {rs['name']}", f"# POLICY: {rs['policy']}"]
    head += [f"# SOURCE: {source_spec(s)[0]}" for s in rs["sources"]]
    head += [f"# {t}: {n}" for t, n in sorted(counts.items())]
    head.append(f"# TOTAL: {len(lines)}")
    head.append("# 由 scripts/build.py 自动生成，请勿手动修改；改 sources.yaml 或 local/")
    return "\n".join(head + lines) + "\n"


def rule_line(cfg, rs):
    url = cfg["output"]["base-url"] + rs["name"] + ".list"
    opts = list(rs.get("options") or [])
    opts.append(f"update-interval={cfg['output']['update-interval']}")
    return ",".join(["RULE-SET", url, rs["policy"]] + opts)


def write_profile_snippet(cfg):
    out = ["[Rule]"]
    for r in cfg["rules"]:
        if r.get("comment"):
            out.append(f"# > {r['comment']}")
        out.append(r["rule"] if "rule" in r else rule_line(cfg, r))
    path = os.path.join(ROOT, "dist", "surge-rules.conf")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")


def main():
    cfg = load_config()
    outdir = os.path.join(ROOT, cfg["output"]["dir"])
    os.makedirs(outdir, exist_ok=True)
    names = [rs["name"] for rs in rulesets(cfg)]
    if len(names) != len(set(names)):
        sys.exit("duplicate ruleset names in sources.yaml")

    report, warnings = [], []
    for rs in rulesets(cfg):
        path = os.path.join(outdir, rs["name"] + ".list")
        old_n = count_rules(path)
        try:
            lines = []
            for src in rs["sources"]:
                sid, fmt = source_spec(src)
                lines.extend(parse(fetch(cfg, sid), fmt))
            excludes = {dedupe_key(e) for e in rs.get("exclude") or []}
            merged = merge(lines, excludes)
        except Exception as e:  # noqa: BLE001
            warnings.append(f"{rs['name']}: {e}; kept previous file")
            report.append(f"| {rs['name']} | {old_n} | kept | error |")
            continue
        if old_n and len(merged) < old_n * SHRINK_LIMIT:
            warnings.append(f"{rs['name']}: shrank from {old_n} to {len(merged)}; kept previous file")
            report.append(f"| {rs['name']} | {old_n} | {len(merged)} | kept (shrink) |")
            continue
        with open(path, "w", encoding="utf-8") as f:
            f.write(render(rs, merged))
        report.append(f"| {rs['name']} | {old_n} | {len(merged)} | ok |")

    # remove outputs no longer listed in sources.yaml
    for f in os.listdir(outdir):
        if f.endswith(".list") and f[:-5] not in names:
            os.remove(os.path.join(outdir, f))
    write_profile_snippet(cfg)

    with open(os.path.join(ROOT, "build-report.md"), "w", encoding="utf-8") as f:
        f.write("| 规则集 | 原条数 | 新条数 | 状态 |\n|---|---|---|---|\n")
        f.write("\n".join(report) + "\n")
        if warnings:
            f.write("\n## Warnings\n" + "\n".join(f"- {w}" for w in warnings) + "\n")
    print("\n".join(report))
    if warnings:
        print("WARNINGS:\n" + "\n".join(warnings))


if __name__ == "__main__":
    main()
