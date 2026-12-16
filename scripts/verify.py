"""Check that the merged dist/ lists route traffic exactly like the original layout.

Old layout: every source in sources.yaml as its own RULE-SET, in order, as the
profile used them before merging. New layout: the merged dist/surge/*.list.
For every domain, keyword and non-domain rule found in any source, the first
matching rule set must have the same policy and options in both layouts.
Differences caused by `exclude:` entries are reported as expected.
Exit code 1 if any unexpected difference is found.
"""
import os
import sys

from common import (DOMAIN_TYPES, ROOT, dedupe_key, domain_rule, fetch,
                    load_config, parse, rulesets, source_spec)


class RuleSet:
    def __init__(self, label, policy, options, lines):
        self.label, self.target = label, (policy, tuple(options or []))
        self.domains, self.suffixes, self.keywords, self.others = set(), set(), [], set()
        for line in lines:
            d = domain_rule(line)
            if d is None:
                self.others.add(dedupe_key(line))
            elif d[0] == "DOMAIN":
                self.domains.add(d[1])
            elif d[0] == "DOMAIN-SUFFIX":
                self.suffixes.add(d[1])
            else:
                self.keywords.append(d[1])

    def match(self, host):
        if host in self.domains:
            return True
        labels = host.split(".")
        if any(".".join(labels[i:]) in self.suffixes for i in range(len(labels))):
            return True
        return any(k in host for k in self.keywords)


def first(model, host=None, other=None):
    for rs in model:
        if (host is not None and rs.match(host)) or (other is not None and other in rs.others):
            return rs
    return None


def main():
    cfg = load_config()
    outdir = os.path.join(ROOT, cfg["output"]["dir"])
    old, new, probes, others, excluded = [], [], set(), set(), set()
    skipped = []
    for rs in rulesets(cfg):
        excluded |= {dedupe_key(e) for e in rs.get("exclude") or []}
        try:
            per_source = []
            for src in rs["sources"]:
                sid, fmt = source_spec(src)
                per_source.append((sid, list(parse(fetch(cfg, sid, use_cache_only=True), fmt))))
        except Exception as e:  # noqa: BLE001 - source unavailable, cannot verify
            skipped.append(f"{rs['name']}: {e}")
            continue
        for sid, lines in per_source:
            old.append(RuleSet(sid, rs["policy"], rs.get("options"), lines))
            for line in lines:
                d = domain_rule(line)
                if d is None:
                    others.add(dedupe_key(line))
                elif d[0] == "DOMAIN-KEYWORD":
                    probes.add(f"aa{d[1]}zz.example")
                else:
                    probes.add(d[1])
                    probes.add("probe-x." + d[1])
        with open(os.path.join(outdir, rs["name"] + ".list"), encoding="utf-8") as f:
            new.append(RuleSet(rs["name"], rs["policy"], rs.get("options"), list(parse(f.read(), "rule-set"))))

    diffs, expected = [], []
    excl = RuleSet("exclude", "-", [], sorted(excluded))

    def compare(kind, item, a, b):
        ta = a.target if a else ("(no match)",)
        tb = b.target if b else ("(no match)",)
        if ta != tb:
            row = f"{kind} {item}: {ta[0]} [{a.label if a else '-'}] -> {tb[0]} [{b.label if b else '-'}]"
            is_expected = item in excl.others if kind == "rule" else excl.match(item)
            (expected if is_expected else diffs).append(row)

    for host in sorted(probes):
        compare("host", host, first(old, host=host), first(new, host=host))
    for o in sorted(others):
        compare("rule", o, first(old, other=o), first(new, other=o))

    lines = [f"checked {len(probes)} hosts and {len(others)} non-domain rules",
             f"old layout: {len(old)} rule sets, new layout: {len(new)} rule sets",
             f"unexpected differences: {len(diffs)}", f"expected (exclude) differences: {len(expected)}"]
    lines += [f"skipped (source unavailable): {s}" for s in skipped]
    lines += ["", "## Unexpected"] + diffs[:200] + ["", "## Expected"] + expected[:200]
    with open(os.path.join(ROOT, "verify-report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines[:4 + len(skipped)]))
    for d in diffs[:30]:
        print("  ", d)
    sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
