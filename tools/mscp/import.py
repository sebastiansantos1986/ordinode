#!/usr/bin/env python3
"""Import the macOS Security Compliance Project (mSCP) rules into Ordinode.

Usage: python3 tools/mscp/import.py /path/to/macos_security [out.json.gz]

Reads rules/*/*.yaml and baselines/macos/*.yaml from a checkout of
https://github.com/usnistgov/macos_security (CC BY 4.0; NIST / NASA / DISA /
Apple / CIS contributors) and writes the compact catalog that
internal/compliance embeds (default internal/compliance/mscp.json.gz).

For every rule and every supported macOS version (27, 26, 15) it resolves
the version-specific check, expected result, fix notes, configuration
profile payloads and benchmark membership, so Go never has to understand
mSCP's YAML inheritance.
"""
import gzip
import json
import os
import re
import subprocess
import sys

import yaml

VERSIONS = ["27.0", "26.0", "15.0"]
SECTIONS = {
    "audit": "Auditing", "auth": "Authentication", "icloud": "iCloud", "os": "Operating System",
    "pwpolicy": "Password Policy", "system_settings": "System Settings",
}
# Baselines Ordinode offers (id -> title). Tag-driven ones come from rule tags,
# benchmark-driven ones (CIS, STIG, ...) from platforms.macOS.<ver>.benchmarks.
BASELINES = {
    "cis_lvl1": "CIS Benchmark Level 1",
    "cis_lvl2": "CIS Benchmark Level 2",
    "cisv8": "CIS Controls v8",
    "800-53r5_low": "NIST SP 800-53 Rev 5 Low",
    "800-53r5_moderate": "NIST SP 800-53 Rev 5 Moderate",
    "800-53r5_high": "NIST SP 800-53 Rev 5 High",
    "800-171": "NIST SP 800-171",
    "cmmc_lvl1": "CMMC Level 1",
    "cmmc_lvl2": "CMMC Level 2",
    "disa_stig": "DISA STIG",
}


def clean_text(s, n=700):
    if not s:
        return ""
    s = re.sub(r"\[source,bash\]|----|\+\n|NOTE: ", "", s)
    s = re.sub(r"_([A-Z][A-Z ]+)_", r"\1", s)  # _MUST_ -> MUST
    s = re.sub(r"link:(\S+)\[([^\]]*)\]", r"\2 (\1)", s)
    s = re.sub(r"\n{3,}", "\n\n", s).strip()
    return s if len(s) <= n else s[: s.rfind(" ", 0, n)] + "…"


def result_of(r):
    if not isinstance(r, dict) or not r:
        return None
    (k, v), = list(r.items())[:1]
    if isinstance(v, bool):
        v = "true" if v else "false"
    return {"type": k, "value": str(v)}


def main():
    root = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "../../internal/compliance/mscp.json.gz")
    rules = []
    for sub in sorted(SECTIONS):
        d = os.path.join(root, "rules", sub)
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".yaml"):
                continue
            y = yaml.safe_load(open(os.path.join(d, fn)))
            mac = ((y.get("platforms") or {}).get("macOS")) or {}
            if not mac:
                continue
            base_enf = mac.get("enforcement_info") or {}
            all_tags = y.get("tags") or []
            tags = [t for t in all_tags if t in BASELINES]
            flags = [t for t in all_tags if t in ("permanent", "inherent", "n_a", "not_applicable", "manual", "arm64", "i386")]
            odv = y.get("odv") or {}
            refs = y.get("references") or {}
            cis = (refs.get("cis") or {})
            nist = (refs.get("nist") or {})
            vers = {}
            for v in VERSIONS:
                if v not in mac:
                    continue
                pv = mac.get(v) or {}
                enf = pv.get("enforcement_info") or base_enf
                check = ((enf.get("check") or {}) if enf else {})
                fix = (enf.get("fix") or {}) if enf else {}
                mc = pv.get("mobileconfig_info", y.get("mobileconfig_info")) or []
                benches = {}
                for b in pv.get("benchmarks") or []:
                    if b.get("name") in BASELINES:
                        benches[b["name"]] = b.get("severity", "")
                members = sorted(set(list(benches) + tags))
                major = v.split(".")[0]
                vers[major] = {
                    "baselines": members,
                    "severity": {k: s for k, s in benches.items() if s},
                    "check": check.get("shell", ""),
                    "result": result_of(check.get("result")),
                    "fix": clean_text(fix.get("additional_info") or "", 400),
                    "fix_shell": fix.get("shell", "") if isinstance(fix, dict) else "",
                    "mobileconfig": mc,
                    "cis": [str(x) for x in ((cis.get("benchmark") or {}).get("macos_" + major) or [])],
                }
            if not vers:
                continue
            rules.append({
                "id": y["id"],
                "title": y.get("title", y["id"]),
                "discussion": clean_text(y.get("discussion", "")),
                "section": SECTIONS[sub],
                "nist": [str(x) for x in (nist.get("800-53r5") or [])],
                "cisv8": [str(x) for x in (cis.get("controls_v8") or [])],
                "odv": {k: odv[k] for k in odv if k == "recommended" or k in BASELINES} if odv else {},
                "odv_hint": ((odv.get("hint") or {}).get("description", "")) if odv else "",
                "flags": flags,
                "versions": vers,
            })
    # Check the resolution against the published macOS 27 baselines.
    for bid in BASELINES:
        path = os.path.join(root, "baselines", "macos", f"{bid}_macos_27.0.yaml")
        if not os.path.exists(path):
            continue
        b = yaml.safe_load(open(path))
        want = {r for s in b.get("profile", []) for r in s.get("rules", [])}
        got = {r["id"] for r in rules if bid in (r["versions"].get("27") or {}).get("baselines", [])}
        missing = want - got - {r for r in want if r.startswith("supplemental")}
        print(f"{bid}: baseline {len(want)} rules, resolved {len(got)}, missing {len(missing)}", file=sys.stderr)
    try:
        rev = subprocess.check_output(["git", "-C", root, "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        rev = ""
    doc = {"source": "macOS Security Compliance Project (github.com/usnistgov/macos_security), CC BY 4.0",
           "revision": rev, "baselines": BASELINES, "rules": rules}
    with gzip.open(out, "wt", encoding="utf-8") as f:
        json.dump(doc, f, separators=(",", ":"), sort_keys=True, default=str)
    print(f"wrote {len(rules)} rules to {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
