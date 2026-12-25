#!/usr/bin/env python3
"""gen-attack-map.py - the MITRE ATT&CK coverage map, generated from docs/detection-registry.md.

Writes, from the registry (and the roadmap's planned attacks):
  docs/index.html           interactive matrix, the GitHub Pages root (https://mohammad-mirasadollahi.github.io/auditd_modular/):
                            click a technique to see every detection behind it
  docs/attack/layer.json    ATT&CK Navigator layer (https://mitre-attack.github.io/attack-navigator/)
  docs/attack-coverage.md   the same coverage as a table that GitHub renders

Technique names and tactics come from docs/attack/attack-enterprise.json, a trimmed copy of the ATT&CK STIX bundle
(https://github.com/mitre-attack/attack-stix-data). Refresh that copy with --stix FILE.

Usage: python3 -I scripts/gen-attack-map.py               write the files
       python3 -I scripts/gen-attack-map.py --check       exit 1 if a file is not what the registry gives
       python3 -I scripts/gen-attack-map.py --stix enterprise-attack-20.1.json   refresh the trimmed copy first
Exit 1 on a technique ID that ATT&CK does not have (a typo in the registry).
"""
import html
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GITHUB = "https://github.com/Mohammad-Mirasadollahi/auditd_modular"
BLOB = GITHUB + "/blob/main/"
PAGE = "https://mohammad-mirasadollahi.github.io/auditd_modular/"
LAYER_RAW = "https://raw.githubusercontent.com/Mohammad-Mirasadollahi/auditd_modular/main/docs/attack/layer.json"
NAVIGATOR = "https://mitre-attack.github.io/attack-navigator/#layerURL="
REGISTRY = "docs/detection-registry.md"
ROADMAP = "docs/roadmap.md"
ENTERPRISE = "docs/attack/attack-enterprise.json"
TEMPLATE = "scripts/attack-map/page.html"
OUT_HTML = "docs/index.html"  # docs/attack/index.html (the first address) sends to it
OUT_LAYER = "docs/attack/layer.json"
OUT_MD = "docs/attack-coverage.md"
TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CELL_SPLIT = re.compile(r"(?<!\\)\|")


def die(msg):
    sys.stderr.write("gen-attack-map: %s\n" % msg)
    sys.exit(1)


# ---------- ATT&CK data ----------

def trim_stix(path):
    """The parts of the STIX bundle the map needs: matrix tactics, techniques, revoked IDs."""
    b = json.load(open(path))
    objs = {o["id"]: o for o in b["objects"]}

    def ext_id(o):
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                return r["external_id"]
        return None

    version = next((o.get("x_mitre_version") for o in b["objects"] if o["type"] == "x-mitre-collection"), "")
    matrix = next(o for o in b["objects"] if o["type"] == "x-mitre-matrix")
    tactics = [{"id": ext_id(objs[t]), "short": objs[t]["x_mitre_shortname"], "name": objs[t]["name"]}
               for t in matrix["tactic_refs"]]
    revoked_by = {o["source_ref"]: o["target_ref"] for o in b["objects"]
                  if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"}
    techniques, revoked = {}, {}
    for o in b["objects"]:
        if o["type"] != "attack-pattern":
            continue
        tid = ext_id(o)
        if not tid:
            continue
        if o.get("revoked"):
            new = objs.get(revoked_by.get(o["id"], ""))
            if new is not None and ext_id(new):
                revoked[tid] = ext_id(new)
            continue
        if o.get("x_mitre_deprecated"):
            continue
        techniques[tid] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": sorted(o.get("x_mitre_platforms", [])),
        }
    return {"version": version, "source": "https://github.com/mitre-attack/attack-stix-data",
            "tactics": tactics, "techniques": dict(sorted(techniques.items())), "revoked": dict(sorted(revoked.items()))}


def url_of(tid):
    a, _, b = tid.partition(".")
    return "https://attack.mitre.org/techniques/%s/%s" % (a, (b + "/") if b else "")


# ---------- markdown helpers ----------

def cells(line):
    return [c.strip().replace("\\|", "|") for c in CELL_SPLIT.split(line.strip())[1:-1]]


def anchor(heading):
    """GitHub's anchor for a heading."""
    h = heading.strip().lstrip("#").strip().lower()
    h = re.sub(r"[^\w\- ]", "", h)
    return h.replace(" ", "-")


def md_inline(text):
    """Inline markdown (code, links, bare URLs) to HTML; everything else escaped."""
    out, pos = [], 0
    pat = re.compile(r"`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)|(https?://[^\s)<>\"]+[^\s)<>\".,;:])")
    for m in pat.finditer(text):
        out.append(html.escape(text[pos:m.start()], quote=False))
        if m.group(1) is not None:
            out.append("<code>%s</code>" % html.escape(m.group(1), quote=False))
        elif m.group(2) is not None:
            href = m.group(3)
            if not re.match(r"https?://", href):
                href = BLOB + os.path.normpath(os.path.join("docs", href.split("#")[0])) + (
                    "#" + href.split("#", 1)[1] if "#" in href else "")
            out.append('<a href="%s" target="_blank" rel="noopener">%s</a>' % (
                html.escape(href), md_inline(m.group(2))))
        else:
            out.append('<a href="%s" target="_blank" rel="noopener">%s</a>' % (
                html.escape(m.group(4)), html.escape(m.group(4), quote=False)))
        pos = m.end()
    out.append(html.escape(text[pos:], quote=False))
    return "".join(out)


def plain(text):
    """Markdown to plain text (for the Navigator layer and titles)."""
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    return text.replace("`", "")


def expand_ids(text):
    """T1546.004/.016 -> both; T1053.x -> T1053."""
    ids = []
    for m in re.finditer(r"\bT(\d{4})(\.(?:\d{3}|x))?((?:/\.\d{3})*)", text):
        base = "T" + m.group(1)
        sub = m.group(2)
        ids.append(base if sub in (None, ".x") else base + sub)
        for extra in re.findall(r"/(\.\d{3})", m.group(3) or ""):
            ids.append(base + extra)
    return ids


# ---------- the registry ----------

def rule_files():
    """key -> [(file, first line, number of lines)] over rules.d."""
    found = {}
    d = os.path.join(REPO, "rules.d")
    for f in sorted(os.listdir(d)):
        if not f.endswith(".rules"):
            continue
        for n, ln in enumerate(open(os.path.join(d, f)), 1):
            if ln.lstrip().startswith("#"):
                continue
            for k in re.findall(r"(?:-k\s+|key=)([A-Za-z0-9_]+)", ln):
                e = found.setdefault(k, {}).setdefault(f, [n, 0])
                e[1] += 1
    return {k: [(f, v[0], v[1]) for f, v in fs.items()] for k, fs in found.items()}


def parse_registry(att):
    techniques = att["techniques"]
    revoked = att["revoked"]
    keys = rule_files()
    dets, siem, extra = [], [], []
    header, section = None, ("Registry", "registry")
    errors = []

    def resolve(tid, where):
        if tid in techniques:
            return tid, None
        if tid in revoked:
            return revoked[tid], "%s is %s in ATT&CK %s" % (tid, revoked[tid], att["version"])
        errors.append("%s: %s is not an ATT&CK %s technique" % (where, tid, att["version"]))
        return None, None

    for line in open(os.path.join(REPO, REGISTRY)):
        if line.startswith("#"):
            section = (line.strip().lstrip("#").strip(), anchor(line))
            header = None
            continue
        if not line.startswith("|"):
            header = None if not line.strip() else header
            continue
        c = cells(line)
        if header is None:
            header = c
            continue
        if set("".join(c)) <= set(":- "):
            continue
        row = dict(zip(header, c))
        if len(c) != len(header):
            errors.append("%s: %d columns, the table has %d" % (c[0], len(c), len(header)))
            continue
        mitre_col = next((h for h in header if h.startswith("MITRE")), None)
        if header[:2] == ["ID", "Name"] and c[0].startswith("DET-"):
            cell = row[mitre_col]
            maps = []
            links = list(re.finditer(r"\[(T\d{4}(?:\.\d{3})?)\]\([^)]*\)", cell))
            for i, m in enumerate(links):
                seg = cell[m.end():links[i + 1].start() if i + 1 < len(links) else len(cell)]
                seg = seg.strip(" ,;")
                tid, note = resolve(m.group(1), c[0])
                if tid:
                    name = techniques[tid]["name"]
                    for pre in (name, name.split(": ")[-1]):  # the technique's own name says nothing new
                        if seg.startswith(pre):
                            seg = seg[len(pre):].strip(" ,;")
                            break
                    if seg == "(inferred)":
                        seg = ""
                    inferred = "inferred" in cell[m.end():links[i + 1].start() if i + 1 < len(links) else len(cell)]
                    maps.append({"t": tid, "note": md_inline(seg) if seg else "", "inferred": inferred,
                                 "revoked": note or ""})
            key_cell = row.get("Key / module") or row.get("Key / record") or ""
            rules = []
            for k in re.findall(r"`([a-z][a-z0-9_]+)`", key_cell):
                for f, first, count in keys.get(k, []):
                    rules.append({"key": k, "file": "rules.d/" + f, "line": first, "count": count})
            dets.append({
                "id": c[0], "name": row["Name"], "nameHtml": md_inline(row["Name"]),
                "key": md_inline(key_cell), "mitre": md_inline(cell),
                "sources": md_inline(row.get("Technical sources", "")),
                "threat": md_inline(row.get("Threat references", "")),
                "status": row.get("Status", ""), "notes": md_inline(row.get("Notes", "")),
                "section": section[0], "anchor": section[1], "maps": maps, "rules": rules,
            })
        elif header[:1] == ["Behavior"] and mitre_col:
            ts = []
            for tid in expand_ids(row[mitre_col]):
                r, _ = resolve(tid, "SIEM row " + plain(c[0])[:40])
                if r and r not in ts:
                    ts.append(r)
            siem.append({"behavior": md_inline(c[0]), "rule": md_inline(c[2]) if len(c) > 2 else "",
                         "t": ts, "section": section[0], "anchor": section[1]})
        elif header == ["Technique", "Coverage"]:
            if re.search(r"DET-\d{3}\.\.", row["Coverage"]):
                continue  # a range ("DET-015..053"): those detections carry their own mapping
            for tid in expand_ids(row["Technique"]):
                r, _ = resolve(tid, "coverage row " + plain(c[0])[:40])
                if r:
                    for d in re.findall(r"DET-\d{3}", row["Coverage"]):
                        extra.append((d, r, md_inline(row["Coverage"]), section))
    by_id = {d["id"]: d for d in dets}
    for d, tid, note, sec in extra:
        if d not in by_id:
            errors.append("coverage table: %s is not in the registry" % d)
            continue
        if not any(m["t"] == tid for m in by_id[d]["maps"]):
            by_id[d]["maps"].append({"t": tid, "note": "listed under %s in " % tid + html.escape(sec[0]) + ": " + note,
                                     "inferred": False, "revoked": "", "table": True})
    if errors:
        die("\n  ".join(["registry errors:"] + errors))
    return dets, siem


def parse_roadmap(att):
    planned, header, on = [], None, False
    for line in open(os.path.join(REPO, ROADMAP)):
        if line.startswith("## "):
            on = line.strip() == "## To do"
            header = None
            continue
        if not on or not line.startswith("|"):
            continue
        c = cells(line)
        if header is None:
            header = c
            continue
        if set("".join(c)) <= set(":- ") or header[:2] != ["Priority", "Attack"]:
            continue
        row = dict(zip(header, c))
        ts = []
        for tid in expand_ids(row.get("MITRE (v20.1)", "")):
            if tid not in att["techniques"]:
                die("roadmap: %s is not an ATT&CK %s technique" % (tid, att["version"]))
            if tid not in ts:
                ts.append(tid)
        planned.append({"priority": int(row["Priority"]), "attack": md_inline(row["Attack"]),
                        "how": md_inline(row["How"]), "where": md_inline(row["Where"]), "t": ts,
                        "inferred": "inferred" in row.get("MITRE (v20.1)", "")})
    return planned


# ---------- techniques outside Linux ----------

# Why a technique has no place on a Linux host, from the platforms ATT&CK gives it. The
# cloud and container ones can still leave a trace on one: those with a detection are not marked (build).
NOT_LINUX = [
    {"key": "windows", "name": "Windows only",
     "why": "ATT&CK defines the technique for Windows alone (its components, or the way it is done there), so there is "
            "nothing for a detection on a Linux host to see."},
    {"key": "other", "name": "Other systems and devices",
     "why": "ATT&CK lists only other systems (macOS, ESXi, network devices, Windows): the technique does not take "
            "place on a Linux host, so there is nothing for a detection to see there."},
    {"key": "pre", "name": "Before the intrusion",
     "why": "ATT&CK platform PRE: the attacker prepares outside the victim's systems, before there is anything on the "
            "host to record."},
    {"key": "cloud", "name": "Cloud, SaaS, identity and Office",
     "why": "ATT&CK does not list Linux: the technique takes place in a cloud, SaaS, identity or Office service, whose "
            "own logs show it. A Linux host sees at most a client that talks to the service."},
    {"key": "containers", "name": "Containers",
     "why": "ATT&CK lists the container platform, not Linux: the technique takes place in the container engine or "
            "orchestrator. What the container watcher (deploy.sh --containers, --kube-audit) tells of it is listed "
            "with the detections; the techniques here are left."},
]
CLOUD = {"IaaS", "SaaS", "Identity Provider", "Office Suite"}


def not_linux(platforms):
    """The NOT_LINUX group of a technique, None for a Linux one."""
    p = set(platforms)
    if "Linux" in p or not p:
        return None
    if "Containers" in p:
        return "containers"
    if p & CLOUD:
        return "cloud"
    if "PRE" in p:
        return "pre"
    return "windows" if p == {"Windows"} else "other"


# ---------- outputs ----------

def build(att):
    dets, siem = parse_registry(att)
    planned = parse_roadmap(att)
    used = set()
    for d in dets:
        used.update(m["t"] for m in d["maps"])
    for s in siem:
        used.update(s["t"])
    for p in planned:
        used.update(p["t"])
    # every technique; "na" marks one outside Linux, unless the project names it or one of its sub-techniques
    used |= {t.split(".")[0] for t in used}
    tech = {}
    for tid, t in att["techniques"].items():
        group = None if tid in used else not_linux(t["platforms"])
        tech[tid] = dict(t, na=group) if group else t
    data = {
        "attack": {"version": att["version"], "source": att["source"], "tactics": att["tactics"],
                   "techniques": tech},
        "detections": dets, "siem": siem, "planned": planned, "notLinux": NOT_LINUX,
        "links": {"registry": BLOB + REGISTRY, "roadmap": BLOB + ROADMAP, "blob": BLOB, "repo": GITHUB,
                  "navigator": NAVIGATOR + LAYER_RAW, "layer": BLOB + OUT_LAYER, "coverage": BLOB + OUT_MD},
    }
    return data


def by_technique(data):
    out = {}
    for d in data["detections"]:
        for m in d["maps"]:
            out.setdefault(m["t"], []).append(d)
    return out


def render_html(data):
    tpl = open(os.path.join(REPO, TEMPLATE)).read()
    blob = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    blob = blob.replace("</", "<\\/")  # never closes the script element
    if tpl.count("/*@DATA@*/null") != 1:
        die("%s has no /*@DATA@*/null marker" % TEMPLATE)
    return tpl.replace("/*@DATA@*/null", blob)


def render_layer(data):
    bt = by_technique(data)
    planned = {}
    for p in data["planned"]:
        for t in p["t"]:
            planned.setdefault(t, []).append(p)
    techs = []
    for tid in sorted(set(bt) | set(planned)):
        ds = bt.get(tid, [])
        e = {"techniqueID": tid, "enabled": True, "showSubtechniques": False}
        if ds:
            e["score"] = len(ds)
            e["comment"] = "; ".join("%s %s" % (d["id"], plain(d["name"])) for d in ds)
            e["metadata"] = [{"name": d["id"], "value": "%s (%s)" % (plain(d["name"]), d["status"])} for d in ds]
        else:
            e["color"] = "#f6d48b"
            e["comment"] = "Planned: " + "; ".join(re.sub("<[^>]+>", "", p["attack"]) for p in planned[tid])
        e["links"] = [{"label": "Detections on the coverage page", "url": PAGE + "#" + tid}]
        techs.append(e)
    for tid in list(bt):  # parents of covered sub-techniques are shown open
        if "." in tid:
            parent = tid.split(".")[0]
            for e in techs:
                if e["techniqueID"] == parent:
                    e["showSubtechniques"] = True
                    break
            else:
                techs.append({"techniqueID": parent, "enabled": True, "showSubtechniques": True})
    techs.sort(key=lambda e: e["techniqueID"])
    major = data["attack"]["version"].split(".")[0]
    layer = {
        "name": "Auditd-Modular coverage",
        "versions": {"attack": major, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques detected by Auditd-Modular (score = number of detections), generated from "
                       "docs/detection-registry.md. Planned attacks from docs/roadmap.md in amber. " + PAGE,
        "filters": {"platforms": ["Linux"]},
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": techs,
        "gradient": {"colors": ["#dbeafe", "#1d4ed8"], "minValue": 1, "maxValue": 6},
        "legendItems": [{"label": "Detected (darker: more detections)", "color": "#5b8def"},
                        {"label": "Planned (roadmap)", "color": "#f6d48b"}],
        "metadata": [{"name": "source", "value": GITHUB}],
        "links": [{"label": "Coverage page", "url": PAGE}],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }
    return json.dumps(layer, indent=1, ensure_ascii=False) + "\n"


def render_md(data):
    att = data["attack"]
    bt = by_technique(data)
    tech = att["techniques"]
    lines = [
        "# MITRE ATT&CK coverage",
        "",
        "Generated by `scripts/gen-attack-map.py` from the [detection registry](detection-registry.md) and the",
        "[roadmap](roadmap.md); do not edit by hand. ATT&CK %s." % att["version"],
        "",
        "- Interactive matrix (click a technique to see its detections): %s" % PAGE,
        "- ATT&CK Navigator layer: [attack/layer.json](attack/layer.json), "
        "[open it in the Navigator](%s)" % (NAVIGATOR + LAYER_RAW),
        "",
    ]
    covered = sorted(bt)
    lines += ["%d techniques and sub-techniques are covered by %d detections." % (
        len(covered), sum(1 for d in data["detections"] if d["maps"])), ""]
    for ta in att["tactics"]:
        rows = [t for t in covered if ta["short"] in tech[t]["tactics"]]
        if not rows:
            continue
        lines += ["## %s" % ta["name"], "", "| Technique | Detections |", "| :--- | :--- |"]
        for t in rows:
            ds = ", ".join("[%s](detection-registry.md#%s) %s%s" % (
                d["id"], d["anchor"], plain(d["name"]).replace("|", "\\|"),
                " (inferred)" if any(m["t"] == t and m["inferred"] for m in d["maps"]) else "") for d in bt[t])
            lines.append("| [%s](%s) %s | %s |" % (t, url_of(t), tech[t]["name"], ds))
        lines.append("")
    none = [d for d in data["detections"] if not d["maps"]]
    lines += ["## Telemetry without a technique", "",
              "These detections record activity for hunting or support others; the registry gives no technique.", ""]
    for d in none:
        lines.append("- [%s](detection-registry.md#%s) %s" % (d["id"], d["anchor"], plain(d["name"])))
    lines.append("")
    if data["siem"]:
        lines += ["## SIEM rules over this telemetry", "",
                  "Behaviors the registry leaves to SIEM rules (no extra audit rule).", "",
                  "| Behavior | Techniques |", "| :--- | :--- |"]
        for s in data["siem"]:
            beh = re.sub("<[^>]+>", "", s["behavior"]).replace("|", "\\|")
            lines.append("| %s | %s |" % (html.unescape(beh), ", ".join("[%s](%s)" % (t, url_of(t)) for t in s["t"])))
        lines.append("")
    if data["planned"]:
        lines += ["## Planned", "", "From the [roadmap](roadmap.md#to-do).", "",
                  "| Priority | Attack | Techniques |", "| :--- | :--- | :--- |"]
        for p in data["planned"]:
            lines.append("| %d | %s | %s |" % (p["priority"], html.unescape(re.sub("<[^>]+>", "", p["attack"])),
                                                ", ".join("[%s](%s)" % (t, url_of(t)) for t in p["t"])))
        lines.append("")
    na = [t for t in sorted(tech) if tech[t].get("na")]
    lines += ["## Not Linux", "",
              "%d of the %d techniques and sub-techniques of ATT&CK Enterprise are not for Linux (the platforms on their "
              "ATT&CK page)" % (len(na), len(tech)),
              "and have no detection here. They are not gaps in the coverage.", ""]
    for g in NOT_LINUX:
        rows = [t for t in na if tech[t]["na"] == g["key"]]
        if not rows:
            continue
        lines += ["### %s (%d)" % (g["name"], len(rows)), "", g["why"], "",
                  "| Technique | Platforms |", "| :--- | :--- |"]
        for t in rows:
            name = tech[t]["name"]
            if "." in t:
                name = "%s: %s" % (tech[t.split(".")[0]]["name"], name)
            lines.append("| [%s](%s) %s | %s |" % (t, url_of(t), name, ", ".join(tech[t]["platforms"])))
        lines.append("")
    return "\n".join(lines)


def main(argv):
    check = "--check" in argv
    if "--stix" in argv:
        i = argv.index("--stix")
        if i + 1 >= len(argv):
            die("--stix needs a file")
        trimmed = json.dumps(trim_stix(argv[i + 1]), indent=0, sort_keys=True, ensure_ascii=False) + "\n"
        with open(os.path.join(REPO, ENTERPRISE), "w") as f:
            f.write(trimmed)
    for a in argv:
        if a.startswith("-") and a not in ("--check", "--stix"):
            die("unknown option %s (use --check or --stix FILE)" % a)
    att = json.load(open(os.path.join(REPO, ENTERPRISE)))
    data = build(att)
    outs = {OUT_HTML: render_html(data), OUT_LAYER: render_layer(data), OUT_MD: render_md(data)}
    stale = []
    for path, text in outs.items():
        full = os.path.join(REPO, path)
        old = open(full).read() if os.path.exists(full) else None
        if old != text:
            stale.append(path)
            if not check:
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w") as f:
                    f.write(text)
    if check:
        if stale:
            die("out of date (run python3 -I scripts/gen-attack-map.py): " + ", ".join(stale))
        print("attack map up to date: %d detections, %d techniques" % (len(data["detections"]),
                                                                       len(by_technique(data))))
    else:
        print("wrote " + (", ".join(stale) if stale else "nothing (up to date)"))


if __name__ == "__main__":
    main(sys.argv[1:])
