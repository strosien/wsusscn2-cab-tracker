#!/usr/bin/env python3
"""
Full analysis of Microsoft's WSUS offline scan file (wsusscn2.cab).

Run by the workflow only when the 5-minute check sees a new file modification date
(or on a manual run with force_analyze). Downloads the ~700 MB cab and records:

  releases.csv          one row per analyzed release: hashes, Authenticode signer and
                        signing time, Microsoft's internal build date, package ID/version,
                        update counts, and how many updates were added/removed/revised/
                        newly superseded versus the previous release
  updates.csv           snapshot of every classified update in the current cab (KB, title,
                        classification, products, revision, superseded flag). Overwritten
                        each release, so git history holds every past snapshot.
  changes/<date>.csv    the per-update differences from the previous snapshot

Needs: curl, cabextract and osslsigncode on Linux (the workflow installs them).
On Windows the signature falls back to PowerShell's Get-AuthenticodeSignature.

Usage: analyze_scancab.py [--work DIR] [--cab EXISTING.cab] [--force]
"""
import argparse
import csv
import datetime as dt
import email.utils
import hashlib
import html
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

URL = "https://go.microsoft.com/fwlink/?LinkID=74689"
ROOT = pathlib.Path(__file__).resolve().parent
NS = "{http://schemas.microsoft.com/msus/2004/02/OfflineSync}"

CLASSIFICATIONS = {
    "5c9376ab-8ce6-464a-b136-22113dd69801": "Applications",
    "434de588-ed14-48f5-8eed-a15e09a991f6": "Connectors",
    "e6cf1350-c01b-414d-a61f-263d14d133b4": "Critical Updates",
    "e0789628-ce08-4437-be74-2495b842f43b": "Definition Updates",
    "e140075d-8433-45c3-ad87-e72345b36078": "Developer Kits",
    "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0": "Drivers",
    "b54e7d24-7add-428f-8b75-90a396fa584f": "Feature Packs",
    "9511d615-35b2-47bb-927f-f73d8e9260bb": "Guidance",
    "0fa1201d-4330-4fa8-8ae9-b877473b6441": "Security Updates",
    "68c5b0a3-d1a6-4553-ae49-01d3a7827828": "Service Packs",
    "b4832bd8-e735-4761-8daf-37f882276dab": "Tools",
    "28bc880e-0592-4cbf-8f95-c79b17911d5f": "Update Rollups",
    "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83": "Updates",
    "3689bdc8-b205-4af4-8d4a-a63924c5e9d5": "Upgrades",
}

UPDATE_FIELDS = ["UpdateId", "RevisionNumber", "RevisionId", "KB", "Classification", "Products",
                 "Title", "MsrcSeverity", "ReleaseVersion", "SecurityBulletin", "CreationDateUtc",
                 "Superseded"]

RELEASE_FIELDS = ["LastModifiedUtc", "AnalyzedUtc", "BuildDateUtc", "BuildToPublishHours",
                  "SignedUtc", "SignedToPublishHours", "Signer", "SignerThumbprint", "SignatureCheck",
                  "Sha256", "Sha1",
                  "ContentLength", "PackageId", "PackageVersion", "ProtocolVersion",
                  "MinimumClientVersion", "InnerCabs", "TotalRevisions", "ClassifiedUpdates",
                  "SupersededUpdates", "Added", "Removed", "Revised", "NewlySuperseded",
                  "ChangesReport", "ChangesCsv", "EdgeServer"]


def log(msg):
    print(f"[{dt.datetime.now(dt.timezone.utc):%H:%M:%S}] {msg}", flush=True)


def iso(d):
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else ""


def parse_iso(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def hours_between(a, b):
    return round((b - a).total_seconds() / 3600, 2) if a and b else ""


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw)


# ---------------------------------------------------------------- download
def download(work):
    cab = work / "wsusscn2.cab"
    hdr_file = work / "headers.txt"
    log("Downloading wsusscn2.cab")
    run(["curl", "-sSL", "--retry", "3", "--retry-delay", "10", "-D", str(hdr_file), "-o", str(cab), URL])
    # The header dump holds one block per redirect; the last block is the file's.
    blocks = [b for b in hdr_file.read_text(errors="replace").split("\r\n\r\n") if b.strip()]
    headers = {}
    for line in blocks[-1].splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return cab, headers


def file_hashes(cab):
    log("Hashing")
    s256, s1 = hashlib.sha256(), hashlib.sha1()
    with open(cab, "rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            s256.update(chunk)
            s1.update(chunk)
    return s256.hexdigest().upper(), s1.hexdigest().upper()


# ---------------------------------------------------------------- signature
def parse_sig_time(text):
    text = re.sub(r"\s+", " ", text.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            pass
    return None


def signature(cab):
    log("Checking Authenticode signature")
    if shutil.which("osslsigncode"):
        ca = "/etc/ssl/certs/ca-certificates.crt"
        cmd = ["osslsigncode", "verify", "-in", str(cab)]
        if os.path.exists(ca):
            cmd += ["-CAfile", ca]
        p = subprocess.run(cmd, text=True, capture_output=True)
        out = p.stdout + "\n" + p.stderr
        signer = ""
        m = re.search(r"Signer's certificate:.*?Subject:\s*(.+)", out, re.S)
        if m:
            signer = m.group(1).strip()
            cn = re.search(r"CN\s*=\s*([^,/\n]+)", signer)
            signer = cn.group(1).strip() if cn else signer
        signed = None
        for pat in (r"Timestamp time:\s*(.+)", r"signature is timestamped:\s*(.+)", r"Signing time:\s*(.+)"):
            m = re.search(pat, out)
            if m and (signed := parse_sig_time(m.group(1))):
                break
        if "Signature verification: ok" in out:
            status = "Valid"
        elif re.search(r"verification: failed", out, re.I):
            status = "Failed (osslsigncode; may only mean the Microsoft root is not in the CA bundle)"
        else:
            status = "Unknown"
        (cab.parent / "signature.txt").write_text(out)
        return signed, signer, status
    if os.name == "nt":
        ps = ("$s=Get-AuthenticodeSignature -LiteralPath '{0}'; "
              "@{{Status=[string]$s.Status; Signer=$s.SignerCertificate.GetNameInfo('SimpleName',$false)}}"
              " | ConvertTo-Json").format(cab)
        p = subprocess.run(["powershell", "-NoProfile", "-Command", ps], text=True, capture_output=True)
        try:
            j = json.loads(p.stdout)
            return None, j.get("Signer", ""), j.get("Status", "")
        except ValueError:
            return None, "", "Unknown"
    return None, "", "Not checked (no osslsigncode)"


# ---------------------------------------------------------------- extraction
def cab_extract(cab, dest, pattern=None):
    dest.mkdir(parents=True, exist_ok=True)
    cmd = ["cabextract", "-q", "-d", str(dest)]
    if pattern:
        cmd += ["-F", pattern]
    subprocess.run(cmd + [str(cab)], check=True, capture_output=True)


def extract_all(cab, work):
    outer, meta, ext = work / "outer", work / "meta", work / "ext"
    if not (meta / "package.xml").exists():
        log("Extracting outer cab")
        cab_extract(cab, outer)
        cab_extract(outer / "package.cab", meta)
    inner = sorted(outer.glob("package*.cab"), key=lambda p: int(re.sub(r"\D", "", p.stem) or 1))
    if not (ext / "x").exists():
        log(f"Extracting update properties from {len(inner) - 1} inner cabs")
        for c in inner:
            if c.name == "package.cab":
                continue
            cab_extract(c, ext, "x/*")
            cab_extract(c, ext, "l/en/*")
        if not (ext / "x").exists():
            raise RuntimeError("cabextract -F filter extracted nothing; check path pattern")
    return meta / "package.xml", ext, len(inner)


# ---------------------------------------------------------------- parse
def parse_package(package_xml):
    log("Parsing package.xml")
    pkg, updates = {}, {}
    for event, el in ET.iterparse(package_xml, events=("start", "end")):
        if event == "start" and el.tag == NS + "OfflineSyncPackage":
            pkg = dict(el.attrib)
        elif event == "end" and el.tag == NS + "Update":
            a = el.attrib
            cls, products = "", []
            cats = el.find(NS + "Categories")
            if cats is not None:
                for c in cats:
                    if c.get("Type") == "UpdateClassification":
                        cls = c.get("Id")
                    elif c.get("Type") == "Product":
                        products.append(c.get("Id"))
            updates[a["UpdateId"]] = {
                "UpdateId": a["UpdateId"],
                "RevisionNumber": a.get("RevisionNumber", ""),
                "RevisionId": a.get("RevisionId", ""),
                "CreationDateUtc": a.get("CreationDate", ""),
                "ClassId": cls,
                "ProductIds": products,
                "Superseded": el.find(NS + "SupersededBy") is not None,
            }
            el.clear()
    return pkg, updates


def read_text(path):
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except FileNotFoundError:
        return ""


def tag(text, name):
    m = re.search(rf"<{name}>(.*?)</{name}>", text, re.S)
    return html.unescape(m.group(1).strip()) if m else ""


def attr(text, name):
    m = re.search(rf'\b{name}="([^"]*)"', text)
    return html.unescape(m.group(1).strip()) if m else ""


def build_rows(updates, ext):
    log("Reading KB numbers and titles")
    title_cache = {}

    def title_of(rev):
        if rev not in title_cache:
            title_cache[rev] = tag(read_text(ext / "l" / "en" / rev), "Title")
        return title_cache[rev]

    rows = []
    for u in updates.values():
        if not u["ClassId"]:
            continue  # detectoids, categories and bundled child packages
        x = read_text(ext / "x" / u["RevisionId"])
        kbs = sorted(set(re.findall(r"<KBArticleID>\s*(\d+)\s*</KBArticleID>", x)), key=int)
        products = []
        for pid in u["ProductIds"]:
            p = updates.get(pid)
            products.append(title_of(p["RevisionId"]) if p else pid)
        rows.append({
            "UpdateId": u["UpdateId"],
            "RevisionNumber": u["RevisionNumber"],
            "RevisionId": u["RevisionId"],
            "KB": ";".join(kbs),
            "Classification": CLASSIFICATIONS.get(u["ClassId"], u["ClassId"]),
            "Products": ";".join(sorted(p for p in products if p)),
            "Title": title_of(u["RevisionId"]),
            "MsrcSeverity": attr(x, "MsrcSeverity") or tag(x, "MsrcSeverity"),
            "ReleaseVersion": attr(x, "ReleaseVersion"),
            "SecurityBulletin": tag(x, "SecurityBulletinID"),
            "CreationDateUtc": u["CreationDateUtc"],
            "Superseded": "True" if u["Superseded"] else "False",
        })
    rows.sort(key=lambda r: r["UpdateId"])
    return rows


def diff(prev_rows, rows):
    prev = {r["UpdateId"]: r for r in prev_rows}
    cur = {r["UpdateId"]: r for r in rows}
    out = []  # (change, current-or-removed row, previous row or None)
    for uid, r in cur.items():
        p = prev.get(uid)
        if p is None:
            out.append(("Added", r, None))
        else:
            if p["RevisionNumber"] != r["RevisionNumber"]:
                out.append(("Revised", r, p))
            if p["Superseded"] == "False" and r["Superseded"] == "True":
                out.append(("NewlySuperseded", r, p))
    for uid, p in prev.items():
        if uid not in cur:
            out.append(("Removed", p, p))
    out.sort(key=lambda t: (CHANGE_ORDER.index(t[0]), t[1]["Classification"], t[1]["Title"]))
    return out


CHANGE_ORDER = ["Added", "Revised", "NewlySuperseded", "Removed"]
CHANGE_HEADINGS = {
    "Added": "Added (new to this cab)",
    "Revised": "Revised (new revision of an update already in the cab)",
    "NewlySuperseded": "Newly superseded",
    "Removed": "Removed (no longer in the cab)",
}


def md(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def write_report(path, release, prev, changes):
    """Markdown report: new vs previous cab metadata, counts, and every changed update."""
    lines = [f"# wsusscn2.cab release {release['LastModifiedUtc']}", ""]
    if prev:
        lines += [f"Changes since the previous cab ({prev['LastModifiedUtc']}).", ""]
    else:
        lines += ["Baseline: first cab analyzed, so there is no previous cab to compare against.", ""]

    lines += ["## Cab metadata", "", "| | This cab | Previous cab |", "|---|---|---|"]
    meta = [
        ("Server Last-Modified (UTC)", "LastModifiedUtc"),
        ("Microsoft build date (UTC)", "BuildDateUtc"),
        ("Signed (UTC)", "SignedUtc"),
        ("Build to publish (hours)", "BuildToPublishHours"),
        ("Signature check", "SignatureCheck"),
        ("Signer certificate thumbprint", "SignerThumbprint"),
        ("SHA-256", "Sha256"),
        ("SHA-1", "Sha1"),
        ("Size (bytes)", "ContentLength"),
        ("Package ID", "PackageId"),
        ("Package / protocol version", None),
        ("Minimum client version", "MinimumClientVersion"),
        ("Inner cabs", "InnerCabs"),
        ("Update revisions (all)", "TotalRevisions"),
        ("Classified updates", "ClassifiedUpdates"),
        ("Superseded updates", "SupersededUpdates"),
    ]
    for label, key in meta:
        if key is None:
            cur_v = f"{release['PackageVersion']} / {release['ProtocolVersion']}"
            prev_v = f"{prev.get('PackageVersion', '')} / {prev.get('ProtocolVersion', '')}" if prev else ""
        else:
            cur_v, prev_v = release.get(key, ""), (prev.get(key, "") if prev else "")
        if key in ("Sha256", "Sha1", "PackageId", "SignerThumbprint"):
            cur_v, prev_v = (f"`{v}`" if v else "" for v in (cur_v, prev_v))
        lines.append(f"| {label} | {md(cur_v)} | {md(prev_v)} |")
    lines.append("")

    if changes is not None:
        counts = {k: sum(1 for c in changes if c[0] == k) for k in CHANGE_ORDER}
        lines += ["## Summary", "", "| Change | Updates |", "|---|---|"]
        lines += [f"| {CHANGE_HEADINGS[k]} | {counts[k]} |" for k in CHANGE_ORDER]
        lines += ["", f"Full detail, including update IDs: [{path.stem}.csv]({path.stem}.csv)", ""]
        for k in CHANGE_ORDER:
            items = [c for c in changes if c[0] == k]
            if not items:
                continue
            lines += [f"## {CHANGE_HEADINGS[k]} ({len(items)})", ""]
            rev_col = " Revision |" if k == "Revised" else ""
            lines += [f"| KB | Title | Classification | Severity | Products |{rev_col}",
                      "|---|---|---|---|---|" + ("---|" if rev_col else "")]
            for _, r, p in items:
                rev = f" {p['RevisionNumber']} → {r['RevisionNumber']} |" if k == "Revised" else ""
                lines.append(f"| {md(r['KB'])} | {md(r['Title'])} | {md(r['Classification'])} | "
                             f"{md(r.get('MsrcSeverity', ''))} | {md(r['Products'])} |{rev}")
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def snapshot_from_git(last_modified):
    """updates.csv as committed by the analysis of an earlier release, or None."""
    try:
        sha = run(["git", "-C", str(ROOT), "log", "-1", "--format=%H",
                   f"--grep=Analysis of wsusscn2.cab release {last_modified}"]).stdout.strip()
        if not sha:
            return None
        text = run(["git", "-C", str(ROOT), "show", f"{sha}:updates.csv"]).stdout
        return list(csv.DictReader(text.lstrip("\ufeff").splitlines()))
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def write_changelog(releases):
    lines = ["# wsusscn2.cab release log", "",
             "Newest first. Each release links to its change report (metadata compared with the "
             "previous cab, plus every update added, revised, newly superseded or removed).", "",
             "| Released (Last-Modified, UTC) | Microsoft build (UTC) | Classified updates | Added | Revised | Newly superseded | Removed | Report |",
             "|---|---|---|---|---|---|---|---|"]
    for r in reversed(releases):
        report = r.get("ChangesReport", "")
        link = f"[report]({report})" if report else ""
        lines.append(f"| {r['LastModifiedUtc']} | {r.get('BuildDateUtc', '')} | {r.get('ClassifiedUpdates', '')} | "
                     f"{r.get('Added', '')} | {r.get('Revised', '')} | {r.get('NewlySuperseded', '')} | "
                     f"{r.get('Removed', '')} | {link} |")
    (ROOT / "CHANGELOG.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "scancab"))
    ap.add_argument("--cab", help="use an already-downloaded cab instead of downloading")
    ap.add_argument("--force", action="store_true", help="analyze even if this release is already in releases.csv")
    ap.add_argument("--windows-sig", help="JSON from the workflow's Windows signature job")
    args = ap.parse_args()

    work = pathlib.Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    if args.cab:
        cab, headers = pathlib.Path(args.cab), {}
    else:
        cab, headers = download(work)

    lm = email.utils.parsedate_to_datetime(headers["last-modified"]) if "last-modified" in headers else \
        dt.datetime.fromtimestamp(cab.stat().st_mtime, dt.timezone.utc)
    sha256, sha1 = file_hashes(cab)

    releases_path = ROOT / "releases.csv"
    releases = list(csv.DictReader(open(releases_path, encoding="utf-8-sig"))) if releases_path.exists() else []
    if not args.force and any(r["LastModifiedUtc"] == iso(lm) and r["Sha256"] == sha256 for r in releases):
        log(f"Release {iso(lm)} already analyzed; nothing to do")
        return

    signed, signer, sig_status = signature(cab)
    thumbprint = ""
    # Linux lacks Microsoft's root CAs, so the workflow also verifies the signature on a
    # Windows runner and passes the result in. Trust it only if it saw the same file.
    if args.windows_sig and os.path.exists(args.windows_sig):
        w = json.load(open(args.windows_sig, encoding="utf-8-sig"))
        if w.get("Sha256", "").upper() == sha256:
            sig_status = f"{w.get('Status', '')} (Windows Authenticode)"
            thumbprint = w.get("SignerThumbprint", "")
            signer = signer or w.get("Signer", "")
        else:
            sig_status += f"; Windows check saw a different file ({w.get('Sha256', '')[:12]}...)"
    package_xml, ext, inner_count = extract_all(cab, work)
    pkg, updates = parse_package(package_xml)
    rows = build_rows(updates, ext)

    updates_path = ROOT / "updates.csv"
    prev_rows = list(csv.DictReader(open(updates_path, encoding="utf-8-sig"))) if updates_path.exists() else None
    earlier = [r for r in releases if r["LastModifiedUtc"] != iso(lm)]
    if len(earlier) < len(releases):
        # Re-analyzing a release already recorded: updates.csv is this release's own snapshot,
        # so compare with the previous release's snapshot from git history instead.
        prev_rows = snapshot_from_git(earlier[-1]["LastModifiedUtc"]) if earlier else None
    stamp = f"{lm.astimezone(dt.timezone.utc):%Y-%m-%dT%H%M%SZ}"
    changes_dir = ROOT / "changes"
    changes_dir.mkdir(exist_ok=True)
    changes, counts, changes_csv = None, {}, ""
    if prev_rows is not None:
        changes = diff(prev_rows, rows)
        counts = {k: sum(1 for c in changes if c[0] == k) for k in CHANGE_ORDER}
        changes_csv = f"changes/{stamp}.csv"
        with open(ROOT / changes_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Change", "PreviousRevisionNumber"] + UPDATE_FIELDS)
            for change, r, p in changes:
                prev_rev = p["RevisionNumber"] if p and change == "Revised" else ""
                w.writerow([change, prev_rev] + [r.get(k, "") for k in UPDATE_FIELDS])
        log(f"Changes vs previous snapshot: {counts}")

    with open(updates_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=UPDATE_FIELDS)
        w.writeheader()
        w.writerows(rows)

    build = parse_iso(pkg.get("CreationDate", ""))
    release = {
        "LastModifiedUtc": iso(lm),
        "AnalyzedUtc": iso(dt.datetime.now(dt.timezone.utc)),
        "BuildDateUtc": iso(build),
        "BuildToPublishHours": hours_between(build, lm),
        "SignedUtc": iso(signed),
        "SignedToPublishHours": hours_between(signed, lm),
        "Signer": signer,
        "SignerThumbprint": thumbprint,
        "SignatureCheck": sig_status,
        "Sha256": sha256,
        "Sha1": sha1,
        "ContentLength": cab.stat().st_size,
        "PackageId": pkg.get("PackageId", ""),
        "PackageVersion": pkg.get("PackageVersion", ""),
        "ProtocolVersion": pkg.get("ProtocolVersion", ""),
        "MinimumClientVersion": pkg.get("MinimumClientVersion", ""),
        "InnerCabs": inner_count,
        "TotalRevisions": len(updates),
        "ClassifiedUpdates": len(rows),
        "SupersededUpdates": sum(1 for r in rows if r["Superseded"] == "True"),
        "Added": counts.get("Added", ""),
        "Removed": counts.get("Removed", ""),
        "Revised": counts.get("Revised", ""),
        "NewlySuperseded": counts.get("NewlySuperseded", ""),
        "ChangesReport": f"changes/{stamp}.md",
        "ChangesCsv": changes_csv,
        "EdgeServer": headers.get("x-served-by", ""),
    }
    # Compare against the latest earlier release (a forced re-run of the same release
    # replaces its row instead of comparing the cab with itself).
    releases = [r for r in releases if r["LastModifiedUtc"] != release["LastModifiedUtc"]]
    prev_release = releases[-1] if releases else None
    write_report(ROOT / release["ChangesReport"], release, prev_release, changes)

    releases.append(release)
    # Rewrite the whole file so older rows pick up any new columns.
    with open(releases_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=RELEASE_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(releases)
    write_changelog(releases)

    summary = ", ".join(f"{counts[k]} {k.lower()}" for k in CHANGE_ORDER) if counts else "baseline"
    (pathlib.Path(args.work) / "summary.txt").write_text(summary, encoding="utf-8")
    log("Release: " + json.dumps(release))


if __name__ == "__main__":
    sys.exit(main())
