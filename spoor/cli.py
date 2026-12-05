"""SPOOR command line.

  spoor demo [--open]               synthetic attack data and a sample report
  spoor serve                       local web app (this computer only)
  spoor hunt LOGS... [options]      analyze logs; --formats html,pdf,docx,xlsx,md,stix,csv,json,blocklist|all
  spoor inspect FILE...             show how a log file will be read
  spoor guide [SOURCE]              quick start and where to find each kind of log
  spoor init                        write a starter spoor-settings.json
  spoor scan CONTENT...             prompt-injection scan only
  spoor iocs import FILE | list     indicators from a saved PSA/FLASH (txt/html/pdf)
  spoor rules [-o DIR]              Sigma / KQL / SPL hunt pack

Exit codes: 0 = nothing at or above 'suspicious', 2 = suspicious or likely agentic
activity found, 1 = usage or input error.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import webbrowser
from importlib import resources
from pathlib import Path

from . import __version__, exports, iocs, parsers, pipeline
from . import settings as settings_mod
from .injection import scan_paths
from .privacy import defang

C = {"crit": "\033[91m", "high": "\033[93m", "ok": "\033[92m", "dim": "\033[2m", "b": "\033[1m", "x": "\033[0m"}


def _c(key: str, text: str) -> str:
    if not sys.stdout.isatty():
        return text
    return C[key] + text + C["x"]


def _summary(data: dict, top: int = 8) -> None:
    ents = exports.grouped_entities(data, 10_000)
    print()
    n_src, n_files = data["meta"]["sources"], len(data["meta"]["files"])
    print(_c("b", f"SPOOR {__version__}") + f"  {data['meta']['event_count']:,} events · "
          f"{n_src:,} source{'s' if n_src != 1 else ''} · {n_files} file{'s' if n_files != 1 else ''}")
    for f in data["meta"]["files"]:
        label = f.get("format_label") or f["format"]
        print(_c("dim", f"  {f['name']}: {label}, {f['events']:,} events"))
        for w in f.get("warnings") or []:
            print(_c("high", f"    ! {w}"))
        if not f["events"] and not f.get("error"):
            print(_c("high", f"    ! Nothing read. Try: spoor inspect \"{f['name']}\""))
    story = data.get("story") or {}
    for w in (story.get("proxy") or {}).get("warnings", []):
        print(_c("high", "  ! " + w))
    if (story.get("proxy") or {}).get("rewritten"):
        print(_c("dim", f"  Load balancer handled: {story['proxy']['rewritten']:,} requests attributed to their real clients."))
    if not ents:
        print(_c("ok", "\n  No source triggered a detector."))
    else:
        bl = story.get("bottom_line") or []
        if bl:
            print()
            for b in bl[:4]:
                print("  " + _c("b", "• ") + b)
        print("\n  score  source                verdict                 detectors")
        for e in ents[:top]:
            key = "crit" if e["score"] >= 70 else "high" if e["score"] >= 40 else "dim"
            name = e["entity"] if e.get("cluster") == "group" else defang(e["entity"])
            print(_c(key, f"  {e['score']:>5}  {name:<21} {e['verdict'][:23]:<23} {' '.join(e['detectors'])}"))
        if len(ents) > top:
            print(_c("dim", f"  ... {len(ents) - top} more in the report"))
    gaps = (story.get("coverage") or {}).get("gaps") or []
    if gaps:
        print(_c("dim", "\n  Not covered by these logs: " + ", ".join(g["title"] for g in gaps)))
    if data.get("injection") is not None:
        flagged = [d for d in data["injection"] if d["severity"] != "none"]
        print(f"\n  Prompt-injection scan: {len(flagged)} of {len(data['injection'])} items flagged")
        for d in flagged[:6]:
            print(_c("crit" if d["severity"] in ("critical", "high") else "high", f"    {d['severity']:<8} {d['name']}"))
    print()


def _settings_from_args(a) -> settings_mod.Settings:
    path = a.settings or a.allowlist
    st = settings_mod.load(Path(path)) if path else settings_mod.Settings()
    if a.sensitivity:
        st.sensitivity = a.sensitivity
    if a.trusted_proxy:
        st.trusted_proxies = list(dict.fromkeys(st.trusted_proxies + a.trusted_proxy))
    if a.map:
        st.field_map.update(settings_mod.parse_kv(a.map, strict=True))
    return st


def _relative(value):
    """'7d', '12h', '30m', 'today', 'yesterday' -> ISO time (UTC); anything else unchanged."""
    import re as _re
    from datetime import datetime, timedelta, timezone
    if not value:
        return value
    v = value.strip().lower()
    now = datetime.now(timezone.utc)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if v == "today":
        return midnight.isoformat()
    if v == "yesterday":
        return (midnight - timedelta(days=1)).isoformat()
    m = _re.fullmatch(r"(\d+)\s*([dhm])", v)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        return (now - {"d": timedelta(days=n), "h": timedelta(hours=n), "m": timedelta(minutes=n)}[unit]).isoformat()
    return value


def _check_window(a):
    from .parsers import parse_ts
    a.since, a.until = _relative(a.since), _relative(a.until)
    since = parse_ts(a.since) if a.since else None
    until = parse_ts(a.until) if a.until else None
    if a.since and since is None:
        raise ValueError(f"couldn't read --since '{a.since}'. Try 7d, 12h, yesterday, 2026-11-28 or 2026-11-28T06:00")
    if a.until and until is None:
        raise ValueError(f"couldn't read --until '{a.until}'. Try 2026-12-05 or 2026-12-05T18:00")
    if since and until and since > until:
        raise ValueError("--since is later than --until")


def _formats(value: str) -> list[str]:
    if not value:
        return ["html"]
    if value.strip().lower() == "all":
        return [f for f, ok in exports.available().items() if ok]
    out = []
    for f in value.split(","):
        f = f.strip().lower()
        if f == "excel":
            f = "xlsx"
        if f == "word":
            f = "docx"
        if f == "markdown":
            f = "md"
        if f not in exports.FORMATS:
            raise SystemExit(f"error: unknown format '{f}'. Choose from: {', '.join(exports.ORDER)}, all")
        out.append(f)
    return list(dict.fromkeys(out))


def cmd_hunt(a) -> int:
    logs = [Path(p) for p in a.logs]
    missing = [str(p) for p in logs if not p.exists()]
    if missing:
        print(f"error: not found: {', '.join(missing)}", file=sys.stderr)
        return 1
    try:
        st = _settings_from_args(a)
        fmts = _formats(a.formats)
        _check_window(a)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    ok = exports.available()
    for f in fmts:
        if not ok.get(f):
            print(f"error: the {f} export needs an optional package. Install with: pip install \"spoor[full]\"", file=sys.stderr)
            return 1
    out = pipeline.hunt(logs, [Path(p) for p in a.content] if a.content else None, settings=st,
                        ioc_files=[Path(p) for p in a.iocs] if a.iocs else None,
                        share_safe=a.share_safe, include_user_iocs=not a.no_user_iocs,
                        since=a.since, until=a.until,
                        progress=None if a.quiet else (lambda m: print(_c("dim", "  " + m), file=sys.stderr)))
    try:
        written = _write_outputs(a, out, fmts)
    except OSError as exc:
        print(f"error: couldn't write the report to {a.output}: {exc.strerror or exc}. "
              "Choose another folder with -o.", file=sys.stderr)
        return 1
    if a.json:
        Path(a.json).write_text(json.dumps(out["data"], indent=2, default=str), encoding="utf-8")
    if not a.quiet:
        _summary(out["data"])
        for w in written:
            print(f"  Wrote: {w.resolve()}")
        if not a.share_safe:
            print(_c("dim", "  These outputs hold raw log data. Use --share-safe for copies you can pass on."))
    if a.open:
        first = next((w for w in written if w.suffix in (".html", ".pdf")), written[0])
        webbrowser.open(first.resolve().as_uri())
    worst = max((e["score"] for e in out["data"]["entities"]), default=0)
    return 2 if worst >= 40 else 0


def _write_outputs(a, out, fmts) -> list[Path]:
    dest = Path(a.output)
    if dest.suffix.lower() in (".html", ".htm") and fmts == ["html"]:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(out["html"], encoding="utf-8")
        written = [dest]
    else:
        folder = dest if not dest.suffix else dest.parent
        folder.mkdir(parents=True, exist_ok=True)
        written = []
        for f in fmts:
            body, fname, _ = exports.render(out["data"], f)
            target = folder / fname
            target.write_bytes(body)
            written.append(target)
    return written


def cmd_inspect(a) -> int:
    fm = settings_mod.parse_kv(a.map)
    for path in a.files:
        p = Path(path)
        try:
            info, evs = parsers.parse_file_ex(p, field_map=fm)
        except (parsers.ParseError, OSError) as exc:
            print(_c("crit", f"{p.name}: could not read - {exc}"))
            continue
        print(_c("b", f"\n{p.name}") + f"  read as {info['format_label']}")
        print(f"  {info['events']:,} events from {info['records']:,} records" + (f" ({info['skipped']:,} skipped)" if info["skipped"] else ""))
        if info["first"]:
            print(f"  time span {info['first'][:19]}Z to {info['last'][:19]}Z")
        print("  kinds: " + ", ".join(f"{k} {n:,}" for k, n in info["kinds"].items()))
        print("  fields found: " + ", ".join(f"{k} {v:.0%}" for k, v in info["fields"].items() if v))
        if info["unmapped_columns"]:
            print(_c("dim", "  columns not used: " + ", ".join(info["unmapped_columns"][:15])))
        for w in info["warnings"]:
            print(_c("high", "  ! " + w))
        for e in evs[:a.sample]:
            print(_c("dim", f"    {e.ts:%Y-%m-%d %H:%M:%S}Z {e.kind:<6} src={e.src or '-'} user={e.user or '-'} "
                              f"{e.method} {e.path[:50]} {e.status or e.outcome or ''} dest={e.dest or '-'}"))
    print(_c("dim", "\nMap unusual column names with --map field=Column, e.g. --map \"src=Client Address\""))
    return 0


def cmd_guide(a) -> int:
    from importlib import resources
    g = json.loads(resources.files("spoor.data").joinpath("guides.json").read_text(encoding="utf-8"))
    if not a.source:
        print(_c("b", "Quick start"))
        for i, q in enumerate(g["quickstart"], 1):
            print(f"  {i}. {q['title']}")
            print(_c("dim", f"     {q['detail']}"))
            if q.get("cli"):
                print(f"     $ {q['cli']}")
        print(_c("b", "\nLog sources") + "  (spoor guide <id> for steps)")
        for src in g["sources"]:
            print(f"  {src['id']:<8} {src['name']}")
        return 0
    match = [x for x in g["sources"] if x["id"] == a.source.lower() or a.source.lower() in x["name"].lower()]
    if not match:
        print(f"error: no guide for '{a.source}'. Try: {', '.join(x['id'] for x in g['sources'])}", file=sys.stderr)
        return 1
    for src in match:
        print(_c("b", src["name"]))
        print(_c("dim", "  " + src["why"]))
        for i, step in enumerate(src["steps"], 1):
            print(f"  {i}. {step}")
        if src.get("notes"):
            print(_c("high", "  Note: " + src["notes"]))
    return 0


def cmd_init(a) -> int:
    dest = Path(a.output)
    if dest.exists() and not a.force:
        print(f"error: {dest} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    dest.write_text(json.dumps(settings_mod.EXAMPLE, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {dest.resolve()}")
    print(_c("dim", "  Edit it: list your own scanners, approved AI users and load balancers, then use --settings " + dest.name))
    return 0


def cmd_scan(a) -> int:
    results = scan_paths([Path(p) for p in a.paths])
    flagged = [d for d in results if d.hits]
    for d in results:
        if not d.hits and not a.verbose:
            continue
        key = "crit" if d.severity in ("critical", "high") else "high" if d.hits else "ok"
        print(_c(key, f"{d.severity.upper():<9}") + f" {d.name}" + (f"  ({d.error})" if d.error else ""))
        for h in d.hits:
            print(f"   {h.check} {h.title}")
            print(_c("dim", f"     {h.excerpt}"))
    print(f"\n{len(flagged)} of {len(results)} items flagged.")
    return 2 if flagged else 0


def cmd_iocs(a) -> int:
    if a.iocs_cmd == "import":
        try:
            path, doc = iocs.import_alert(Path(a.file), name=a.name, keep_private=a.keep_private)
        except (OSError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        m = doc["meta"]
        print(f"Imported {m['ip_count']} IPs/CIDRs and {m['domain_count']} domains from {doc['source']}")
        print(f"  saved to {path}")
        print(f"  source sha256 {m['source_sha256'][:16]}...")
        if m["skipped_non_public"]:
            print(_c("dim", f"  skipped {len(m['skipped_non_public'])} private/reserved/example addresses"))
        print(_c("high", "  Review the list before relying on it. " + iocs.CAVEAT))
        return 0
    if a.iocs_cmd == "list":
        idx = iocs.load_index()
        for s in idx.sets:
            print(f"{s.name:<28} {len(s.ips) + len(s.nets):>5} IPs  {len(s.domains):>4} domains  {s.source}")
        print(_c("dim", f"\nUser sets live in {iocs.user_ioc_dir()}"))
        return 0
    return 1


def cmd_demo(a) -> int:
    from . import demo
    out = Path(a.output)
    paths = demo.generate(out)
    res = pipeline.hunt([paths["logs"]], [paths["content"]], allowlist=paths["allowlist"],
                        ioc_files=[paths["iocs"]], include_user_iocs=False)
    (out / "spoor-demo-report.html").write_text(res["html"], encoding="utf-8")
    share = pipeline.hunt([paths["logs"]], [paths["content"]], allowlist=paths["allowlist"],
                          ioc_files=[paths["iocs"]], include_user_iocs=False, share_safe=True)
    (out / "spoor-demo-report-share-safe.html").write_text(share["html"], encoding="utf-8")
    if a.all_formats:
        for f, okf in exports.available().items():
            if okf and f != "html":
                body, fname, _ = exports.render(res["data"], f)
                (out / fname).write_bytes(body)
    _summary(res["data"])
    print(f"  Demo data: {out.resolve()}")
    print(f"  Report:    {(out / 'spoor-demo-report.html').resolve()}")
    print(f"  Share-safe:{(out / 'spoor-demo-report-share-safe.html').resolve()}")
    if a.open:
        webbrowser.open((out / "spoor-demo-report.html").resolve().as_uri())
    return 0


def cmd_rules(a) -> int:
    dest = Path(a.output)
    dest.mkdir(parents=True, exist_ok=True)
    src = resources.files("spoor.rules")
    n = 0
    for item in src.iterdir():
        if item.name.endswith((".yml", ".kql", ".spl", ".md")):
            (dest / item.name).write_text(item.read_text(encoding="utf-8"), encoding="utf-8")
            n += 1
    print(f"Wrote {n} hunt-pack files to {dest.resolve()}")
    return 0


def cmd_serve(a) -> int:
    from .web import serve
    return serve(host=a.host, port=a.port, open_browser=not a.no_browser, allow_remote=a.i_understand_remote)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="spoor", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Find the tracks agentic attack frameworks leave in your logs. Local-only, detect-only.",
        epilog="new here?  spoor demo --open   then   spoor guide   then   spoor serve")
    p.add_argument("--version", action="version", version=f"SPOOR {__version__}")
    sub = p.add_subparsers(dest="cmd")

    d = sub.add_parser("demo", help="generate synthetic attack data and a sample report")
    d.add_argument("-o", "--output", default="spoor-demo")
    d.add_argument("--open", action="store_true")
    d.add_argument("--all-formats", action="store_true", help="also write every export format")
    d.set_defaults(fn=cmd_demo)

    w = sub.add_parser("serve", help="local web UI (binds to this computer only)")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--no-browser", action="store_true")
    w.add_argument("--i-understand-remote", action="store_true", help=argparse.SUPPRESS)
    w.set_defaults(fn=cmd_serve)

    h = sub.add_parser("hunt", help="analyze logs and write an HTML report")
    h.add_argument("logs", nargs="+", help="log files or folders")
    h.add_argument("-o", "--output", default="spoor-report.html",
                   help="report file (.html) or a folder when exporting several formats")
    h.add_argument("-f", "--formats", default="html",
                   help="comma list: html,pdf,docx,xlsx,md,stix,csv,json,blocklist - or 'all'")
    h.add_argument("--settings", help="spoor-settings.json (allowlist, trusted proxies, field map, thresholds)")
    h.add_argument("--sensitivity", choices=list(settings_mod.PRESETS), help="quiet | balanced | thorough")
    h.add_argument("--since", help="only events at or after this time (UTC): 7d, 12h, yesterday, 2026-11-28 or 2026-11-28T06:00")
    h.add_argument("--until", help="only events at or before this time (UTC)")
    h.add_argument("--trusted-proxy", action="append", metavar="IP_OR_CIDR",
                   help="your load balancer / CDN / reverse proxy (repeatable)")
    h.add_argument("--map", action="append", metavar="FIELD=COLUMN", help="map an unusual column name (repeatable)")
    h.add_argument("--json", help="also write machine-readable results here")
    h.add_argument("--content", nargs="*", help="emails/tickets/docs to scan for prompt injection")
    h.add_argument("--share-safe", action="store_true", help="pseudonymize users, internal IPs and hostnames")
    h.add_argument("--allowlist", help=argparse.SUPPRESS)  # older name for --settings
    h.add_argument("--iocs", nargs="*", help="extra indicator JSON files")
    h.add_argument("--no-user-iocs", action="store_true", help="ignore indicator sets you imported earlier")
    h.add_argument("--open", action="store_true", help="open the report when done")
    h.add_argument("-q", "--quiet", action="store_true")
    h.set_defaults(fn=cmd_hunt)

    ins = sub.add_parser("inspect", help="show how SPOOR reads a log file (format, fields, sample)")
    ins.add_argument("files", nargs="+")
    ins.add_argument("--map", action="append", metavar="FIELD=COLUMN")
    ins.add_argument("--sample", type=int, default=5)
    ins.set_defaults(fn=cmd_inspect)

    gd = sub.add_parser("guide", help="quick start and where to find each kind of log")
    gd.add_argument("source", nargs="?", help="entra, m365, okta, iis, adfs, web, cdn, proxy, audit, content")
    gd.set_defaults(fn=cmd_guide)

    it = sub.add_parser("init", help="write a starter spoor-settings.json")
    it.add_argument("-o", "--output", default="spoor-settings.json")
    it.add_argument("--force", action="store_true")
    it.set_defaults(fn=cmd_init)

    s = sub.add_parser("scan", help="scan content for prompt injection only")
    s.add_argument("paths", nargs="+")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_scan)

    i = sub.add_parser("iocs", help="manage indicator sets")
    isub = i.add_subparsers(dest="iocs_cmd")
    ii = isub.add_parser("import", help="extract indicators from a saved alert (txt/html/pdf)")
    ii.add_argument("file")
    ii.add_argument("--name")
    ii.add_argument("--keep-private", action="store_true", help="keep private/reserved addresses (not recommended)")
    isub.add_parser("list", help="show loaded indicator sets")
    i.set_defaults(fn=cmd_iocs)

    r = sub.add_parser("rules", help="export the Sigma / KQL / SPL hunt pack")
    r.add_argument("-o", "--output", default="spoor-hunt-pack")
    r.set_defaults(fn=cmd_rules)

    a = p.parse_args(argv)
    if not getattr(a, "fn", None):
        p.print_help()
        return 1
    if a.cmd == "iocs" and not a.iocs_cmd:
        i.print_help()
        return 1
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        print("\nStopped. Nothing was left behind in temporary folders.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
