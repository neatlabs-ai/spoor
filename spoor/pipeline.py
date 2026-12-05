"""One function the CLI and the web UI both call."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import detectors, injection, iocs, parsers, report, resolve
from . import settings as settings_mod

LOG_SUFFIXES = {".log", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".gz", ".w3c"}
MAX_EVENTS = 5_000_000
ZIP_MAX_MEMBERS = 2000
ZIP_MAX_TOTAL = 4 * 1024 ** 3        # uncompressed bytes across one archive
ZIP_MAX_RATIO = 200                  # compression ratio that smells like a zip bomb


def expand_zips(files: list[Path], suffixes, workdir: Path, names: dict, notes: list) -> list[Path]:
    """Replace each .zip with its readable members, extracted safely to workdir.

    Members are written under random names (no paths from the archive are used),
    nested archives are skipped, and size / count / ratio caps stop zip bombs.
    """
    import secrets
    import zipfile
    out = []
    for f in files:
        if f.suffix.lower() != ".zip":
            out.append(f)
            continue
        shown_zip = names.get(str(f), f.name)
        try:
            zf = zipfile.ZipFile(f)
        except (zipfile.BadZipFile, OSError):
            notes.append({"name": shown_zip, "format": "skipped", "format_label": "Not read", "events": 0,
                          "records": 0, "skipped": 0, "kinds": {}, "fields": {}, "unmapped_columns": [],
                          "warnings": ["not a valid .zip file"], "error": "bad zip"})
            continue
        with zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            total, taken, skipped = 0, 0, []
            for m in members[:ZIP_MAX_MEMBERS]:
                inner = m.filename.replace("\\", "/").rsplit("/", 1)[-1]
                suffix = Path(inner).suffix.lower()
                if suffix == ".zip" or suffix not in suffixes or inner.startswith("."):
                    skipped.append(inner)
                    continue
                if m.file_size > ZIP_MAX_TOTAL or (m.compress_size and m.file_size / m.compress_size > ZIP_MAX_RATIO):
                    skipped.append(inner + " (too large or suspicious compression)")
                    continue
                total += m.file_size
                if total > ZIP_MAX_TOTAL:
                    skipped.append(inner + " (archive size limit reached)")
                    break
                dest = workdir / f"z{secrets.token_hex(6)}{''.join(Path(inner).suffixes[-2:])[:16]}"
                written = 0
                with zf.open(m) as src, open(dest, "wb") as dst:
                    while chunk := src.read(1 << 20):
                        written += len(chunk)
                        if written > m.file_size + 1024:   # header lied about the size
                            break
                        dst.write(chunk)
                names[str(dest)] = f"{shown_zip}/{m.filename}"[:200]
                out.append(dest)
                taken += 1
            if len(members) > ZIP_MAX_MEMBERS:
                skipped.append(f"{len(members) - ZIP_MAX_MEMBERS} more files (member limit)")
            if skipped:
                notes.append({"name": shown_zip, "format": "archive", "format_label": "Zip archive", "events": 0,
                              "records": taken, "skipped": len(skipped), "kinds": {}, "fields": {},
                              "unmapped_columns": [], "warnings": [f"Not read from the archive: {', '.join(skipped[:8])}"
                                                                  + (" ..." if len(skipped) > 8 else "")]})
    return out


def collect(paths: list[Path], suffixes=LOG_SUFFIXES) -> list[Path]:
    out = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            out += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in set(suffixes) | {".zip"})
        elif p.is_file():
            out.append(p)
    return out


def _as_dt(v) -> Optional[datetime]:
    if v is None or isinstance(v, datetime):
        return v
    return parsers.parse_ts(v)


def hunt(log_paths: list[Path], content_paths: Optional[list[Path]] = None,
         allowlist: Optional[Path] = None, ioc_files: Optional[list[Path]] = None,
         share_safe: bool = False, include_user_iocs: bool = True,
         cfg: Optional[detectors.Config] = None, display_names: Optional[dict] = None,
         progress=None, extra_ioc_sets: Optional[list] = None, also_share_safe: bool = False,
         home_url: str = "", settings: Optional[settings_mod.Settings] = None,
         since=None, until=None) -> dict:
    """Parse -> resolve proxies -> detect -> scan content -> build report data.

    `allowlist` may be a full settings file or the older allowlist-only file.
    """
    import tempfile
    with tempfile.TemporaryDirectory(prefix="spoor-zip-") as ztmp:
        return _hunt(log_paths, content_paths, allowlist, ioc_files, share_safe, include_user_iocs, cfg,
                     dict(display_names or {}), progress, extra_ioc_sets, also_share_safe, home_url, settings,
                     since, until, Path(ztmp))


def _hunt(log_paths, content_paths, allowlist, ioc_files, share_safe, include_user_iocs, cfg, display_names,
          progress, extra_ioc_sets, also_share_safe, home_url, settings, since, until, ztmp: Path) -> dict:
    st = settings or (settings_mod.load(allowlist) if allowlist else settings_mod.Settings())
    since, until = _as_dt(since), _as_dt(until)
    files, events = [], []
    log_files = expand_zips(collect(log_paths), LOG_SUFFIXES, ztmp, display_names, files)
    for f in log_files:
        name = display_names.get(str(f), f.name)
        if progress:
            progress(f"reading {name}")
        try:
            info, evs = parsers.parse_file_ex(f, name, st.field_map)
            if since or until:
                before = len(evs)
                evs = [e for e in evs if (not since or e.ts >= since) and (not until or e.ts <= until)]
                info["outside_window"] = before - len(evs)
                info["events"] = len(evs)
            files.append(info)
            events.extend(evs)
        except (parsers.ParseError, UnicodeError, OSError) as exc:
            files.append({"name": name, "format": "skipped", "format_label": "Not read", "events": 0,
                          "records": 0, "skipped": 0, "kinds": {}, "fields": {}, "unmapped_columns": [],
                          "warnings": [str(exc)[:200]], "error": str(exc)[:200]})
        if len(events) > MAX_EVENTS:
            files.append({"name": "(limit)", "format": "stopped", "format_label": "Stopped", "events": 0,
                          "kinds": {}, "fields": {}, "unmapped_columns": [],
                          "warnings": [f"Stopped after {MAX_EVENTS:,} events. Split the input or narrow the time window."],
                          "error": "event limit"})
            break
    events.sort(key=lambda e: e.ts)
    if progress:
        progress("finding real clients behind proxies / load balancers")
    resolve_info = resolve.resolve_clients(events, st.trusted_proxies)
    index = iocs.load_index(ioc_files, include_user=include_user_iocs)
    if extra_ioc_sets:
        index = iocs.IocIndex(index.sets + list(extra_ioc_sets))
    if progress:
        progress(f"running {len(report.DETECTORS)} detectors on {len(events):,} events")
    result = detectors.run(events, cfg=cfg or st.config, allow=st.allow, index=index)
    inj = None
    if content_paths:
        if progress:
            progress("scanning content for prompt injection")
        inj = []
        content_files = expand_zips(collect(content_paths, injection.TEXT_SUFFIXES), injection.TEXT_SUFFIXES,
                                    ztmp, display_names, [])
        for f in content_files:
            inj += injection.scan_file(f, display_names.get(str(f), f.name))
    ioc_sets = [{"name": s.name, "size": len(s.ips) + len(s.nets) + len(s.domains), "caveat": s.caveat}
                for s in index.sets]
    ctx = {"settings": st.summary(), "resolve": resolve_info,
           "window": [since.isoformat() if since else None, until.isoformat() if until else None]}

    def build(safe: bool) -> dict:
        d = report.build_data(result, events, files, ioc_sets, inj, share_safe=safe, ctx=ctx)
        if home_url:
            d["meta"]["home"] = home_url
        return d

    data = build(share_safe)
    html, csp = report.render_html(data)
    out = {"data": data, "html": html, "csp": csp, "result": result,
           "generated": datetime.now(timezone.utc)}
    if also_share_safe and not share_safe:
        out["share_data"] = build(True)
        out["share_html"], _ = report.render_html(out["share_data"])
    return out
