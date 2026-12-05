"""Local web UI.

Security model - built for people who are not going to read this file:
- Binds to 127.0.0.1 only. Other machines on your network cannot reach it.
- A random access token is minted at start-up and handed to your browser
  once (the link printed in the terminal). Every request must carry it as an
  HttpOnly, SameSite=Strict cookie. Other local programs and web pages can't use it.
- The Host header must be the loopback address (blocks DNS-rebinding).
- Every form post carries a CSRF token and is checked against Origin.
- Uploads go to a private temp folder and are deleted as soon as the hunt
  finishes. Results live in memory only, and vanish on Clear or exit.
- Strict security headers on every response; no third-party assets; SPOOR
  never makes an outbound connection.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import tempfile
import threading
import time
import webbrowser
from collections import OrderedDict
from pathlib import Path

from flask import Flask, Response, abort, make_response, redirect, request

from . import __version__, exports, iocs, pipeline
from . import settings as settings_mod
from .report import _asset, _sha, safe_json


def _asset_data(name: str) -> str:
    from importlib import resources
    return resources.files("spoor.data").joinpath(name).read_text(encoding="utf-8")

MAX_UPLOAD = 512 * 1024 ** 2
MAX_RUNS = 5
COOKIE = "spoor_session"


def _safe_name(name: str) -> str:
    name = Path(name or "upload").name
    name = re.sub(r"[^A-Za-z0-9._\- ]+", "_", name).strip(" .") or "upload"
    return name[:120]


def create_app(token: str, port: int) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
    app.config["SESSION_COOKIE_SECURE"] = False  # loopback http
    csrf = hmac.new(token.encode(), b"spoor-csrf", hashlib.sha256).hexdigest()
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    runs: "OrderedDict[str, dict]" = OrderedDict()
    lock = threading.Lock()

    app_css, app_js = _asset("app.css"), _asset("app.js")
    app_csp = (f"default-src 'none'; script-src {_sha(app_js)}; style-src {_sha(app_css)}; "
               "img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

    @app.before_request
    def guard():
        if request.host not in allowed_hosts:
            abort(421)
        if request.path == "/login":
            return None
        cookie = request.cookies.get(COOKIE, "")
        if not cookie or not hmac.compare_digest(cookie, token):
            return _locked()
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and origin not in {f"http://{h}" for h in allowed_hosts}:
                abort(403)
            if not hmac.compare_digest(request.form.get("csrf", ""), csrf):
                abort(403)
        return None

    @app.after_request
    def headers(resp: Response):
        resp.headers.setdefault("Content-Security-Policy", app_csp)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        # same-origin: browsers still send a real Origin on our own form posts
        # (no-referrer makes Chrome send "Origin: null"), and nothing goes to other sites
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), clipboard-read=()"
        return resp

    def _locked():
        return Response("SPOOR is locked. Open it with the link printed in the terminal window "
                        "(it contains a one-time access key).", status=403, mimetype="text/plain")

    @app.get("/login")
    def login():
        t = request.args.get("t", "")
        if not hmac.compare_digest(t, token):
            return _locked()
        resp = make_response(redirect("/"))
        resp.set_cookie(COOKIE, token, httponly=True, samesite="Strict", path="/")
        return resp

    def page(state: dict) -> Response:
        html = (_asset("app.html").replace("__CSS__", app_css).replace("__JS__", app_js)
                .replace("__STATE__", safe_json(state)))
        return Response(html, mimetype="text/html")

    guides = json.loads(_asset_data("guides.json"))
    fmt_ok = exports.available()
    fmt_list = [{"id": k, "label": exports.FORMATS[k][0], "desc": exports.FORMATS[k][3]} for k in exports.ORDER if fmt_ok.get(k)]

    def _state(error: str = "", view: str = "home") -> dict:
        with lock:
            items = [{"id": k, "title": v["title"], "created": v["created"], "score": v["score"],
                      "verdict": v["verdict"], "events": v["events"], "has_share": bool(v.get("share_html"))}
                     for k, v in reversed(runs.items())]
        user_sets = sorted(p.stem for p in iocs.user_ioc_dir().glob("*.json")) if iocs.user_ioc_dir().is_dir() else []
        return {"csrf": csrf, "runs": items, "version": __version__, "error": error, "view": view,
                "user_ioc_sets": user_sets, "max_mb": MAX_UPLOAD // 1024 ** 2, "formats": fmt_list,
                "presets": settings_mod.PRESET_HELP, "guides": guides if view == "help" else None,
                "fields": list(settings_mod.FIELD_NAMES)}

    @app.get("/")
    def index():
        return page(_state())

    @app.get("/help")
    def help_page():
        return page(_state(view="help"))

    def _store(res: dict, title: str) -> str:
        run_id = secrets.token_urlsafe(9)
        top = res["data"]["entities"][0] if res["data"]["entities"] else None
        with lock:
            runs[run_id] = {"title": title, "created": time.strftime("%H:%M:%S"),
                            "html": res["html"], "csp": res["csp"], "share_html": res.get("share_html"),
                            "data": res["data"], "share_data": res.get("share_data"),
                            "score": top["score"] if top else 0, "verdict": top["verdict"] if top else "Nothing flagged",
                            "events": res["data"]["meta"]["event_count"]}
            while len(runs) > MAX_RUNS:
                runs.popitem(last=False)
        return run_id

    @app.post("/analyze")
    def analyze():
        logs = request.files.getlist("logs")
        if not [f for f in logs if f.filename] and not [f for f in request.files.getlist("content") if f.filename]:
            return page(_state("Add log files to hunt through, or content to scan for prompt injection (or both)."))
        with tempfile.TemporaryDirectory(prefix="spoor-") as tmp:
            tmpd = Path(tmp)
            names: dict[str, str] = {}

            def save(files, sub):
                d = tmpd / sub
                d.mkdir()
                out = []
                for i, f in enumerate(files):
                    if not f or not f.filename:
                        continue
                    shown = _safe_name(f.filename)
                    # random on-disk name, original suffix kept for format detection
                    suffix = "".join(Path(shown).suffixes[-2:])[:16]
                    dest = d / f"{i:03d}-{secrets.token_hex(4)}{suffix}"
                    f.save(dest)
                    names[str(dest)] = shown
                    out.append(dest)
                return out

            log_paths = save(logs, "logs")
            content = save(request.files.getlist("content"), "content")
            allow = save(request.files.getlist("settings") or request.files.getlist("allowlist"), "allow")
            ind = save(request.files.getlist("indicators"), "iocs")
            extra = []
            for p in ind:
                try:
                    extra.append(iocs.set_from_file(p, names[str(p)]))
                except (OSError, RuntimeError, ValueError) as exc:
                    return page(_state(f"Could not read indicator file {names[str(p)]}: {exc}"))
            try:
                st = settings_mod.load(allow[0]) if allow else settings_mod.Settings()
                form = request.form
                if form.get("sensitivity") in settings_mod.PRESETS:
                    st.sensitivity = form["sensitivity"]
                extra_proxies = [x.strip() for x in re.split(r"[\s,]+", form.get("trusted_proxies", "")) if x.strip()]
                st.trusted_proxies = list(dict.fromkeys(st.trusted_proxies + extra_proxies))[:200]
                st.field_map.update(settings_mod.parse_kv(form.get("field_map", "").splitlines()))
                res = pipeline.hunt(log_paths, content or None, settings=st,
                                    include_user_iocs=form.get("use_saved_iocs") == "on",
                                    display_names=names, extra_ioc_sets=extra,
                                    also_share_safe=True, home_url="/",
                                    since=form.get("since") or None, until=form.get("until") or None)
            except (ValueError, json.JSONDecodeError) as exc:
                return page(_state(f"Could not complete the hunt: {exc}"))
        # temp folder and every uploaded file are gone at this point
        title = (", ".join(names[str(p)] for p in log_paths) or "Content scan: " + ", ".join(names[str(p)] for p in content))[:80]
        return redirect(f"/report/{_store(res, title)}")

    @app.post("/demo")
    def demo_run():
        from . import demo
        with tempfile.TemporaryDirectory(prefix="spoor-demo-") as tmp:
            paths = demo.generate(Path(tmp))
            res = pipeline.hunt([paths["logs"]], [paths["content"]], allowlist=paths["allowlist"],
                                ioc_files=[paths["iocs"]], include_user_iocs=False,
                                also_share_safe=True, home_url="/")
        return redirect(f"/report/{_store(res, 'Demo: synthetic ARTEX-style campaign')}")

    def _run(run_id: str) -> dict:
        with lock:
            r = runs.get(run_id)
        if not r:
            abort(404)
        return r

    @app.get("/report/<run_id>")
    def view(run_id):
        r = _run(run_id)
        share = request.args.get("mode") == "share"
        html = r["share_html"] if share and r.get("share_html") else r["html"]
        resp = Response(html, mimetype="text/html")
        # the report's own CSP (hash-pinned), plus no framing
        csp_src = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html)
        resp.headers["Content-Security-Policy"] = (csp_src.group(1) if csp_src else r["csp"]) + "; frame-ancestors 'none'"
        return resp

    @app.get("/export/<run_id>/<fmt>")
    def export(run_id, fmt):
        r = _run(run_id)
        if fmt not in exports.FORMATS or not fmt_ok.get(fmt):
            abort(404)
        data = r["share_data"] if request.args.get("mode") == "share" and r.get("share_data") else r["data"]
        body, fname, mime = exports.render(data, fmt)
        resp = Response(body, mimetype=mime)
        resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
        return resp

    @app.post("/clear")
    def clear():
        with lock:
            runs.clear()
        return redirect("/")

    @app.errorhandler(413)
    def too_big(_):
        return page(_state(f"Upload is larger than {MAX_UPLOAD // 1024 ** 2} MB. Run the command line "
                           "version on big log sets: spoor hunt <folder>")), 413

    return app


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True, allow_remote: bool = False) -> int:
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        print("Refusing to listen on a non-loopback address: SPOOR handles raw security logs and is "
              "built to be reached from this computer only. Run it on the machine that has the logs.")
        return 1
    import socket
    for candidate in range(port, port + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if probe.connect_ex(("127.0.0.1", candidate)) != 0:
                break
    else:
        print(f"Ports {port}-{port + 19} are all busy. Close another SPOOR window or choose one: spoor serve --port 9000")
        return 1
    if candidate != port:
        print(f"  Port {port} is busy (is SPOOR already open?). Using {candidate} instead.")
        port = candidate
    token = secrets.token_urlsafe(32)
    app = create_app(token, port)
    url = f"http://127.0.0.1:{port}/login?t={token}"
    print(f"\n  SPOOR {__version__} is running on this computer only.")
    print(f"  Open: {url}")
    print("  (the link carries a one-time key; close this window or press Ctrl+C to stop and wipe results)\n")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        from waitress import serve as wserve  # optional, quieter production server
        wserve(app, host="127.0.0.1", port=port, threads=4, max_request_body_size=MAX_UPLOAD)
    except ImportError:
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
    return 0
