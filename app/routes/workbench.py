"""Investigations GUI: pages and JSON API for the network analysis and entity mapper modules."""
import json
import os
import re
import sqlite3
from contextlib import ExitStack
from functools import wraps

from flask import (Blueprint, render_template, jsonify, request, g, send_from_directory, send_file, abort, Response,
                   current_app, make_response)
from werkzeug.wsgi import ClosingIterator

from voyager import jobrun, voyager_settings
from app.config import logger, BASE_DIR as ROOT_DIR
from app.routes.views import load_preferred_user
from app.services import workbench as wb

workbench_bp = Blueprint("workbench", __name__)


@workbench_bp.before_request
def _load_user_for_pages():
    """Skip per-request voyager.db user lookup on JSON/API polling endpoints that never render g.user."""
    if request.path.startswith("/api/"):
        g.user = None
        return None
    return load_preferred_user()


# what an archived case still takes: its review exports, Stop, Unarchive (and Archive again), deleting it
_ARCHIVED_OPEN = re.compile(r"archive|unarchive|jobs/[^/]+/stop|workspace/export")


@workbench_bp.before_request
def _archived_case_refuses_changes():
    """An archived case is read-only: every request that would change it or start work is refused here, server-side,
    before its handler runs (the services refuse it again at admission)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    m = re.fullmatch(r"/api/inv/([^/]+)(?:/(.*))?", request.path)
    if not m or (not m[2] and request.method == "DELETE") or _ARCHIVED_OPEN.fullmatch(m[2] or "-"):
        return None
    from voyager import archive
    try:
        d = wb.core.inv_dir(m[1])
    except (FileNotFoundError, ValueError):
        return None
    try:
        archive.check(d)
    except RuntimeError as e:
        return _err(e, 409)
    return None


@workbench_bp.url_value_preprocessor
def _check_ids(endpoint, values):
    """Every <jid> in a URL is a single folder name (see wb.check_job_id): anything else is not found."""
    if values and "jid" in values:
        try:
            wb.check_job_id(values["jid"])
        except ValueError:
            abort(404)


def _err(e, code=400):
    return jsonify({"status": "error", "message": str(e)}), code


@workbench_bp.app_errorhandler(jobrun.LockBusy)
def _busy(e=None):
    """The app itself is still working on the investigation: nothing was refused, the page asks again."""
    return jsonify({"status": "busy", "message": "The app is finishing a check on this investigation."}), 409


def _case_results(fn):
    """Drain case-owned SQLite readers before a rebuild snapshots and removes their stores."""
    operation = {
        "workspace_page": "opening the investigation workspace",
        "attack_map_api": "reading an attack map",
        "inv_file": "serving an investigation file",
        "api_storage": "inspecting investigation storage",
        "api_workspace": "reading the investigation workspace",
        "api_workspace_report": "reading the investigation report",
        "api_workspace_export": "exporting the investigation workspace",
    }[fn.__name__]
    @wraps(fn)
    def guarded(slug, *args, **kwargs):
        try:
            d = wb.core.inv_dir(slug)
        except (FileNotFoundError, ValueError):
            abort(404)
        try:
            with ExitStack() as stack:
                stack.enter_context(wb.rebuild.result_access(d, operation))
                response = make_response(fn(slug, *args, **kwargs))
                if response.is_streamed:
                    response.response = ClosingIterator(response.response, stack.pop_all().close)
                return response
        except wb.rebuild.ResultsBusy:
            p = kwargs.get("p")
            if fn.__name__ == "inv_file" and wb.archived_report(d, p):     # #128: no store is opened for it
                from voyager import published
                f = published.path(d / "entities", p.split("/")[-1])
                return send_from_directory(str(f.parent), f.name, as_attachment=p.endswith(".md"))
            return _while_rebuilding(fn.__name__, d, slug, kwargs) or _err(wb.rebuild.BUSY, 409)
        except wb.rebuild.ResultAccessError as e:
            return _err(e, 500)
    return guarded


def _while_rebuilding(name, d, slug, kwargs):
    """#110: what stays readable while a rebuild holds the case (running, or stopped or failed part-way): the last
    published report, read whole so its swap is never held open, and the status with the rebuild badge, from
    their own small files. None for everything else: no store is opened."""
    if name == "inv_file":
        from voyager import published
        want = os.path.normcase(os.path.normpath(d / kwargs.get("p", "")))
        for n in wb.rebuild.READABLE:
            if want == os.path.normcase(os.path.normpath(d / "entities" / n)):
                try:
                    data = published.path(d / "entities", n).read_bytes()
                except FileNotFoundError:
                    abort(404)
                if n.endswith(".md"):
                    return Response(data, mimetype="text/markdown",
                                    headers={"Content-Disposition": f'attachment; filename="{n}"'})
                return Response(data, mimetype="text/html")
    if name == "api_storage" and request.args.get("summary") == "1":
        return jsonify(wb.rebuild_summary(slug))
    return None


def _confirm(body, imp):
    """The double check: a destructive request is refused (409) with what it would remove, until it is sent again
    with that confirmation's token (for the irreversible ones: the text the user had to type)."""
    if imp and str(body.get("confirm") or "") != imp["token"]:
        info = {k: imp[k] for k in ("title", "lines", "label", "type", "choice") if imp.get(k)}
        if not imp.get("type"):
            info["token"] = imp["token"]          # typed confirmations: the typed text is the token
        return jsonify({"status": "confirm", "message": imp["title"], "confirm": info}), 409
    return None


def _json():
    if not request.is_json:
        abort(415)
    return request.get_json(silent=True) or {}


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------ pages
@workbench_bp.route("/investigations")
def investigations_page():
    return render_template("investigations.html", current_user=g.user, settings=voyager_settings.load())


@workbench_bp.route("/investigations/<slug>")
def investigation_page(slug):
    try:
        inv = wb.investigation_shell(slug)  # the page at once; its first poll brings the rest
    except (FileNotFoundError, ValueError):
        abort(404)
    wb.refresh_report_async(slug)           # L6: check/queue report refresh without blocking HTML render
    return render_template("investigation.html", current_user=g.user, inv=inv, settings=voyager_settings.load())


@workbench_bp.route("/investigations/<slug>/workspace")
@_case_results
def workspace_page(slug):
    """Spec R9-R11: the investigation workspace (signal canvas, live report, timeline), fed by its one store."""
    from voyager.htmlsafe import json_for_script
    try:
        inv = wb.investigation_shell(slug)
    except (FileNotFoundError, ValueError):
        abort(404)
    wb.refresh_report_async(slug)
    data = {"slug": inv["slug"], "name": inv.get("name") or inv["slug"]}
    from voyager.analyzers.incident.pages import WS_JS
    return render_template("workspace.html", current_user=g.user, inv=inv, page_data=json_for_script(data),
                           ws_js=WS_JS)


def _secrets_status():
    from voyager import secret_store
    return secret_store.status(wb.sources.sources_data_dir())


@workbench_bp.route("/settings")
def settings_page():
    return render_template("settings.html", current_user=g.user, settings=voyager_settings.load(),
                           secrets=_secrets_status())


# ------------------------------------------------------------------ attack map (served from the run's store)
def _run_dir(slug, jid):
    try:
        wb.check_job_id(jid)
        nd = wb.core.inv_dir(slug) / "network" / jid
    except (FileNotFoundError, ValueError):
        abort(404)
    if not nd.is_dir():
        abort(404)
    return nd


@workbench_bp.route("/inv/<slug>/network/<jid>/map")
def attack_map_page(slug, jid):
    from markupsafe import escape
    _run_dir(slug, jid)
    html = (ROOT_DIR / "templates" / "reports" / "attack_map_app.html").read_text(encoding="utf-8")
    return Response(html.replace("__API__", str(escape(f"/api/inv/{slug}/network/{jid}/map")), 1), mimetype="text/html")


@workbench_bp.route("/api/inv/<slug>/network/<jid>/map/<what>", methods=["GET", "POST"])
@_case_results
def attack_map_api(slug, jid, what):
    from app.services import attack_map as am
    nd = _run_dir(slug, jid)
    a = request.args
    try:
        if what == "store" and request.method == "POST":
            return jsonify({"status": "started", "job": wb.start_store(slug, jid)})
        if what == "summary":
            inv = wb.get_investigation_meta(slug)
            return jsonify(am.summary(nd, f"{inv.get('name') or slug} · {wb.job_title(slug, jid)}"))
        if what == "summary2":
            inv = wb.get_investigation_meta(slug)
            try:
                return jsonify(am.summary2(nd, f"{inv.get('name') or slug} · {wb.job_title(slug, jid)}"))
            except LookupError as e:
                return _err(e, 409)
        if what == "act2" and request.method == "POST":
            b = request.get_json(silent=True) or {}
            return jsonify(am.act2(nd, b.get("src") or {}, b.get("site") or {}, b.get("paths") or []))
        if what == "detail2" and request.method == "POST":
            b = request.get_json(silent=True) or {}
            return jsonify(am.detail2(nd, b.get("sel") or {}, _int(b.get("offset"), 0)))
        if what == "db":
            srcs = a.get("srcs")
            return jsonify(am.db_detail(nd, a.get("host", ""), json.loads(srcs) if srcs else None))
        if what == "update" and request.method == "POST":
            return jsonify({"status": "started", "job": wb.start_store(slug, jid, update=True)})
        if what == "act":
            return jsonify(am.activity(nd, [x for x in (a.get("expanded") or "").split("\n") if x]))
        if what == "paths":
            return jsonify(am.paths(nd, a.get("site", "")))
        if what == "detail":
            sel = {k: a.get(k) for k in ("src", "site", "path") if a.get(k) is not None}
            return jsonify(am.detail(nd, sel, _int(a.get("offset"), 0)))
        if what == "srcset":
            return jsonify(am.srcset(nd, str(a.get("id") or ""), _int(a.get("offset"), 0)))
        if what == "feed":
            return jsonify(am.feed(nd, float(a.get("t0", 0)), float(a.get("t1", 0)), min(1000, _int(a.get("limit"), 120))))
        if what == "export":
            z = nd / "attack_map_export.zip"
            if request.method == "POST":
                inv = wb.get_investigation_meta(slug)
                return jsonify({"status": "started", "job": wb.start_map_export(
                    slug, jid, f"{inv.get('name') or slug} · {wb.job_title(slug, jid)}")})
            st = nd / "attack.db"
            ready = z.is_file() and (not st.is_file() or z.stat().st_mtime >= st.stat().st_mtime)
            if a.get("status"):
                return jsonify({"ready": ready, "running": wb.map_export_running(slug, jid)})
            if not ready:
                return _err("not exported yet", 404)
            return send_from_directory(str(nd), z.name, as_attachment=True,
                                       download_name=f"{slug}_{jid}_attack_map.zip")
        if what == "schema":
            return jsonify(am.schema(nd))
        if what == "sql" and request.method == "POST":
            q = str((request.get_json(silent=True) or {}).get("sql") or "")
            return jsonify(am.sql(nd, q))
        if what == "sql.xlsx" and request.method == "POST":
            from voyager import xlsx
            q = str((request.get_json(silent=True) or {}).get("sql") or "")
            path = am.sql_xlsx(nd, q)
            return Response(xlsx.stream_and_remove(path), mimetype=xlsx.MIME,
                            headers={"Content-Disposition": f'attachment; filename="{slug}_{jid}_query.xlsx"'})
    except FileNotFoundError as e:
        return _err(e, 404)
    except Exception as e:                          # a bad query, a time limit: the message is the answer
        return _err(e, 400)
    abort(404)


@workbench_bp.route("/inv/<slug>/files/<path:p>")
@_case_results
def inv_file(slug, p):
    """Reports, graphs and workbooks of an investigation (nothing outside its folder); an older investigation's CSVs."""
    try:
        d = wb.core.inv_dir(slug)
    except (FileNotFoundError, ValueError):
        abort(404)
    if not p.endswith((".html", ".xlsx", ".csv", ".json", ".spl", ".md")):
        abort(404)
    if os.path.normcase(os.path.normpath(d / p)) == os.path.normcase(os.path.normpath(d / "entities" / _WORKBOOK)):
        return _send_workbook(d / "entities", _WORKBOOK)
    from voyager import published
    for n in published.NAMES:                       # the published set, read from its generation (#109)
        if os.path.normcase(os.path.normpath(d / p)) == os.path.normcase(os.path.normpath(d / "entities" / n)):
            f = published.path(d / "entities", n)
            return send_from_directory(str(f.parent), n, as_attachment=n.endswith((".xlsx", ".csv", ".md")))
    return send_from_directory(str(d), p, as_attachment=p.endswith((".xlsx", ".csv", ".md")))


_WORKBOOK = "incident_events.xlsx"


def _send_workbook(ed, download_name):
    """Audit A2/A3: the investigation's workbook, from a handle opened first and then checked to be the file the
    current generation wrote, so a later analysis replacing it is never served as this one's (409)."""
    from voyager import published
    from voyager.analyzers.incident import workspace
    try:
        fh = open(published.path(ed, _WORKBOOK), "rb")
    except FileNotFoundError:
        return _err("no workbook of this investigation yet", 404)
    current = workspace.workbook_current(ed, os.fstat(fh.fileno()))
    if not current:
        fh.close()
        if current is None:
            return _err("the investigation's store is busy; try again in a moment", 503)
        return _err("the workbook is from another analysis than the report; run the analysis again", 409)
    return send_file(fh, as_attachment=True, download_name=download_name,
                     mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@workbench_bp.route("/voyager.user.js")
def userscript():
    origins = voyager_settings.origins()
    if not origins:
        return Response("// Add a Splunk instance in Voyager's Settings page first, then reload this link.\n",
                        mimetype="application/javascript")
    with open(os.path.join(ROOT_DIR, "app", "static", "voyager.user.js.tmpl"), encoding="utf-8") as fh:
        js = fh.read()
    backend = f"{request.scheme}://{request.host}"
    match = "\n".join(f"// @match        {o}/*" for o in origins)
    js = js.replace("// @match        __MATCH__", match).replace("__BACKEND__", backend)
    js = js.replace("__TOKEN__", current_app.config["VOYAGER_TOKEN"])
    from app.services import bridge
    js = js.replace("__SCRIPT__", json.dumps({"version": bridge.USERSCRIPT_VERSION, "matches": origins}))
    return Response(js, mimetype="application/javascript")


# ------------------------------------------------------------------ API
@workbench_bp.route("/api/health")
def api_health():
    """Lightweight in-memory server stability & worker health snapshot (touches zero databases)."""
    from voyager import health
    return jsonify(health.tracker.snapshot())


@workbench_bp.route("/api/debug/stacks")
def api_debug_stacks():
    """What every thread of the web server is doing right now, plus its CPU time per thread where the platform
    tells it: to find what keeps the server busy. Open it twice a few seconds apart and compare."""
    import sys as _sys
    import threading
    import traceback
    names = {t.ident: t.name for t in threading.enumerate()}
    cpu = {}
    try:
        import psutil
        cpu = {t.id: t.user_time + t.system_time for t in psutil.Process().threads()}
        native = {t.ident: t.native_id for t in threading.enumerate()}
    except Exception:
        native = {}
    out = []
    for ident, frame in _sys._current_frames().items():
        c = cpu.get(native.get(ident))
        out.append(f"--- thread {names.get(ident, ident)}" + (f"  cpu {c:.1f}s" if c is not None else ""))
        out.append("".join(traceback.format_stack(frame)[-14:]))
    return Response("\n".join(out), mimetype="text/plain")


@workbench_bp.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    if request.method == "GET":
        from app.services import bridge
        return jsonify({**voyager_settings.load(), "secrets": _secrets_status(),
                        "bridge": bridge.state(voyager_settings.origins())})
    data = _json()
    try:
        saved = voyager_settings.save(data)
        if "auto_update" in data or "update_interval" in data:
            from voyager import updater
            updater.settings_changed()
        return jsonify({**saved, "secrets": _secrets_status()})
    except (ValueError, OSError) as e:
        return _err(e)


@workbench_bp.route("/api/settings/secret", methods=["POST"])
def api_settings_secret():
    """Save (or, with an empty value, clear) a secret. The value is never sent back."""
    from voyager import secret_store
    data = _json()
    try:
        secret_store.set_secret(wb.sources.sources_data_dir(), str(data.get("name") or ""), str(data.get("value") or ""))
    except (ValueError, OSError) as e:
        return _err(e)
    return jsonify({"status": "ok", "secrets": _secrets_status()})


@workbench_bp.route("/api/sources/test", methods=["POST"])
def api_sources_test():
    """One GET /repos/{repo} with the saved token, through the proxy when one is set."""
    from voyager import secret_store
    from voyager.sources import github
    s, d = voyager_settings.load(), wb.sources.sources_data_dir()
    try:
        token = secret_store.get_secret(d, "github_token") or ""
        pw = secret_store.get_secret(d, "proxy_password") or ""
    except OSError as e:
        return jsonify({"ok": False, "status": 0, "message": f"the saved secrets cannot be read here: {e}"})
    return jsonify(github.test_repo(s.get("source_repo") or "", token,
                                    (s.get("proxy_url") or "", s.get("proxy_user") or "", pw)))


@workbench_bp.route("/api/blocklist/add", methods=["POST"])
def api_blocklist_add():
    """Append one entry to the global blocklist (from a findings row)."""
    from voyager import blocklist
    entry = str(_json().get("entry") or "").strip()
    if not entry or "\n" in entry:
        return _err(ValueError("one entry, on one line"))
    s = voyager_settings.load()
    text = s.get("blocklist") or ""
    if entry not in [l.strip() for l in text.splitlines()]:
        text = text.rstrip("\n") + "\n" + entry + "\n"
    try:
        s = voyager_settings.save({"blocklist": text})
    except (ValueError, OSError) as e:
        return _err(e)
    return jsonify({"blocklist": s["blocklist"], "rules": len(blocklist.from_settings(s).rules)})


@workbench_bp.route("/api/blocklist/suggest", methods=["POST"])
def api_blocklist_suggest():
    from voyager import blocklist
    return jsonify({"entry": blocklist.suggest(_json().get("value"))})


@workbench_bp.route("/api/update", methods=["GET"])
def api_update_status():
    from voyager import updater
    s = voyager_settings.load()
    saved = updater.read_state()
    supervised = voyager_settings.env("VOYAGER_CHILD") == "1"
    mode = s.get("auto_update")
    response = jsonify({**updater.status, "mode": mode, "interval": s.get("update_interval"),
                        "supervised": supervised, "checkout": updater.is_checkout(),
                        "last_auto_check": saved.get("last_auto_check"),
                        "last_manual_check": saved.get("last_manual_check"),
                        "next_check": saved.get("next_check") if supervised and mode != "off" else None,
                        "hold_reason": saved.get("hold_reason") if supervised and mode == "apply" else None})
    response.cache_control.no_store = True
    return response


@workbench_bp.route("/api/update/<action>", methods=["POST"])
def api_update_action(action):
    import threading
    from voyager import updater
    _json()
    if action == "check":
        updater.check(manual=True)
        return api_update_status()
    if action in ("apply", "force"):
        force = action == "force"
        if voyager_settings.env("VOYAGER_CHILD") != "1":
            return _err("Voyager was started with --no-supervisor: update with git pull and restart it yourself")
        behind = updater.check()
        if not behind or (updater.status["blocked"] and not (force and updater.status.get("can_force"))):
            return _err(updater.status["blocked"] or updater.status["error"] or "already up to date")

        def go():
            if updater.apply(logger.info, force=force) and getattr(updater, "restart_hook", None):
                updater.restart_hook()
        threading.Thread(target=go, daemon=True).start()
        return jsonify({"status": "updating"})
    abort(404)


@workbench_bp.route("/api/inv", methods=["GET", "POST"])
def api_investigations():
    if request.method == "GET":
        return jsonify(wb.list_investigations())
    d = _json()
    try:
        return jsonify(wb.create_investigation(d.get("name", ""), d.get("earliest", ""), d.get("latest", ""),
                                               d.get("notes", ""), d.get("instance", "")))
    except ValueError as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>", methods=["GET", "PATCH", "DELETE"])
def api_investigation(slug):
    try:
        if request.method == "DELETE":
            need = _confirm(request.get_json(silent=True) or {}, wb.impact(slug, "delete_investigation"))
            if need:
                return need
            wb.delete_investigation(slug)
            return jsonify({"status": "deleted"})
        if request.method == "PATCH":
            d = _json()
            wb.update_investigation(slug, **d)
            return jsonify(wb.get_investigation(slug))
        # polling (C5): unchanged since the tag the page holds -> 304 and no body
        tag = wb.investigation_etag(slug)
        if tag and tag in request.if_none_match:
            r = Response(status=304)
            r.set_etag(tag)
            r.headers["Cache-Control"] = "no-store"
            return r
        payload = wb.get_investigation(slug)
        # Auto-prune newly invalidated auto-added seeds or resume incomplete entities asynchronously so
        # frequent /api/inv/<slug> polls never stall behind SQLite cleanup or report-refresh locks.
        from voyager import cred_seeds
        has_incomplete = any(s.get("status") == "incomplete" for s in (payload.get("entities") or {}).get("seeds") or ())
        if not payload.get("rebuilding") and not payload.get("archived"):
            try:
                d = wb.core.inv_dir(slug)
                with wb.rebuild.result_access(d, "checking investigation seed status"):
                    has_invalid = bool(cred_seeds.auto_added(d / "entities", prune_stale=False))
                    if has_invalid or has_incomplete:
                        wb.refresh_report_async(slug)
            except (wb.rebuild.ResultsBusy, wb.rebuild.ResultAccessError):
                pass
        r = jsonify(payload)
        r.headers["Cache-Control"] = "no-store"
        # tagged only when nothing changed while it was built (a findings overview that started loading in the
        # worker clears the tag: investigation_etag is None until it is ready)
        if tag and not payload.get("rebuilding") and not payload.get("summaries_loading") and wb.investigation_etag(slug) == tag:
            r.set_etag(tag)
        return r
    except FileNotFoundError:
        return _err("no such investigation", 404)
    except (ValueError, RuntimeError) as e:
        return _err(e)


@workbench_bp.route("/api/network/preview", methods=["POST"])
def api_network_preview():
    from voyager.network_feed import build_query
    d = _json()
    try:
        return jsonify({"spl": build_query(d.get("base", ""), d.get("extract", ""), d.get("fields") or {})})
    except ValueError as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/archive", methods=["POST"])
def api_archive(slug):
    """Archive after the confirmation: frozen at once, its jobs stopped."""
    body = _json()
    try:
        need = _confirm(body, wb.impact(slug, "archive"))
        if need:
            return need
        return jsonify({"status": "archived", "archived": wb.archive_investigation(slug)})
    except FileNotFoundError:
        abort(404)
    except (RuntimeError, ValueError, OSError) as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/unarchive", methods=["POST"])
def api_unarchive(slug):
    _json()
    try:
        return jsonify(wb.unarchive_investigation(slug))
    except FileNotFoundError:
        abort(404)
    except (RuntimeError, ValueError, OSError) as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/network", methods=["POST"])
def api_network(slug):
    d = _json()
    try:
        jid = wb.start_network(slug, d.get("base", ""), d.get("extract", ""), d.get("fields") or {},
                               d.get("earliest") or None, d.get("latest") or None, d.get("chunk") or "1d",
                               d.get("title", ""), bool(d.get("low_memory")))
        return jsonify({"status": "started", "job": jid})
    except RuntimeError as e:
        return _err(e, 409)
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/network/<jid>/reanalyze", methods=["POST"])
def api_reanalyze(slug, jid):
    body = _json()
    try:
        need = _confirm(body, wb.impact(slug, "reanalyze", jid))
        if need:
            return need
        return jsonify({"status": "started", "job": wb.reanalyze_network(slug, jid)})
    except (ValueError, RuntimeError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/network/<jid>/search_again", methods=["POST"])
def api_search_again(slug, jid):
    try:
        return jsonify({"status": "started", "job": wb.search_network_again(slug, jid)})
    except RuntimeError as e:
        return _err(e, 409)
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/entities", methods=["POST"])
def api_entities(slug):
    d = _json()
    try:
        if d.get("reset_range"):
            need = _confirm(d, wb.impact(slug, "reset_range", values=[v.strip() for v in d.get("values") or [] if v and v.strip()],
                                         earliest=d.get("earliest") or None, latest=d.get("latest") or None))
            if need:
                return need
        jid = wb.start_entities(slug, d.get("values") or [], d.get("earliest") or None, d.get("latest") or None,
                                d.get("include", ""), _int(d.get("max_events"), 500000), d.get("title", ""),
                                bool(d.get("reset_range")), include_incomplete=bool(d.get("include_incomplete")))
        return jsonify({"status": "started", "job": jid})
    except RuntimeError as e:
        return _err(e, 409)
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/entities", methods=["DELETE"])
def api_entities_delete(slug):
    body = request.get_json(silent=True) or {}
    values = body.get("values")
    values = None if values is None else [str(v) for v in values]
    blacklist = bool(body["blacklist"]) if "blacklist" in body and body["blacklist"] is not None else None
    try:
        need = _confirm(body, wb.impact(slug, "delete_entities", values=values))
        if need:
            return need
        return jsonify({"status": "deleted", "job": wb.hold.delete_values(slug, values, blacklist=blacklist)})
    except jobrun.LockBusy:
        return _busy()
    except FileNotFoundError as e:
        return _err(e, 404)
    except (OSError, sqlite3.Error) as e:       # said, never a bare 500: what is left is removed when asked again
        logger.error("removing values of %s stopped", slug, exc_info=True)
        return _err(f"The removal did not finish ({type(e).__name__}). Automatic updates stay paused; remove it again.", 500)
    except ValueError as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/entities/suggested/discard", methods=["POST"])
def api_entities_suggested_discard(slug):
    d = _json()
    try:
        vals = d.get("values") or ([d["value"]] if d.get("value") else [])
        suggested = wb.discard_suggested(slug, vals)
        return jsonify({"status": "discarded", "suggested": suggested})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/network/<jid>/findings/convert", methods=["POST"])
def api_findings_convert(slug, jid):
    _json()
    try:
        return jsonify(wb.convert_findings(slug, jid))
    except RuntimeError as e:
        return _err(e, 409)
    except FileNotFoundError:
        return jsonify({"error": "not found"}), 404
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@workbench_bp.route("/api/inv/<slug>/network/<jid>/findings/<which>")
def api_findings_list(slug, jid, which):
    """A page of a findings list: ?offset=&limit= (at most FINDINGS_PAGE rows); {"loading": true} means ask again."""
    try:
        return jsonify(wb.findings_rows(slug, jid, which, request.args.get("offset", 0),
                                        request.args.get("limit", wb.FINDINGS_PAGE)))
    except FileNotFoundError:
        return jsonify({"error": "not found"}), 404
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@workbench_bp.route("/api/inv/<slug>/network/<jid>/extend", methods=["POST"])
def api_network_extend(slug, jid):
    """Extend a finished streamed network run backwards to an earlier start time (or resume its pending backfill)."""
    body = _json()
    try:
        j2 = wb.extend_network(slug, jid, earliest=body.get("earliest"), to_now=bool(body.get("to_now")))
        return jsonify({"status": "started", "job": j2})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/entities/extend", methods=["POST"])
def api_entities_extend(slug):
    """Extend existing entity searches backwards to an earlier start time (keeping existing results and end bound)."""
    body = _json()
    try:
        vals = body.get("values")
        if isinstance(vals, str):
            vals = [x.strip() for x in vals.splitlines() if x.strip()]
        jid = wb.extend_entities(
            slug,
            earliest=body.get("earliest"),
            values=vals,
            update_meta=bool(body.get("update_meta")),
            to_now=bool(body.get("to_now")),
        )
        return jsonify({"status": "started", "job": jid})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/entities/auth", methods=["POST"])
def api_auth(slug):
    _json()
    try:
        return jsonify({"status": "started", "job": wb.start_auth(slug)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/analyzers")
def api_analyzers(slug):
    try:
        return jsonify({"analyzers": wb.analyzers(slug)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/workspace")
@_case_results
def api_workspace(slug):
    """Spec R8: the investigation workspace's one store (episodes, links, entities, series, baseline marks)."""
    import sqlite3
    from app.services.workbench import problems
    from voyager.analyzers.incident import workspace
    try:
        d = wb.core.inv_dir(slug)
        live = request.args.get("view") == "live"
        # Only the conditional poll needs a job count. Read the tag *after* that potentially
        # slow walk so a publication during it is not missed when the last job finishes.
        running = wb.jobs_running(slug) if live and request.if_none_match else None
        tag = wb.workspace_etag(slug, live=live)
    except (FileNotFoundError, ValueError):
        abort(404)
    if tag and tag in request.if_none_match:
        r = Response(status=304)
        r.set_etag(tag)
        if live:
            r.headers["X-Workspace-Jobs"] = str(running)
        r.headers["Cache-Control"] = "no-store"
        return r
    problems.start(d, "workspace", "read")
    try:
        snap = workspace.read(d / "entities")
    except (FileNotFoundError, ValueError):
        problems.record(d, "workspace", "failed", "corrupt", "read")
        return _err("workspace snapshot could not be read", 500)
    except sqlite3.OperationalError:
        problems.record(d, "workspace", "failed", "locked", "read")
        return _err("workspace store is busy; retry shortly", 503)
    except sqlite3.DatabaseError:
        problems.record(d, "workspace", "failed", "corrupt", "read")
        return _err("workspace store could not be read", 500)
    except Exception:  # noqa: BLE001 - return JSON error and record fixed reason
        problems.record(d, "workspace", "failed", "error", "read")
        return _err("workspace load failed", 500)
    if snap is None:
        problems.record(d, "workspace", "missing", step="read")
        return jsonify({"status": "error", "message": "no analysis of this investigation yet",
                        "jobs_running": running if running is not None else wb.jobs_running(slug)}), 404
    try:
        wb.summaries.command_history(snap)
        snap["keepalive"] = wb._keepalive(d)
        snap["keepalive_url"] = wb._keepalive_url(d)
        if live:
            from app.services.workbench.workspace_view import lines
            if not tag or wb.workspace_etag(slug, live=True) != tag:
                problems.record(d, "workspace", "failed", "changed", "read")
                return _err("Workspace changed while opening; retrying…", 409)
            r = Response(lines(snap, d), mimetype="application/x-ndjson")
            r.set_etag(tag)
            r.headers["Cache-Control"] = "no-store"
            return r
        snap["jobs_running"] = wb.jobs_running(slug)
        r = jsonify(snap)
    except Exception:  # noqa: BLE001 - return JSON error and record fixed reason
        problems.record(d, "workspace", "failed", "error", "serialize")
        return _err("workspace serialization failed", 500)
    problems.record(d, "workspace", "ok", step="read")
    r.headers["Cache-Control"] = "no-store"
    if tag and wb.workspace_etag(slug) == tag:
        r.set_etag(tag)
    return r


@workbench_bp.route("/api/inv/<slug>/workspace/problem", methods=["POST"])
def api_workspace_problem(slug):
    """Record a browser-observed workspace or PDF failure using fixed allowlisted words only."""
    from app.services.workbench import problems
    try:
        d = wb.core.inv_dir(slug)
    except (FileNotFoundError, ValueError):
        abort(404)
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return _err("invalid payload", 400)
    if body.get("kind") == "workspace" and body.get("state") == "ok" and "timings" in body:
        if not problems.record_view(d, body["timings"]):
            return _err("invalid workspace timings", 400)
        return jsonify({"status": "ok"})
    ok = problems.record(
        d,
        body.get("kind"),
        body.get("state") or "failed",
        body.get("reason"),
        body.get("step"),
    )
    if not ok:
        return _err("invalid problem report", 400)
    return jsonify({"status": "ok"})


@workbench_bp.route("/api/inv/<slug>/workspace/report")
@_case_results
def api_workspace_report(slug):
    """The live report's credentials table (clear values only here) plus legacy report body/CSS."""
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace
    try:
        ed = wb.core.inv_dir(slug) / "entities"
        if request.args.get("creds") == "1":
            # A separate, non-cacheable response is the only live source of clear rows. Never
            # attach rows from another generation to the overview, including for legacy stores.
            expected = request.if_match
            if expected and wb.workspace_etag(slug, live=True) not in expected:
                return _err("Workspace changed; reload it", 412)
            rows = workspace.read_creds(ed)
            if expected and wb.workspace_etag(slug, live=True) not in expected:
                return _err("Workspace changed; reload it", 412)
            response = jsonify({"creds": rows})
            response.headers["Cache-Control"] = "no-store"
            return response
        body = workspace.read_report(ed)
    except (FileNotFoundError, ValueError):
        abort(404)
    if body is None:
        return _err("no analysis of this investigation yet", 404)
    return jsonify({"html": body, "css": incident.CSS, "creds": workspace.read_creds(ed)})


@workbench_bp.route("/api/inv/<slug>/workspace/export", methods=["GET", "POST"])
@_case_results
def api_workspace_export(slug):
    """Spec R12: the interactive workspace as one self-contained offline HTML file (?what=workbook: Excel;
    ?what=pdf / ?what=print: printable executive HTML preview; ?what=pdf-file: direct binary .pdf download)."""
    import sqlite3
    from app.services.workbench import problems
    from voyager.analyzers import incident
    from voyager.analyzers.incident import pdf_binary, workspace
    try:
        d = wb.core.inv_dir(slug)
    except (FileNotFoundError, ValueError):
        abort(404)
    ed = d / "entities"
    what = request.args.get("what")
    if what == "workbook":
        return _send_workbook(ed, f"{slug}-incident-events.xlsx")
    if what == "pdf-file":
        problems.start(d, "pdf", "pdf")
    try:
        bundle = workspace.read_bundle(ed)           # E(h): report, snapshot and credentials of one generation
    except sqlite3.OperationalError:
        if what == "pdf-file":
            problems.record(d, "pdf", "failed", "locked", "bundle")
        return _err("workspace store is busy; retry shortly", 503)
    except (sqlite3.DatabaseError, ValueError):
        if what == "pdf-file":
            problems.record(d, "pdf", "failed", "corrupt", "bundle")
        return _err("workspace store could not be read", 500)
    if bundle is None or bundle["report"] is None:
        if what == "pdf-file":
            problems.record(d, "pdf", "missing", "missing", "bundle")
        return _err("no analysis of this investigation yet", 404)
    body, snap, creds = bundle["report"], bundle["snap"], bundle["creds"]
    wb.summaries.command_history(snap)
    name = (wb.get_investigation_meta(slug) or {}).get("name") or slug
    marked = [e["id"] for e in snap["episodes"] if e.get("marked")]
    if what == "pdf-file":
        payload = (request.get_json(silent=True) or {}) if request.method == "POST" else {}
        positions = payload.get("positions") if isinstance(payload.get("positions"), dict) else None
        options = {
            "show_raw": bool(payload.get("show_raw", True)),
            "mask_creds": bool(payload.get("mask_creds", False)),
            "include_base": bool(payload.get("include_base", False)),
        }
        from voyager import workslot
        try:
            with workslot.pdf_slot(d.parent):
                pdf_bytes, engine = pdf_binary.generate_pdf_report(
                    name, snap, creds=creds, marked=marked, slug=slug,
                    report_version=incident.REPORT_VERSION, positions=positions, options=options,
                )
        except workslot.SlotBusy:
            problems.record(d, "pdf", "failed", "locked", "pdf")
            return _err("Another PDF export is running; retry shortly", 503)
        except Exception:  # noqa: BLE001 - record fixed failure word and return JSON error
            problems.record(d, "pdf", "failed", "error", "pdf")
            return _err("PDF generation failed", 500)
        problems.record(d, "pdf", "ok", step="pdf")
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{slug}-executive-report.pdf"',
                "X-Voyager-PDF-Engine": engine,
                "Cache-Control": "no-store",
            },
        )
    if what in ("pdf", "print"):
        page = incident.print_report_page(name, body, marked, snap=snap, creds=creds, slug=slug)
        return Response(page, mimetype="text/html")
    page = incident.export_page(name, body, marked, snap=snap, creds=creds)
    return Response(page, mimetype="text/html",
                    headers={"Content-Disposition": f'attachment; filename="{slug}-incident-report.html"'})


@workbench_bp.route("/api/inv/<slug>/workspace/baseline", methods=["POST"])
def api_workspace_baseline(slug):
    """Mark an episode as baseline/expected in this investigation, or clear the mark ({"key", "on"})."""
    from voyager.analyzers.incident import workspace
    body = _json()
    try:
        ed = wb.core.inv_dir(slug) / "entities"
    except (FileNotFoundError, ValueError):
        abort(404)
    try:
        with wb.rebuild.admission(ed.parent):
            wb.rebuild.require_available(ed.parent)
            snap = workspace.read(ed)
            key = str(body.get("key") or "")
            if snap is None or key not in {e["key"] for e in snap["episodes"]}:
                return _err("no such episode", 404)
            workspace.mark(ed, key, bool(body.get("on")))
            wb.bump_workspace_rev(slug)
    except RuntimeError as e:
        return _err(e, 409)
    return jsonify({"status": "ok", "key": key, "on": bool(body.get("on"))})


# -- Source reporting (stage 4) ---------------------------------------------------------------------------------

@workbench_bp.route("/api/inv/<slug>/structure", methods=["POST"])
def api_structure(slug):
    """Q7: analyse the investigation's saved raw logs into the local outbox (no Splunk search, nothing sent)."""
    try:
        return jsonify({"status": "started", "job": wb.start_structure(slug)})
    except FileNotFoundError:
        return _err("no such investigation", 404)
    except RuntimeError as e:
        return _err(e, 409)
    except ValueError as e:
        return _err(e)


def _sources():
    from voyager.sources.store import open_sources
    return open_sources(wb.sources.sources_data_dir())


@workbench_bp.route("/sources")
def sources_page():
    st = _sources()
    try:
        entries, names = st.outbox(), st.names()
        inventory = float(st.get_meta("inventory_at") or 0)
    finally:
        st.close()
    jobs = wb.sources.profiler_jobs(tail=12, limit=1)
    posts = wb.sources.profiler_jobs(tail=12, kind="poster", limit=1)
    s = voyager_settings.load()
    return render_template("sources.html", current_user=g.user, entries=entries, names=names,
                           inventory=inventory, profiler=jobs[0] if jobs else None,
                           poster=posts[0] if posts else None,
                           posting=bool(s.get("posting_enabled") and s.get("source_repo")))


@workbench_bp.route("/coverage")
def coverage_page():
    """Q6: parser coverage per transform run and rolling, and the sourcetypes left to parse."""
    from voyager.sources.coverage import coverage
    names = {}
    try:
        st = _sources()
        try:
            names = {n["name"]: n["pseudonym"] for n in st.names() if n["kind"] == "sourcetype"}
        finally:
            st.close()
    except Exception:
        names = {}
    target = int(voyager_settings.load().get("coverage_target") or 70)
    return render_template("coverage.html", current_user=g.user,
                           c=coverage(wb.core.INV_ROOT, target=target, pseudonyms=names))


@workbench_bp.route("/api/sources/profile", methods=["POST"])
def api_profile_sources():
    try:
        return jsonify({"status": "started", "job": wb.start_profiler()})
    except RuntimeError as e:
        return _err(e, 409)
    except ValueError as e:
        return _err(e)


@workbench_bp.route("/api/sources/post", methods=["POST"])
def api_post_sources():
    try:
        return jsonify({"status": "started", "job": wb.sources.start_poster()})
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/sources/outbox")
def api_outbox():
    st = _sources()
    try:
        return jsonify({"entries": st.outbox()})
    finally:
        st.close()


@workbench_bp.route("/api/sources/outbox/<int:eid>")
def api_outbox_entry(eid):
    st = _sources()
    try:
        e = st.entry(eid)
    finally:
        st.close()
    return jsonify(e) if e else _err("no such outbox entry", 404)


@workbench_bp.route("/api/sources/outbox/<int:eid>/discard", methods=["POST"])
def api_outbox_discard(eid):
    st = _sources()
    try:
        e = st.entry(eid)
        if not e:
            return _err("no such outbox entry", 404)
        if e["status"] not in st.OPEN:
            return _err(f"this entry is {e['status']}", 409)
        st.set_status(eid, "discarded")
        return jsonify({"status": "ok"})
    finally:
        st.close()


from app.routes.workbench_jobs import (  # noqa: E402, F401
    api_analyzer_start,
    api_compact,
    api_compact_recovery,
    api_discard_stage,
    api_job_action,
    api_job_log,
    api_parsers_preview,
    api_parsers_refresh,
    api_rebuild,
    api_report_retry,
    api_storage,
)
