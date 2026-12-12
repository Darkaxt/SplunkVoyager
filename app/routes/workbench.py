"""Investigations GUI: pages and JSON API for the network analysis and entity mapper modules."""
import json
import os

from flask import Blueprint, render_template, jsonify, request, g, send_from_directory, abort, Response, current_app

from voyager import voyager_settings
from app.config import logger, BASE_DIR as ROOT_DIR
from app.routes.views import load_preferred_user
from app.services import workbench as wb

workbench_bp = Blueprint("workbench", __name__)
workbench_bp.before_request(load_preferred_user)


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


def _confirm(body, imp):
    """The double check: a destructive request is refused (409) with what it would remove, until it is sent again
    with that confirmation's token (for the irreversible ones: the text the user had to type)."""
    if imp and str(body.get("confirm") or "") != imp["token"]:
        info = {k: imp[k] for k in ("title", "lines", "label", "type") if imp.get(k)}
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
        inv = wb.get_investigation(slug)
    except (FileNotFoundError, ValueError):
        abort(404)
    try:
        wb.refresh_report(slug)             # L6: a missing or older report is written again, once
    except (OSError, ValueError, RuntimeError) as e:
        current_app.logger.warning("report refresh of %s not queued: %s", slug, e)
    return render_template("investigation.html", current_user=g.user, inv=inv, settings=voyager_settings.load())


@workbench_bp.route("/investigations/<slug>/workspace")
def workspace_page(slug):
    """Spec R9-R11: the investigation workspace (signal canvas, live report, timeline), fed by its one store."""
    from voyager.htmlsafe import json_for_script
    try:
        inv = wb.get_investigation(slug)
    except (FileNotFoundError, ValueError):
        abort(404)
    data = {"slug": inv["slug"], "name": inv.get("name") or inv["slug"]}
    return render_template("workspace.html", current_user=g.user, inv=inv, page_data=json_for_script(data))


@workbench_bp.route("/investigations/<slug>/graph")
def graph_page(slug):
    from voyager.htmlsafe import json_for_script
    from voyager.graph.entities import KINDS
    try:
        inv = wb.get_investigation(slug)
        inst = voyager_settings.instance(inv.get("instance") or None)
    except (FileNotFoundError, ValueError):
        abort(404)
    data = {"slug": inv["slug"], "name": inv.get("name") or inv["slug"], "kinds": list(KINDS),
            "instance": {"base": inst.get("base") or "", "locale": inst.get("locale") or "", "app": inst.get("app") or ""}}
    return render_template("graph.html", current_user=g.user, inv=inv, page_data=json_for_script(data))


def _secrets_status():
    from voyager import secret_store
    return secret_store.status(wb.sources_data_dir())


@workbench_bp.route("/settings")
def settings_page():
    return render_template("settings.html", current_user=g.user, settings=voyager_settings.load(),
                           secrets=_secrets_status())


# ------------------------------------------------------------------ attack map (served from the run's store)
def _run_dir(slug, jid):
    try:
        wb.check_job_id(jid)
        nd = wb.inv_dir(slug) / "network" / jid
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
def inv_file(slug, p):
    """Reports, graphs and workbooks of an investigation (nothing outside its folder); an older investigation's CSVs."""
    try:
        d = wb.inv_dir(slug)
    except (FileNotFoundError, ValueError):
        abort(404)
    if not p.endswith((".html", ".xlsx", ".csv", ".json", ".spl", ".md")):
        abort(404)
    return send_from_directory(str(d), p, as_attachment=p.endswith((".xlsx", ".csv", ".md")))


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
        return jsonify({**voyager_settings.save(data), "secrets": _secrets_status()})
    except (ValueError, OSError) as e:
        return _err(e)


@workbench_bp.route("/api/settings/secret", methods=["POST"])
def api_settings_secret():
    """Save (or, with an empty value, clear) a secret. The value is never sent back."""
    from voyager import secret_store
    data = _json()
    try:
        secret_store.set_secret(wb.sources_data_dir(), str(data.get("name") or ""), str(data.get("value") or ""))
    except (ValueError, OSError) as e:
        return _err(e)
    return jsonify({"status": "ok", "secrets": _secrets_status()})


@workbench_bp.route("/api/sources/test", methods=["POST"])
def api_sources_test():
    """One GET /repos/{repo} with the saved token, through the proxy when one is set."""
    from voyager import secret_store
    from voyager.sources import github
    s, d = voyager_settings.load(), wb.sources_data_dir()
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
    return jsonify({**updater.status, "mode": s.get("auto_update"), "interval": s.get("update_interval"),
                    "supervised": voyager_settings.env("VOYAGER_CHILD") == "1", "checkout": updater.is_checkout()})


@workbench_bp.route("/api/update/<action>", methods=["POST"])
def api_update_action(action):
    import threading
    from voyager import updater
    _json()
    if action == "check":
        updater.check()
        return api_update_status()
    if action == "apply":
        if voyager_settings.env("VOYAGER_CHILD") != "1":
            return _err("Voyager was started with --no-supervisor: update with git pull and restart it yourself")
        if not updater.check() or updater.status["blocked"]:
            return _err(updater.status["blocked"] or updater.status["error"] or "already up to date")

        def go():
            if updater.apply(logger.info) and getattr(updater, "restart_hook", None):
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
        r = jsonify(payload)
        r.headers["Cache-Control"] = "no-store"
        # tagged only when nothing changed while it was built (a findings overview that started loading in the
        # worker clears the tag: investigation_etag is None until it is ready)
        if tag and wb.investigation_etag(slug) == tag:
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


@workbench_bp.route("/api/inv/<slug>/network", methods=["POST"])
def api_network(slug):
    d = _json()
    try:
        jid = wb.start_network(slug, d.get("base", ""), d.get("extract", ""), d.get("fields") or {},
                               d.get("earliest") or None, d.get("latest") or None, d.get("chunk") or "1d",
                               d.get("title", ""), bool(d.get("low_memory")))
        return jsonify({"status": "started", "job": jid})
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
                                d.get("include", ""), _int(d.get("max_events"), 500000), _int(d.get("bin"), 5),
                                d.get("group") or "sourcetype", d.get("title", ""), bool(d.get("reset_range")))
        return jsonify({"status": "started", "job": jid})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/entities", methods=["DELETE"])
def api_entities_delete(slug):
    body = request.get_json(silent=True) or {}
    values = body.get("values")
    values = None if values is None else [str(v) for v in values]
    try:
        need = _confirm(body, wb.impact(slug, "delete_entities", values=values))
        if need:
            return need
        return jsonify({"status": "deleted", "job": wb.delete_entities(slug, values)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/entities/build", methods=["POST"])
def api_rebuild(slug):
    d = _json()
    try:
        return jsonify({"status": "started", "job": wb.rebuild_graph(slug, _int(d.get("bin"), 5),
                                                                     d.get("group") or "sourcetype")})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/network/<jid>/findings/convert", methods=["POST"])
def api_findings_convert(slug, jid):
    _json()
    try:
        return jsonify(wb.convert_findings(slug, jid))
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


@workbench_bp.route("/api/inv/<slug>/analyzers/<name>", methods=["POST"])
def api_analyzer_start(slug, name):
    _json()
    try:
        return jsonify({"status": "started", "job": wb.start_analyzer(slug, name)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/jobs/<jid>/<action>", methods=["POST"])
def api_job_action(slug, jid, action):
    body = _json()
    try:
        if action in ("stop", "delete"):
            need = _confirm(body, wb.impact(slug, "stop" if action == "stop" else "delete_job", jid))
            if need:
                return need
        if action == "stop":
            wb.stop_job(slug, jid)
        elif action == "resume":
            wb.start_job(slug, jid)
        elif action == "delete":
            wb.delete_job(slug, jid)
        else:
            abort(404)
        return jsonify({"status": "ok"})
    except (RuntimeError, ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/jobs/<jid>/log")
def api_job_log(slug, jid):
    try:
        return Response(wb.read_log(slug, jid, _int(request.args.get("tail"), 400)), mimetype="text/plain")
    except (ValueError, FileNotFoundError):
        abort(404)


# ------------------------------------------------------------------ Splunktego graph (G5)
def _graph(slug, fn):
    """Run fn(store) on the investigation's graph.db; an investigation without one answers as an empty graph
    (Release 1 cases open too, U1) and nothing is created by reading."""
    from voyager.graph import store as gstore
    try:
        d = wb.inv_dir(slug)
    except (ValueError, FileNotFoundError):
        abort(404)
    p = d / "graph.db"
    if not p.is_file():
        return fn(None)
    try:
        st = gstore.open_store(p)
    except gstore.StoreVersionError as e:
        return _err(e, 409)
    try:
        return fn(st)
    finally:
        st.close()


@workbench_bp.route("/api/inv/<slug>/workspace")
def api_workspace(slug):
    """Spec R8: the investigation workspace's one store (episodes, links, entities, series, baseline marks)."""
    from voyager.analyzers.incident import workspace
    try:
        snap = workspace.read(wb.inv_dir(slug) / "entities")
    except (FileNotFoundError, ValueError):
        abort(404)
    if snap is None:
        return jsonify({"status": "error", "message": "no analysis of this investigation yet",
                        "jobs_running": wb.jobs_running(slug)}), 404
    snap["jobs_running"] = wb.jobs_running(slug)        # the workspace polls while jobs expand it
    return jsonify(snap)


@workbench_bp.route("/api/inv/<slug>/workspace/report")
def api_workspace_report(slug):
    """The live report pane: the report's body as the last analysis wrote it, and the report's style."""
    from voyager.analyzers import incident
    from voyager.analyzers.incident import workspace
    try:
        body = workspace.read_report(wb.inv_dir(slug) / "entities")
    except (FileNotFoundError, ValueError):
        abort(404)
    if body is None:
        return _err("no analysis of this investigation yet", 404)
    return jsonify({"html": body, "css": incident.CSS})


@workbench_bp.route("/api/inv/<slug>/workspace/baseline", methods=["POST"])
def api_workspace_baseline(slug):
    """Mark an episode as baseline/expected in this investigation, or clear the mark ({"key", "on"})."""
    from voyager.analyzers.incident import workspace
    body = _json()
    try:
        ed = wb.inv_dir(slug) / "entities"
    except (FileNotFoundError, ValueError):
        abort(404)
    snap = workspace.read(ed)
    key = str(body.get("key") or "")
    if snap is None or key not in {e["key"] for e in snap["episodes"]}:
        return _err("no such episode", 404)
    workspace.mark(ed, key, bool(body.get("on")))
    return jsonify({"status": "ok", "key": key, "on": bool(body.get("on"))})


@workbench_bp.route("/api/inv/<slug>/graph")
def api_graph(slug):
    from voyager.graph import legacy, view
    since = max(0, _int(request.args.get("since"), 0))

    def go(st):
        g = view.feed(st, since) if st else {"version": 0, "entities": [], "relations": [], "clusters": []}
        g["importable"] = legacy.importable(wb.inv_dir(slug), st)     # a Release 1 case not imported yet (U1)
        etag = f'"{g["version"]}"'
        running = "1" if wb.transform_running(slug) else "0"     # the canvas polls every 2 s while a job runs
        if request.headers.get("If-None-Match") == etag:
            return Response(status=304, headers={"ETag": etag, "X-Graph-Running": running})
        resp = jsonify(g)
        resp.headers["ETag"] = etag
        resp.headers["X-Graph-Running"] = running
        return resp
    return _graph(slug, go)


@workbench_bp.route("/api/inv/<slug>/graph/import", methods=["POST"])
def api_graph_import(slug):
    from voyager.graph import legacy

    def go(st):
        if legacy.imported(st):
            return _err("the entity-mapper searches are already in the graph", 409)
        try:
            return jsonify({"status": "started", "job": wb.start_legacy_import(slug)})
        except RuntimeError as e:
            return _err(e, 409)
        except ValueError as e:
            return _err(e)
    return _graph(slug, go)


@workbench_bp.route("/api/inv/<slug>/graph/export")
def api_graph_export(slug):
    from voyager.graph import export
    sanitize = request.args.get("sanitize") in ("1", "true", "yes")

    def go(st):
        if st is None:
            return _err("this investigation has no graph yet", 404)
        name = "" if sanitize else (wb.get_investigation_meta(slug) or {}).get("name") or slug
        resp = jsonify(export.export_graph(st, sanitize, name))
        fname = "graph-sanitized.json" if sanitize else f"graph-{slug}.json"
        resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
        return resp
    return _graph(slug, go)


@workbench_bp.route("/api/inv/<slug>/graph/cluster/<cid>")
def api_graph_cluster(slug, cid):
    from voyager.graph import view

    def go(st):
        page = view.cluster_members(st, cid, _int(request.args.get("offset"), 0), _int(request.args.get("limit"), 50)) \
            if st else None
        return jsonify(page) if page else _err("no such cluster", 404)
    return _graph(slug, go)


@workbench_bp.route("/api/inv/<slug>/graph/node")
def api_graph_node(slug):
    from voyager.graph import view

    def go(st):
        n = view.node_detail(st, request.args.get("kind", ""), request.args.get("key", ""),
                             _int(request.args.get("offset"), 0), _int(request.args.get("limit"), 50)) if st else None
        return jsonify(n) if n else _err("no such node", 404)
    return _graph(slug, go)


@workbench_bp.route("/api/transforms")
def api_transforms():
    from voyager import transforms
    from voyager.graph.entities import KINDS
    kind = request.args.get("kind", "")
    if kind not in KINDS:
        return _err(f"unknown entity kind: {kind}")
    return jsonify(transforms.load().for_kind(kind))


@workbench_bp.route("/api/inv/<slug>/transform", methods=["POST"])
def api_transform(slug):
    d = _json()
    kind, key = str(d.get("kind") or ""), str(d.get("key") or "")
    try:
        if d.get("machine"):
            jid = wb.start_machine(slug, kind, key, str(d["machine"]))
        elif d.get("transform"):
            jid = wb.start_transform(slug, kind, key, str(d["transform"]), d.get("earliest") or None,
                                     d.get("latest") or None)
        else:
            raise ValueError("choose a transform or a machine")
        return jsonify({"status": "started", "job": jid})
    except FileNotFoundError:
        abort(404)
    except ValueError as e:
        return _err(e)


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
    return open_sources(wb.sources_data_dir())


@workbench_bp.route("/sources")
def sources_page():
    st = _sources()
    try:
        entries, names = st.outbox(), st.names()
        inventory = float(st.get_meta("inventory_at") or 0)
    finally:
        st.close()
    jobs = wb.profiler_jobs(tail=12, limit=1)
    posts = wb.profiler_jobs(tail=12, kind="poster", limit=1)
    s = voyager_settings.load()
    return render_template("sources.html", current_user=g.user, entries=entries, names=names,
                           inventory=inventory, profiler=jobs[0] if jobs else None,
                           poster=posts[0] if posts else None,
                           posting=bool(s.get("posting_enabled") and s.get("source_repo")))


@workbench_bp.route("/coverage")
def coverage_page():
    """Q6: parser coverage per transform run and rolling, and the sourcetypes left to parse."""
    from voyager.sources.coverage import coverage
    st = _sources()
    try:
        names = {n["name"]: n["pseudonym"] for n in st.names() if n["kind"] == "sourcetype"}
    finally:
        st.close()
    target = int(voyager_settings.load().get("coverage_target") or 70)
    return render_template("coverage.html", current_user=g.user,
                           c=coverage(wb.INV_ROOT, target=target, pseudonyms=names))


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
        return jsonify({"status": "started", "job": wb.start_poster()})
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
