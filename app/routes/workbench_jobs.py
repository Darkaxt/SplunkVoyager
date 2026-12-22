"""Job control, storage maintenance, parser refresh, and rebuild endpoints for the workbench blueprint."""
import logging
import re

from flask import Response, abort, jsonify, request

from app.routes.workbench import (
    _busy,
    _case_results,
    _confirm,
    _err,
    _int,
    _json,
    wb,
    workbench_bp,
)
from voyager import jobrun

logger = logging.getLogger(__name__)
# work the owner starts themselves: it ends the pause their Stop put on the automatic work (services/workbench/hold)
_OWNER_STARTS = re.compile(
    r"/api/inv/([^/]+)/(?:entities|entities/extend|parsers/refresh|report/retry|rebuild|jobs/[^/]+/resume)")


@workbench_bp.after_request
def _owner_start_ends_the_pause(response):
    m = _OWNER_STARTS.fullmatch(request.path) if request.method == "POST" and response.status_code == 200 else None
    if m:
        try:
            wb.hold.resume(m[1])
        except (RuntimeError, ValueError, OSError) as e:        # what they started runs all the same
            logger.warning("automatic updates of %s stay paused: %s", m[1], e)
    return response


@workbench_bp.route("/api/inv/<slug>/automatic/resume", methods=["POST"])
def api_automatic_resume(slug):
    _json()
    try:
        jid = wb.hold.resume(slug)
        if not jid:
            wb.refresh_report_async(slug)
        return jsonify({"status": "ok", "job": jid})
    except (ValueError, FileNotFoundError) as e:
        return _err(e, 404)
    except jobrun.LockBusy:
        return _busy()
    except (RuntimeError, OSError) as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/analyzers/<name>", methods=["POST"])
def api_analyzer_start(slug, name):
    _json()
    try:
        return jsonify({"status": "started", "job": wb.start_analyzer(slug, name)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)


@workbench_bp.route("/api/inv/<slug>/storage")
@_case_results
def api_storage(slug):
    try:
        return jsonify(wb.storage_info(slug, summary=request.args.get("summary") == "1"))
    except (ValueError, FileNotFoundError) as e:
        return _err(e, 404)


@workbench_bp.route("/api/inv/<slug>/compact", methods=["POST"])
def api_compact(slug):
    body = _json()
    try:
        return jsonify({"status": "started", "job": wb.start_compact(slug, convert=body.get("convert") is True)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/storage/discard-stage", methods=["POST"])
def api_discard_stage(slug):
    body = _json()
    try:
        run = str(body.get("run") or "")
        if body.get("confirm") == "pause-and-discard":
            jid = wb.compaction.queue_discard(slug, run, body.get("stamp"))
            return jsonify({"status": "queued", "job": jid}), 202
        if body.get("confirm") != "discard-stage":
            return _err(ValueError("Confirm the discard first."))
        return jsonify({"status": "ok", **wb.discard_convert_stage(slug, run, stamp=body.get("stamp"))})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/compact/recovery", methods=["POST"])
def api_compact_recovery(slug):
    body = _json()
    try:
        return jsonify({"status": "ok", **wb.resolve_compact_recovery(slug, str(body.get("action") or ""))})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/parsers/preview")
def api_parsers_preview(slug):
    try:
        return jsonify(wb.parser_refresh_preview(slug))
    except (ValueError, FileNotFoundError) as e:
        return _err(e, 404)


@workbench_bp.route("/api/inv/<slug>/parsers/refresh", methods=["POST"])
def api_parsers_refresh(slug):
    body = _json()
    try:
        vals = body.get("values") or []
        return jsonify({"status": "started", "job": wb.start_selective_parser_refresh(slug, vals)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/report/retry", methods=["POST"])
def api_report_retry(slug):
    _json()
    try:
        return jsonify({"status": "started", "job": wb.retry_report(slug)})
    except (ValueError, FileNotFoundError) as e:
        return _err(e)
    except RuntimeError as e:
        return _err(e, 409)


@workbench_bp.route("/api/inv/<slug>/jobs/<jid>/<action>", methods=["POST"])
def api_job_action(slug, jid, action):
    body = _json()
    try:
        if action in ("stop", "delete"):
            need = _confirm(body, wb.impact(slug, "stop" if action == "stop" else "delete_job", jid))
            if need:
                return need
        if action == "stop":
            wb.hold.stop_job(slug, jid)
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


@workbench_bp.route("/api/inv/<slug>/rebuild", methods=["POST"])
def api_rebuild(slug):
    if _json().get("confirm") != "discard-and-replay":
        return _err("Confirm permanent removal of local results before rebuilding", 409)
    try:
        return jsonify({"status": "started", "job": wb.start_rebuild(slug)})
    except OSError as e:
        if isinstance(e, FileNotFoundError) and e.args == (slug,):
            return _err("no such investigation", 404)
        return _err("Could not queue the investigation rebuild.", 409)
    except (RuntimeError, ValueError) as e:
        return _err(e, 409)
