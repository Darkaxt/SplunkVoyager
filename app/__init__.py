import hmac
import os
import secrets
from flask import Flask, request, jsonify, redirect, g
from urllib.parse import urlsplit, urlencode
from voyager import voyager_settings
import threading

from app.config import SECRET_KEY, HOST, DATA_DIR, logger
from app.models.database import init_db, QueryDefinition, QueryExecution, Session, Cookie
from app.services.session import restore_active_sessions, secure_cookie_files
from app.routes.api import api_bp
from app.routes.views import views_bp
from app.routes.workbench import workbench_bp
from app.services.splunk import check_job_status, get_all_job_results, background_rerun_query

def recover_running_jobs():
    """
    Find running query definitions. Try to recover using SID.
    If SID invalid/missing, try auto-rerun if original user session is active.
    """
    try:
        # Get running definitions, including the new 'sid' column
        running_defs = QueryDefinition.get_by_status('running')
        if not running_defs:
            logger.info("No running jobs to recover")
            return

        logger.info(f"Found {len(running_defs)} running jobs to potentially recover")

        for definition in running_defs:
            query_id = definition['id']
            sid = definition.get('sid') # <<< Get SID directly from the column

            if not sid:
                logger.warning(f"Recover: Definition {query_id} is 'running' but has no SID stored. Attempting auto-rerun.")
                trigger_auto_rerun(definition) # Try fallback immediately
                continue

            # Find an active session associated with ANY past execution to monitor
            # Prefer latest execution for context
            executions = QueryExecution.get_for_definition(query_id, limit=1)
            if not executions:
                logger.warning(f"Cannot recover job for definition {query_id} (SID: {sid}) - no execution history found.")
                # Mark as failed? Or attempt auto-rerun? Let's try auto-rerun.
                trigger_auto_rerun(definition)
                continue

            # Need a session to perform checks. Find the most recent session used.
            # We might need to check *multiple* sessions if the most recent isn't active.
            # Simple approach: Use the latest execution's session if available.
            session_id_exec = executions[0].get('session_id')
            session_for_check = None
            cookies_for_check = None

            if session_id_exec:
                temp_session = Session.get_by_id(session_id_exec)
                if temp_session and temp_session['is_active']:
                    temp_cookies = Cookie.get_for_session(session_id_exec)
                    if temp_cookies:
                        session_for_check = temp_session
                        cookies_for_check = temp_cookies
                        logger.info(f"Recover: Using session {session_id_exec} from latest execution for SID {sid} check.")

            # If latest execution session didn't work, try finding *any* active session for the user/domain
            if not session_for_check:
                orig_username = executions[0].get('username')
                orig_domain = executions[0].get('domain')
                if orig_username and orig_domain:
                    logger.info(f"Recover: Latest execution session inactive/invalid. Searching for *any* active session for {orig_username}@{orig_domain}.")
                    active_user_session = Session.get_active_for_user_domain(orig_username, orig_domain)
                    if active_user_session:
                        active_user_cookies = Cookie.get_for_session(active_user_session['id'])
                        if active_user_cookies:
                            session_for_check = active_user_session
                            cookies_for_check = active_user_cookies
                            logger.info(f"Recover: Found alternative active session {active_user_session['id']} for SID {sid} check.")

            if not session_for_check or not cookies_for_check:
                logger.warning(f"Cannot recover job for definition {query_id} (SID: {sid}) - no suitable active session found.")
                # Try auto-rerun as a last resort
                trigger_auto_rerun(definition)
                continue

            # Start a background thread to resume monitoring using the found session/cookies
            logger.info(f"Recovering job monitoring for definition {query_id}, SID {sid}")
            thread = threading.Thread(
                target=resume_job_monitoring,
                args=(cookies_for_check, sid, query_id, session_for_check['domain'], session_for_check['username']),
                daemon=True
            )
            thread.start()

    except Exception as e:
        logger.error(f"Error in recover_running_jobs: {str(e)}")

def resume_job_monitoring(cookies, sid, query_id, domain, username):
    """
    Resume monitoring a job. If SID becomes invalid, trigger auto-rerun.
    """
    try:
        logger.info(f"Resuming monitoring for job {sid} (definition {query_id})")

        # Check current status, including SID validity
        success_check, is_done, sid_valid, status_data, error_check = check_job_status(cookies, sid)

        if not sid_valid:
            logger.warning(f"Resume Monitoring: SID {sid} for definition {query_id} is invalid/expired. Triggering auto-rerun.")
            definition = QueryDefinition.get_by_id(query_id) # Get definition details for rerun
            if definition:
                trigger_auto_rerun(definition)
            else:
                 logger.error(f"Cannot trigger auto-rerun for invalid SID {sid} - failed to fetch definition {query_id}")
                 QueryDefinition.update_status(query_id, 'failed', {"error": "Recovery failed: SID invalid and definition missing"})
            return # Stop monitoring this invalid SID

        if not success_check:
            logger.error(f"Resume Monitoring: Failed to check status of job {sid}: {error_check}. Stopping monitoring.")
            # Mark as failed? Or leave as running? Let's mark failed.
            QueryDefinition.update_status(query_id, 'failed', {"error": f"Failed to resume monitoring (status check failed): {error_check}"})
            return

        if is_done:
            # Job finished, get results using get_all_job_results (it handles completion state)
            logger.info(f"Resume Monitoring: Job {sid} already completed, fetching results.")
            success_results, sid_still_valid, results, error_results = get_all_job_results(cookies, sid)

            if not sid_still_valid: # Check again
                 logger.warning(f"Resume Monitoring: SID {sid} became invalid while fetching results for completed job. Triggering auto-rerun.")
                 definition = QueryDefinition.get_by_id(query_id)
                 if definition: trigger_auto_rerun(definition)
                 else: QueryDefinition.update_status(query_id, 'failed', {"error": "Recovery failed: SID invalid during result fetch and definition missing"})
                 return

            if success_results:
                QueryDefinition.update_status(query_id, 'completed', results)
                logger.info(f"Successfully recovered results for completed job {sid}")
            else:
                QueryDefinition.update_status(query_id, 'failed', {"error": f"Failed to get results for completed job: {error_results}"})
                logger.error(f"Failed to get results for completed job {sid}: {error_results}")
        else:
            # Job is still running, use get_all_job_results to continue monitoring
            logger.info(f"Resume Monitoring: Job {sid} still running at {status_data.get('done_progress', 0)*100:.2f}%, continuing monitoring.")
            success_results, sid_still_valid, results, error_results = get_all_job_results(cookies, sid)

            if not sid_still_valid: # Check again
                 logger.warning(f"Resume Monitoring: SID {sid} became invalid during continued monitoring. Triggering auto-rerun.")
                 definition = QueryDefinition.get_by_id(query_id)
                 if definition: trigger_auto_rerun(definition)
                 else: QueryDefinition.update_status(query_id, 'failed', {"error": "Recovery failed: SID invalid during monitoring and definition missing"})
                 return

            if success_results:
                QueryDefinition.update_status(query_id, 'completed', results)
                logger.info(f"Successfully completed monitoring for recovered job {sid}")
            else:
                QueryDefinition.update_status(query_id, 'failed', {"error": f"Failed during continued monitoring: {error_results}"})
                logger.error(f"Failed during continued monitoring of job {sid}: {error_results}")

    except Exception as e:
        logger.error(f"Error in resume_job_monitoring for job {sid}: {str(e)}")
        # Mark as failed on unexpected error
        try:
            QueryDefinition.update_status(query_id, 'failed', {"error": f"Exception during recovery: {str(e)}"})
        except Exception as inner:
            logger.error(f"Could not mark definition {query_id} failed after recovery error: {inner}")

def trigger_auto_rerun(definition):
    """
    Checks for an active session for the original user and starts a background
    thread to re-run the query if possible.
    """
    query_id = definition['id']
    logger.info(f"Attempting auto-rerun fallback for definition {query_id}")

    # Find original user from latest execution
    executions = QueryExecution.get_for_definition(query_id, limit=1)
    if not executions:
        logger.error(f"Auto-rerun failed for {query_id}: No execution history found.")
        QueryDefinition.update_status(query_id, 'failed', {"error": "Recovery failed: No execution history found for auto-rerun"})
        return

    orig_username = executions[0].get('username')
    orig_domain = executions[0].get('domain')

    if not orig_username or not orig_domain:
        logger.error(f"Auto-rerun failed for {query_id}: Execution history missing user/domain.")
        QueryDefinition.update_status(query_id, 'failed', {"error": "Recovery failed: Execution history incomplete for auto-rerun"})
        return

    # Check for *any* active session for this user/domain
    active_session = Session.get_active_for_user_domain(orig_username, orig_domain)

    if active_session:
        logger.info(f"Found active session {active_session['id']} for user {orig_username}@{orig_domain}. Starting background auto-rerun for definition {query_id}.")
        # Launch the rerun service in a background thread
        rerun_thread = threading.Thread(
            target=background_rerun_query,
            args=(query_id, orig_username, orig_domain),
            daemon=True
        )
        rerun_thread.start()
        # Leave the definition status as 'running' - the background thread will update it
    else:
        logger.warning(f"Auto-rerun cannot proceed for definition {query_id}: No active session found for original user {orig_username}@{orig_domain}.")
        # Mark as failed as we cannot recover or rerun
        QueryDefinition.update_status(query_id, 'failed', {"error": "Recovery failed: SID invalid/missing and no active user session found for auto-rerun"})

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def _origin_of(url):
    p = urlsplit(url or "")
    return f"{p.scheme}://{p.netloc}".lower() if p.scheme and p.netloc else ""


def install_origin_guard(app, host=HOST):
    """
    Cross-origin rules, read from the settings on every request:
    - the userscript on a configured Splunk instance may POST cookies (/api/receive_cookies);
    - any other cross-origin request that changes state is refused, so a web page can't start
      Splunk searches or jobs through this local app with your session.
    """
    COOKIE_PATHS = ("/api/receive_cookies",)

    loopback = host in LOOPBACK_HOSTS

    @app.before_request
    def _guard():
        # DNS rebinding: a page on evil.example that re-resolves its name to 127.0.0.1 is "same-origin" with this
        # app as far as the browser knows. On a local-only bind, accept only requests addressed to a loopback name.
        if loopback and (urlsplit("//" + (request.host or "")).hostname or "").lower() not in LOOPBACK_HOSTS:
            return jsonify({"status": "error", "message": "unexpected Host header refused"}), 403
        origin = (request.headers.get("Origin") or "").lower()
        if not origin:
            return None     # same-origin GETs, the exporter, curl: no Origin header
        own = _origin_of(request.host_url)
        if request.path in COOKIE_PATHS and origin in voyager_settings.origins():
            if request.method == "OPTIONS":
                return app.make_default_options_response()
            return None
        if request.path in COOKIE_PATHS and TOKEN_HEADER.lower() in (
                request.headers.get("Access-Control-Request-Headers", "").lower() if request.method == "OPTIONS"
                else " ".join(k.lower() for k in request.headers.keys())):
            # the userscript on an instance no longer configured: Settings asks for a reinstall (T2). Only the
            # time is kept; a page faking this can at most show that hint.
            from app.services import bridge
            bridge.refused()
        if origin != own and request.method not in ("GET", "HEAD"):
            return jsonify({"status": "error", "message": "cross-origin request refused"}), 403
        return None

    @app.after_request
    def _cors(resp):
        origin = (request.headers.get("Origin") or "").lower()
        if request.path in COOKIE_PATHS and origin and origin in voyager_settings.origins():
            resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
            resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type, " + TOKEN_HEADER
            resp.headers["Vary"] = "Origin"
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")   # JSON with log text is never sniffed as HTML
        return resp


TOKEN_FILE = "access_token"
TOKEN_HEADER = "X-Voyager-Token"
TOKEN_COOKIE = "voyager_token"


def _cookie_name():
    """The token cookie's name for this server: browsers keep cookies per host, not per port, so two Voyager
    instances on localhost (8080 and 8081, each with its own token) would overwrite one another's cookie under one
    name, and every API call of the other instance would then be refused as 'access token missing'."""
    host = request.host or ""
    port = host.rsplit(":", 1)[1] if ":" in host and not host.endswith("]") else ""
    return f"{TOKEN_COOKIE}_{port}" if port.isdigit() else TOKEN_COOKIE


def load_or_create_token(data_dir):
    """The per-install access token: made once on first start and kept in data/access_token."""
    path = os.path.join(data_dir, TOKEN_FILE)
    try:
        with open(path, encoding="utf-8") as fh:
            token = fh.read().strip()
        if token:
            return token
    except FileNotFoundError:
        pass
    os.makedirs(data_dir, exist_ok=True)
    token = secrets.token_urlsafe(32)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(token)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return token


def install_access_token(app, token, host=HOST):
    """
    Every request except static files carries the per-install token: the userscript in the X-Voyager-Token
    header (cross-origin, so no cookie), the pages through an HttpOnly SameSite=Strict cookie that page views set,
    so their same-origin fetches carry it without any JS change and no other site can make the browser send it.
    On a loopback bind, page views (GET outside /api/ and the userscript) are open and hand out the cookie: only
    this machine reaches them, and the Host check above stops DNS rebinding. On any other bind every request needs
    the token; open http://<host>:<port>/?token=<token> once to get the cookie.
    """
    loopback = host in LOOPBACK_HOSTS

    def _ok(value):
        return bool(value) and hmac.compare_digest(value.encode(), token.encode())

    @app.before_request
    def _check_token():
        if request.method == "OPTIONS" or request.path.startswith("/static/"):
            return None     # CORS preflight (answered by the origin guard) and static files carry no data
        sent = request.headers.get(TOKEN_HEADER)
        if _ok(sent) or _ok(request.cookies.get(_cookie_name())) or _ok(request.cookies.get(TOKEN_COOKIE)):
            return None
        page = request.method in ("GET", "HEAD") and not request.path.startswith("/api/") \
            and request.path != "/voyager.user.js"
        if page and _ok(request.args.get("token")):
            # set the cookie on a redirect to the same page without ?token=, so the token doesn't stay in the
            # address bar, the history or links copied from it
            rest = [(k, v) for k, v in request.args.items(multi=True) if k != "token"]
            return redirect(request.path + ("?" + urlencode(rest) if rest else ""))
        if page and loopback:
            return None
        if sent:
            msg = ("This request carries an old SplunkVoyager access token. Reinstall the userscript from "
                   "Voyager's Settings page (the token changed, e.g. after a wipe).")
        else:
            msg = ("SplunkVoyager access token missing. Open Voyager in the browser again to refresh it; for the "
                   "Splunk userscript, reinstall it from Voyager's Settings page.")
        return jsonify({"status": "error", "message": msg}), 403

    @app.after_request
    def _hand_out_cookie(resp):
        if request.method == "GET" and not request.path.startswith(("/static/", "/api/")) \
                and request.cookies.get(_cookie_name()) != token and resp.status_code < 400:
            resp.set_cookie(_cookie_name(), token, httponly=True, samesite="Strict", path="/")
        return resp


def create_app(data_dir=None, host=HOST, async_startup=False):
    """
    Create and configure the Flask application
    """
    app = Flask(__name__,
                static_folder='static',
                template_folder='templates')

    app.config['SECRET_KEY'] = SECRET_KEY
    if data_dir:   # everything the app keeps (token, database, cookie files) goes under data_dir
        from app.models import database
        from app.services import session as session_service
        database.DB_PATH = os.path.join(data_dir, os.path.basename(database.DB_PATH))
        session_service.COOKIE_DIR = os.path.join(data_dir, "cookies")
        os.makedirs(session_service.COOKIE_DIR, exist_ok=True)
    install_origin_guard(app, host)
    token = load_or_create_token(data_dir or DATA_DIR)
    if host not in LOOPBACK_HOSTS and not token:
        raise RuntimeError(f"VOYAGER_HOST={host} is not loopback and no access token is available; refusing to start")
    app.config['VOYAGER_TOKEN'] = token
    install_access_token(app, token, host)

    from voyager import health as _health

    @app.before_request
    def _health_start():
        if request.path.startswith("/static/") or request.path == "/api/health":
            return None
        g._health_t0 = _health.tracker.request_start()
        g._health_done = False
        return None

    @app.after_request
    def _health_after(resp):
        t0 = getattr(g, "_health_t0", None)
        if t0 is not None and not getattr(g, "_health_done", False):
            g._health_done = True
            _health.tracker.request_end(t0, request.path, resp.status_code)
        return resp

    @app.teardown_request
    def _health_teardown(exc):
        t0 = getattr(g, "_health_t0", None)
        if t0 is not None and not getattr(g, "_health_done", False):
            g._health_done = True
            _health.tracker.request_end(t0, request.path, 500 if exc is not None else None)

    init_db()
    app.register_blueprint(api_bp)
    app.register_blueprint(views_bp)
    app.register_blueprint(workbench_bp)

    @app.context_processor
    def _inject_version():
        from voyager import updater
        return {"voyager_version": updater.running_version(),
                "voyager_keepalive_url": voyager_settings.keepalive_url()}

    def _startup_recovery():
        with app.app_context():
            try:
                logger.info("Restoring active sessions...")
                restore_active_sessions()
                logger.info("Recovering running queries...")
                recover_running_jobs()  # Calls the updated recovery logic
            except Exception as e:
                logger.error(f"Error during application initialization: {str(e)}")

    with app.app_context():
        try:
            secure_cookie_files()
        except Exception as e:
            logger.error(f"Error securing cookie files: {str(e)}")
    if async_startup:
        threading.Thread(target=_startup_recovery, daemon=True, name="startup-recovery").start()
    else:
        _startup_recovery()

    logger.info("Application initialized")
    return app