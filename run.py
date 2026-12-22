#!/usr/bin/env python3

import os
import sys
import argparse
import shutil
import threading
import time
import logging
from pathlib import Path
from waitress import serve

from voyager import voyager_settings
from app import create_app, LOOPBACK_HOSTS
from app.config import HOST, PORT, logger, DB_PATH, log_to_file

def confirm_wipe(yes=False):
    """List what --wipe removes and ask to type 'wipe'. Without a terminal, only --yes proceeds."""
    base_dir = Path(__file__).resolve().parent
    items = [p for p in (base_dir / 'data').glob('*') if p.name not in ('investigations', 'settings.json')]
    if (base_dir / 'debug').exists():
        items.append(base_dir / 'debug')
    size = 0
    for p in items:
        for f in ([p] if p.is_file() else p.rglob('*')):
            try:
                size += f.stat().st_size if f.is_file() else 0
            except OSError:
                pass
    print(f"--wipe removes {len(items)} item(s), {size / 1e6:,.1f} MB: " + ", ".join(p.name for p in items))
    print("  (sessions and cookies, the query database, logs, debug files; investigations and settings are kept)")
    if yes:
        return True
    if not sys.stdin.isatty():
        print("Not wiping: no terminal to confirm. Add --yes to wipe without the question.")
        return False
    try:
        ok = input("Type wipe to confirm: ").strip() == "wipe"
    except EOFError:
        ok = False
    print("Wiping." if ok else "Not wiping.")
    return ok


def wipe_folders():
    """
    Wipe the data and debug folders for fresh testing
    """
    base_dir = Path(__file__).resolve().parent
    data_dir = os.path.join(base_dir, 'data')
    debug_dir = os.path.join(base_dir, 'debug')
    
    # Wipe data directory (but keep the directory itself)
    if os.path.exists(data_dir):
        logger.info(f"Wiping data directory: {data_dir}")
        for item in os.listdir(data_dir):
            if item in ('investigations', 'settings.json'):
                continue   # investigations and settings are kept; only session state is wiped
            item_path = os.path.join(data_dir, item)
            try:
                if os.path.isfile(item_path):
                    os.unlink(item_path)
                elif os.path.isdir(item_path):
                    shutil.rmtree(item_path)
                logger.info(f"  Removed: {item}")
            except Exception as e:
                logger.error(f"  Error removing {item}: {str(e)}")
    
    # Wipe debug directory
    if os.path.exists(debug_dir):
        logger.info(f"Wiping debug directory: {debug_dir}")
        for item in os.listdir(debug_dir):
            item_path = os.path.join(debug_dir, item)
            try:
                if os.path.isfile(item_path):
                    os.unlink(item_path)
                elif os.path.isdir(item_path):
                    shutil.rmtree(item_path)
                logger.info(f"  Removed: {item}")
            except Exception as e:
                logger.error(f"  Error removing {item}: {str(e)}")
    
    # Ensure directories exist again
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(os.path.join(data_dir, 'cookies'), exist_ok=True)
    os.makedirs(os.path.join(data_dir, 'logs'), exist_ok=True)
    os.makedirs(debug_dir, exist_ok=True)
    
    logger.info("Data and debug directories have been wiped and recreated")

class TerminalLogHandler(logging.Handler):
    """
    Custom logging handler that stores logs for the terminal UI
    """
    def __init__(self, max_logs=100):
        super().__init__()
        self.logs = []
        self.max_logs = max_logs
        
    def emit(self, record):
        log_entry = self.format(record)
        self.logs.append((record.levelname, log_entry))
        # Keep only the most recent logs
        if len(self.logs) > self.max_logs:
            self.logs.pop(0)

_TOKEN = {}    # the access token of the running app (set in start_application)


def _probe_host():
    """Loopback IP/host to reach this server locally without proxy or IPv6/IPv4 mismatch."""
    if HOST in ("0.0.0.0", "127.0.0.1", "localhost"):
        return "127.0.0.1"
    if HOST in ("::", "::1"):
        return "[::1]"
    return HOST


def _direct_urlopen(req, timeout=3):
    """Open a local URL bypassing system/environment HTTP proxies (corporate proxies return 403 on localhost)."""
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(req, timeout=timeout)


def _probe(host):
    """Raise unless the web interface answers an authenticated API request."""
    import urllib.request
    req = urllib.request.Request(f"http://{host}:{PORT}/api/settings", headers={"X-Voyager-Token": _TOKEN["value"]})
    with _direct_urlopen(req, timeout=2) as resp:
        resp.read()


def open_browser_when_ready():
    """Open the GUI once the server answers: Settings if no Splunk instance is configured yet."""
    import webbrowser
    from voyager import voyager_settings
    host = "localhost" if HOST in ("0.0.0.0", "127.0.0.1", "::") else HOST
    probe_host = _probe_host()
    page = "investigations" if voyager_settings.load()["instances"] else "settings"
    url = f"http://{host}:{PORT}/{page}"
    if HOST not in LOOPBACK_HOSTS:
        url += f"?token={_TOKEN['value']}"     # pages need the token off loopback; this sets its cookie
    for _ in range(60):
        try:
            _probe(probe_host)
            webbrowser.open(url)
            logger.info(f"Opened {url}")
            return
        except Exception:
            time.sleep(0.5)
    logger.warning(f"Web interface did not answer; open {url} yourself")


RESTART = threading.Event()     # set by the updater: leave the dashboard and exit with updater.RESTART_CODE
_UI = {}


def request_restart():
    RESTART.set()
    ui = _UI.get("terminal")
    if ui is not None:
        ui.running = False          # the dashboard loop ends within 100 ms


def confirm_when_ready():
    """Once the web interface answers, an update that was just installed counts as good."""
    from voyager import updater
    host = _probe_host()
    for _ in range(120):
        try:
            _probe(host)
            updater.confirm_started()
            return
        except Exception:
            time.sleep(0.5)


def _check_and_apply_update(log):
    from voyager import updater
    from voyager import voyager_settings
    s = voyager_settings.load()
    if s.get("auto_update") == "apply" and updater.is_checkout():
        log("checking GitHub for a new version...")
        if updater.check() and not updater.status["blocked"]:
            updater.apply(log)
        elif updater.status["blocked"] or updater.status["error"]:
            log(updater.status["blocked"] or updater.status["error"])


def supervise(argv):
    """
    Runs the server as a child process and restarts it when it asks to (after an update) or when
    the watchdog detects sustained excess RSS or unresponsiveness, so the console stays with one
    process. If the server dies right after an update, the update is rolled back.
    """
    import subprocess
    from voyager import updater, watchdog
    log = lambda m: print(f"[updater] {m}", flush=True)
    _check_and_apply_update(log)
    env = dict(os.environ, VOYAGER_CHILD="1")
    args = [a for a in argv if a != "--wipe"]      # already done here, once
    backoff = watchdog.RestartBackoff()
    probe_host = _probe_host()
    while True:
        started = time.time()
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__)] + args, env=env)
        rc, reason = watchdog.wait_or_trip(p, host=probe_host, port=PORT)
        if "--no-browser" not in args:
            args.append("--no-browser")     # don't open a new tab on every restart
        if reason is not None:
            print(f"[watchdog] restarting server: {reason}", flush=True)
            watchdog.record_restart(reason)
            delay = backoff.next_delay()
            if delay > 0:
                print(f"[watchdog] repeated restart; waiting {int(delay)}s before relaunch", flush=True)
                try:
                    watchdog.sleep_interruptible(delay)
                except KeyboardInterrupt:
                    return 0
            _check_and_apply_update(log)
            continue
        if rc == updater.RESTART_CODE:
            log("restarting with the new version")
            continue
        if rc != 0 and time.time() - started < 90 and updater.rollback(log):
            continue
        return rc


WAITRESS_THREADS = 24


def _probe_health(host, timeout=3):
    """Lightweight authenticated GET /api/health (bypassing any system proxy); returns latency in ms or raises."""
    import urllib.request
    t0 = time.monotonic()
    req = urllib.request.Request(f"http://{host}:{PORT}/api/health", headers={"X-Voyager-Token": _TOKEN["value"]})
    with _direct_urlopen(req, timeout=timeout) as resp:
        resp.read()
    return (time.monotonic() - t0) * 1000.0


def _console_wait_loop():
    """Keep serving in console-only fallback mode until Ctrl+C or an update restart, printing new stability issues."""
    from voyager import health
    seen_at = 0.0
    try:
        while not RESTART.is_set():
            snap = health.tracker.snapshot()
            fresh = [i for i in reversed(snap.get("issues") or ()) if i.get("at", 0) > seen_at]
            for item in fresh:
                seen_at = max(seen_at, item.get("at", 0))
                print(f"[stability {item['time']}] {item['severity'].upper()} ({item['category']}): {item['message']}",
                      flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        pass


def start_application(open_browser=True):
    """
    Start the application with the terminal UI
    """
    from voyager import health
    health.tracker.reset(max_threads=WAITRESS_THREADS)
    # --- FIX for NameError: Ensure this is defined before use ---
    # Create a log handler for terminal UI
    terminal_log_handler = TerminalLogHandler()
    terminal_log_handler.setFormatter(logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
    terminal_log_handler.setLevel(logging.INFO)
    # Add the handler to the logger
    logger.addHandler(terminal_log_handler)

    # Start the web app using Waitress in a background thread
    app = create_app(async_startup=True)
    _TOKEN["value"] = app.config["VOYAGER_TOKEN"]
    if HOST not in LOOPBACK_HOSTS:
        logger.info(f"VOYAGER_HOST={HOST} is not loopback: every request needs the access token. Open "
                    f"http://<this host>:{PORT}/?token={_TOKEN['value']} once per browser (token kept in data/access_token).")
    web_thread = threading.Thread(
        target=lambda: serve(
            app,
            host=HOST,
            port=PORT,
            threads=WAITRESS_THREADS,
            channel_timeout=60,
        ),
        # --- FIX for Shutdown: Make thread daemon ---
        daemon=True
    )
    web_thread.start()
    logger.info(f"Started SplunkVoyager web interface with Waitress on {HOST}:{PORT}")

    def stability_watchdog():
        """Periodically self-probe the local web server so hangs, thread starvation or thread death surface
        immediately on the main console panel."""
        host = _probe_host()
        if RESTART.wait(3):
            return
        while not RESTART.is_set():
            alive = web_thread.is_alive()
            try:
                ms = _probe_health(host, timeout=3)
                health.tracker.record_probe(True, latency_ms=ms, web_alive=alive)
            except Exception as e:
                err = "web thread stopped" if not alive else f"{type(e).__name__}: {e}"
                health.tracker.record_probe(False, error=err, web_alive=alive)
                logger.warning(f"Local stability probe failed: {err}")
            if RESTART.wait(15):
                return
    threading.Thread(target=stability_watchdog, daemon=True, name="stability-watchdog").start()

    awake_stop = threading.Event()
    def keep_awake_loop():
        """Keep the laptop awake & display on while any Voyager job, profiler, query, or refresh task runs."""
        from voyager import keep_awake
        from app.services import workbench as _wb
        from app.services.workbench.running import RunningJobs
        mon = keep_awake.KeepAwakeMonitor(
            inv_root=_wb.core.INV_ROOT,
            sources_dir=_wb._profiler_dir(),
            db_path=DB_PATH,
            interval=10.0,
            log=logger.info,
            health_tracker=health.tracker,
            running=RunningJobs(_wb.core.INV_ROOT, _wb._profiler_dir()),
        )
        mon.run(awake_stop)
    threading.Thread(target=keep_awake_loop, daemon=True, name="keep-awake").start()

    def screen_dim_loop():
        """Dim the screen while the user is idle, for as long as the app runs (jobs or not)."""
        from voyager import screen_dim
        from voyager import voyager_settings as vs     # start_application binds voyager_settings later
        dimmer = screen_dim.ScreenDimmer(
            minutes=lambda: vs.load().get("dim_idle_minutes", 5),
            state_path=vs.SETTINGS_PATH.parent / "screen_dim.json",
            log=logger.info,
        )
        dimmer.run(awake_stop, restarting=RESTART.is_set)
    dim_thread = threading.Thread(target=screen_dim_loop, daemon=True, name="screen-dim")
    dim_thread.start()
    if open_browser:
        threading.Thread(target=open_browser_when_ready, daemon=True).start()
    threading.Thread(target=confirm_when_ready, daemon=True).start()
    def compress_finished_windows():
        """Export runs started by an older exporter (still running) get their finished windows compressed here."""
        import time as _t
        from datetime import datetime as _dt
        from app.services import workbench as _wbp
        from app.services.workbench.core import INV_ROOT

        def job_log(folder):
            """The log of the job that owns an export folder (network/<job id>/export -> jobs/<job id>/log.txt)."""
            try:
                rel = Path(folder).resolve().relative_to(INV_ROOT.resolve())
            except ValueError:
                return None
            inv = INV_ROOT / rel.parts[0]
            for name in rel.parts[1:]:
                lp = inv / "jobs" / name / "log.txt"
                if lp.is_file():
                    def write(msg, lp=lp):
                        logger.info(msg)
                        with open(lp, "a", encoding="utf-8") as fh:
                            fh.write(f"[{_dt.now():%H:%M:%S}] {msg}\n")
                    return write
            return None
        while True:
            try:
                _wbp.pack_finished_windows(logger.info, job_log)      # an archived case is left alone
            except Exception as e:
                logger.error(f"Compressing finished export windows: {e}")
                health.tracker.record_issue("packer", f"Export packer error: {type(e).__name__}", severity="warn")
            _t.sleep(600)            # every 10 min: walking every investigation folder is not free
    threading.Thread(target=compress_finished_windows, daemon=True, name="packer").start()

    def source_profiler():
        """Q1/M1/M2: five minutes after start, then every hour, start the source profiler when profiler_tick says so."""
        import time as _t
        from app.services import workbench as _wb
        delay = 300              # M2: the first check soon after a start, as an update restarts the app
        while True:
            _t.sleep(delay)
            delay = 3600
            try:
                jid = _wb.profiler_tick()
                if jid:
                    logger.info(f"Source profiler started: {jid}")
            except Exception as e:
                logger.error(f"Source profiler check: {e}")
                health.tracker.record_issue("profiler", f"Profiler check failed: {type(e).__name__}", severity="warn")
    threading.Thread(target=source_profiler, daemon=True, name="profiler").start()

    from app.services.workbench.sources import beacon_loop
    threading.Thread(target=beacon_loop, args=(RESTART.wait,), daemon=True, name="beacon").start()

    from app.services.workbench.status import StatusBridge
    threading.Thread(target=StatusBridge().loop, args=(RESTART,), daemon=True, name="status-bridge").start()

    def report_refresher():
        """Proactively regenerate stale investigation reports after startup / auto-update so the analyst never waits
        when opening an investigation later."""
        from app.services import workbench as _wb
        from voyager import keep_awake
        while not _wb.COMPACT_FIRST.wait(5):      # eligible compaction gets the first turn after a start
            if RESTART.is_set():
                return
        if RESTART.is_set():
            return
        try:
            with keep_awake.track_task("report-refresher"):
                _wb.refresh_stale_reports(wait=True, stop_event=RESTART, log=logger.info)
        except Exception as e:
            logger.error(f"Background report refresh failed: {e}")
            health.tracker.record_issue("report-refresher", f"Background report refresh error: {type(e).__name__}",
                                        severity="warn")
    from app.services import workbench as _wbc
    _wbc.COMPACT_FIRST.clear()                    # page handlers' report refreshes wait for it too
    try:
        _wbc.resume_archives()                    # an archive cut short by the last stop finishes its stops
    except Exception as e:
        logger.error(f"Resuming archived investigations failed: {e}")
    threading.Thread(target=report_refresher, daemon=True, name="report-refresher").start()

    def storage_compactor():
        """Automatically convert legacy runs and compact bloated investigations: first, right after a start, before
        routine report regeneration; then every 15 minutes. Investigations with a job working on them wait."""
        from app.services import workbench as _wb
        from voyager import keep_awake
        delay = 5
        while not RESTART.wait(delay):
            delay = 900
            try:
                with keep_awake.track_task("storage-compactor"):
                    _wb.compact_idle_tick(stop_event=RESTART, log=logger.info,
                                          recovery_only=not _vs.load().get("auto_compact"))
            except Exception as e:
                logger.error(f"Idle storage compaction failed: {e}")
                health.tracker.record_issue("storage-compactor", f"Idle compaction error: {type(e).__name__}",
                                            severity="warn")
            finally:
                _wb.COMPACT_FIRST.set()
    from voyager import voyager_settings as _vs
    threading.Thread(target=storage_compactor, daemon=True, name="storage-compactor").start()   # obeys Settings each tick
    try:
        from voyager import updater
        from voyager import voyager_settings
        s = voyager_settings.load()
        updater.restart_hook = request_restart
        from app.services import workbench as _wbu
        updater.hold_hook = _wbu.compaction_running        # an update waits for a running compaction (bounded)
        if voyager_settings.env("VOYAGER_CHILD") == "1":      # only under the supervisor, which does the restart
            threading.Thread(target=updater.loop, daemon=True, name="updater",
                             args=(request_restart, logger.info, s.get("auto_update", "apply"),
                                   s.get("update_interval", 30))).start()
    except Exception as e:
        logger.error(f"Updater not started: {e}")
        health.tracker.record_issue("updater", f"Updater failed to start: {type(e).__name__}", severity="warn")

    tui_running = False
    try:
        from monitors.terminal_ui import TerminalUI
        from monitors.config import setup_logging
        logs_dir = Path(__file__).resolve().parent / 'data' / 'logs'
        log_path = logs_dir / 'terminal_monitor.log'
        setup_logging(log_path)

        terminal = TerminalUI(
            db_path=DB_PATH,
            refresh_interval=2,
            log_handler=terminal_log_handler # Should now work if defined above
        )
        tui_running = True
        _UI["terminal"] = terminal
        terminal.run() # Blocks here until TUI exits (e.g., via Ctrl+C or quit command)

    except ImportError as e:
        logger.error(f"Terminal UI components not found: {e}. Falling back to console output.")
        print(f"Error: Terminal UI components not found: {e}")
        print(f"Running with console output only.")
        _console_wait_loop()
    except Exception as e:
        # This will catch the NameError if terminal_log_handler wasn't defined
        logger.error(f"Error starting terminal UI: {e}", exc_info=True) # Add exc_info for more details
        print(f"Error starting terminal UI: {e}")
        print(f"Running with console output only.")
        _console_wait_loop()
    finally:
        awake_stop.set()
        dim_thread.join(3)      # the screen's own level back before the process ends
        # --- FIX for Shutdown: Remove the join for daemon thread ---
        if tui_running:
             logger.info("Terminal UI exited.")
        else:
             logger.info("Terminal UI failed to start.")
        # No longer waiting for the web_thread here.
        # When this finally block finishes, the main thread ends.
        # Since web_thread is a daemon, Python will terminate it.
        logger.info("Main thread exiting. Daemon web server thread will be terminated.")

def main():
    """
    Main entry point for the application
    """
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Run the SplunkVoyager application')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode with request logging')
    parser.add_argument('--no-browser', action='store_true', help="Don't open the web interface in the browser")
    parser.add_argument('--no-supervisor', action='store_true',
                        help="Run the server directly (no automatic restart after updates)")
    parser.add_argument('--wipe', action='store_true', help='Wipe session data (cookies, database, logs) and debug folders; investigations and settings are kept (asks first)')
    parser.add_argument('--yes', action='store_true', help='with --wipe: no question (for scripts)')
    args = parser.parse_args()

    try:
        # Wipe folders if requested, after a double check
        if args.wipe:
            if not confirm_wipe(args.yes):
                sys.exit(1)
            wipe_folders()
        log_to_file()     # after a wipe, so the old log file isn't held open while it is removed

        # Set debug environment variable if --debug flag is passed
        if args.debug:
            os.environ['SPLUNKVOYAGER_DEBUG'] = 'true'
            logger.info("Debug mode enabled - requests will be logged")
        
        # Ensure DB_PATH environment variable is set for terminal UI
        os.environ['SPLUNKVOYAGER_DB'] = str(DB_PATH)
        
        # Start the application with terminal UI
        if voyager_settings.env("VOYAGER_CHILD") != "1" and not args.no_supervisor:
            sys.exit(supervise(sys.argv[1:]))
        start_application(open_browser=not args.no_browser)
        if RESTART.is_set():
            from voyager import updater
            sys.exit(updater.RESTART_CODE)
            
    except Exception as e:
        logger.error(f"Error starting application: {str(e)}")
        sys.exit(1)

if __name__ == '__main__':
    main()