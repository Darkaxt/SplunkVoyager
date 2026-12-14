import sqlite3
import json
import time
import datetime
import hashlib
from contextlib import contextmanager
from app.config import DB_PATH, logger
from voyager.cookie_crypt import ENCRYPTS, owner_only, protect, unprotect

# Seconds SQLite waits on a locked database before raising (busy timeout).
BUSY_TIMEOUT = 30
# Extra attempts for a write that still hits "database is locked" after the busy timeout.
WRITE_ATTEMPTS = 3
# The app database's format (PRAGMA user_version): 0 = Release 4, 1 = query rows in query_result_rows (H4).
SCHEMA_VERSION = 1
# Rows sent with a query's results (API answers, the execution page), and the largest page asked for.
FIRST_PAGE = 1000
ROWS_PAGE = 1000


def generate_query_hash(query_text, earliest_time, latest_time):
    """Generates a SHA256 hash for a query definition."""
    norm_earliest = earliest_time if earliest_time else "NULL"
    norm_latest = latest_time if latest_time else "NULL"
    hash_input = f"{query_text}|{norm_earliest}|{norm_latest}"
    return hashlib.sha256(hash_input.encode('utf-8')).hexdigest()


def dict_factory(cursor, row):
    """Convert database row to dictionary"""
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


def get_connection():
    """Open a connection with the busy timeout and dict rows. The caller closes it."""
    conn = sqlite3.connect(DB_PATH, timeout=BUSY_TIMEOUT)
    conn.row_factory = dict_factory
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def _connection():
    """Yield a connection; commit on success, roll back on error, always close."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _read(sql, params=(), one=False):
    """Run a SELECT. Errors propagate; "not found" is None (one) or []."""
    with _connection() as conn:
        cur = conn.execute(sql, params)
        return cur.fetchone() if one else cur.fetchall()


def _write(fn, what):
    """Run fn(conn) in one transaction. Retries on a lock, then raises.

    A failed write is logged and re-raised, never turned into None/False.
    """
    for attempt in range(1, WRITE_ATTEMPTS + 1):
        try:
            with _connection() as conn:
                return fn(conn)
        except sqlite3.OperationalError as e:
            if "locked" in str(e).lower() and attempt < WRITE_ATTEMPTS:
                logger.warning(f"Database locked during {what} (attempt {attempt}); retrying")
                try:
                    from voyager import health
                    health.tracker.record_db_lock("voyager.db", f"{what} retry {attempt}")
                except Exception:
                    pass
                time.sleep(0.2 * attempt)
                continue
            if "locked" in str(e).lower():
                try:
                    from voyager import health
                    health.tracker.record_db_lock("voyager.db", f"{what} failed")
                except Exception:
                    pass
            logger.error(f"Database write failed ({what}): {e}")
            raise
        except sqlite3.IntegrityError:
            raise
        except Exception as e:
            logger.error(f"Database write failed ({what}): {e}")
            raise


def _decode_results(row, label):
    if row and row.get('results') and isinstance(row['results'], str):
        try:
            row['results'] = json.loads(row['results'])
        except ValueError:
            logger.warning(f"Could not decode results JSON for {label}.")
    return row


def init_db():
    """Initialize the database schema (and WAL mode), creating tables if they don't exist."""
    conn = sqlite3.connect(DB_PATH, timeout=BUSY_TIMEOUT)
    try:
        # WAL is persistent in the database file; setting it once here is enough.
        mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        if str(mode).lower() != 'wal':
            logger.warning(f"Database journal_mode is {mode}, not WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"The app database was written by a newer Voyager (format {version}); "
                               f"update Voyager to open it")
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                username TEXT,
                is_active BOOLEAN DEFAULT 0,
                last_check TIMESTAMP,
                last_active TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS cookies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                cookie_name TEXT NOT NULL,
                cookie_value TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
            );
            -- status: 'pending', 'running', 'completed', 'failed'.
            -- A completed result cut at the row cap carries "partial": true in results.
            CREATE TABLE IF NOT EXISTS query_definitions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query_hash TEXT UNIQUE NOT NULL,
                query_text TEXT NOT NULL,
                earliest_time TEXT,
                latest_time TEXT,
                status TEXT NOT NULL,
                sid TEXT,
                results TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                completed_at TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS query_executions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query_definition_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                domain TEXT NOT NULL,
                execution_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                session_id INTEGER,
                FOREIGN KEY (query_definition_id) REFERENCES query_definitions(id) ON DELETE CASCADE,
                FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE SET NULL
            );
            CREATE TABLE IF NOT EXISTS instance_user_mapping (
                instance_identifier TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                domain TEXT NOT NULL,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_domain ON sessions(domain);
            CREATE INDEX IF NOT EXISTS idx_cookies_session_id ON cookies(session_id);
            CREATE INDEX IF NOT EXISTS idx_query_definitions_hash ON query_definitions(query_hash);
            CREATE INDEX IF NOT EXISTS idx_query_definitions_status ON query_definitions(status);
            CREATE INDEX IF NOT EXISTS idx_query_definitions_sid ON query_definitions(sid);
            CREATE INDEX IF NOT EXISTS idx_query_executions_def_id ON query_executions(query_definition_id);
            CREATE INDEX IF NOT EXISTS idx_query_executions_user_domain ON query_executions(username, domain);
            CREATE INDEX IF NOT EXISTS idx_query_executions_time ON query_executions(execution_time);
            CREATE INDEX IF NOT EXISTS idx_query_executions_session_id ON query_executions(session_id);
            CREATE INDEX IF NOT EXISTS idx_instance_user_mapping_last_updated ON instance_user_mapping(last_updated);
            -- A completed query's rows, one JSON array per row in order (H4). Its results column keeps the rest,
            -- with "rows_table": true and "row_count". Release 4 kept the rows inline in results (still read).
            CREATE TABLE IF NOT EXISTS query_result_rows (
                definition_id INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                row TEXT NOT NULL,
                PRIMARY KEY (definition_id, seq)
            ) WITHOUT ROWID;
        ''')
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
        _encrypt_plaintext_cookies(conn)
        for suffix in ("", "-wal", "-shm"):
            owner_only(DB_PATH + suffix)
        logger.info("Database schema initialized/verified.")
    except Exception as e:
        logger.error(f"Error initializing database: {str(e)}")
        raise
    finally:
        conn.close()


def _encrypt_plaintext_cookies(conn):
    """Cookies stored in plaintext by an earlier version are encrypted in place (S2)."""
    if not ENCRYPTS:
        return
    rows = conn.execute("SELECT id, cookie_value FROM cookies WHERE cookie_value NOT LIKE 'dpapi:%'").fetchall()
    if rows:
        conn.executemany("UPDATE cookies SET cookie_value = ? WHERE id = ?", [(protect(v), i) for i, v in rows])
        conn.commit()
        logger.info(f"Encrypted {len(rows)} session cookie(s) stored in plaintext by an earlier version")


def _lower(value):
    return value.lower() if value else None


class Session:
    """Session model for interacting with session data"""

    @staticmethod
    def create(domain, username, is_active=False):
        now = datetime.datetime.now().isoformat()
        return _write(lambda c: c.execute(
            """INSERT INTO sessions (domain, username, is_active, last_check, last_active)
               VALUES (?, ?, ?, ?, ?)""",
            (domain, username, is_active, now, now if is_active else None)).lastrowid,
            "create session")

    @staticmethod
    def get_by_id(session_id):
        return _read("SELECT * FROM sessions WHERE id = ?", (session_id,), one=True)

    @staticmethod
    def get_active_for_domain(domain):
        return _read("""SELECT * FROM sessions WHERE domain = ? AND is_active = 1
                        ORDER BY last_active DESC LIMIT 1""", (domain,), one=True)

    @staticmethod
    def get_active_for_user_domain(username, domain):
        if not username or not domain:
            return None
        return _read("""SELECT * FROM sessions
                        WHERE lower(username) = lower(?) AND lower(domain) = lower(?) AND is_active = 1
                        ORDER BY last_active DESC LIMIT 1""", (username, domain), one=True)

    @staticmethod
    def get_latest_for_domain(domain):
        return _read("""SELECT * FROM sessions WHERE domain = ?
                        ORDER BY created_at DESC LIMIT 1""", (domain,), one=True)

    @staticmethod
    def get_latest_for_user_domain(username, domain):
        return _read("""SELECT * FROM sessions
                        WHERE lower(username) = lower(?) AND lower(domain) = lower(?)
                        ORDER BY created_at DESC LIMIT 1""", (username, domain), one=True)

    @staticmethod
    def update_status(session_id, is_active):
        now = datetime.datetime.now().isoformat()
        if is_active:
            sql, params = ("UPDATE sessions SET is_active = 1, last_check = ?, last_active = ? WHERE id = ?",
                           (now, now, session_id))
        else:
            sql, params = ("UPDATE sessions SET is_active = 0, last_check = ? WHERE id = ?",
                           (now, session_id))
        _write(lambda c: c.execute(sql, params), f"update session {session_id} status")
        return True

    @staticmethod
    def get_all_active():
        return _read("SELECT * FROM sessions WHERE is_active = 1 ORDER BY last_active DESC")

    @staticmethod
    def get_all_sessions():
        return _read("SELECT * FROM sessions ORDER BY last_active DESC")

    @staticmethod
    def get_domains():
        return [r['domain'] for r in _read("SELECT DISTINCT domain FROM sessions")]


class Cookie:
    """Cookie model for interacting with cookie data"""

    @staticmethod
    def add_cookies(session_id, cookies):
        _write(lambda c: c.executemany(
            "INSERT INTO cookies (session_id, cookie_name, cookie_value) VALUES (?, ?, ?)",
            [(session_id, n, protect(v)) for n, v in cookies.items()]), f"add cookies for session {session_id}")
        return True

    @staticmethod
    def replace_for_session(session_id, cookies):
        """The session's cookies replaced in one transaction: a failure keeps the old ones, never none."""
        def replace(c):
            c.execute("DELETE FROM cookies WHERE session_id = ?", (session_id,))
            c.executemany("INSERT INTO cookies (session_id, cookie_name, cookie_value) VALUES (?, ?, ?)",
                          [(session_id, n, protect(v)) for n, v in cookies.items()])
        _write(replace, f"replace cookies for session {session_id}")
        return True

    @staticmethod
    def get_for_session(session_id):
        rows = _read("SELECT cookie_name, cookie_value FROM cookies WHERE session_id = ?", (session_id,))
        return {r['cookie_name']: unprotect(r['cookie_value']) for r in rows}

    @staticmethod
    def delete_for_session(session_id):
        n = _write(lambda c: c.execute("DELETE FROM cookies WHERE session_id = ?", (session_id,)).rowcount,
                   f"delete cookies for session {session_id}")
        if n:
            logger.info(f"Deleted {n} cookies for session_id {session_id}")
        return True


class QueryDefinition:
    """Model for unique query definitions, including their execution status and results."""

    @staticmethod
    def find_by_hash(query_hash):
        return _read("SELECT * FROM query_definitions WHERE query_hash = ?", (query_hash,), one=True)

    @staticmethod
    def create_pending(query_text, earliest_time=None, latest_time=None):
        """Creates a new query definition record in 'pending' state. Returns (id, hash)."""
        query_hash = generate_query_hash(query_text, earliest_time, latest_time)
        now = datetime.datetime.now().isoformat()
        try:
            definition_id = _write(lambda c: c.execute(
                """INSERT INTO query_definitions
                   (query_hash, query_text, earliest_time, latest_time, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (query_hash, query_text, earliest_time, latest_time, 'pending', now)).lastrowid,
                "create pending query definition")
        except sqlite3.IntegrityError:
            # Another request created the same definition first.
            existing = QueryDefinition.find_by_hash(query_hash)
            if existing:
                return existing['id'], query_hash
            raise
        logger.info(f"Created new PENDING query definition ID: {definition_id} for hash: {query_hash[:8]}...")
        return definition_id, query_hash

    @staticmethod
    def get_by_status(status):
        return _read("SELECT * FROM query_definitions WHERE status = ? ORDER BY created_at DESC", (status,))

    @staticmethod
    def update_status(definition_id, status, results=None):
        """Update status, results and completed_at in one transaction. Raises if the write fails.

        A results dict holding a "rows" list is stored as rows in query_result_rows (the definition's old rows
        replaced); the results column keeps the rest with "row_count" and "rows_table": true. Any other write
        removes the definition's rows."""
        now = datetime.datetime.now().isoformat()
        rows = row_json = None
        if isinstance(results, dict) and isinstance(results.get('rows'), list):
            rows = results['rows']
            results = {**{k: v for k, v in results.items() if k != 'rows'}, 'row_count': len(rows), 'rows_table': True}
        results_json = None
        if results:
            try:
                results_json = json.dumps(results, default=str)
                if rows is not None:
                    row_json = [json.dumps(r, default=str) for r in rows]
            except Exception as json_err:
                logger.error(f"Failed to serialize results JSON for definition {definition_id}: {json_err}")
                results_json = json.dumps({"error": "Failed to serialize results", "details": str(json_err)})
                status, row_json = 'failed', None
        completed_time = now if status in ('completed', 'failed') else None

        def write(c):
            c.execute("DELETE FROM query_result_rows WHERE definition_id = ?", (definition_id,))
            if row_json is not None:
                c.executemany("INSERT INTO query_result_rows (definition_id, seq, row) VALUES (?, ?, ?)",
                              ((definition_id, i, r) for i, r in enumerate(row_json)))
            c.execute("UPDATE query_definitions SET status = ?, results = ?, completed_at = ? WHERE id = ?",
                      (status, results_json, completed_time, definition_id))
        _write(write, f"update definition {definition_id} status to {status}")
        logger.info(f"Updated definition {definition_id} status to {status}")
        return True

    @staticmethod
    def _stored(definition_id):
        """The decoded results column, or None."""
        row = _read("SELECT results FROM query_definitions WHERE id = ?", (definition_id,), one=True)
        return (_decode_results(row, f"definition {definition_id}") or {}).get('results')

    @staticmethod
    def row_count(definition_id, results=None):
        res = results if results is not None else QueryDefinition._stored(definition_id)
        if not isinstance(res, dict):
            return 0
        if res.get('rows_table'):
            return _read("SELECT COUNT(*) AS n FROM query_result_rows WHERE definition_id = ?",
                         (definition_id,), one=True)['n']
        return len(res['rows']) if isinstance(res.get('rows'), list) else 0

    @staticmethod
    def rows(definition_id, offset, limit, results=None):
        """Rows [offset, offset + limit) of a completed query, from the table or (Release 4) its inline rows."""
        offset, limit = max(0, int(offset)), max(0, int(limit))
        res = results if results is not None else QueryDefinition._stored(definition_id)
        if not isinstance(res, dict):
            return []
        if res.get('rows_table'):
            return [json.loads(r['row']) for r in _read(
                """SELECT row FROM query_result_rows WHERE definition_id = ? AND seq >= ? AND seq < ?
                   ORDER BY seq""", (definition_id, offset, offset + limit))]
        inline = res.get('rows')
        return list(inline[offset:offset + limit]) if isinstance(inline, list) else []

    @staticmethod
    def iter_rows(definition_id, results=None, chunk=1000):
        """Every row in order, read chunk rows at a time. Raises RuntimeError when the results are replaced (a
        re-run) while being read, so an export never ends early or mixes two runs."""
        res = results if results is not None else QueryDefinition._stored(definition_id)
        if not isinstance(res, dict):
            return
        if not res.get('rows_table'):
            yield from (res['rows'] if isinstance(res.get('rows'), list) else [])
            return

        def stamp():
            row = _read("SELECT completed_at FROM query_definitions WHERE id = ?", (definition_id,), one=True)
            return row['completed_at'] if row else None
        first, seq, n = stamp(), 0, 0
        while True:
            got = _read("""SELECT seq, row FROM query_result_rows WHERE definition_id = ? AND seq >= ?
                           ORDER BY seq LIMIT ?""", (definition_id, seq, chunk))
            if stamp() != first:
                raise RuntimeError(f"the results of query {definition_id} changed while being read (run again?)")
            if not got:
                break
            for r in got:
                yield json.loads(r['row'])
            n += len(got)
            seq = got[-1]['seq'] + 1
        if isinstance(res.get('row_count'), int) and n != res['row_count']:
            raise RuntimeError(f"query {definition_id} has {n} stored rows, not {res['row_count']}")

    @staticmethod
    def first_page(definition_id, results, n=FIRST_PAGE):
        """What an answer or a page carries: the results without the whole rows, the first n rows and row_count."""
        if not isinstance(results, dict) or not (results.get('rows_table') or isinstance(results.get('rows'), list)):
            return results
        meta = {k: v for k, v in results.items() if k != 'rows'}
        meta['rows_table'] = bool(results.get('rows_table'))   # False: a Release 4 result, which Convert can move
        return {**meta, 'rows': QueryDefinition.rows(definition_id, 0, n, results),
                'row_count': QueryDefinition.row_count(definition_id, results)}

    @staticmethod
    def convert_results(definition_id):
        """A Release 4 definition's inline rows moved to query_result_rows (H5). False if there is nothing to move."""
        row = _read("SELECT status, results FROM query_definitions WHERE id = ?", (definition_id,), one=True)
        res = (_decode_results(row, f"definition {definition_id}") or {}).get('results')
        if not isinstance(res, dict) or res.get('rows_table') or not isinstance(res.get('rows'), list):
            return False
        QueryDefinition.update_status(definition_id, row['status'], res)
        return True

    @staticmethod
    def get_by_id(definition_id):
        row = _read("SELECT * FROM query_definitions WHERE id = ?", (definition_id,), one=True)
        return _decode_results(row, f"definition {definition_id}")

    @staticmethod
    def search_definitions(search_term, limit=100):
        return _read("""SELECT * FROM query_definitions WHERE query_text LIKE ?
                        ORDER BY created_at DESC LIMIT ?""", (f'%{search_term}%', limit))

    @staticmethod
    def delete(definition_id):
        def delete(c):
            c.execute("DELETE FROM query_result_rows WHERE definition_id = ?", (definition_id,))
            c.execute("DELETE FROM query_definitions WHERE id = ?", (definition_id,))
        _write(delete, f"delete definition {definition_id}")
        logger.info(f"Deleted query definition ID: {definition_id}")
        return True

    @staticmethod
    def set_running_with_sid(definition_id, sid):
        def running(c):
            c.execute("DELETE FROM query_result_rows WHERE definition_id = ?", (definition_id,))
            c.execute("""UPDATE query_definitions SET status = 'running', sid = ?, results = NULL, completed_at = NULL
                         WHERE id = ?""", (sid, definition_id))
        _write(running, f"set definition {definition_id} running")
        logger.info(f"Set definition {definition_id} to running with SID {sid}")
        return True


class QueryExecution:
    """Model for user query execution instances (links user to definition)."""

    @staticmethod
    def record_execution(query_definition_id, username, domain, session_id=None):
        return QueryExecution.insert_user_execution(query_definition_id, username, domain, session_id)

    @staticmethod
    def find_latest_user_execution(query_definition_id, username, domain):
        username_lower, domain_lower = _lower(username), _lower(domain)
        if not username_lower or not domain_lower:
            return None
        row = _read("""SELECT id FROM query_executions
                       WHERE query_definition_id = ? AND username = ? AND domain = ?
                       ORDER BY execution_time DESC LIMIT 1""",
                    (query_definition_id, username_lower, domain_lower), one=True)
        return row['id'] if row else None

    @staticmethod
    def update_user_execution_time(execution_id, session_id=None):
        now_iso = datetime.datetime.now().isoformat()
        sql, params = "UPDATE query_executions SET execution_time = ?", [now_iso]
        if session_id is not None:
            sql += ", session_id = ?"
            params.append(session_id)
        sql += " WHERE id = ?"
        params.append(execution_id)
        _write(lambda c: c.execute(sql, tuple(params)), f"update execution {execution_id} time")
        return True

    @staticmethod
    def insert_user_execution(query_definition_id, username, domain, session_id=None):
        username_lower, domain_lower = _lower(username), _lower(domain)
        if not username_lower or not domain_lower:
            raise ValueError("Cannot record execution: username or domain missing")
        execution_id = _write(lambda c: c.execute(
            """INSERT INTO query_executions (query_definition_id, username, domain, session_id)
               VALUES (?, ?, ?, ?)""",
            (query_definition_id, username_lower, domain_lower, session_id)).lastrowid,
            "insert query execution")
        logger.info(f"Inserted execution ID: {execution_id} for def: {query_definition_id} "
                    f"by user: {username_lower}@{domain_lower}")
        return execution_id

    @staticmethod
    def record_or_update_user_execution(query_definition_id, username, domain, session_id=None):
        """Update the latest execution for this user/definition, or insert one. Returns its ID."""
        latest_id = QueryExecution.find_latest_user_execution(query_definition_id, username, domain)
        if latest_id:
            QueryExecution.update_user_execution_time(latest_id, session_id)
            return latest_id
        return QueryExecution.insert_user_execution(query_definition_id, username, domain, session_id)

    @staticmethod
    def get_history_for_user_domain(username, domain, limit=50):
        """The user's latest execution for each definition they ran on a domain."""
        username_lower, domain_lower = _lower(username), _lower(domain)
        if not username_lower or not domain_lower:
            return []
        return _read(
            """WITH RankedExecutions AS (
                   SELECT qe.*,
                          ROW_NUMBER() OVER(PARTITION BY qe.query_definition_id ORDER BY qe.execution_time DESC) as rn
                   FROM query_executions qe
                   WHERE qe.username = ? AND qe.domain = ?
               )
               SELECT re.id as execution_id, re.execution_time as created_at,
                      re.username, re.domain, re.session_id,
                      qd.id as query_definition_id, qd.query_text, qd.earliest_time, qd.latest_time,
                      qd.status as status, qd.completed_at as completed_at
               FROM RankedExecutions re
               JOIN query_definitions qd ON re.query_definition_id = qd.id
               WHERE re.rn = 1
               ORDER BY re.execution_time DESC
               LIMIT ?""",
            (username_lower, domain_lower, limit))

    @staticmethod
    def get_execution_details(execution_id):
        row = _read(
            """SELECT qe.id as execution_id, qe.execution_time, qe.username, qe.domain, qe.session_id,
                      qd.id as query_definition_id, qd.query_hash, qd.query_text, qd.earliest_time,
                      qd.latest_time, qd.status, qd.results, qd.created_at as definition_created_at,
                      qd.completed_at
               FROM query_executions qe
               JOIN query_definitions qd ON qe.query_definition_id = qd.id
               WHERE qe.id = ?""", (execution_id,), one=True)
        return _decode_results(row, f"execution {execution_id}")

    @staticmethod
    def get_for_definition(definition_id, limit=None):
        sql = "SELECT * FROM query_executions WHERE query_definition_id = ? ORDER BY execution_time DESC"
        params = [definition_id]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return _read(sql, tuple(params))

    @staticmethod
    def delete_user_execution(execution_id):
        """Deletes a user execution record. Does NOT delete the definition."""
        _write(lambda c: c.execute("DELETE FROM query_executions WHERE id = ?", (execution_id,)),
               f"delete execution {execution_id}")
        logger.info(f"Deleted user query execution record ID: {execution_id}")
        return True

    @staticmethod
    def get_recent_executions_all_users(limit=20):
        return _read(
            """SELECT qe.id as execution_id, qe.execution_time, qe.username, qe.domain,
                      qd.id as query_definition_id, qd.query_text, qd.earliest_time, qd.latest_time,
                      qd.status as definition_status
               FROM query_executions qe
               JOIN query_definitions qd ON qe.query_definition_id = qd.id
               ORDER BY qe.execution_time DESC
               LIMIT ?""", (limit,))

    @staticmethod
    def count_for_definition(definition_id):
        row = _read("SELECT COUNT(*) as count FROM query_executions WHERE query_definition_id = ?",
                    (definition_id,), one=True)
        return row['count'] if row else 0


class InstanceUserMapping:
    """Model for interacting with the instance_user_mapping table."""

    @staticmethod
    def update(instance_identifier, username, domain):
        username_lower, domain_lower = _lower(username), _lower(domain)
        if not instance_identifier or not username_lower or not domain_lower:
            raise ValueError("Cannot update instance mapping: identifier, username, or domain missing")
        _write(lambda c: c.execute(
            """INSERT OR REPLACE INTO instance_user_mapping
               (instance_identifier, username, domain, last_updated)
               VALUES (?, ?, ?, CURRENT_TIMESTAMP)""",
            (instance_identifier, username_lower, domain_lower)),
            f"update instance mapping {instance_identifier}")
        logger.info(f"Upserted instance mapping for '{instance_identifier}' -> {username_lower}@{domain_lower}")
        return True

    @staticmethod
    def get_by_instance(instance_identifier):
        if not instance_identifier:
            return None
        return _read("SELECT username, domain FROM instance_user_mapping WHERE instance_identifier = ?",
                     (instance_identifier,), one=True)
