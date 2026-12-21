"""The anomalies analyzer's event rules (E4): web attack and data leak patterns, IDS alerts and byte counts.

Each rule states its criterion; the report prints it next to every finding. `scan` is what the pull runs on every
raw event: a lower-case keyword test first (cheap substring searches), the rules' regular expressions only when a
keyword is there, URL-encoded text decoded first.
"""
import json
import re
from collections import namedtuple

from voyager.analyzers.anomalies import encoded, semantic

CATS = {"web": "Web attack", "exec": "Command", "leak": "Data leak", "ids": "IDS alert", "new": "New source",
        "spike": "Event spike", "volume": "Volume spike", "back": "Back after a silence", "busy": "Busy window",
        "offhours": "Active at unusual hours", "auth": "Account and privilege", "alert": "Security finding",
        "http": "HTTP errors", "size": "Large response", "secret": "Secret reads"}
SEVERITIES = ("high", "medium", "low")

Rule = namedtuple("Rule", "id cat sev title criterion rx")


def _r(pattern):
    return re.compile(pattern, re.I)


RULES = (
    Rule("web.sqli", "web", "high", "SQL injection",
         "UNION SELECT, a time delay (SLEEP, BENCHMARK, WAITFOR DELAY), information_schema, xp_cmdshell, LOAD_FILE, "
         "INTO OUTFILE/DUMPFILE or a quoted OR/AND comparison, after URL decoding",
         _r(r"union(?:\s|\+|/\*.*?\*/)+(?:all(?:\s|\+)+)?select\b|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d"
            r"|waitfor\s+delay\s+'|information_schema\.|xp_cmdshell|\bload_file\s*\(|\binto\s+(?:out|dump)file\b"
            r"|'\s*(?:or|and)\s+'?\d+'?\s*=\s*'?\d+|'\s*(?:or|and)\s+'[^']*'\s*=\s*'")),
    Rule("web.cmd", "web", "high", "Command injection",
         "a shell, downloader or interpreter chained after ; | & or ` , $( ) around a command, /bin/sh, cmd /c, an "
         "encoded PowerShell command, certutil -urlcache or bitsadmin /transfer",
         _r(r"[;|&`]\s*(?:wget|curl|bash|sh|nc|ncat|python[23]?|perl|php|powershell|certutil|bitsadmin)(?=[\s+]|$)"
            r"|\$\(\s*(?:curl|wget|id|whoami|uname|cat)\b|/bin/(?:ba|z|da)?sh\b|\bcmd(?:\.exe)?\s+/[ck]\s"
            r"|\bpowershell(?:\.exe)?\b.*\s-(?:e|en|enc|encodedcommand)\s|\bcertutil(?:\.exe)?\s+-urlcache"
            r"|\bbitsadmin(?:\.exe)?\s+/transfer")),
    Rule("web.traversal", "web", "medium", "Path traversal",
         "two or more ../ in a row, or a request for /etc/passwd, /etc/shadow, win.ini, boot.ini or "
         "c:\\windows\\system32 (in a request's path or query value, not a process path in a Windows event), after "
         "URL decoding",
         _r(r"(?:\.\.[/\\]){2,}|/etc/(?:passwd|shadow)\b|\bwin\.ini\b|\bboot\.ini\b"
            r"|(?:\.\.[/\\]|[?&][^=\s]*=|/)c:[/\\]windows[/\\]system32")),
    Rule("web.xss", "web", "medium", "Script injection",
         "a <script> tag, an onerror/onload/onmouseover handler, a javascript: URL, an <svg> with a handler or "
         "document.cookie, after URL decoding",
         _r(r"<script\b|\bon(?:error|load|mouseover)\s*=\s*['\"]?[a-z]|javascript:[a-z]|<svg[^>]*\bon\w+="
            r"|document\.cookie")),
    Rule("web.injection", "web", "high", "JNDI or template injection",
         "${jndi:, a ${lower:/upper:/env:/sys:} lookup, an arithmetic template ({{7*7}}, ${7*7}), an OGNL %{(# "
         "expression or class.module.classLoader",
         _r(r"\$\{\s*jndi:|\$\{(?:lower|upper|env|sys|::-)[:}]|\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}"
            r"|%\{\s*\(#|\bclass\.module\.classloader")),
    Rule("web.shell", "web", "high", "Web shell request",
         "a script page (.php .jsp .asp .aspx .cgi) called with cmd=, exec=, command=, execute= or shell=, an "
         "eval call on base64_decode, gzinflate, str_rot13 or gzuncompress, or a known web shell file name",
         _r(r"\.(?:php\d?|jspx?|aspx?|cgi)\?(?:[^ ]*&)?(?:cmd|exec|command|execute|shell)="
            r"|\beval\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzuncompress)|\b(?:c99|r57|b374k|wso)\.php\b")),
    Rule("leak.key", "leak", "high", "Private key in a log",
         "a -----BEGIN ... PRIVATE KEY header",
         _r(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY")),
    Rule("leak.kerb_hash", "leak", "high", "Kerberos ticket hash dump ($krb5tgs$/$krb5asrep$)",
         "a Kerberoast ($krb5tgs$) or AS-REP roast ($krb5asrep$) crackable ticket hash blob in a log",
         _r(r"\$krb5(?:tgs|asrep)\$\d+\$[^\s\"'<>|;]{16,}")),
    # Z2 (owner, 2026-12-11): a command a host logged (not chained into a request: web.cmd tells that one)
    Rule("exec.download", "exec", "high", "Download of a script or program",
         "curl, wget, Invoke-WebRequest (iwr), Invoke-RestMethod (irm) or Start-BitsTransfer fetching an http(s) or "
         "ftp URL whose path ends in a script or program (.sh .bash .ps1 .psm1 .py .pl .rb .php .bat .cmd .vbs .js "
         ".hta .exe .dll .msi .elf .bin .so .jar), or curl or wget piped into a shell",
         _r(r"\b(?:curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)\b[^\n|;]*?"
            r"\b(?:https?|ftp)://[^\s\"'|;?#]+\.(?:sh|bash|ps1|psm1|py|pl|rb|php|bat|cmd|vbs|js|hta|exe|dll|msi|elf"
            r"|bin|so|jar)(?=[\s\"'?#;|]|$)"
            r"|\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")),
    Rule("leak.secret", "leak", "medium", "Credential in clear",
         "password, passwd, pass, pwd, secret, api key, access key, auth token or client secret followed by = or : "
         "and a value of 4 or more characters that is not masked (***, REDACTED, null), an AWS access key id, or a "
         "user:password given to a command's -u or --user option (not a numeric uid:gid)",
         _r(r"\b(?:[a-z0-9]+_)?(?:password|passwd|pass|pwd(?![\"']?(?:=|:\s*)[\"']?[/~])|secret|api[_-]?key|access[_-]?key|auth[_-]?token"
            r"|client[_-]?secret)[\"']?(?:=|:\s*)[\"']?(?![*x\u2022]{3}|redacted|masked|null\b|none\b|true\b|false\b|apikey\b|bearer\b|basic\b|\||\\+[\"']|\$\{|%s|<)"
            r"(?:(?!\\+(?:[rnt]|[\"']))[^\s\"'&,;*|]){4,}|(?-i:\bAKIA[0-9A-Z]{16}\b)"
            r"|(?<![\w-])(?:-u|--user)(?:\s+|=|,\s*)['\"]?(?!\d+:\d+(?![^\s'\",]))[^\s:'\"]+:"
            r"(?![*x\u2022]{3}|redacted|masked|\$\{|%s|<)[^\s'\",]{4,}")),
    Rule("leak.token", "leak", "high", "Token or Authorization header in clear",
         "an Authorization header with a Basic or Bearer credential of 12 or more characters that is not masked, a "
         "JSON web token (eyJ...eyJ...), a GitHub token (ghp_, gho_, ghs_, github_pat_) or a Slack token (xox.-)",
         _r(r"\b(?:basic|bearer)\s+(?![*x\u2022]{3}|redacted|masked)[A-Za-z0-9+/._~-]{12,}=*"
            r"|\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,})"
            r"|\bxox[abprs]-[\w-]{10,}")),
    Rule("leak.tool", "leak", "medium", "Dump, archive or upload tool",
         "mysqldump, pg_dump, mongodump, ntdsutil, vssadmin create shadow, rclone copy/sync, tar c...f of an "
         "archive, 7z/rar a, zip -r, a curl command uploading a file (-T, --upload-file, -F x=@, --data-binary @) "
         "or scp to user@host:",
         _r(r"\b(?:mysqldump|pg_dump(?:all)?|mongodump|ntdsutil)\b|\bvssadmin(?:\.exe)?\s+create\s+shadow"
            r"|\brclone\s+(?:copy|sync)\b|\btar\s+-?[a-z]*c[a-z]*f?\s+\S+\.(?:tgz|tar(?:\.gz|\.bz2|\.xz)?)\b"
            r"|\b(?:7z|7za|rar)(?:\.exe)?\s+a\s|\bzip\s+-r\s"
            # one curl command: not across ; | & a line break, one escaped in JSON (\n, field digest v12) or another
            # curl (field digest v9)
            r"|\bcurl\b(?:(?!\bcurl\b|\\n)[^;|&\n])*?\s(?:-T|--upload-file|-F\s*\S*=@|--data-binary\s+@)"
            r"|\bscp\s+\S+\s+\S+@\S+:")),
)
BY_ID = {r.id: r for r in RULES}
BY_ID.update(semantic.BY_ID)
IDS_RULE = Rule("ids.alert", "ids", "medium", "IDS alert",
                "an alert of an IDS: a Suricata EVE event with event_type alert, or a Snort/Suricata fast-log "
                "[**] [gid:sid:rev] line; severity from its own priority (1 high, 2 medium, else low)", None)

KEYWORDS = ("union", "sleep", "benchmark", "waitfor", "information_schema", "xp_cmdshell", "load_file",
            "outfile", "dumpfile", "' or", "'or", "' and", "'and", "wget", "curl", "/bin/", "cmd", "powershell",
            "certutil", "bitsadmin", "$(", "../", "..\\", "/etc/", "win.ini", "boot.ini", "system32", "<script",
            "onerror", "onload", "onmouseover", "javascript:", "<svg", "document.cookie", "${", "{{", "%{",
            "classloader", ".php", ".jsp", ".asp", ".cgi", "eval", "private key", "pass", "pwd", "secret", "api",
            "access", "auth", "client", "akia", "dump", "ntdsutil", "vssadmin", "rclone", "tar ", "7z", "rar ",
            "zip ", "scp ", "-u ", "-u,", "--user", "iwr", "irm", "invoke-", "start-bitstransfer", "basic", "bearer", "eyj", "ghp_", "gho_",
            "ghs_", "ghu_", "ghr_", "github_pat_", "xox", "$krb5")
_text = encoded.url_text


def display_text(raw):
    """Keep normalized evidence readable without publishing opaque credential-bearing arguments."""
    return encoded.redact_blobs(_text(encoded.redact_blobs(raw)))


def matching_text(raw, rule):
    """One view that actually matches this rule, for finding excerpts rather than storage."""
    r = BY_ID.get(rule)
    normalized = _text(raw)
    if not r or r.rx is None:
        return display_text(raw)
    if r.rx.search(normalized):
        return display_text(raw)
    for text in encoded.views(raw):
        if r.rx.search(text):
            return encoded.redact_blobs(text)
    return display_text(raw)


def _match(text):
    low = text.lower()
    if not any(k in low for k in KEYWORDS):
        return []
    ids = [r.id for r in RULES if r.rx.search(text)]
    if "web.cmd" in ids and "exec.download" in ids:      # the injection tells it; one event, one step
        ids.remove("exec.download")
    return ids


def match(raw):
    """The ids of the rules the event matches (RULES order); [] for none."""
    raw = str(raw or "")
    normalized = _text(raw)
    ids = _match(normalized)
    if len(raw) > encoded.MAX_TEXT or not (encoded.extra_hint(normalized) or (normalized != raw and "%" in normalized)):
        return ids
    found = set(ids)
    for text in encoded.views(raw):
        if text != normalized:
            found.update(_match(text))
    if "web.cmd" in found:
        found.discard("exec.download")
    return [r.id for r in RULES if r.id in found]


_EVE = re.compile(r'"event_type"\s*:\s*"alert"')
# A record may carry a syslog/time/logger envelope, but not a request path or field assignment.
_LOG_PREFIX = re.compile(r"\s*(?:<\d{1,3}>(?:\d+\s+)?)?"
                         r"(?:(?:\d{4}-\d\d-\d\d[T ]|[A-Z][a-z]{2}\s+\d{1,2}\s+|\d\d/\d\d/\d{4}-)"
                         r"\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?\s+)?"
                         r"(?:[\w.-]+(?:\[\d+\])?:?\s+)*")
_FAST = re.compile(r"\[\*\*\]\s*\[(\d+):(\d+):(\d+)\]\s*(.*?)\s*\[\*\*\](?:\s*\[Classification:\s*([^\]]*)\])?"
                   r"(?:\s*\[Priority:\s*(\d+)\])?.*?\{(\w+)\}\s*(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\s*->\s*"
                   r"(\d{1,3}(?:\.\d{1,3}){3})")


def _sev(p):
    try:
        p = int(p)
    except (TypeError, ValueError):
        return "low"
    return "high" if p <= 1 else "medium" if p == 2 else "low"


def ids_alert(raw):
    """{signature, sid, category, sev, src, dst, ...} of an IDS alert event (preserving HTTP/TLS/DNS context
    from Suricata EVE JSON for Command <-> Suricata correlation), else None."""
    raw = str(raw or "")
    if not encoded.record_wrapper(raw):
        return _ids_alert(raw)
    for text in encoded.views(raw, records_only=True):
        alert = _ids_alert(text)
        if alert is not None:
            return alert
    return None


def _ids_alert(raw):
    if '"event_type"' in raw and _EVE.search(raw):
        i = raw.find("{")
        if i < 0 or (i and not _LOG_PREFIX.fullmatch(raw, 0, i)):
            return None
        try:
            o = json.loads(raw[i:], strict=False)
        except ValueError:
            o = None
        if isinstance(o, dict) and o.get("event_type") == "alert":
            a = o.get("alert") if isinstance(o.get("alert"), dict) else {}
            http = o.get("http") if isinstance(o.get("http"), dict) else {}
            tls = o.get("tls") if isinstance(o.get("tls"), dict) else {}
            dns = o.get("dns") if isinstance(o.get("dns"), dict) else {}
            out = {
                "signature": str(a.get("signature") or "(no signature)"),
                "sid": str(a.get("signature_id") or ""),
                "category": str(a.get("category") or ""),
                "sev": _sev(a.get("severity")),
                "src": str(o.get("src_ip") or ""),
                "dst": str(o.get("dest_ip") or ""),
            }
            host = str(http.get("hostname") or tls.get("sni") or dns.get("rrname") or "").strip()
            url = str(http.get("url") or "").strip()
            method = str(http.get("http_method") or "").strip()
            ua = str(http.get("http_user_agent") or "").strip()
            if host:
                out["http_host"] = host
            if url:
                out["http_url"] = url
            if method:
                out["http_method"] = method
            if ua:
                out["user_agent"] = ua
            if o.get("dest_port"):
                out["dest_port"] = str(o["dest_port"])
            return out
    if "[**]" in raw:
        m = _FAST.search(raw)
        if m and (m.start() == 0 or _LOG_PREFIX.fullmatch(raw, 0, m.start())):
            return {"signature": m.group(4), "sid": m.group(2), "category": m.group(5) or "", "sev": _sev(m.group(6)),
                    "src": m.group(8), "dst": m.group(9)}
    return None


_BYTES = re.compile(r"\b(?:bytes_out|bytes_in|bytes_sent|bytes_received|sentbyte|rcvdbyte|sc-bytes|cs-bytes|out_bytes"
                    r"|in_bytes|bytes)[\"']?\s*[=:]\s*\"?(\d+)", re.I)
_CLF = re.compile(r'"\s(\d{3})\s(\d+)\b')


_SQLITE_INT_MAX = (1 << 63) - 1


def _safe_byte_int(s: str) -> int | None:
    stripped = (s or "").lstrip("0") or "0"
    if len(stripped) > 19 or not stripped.isascii() or not stripped.isdecimal():
        return None
    n = int(stripped)
    return n if n <= _SQLITE_INT_MAX else None


def bytes_of(raw):
    """The bytes an event states (the sum of its byte-count keys, else a common log format size), else None."""
    raw = str(raw or "")
    if "yte" in raw or "YTE" in raw:
        ns = _BYTES.findall(raw)
        if ns:
            total = 0
            for raw_n in ns:
                n = _safe_byte_int(raw_n)
                if n is None or total + n > _SQLITE_INT_MAX:
                    return None
                total += n
            return total
    if '" ' in raw:
        m = _CLF.search(raw)
        if m:
            return _safe_byte_int(m.group(2))
    return None


# a host's own command record: its semantic rule tells it, it is no injection into a request
HOST_COMMAND = {"unix.sudo", "unix.revshell", "unix.tmpexec", "win.webshell",
                "ps.encoded", "ps.cradle", "ps.evasion", "ps.creds", "ps.lateral", "ps.persistence", "ps.discovery"}


def scan(raw, sem=None):
    """(rule ids, IDS alert or None, bytes or None) of one raw event: the text rules (RULES), then the rules read
    through the families (semantic.RULES). `sem` is semantic.read(raw) when the caller has it."""
    raw = str(raw or "")
    wrapped = encoded.record_wrapper(raw)
    alert = ids_alert(raw) if wrapped or '"event_type"' in raw or "[**]" in raw else None
    ids = match(raw)
    sem_res = sem if sem is not None else semantic.read(raw, wrapped=wrapped)
    s = sem_res["rules"]
    if s and ids:
        if "web.cmd" in ids and (HOST_COMMAND & set(s)):
            ids.remove("web.cmd")
        if "exec.download" in ids and "ps.cradle" in s:
            ids.remove("exec.download")
    nb = sem_res["bytes"] if (sem_res["bytes"] is not None and "yte" not in raw and "YTE" not in raw) else bytes_of(raw)
    return ids + [r for r in s if r not in ids], alert, nb
