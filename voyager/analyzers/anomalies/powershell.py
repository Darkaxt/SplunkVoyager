"""Static, bounded analysis of PowerShell command lines and script-block text.

This module never executes or evaluates payload text. It is intentionally independent
of the event source and can be called on canonical fields or raw script blocks.
"""
import base64
import binascii
import hashlib
import ipaddress
import re
import zlib
from collections import namedtuple
from urllib.parse import urlsplit

Rule = namedtuple("Rule", "id cat sev title criterion rx")
RULES = (
    Rule("ps.encoded", "exec", "medium", "Encoded PowerShell payload", "An encoded PowerShell argument was decoded", None),
    Rule("ps.cradle", "exec", "high", "Download or in-memory execution", "A download or execution cradle is present", None),
    Rule("ps.evasion", "exec", "high", "PowerShell defense evasion", "Tampering, heavy obfuscation or hidden bypass execution", None),
    Rule("ps.creds", "exec", "high", "Credential access", "A command accesses credential or secret material", None),
    Rule("ps.lateral", "exec", "high", "Remote PowerShell execution", "A remote execution command or host process is present", None),
    Rule("ps.persistence", "exec", "medium", "PowerShell persistence", "A persistent task, service, Run key or event subscription is created", None),
    Rule("ps.discovery", "exec", "low", "PowerShell discovery", "Directory, network or privilege discovery is present", None),
)
BY_ID = {rule.id: rule for rule in RULES}
_MAX_OUTPUT = 65536
_BINARY = re.compile(r"(?i)(?:^|[/\\\s\"'])(?:powershell|pwsh|powershell_ise)(?:\.exe)?(?=\s|$|[\"'])")
_SCRIPT = re.compile(r"(?i)\b(?:scriptblocktext|payload)\s*[:=]|\b(?:get-aduser|get-adcomputer|get-adgroup|"
                     r"invoke-command|invoke-expression|iex|invoke-webrequest|invoke-restmethod|"
                     r"get-credential|register-scheduledtask|set-mppreference|frombase64string|"
                     r"start-bitstransfer|new-pssession|enter-pssession|downloadstring|"
                     r"convertto-securestring|new-object|net\.webclient|net\.sockets\.(?:tcp|udp)client|"
                     r"system\.text\.encoding)\b|"
                     r"\[(?:char|byte)(?:\[\])?\]|\[convert\]::|\$env:|\$(?:psversiontable|executioncontext|"
                     r"script:|global:|pshome\b|shellid\b|verbosepreference\b)|-bxor\b", re.I)
_SWITCH = re.compile(r"(?i)(?<![\w/.-])[-/]([a-z][a-z-]*)(?:\s*:\s*|\s+)(?:[\"']?)([A-Za-z0-9+/_=-]{8,})(?:[\"']?)")
_FROM = re.compile(r"(?i)\[(?:system\.)?convert\]::frombase64string\s*\(\s*(?:['\"]([A-Za-z0-9+/_=\s-]+)['\"]|\$([a-z][a-z0-9_]*))\s*\)")
_ASSIGN = re.compile(r"(?i)\$([a-z][a-z0-9_]*)\s*=\s*['\"]([A-Za-z0-9+/_=-]{8,})['\"]")
_CODE = r"(?:0x[0-9a-f]{1,6}|\d{1,5})"
_ARRAY = re.compile(r"(?i)\[(?:char|byte)\[\]\]\s*\(\s*((?:" + _CODE + r"\s*,\s*)*" + _CODE + r")\s*\)")
_CHAR_SEQUENCE = re.compile(r"(?i)(?:\[char\]\s*" + _CODE + r"\s*\+\s*)+\[char\]\s*" + _CODE)
_CHAR = re.compile(r"(?i)\[char\]\s*(" + _CODE + r")")
_CONCAT = re.compile(r"(?:(['\"])([A-Za-z0-9_.:/\\-]+)\1\s*\+\s*)+(['\"])([A-Za-z0-9_.:/\\-]+)\3")
_FORMAT = re.compile(r"(?i)(['\"])([^'\"\n]{1,500})\1\s+-f\s+((?:['\"][^'\"\n]{0,500}['\"]\s*,\s*)*['\"][^'\"\n]{0,500}['\"])")
_JOIN_POST = re.compile(r"(?i)\(\s*((?:'[^'\n]{0,500}'\s*,\s*)*'[^'\n]{0,500}')\s*\)\s*-join\s*''")
_JOIN_PRE = re.compile(r"(?i)-join\s*\(\s*((?:'[^'\n]{0,500}'\s*,\s*)*'[^'\n]{0,500}')\s*\)")
_JOIN_LOOP = re.compile(r"(?i)\(\s*((?:" + _CODE + r"\s*,\s*)*" + _CODE +
                        r")\s*\|\s*(?:%|foreach-object)\s*\{\s*\[char\]\s*\$_\s*\}\s*\)\s*-join\s*''")
_REPLACE = re.compile(r"(?i)(['\"])([^'\"\n]{0,500})\1\s*(?:-replace\s*|\.replace\s*\(\s*)"
                      r"(['\"])([^'\"\n]{1,100})\3\s*,\s*(['\"])([^'\"\n]{0,100})\5\s*\)?")
_REVERSE = re.compile(r"(?i)(['\"])([^'\"\n]{1,500})\1\[\s*-1\s*\.\.\s*-(\d{1,3})\s*\]\s*-join\s*''")
_ENV_INDEX = re.compile(r"(?i)(\$(?:env:comspec|pshome|shellid|verbosepreference\.tostring\(\)))"
                        r"\[\s*(\d{1,3}(?:\s*,\s*\d{1,3})*)\s*\]")
_ENV_SLICE = re.compile(r"(?i)\$(?:env:[a-z]+|pshome|shellid|verbosepreference(?:\.tostring\(\))?)\s*\[")
_RUNTIME_OBF = re.compile(r"(?i)-bxor\b|-join\s*\$[a-z_]")
_REMOTE_HOST = re.compile(r"(?i)(?<![\w-])-computername\s+['\"]?([a-z][a-z0-9.-]*|(?:\d{1,3}\.){3}\d{1,3})")
_XOR_ARRAY = re.compile(r"(?i)\[byte\[\]\]\s*\(\s*((?:" + _CODE + r"\s*,\s*)*" + _CODE +
                        r")\s*\)\s*-bxor\s*(" + _CODE + r")")
_XOR_KEY = re.compile(r"(?i)^\s*-bxor\s*(" + _CODE + r")\b")
_SPLIT_ASCII = re.compile(r"(?i)(['\"])([0-9!,:|]{3,500})\1\s*-split\s*(['\"])([!,:|])\3\s*\|\s*"
                          r"(?:%|foreach-object)\s*\{\s*\[char\]\s*\[int\]\s*\$_\s*\}")
_SPLIT_METHOD = re.compile(r"(?i)(['\"])([0-9!,:|]{3,500})\1\.split\s*\(\s*(['\"])([!,:|])\3\s*\)")
_INJECT = re.compile(r"(?i)\b(?:virtualalloc|createthread|marshal\s*::\s*copy|rtlmovememory|"
                     r"callwindowproc|queueuserapc)\b")
_SOCKET = re.compile(r"(?i)\b(?:system\.)?net\.sockets\.(?:tcp|udp)client\b")
_SOCKET_HOST = re.compile(r"(?i)\b(?:tcp|udp)client\s*\(\s*['\"]([^'\"]{1,255})['\"]")
_GUID = re.compile(r"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")
_HEX = re.compile(r"(?i)\b(?:0x[0-9a-f]{8,}|[0-9a-f]{16,})\b")
_NUM = re.compile(r"\b\d{4,}\b")
_B64 = re.compile(r"(?<![\w/])[A-Za-z0-9+/]{24,}={0,2}(?![\w/])")
_TEMP = re.compile(r"(?i)(?:[a-z]:[/\\]users[/\\][^/\\\s]+[/\\]appdata[/\\]local[/\\]temp|"
                   r"\$env:temp|%temp%|[/\\]temp)(?:[/\\](?:[^/\\\s\"']+[/\\])*)?")
_URL = re.compile(r"(?i)\bhttps?://[^\s'\"<>();|]+")
_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_PATH = re.compile(r"(?i)(?:[a-z]:[/\\]|\\\\)[^\s'\";|()]+")
_ACCOUNT = re.compile(r"(?<![\w.:/\\])(?:[A-Za-z][\w.-]*\\[A-Za-z][\w.$-]*|[A-Za-z][\w.-]*@[A-Za-z][\w.-]*\.[A-Za-z]{2,})(?![\w.\\-])")
_SCRIPT_PATH = re.compile(r"(?i)(?:[a-z]:[/\\]|[./\\]|\$[\w:]+[/\\])[^\s'\";|]+?\.(?:ps1|psm1|psd1)\b|"
                          r"(?<![\w])[^\s'\";|/\\]+\.(?:ps1|psm1|psd1)\b")
_FLAG = re.compile(r"(?i)(?<![\w/.-])[-/]([a-z][a-z-]*)(?=\s|$|:)")
_CRADLE = re.compile(r"(?i)\b(?:iex|invoke-expression)\b|\b(?:downloadstring|downloaddata|downloadfile)\s*\(|"
                     r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer)\b[^;|\n]*?https?://")
_EVASION = re.compile(r"(?i)\b(?:amsiutils|amsiinitfailed|amsiscanbuffer|etweventwrite|eventprovider|"
                      r"set-mppreference|add-mppreference|disable(?:realtime|script|ioav|behaviormonitoring))\b")
_CREDS = re.compile(r"(?i)\b(?:convertto-securestring|pscredential|get-credential|lsass|ntds|dpapi|"
                    r"vaultcmd|passwordvault|credentialmanager|get-savedcredential|token\s*dump)\b|"
                    r"\bhklm[/\\]sam\b|\bsam\.hiv\b")
_LATERAL = re.compile(r"(?i)\b(?:invoke-command\s+[^;\n]*?-computername|enter-pssession|new-pssession|"
                      r"invoke-wmimethod|invoke-cimmethod)\b")
_PERSIST = re.compile(r"(?i)\b(?:register-scheduledtask|new-service|__eventfilter|commandlineeventconsumer)\b|"
                      r"\bset-itemproperty\b[^;\n]*?[/\\]run(?:once)?\b")
_DISCOVER = re.compile(r"(?i)\b(?:get-aduser|get-adcomputer|get-adgroup|directorysearcher|nltest)\b|"
                       r"\bwhoami\s+/priv\b|\b(?:test-netconnection|test-connection)\b[^;\n]*?\b(?:port|subnet)\b")
_CATEGORIES = ("download_cradle", "encoded_payload", "obfuscation", "defense_evasion", "credential_access",
               "lateral_movement", "persistence", "discovery", "execution_proxy")


def is_powershell(cmd: str, process: str = "") -> bool:
    """Recognize a PowerShell process or unmistakable script syntax."""
    return bool(_BINARY.search(process or "") or _BINARY.search(cmd or "") or _SCRIPT.search(cmd or ""))


def _printable(text):
    return (bool(text) and any(ch.isalpha() for ch in text) and
            sum(ch.isprintable() or ch in "\r\n\t" for ch in text) / len(text) >= .9 and
            sum(ch.isascii() or ch in "\r\n\t" for ch in text) / len(text) >= .75)


def _decode_bytes(data, preferred="utf-8"):
    if len(data) > _MAX_OUTPUT:
        return ""
    encodings = (preferred, "utf-8") if preferred == "utf-16le" else ("utf-8", "utf-16le")
    for encoding in encodings:
        try:
            text = data.decode(encoding)
        except UnicodeError:
            continue
        if _printable(text) and "\x00" not in text:
            return text
    return ""


def _base64(blob, preferred="utf-8"):
    blob = "".join(blob.split()).replace("-", "+").replace("_", "/")
    if len(blob) > (_MAX_OUTPUT * 4 // 3 + 8):
        return None, ""
    try:
        data = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (ValueError, binascii.Error):
        return None, ""
    return data, _decode_bytes(data, preferred)


def _unpack(data, kind):
    modes = (16 + zlib.MAX_WBITS,) if kind == "gzip_b64" else (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    for wbits in modes:
        try:
            inflater = zlib.decompressobj(wbits)
            result = inflater.decompress(data, _MAX_OUTPUT + 1)
            if len(result) > _MAX_OUTPUT:
                return ""
            if inflater.eof:
                return _decode_bytes(result)
        except (zlib.error, ValueError):
            continue
    return ""


def _code_value(value):
    return int(value, 16 if value.lower().startswith("0x") else 10)


def _static(text):
    """Peel at most four literal-only passes, with no expression evaluation."""
    constants = {"$env:comspec": r"C:\Windows\system32\cmd.exe",
                 "$pshome": r"C:\Windows\System32\WindowsPowerShell\v1.0",
                 "$shellid": "Microsoft.PowerShell",
                 "$verbosepreference.tostring()": "SilentlyContinue"}

    def chars(match):
        try:
            return "".join(chr(_code_value(value)) for value in re.findall(r"0x[0-9a-f]{1,6}|\d{1,5}", match.group(), re.I))
        except ValueError:
            return match.group()

    def concat(match):
        parts = re.findall(r"(['\"])([A-Za-z0-9_.:/\\-]+)\1", match.group())
        return "".join(value for _, value in parts)

    def fmt(match):
        args = re.findall(r"['\"]([^'\"]*)['\"]", match.group(3))
        indices = [int(n) for n in re.findall(r"\{(\d+)\}", match.group(2))]
        if not indices or any(i >= len(args) for i in indices) or "{" in re.sub(r"\{\d+\}", "", match.group(2)):
            return match.group(0)
        return re.sub(r"\{(\d+)\}", lambda m: args[int(m.group(1))], match.group(2))

    def env_index(match):
        constant = constants[match.group(1).lower()]
        indices = [int(index) for index in match.group(2).split(",")]
        if any(index >= len(constant) for index in indices):
            return match.group()
        return "+".join("'" + constant[index] + "'" for index in indices)

    def replace_literal(match):
        return match.group(2).replace(match.group(4), match.group(6))

    def reverse_literal(match):
        count = int(match.group(3))
        return match.group(2)[::-1][:count] if count <= len(match.group(2)) else match.group()

    def join_literals(match):
        return "".join(re.findall(r"'([^']*)'", match.group(1)))

    def join_loop(match):
        return chars(match)

    def split_ascii(match):
        parts = match.group(2).split(match.group(4))
        if len(parts) < 2 or any(not part.isdecimal() or int(part) > 0x10ffff for part in parts):
            return match.group()
        return "".join(chr(int(part)) for part in parts)

    def xor_array(match):
        values = [_code_value(value) for value in re.findall(r"0x[0-9a-f]{1,6}|\d{1,5}", match.group(1), re.I)]
        key = _code_value(match.group(2))
        if key > 255 or any(value > 255 for value in values):
            return match.group()
        return "".join(chr(value ^ key) for value in values)

    def single_char(match):
        value = _code_value(match.group(1))
        return chr(value) if value <= 0x10ffff else match.group()

    updated = text
    for _ in range(4):
        previous = updated
        updated = re.sub(r"`(?=[A-Za-z])", "", updated)
        updated = _ENV_INDEX.sub(env_index, updated)
        updated = _XOR_ARRAY.sub(xor_array, updated)
        updated = _SPLIT_ASCII.sub(split_ascii, updated)
        updated = _SPLIT_METHOD.sub(split_ascii, updated)
        updated = _JOIN_LOOP.sub(join_loop, updated)
        updated = _ARRAY.sub(chars, updated)
        updated = _CHAR_SEQUENCE.sub(chars, updated)
        updated = _CHAR.sub(single_char, updated)
        updated = _REVERSE.sub(reverse_literal, updated)
        updated = _REPLACE.sub(replace_literal, updated)
        updated = _JOIN_POST.sub(join_literals, updated)
        updated = _JOIN_PRE.sub(join_literals, updated)
        updated = _CONCAT.sub(concat, updated)
        updated = _FORMAT.sub(fmt, updated)
        if updated == previous:
            break
    return updated


def _encoded_switch(name):
    name = name.lower()
    return (name in ("e", "ec", "en") or
            (len(name) >= 2 and "encodedcommand".startswith(name)) or
            (len(name) >= 8 and "encodedarguments".startswith(name)))


def _binary_layer(data, context, from_bytes=False):
    """Describe recognized executable/injection bytes without exposing the binary."""
    if data.startswith(b"MZ") or "reflection.assembly" in context.lower() and "::load" in context.lower():
        kind, label = "pe_b64", "In-memory PE/DLL"
    elif _INJECT.search(context):
        kind, label = ("shellcode_bytes" if from_bytes else "shellcode_b64"), "In-memory shellcode"
    else:
        return None, ""
    strings = [chunk.decode("ascii") for chunk in re.findall(rb"[\x20-\x7e]{6,}", data)]
    description = f"[{label}: {len(data)} bytes, sha256={hashlib.sha256(data).hexdigest()}]"
    return kind, "\n".join((description, *strings))


def decode_payloads(text: str) -> list[dict]:
    """Decode only recognized literal payloads, with bounded output and recursion."""
    output = []
    seen = set()

    def walk(source, depth):
        if depth > 3 or source in seen:
            return
        seen.add(source)

        def add(kind, blob, decoded):
            if not decoded or not _printable(decoded):
                return
            item = {"encoding": kind, "raw_blob": blob[:80], "decoded": decoded}
            if item not in output:
                output.append(item)
            if depth < 3:
                walk(decoded, depth + 1)

        for m in _SWITCH.finditer(source):
            name = m.group(1).lower()
            if _encoded_switch(name):
                _, decoded = _base64(m.group(2), "utf-16le")
                add("utf16le_b64", m.group(2), decoded)
        assignments = {}
        pending = iter(_ASSIGN.finditer(source))
        assignment = next(pending, None)
        for m in _FROM.finditer(source):
            while assignment is not None and assignment.end() <= m.start():
                assignments[assignment.group(1).lower()] = assignment.group(2)
                assignment = next(pending, None)
            blob = m.group(1) or assignments.get((m.group(2) or "").lower(), "")
            if not blob:
                continue
            data, decoded = _base64(blob)
            if data is None:
                continue
            key_match = _XOR_KEY.match(source[m.end():m.end() + 40])
            if key_match:
                key = _code_value(key_match.group(1))
                if key <= 255:
                    add("deobfuscated", blob, _decode_bytes(bytes(value ^ key for value in data)))
            if not decoded:
                kind, binary_text = _binary_layer(data, source)
                if kind:
                    add(kind, blob, binary_text)
            # A compressed cradle identifies its stream in the same expression.
            vicinity = source[max(0, m.start() - 150):min(len(source), m.end() + 150)].lower()
            compressed = False
            for marker, kind in (("gzipstream", "gzip_b64"), ("deflatestream", "deflate_b64")):
                if marker in vicinity:
                    compressed = True
                    add(kind, blob, _unpack(data, kind))
            if not compressed:
                add("frombase64", blob, decoded)
        for match in _ARRAY.finditer(source):
            if not match.group().lower().startswith("[byte"):
                continue
            values = [_code_value(value) for value in re.findall(r"0x[0-9a-f]{1,6}|\d{1,5}", match.group(1), re.I)]
            if len(values) > _MAX_OUTPUT or any(value > 255 for value in values):
                continue
            data = bytes(values)
            kind, binary_text = _binary_layer(data, source, from_bytes=True)
            if kind:
                add(kind, match.group(), binary_text)
        updated = _static(source)
        if updated != source:
            add("deobfuscated", source, updated)

    walk(text or "", 0)
    return output


def normalize_template(cmd: str, decoded: str = "") -> str:
    """Group changing run identifiers without hiding binary, commands or targets."""
    text = (cmd or "") + (" " + decoded if decoded else "")
    text = _TEMP.sub("<temp>/", text)
    text = _GUID.sub("<guid>", text)
    text = _HEX.sub("<hex>", text)
    text = _B64.sub("<b64>", text)
    text = _NUM.sub("<num>", text)
    return " ".join(text.lower().split())


def _flags(command):
    flags = []
    aliases = {"bypass": ("ep", "executionpolicy"), "hidden": ("w", "windowstyle"),
               "noprofile": ("noprofile",), "nop": ("nop",), "noninteractive": ("noninteractive",),
               "command": ("c", "command"), "file": ("f", "file"), "sta": ("sta",)}
    tokens = list(_FLAG.finditer(command))
    if any(_encoded_switch(token.group(1)) for token in tokens):
        flags.append("encoded")
    for flag, names in aliases.items():
        for token in tokens:
            name = token.group(1).lower()
            if name not in names:
                continue
            if flag in ("bypass", "hidden"):
                value = command[token.end():].lstrip(" :\t\"'").split(None, 1)[0].strip("\"'").lower() if command[token.end():].strip() else ""
                if value != ("bypass" if flag == "bypass" else "hidden"):
                    continue
            flags.append(flag)
            break
    return flags


def _iocs(text):
    out = {key: [] for key in ("urls", "ips", "hosts", "paths", "accounts")}

    def add(key, value):
        if value and value not in out[key]:
            out[key].append(value)

    for match in _URL.finditer(text):
        url = match.group().rstrip(".,]")
        add("urls", url)
        host = urlsplit(url).hostname
        if host:
            add("hosts", host)
    for match in _IP.finditer(text):
        try:
            ipaddress.ip_address(match.group())
        except ValueError:
            continue
        add("ips", match.group())
    for match in _PATH.finditer(text):
        add("paths", match.group().rstrip(".,]"))
    for match in _REMOTE_HOST.finditer(text):
        add("hosts", match.group(1).rstrip("."))
    for match in _SOCKET_HOST.finditer(text):
        add("hosts", match.group(1))
    for match in _ACCOUNT.finditer(text):
        account = match.group()
        if "\\" in account:
            domain, name = account.split("\\", 1)
            if domain.lower() in {"hklm", "hkcu", "hkcr", "hku", "hkcc"} or re.search(
                    r"(?i)\.(?:exe|ps1|psm1|dll|bat|cmd|vbs|js|txt|log)$", name):
                continue
        add("accounts", account)
    return out


def analyze(command_line: str = "", *, process: str = "", parent_process: str = "", script_block: str = "") -> dict:
    """Explain PowerShell behavior from command/script fields, including decoded text."""
    command_line = command_line or ""
    script_block = script_block or ""
    source = "\n".join(part for part in (command_line, script_block) if part)
    decoded = decode_payloads(source)
    effective = "\n".join(item["decoded"] for item in decoded) if decoded else _static(source)
    # Inspect original text too: decoded snippets may omit surrounding commands.
    searchable = source + "\n" + effective
    flags = _flags(command_line)
    matches = {}
    def found(rule_id, category, evidence, sev=None):
        rule = BY_ID[rule_id]
        matches[rule_id] = (category, evidence[:200], sev or rule.sev)

    encoded = any(d["encoding"] in ("utf16le_b64", "frombase64", "gzip_b64", "deflate_b64",
                                    "pe_b64", "shellcode_b64") for d in decoded)
    binary = next((d for d in decoded if d["encoding"] in ("pe_b64", "shellcode_b64", "shellcode_bytes")), None)
    has_cradle = _CRADLE.search(searchable) or _SOCKET.search(searchable)
    has_evasion = _EVASION.search(searchable)
    has_creds = _CREDS.search(searchable)
    has_lateral = _LATERAL.search(searchable)
    has_persist = _PERSIST.search(searchable)
    has_discovery = _DISCOVER.search(searchable)
    obfuscated = any(d["encoding"] == "deobfuscated" for d in decoded)
    runtime_obfuscation = _RUNTIME_OBF.search(source) or _ENV_SLICE.search(source)
    heavy = (source.count("`") >= 5 or source.count("^") >= 5 or source.count("-join") >= 2 or
             source.count("-f ") >= 2 or source.count("'") >= 16 or
             sum(kind in source.lower() for kind in ("[char", "frombase64string", " -f ")) >= 2)
    if encoded:
        elevated = any((has_cradle, has_evasion, has_creds, has_lateral, binary,
                        "https://" in effective.lower(), "http://" in effective.lower()))
        found("ps.encoded", "encoded_payload", "Encoded argument decoded", "high" if elevated else "medium")
    if has_cradle or binary:
        found("ps.cradle", "download_cradle", has_cradle.group() if has_cradle else binary["decoded"].splitlines()[0] if binary else "")
    if has_evasion or heavy or runtime_obfuscation or ("bypass" in flags and "hidden" in flags):
        evidence = (has_evasion.group() if has_evasion else runtime_obfuscation.group() if runtime_obfuscation else
                    "Heavy obfuscation" if heavy else "Hidden execution with bypass policy")
        found("ps.evasion", "defense_evasion", evidence,
              "high" if has_evasion or heavy or runtime_obfuscation else "medium")
    if has_creds:
        found("ps.creds", "credential_access", has_creds.group())
    if has_lateral or re.search(r"(?i)(?:wsmprovhost|wmiprvse)\.exe\b", parent_process or ""):
        found("ps.lateral", "lateral_movement", has_lateral.group() if has_lateral else "Remote host process started PowerShell")
    if has_persist:
        found("ps.persistence", "persistence", has_persist.group())
    if has_discovery:
        found("ps.discovery", "discovery", has_discovery.group())
    categories = [category for category in _CATEGORIES if category in {entry[0] for entry in matches.values()} or
                  (category == "obfuscation" and (obfuscated or heavy or runtime_obfuscation))]
    indicators = [{"category": matches[r.id][0], "id": r.id, "sev": matches[r.id][2], "title": r.title,
                   "evidence": matches[r.id][1]} for r in RULES if r.id in matches]
    severity = next((level for level in ("high", "medium", "low") if any(i["sev"] == level for i in indicators)), "info")
    summaries = {"ps.cradle": "Downloads or runs an in-memory payload", "ps.evasion": "Attempts to evade PowerShell defenses",
                 "ps.creds": "Accesses credentials or secrets", "ps.lateral": "Runs commands on another host",
                 "ps.persistence": "Establishes persistence", "ps.discovery": "Discovers accounts, hosts or privileges",
                 "ps.encoded": "Runs an encoded PowerShell payload"}
    summary = next((summaries[r.id] for r in RULES if r.id in matches and r.id != "ps.encoded"),
                   summaries["ps.encoded"] if encoded else "PowerShell command without detected suspicious behavior")
    path = _SCRIPT_PATH.search(command_line)
    iocs = _iocs(searchable)
    target = next(iter(iocs["urls"]), "") or next(iter(iocs["hosts"]), "") or (path.group() if path else "")
    if target:
        summary += f" ({target})"
    template = normalize_template(command_line or process or script_block, effective if decoded else "")
    return {"is_powershell": is_powershell(source, process), "flags": flags, "script_path": path.group() if path else "",
            "decoded": decoded, "effective_text": effective, "categories": categories, "indicators": indicators,
            "severity": severity, "summary": summary, "iocs": iocs, "template": template,
            "template_hash": hashlib.sha1(template.encode("utf-8")).hexdigest()[:12]}


def detect_rules(analysis: dict) -> list[str]:
    """Return triggered identifiers in their stable public order."""
    ids = {indicator["id"] for indicator in analysis.get("indicators", ())}
    return [rule.id for rule in RULES if rule.id in ids]


def scan(raw: str, *, process: str = "", parent_process: str = "", command_line: str = "",
         script_block: str = "") -> tuple[list[str], dict | None]:
    """Fast raw-event entry point: only parse payloads for PowerShell events."""
    raw = raw or ""
    low = " ".join((raw, process, command_line, script_block)).lower()
    if not any(marker in low for marker in ("powershell", "pwsh", "scriptblocktext", "payload", "iex", "invoke-",
                                             "get-ad", "get-credential", "[char", "[byte", "[convert]", "frombase64string",
                                             "downloadstring", "set-mppreference", "register-scheduledtask",
                                             "net.sockets.", "$env:", "$pshome", "$shellid", "-bxor")):
        return [], None
    if not (is_powershell(raw, process) or is_powershell(command_line, process) or is_powershell(script_block, process)):
        return [], None
    analysis = analyze(command_line or raw, process=process, parent_process=parent_process, script_block=script_block)
    return detect_rules(analysis), analysis
