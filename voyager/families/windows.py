"""Windows events (Security, AppLocker, Sysmon-like), in key=value, XML or classic multi-line text renderings."""
from __future__ import annotations

import re
from xml.etree import ElementTree as ET

from voyager.families.base import SKIP, Family, clean, decoded_records, unwrap

_XML_START = re.compile(r"<\?xml\s|<[A-Za-z_][\w.:-]*(?=[\s>/])")
_WINDOWS_OS = re.compile(r"\bwindows\b", re.I)
_ENDPOINT_XML = "endpoint XML"
_VALIDATION_PACKAGE_KEYS = frozenset({
    "winlog.event_data.packagename", "event_data.packagename", "event.eventdata.data[packagename]",
})
_EVENT_ID_PATH = "System.EventID"


def _native_record(payload, fmt):
    """A flat event header can make a native record look like key=value, including Execution's PID.
    Only unwrap a whole Event after a metadata header, never XML inside a command or message."""
    if fmt != "kv" or "<Event" not in payload or "<Execution" not in payload:
        return None
    start = payload.find("<")
    header, xml = payload[:start], payload[start:]
    if not re.fullmatch(r'(?:(?:EventCode|EventID|Computer|ComputerName|host|source|sourcetype|index)='
                        r'(?:"[^"<>]*"|[^\s"<>]+)\s+)*', header, re.I):
        return None
    if not re.match(r'(?:<\?xml\s[^>]*\?>\s*)?<Event[\s>]', xml) or "<!DOCTYPE" in xml:
        return None
    from voyager.sources.shape import fields
    pairs = fields(xml, "xml")
    ids = [value for key, value in pairs if key == "Event.System.EventID"]
    if len(ids) != 1 or ids[0] not in {"4648", "4688", "4689"}:
        return None
    if any(value != ids[0] for value in re.findall(r'(?:^|\s)Event(?:Code|ID)="?(\d+)', header, re.I)):
        return None
    return xml, pairs


def _native_provider(fmt, payload, pairs, eid_key):
    """(key, value) of the event's own `<Provider Name=...>`: only in an XML payload, and only the exact sibling of
    the one native `System/EventID` the event was classified by (same System element, same path). A wrapper's or
    metadata's provider elsewhere never stands in for it; with a second System carrying an EventID, or a provider
    that is not that System's, there is none."""
    if fmt != "xml" or "<Provider" not in payload or not eid_key:
        return None
    if eid_key != _EVENT_ID_PATH and not eid_key.endswith("." + _EVENT_ID_PATH):
        return None
    want = eid_key[:-len("EventID")] + "Provider@Name"
    ids, providers = 0, []
    for key, raw_value in pairs:
        if key == _EVENT_ID_PATH or key.endswith("." + _EVENT_ID_PATH):
            if key != eid_key:
                return None
            ids += 1
        elif key == want:
            providers.append((key, clean(raw_value)))
    if ids != 1 or len(providers) != 1 or providers[0][1].lower() in SKIP:
        return None
    return providers[0]


def _endpoint_xml(raw):
    """An endpoint agent's own ID is not a native event-log ID even on a Windows machine."""
    if "<MachineInfo" not in raw or "<EventID" not in raw:
        return None
    start = _XML_START.search(raw)
    if start is None or "<!DOCTYPE" in raw:
        return None
    try:
        root = ET.fromstring(raw[start.start():])
    except ET.ParseError:
        return None
    machines = root.findall("{*}MachineInfo")
    if not machines:
        return None
    if len(machines) != 1:
        return {}       # no unique endpoint context; do not treat this as native XML
    machine = machines[0]
    # Product names vary; the Event belongs directly to a sibling of the machine metadata.
    events = [event for section in root if section is not machine for event in section.findall("{*}Event")]
    if not events:
        events = [
            child for section in root if section is not machine and "ProductName" in section.attrib
            for child in section
            if child.find("{*}EventID") is not None and child.find("{*}Severity") is not None
        ]
    if len(events) != 1:
        return {}
    computer = machine.findtext("{*}MachineName", "").strip()
    os_name = machine.findtext("{*}OSName", "").strip()
    event = events[0]
    if computer.lower() in SKIP or not _WINDOWS_OS.match(os_name) or event.find("{*}Severity") is None:
        return {}
    eid = event.findtext("{*}EventID", "").strip()
    return {"computer": computer, "endpoint_event_id": eid} if _ID.fullmatch(eid) else {}

_SECTION = re.compile(r"^([A-Z][^:\t]*):\s*$")
_ITEM = re.compile(r"^\t+([^:\t][^:]*?):\s*(.*)$")         # the value is stripped after the match
_ID = re.compile(r"^\d{1,5}$")

# (section, label) -> canonical; a section of None matches any.
_CLASSIC = {
    ("Subject", "Account Name"): "subject_account",
    ("Subject", "Account Domain"): "subject_domain",
    ("Subject", "Logon ID"): "subject_logon_id",
    ("New Logon", "Account Name"): "target_account",
    ("New Logon", "Account Domain"): "target_domain",
    ("New Logon", "Logon ID"): "target_logon_id",
    ("Account For Which Logon Failed", "Account Name"): "target_account",
    ("Account For Which Logon Failed", "Account Domain"): "target_domain",
    ("Account Information", "Account Name"): "target_account",
    ("Account Information", "Account Domain"): "target_domain",
    ("Target Account", "Account Name"): "target_account",
    (None, "Logon Type"): "logon_type",
    (None, "Workstation Name"): "workstation",
    (None, "Source Network Address"): "src_ip",
    (None, "Client Address"): "src_ip",
    (None, "New Process ID"): "new_process_id",
    (None, "Creator Process ID"): "process_id",
    (None, "New Process Name"): "process",
    (None, "Creator Process Name"): "parent_process",
    (None, "Process Command Line"): "command_line",
    (None, "Script Block Text"): "script_block",
    (None, "Host Application"): "script_block",
    (None, "Service Name"): "service",
    (None, "Ticket Encryption Type"): "ticket_encryption",
    (None, "Ticket Options"): "ticket_options",
    (None, "Pre-Authentication Type"): "preauth_type",
    (None, "Transmitted Services"): "transmitted_services",
    (None, "Failure Code"): "status_code",
    (None, "Result Code"): "status_code",
    (None, "Status"): "status_code",
    (None, "Sub Status"): "sub_status",
    (None, "Target Server Name"): "target_server",
    (None, "Additional Information"): "target_info",
    (None, "Package Name (NTLM only)"): "lm_package",
    (None, "Key Length"): "key_length",
    (None, "Elevated Token"): "elevated_token",
    (None, "Impersonation Level"): "impersonation_level",
    (None, "Logon Process"): "logon_process",
    (None, "Object Name"): "object",
    (None, "Share Name"): "object",
    (None, "Authentication Package"): "auth_package",
    (None, "Privileges"): "privileges",
    ("Member", "Security ID"): "member_sid",
    ("Member", "Account Name"): "member_name",
}
_ANY_SECTION = {label: canon for (sec, label), canon in _CLASSIC.items() if sec is None}


def _ip(v: str) -> str:
    return v[7:] if v.lower().startswith("::ffff:") and "." in v else v


class Windows(Family):
    name = "windows"
    signature = (
        '\\bEventCode=\\d{1,5}\\b',
        '(?i)\\bEventID[\\"\']?\\s*[=:]\\s*[\\"\']?\\d{1,5}\\b',
        '<System\\b[^>]*>[\\s\\S]*?<EventID[^>]*>\\d{1,5}<',
        '(?i)<MachineInfo\\b[^>]*>[\\s\\S]*?<OSName>\\s*Windows\\b[\\s\\S]*?</MachineInfo>[\\s\\S]*?<EventID[^>]*>\\d{1,5}<',
        '\\bMicrosoft-Windows-[A-Za-z-]+',
    )
    version = 14
    fields = ("event_id", "endpoint_event_id", "computer", "channel", "provider", "target_account", "target_domain", "subject_account",
              "subject_domain", "subject_logon_id", "target_logon_id", "logon_type", "auth_package",
              "logon_process", "lm_package", "key_length", "elevated_token", "impersonation_level",
              "src_ip", "workstation", "target_server", "target_info", "process_id", "new_process_id",
              "parent_process_id", "process_guid", "parent_process_guid",
              "process", "parent_process", "command_line", "script_block", "script_block_id",
              "file_path", "file_hash", "policy_name", "rule_name", "task_name", "action_name",
              "service", "ticket_encryption", "ticket_options", "preauth_type", "transmitted_services",
              "status_code", "sub_status", "object", "privileges", "member_name", "member_sid")
    identity_fields = ("computer", "target_account", "subject_account", "src_ip")
    identity_field_event_types = {
        "src_ip": frozenset({"4624", "4625", "4648", "4740", "4768", "4769", "4770", "4771", "4776"}),
        "target_account": frozenset({
            "4624", "4625", "4648", "4720", "4722", "4724", "4725", "4726", "4728",
            "4732", "4738", "4740", "4756", "4768", "4769", "4770", "4771", "4776",
        }),
    }
    aliases = {
        "event_id": ["eventid", "eventcode", "event_id", "event.code", "winlog.event_id"],
        "computer": ["computer", "computername", "winlog.computer_name"],
        "channel": ["channel", "logname", "winlog.channel"],
        "target_account": ["targetusername", "target_user_name"],
        "target_domain": ["targetdomainname"],
        "subject_account": ["subjectusername", "usercontext"],
        "subject_domain": ["subjectdomainname"],
        "subject_logon_id": ["subjectlogonid"],
        # Sysmon's LogonId: the logon session the process runs in (a 4688's TargetLogonId)
        "target_logon_id": ["targetlogonid", "logonid"],
        "logon_type": ["logontype", "logon_type"],
        "auth_package": ["authenticationpackagename", "authenticationpackage"],
        "logon_process": ["logonprocessname", "logonprocess"],
        "lm_package": ["lmpackagename"],
        "key_length": ["keylength"],
        "elevated_token": ["elevatedtoken"],
        "impersonation_level": ["impersonationlevel"],
        "src_ip": ["ipaddress", "clientaddress", "sourcenetworkaddress"],
        "workstation": ["workstationname", "workstation"],
        "target_server": ["targetservername"],
        "target_info": ["targetinfo"],
        "process_id": ["processid", "targetprocessid", "callerprocessid", "clientprocessid"],
        "new_process_id": ["newprocessid"],
        "parent_process_id": ["parentprocessid"],
        "process_guid": ["processguid"],
        "parent_process_guid": ["parentprocessguid"],
        "process": ["newprocessname", "processname", "image", "callerimagename"],
        "parent_process": ["parentprocessname", "parentimage"],
        "command_line": ["commandline", "processcommandline"],
        "script_block": ["scriptblocktext", "payload", "hostapplication"],
        "script_block_id": ["scriptblockid"],
        "file_path": ["fullfilepath", "filepath"],
        "file_hash": ["filehash", "hashes"],
        "policy_name": ["policyname"],
        "rule_name": ["rulename"],
        "task_name": ["taskname"],
        "action_name": ["actionname"],
        "service": ["servicename"],
        "ticket_encryption": ["ticketencryptiontype"],
        "ticket_options": ["ticketoptions"],
        "preauth_type": ["preauthtype"],
        "transmitted_services": ["transmittedservices"],
        "status_code": ["status", "failurecode", "resultcode"],
        "sub_status": ["substatus"],
        "object": ["objectname", "objectdn", "sharename"],
        # 4672's special privileges and 4728/4732's member (elastic/integrations 3b8ed43 packages/system security
        # standard.yml: PrivilegeList; MemberName and MemberSid apart from the group's TargetUserName)
        "privileges": ["privilegelist"],
        "member_name": ["membername"],
        "member_sid": ["membersid"],
    }
    text_labels = frozenset({f"{s} / {lab}" for s, lab in _CLASSIC if s} | set(_ANY_SECTION) | {_ENDPOINT_XML})
    _CORE = ("computer", "channel", "target_account", "subject_account", "logon_type", "process",
             "service", "file_path", "task_name", "script_block")

    def text_fields(self, raw, fmt):
        if "\n\t" not in raw:
            return
        section = ""
        for line in raw.split("\n"):
            line = line.rstrip("\r")
            m = _SECTION.match(line)
            if m:
                section = m.group(1).strip()
                continue
            m = _ITEM.match(line)
            if not m:
                continue
            label, v = m.group(1).strip(), m.group(2).rstrip()
            if (section, label) in _CLASSIC:          # the label shown is always the parser's own text
                yield f"{section} / {label}", _CLASSIC[(section, label)], v
            elif label in _ANY_SECTION:
                yield label, _ANY_SECTION[label], v

    def reading_kind(self, label):
        return label if label == _ENDPOINT_XML else "classic sections"

    def parse(self, raw, fmt, pairs):
        payload, payload_fmt, payload_pairs, _ = unwrap(raw, fmt, pairs)
        if native_record := _native_record(payload, payload_fmt):
            raw, pairs = native_record
            payload, payload_pairs = raw, pairs
            fmt = payload_fmt = "xml"
        endpoint = _endpoint_xml(payload)
        if endpoint is None:
            for decoded in decoded_records(payload):
                endpoint = _endpoint_xml(decoded)
                if endpoint is not None:
                    break
        if endpoint is not None:
            return endpoint, dict.fromkeys(endpoint, "text: " + _ENDPOINT_XML), ()
        f, src, unmapped = super().parse(raw, fmt, pairs)
        # Only native event data or an explicit flat key in a flat record can supply this package.
        if f.get("event_id") == "4776" and "auth_package" not in f:
            package = None
            flat_record = "." not in src["event_id"]
            for key, raw_value in payload_pairs:
                path = key.lower()
                if path in _VALIDATION_PACKAGE_KEYS:
                    if (value := clean(raw_value)).lower() not in SKIP:
                        package = key, value
                        break
                elif flat_record and path == "packagename" and package is None:
                    if (value := clean(raw_value)).lower() not in SKIP:
                        package = key, value
            if package is not None:
                key, value = package
                f["auth_package"], src["auth_package"] = value, key
                unmapped = tuple(k for k in unmapped if k != key)
        if "provider" not in f and (native := _native_provider(payload_fmt, payload, payload_pairs,
                                                               src.get("event_id"))) is not None:
            key, value = native
            f["provider"], src["provider"] = value, key
            unmapped = tuple(k for k in unmapped if k != key)
        if "src_ip" in f:
            f["src_ip"] = _ip(f["src_ip"])
        return f, src, unmapped

    def recognised(self, f):
        if f.get("endpoint_event_id"):
            return bool(f.get("computer"))
        return bool(_ID.match(f.get("event_id", ""))) and any(k in f for k in self._CORE)

    def event_type(self, f):
        if endpoint_id := f.get("endpoint_event_id"):
            return f"endpoint {endpoint_id}"
        eid = f.get("event_id", "")
        return eid if _ID.match(eid) else None

    def facts(self, f):
        out = []
        eid, comp = f.get("event_id"), (f.get("computer") or "").lower()
        target, subject, ip = f.get("target_account"), f.get("subject_account"), f.get("src_ip")
        if eid in ("4624", "4625", "4648") and target:
            if comp:
                out.append(("account", target, "logged-on-to", "host", comp))
            if ip:
                out.append(("ip", ip, "logged-on-as", "account", target))
        if f.get("process") and f.get("parent_process"):
            out.append(("process", f["parent_process"].lower(), "started", "process", f["process"].lower()))
        if eid in ("4688", "1") and subject and f.get("process"):
            out.append(("account", subject, "ran", "process", f["process"].lower()))
        if eid == "4648" and target and f.get("target_server") and f["target_server"] != "-":
            out.append(("account", target, "explicit-auth-to", "host", f["target_server"].lower()))
        if f.get("service") and target:
            out.append(("account", target, "requested-ticket-for", "service", f["service"]))
        if f.get("object") and subject:
            out.append(("account", subject, "accessed", "object", f["object"]))
        return out
