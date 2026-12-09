"""Data embedded in generated HTML pages.

Log and payload values are attacker-controlled: a value such as `</script><script>...` must stay data when the
reports embed their JSON in a <script> block.
"""
import json

# inside <script>, only "<" can start markup ("</script>", "<!--"); ">" and "&" are escaped too so the JSON is also
# safe in other HTML contexts, and U+2028/2029 for JavaScript parsers older than ES2019
_SCRIPT_ESC = {ord("<"): "\\u003c", ord(">"): "\\u003e", ord("&"): "\\u0026",
               0x2028: "\\u2028", 0x2029: "\\u2029"}


def json_for_script(obj, **kw):
    """JSON text for a <script> block (JavaScript or type="application/json"): the same values once parsed, with
    every character that HTML could read as markup written as a \\u escape."""
    kw.setdefault("ensure_ascii", False)
    return json.dumps(obj, **kw).translate(_SCRIPT_ESC)


def write_json_for_script(fh, obj, **kw):
    """json_for_script(obj) written to fh a piece at a time: a large report is never held whole in memory."""
    kw.setdefault("ensure_ascii", False)
    buf, n = [], 0
    for chunk in json.JSONEncoder(**kw).iterencode(obj):
        buf.append(chunk)
        n += len(chunk)
        if n >= 1 << 20:
            fh.write("".join(buf).translate(_SCRIPT_ESC))
            buf, n = [], 0
    fh.write("".join(buf).translate(_SCRIPT_ESC))
