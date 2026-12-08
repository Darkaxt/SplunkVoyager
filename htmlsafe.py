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
