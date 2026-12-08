"""Read an exported attack map's attack_map.data.js the way its page does: every part decoded and merged."""
import base64
import gzip
import json
import re


def read_export(data_js):
    m = re.fullmatch(r"window\.ATTACK_MAP_DATA_Z = (\[.*\]);\n", data_js, re.S)
    assert m, data_js[:80]
    out = {}
    for part in json.loads(m.group(1)):
        for k, v in json.loads(gzip.decompress(base64.b64decode(part))).items():
            if isinstance(v, dict) and isinstance(out.get(k), dict):
                out[k].update(v)
            else:
                out[k] = v
    return out
