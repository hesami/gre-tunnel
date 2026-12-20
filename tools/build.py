"""Reproducible GitHub release assets. No keys, configuration or remote calls."""
from pathlib import Path
import hashlib, json, re, base64, sys, runpy
root=Path(__file__).resolve().parents[1]
script=root/'dualpath.py'
mod=runpy.run_path(str(script))
version=mod['VERSION']
mod['semver'](version)
if len(sys.argv)>1 and sys.argv[1]!='v'+version:
    raise SystemExit('Tag does not match VERSION in dualpath.py')
payload=script.read_bytes()
out=root/'dist'
out.mkdir(exist_ok=True)
digest=hashlib.sha256(payload).hexdigest()
template=(root/'install.sh').read_text()
assert template.count('# EMBED_START')==template.count('# EMBED_END')==1
chunk="""base64 -d > "$dir/dualpath.py" <<'DP_PAYLOAD'
"""+base64.encodebytes(payload).decode()+"""DP_PAYLOAD
    printf '%s  %s\\n' '"""+digest+"""' "$dir/dualpath.py" | sha256sum -c --status - || {
        echo 'Incomplete or corrupt payload' >&2
        exit 1
    }
"""
installer=re.sub('# EMBED_START.*?# EMBED_END',lambda _:chunk,template,flags=re.S)
manifest=dict(version=version,repository=mod['REPO'],sha256=digest)
assets={'dualpath.py':payload,'install.sh':installer.encode(),'dualpath.json':(json.dumps(manifest,sort_keys=True)+'\n').encode()}
for name,data in assets.items(): (out/name).write_bytes(data)
(out/'SHA256SUMS').write_text(''.join(hashlib.sha256(data).hexdigest()+'  '+name+'\n' for name,data in assets.items()))
print('v'+version)
