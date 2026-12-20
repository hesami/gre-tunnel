import hashlib, json
from pathlib import Path
import dualpath as d
from unittest.mock import patch
def sample(version):
    return f"VERSION='{version}'\nREPO='{d.REPO}'\n".encode()
meta={'version':'999999.1.0','repository':d.REPO,'sha256':hashlib.sha256(sample('999999.1.0')).hexdigest()}
def files(name,limit):
    if name=='latest/download/dualpath.json': return json.dumps(meta)
    assert name=='download/v999999.1.0/dualpath.py'
    return sample('999999.1.0')
d.fetch=files
assert d.candidate()[0]=='999999.1.0'
meta['sha256']='0'*64
try: d.candidate()
except ValueError: pass
else: raise AssertionError('accepted corrupted release')
meta['version']='1.0.0'
assert d.candidate() is None
for v in ('v2','../bad','2.0.0-rc1','999999.1.0\n','01.0.0'):
    try: d.semver(v)
    except ValueError: pass
    else: raise AssertionError(v)
print('Update validation OK')
