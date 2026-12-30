import dualpath as d
from unittest.mock import patch
from contextlib import redirect_stdout
import io
d.c={'REMOTE_IP':'192.0.2.1'}
d.run=lambda *a,**k:'active'
d.text=lambda p:'wg'
d.options=lambda: {}
for role in (True,False):
    d.iran=role
    buf=io.StringIO()
    with patch('builtins.input',side_effect=['1','0','2','0','3','0','0']),redirect_stdout(buf):
        d.menu()
    assert ('Select route' in buf.getvalue())==role
    assert 'Tunnel control' in buf.getvalue()
print('Menus OK')
d.iran=True
d.proxy_mode=lambda:'auto'
d.active=lambda unit:True
d.run=lambda *a,**k:"Proxy TLS ms: {'wg': 190, 'gre': 210} preferred: wg"
assert 'preferred wg' in d.proxy_sample()
d.run=lambda *a,**k:''
assert 'No recent' in d.proxy_sample()

import os
d.iran=True
d.options=lambda:dict(proxy=True,hooks=19445,uids=[0,42,995])
d.integrations=lambda:{'docker.service':1,'git:root:':1,'git:gitlab-runner:gitlab.com':1}
d.active=lambda unit:unit!='docker.service'
d.text=lambda p:'auto' if p.name=='mode' else ''
d.proxy_sample=lambda:'Last TLS   WG 190 / GRE None ms | preferred wg'
for plain in (False,True):
    buf=io.StringIO()
    with patch.dict(os.environ,{'TERM':'xterm','COLUMNS':'42'},clear=True),redirect_stdout(buf),patch.object(buf,'isatty',return_value=True):
        if plain: os.environ['NO_COLOR']='1'
        d.connected()
    output=buf.getvalue()
    assert ('\x1b[31m' in output)==(not plain)
    assert all(x in output for x in ('Stopped','190 ms','Probe failed','gitlab.com','19445'))
    if plain:
        assert '\x1b' not in output and max(map(len,output.splitlines()))<=41
        print(output)
