import dualpath as d
from unittest.mock import patch
from contextlib import redirect_stdout
import io
d.c={'REMOTE_IP':'192.0.2.1'}
d.run=lambda *a,**k:'active'
d.text=lambda p:'wg'
for role in (True,False):
    d.iran=role
    buf=io.StringIO()
    with patch('builtins.input',side_effect=['1','0','2','0','3','0','0']),redirect_stdout(buf):
        d.menu()
    assert ('Select route' in buf.getvalue())==role
    assert 'Tunnel control' in buf.getvalue()
print('Menus OK')
