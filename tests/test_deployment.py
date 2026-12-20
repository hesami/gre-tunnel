"""Simulate a fresh deployment, a re-run and a failed update."""
import base64, tempfile, io, json, os
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
import dualpath as d
import deploy

with tempfile.TemporaryDirectory() as tmp:
    t=Path(tmp)
    d.OLD=t/'gre-manager'
    d.FWD=t/'forward'
    d.put(d.FWD,'1')
    d.local_ip=lambda:{'192.0.2.1','192.0.2.2'}
    d.run=lambda *a,**kw: (base64.b64encode(os.urandom(32)).decode() if a[:2]==('wg','genkey')
                           else kw['data'].strip() if a[:2]==('wg','pubkey') else '')
    d.install=d.batch_wizard
    d.start=lambda *a:None
    d.wait_monitor=lambda:None
    d.boot=lambda *a:None
    d.verify=d.ports
    def remote(host,args):
        d.D=t/host
        d.D.mkdir(exist_ok=True)
        d.SW=d.D/'dualpath.conf'
        out=io.StringIO()
        with redirect_stdout(out): d.unattended(args)
        return json.loads(out.getvalue().splitlines()[-1][10:])
    deploy.remote=remote
    base=['outside','iran','192.0.2.2','192.0.2.1']
    with patch('builtins.input',side_effect=base+['tcp/18443,udp/20000','198.51.100.2','INSTALL']): deploy.main()
    secret=d.text(t/'iran/psk')
    assert len(secret)==64
    for host,other in [('iran','outside'),('outside','iran')]:
        assert d.text(t/host/'peer')==d.text(t/other/'public')
        assert secret in d.text(t/host/'dualpath.conf')
    with patch('builtins.input',side_effect=base+['INSTALL']): deploy.main()
    assert secret==d.text(t/'iran/psk')
    d.BIN=t/'bin'
    d.BACK=t/'backup'
    d.UNIT=t
    d.LOCAL=t/'apparmor'
    d.RUN=t
    d.active=lambda *a:False
    d.service=lambda *a:None
    d.candidate=lambda:('2.1.0','test')
    for p in (d.BIN,t/d.BASE,t/d.MON):d.put(p,'original')
    def fail(*a,**kw):
        d.put(d.BIN,'failed')
        raise RuntimeError('mock failure')
    with patch('builtins.input',return_value='y'),patch.object(d.sp,'run',side_effect=fail):
        try:d.update()
        except RuntimeError:pass
        else:raise AssertionError()
    assert d.text(d.BIN)=='original'
    print('Deployment and rollback checks passed')
