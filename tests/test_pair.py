from unittest.mock import patch
import io, tempfile, base64, os
from pathlib import Path
import dualpath as d
def fake(*args,**kw):
    if args[0]=='sshd':return 'port 2222'
    if args[0]=='ss': return ''
    if args[0]=='wg' and args[1]=='genkey':return base64.b64encode(os.urandom(32)).decode()
    if args[0]=='wg' and args[1]=='pubkey':return kw['data'].strip()
    if args[:2]==('swanctl','--load-creds'):return "loaded ike secret 'ike-dualpath'"
    if args[:2]==('swanctl','--list-conns'):return 'dualpath: IKEv2\n  dp-child: TUNNEL'
    if args[0]=='ip' and args[1]=='-j':return '[]'
    if args[0]=='wg' and args[1]=='set':
        assert args[4]=='/dev/stdin' and kw['data']==(d.D/'private').read_text()
    return ''
class Out(io.StringIO):
    def isatty(self):return True
def code():
    with patch('sys.stdout',Out()) as f: d.token()
    return f.getvalue().splitlines()[-1]
def site(name):
    d.D=t/name
    d.D.mkdir(exist_ok=True)
    d.RUN=d.D/'run'
    d.RUN.mkdir(exist_ok=True)
    d.SW=d.D/'dualpath.conf'
    d.c={}
    d.iran=False
    if (d.D/'config').exists():d.context(d.json.loads(d.text(d.D/'config')))
with tempfile.TemporaryDirectory() as tmp, patch('sys.stdin',Out()):
    t=Path(tmp)
    d.run=fake
    d.local_ip=lambda:{'192.0.2.2','192.0.2.1'}
    d.OLD=t/'legacy'
    d.FWD=t/'forward'
    d.put(d.FWD,'1')
    site('turkey')
    with patch('builtins.input',side_effect=['1','192.0.2.2','192.0.2.1','tcp/18443,udp/20000']):
        d.wizard()
    first=code()
    site('iran')
    with patch('builtins.input',side_effect=['2',first,'198.51.100.1','y']):
        d.wizard()
    reply=code()
    secret=d.text(d.D/'psk')
    assert secret in d.text(d.SW)
    site('turkey')
    with patch('getpass.getpass',return_value=reply):d.finish()
    assert secret in d.text(d.SW)
    d.verify=d.ports
    for name in ('iran','turkey'):
        site(name)
        previous={p:d.text(p) for p in d.D.iterdir() if p.is_file()}
        d.wizard()
        assert all(d.text(p)==v for p,v in previous.items())
        d.setup()
        assert (d.RUN/'owned').exists()
        d.down()
        assert not (d.RUN/'owned').exists()
    d.run=lambda *a,**kw:''
    try:d.load_ike()
    except ValueError:pass
    else: raise Exception('false success')
    print('Pairing, repeat wizard, simulated services and IKE refusal OK')
    d.run=fake
    d.BIN=t/'bin/dualpath'
    d.UNIT=t/'units'
    d.UNIT.mkdir()
    d.BACK=t/'backup'
    d.AA=t/'usr.sbin.swanctl'
    d.LOCAL=t/'local/usr.sbin.swanctl'
    d.put(d.AA,'  #include <local/usr.sbin.swanctl>')
    exists=Path.exists
    with patch('builtins.input',return_value='y'),patch.object(Path,'exists',lambda p: True if str(p)=='/run/systemd/system' else exists(p)),patch.object(d.shutil,'which',return_value='fake'),patch.object(d.sp,'run'),patch.object(d,'text',side_effect=lambda p:'ID=ubuntu' if str(p)=='/etc/os-release' else p.read_text().strip() if p.exists() else ''):
        d.install()
        assert d.BIN.read_bytes()==Path('dualpath.py').read_bytes()
        assert d.BIN.with_name("hitunnel").resolve()==d.BIN
        assert (d.UNIT/d.MON).exists()
        assert (d.UNIT/d.BASE).exists()
        assert d.LOCAL.read_text().count('dualpath.conf r,')==1
        d.install()
        assert d.LOCAL.read_text().count('dualpath.conf r,')==1
        assert all(d.text(p)==v for p,v in previous.items())
        print('Simulated upgrade and idempotent AppArmor OK')
