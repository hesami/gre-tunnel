#!/usr/bin/env python3
"""Optional controller for local Windows, Linux or macOS. No passwords or secrets on argv."""
import ipaddress, json, re, shlex, subprocess, sys
from pathlib import Path
import os, textwrap

# The SSH controller also runs on Windows, without Linux-only modules.
def highlight(value):
    if sys.stdout.isatty() and os.getenv('TERM')!='dumb' and 'NO_COLOR' not in os.environ:
        return f'\033[1;36m{value}\033[0m'
    return value

def ask(question):
    return input(highlight('\n > '+question))

def field(label,value):
    print(' '+highlight(label.ljust(18))+'  '+value)

def notice(message,kind='INFO'):
    print(textwrap.fill('['+kind+'] '+message,width=72,subsequent_indent='  '))


REMOTE="""import sys,tempfile,subprocess,os
os.umask(0o077)
f=sys.stdin.buffer
size=int(f.readline())
assert 0<size<1048576
with tempfile.TemporaryDirectory(dir='/run') as d:
 p=d+'/dualpath.py'
 with open(p,'wb') as out: out.write(f.read(size))
 sys.exit(subprocess.run(['/usr/bin/python3','-I',p,'_batch'],input=f.read()).returncode)
"""
def remote(host,args):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]*',host): raise ValueError('Invalid SSH alias')
    prefix='' if host.startswith('root@') else 'sudo -n '
    command=prefix+'/usr/bin/python3 -I -c '+shlex.quote(REMOTE)
    py=Path(__file__).with_name('dualpath.py').read_bytes()
    data=str(len(py)).encode()+b'\n'+py+json.dumps(args).encode()
    field(args['step'].title(),host)
    sys.stdout.flush()
    result=subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no','-o','ConnectTimeout=15',host,command],input=data,capture_output=True,timeout=1200)
    rows=result.stdout.decode(errors='replace').splitlines()
    if result.returncode or not rows or not rows[-1].startswith('DP-RESULT '):
        msg=result.stderr.decode(errors='replace').splitlines()
        for line in msg[-5:]:
            if re.match(r'^(DualPath:|HiTunnel:|ssh:|sudo:|E:|Host key verification failed|Permission denied)',line):
                print(line[:300])
        raise RuntimeError('Failed on '+host+'. Check key-based SSH, known_hosts, sudo -n and the server logs.')
    return json.loads(rows[-1][10:])

def main():
    print(highlight('\n HiTunnel / SSH deployment\n'+'='*42))
    notice('No SSH passwords are collected.')
    exit_host=ask('Exit SSH alias or root@IP: ').strip()
    iran_host=ask('Iran SSH alias or root@IP: ').strip()
    ext=str(ipaddress.IPv4Address(ask('Exit public IPv4: ').strip()))
    ir=str(ipaddress.IPv4Address(ask('Iran public IPv4: ').strip()))
    if ext==ir or exit_host==iran_host: raise ValueError('Expected two distinct servers')
    e=dict(role='turkey',local=ext,remote=ir,consent=True,step='probe')
    i=dict(role='iran',local=ir,remote=ext,consent=True,step='probe')
    left=remote(exit_host,e)
    right=remote(iran_host,i)
    # If interrupted after generating the Iran side, resume the same exchange.
    resume=not left['paired'] and right['paired'] and left['pub'] and right['peer']==left['pub']
    if not resume and left['paired']!=right['paired']: raise ValueError('Mixed setup. Check backups before continuing.')
    fresh=not left['paired']
    if fresh and not resume:
        items=ask('Application ports or none, e.g. tcp/18443,udp/20000: ').lower().replace(' ','').split(',')
        if items==['none']: items=[]
        clients=[str(ipaddress.IPv4Network(x.strip())) for x in ask('Allowed clients (IPv4 or CIDRs): ').split(',')] if items else []
        if '0.0.0.0/0' in clients: raise ValueError('Use explicit client addresses in SSH deployment.')
        e.update(items=items)
        i.update(items=items,clients=clients)
        field('Ports',', '.join(items) or 'None')
        field('Allowed clients',', '.join(clients) or 'None')
    elif not resume:
        if left['pub']!=right['peer'] or right['pub']!=left['peer'] or left['ports']!=right['ports']:
            raise ValueError('Existing peer keys or application ports do not match.')
        notice('Upgrade existing pair. Preserve keys, mode, ports and allowed IPs.')
    notice('Dedicated strongSwan required. Install packages, configure AppArmor and firewall, enable forwarding on Iran if needed, start/restart both servers’ HiTunnel services and enable boot.','WARNING')
    if ask('Type INSTALL to proceed: ').strip()!='INSTALL': return
    if not resume:
        left=remote(exit_host,dict(e,step='prepare',fresh=fresh))
    right=remote(iran_host,dict(i,step='prepare',fresh=bool(fresh and not resume),peer=left['pub'],return_key=bool(resume)))
    if fresh:
        remote(exit_host,dict(e,step='finish',peer=right['pub'],secret=right.pop('secret'),target=left['pub']))
    remote(exit_host,dict(e,step='activate'))
    remote(iran_host,dict(i,step='activate'))
    notice('Both services started. Verify the end-to-end connection with your own client.','OK')
if __name__=='__main__':
    try: main()
    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError,KeyError,EOFError) as e: sys.exit(str(e))
