#!/usr/bin/python3 -I
"""HiTunnel 3 | Ubuntu IPv4 | python3 -I dualpath.py setup
Run on the exit host first, then Iran. Requires an exclusive
charon-systemd instance. Do not send pairing codes or private files to others.
"""
import base64, fcntl, getpass, ipaddress as ip, json, os, re, secrets, shutil
import socket, subprocess as sp, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
VERSION='3.6.0'
D=Path('/etc/dualpath')
OLD=Path('/etc/gre-manager')
RUN=Path('/run/dualpath')
SW=D/'dualpath.conf'
BIN=Path('/usr/local/sbin/dualpath')
UNIT=Path('/etc/systemd/system')
BASE='dualpath.service'
MON='dualpath-monitor.service'
NAMES=('wg','gre')
DEV={'wg':'dp-wg','gre':'dp-gre'}
MODES=('wg','gre','auto','off')
BACK=Path('/var/backups/hitunnel')
AA=Path('/etc/apparmor.d/usr.sbin.swanctl')
LOCAL=AA.parent/'local'/AA.name
FWD=Path('/proc/sys/net/ipv4/ip_forward')
c={}
iran=False

def require(ok,msg):
    if not ok: raise ValueError(msg)

def run(*args,data=None,check=True,timeout=20):
    r=sp.run(args,input=data,text=True,capture_output=True,timeout=timeout)
    if check and r.returncode:
        lines=[x for x in r.stderr.splitlines() if not x.startswith(("plugin '","opening directory '"))]
        raise RuntimeError(' '.join(args[:4])+' failed: '+' '.join(lines[-3:])[:350])
    if args[:2]==('swanctl','--load-creds'):
        return r.stdout+'\n'+r.stderr
    return r.stdout.strip()

def put(p,s,mode=0o600):
    fd,name=tempfile.mkstemp(dir=p.parent,prefix='.dp-')
    try:
        with os.fdopen(fd,'w') as f:
            f.write(s.rstrip('\n')+'\n')
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(),mode)
        os.replace(name,p)
    finally:
        Path(name).unlink(missing_ok=True)

def text(p):
    return p.read_text().strip() if p.exists() else ''

def yes(question):
    return input(color('\n ? '+question+' [y/N] ',33)).strip().lower()=='y'

def context(config):
    global c,iran
    require(config.get('ROLE') in ('iran','turkey'),'Invalid role')
    for k in ('LOCAL_IP','REMOTE_IP'):
        a=ip.IPv4Address(config[k])
        require(not (a.is_loopback or a.is_multicast or a.is_unspecified or a.is_link_local),'Invalid endpoint')
    require(config['LOCAL_IP']!=config['REMOTE_IP'],'Identical IPs')
    c=config
    iran=c['ROLE']=='iran'

def local_ip():
    items=json.loads(run('ip','-j','-4','addr','show'))
    return {a['local'] for item in items for a in item['addr_info'] if a.get('scope')=='global'}

def validate_local():
    require(c['LOCAL_IP'] in local_ip(),'Local IPv4 is not assigned to this host. Direct IPv4 required.')

def addr(path,peer=False):
    n={'wg':10,'gre':20,'outer':30}[path]
    return '10.231.%d.%d'%(n,2 if iran==peer else 1)

def key_ok(key):
    return bool(re.fullmatch('[a-zA-Z0-9+/]{43}=',key)) and len(base64.b64decode(key,validate=True))==32 and any(base64.b64decode(key))

def keys():
    if not (D/'private').exists():
        require(not (D/'public').exists() and not SW.exists(),'Partial installation: restore backup')
        put(D/'private',run('wg','genkey'))
    pub=run('wg','pubkey',data=(D/'private').read_text())
    require(key_ok(pub) and text(D/'public') in ('',pub),'WireGuard key mismatch')
    put(D/'public',pub)
    if iran and not (D/'psk').exists():
        require(not SW.exists(),'Missing existing IKE secret. Restore backup.')
        put(D/'psk',secrets.token_hex(32))

def provision(peer,secret):
    require(not SW.exists(),'Already paired')
    require(key_ok(peer) and peer!=text(D/'public'),'Invalid WireGuard key')
    require(re.fullmatch('[a-f0-9]{64}',secret),'Invalid IKE secret')
    put(D/'peer',peer)
    local,remote=('iran','turkey') if iran else ('turkey','iran')
    SW.parent.mkdir(parents=True,exist_ok=True)
    put(SW,f'''connections {{
  dualpath {{
    version = 2
    local_addrs = {c["LOCAL_IP"]}
    remote_addrs = {c["REMOTE_IP"]}
    proposals = aes256gcm16-prfsha256-ecp256
    encap = yes
    dpd_delay = 20s
    mobike = no
    keyingtries = 0
    local {{
      auth = psk
      id = @dp-{local}
    }}
    remote {{
      auth = psk
      id = @dp-{remote}
    }}
    children {{
      dp-child {{
        mode = tunnel
        local_ts = {addr("outer")}/32[gre]
        remote_ts = {addr("outer",True)}/32[gre]
        esp_proposals = aes256gcm16-ecp256
        reqid = 24731
        start_action = {'start' if iran else 'none'}
        dpd_action = {'restart' if iran else 'clear'}
        rekey_time = 50m
        life_time = 60m
      }}
    }}
  }}
}}
secrets {{
  ike-dualpath {{
    id-1 = @dp-iran
    id-2 = @dp-turkey
    secret = 0x{secret}
  }}
}}''')
def parse(raw,legacy,reserved):
    old=[]
    for s in legacy.splitlines():
        if not s.strip() or s.lstrip().startswith('#'): continue
        a=list(map(int,s.split()[0].split(':')))
        old.append((a[0],a[-1]))
    rows=[]
    for line in raw.splitlines():
        s=line.partition('#')[0].split()
        if not s: continue
        require(len(s)==3 and s[0] in ('tcp','udp'),'Use: tcp 18443 0.0.0.0/0')
        proto,p,src=s
        p=int(p)
        require(1024<=p<=65535 and p not in reserved,'Reserved port or out of range')
        require(not any(lo<=p<=hi for lo,hi in old),'Port overlaps GRE Manager 3.2')
        rows.append((proto,p,str(ip.IPv4Network(src))))
    require(rows or raw.strip()=='# proxy-only','No ports configured. Use none for proxy-only mode')
    return sorted(set(rows))

def ports(raw=None):
    reserved={2053,2096,3128,41820,wg_port(),8787,4500}
    opt=options()
    if opt.get('hooks'): reserved.update([19443,19444])
    if opt.get('proxy'): reserved.update([13128,13129])
    if opt.get('dashboard'): reserved.add(18787)
    reserved.update(map(int,re.findall(r'(?m)^(?:PROXY_PORT|WEB_PORT|ENC_UDP_PORT)="(\d+)"$',text(OLD/'gre.conf'))))
    if shutil.which('sshd'):
        reserved.update(int(s.split()[1]) for s in run('sshd','-T').splitlines() if s.startswith('port '))
    for line in run('ss','-H','-lntup').splitlines():
        if re.search(r'"(?:x-ui|sshd|sshd-session)"',line):
            reserved.add(int(line.split()[4].rsplit(':',1)[1]))
    return parse(text(D/'ports') if raw is None else raw,text(OLD/'ports.list'),reserved)

def format_rows(rows):
    if not rows: return '# proxy-only'
    return '\n'.join(f'{proto} {p} {src}' for proto,p,src in rows)

def specs(rows):
    return sorted(set(f'{proto}/{p}' for proto,p,_ in rows))

def make_rows(items,sources):
    if not items or items==['none']: return []
    lines=[]
    for item in items:
        require(re.fullmatch('(tcp|udp)/[0-9]{1,5}(:[0-9]{1,5})?',item),'Example: tcp/8000:8100,udp/20000')
        proto,value=item.split('/')
        bounds=list(map(int,value.split(':')))
        lo,hi=bounds[0],bounds[-1]
        require(lo<=hi and hi-lo<256,'Use ascending ranges of at most 256 ports')
        for port in range(lo,hi+1):
            for src in sources: lines.append(f'{proto} {port} {src}')
    return ports('\n'.join(lines))

def get_sources():
    s=ask('Allowed client IPv4 or CIDRs, comma separated: ').strip()
    sources=[str(ip.IPv4Network(v.strip())) for v in s.split(',')]
    if '0.0.0.0/0' in sources:
        require(yes('Allow access from ALL IPv4 addresses?'),'Canceled')
    return sources

def token():
    require(sys.stdout.isatty(),'Use a private interactive SSH terminal')
    obj=[c['ROLE'],c['LOCAL_IP'],c['REMOTE_IP'],text(D/'public'),specs(ports())]
    if iran:
        require(SW.exists(),'Pair Iran first')
        notice('SECRET return code. Paste only on Outside. Clear clipboard afterward.','WARNING')
        obj.extend([text(D/'peer'),text(D/'psk')])
    else:
        notice('Public setup code for Iran:','INFO')
    print('DP1.'+base64.urlsafe_b64encode(json.dumps(obj).encode()).decode())

def receive(private=False):
    require(sys.stdin.isatty(),'SSH terminal required')
    s=(getpass.getpass('Paste SECRET return code from Iran (hidden): ') if private else ask('Paste public code from Outside: ')).strip()
    try:
        require(s.startswith('DP1.') and len(s)<16384,'Code')
        obj=json.loads(base64.b64decode(s[4:],altchars=b'-_',validate=True))
        require(isinstance(obj,list) and len(obj)==(7 if private else 5),'Length')
        role,remote,local,pub,items=obj[:5]
        require(role==('iran' if private else 'turkey') and key_ok(pub) and isinstance(items,list),'Role/key')
        require(all(isinstance(x,str) for x in items),'Ports')
        for x in (remote,local): require(str(ip.IPv4Address(x))==x,'Address')
        return obj
    except (TypeError,ValueError,IndexError):
        raise ValueError('Invalid pairing code. Copy the complete line beginning DP1.') from None

def wizard():
    if (D/'config').exists():
        context(json.loads(text(D/'config')))
        validate_local()
        keys()
        if SW.exists():
            verify()
            notice('Existing pairing, keys and ports kept.','OK')
            return
        if not iran: return
    role='2' if iran else ask('Role: 1 Outside, 2 Iran [1]: ').strip() or '1'
    require(role in ('1','2'),'Choose 1 or 2')
    if role=='2':
        _,remote,local,pub,items=receive()
        new=dict(ROLE='iran',LOCAL_IP=local,REMOTE_IP=remote)
        require(not c or c==new,'Pairing endpoint mismatch')
        context(new)
        validate_local()
        field('Outside',remote)
        field('Ports',', '.join(items))
        rows=make_rows(items,get_sources() if items else [])
        require(yes('Trust these endpoints and forward only these application ports?'),'Canceled')
        put(D/'config',json.dumps(c))
        keys()
        provision_secret=text(D/'psk')
        put(D/'ports',format_rows(rows))
        put(D/'mode','wg' if rows else 'off')
        provision(pub,provision_secret)
    else:
        field('Local IPv4',', '.join(sorted(local_ip())))
        ips=sorted(local_ip())
        if len(ips)==1:
            local=ask('Exit IPv4 ['+ips[0]+']: ').strip() or ips[0]
        else: local=ask('Exit public IPv4: ').strip()
        remote=ask('Iran public IPv4: ').strip()
        context(dict(ROLE='turkey',LOCAL_IP=local,REMOTE_IP=remote))
        validate_local()
        items=ask('Application ports only, tcp/18443,udp/20000 or none: ').lower().replace(' ','').split(',')
        rows=make_rows(items,['192.0.2.25/32'])
        notice('Only tunnel peers can use these inbound rules. Source ACL is enforced in Iran.','WARNING')
        put(D/'ports',format_rows(rows))
        put(D/'mode','wg' if rows else 'off')
        keys()
        put(D/'config',json.dumps(c))

def finish():
    require(not iran and not SW.exists(),'Only for unpaired Outside')
    _,remote,local,pub,items,peer,secret=receive(True)
    require((local,remote,peer,items)==(c['LOCAL_IP'],c['REMOTE_IP'],text(D/'public'),specs(ports())),'Return code does not match this host and port list')
    provision(pub,secret)
    notice('Paired successfully.','OK')

def verify():
    for name in ('private','public','peer','dualpath.conf','config','ports','mode'):
        p=D/name
        require(p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and not p.stat().st_mode & 0o077,'Expected root-only file: '+str(p))
    require(key_ok(text(D/'peer')) and text(D/'peer')!=text(D/'public'),'Peer key missing')
    require(text(D/'mode') in MODES,'Unknown mode')
    if iran:
        p=D/'psk'
        require(p.is_file() and not p.is_symlink() and p.stat().st_uid==0 and not p.stat().st_mode & 0o077,'Check permissions on /etc/dualpath/psk')
        require(re.fullmatch('[a-f0-9]{64}',text(p)) and ('secret = 0x'+text(p)) in SW.read_text(),'IKE key mismatch')
    require('local_addrs = '+c['LOCAL_IP']+'\n' in SW.read_text() and 'remote_addrs = '+c['REMOTE_IP']+'\n' in SW.read_text(),'IKE endpoints differ')
    return ports()
def rules(rows):
    L,R=c['LOCAL_IP'],c['REMOTE_IP']
    a,b=addr('outer'),addr('outer',True)
    rules=[]
    def add(t,ch,s): rules.append((t,ch,s.split()))
    def f(ch,s): add('filter',ch,s)
    if 'encap = no' in text(SW):
        f('INPUT',f'-s {R} -d {L} -p esp -j ACCEPT')
    for port in (500,4500,wg_port()):
        f('INPUT',f'-s {R} -d {L} -p udp --dport {port} -j ACCEPT')
        f('INPUT',f'-d {L} -p udp --dport {port} -j DROP')
    f('INPUT',f'-p gre -s {b} -d {a} -m policy --dir in --pol ipsec --reqid 24731 -j ACCEPT')
    f('INPUT',f'-p gre -d {a} -j DROP')
    f('OUTPUT',f'-p gre -s {a} -m policy --dir out --pol none -j DROP')
    opt=options()
    for k in NAMES:
        dev=DEV[k]; x,y=addr(k),addr(k,True)
        base=f'-i {dev} -s {y} -d {x}'
        extra_rules(f,k,base,opt)
        f('INPUT',base+' -p icmp -j ACCEPT')
        f('INPUT',base+' -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')
        for proto,p,src in rows:
            if iran:
                f('FORWARD',f'-o {dev} -d {y} -s {src} -p {proto} --dport {p} -m conntrack --ctstate DNAT --ctproto {proto} --ctorigdst {L} --ctorigdstport {p} -j ACCEPT')
            else:
                f('INPUT',base+f' -p {proto} --dport {p} -m conntrack --ctstate NEW -j ACCEPT')
        f('INPUT',f'-i {dev} -j DROP')
        if iran:
            f('FORWARD',f'-i {dev} -s {y} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')
            add('nat','POSTROUTING',f'-o {dev} -d {y} -m conntrack --ctstate DNAT -j SNAT --to-source {x}')
            for side in ('-i','-o'):
                add('mangle','FORWARD',f'{side} {dev} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu')
        for side in ('-i','-o'): f('FORWARD',f'{side} {dev} -j DROP')
        # Block traffic to the private peer if the device route disappears.
        for ch in ('OUTPUT','FORWARD'):
            f(ch,f'-d {y} ! -o {dev} -j DROP')
    if iran:
        for proto,p,src in rows:
            f('INPUT',f'-d {L} -p {proto} --dport {p} -j DROP')
        add('nat','PREROUTING',f'-d {L} -j DP_PICK')
    rules=list(dict.fromkeys((t,ch,tuple(v)) for t,ch,v in rules))
    return [(t,ch,['-m','comment','--comment','dualpath4']+list(v)) for t,ch,v in rules]
def ipt(t,*args,check=True):
    return run('iptables','-w','5','-t',t,*args,check=check)
def select(k,rows):
    require(k in (*NAMES,'off'),'Bad path')
    lines=['*nat','-F DP_PICK']
    if k!='off':
        for proto,p,src in rows:
            lines.append(f'-A DP_PICK -s {src} -p {proto} --dport {p} -j DNAT --to-destination {addr(k,True)}')
    run('iptables-restore','-w','5','--noflush',data='\n'.join(lines+['COMMIT','']))
    put(RUN/'active',k)
    snapshot()

def exclusive():
    out=run('swanctl','--list-conns')
    for line in out.splitlines():
        if line and not line[0].isspace():
            require(line.startswith('dualpath:'),'Another strongSwan connection exists. Dedicated instance required.')
    return out

def apparmor():
    if not AA.exists(): return
    require(re.search(r'(?m)^\s*#?include\s+(?:if exists\s+)?<local/usr.sbin.swanctl>',AA.read_text()),'No AppArmor local include. Check '+str(AA))
    rule='/etc/dualpath/dualpath.conf r,'
    LOCAL.parent.mkdir(parents=True,exist_ok=True)
    if rule not in text(LOCAL).splitlines():
        with LOCAL.open('a') as f: f.write('\n'+rule+'\n')
    if shutil.which('apparmor_parser') and text(Path('/sys/module/apparmor/parameters/enabled'))=='Y':
        run('apparmor_parser','-r',str(AA))

def load_ike():
    exclusive()
    result=run('swanctl','--load-creds','--file',str(SW),'--noprompt')
    require(re.search(r'loaded ike secret .ike-dualpath.', result, re.I),'IKE secret not loaded. Check AppArmor and swanctl logs.')
    run('swanctl','--load-conns','--file',str(SW))
    out=exclusive()
    require('dualpath:' in out and 'dp-child:' in out,'IKE configuration not loaded. Check AppArmor.')

def setup():
    rows=verify()
    validate_local()
    exclusive()
    require(not (RUN/'owned').exists(),'Incomplete cleanup. Check status before running down.')
    require(not any(Path('/sys/class/net',d).exists() for d in DEV.values()),'Tunnel device exists')
    for route in json.loads(run('ip','-j','-4','route','show','table','all')):
        dst=route.get('dst','default')
        if dst in ('default','0.0.0.0/0'): continue
        for block in (10,20,30):
            require(not ip.ip_network(f'10.231.{block}.0/30').overlaps(ip.ip_network(dst,strict=False)),'Existing route overlaps '+dst)
    wait_for_xfrm()
    require(not any('dualpath4' in ipt(t,'-S') for t in ('filter','mangle','nat')),'Stale rules')
    udp=str(wg_port())
    require(not run('ss','-H','-lun','sport','=',':'+udp),'UDP '+udp+' already in use')
    changing=iran and text(FWD)!='1'
    if iran:
        for proto,p,src in rows:
            require(not run('ss','-H','-ln'+('t' if proto=='tcp' else 'u'),'sport','=',':'+str(p)),'Local listener on port '+str(p))
        if changing:
            require(text(D/'forward-consent')=='yes','IPv4 forwarding disabled. Run hitunnel install on Iran.')
        ipt('nat','-N','DP_PICK')
    policy=rules(rows)
    if changing:
        # This host was not a router. Do not newly permit unrelated transit.
        policy.append(('filter','FORWARD',['-m','comment','--comment','dualpath4','-j','DROP']))
    put(RUN/'owned',json.dumps(policy))
    try:
        put(RUN/'rows',json.dumps(rows))
        for t,ch,v in reversed(policy): ipt(t,'-I',ch,'1',*v)
        if changing:
            put(RUN/'forward','1')
            run('sysctl','-qw','net.ipv4.ip_forward=1')
        run('ip','addr','add',addr('outer')+'/32','dev','lo')
        run('ip','link','add','dp-wg','type','wireguard')
        run('wg','set','dp-wg','private-key','/dev/stdin','listen-port',udp,'peer',text(D/'peer'),'allowed-ips',addr('wg',True)+'/32','endpoint',c['REMOTE_IP']+':'+udp,'persistent-keepalive','25',data=(D/'private').read_text())
        run('ip','tunnel','add','dp-gre','mode','gre','local',addr('outer'),'remote',addr('outer',True),'ttl','64')
        for k in NAMES:
            if Path('/proc/sys/net/ipv6/conf',DEV[k],'disable_ipv6').exists():
                run('sysctl','-qw','net.ipv6.conf.'+DEV[k]+'.disable_ipv6=1')
            run('ip','addr','add',addr(k)+'/30','dev',DEV[k])
            run('ip','link','set',DEV[k],'mtu',text(D/'mtu') or '1360','up')
        load_ike()
        if iran: select('off',rows)
        else: snapshot()
    except BaseException:
        down()
        raise

def down():
    if not (RUN/'owned').exists(): return
    if iran and 'DP_PICK' in ipt('nat','-S'): select('off',[])
    for d in DEV.values():
        if Path('/sys/class/net',d).exists(): run('ip','link','del',d)
    run('ip','addr','del',addr('outer')+'/32','dev','lo',check=False)
    run('swanctl','--terminate','--ike','dualpath','--force','--timeout','5',check=False)
    if (RUN/'forward').exists():
        run('sysctl','-qw','net.ipv4.ip_forward=0')
        (RUN/'forward').unlink()
    for t,ch,v in json.loads((RUN/'owned').read_text()): ipt(t,'-D',ch,*v,check=False)
    if iran and 'DP_PICK' in ipt('nat','-S'): ipt('nat','-X','DP_PICK')
    require(not any('dualpath4' in ipt(t,'-S') for t in ('filter','mangle','nat')),'Incomplete firewall cleanup')
    for name in ('status','active','rows','owned'): (RUN/name).unlink(missing_ok=True)

def installed():
    out=run('swanctl','--list-sas','--ike','dualpath',check=False)
    return 'ESTABLISHED' in out and any('dp-child:' in x and 'INSTALLED' in x for x in out.splitlines())
def measure(k,rows,observed=None):
    if k=='gre' and not installed(): return None
    dest=addr(k,True)
    out=run('ping','-4','-n','-I',DEV[k],'-c','5','-i','0.4','-W','1','-w','5',dest,check=False)
    samples=[float(x) for x in re.findall(r'time[=<]([0-9.]+) ms',out)]
    if observed is not None and (samples or 'packets transmitted' in out):
        observed.append(samples[:5])
    if len(samples)<3: return None
    tcp=next((p for proto,p,_ in rows if proto=='tcp'),None)
    if tcp:
        try:
            with socket.socket() as s:
                s.settimeout(2)
                s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,DEV[k].encode()+b'\0')
                s.connect((dest,tcp))
        except OSError: return None
    return round(sum(samples)/len(samples)+(5-len(samples))*60+(max(samples)-min(samples))*.5,2)
class Picker:
    def __init__(self):
        self.bad=self.wins=0
        self.last=-1000
    def choose(self,current,values,mode,now):
        if mode!='auto': return mode
        valid=[k for k in NAMES if values[k] is not None]
        best=min(valid,key=values.get) if valid else 'off'
        if current=='off': return best
        self.bad=self.bad+1 if current not in valid else 0
        if self.bad: self.wins=0; return best if self.bad>=2 else current
        better=best!=current and values[best]+max(10,values[current]*.2)<values[current]
        self.wins=self.wins+1 if better else 0
        return best if self.wins>=3 and now-self.last>=90 else current
    def changed(self,now):
        self.bad=self.wins=0
        self.last=now
HISTORY=Path('/var/lib/hitunnel/quality')

def save_quality(now,route,scores,observed):
    day=now//86400
    HISTORY.mkdir(mode=0o700,parents=True,exist_ok=True)
    path=HISTORY/f'{day}.jsonl'
    if not path.exists():
        for old in HISTORY.glob('*.jsonl'):
            if old.stem.isdecimal() and int(old.stem)<day-7:
                old.unlink(missing_ok=True)
    with path.open('a') as f:
        print(json.dumps([now,route,[[observed[k],scores[k] is not None] for k in NAMES]],separators=(',',':')),file=f)

def history(hours=24):
    from datetime import datetime
    from zoneinfo import ZoneInfo
    require(iran,'Run hitunnel history on Iran')
    require(hours in (1,24,168),'Use history 1, 24 or 168')
    zone=ZoneInfo('Asia/Tehran')
    now=int(time.time())
    start=now-hours*3600
    buckets={}
    latest=0
    for day in range(start//86400,now//86400+1):
        path=HISTORY/f'{day}.jsonl'
        if not path.exists(): continue
        with path.open() as f:
            for line in f:
                try:
                    ts,route,results=json.loads(line)
                    if not start<=ts<=now or len(results)!=2: continue
                    label=datetime.fromtimestamp(ts,zone).strftime('%m-%d %H:00')
                    for k,(samples,ok) in zip(NAMES,results):
                        row=buckets.setdefault((label,k),[0,0,0,0,0,0,0])
                        row[0]+=1
                        row[1]+=route==k
                        row[2]+=not ok
                        if samples is None: continue
                        row[3]+=5
                        row[4]+=len(samples)
                        row[5]+=sum(samples)
                        row[6]=max([row[6]]+samples)
                    latest=max(latest,ts)
                except (ValueError,TypeError,OverflowError,OSError): continue
    notice('Tehran | Auto forwarding probes only | missing hours = no data','INFO')
    if not buckets:
        notice('No samples. Check Auto mode and monitor status.','WARNING')
        return
    print('Last sample:',datetime.fromtimestamp(latest,zone).strftime('%F %T'))
    if columns()>=65: print(color('Hour          Path  Tests  Picked Failed  Loss   Avg ms  Max ms',36))
    for (label,k),(tests,picked,failed,sent,received,total,peak) in sorted(buckets.items(),reverse=True):
        loss=f'{100*(1-received/sent):.1f}%' if sent else '-'
        avg=f'{total/received:.1f}' if received else '-'
        high=f'{peak:.1f}' if received else '-'
        shade=31 if failed==tests else 33 if failed or received<sent else 32
        if columns()<65:
            section(label+' / '+k)
            field('Tests / picked',f'{tests} / {picked}')
            field('Failed / loss',f'{failed} / {loss}',shade)
            field('Avg / max ms',f'{avg} / {high}')
        else:
            print(f'{label}  {k:4} {tests:5} {picked:6} '+color(f'{failed:6} {loss:>7}',shade)+f' {avg:>7} {high:>7}')

    notice('Picked = selected for new flows. Failed = path check failed, including TCP or IPsec.','INFO')

def collect_quality(k,rows):
    samples=[]
    score=measure(k,rows,samples)
    return score,samples[0] if samples else None

def monitor():
    require(iran,'Monitor runs on Iran only')
    rows=ports()
    require(json.loads((RUN/'rows').read_text())==[list(r) for r in rows],'Restart dualpath after port edits')
    picker=Picker()
    last_retry=-1000
    with ThreadPoolExecutor(2) as pool:
        while True:
            mode=(D/'mode').read_text().strip()
            require(mode in ('auto','off',*NAMES),'Bad mode')
            scores=dict.fromkeys(NAMES)
            observed={}
            if mode=='auto':
                for k,result in zip(NAMES,pool.map(lambda k:collect_quality(k,rows),NAMES)):
                    scores[k],observed[k]=result
            active=(RUN/'active').read_text().strip()
            now=time.monotonic()
            new=picker.choose(active,scores,mode,now)
            if new=='gre' and not installed(): new='off'
            opt=options()
            needs_gre=mode!='off' or opt.get('independent_hooks') or (opt.get('proxy') and proxy_mode() in ('auto','gre'))
            if needs_gre and now-last_retry>120 and not installed():
                last_retry=now
                run('swanctl','--initiate','--child','dp-child','--timeout','3',check=False)
            if new!=active:
                select(new,rows)
                picker.changed(now)
                print('new flows:',active,'->',new,'scores',scores,flush=True)
            put(RUN/'status',json.dumps(dict(time_utc=time.strftime('%FT%TZ',time.gmtime()),mode=mode,new_flows=new,scores=scores)))
            snapshot()
            if mode=='auto':
                try: save_quality(int(time.time()),new,scores,observed)
                except OSError as exc: print('History write failed:',exc,flush=True)
            time.sleep(10)

MAIN_UNIT="""[Unit]
Description=HiTunnel IPv4 interfaces
After=network-online.target strongswan.service docker.service ufw.service
Wants=network-online.target
Requires=strongswan.service
PartOf=strongswan.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/dualpath up
ExecStop=/usr/local/sbin/dualpath down
TimeoutStartSec=120
TimeoutStopSec=120
UMask=0077

[Install]
WantedBy=multi-user.target"""
MON_UNIT="""[Unit]
Description=HiTunnel new-flow selector
Requires=dualpath.service
After=dualpath.service
PartOf=dualpath.service

[Service]
ExecStart=/usr/local/sbin/dualpath monitor
Restart=on-failure
RestartSec=10
UMask=0077

[Install]
WantedBy=multi-user.target"""

def backup():
    BACK.mkdir(parents=True,mode=0o700,exist_ok=True)
    dest=BACK/(time.strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(3))
    dest.mkdir(parents=True,mode=0o700)
    for p in (BIN,UNIT/BASE,UNIT/MON,UNIT/WORKER,UNIT/HEALTH,UNIT/TIMER,UNIT/HTTPS_SOCKET,UNIT/HTTPS_SERVICE,UNIT/(WORKER+'.d'),LOCAL,D):
        if p.exists():
            target=dest/p.relative_to('/')
            target.parent.mkdir(parents=True,exist_ok=True)
            if p.is_dir(): shutil.copytree(p,target,symlinks=True)
            else: shutil.copy2(p,target)
    field('Private backup',dest,36)
    return dest

def service(*args):
    run('systemctl',*args,timeout=160)

def active(unit):
    return run('systemctl','is-active',unit,check=False)=='active'

def unattended(args):
    """Invoked by deploy.py over two authenticated SSH channels."""
    require(isinstance(args,dict) and args.get('consent') is True,'Interactive confirmation on the controller is required')
    role=args['role']
    config=dict(ROLE=role,LOCAL_IP=args['local'],REMOTE_IP=args['remote'])
    context(config)
    validate_local()
    if (D/'config').exists():
        require(json.loads(text(D/'config'))==config,'Existing endpoints do not match')
    if args['step']=='probe':
        print('DP-RESULT '+json.dumps(dict(paired=SW.exists(),pub=text(D/'public'),peer=text(D/'peer'),ports=specs(ports()) if SW.exists() else [])))
        return
    if args['step'] in ('finish','activate'): require((D/'config').exists(),'Missing configuration')
    if args['step']=='finish':
        require(not iran and not SW.exists(),'Expected pending exit host')
        require(text(D/'public')==args['target'],'Pairing target changed')
        provision(args['peer'],args['secret'])
    elif args['step']=='activate':
        verify()
        start(active(BASE))
        if iran: wait_monitor()
        boot(True)
    elif args['step']=='prepare':
        install(args)
    else: raise ValueError('Unknown deployment step')
    result=dict(pub=text(D/'public'))
    if iran and args['step']=='prepare' and (args.get('fresh') or args.get('return_key')): result['secret']=text(D/'psk')
    print('DP-RESULT '+json.dumps(result))

def batch_wizard(args):
    if SW.exists():
        require(not args['fresh'],'Host is already paired')
        keys()
        verify()
        return
    require(args['fresh'],'Missing pairing')
    rows=make_rows(args['items'],args['clients'] if iran else ['192.0.2.25/32'])
    put(D/'config',json.dumps(c))
    keys()
    put(D/'ports',format_rows(rows))
    put(D/'mode','wg' if rows else 'off')
    if iran: provision(args['peer'],text(D/'psk'))

def install(batch=None):
    require(Path('/run/systemd/system').exists(),'systemd required')
    require('ID=ubuntu' in text(Path('/etc/os-release')).splitlines(),'Ubuntu required')
    existing=(D/'config').exists()
    if existing:
        context(json.loads(text(D/'config')))
        print('Existing setup:',c['ROLE'],'| mode:',text(D/'mode'),'| ports:',text(D/'ports'))
    else:
        require(not any((D/k).exists() for k in ('private','public','dualpath.conf','peer')),'Incomplete data. Check /etc/dualpath first.')
        require(not run('ss','-H','-lun','sport','=',':51871'),'UDP 51871 already used')
    print(f'Use only with dedicated strongSwan. Ports UDP 500,4500,{wg_port()}. Direct IPv4 and Xray host required.')
    require(batch is not None or yes('Dedicated strongSwan only. Install dependencies, apply settings and allow a brief restart?'),'Canceled')
    dest=backup()

    if not all(shutil.which(x) for x in ('wg','swanctl','iptables','iptables-restore','ping','ip','ss')) or run('systemctl','show','-p','LoadState','--value','strongswan.service',check=False)!='loaded':
        for p in (500,4500):
            require(not run('ss','-H','-lun','sport','=',':'+str(p)) or active('strongswan.service'),'Another IKE daemon is listening')
        sp.run(['apt-get','update'],check=True)
        sp.run(['apt-get','install','-y','--no-remove','wireguard-tools','charon-systemd','strongswan-swanctl','libstrongswan-standard-plugins','iptables','iproute2','iputils-ping'],check=True,env=dict(os.environ,DEBIAN_FRONTEND='noninteractive',NEEDRESTART_MODE='l'))
    service('start','strongswan.service')
    exclusive()
    apparmor()
    if batch is None: wizard()
    else: batch_wizard(batch)
    source=Path(__file__).read_text()
    compile(source,str(BIN),'exec')
    BIN.parent.mkdir(parents=True,exist_ok=True)
    put(BIN,source,0o755)
    ensure_command()
    put(UNIT/BASE,MAIN_UNIT.replace('[Unit]','[Unit]\nWants=dualpath-monitor.service') if iran else MAIN_UNIT,0o644)
    put(UNIT/MON,MON_UNIT,0o644)
    service('daemon-reload')
    if iran and text(FWD)!='1' and not (RUN/'forward').exists():
        require(batch is not None or yes('Enable IPv4 forwarding while active and block unrelated transit on this non-router?'),'Not started. Re-run install to finish.')
        put(D/'forward-consent','yes')
    notice('Installed HiTunnel '+VERSION+' / '+c['ROLE'],'OK')
    if batch is not None: return
    if not SW.exists() or (iran and not existing):
        token()
    if 'setup' in sys.argv: return
    if not iran and not SW.exists():
        notice('Install on Iran next. Then run hitunnel finish here.','INFO')
    elif iran and not existing:
        notice('Run hitunnel finish on Outside, then hitunnel start on Outside and Iran in order.','INFO')
    else:
        notice('Use hitunnel menu. Existing services adopt updated code on next restart.','INFO')
        if iran: notice('To repeat secret return code: hitunnel code','INFO')
    field('Backup',dest,36)

def status():
    if sys.stdout.isatty():
        dashboard_status()
        tools_status()
        return
    print('HiTunnel',VERSION,c['ROLE'],'| service:',run('systemctl','is-active',BASE,check=False))
    print('Ports:',text(D/'ports') if iran else text(D/'ports').splitlines())
    if iran:
        print('Proxy mode:',proxy_mode() if options().get('proxy') else 'disabled')
        print('Requested mode:',text(D/'mode'),'| monitor:',run('systemctl','is-active',MON,check=False))
        print(text(RUN/'status') or 'No monitor sample yet')
        print(ipt('nat','-S','DP_PICK',check=False))
    hs=run('wg','show','dp-wg','latest-handshakes',check=False).split()
    print('WireGuard last handshake:',str(int(time.time())-int(hs[-1]))+' seconds ago' if hs and hs[-1].isdigit() and int(hs[-1]) else 'not available')
    for unit in ([BASE,MON] if iran else [BASE]):
        print(unit,'boot:',run('systemctl','is-enabled',unit,check=False))
    print('IKE config:', 'loaded' if 'dp-child:' in run('swanctl','--list-conns',check=False) else 'missing')
    print('IPsec dp-child:', 'INSTALLED' if installed() else 'not established')
    for d in DEV.values(): print(run('ip','-br','addr','show','dev',d,check=False) or d+' down')

def start(restart=False):
    verify()
    service('restart' if restart else 'start',BASE)
    if iran: service('start',MON)
    notice('Started. Check hitunnel status after 20 seconds.','OK')

def stop():
    require(not integrations() and not options().get('bridge'),'Remove managed proxy integrations and bridge before stopping HiTunnel')
    if iran: service('stop',MON)
    service('stop',BASE)
    if (RUN/'owned').exists(): run(str(BIN),'down',timeout=130)
    notice('Stopped. Configuration kept.','INFO')

def wait_for_xfrm():
    for i in range(13):
        if not re.search(r'\breqid 24731\b',run('ip','xfrm','state','list','nokeys')):
            return
        if i<12: time.sleep(1)
    raise RuntimeError('XFRM reqid 24731 still in use. No states were flushed.')

def replace_forward(before,after):
    def subset(policy):
        return [v for t,ch,v in policy if t=='filter' and ch=='FORWARD' and '--ctorigdstport' in v]
    old,new=subset(before),subset(after)
    require(old and new,'Missing forwarding rules')
    lines=['*filter']
    lines+=['-D FORWARD '+' '.join(v) for v in old if v not in new]
    lines+=['-I FORWARD 1 '+' '.join(v) for v in new if v not in old]
    if len(lines)==1: return
    data='\n'.join(lines+['COMMIT',''])
    for opts in (['--test'],[]):
        run('iptables-restore','-w','5','--noflush',*opts,data=data)

def change_clients(single=False):
    require(iran,'Client rules are managed on Iran')
    old=ports()
    items=specs(old)
    if single:
        print(', '.join(items))
        pick=ask('Choose one protocol/port: ').strip().lower()
        require(pick in items,'Unknown port')
        items=[pick]
    require(not (D/'ddns').exists() or json.loads(text(D/'ddns'))[1] not in items,'Disable DDNS first')
    keep=[r for r in old if f'{r[0]}/{r[1]}' not in items]
    new=sorted(set(keep+make_rows(items,get_sources())))
    if new==old: notice('No changes.','INFO'); return
    print(format_rows(new))
    if not yes('Replace client access for '+', '.join(items)+'?'): return
    backup()
    apply_clients(old,new)

def apply_clients(old,new):
    if not active(BASE):
        put(D/'ports',format_rows(new))
        return
    require(json.loads(text(RUN/'rows'))==[list(r) for r in old],'Saved and active ports differ')
    before=json.loads(text(RUN/'owned'))
    after=[list(x) for x in rules(new)]
    require([x for x in before if '--ctorigdstport' in x[2]]==[list(x) for x in rules(old) if '--ctorigdstport' in x[2]],'Unexpected firewall state')
    after.extend(x for x in before if x[1]=='FORWARD' and x[2][-2:]==['-j','DROP'] and len(x[2])==6)
    service('stop',MON)
    changed=False
    try:
        route=text(RUN/'active')
        require(route in ('off','wg','gre'),'Unknown route')
        replace_forward(before,after)
        changed=True
        select(route,new)
        put(RUN/'owned',json.dumps(after))
        put(RUN/'rows',json.dumps(new))
        put(D/'ports',format_rows(new))
    except BaseException:
        if changed:
            replace_forward(after,before)
            select(route,old)
            put(RUN/'owned',json.dumps(before))
            put(RUN/'rows',json.dumps(old))
            put(D/'ports',format_rows(old))
        raise
    finally:
        service('start',MON)
    notice('Updated. Reconnect the client. Tunnel interfaces preserved.','OK')

def edit(acl=False,action='replace'):
    if acl: return change_clients()
    require(not (D/'ddns').exists(),'Disable DDNS first')
    rows=ports()
    current=specs(rows)
    field('Current ports',', '.join(current) or 'None')
    notice('Update both hosts. Add on Outside first. Remove on Iran first.','WARNING')
    saved=D/'disabled-ports'
    disabled=parse(text(saved),'',set()) if text(saved) else []
    if action=='restore':
        choices=recent_snapshots()
        require(choices,'No backups found')
        for i,path in enumerate(choices,1): print(i,path.name)
        n=int(ask('Restore forwarding rules from backup number: '))
        require(1<=n<=len(choices),'Invalid selection')
        cfg=choices[n-1]/D.relative_to('/')
        require(text(cfg/'public') and text(cfg/'public')==text(D/'public') and text(cfg/'peer')==text(D/'peer'),'Different tunnel pair')
        require((cfg/'ports').is_file() and not (cfg/'ports').is_symlink(),'Missing port rules')
        new=ports(text(cfg/'ports'))
    elif action in ('remove','disable','enable'):
        pool=disabled if action=='enable' else rows
        field('Available ports',', '.join(specs(pool)) or 'None')
        pick=ask('Protocol/port (example tcp/18443): ').strip().lower()
        require(pick in specs(pool),'Unknown port')
        selected=[r for r in pool if f'{r[0]}/{r[1]}'==pick]
        if action=='enable':
            require(pick not in current,'Port already active')
            new=ports(format_rows(rows+selected))
        else:
            new=ports(format_rows([r for r in rows if r not in selected]))
    else:
        prompt='Add ports' if action=='add' else 'Replace ALL ports and client rules (none clears all)'
        items=ask(prompt+' (tcp/18443,udp/20000): ').lower().replace(' ','').split(',')
        require(action!='add' or items!=['none'],'Enter a port')
        new=make_rows(items,get_sources() if iran and items!=['none'] else ['192.0.2.25/32'])
        if action=='add':
            require(not set(current).intersection(specs(new)),'Already present. Edit clients instead.')
            new=sorted(set(rows+new))
    if new==rows: notice('No changes.','INFO'); return
    print('New rules (Iran enforces client addresses):\n'+format_rows(new))
    require(yes('Save and restart HiTunnel if active? Brief interruption possible.'),'Canceled')
    previous=text(D/'ports')
    backup()
    running=active(BASE)
    remaining=[r for r in disabled if f'{r[0]}/{r[1]}' not in specs(new)]
    if action=='disable':
        remaining=[r for r in remaining if r not in selected]+selected
    try:
        if remaining!=disabled: put(saved,format_rows(remaining))
        put(D/'ports',format_rows(new))
        if running: start(True)
    except BaseException:
        put(D/'ports',previous)
        if remaining!=disabled: put(saved,format_rows(disabled))
        if running:
            notice('Previous ports restored. Trying previous settings.','WARNING')
            start(True)
        raise

def mode(value):
    require(iran and value in MODES,'On Iran: mode wg|auto|gre|off')
    if options().get('proxy') and not (D/'proxy-mode').exists():
        put(D/'proxy-mode',proxy_mode())
    put(D/'mode',value)
    snapshot()
    print('Requested',value,'for new connections. Check status in 20 seconds.' if active(MON) else 'Saved. Monitor is stopped.')

def boot(on):
    units=[BASE]+([MON] if iran else [])
    if on:
        verify()
        require(active(BASE) and (not iran or active(MON)),'Start and test before enabling boot')
    service('enable' if on else 'disable',*units)
    print('Autostart', 'enabled' if on else 'disabled')

def diagnose():
    rows=ports()
    for k in NAMES:
        section('WireGuard' if k=='wg' else 'GRE / IPsec')
        if k=='gre' and not installed():
            notice('GRE skipped: missing IPsec SA','WARNING')
            continue
        print(k,run('ping','-n','-q','-I',DEV[k],'-c','8','-i','0.3','-W','1',addr(k,True),check=False))
        if iran:
            score=measure(k,rows)
            field('Score (lower wins)',score if score is not None else 'Unavailable',32 if score is not None else 31)
    notice('Latency check only. No bandwidth test performed.')

REPO='hesami/hitunnel'
RELEASES='https://github.com/'+REPO+'/releases/'
def semver(s):
    require(isinstance(s,str) and re.fullmatch(r'(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})',s),'Expected X.Y.Z version')
    return tuple(map(int,s.split('.')))

def fetch(path,limit):
    import urllib.request, urllib.parse
    class SafeRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            target=urllib.parse.urlsplit(newurl)
            require(target.scheme=='https' and target.hostname in ('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com','github-releases.githubusercontent.com'),'Unexpected download host')
            return super().redirect_request(req,fp,code,msg,headers,newurl)
    with urllib.request.build_opener(SafeRedirect()).open(RELEASES+path,timeout=30) as reply:
        data=reply.read(limit+1)
        require(reply.status==200 and 0<len(data)<=limit,'Invalid release size')
        return data

def candidate():
    import hashlib,ast
    meta=json.loads(fetch('latest/download/dualpath.json',4096))
    require(isinstance(meta,dict) and meta.get('repository')==REPO,'Invalid release')
    version=meta['version']
    if semver(version)<=semver(VERSION):
        notice('No newer stable release available.','INFO'); return None
    body=fetch('download/v'+version+'/dualpath.py',1024*1024)
    require(hashlib.sha256(body).hexdigest()==meta['sha256'],'Checksum mismatch. Update canceled.')
    code=body.decode('utf-8')
    compile(code,'dualpath.py','exec')
    values={s.targets[0].id:ast.literal_eval(s.value) for s in ast.parse(code).body
            if isinstance(s,ast.Assign) and isinstance(s.targets[0],ast.Name) and s.targets[0].id in ('VERSION','REPO')}
    require(values==dict(VERSION=version,REPO=REPO),'Release identity mismatch')
    return version,code

def apply_update():
    # Called only by the verified candidate with a lock held by the parent.
    verify()
    validate_local()
    apparmor()
    exclusive()
    put(BIN,Path(__file__).read_text(),0o755)
    ensure_command()
    put(UNIT/BASE,MAIN_UNIT.replace('[Unit]','[Unit]\nWants=dualpath-monitor.service') if iran else MAIN_UNIT,0o644)
    put(UNIT/MON,MON_UNIT,0o644)
    service('daemon-reload')

def update():
    result=candidate()
    if not result: return
    version,body=result
    print('GitHub',REPO,VERSION,'->',version)
    if not yes('Apply update on this server? Active tunnels will briefly restart.'): return
    was=active(BASE)
    monitored=iran and active(MON)
    dest=backup()
    def resume():
        if was:
            service('restart',BASE)
            if monitored:
                service('start',MON)
                wait_monitor()
    try:
        with tempfile.TemporaryDirectory(dir=RUN) as tmp:
            src=Path(tmp)/'upgrade.py'
            put(src,body)
            sp.run(['/usr/bin/python3','-I',str(src),'_upgrade'],check=True,timeout=90)
        resume()
    except (Exception,KeyboardInterrupt):
        notice('Update failed. Restoring saved program and service files.','WARNING')
        for f,m in ((BIN,0o755),(UNIT/BASE,0o644),(UNIT/MON,0o644)):
            put(f,(dest/f.relative_to('/')).read_text(),m)
        service('daemon-reload')
        resume()
        raise
    print('Updated to',version,'| run hitunnel to open the new menu.')
    raise SystemExit(0)

def wait_monitor():
    for _ in range(25):
        if active(MON) and (RUN/'status').exists(): return
        time.sleep(1)
    raise RuntimeError('No selector sample. Run journalctl -u dualpath-monitor -n 20')

def launch():
    # Existing pilots keep endpoint identities and the client's access list.
    was_paired=SW.exists()
    install()
    if not SW.exists():
        notice('Keep this terminal open. Run the same installer on Iran and paste its return code here.','INFO')
        finish()
    elif iran and not was_paired:
        notice('Paste the secret code above on the exit server. It will start automatically.','WARNING')
    verify()
    start(active(BASE))
    if iran: wait_monitor()
    boot(True)
    notice('Services enabled for boot. Run hitunnel to manage this host.','OK')
    status()

def view_log():
    print(run('journalctl','-u',BASE,'-u',MON,'-n','25','--no-pager',check=False))

def color(value,shade=36):
    if sys.stdout.isatty() and os.getenv('TERM')!='dumb' and 'NO_COLOR' not in os.environ:
        return f'\033[{shade}m{value}\033[0m'
    return value

def ask(question):
    return input(color('\n > ',36)+color(question,1))

def notice(message,kind='INFO'):
    import textwrap
    shade={'OK':32,'WARNING':33,'ERROR':31}.get(kind,36)
    tag='['+kind+'] '
    lines=textwrap.wrap(message,columns()-len(tag)-1,break_long_words=False)
    for i,line in enumerate(lines):
        print(' '+(color(tag,shade) if not i else ' '*len(tag))+line)

def columns():
    return max(20,min(76,shutil.get_terminal_size().columns-1))

def section(title):
    print(color('\n '+title+' '+ '-'*max(0,columns()-len(title)-2),'1;36'))

def field(label,value,shade=0):
    import textwrap
    width=columns()
    pad=min(21,width//2)
    prefix=' '+label.ljust(pad)+'  '
    if len(label)>pad or len(str(value))>width-len(prefix) and len(str(value))<=width-3:
        print(' '+label)
        prefix='   '
    for i,line in enumerate(textwrap.wrap(str(value),width-len(prefix)) or ['-']):
        print((prefix if not i else ' '*len(prefix))+(color(line,shade) if shade else line))

def flag(label,on,required=False):
    if required: field(label,'Running' if on else 'Stopped',32 if on else 31)
    else: field(label,'Enabled' if on else 'Off',32 if on else 90)

def screen(title):
    width=columns()
    if sys.stdout.isatty() and os.getenv('TERM')!='dumb' and 'NO_COLOR' not in os.environ: print('\033[2J\033[H',end='')
    print(color('='*width))
    print(color(title.center(width),1))
    print(color('='*width))


def proxy_sample():
    if not iran or proxy_mode()!='auto' or not active(WORKER): return ''
    line=run('journalctl','-u',WORKER,'--since','3 min ago','--grep','^Proxy TLS ms:', '-n','1','-o','cat','--no-pager',check=False)
    m=re.fullmatch(r"Proxy TLS ms: [{]'wg': (None|[0-9]+), 'gre': (None|[0-9]+)} preferred: (wg|gre|off|None)",line)
    if not m: return 'No recent proxy sample'
    wg,gre,route=m.groups()
    return f'Last TLS   WG {wg} / GRE {gre} ms | preferred {route}' if (wg,gre)!=('None','None') else 'Both proxy probes failed'

def home():
    screen('HiTunnel Manager  v'+VERSION)
    state=run('systemctl','is-active',BASE,check=False) or 'unknown'
    auto=run('systemctl','is-enabled',BASE,check=False)=='enabled'
    field('Server',('Iran' if iran else 'Outside')+'  /  '+c['REMOTE_IP']+' (peer)')
    field('Service',state,32 if state=='active' else 31)
    flag('Autostart',auto)
    opt=options()
    if iran:
        field('Forwarding',text(D/'mode'))
        up=active(MON)
        field('New flows',text(RUN/'active') if up else 'Monitor stopped',36 if up else 31)
    field('Proxy',(proxy_mode() if iran else 'Exit') if opt.get('proxy') else 'Off')
    flag('Webhooks',opt.get('hooks'))
    if opt.get('proxy') or opt.get('hooks'): flag('Worker',active(WORKER),True)
    if OLD.exists(): print(color(' Legacy gre-manager config present',33))
    if opt.get('proxy') and iran and proxy_mode()=='auto':
        sample=proxy_sample()
        field('Last TLS',sample.removeprefix('Last TLS   ') or 'Unavailable',33 if 'preferred' not in sample or 'None' in sample else 36)


def traffic():
    def counters():
        return {k:[int(text(Path('/sys/class/net',dev,'statistics',x+'_bytes')) or 0)
                   for x in ('rx','tx')] for k,dev in DEV.items()}
    first=counters()
    start_time=time.monotonic()
    time.sleep(1)
    last=counters()
    elapsed=time.monotonic()-start_time
    for k,dev in DEV.items():
        if not Path('/sys/class/net',dev).exists():
            field(dev,'Unavailable',31)
            continue
        section(dev+' / total and current rate')
        for label,a,b in zip(('RX','TX'),first[k],last[k]):
            field(label,f'{b/1048576:.2f} MiB   {max(0,b-a)*8/elapsed/1e6:.3f} Mbit/s',36)
    up=installed()
    field('IPsec','Installed' if up else 'Unavailable',32 if up else 31)

def connected():
    tools_status()
    if iran:
        section('Forwarding')
        field('Policy',text(D/'mode'))
        up=active(MON)
        field('New connections',text(RUN/'active') if up else 'Monitor stopped',36 if up else 31)
    section('Established relay connections')

    sockets=run('ss','-Hnt','state','established',check=False).splitlines()
    for k in NAMES:
        field(DEV[k],sum(any(addr(k,True)+':'+str(p) in row.split() or addr(k)+':'+str(p) in row.split() for p in (13129,19444)) for row in sockets))
    if OLD.exists():
        flag('Legacy GRE',active('gre-manager.service'))

def recent_snapshots():
    return sorted((p for p in BACK.glob('*') if re.fullmatch(r'[0-9]{8}-[0-9]{6}-[0-9a-f]{6}',p.name)
                   and p.is_dir() and not p.is_symlink()),reverse=True)[:10]

def recovery():
    section('Private snapshots')
    field('Directory',BACK)
    found=recent_snapshots()
    if not found: notice('No snapshots yet.','INFO')
    for path in found:
        cfg=path/D.relative_to('/')
        complete=all((cfg/name).is_file() for name in ('config','ports','private','peer'))
        field(path.name,'Configuration present' if complete else 'Partial snapshot',32 if complete else 33)
    notice('Keep keys private. For rollback see docs/OPERATIONS.fa.md. No files changed.','WARNING')

def show_ports():
    section('Configured forwarding rules')
    rows=ports()
    if not rows: field('Ports','None')
    for proto,p,src in rows:
        field(f'{proto.upper()} {p}','All IPv4 clients' if src=='0.0.0.0/0' and iran else src if iran else 'From tunnel',33 if iran and src=='0.0.0.0/0' else 36)
    disabled=text(D/'disabled-ports')
    if disabled and disabled!='# proxy-only':
        section('Disabled rules')
        for line in disabled.splitlines(): print(color(' '+line,90))

def dashboard_status():
    section('HiTunnel '+VERSION+' / '+c['ROLE'])
    field('Autostart',run('systemctl','is-enabled',BASE,check=False))
    flag('Service',active(BASE),True)
    if iran:
        flag('Monitor',active(MON),True)
        data=json.loads(text(RUN/'status') or '{}')
        field('Last sample UTC',data.get('time_utc','Unavailable'))
        field('New flows',data.get('new_flows','Unknown'))
        for k,score in data.get('scores',{}).items():
            field(DEV[k]+' score',score if score is not None else 'No score')
    hs=run('wg','show','dp-wg','latest-handshakes',check=False).split()
    age=int(time.time())-int(hs[-1]) if hs and hs[-1].isdigit() and int(hs[-1]) else None
    field('Last WG handshake',f'{age}s ago' if age is not None else 'Unavailable',36 if age is not None else 33)
    up=installed()
    field('IPsec','Installed' if up else 'Unavailable',32 if up else 31)
    for dev in DEV.values(): field(dev,run('ip','-br','addr','show','dev',dev,check=False) or 'Down')
    show_ports()

def confirmed(fn):
    if yes('Interrupt active connections?'): fn()

def page(title,items,main_page=False):
    while True:
        if main_page: home()
        else: screen(title)
        print()
        for n,(label,_) in enumerate(items,1):
            print(' '+color(f'{n:2})','1;36')+'  '+(color(label,33) if label.startswith(('Uninstall','Disable','Stop','Remove')) else label))
        print(color(' '+'-'*(columns()-1),90))
        print(' '+color(' 0)')+(' Exit' if main_page else ' Back'))
        choice=input(color('\n Select > ','1;36')).strip()
        if choice=='0': return
        if not choice.isdecimal() or len(choice)>2 or not 1<=int(choice)<=len(items):
            input(color(f' Choose 0 to {len(items)}. Press Enter to retry. ',33))
            continue
        label,action=items[int(choice)-1]
        try:
            if isinstance(action,list):
                page(label,action)
                continue
            screen(label)
            action()
        except (ValueError,OSError,RuntimeError,sp.SubprocessError,KeyError,SyntaxError) as err:
            notice(str(err),'ERROR')
        input(color('\n Press Enter to return... ',36))

def menu():
    control=[('Start',start),('Stop',lambda:confirmed(stop)),('Restart',lambda:confirmed(lambda:start(True))),
             ('Enable autostart',lambda:boot(True)),('Disable autostart',lambda:boot(False))]
    settings=[('List ports',show_ports)]
    for action in ('add','remove','disable','enable'):
        settings.append((action.title()+' port',lambda op=action:edit(action=op)))
    if iran: settings.extend([('Client IPs - one port',lambda:change_clients(True)),('Client IPs - all ports',change_clients)])
    settings.append(('Replace all rules',edit))
    if iran:
        control.append(('Select route for new forwarded connections',[(m,lambda v=m:mode(v)) for m in MODES]))
    elif not SW.exists(): control.append(('Pair servers',[('Show public code',token),('Finish pairing',finish)]))
    control.extend([('MTU',tune_mtu),('IPsec transport / WireGuard UDP port',transport)])
    security=[('Security audit',audit),('Show IKE secret',lambda:ike_secret(True)),('Rotate IKE secret',ike_secret)]
    if iran: security.append(('DDNS client',ddns))
    monitor=[('Test both tunnels and latency',diagnose),('Recent logs',view_log),('Toggle watchdog',watchdog),
             ('Web dashboard',[('Enable / reset password',dashboard),('Disable',lambda:configure_worker('dashboard',False))])]
    if iran: monitor.extend([('Proxy connectivity',proxy_test),('Compare download speeds',lambda:proxy_test(True))])
    overview=[('Status',dashboard_status),('Live traffic',traffic)]
    if iran:
        overview.append(('Quality history (Tehran)',[(label,lambda h=h:history(h)) for label,h in [('Last hour',1),('Last 24 hours',24),('Last 7 days',168)]]))
    items=[('Dashboard',overview),
           ('Tunnel control',control),('Ports and access',settings),('Proxy management',proxy_menu),
           ('Connected services',connected),('Webhook relay',[('Status',tools_status),('Enable',hooks),('Disable',lambda:configure_worker('hooks',False))]),
           ('Firewall and security',security),('Monitoring and diagnostics',monitor),
           ('Backup and recovery',[('Create private backup',backup),('Check recent snapshots',recovery),('Restore forwarding rules only',lambda:edit(action='restore'))]),
           ('Update from GitHub',update),('Uninstall HiTunnel',uninstall)]
    page('',items,True)

# Optional services. systemd passes only the worker configuration to a dynamic UID.
WORKER='dualpath-tools.service'
TIMER='dualpath-health.timer'
HEALTH='dualpath-health.service'
VIEW=Path('/run/dualpath-view')
PROXY='http://127.0.0.1:13128'
WORKER_UNIT="""[Unit]
Description=HiTunnel private relays and dashboard
After=dualpath.service
Requires=dualpath.service
PartOf=dualpath.service
[Service]
DynamicUser=yes
Group=proxy
LoadCredential=worker.json:/etc/dualpath/worker.json
ExecStart=/usr/local/sbin/dualpath _serve
Restart=on-failure
RestartSec=5
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_UNIX
[Install]
WantedBy=dualpath.service"""
HEALTH_UNIT="""[Unit]
Description=HiTunnel periodic health and DNS checks
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/dualpath _health
TimeoutStartSec=240"""
TIMER_UNIT="""[Unit]
Description=HiTunnel maintenance
[Timer]
OnBootSec=90
OnUnitActiveSec=60
[Install]
WantedBy=timers.target"""

def options():
    return json.loads(text(D/'worker.json') or '{}')

def extra_rules(f,k,base,opt):
    if opt.get('proxy'):
        if iran:
            # Only the worker's proxy group may bypass the local UID gate.
            f('OUTPUT',f'-d {addr(k,True)} -p tcp --dport 13129 -m owner ! --gid-owner proxy -j REJECT')
            if k=='wg':
                for uid in opt['uids']:
                    f('OUTPUT',f'-o lo -d 127.0.0.1 -p tcp --dport 13128 -m owner --uid-owner {int(uid)} -j ACCEPT')
                f('OUTPUT','-o lo -d 127.0.0.1 -p tcp --dport 13128 -j REJECT')
        else:
            f('INPUT',base+' -p tcp --dport 13129 -j ACCEPT')
            f('INPUT',f'-d {addr(k)} -p tcp --dport 13129 -j DROP')
    if opt.get('hooks') and not iran:
        f('OUTPUT',f'-d {addr(k,True)} -p tcp --dport 19444 -m owner ! --gid-owner proxy -j REJECT')
        if k=='wg':
            for uid in opt['hook_uids']:
                f('OUTPUT',f'-o lo -d 127.0.0.1 -p tcp --dport 19443 -m owner --uid-owner {int(uid)} -j ACCEPT')
            f('OUTPUT','-o lo -d 127.0.0.1 -p tcp --dport 19443 -j REJECT')
    if opt.get('hooks') and iran:
        f('INPUT',base+' -p tcp --dport 19444 -j ACCEPT')
        f('INPUT',f'-d {addr(k)} -p tcp --dport 19444 -j DROP')

def domain(value):
    value=value.lower()
    require(len(value)<=253 and '.' in value and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in value.split('.')),'Invalid hostname')
    return value

def public_ip(value):
    a=ip.IPv4Address(value)
    require(a.is_global and not a.is_multicast and not a.is_reserved and str(a) not in (c['LOCAL_IP'],c['REMOTE_IP'],'168.63.129.16'),'Public Internet destination required')
    return str(a)

def proxy_request(header):
    from urllib.parse import urlsplit
    lines=header.decode('ascii').split('\r\n')
    method,target,version=lines[0].split(' ')
    require(version in ('HTTP/1.0','HTTP/1.1'),'Invalid HTTP version')
    if method=='CONNECT':
        host,port=target.split(':')
        require(port=='443','HTTPS only')
        return domain(host),443,b''
    # APT over HTTP: rebuild a single origin-form request, never tunnel arbitrary data to port 80.
    u=urlsplit(target)
    require(method in ('GET','HEAD') and u.scheme=='http' and u.hostname and u.port in (None,80) and not u.username and not u.password and not u.fragment,'Unsupported proxy request')
    host=domain(u.hostname)
    path=(u.path or '/')+('?'+u.query if u.query else '')
    require(all(32<ord(x)<127 for x in path),'Invalid path')
    request=[f'{method} {path} HTTP/1.1','Host: '+host,'Connection: close']
    for line in lines[1:]:
        name,_,v=line.partition(':')
        if name.lower() in ('range','if-range','if-modified-since','if-none-match','user-agent') and v.isprintable():
            request.append(name+': '+v.strip())
    return host,80,('\r\n'.join(request)+'\r\n\r\n').encode()

async def connect_public(host,port):
    import asyncio
    records=await asyncio.get_running_loop().getaddrinfo(host,port,family=socket.AF_INET,type=socket.SOCK_STREAM)
    for record in records:
        target=public_ip(record[4][0])
        try: return await asyncio.open_connection(target,port,family=socket.AF_INET)
        except OSError: continue
    raise OSError('No destination reachable')

def probe_proxy(k):
    # Check an actual TLS handshake through the exit, independent of forwarded ports.
    import ssl
    start=time.monotonic()
    host='gitlab.com'
    try:
        with socket.create_connection((addr(k,True),13129),3,(addr(k),0)) as sock:
            sock.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode())
            header=b''
            while b'\r\n\r\n' not in header:
                chunk=sock.recv(1024)
                if not chunk or len(header)>4096: return None
                header+=chunk
            if header.split()[:2]!=[b'HTTP/1.1',b'200']: return None
            with ssl.create_default_context().wrap_socket(sock,server_hostname=host):
                return round((time.monotonic()-start)*1000)
    except OSError:
        return None

async def monitor_proxy(route):
    import asyncio
    picker=Picker()
    while True:
        mode=json.loads(text(VIEW) or '{}').get('proxy_mode')
        if mode=='auto':
            scores=dict(zip(NAMES,await asyncio.gather(*(asyncio.to_thread(probe_proxy,k) for k in NAMES))))
            now=time.monotonic()
            current=route['active']
            best=picker.choose(current,scores,'auto',now)
            if current in NAMES and scores[current] is None and any(v is not None for v in scores.values()):
                best=next(k for k in NAMES if scores[k] is not None)
            if best!=current: picker.changed(now)
            if not any(v is not None for v in scores.values()): best='off'
            route.update(active=best,scores=scores)
            print('Proxy TLS ms:',scores,'preferred:',best,flush=True)
        await asyncio.sleep((15 if route['active']=='off' else 45) if mode=='auto' else 5)

async def peer_link(port,proxy_route=None):
    import asyncio
    paths=NAMES
    if iran:
        state=json.loads(text(VIEW) or '{}')
        route=state.get('active')
        mode=state.get('mode')
        if port==13129:
            mode=state.get('proxy_mode',mode)
            route=(proxy_route or {}).get('active',route)
        require(mode in ('wg','gre','auto'),'Disabled')
        if mode in NAMES: paths=[mode]
        elif route=='gre': paths=['gre','wg']
    for k in paths:
        try:
            return await asyncio.wait_for(asyncio.open_connection(addr(k,True),port,local_addr=(addr(k),0)),4)
        except (OSError,asyncio.TimeoutError) as err:
            if port==13129: print('Proxy peer failed:',k,type(err).__name__,flush=True)
            continue
    raise OSError('Both paths unavailable')

async def primary_connect(route,header):
    """Only hand off a CONNECT after the exit has acknowledged it."""
    import asyncio
    upstream=None
    try:
        # A stale probe must not block a new request for two full peer timeouts.
        async with asyncio.timeout(2.5):
            remote,upstream=await peer_link(13129,route)
            upstream.write(header)
            await upstream.drain()
            reply=await remote.readuntil(b'\r\n\r\n')
            if reply.split()[:2]!=[b'HTTP/1.1',b'200']:
                raise OSError('Primary CONNECT failed')
            return remote,upstream,reply
    except BaseException:
        if upstream: upstream.close()
        raise

async def pump(reader,writer):
    import asyncio
    while True:
        data=await asyncio.wait_for(reader.read(65536),600)
        if not data:
            if writer.can_write_eof(): writer.write_eof()
            return
        writer.write(data)
        await asyncio.wait_for(writer.drain(),60)

def bridge_settings(network,client):
    require(re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]*',network),'Invalid Docker network name')
    info=json.loads(run('docker','network','inspect',network))[0]
    require(info['Driver']=='bridge' and network!='bridge','Use a dedicated Docker bridge')
    dev=(info.get('Options') or {}).get('com.docker.network.bridge.name') or 'br-'+info['Id'][:12]
    require(re.fullmatch('[a-zA-Z0-9_.-]{1,15}',dev) and (Path('/sys/class/net')/dev/'bridge').is_dir(),'Bridge unavailable')
    pool=info['IPAM']['Config'][0]
    net=ip.IPv4Network(pool['Subnet'])
    gateway=ip.IPv4Address(pool['Gateway'])
    peer=ip.IPv4Address(client)
    require(any(net.subnet_of(ip.IPv4Network(cidr)) for cidr in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
            and gateway in net and peer in net and peer not in (gateway,net.network_address,net.broadcast_address),'Invalid private bridge addresses')
    return dict(dev=dev,gateway=str(gateway),peer=str(peer))

def docker_proxy():
    require(iran and options().get('proxy'),'Enable Iran proxy first')
    name=ask('Dedicated bridge network (off to remove): ').strip()
    value=False if name=='off' else bridge_settings(name,ask('Reserved static container IPv4: ').strip())
    field('Docker bridge',value['dev'] if value else 'Off')
    if value: field('Proxy endpoint',value['gateway']+':13128')
    configure_worker('bridge',value)

# Optional HTTPS transport. Only opaque TLS streams for these CONNECT targets.
HTTPS_HOSTS=('api.telegram.org','gitlab.com','generativelanguage.googleapis.com','openrouter.ai')
HTTPS_PART=512
HTTPS_MAX_UPLOAD=2048
HTTPS_DOWNLOAD=4096
HTTPS_NAME='tunnel.codebin.pro'

FEC_COUNT=5

def parity(parts,width):
    value=0
    for part in parts:
        require(len(part)==width,'Inconsistent shard')
        value^=int.from_bytes(part,'big')
    return value.to_bytes(width,'big')


class HttpsSession:
    def __init__(self,host):
        import asyncio
        self.host=host
        self.connection=asyncio.create_task(connect_public(host,443))
        self.pending={}
        self.groups={}
        self.sent=self.base=0
        self.buffer=bytearray()
        self.ready=asyncio.Event()
        self.lock=asyncio.Lock()
        self.eof=False
        self.last=time.monotonic()
        self.receiver=asyncio.create_task(self.receive())

    async def receive(self):
        import asyncio
        try:
            reader,_=await self.connection
            while True:
                while len(self.buffer)>=65536: await asyncio.sleep(.05)
                data=await reader.read(16384)
                if not data: break
                self.buffer.extend(data)
                self.ready.set()
        except (OSError,ValueError): pass
        finally:
            self.eof=True
            self.ready.set()

    def close(self):
        self.receiver.cancel()
        if self.connection.done() and not self.connection.cancelled():
            if not self.connection.exception(): self.connection.result()[1].close()
        else: self.connection.cancel()

    async def exchange(self,action,pos,ack,data):
        import asyncio
        self.last=time.monotonic()
        _,writer=await asyncio.shield(self.connection)
        if action in ('push','shard'):
            async with self.lock:
                if action=='shard':
                    require(0<=ack<=FEC_COUNT and HTTPS_PART<=len(data)<=HTTPS_MAX_UPLOAD,'Bad shard')
                    require(0<=pos<=self.sent+48*HTTPS_MAX_UPLOAD,'Bad group')
                    if pos<self.sent or pos in self.pending: return b'1'
                    require(pos in self.groups or len(self.groups)<32,'Group limit')
                    group=self.groups.setdefault(pos,{})
                    if group: require(len(next(iter(group.values())))==len(data),'Bad width')
                    group[ack]=data
                    if len(group)<FEC_COUNT: return b'0'
                    if FEC_COUNT in group:
                        missing=next(i for i in range(FEC_COUNT) if i not in group)
                        group[missing]=parity(group.values(),len(data))
                    data=b''.join(group[i] for i in range(FEC_COUNT))
                    del self.groups[pos]
                # Only disjoint ranges from a single window can be outstanding.
                require(data and pos<=self.sent+48*HTTPS_MAX_UPLOAD,'Invalid byte window')
                if pos>=self.sent and not any(k<=pos<k+len(v) for k,v in self.pending.items()):
                    require(len(self.pending)<512,'Upload queue full')
                    self.pending[pos]=data
                    while self.sent in self.pending:
                        part=self.pending.pop(self.sent)
                        writer.write(part)
                        self.sent+=len(part)
                    await writer.drain()
            return b'1' if action=='shard' else b''
        if action=='put':
            # A lost HTTP response must never duplicate bytes on the TLS stream.
            async with self.lock:
                require(data and pos<=self.sent+32,'Invalid upload window')
                if pos>=self.sent:
                    self.pending[pos]=data
                    while self.sent in self.pending:
                        writer.write(self.pending.pop(self.sent))
                        self.sent+=1
                    await writer.drain()
            return b''
        require(action in ('get','read','block') and self.base<=pos and ack<=pos<=self.base+65536,'Invalid offset')
        if ack>self.base:
            require(ack<=self.base+len(self.buffer),'Invalid acknowledgement')
            del self.buffer[:ack-self.base]
            self.base=ack
        if pos==self.base+len(self.buffer) and not self.eof:
            self.ready.clear()
            try: await asyncio.wait_for(self.ready.wait(),1)
            except asyncio.TimeoutError: pass
        start=pos-self.base
        require(0<=start<=len(self.buffer),'Stale offset')
        width={'get':HTTPS_PART,'read':16384,'block':HTTPS_DOWNLOAD}[action]
        chunk=self.buffer[start:start+width]
        remain=len(self.buffer)-start-len(chunk)
        return bytes([int(self.eof and not remain),min(7,remain//width)])+chunk

class RelayEnvelope:
    """Authenticated CDN frames. The direct bearer never crosses the CDN."""
    def __init__(self,token):
        import hmac
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        require(len(token)>=32,'Strong relay token required')
        def key(label):
            return hmac.digest(token.encode(),b'HiTunnel CDN v1/'+label,'sha256')
        self.tx=AESGCM(key(b'request'))
        self.rx=AESGCM(key(b'response'))
        self.mac=key(b'mac')
        self.seen={}

    def pack(self,meta,data):
        import hmac
        header=int(time.time()).to_bytes(8,'big')+secrets.token_bytes(12)
        body=header+self.tx.encrypt(header[8:],meta.encode()+b'\n'+data,header)
        return header,body+hmac.digest(self.mac,body,'sha256')

    def unpack(self,packet):
        import hmac
        from cryptography.exceptions import InvalidTag
        body,tag=packet[:-32],packet[-32:]
        require(len(body)>=36 and hmac.compare_digest(tag,hmac.digest(self.mac,body,'sha256')),'Denied')
        header=body[:20]
        now=int(time.time())
        require(abs(now-int.from_bytes(header[:8],'big'))<=30,'Expired')
        while self.seen and self.seen[next(iter(self.seen))]<now:
            self.seen.pop(next(iter(self.seen)))
        require(header not in self.seen and len(self.seen)<16384,'Replay or full')
        try: plain=self.tx.decrypt(header[8:],body[20:],header)
        except InvalidTag: raise ValueError('Denied') from None
        self.seen[header]=now+61
        meta,data=plain.split(b'\n',1)
        return header,meta.decode('ascii'),data

    def reply(self,header,data):
        nonce=secrets.token_bytes(12)
        return nonce+self.rx.encrypt(nonce,data,header)

    def verify(self,header,data):
        from cryptography.exceptions import InvalidTag
        try: return self.rx.decrypt(data[:12],data[12:],header)
        except (InvalidTag,ValueError): raise OSError('Invalid relay response') from None


class RelayRoutes:
    """Cost in seconds per 4 KiB, including failures. Periodically sample alternatives."""
    def __init__(self,edges):
        import ipaddress
        require(1<=len(edges)<=4 and all(ipaddress.IPv4Address(ip).is_global for ip in edges),'Invalid edges')
        self.cost={ip:.35 for ip in [None,*edges]}
        self.blocked={}
        self.count=0

    def choose(self,previous):
        now=time.monotonic()
        options=[ip for ip in self.cost if self.blocked.get(ip,0)<=now]
        if not options: options=list(self.cost)
        if len(options)>1 and previous in options: options.remove(previous)
        self.count+=1
        if self.count%20==0: return options[(self.count//20)%len(options)]
        return min(options,key=self.cost.get)

    def sample(self,ip,elapsed,size,failed=False):
        if failed:
            self.blocked[ip]=time.monotonic()+8
            self.cost[ip]=min(3,self.cost[ip]+.5)
        else:
            self.cost[ip]=.8*self.cost[ip]+.2*elapsed*4096/max(2048,size)


async def https_exit(config):
    import asyncio,hmac
    envelope=RelayEnvelope(config["token"]) if config.get("sealed_exit") else None
    sessions={}
    async def handle(reader,writer):
        try:
            async with asyncio.timeout(15):
                header=await reader.readuntil(b'\r\n\r\n')
                lines=header.decode('ascii').split('\r\n')
                sealed=lines[0]=='POST /sealed HTTP/1.1' and envelope is not None
                require(sealed or lines[0]=='POST /relay HTTP/1.1','Invalid request')
                fields={k.lower():v.strip() for k,v in (l.split(':',1) for l in lines[1:] if l)}
                size=int(fields.get('content-length',0))
                require(0<=size<=HTTPS_MAX_UPLOAD+256,'Invalid packet')
                if sealed:
                    request_id,meta,data=envelope.unpack(await reader.readexactly(size))
                else:
                    require(hmac.compare_digest(fields['authorization'],'Bearer '+config['token']),'Denied')
                    meta=fields['x-transfer']
                    data=await reader.readexactly(size)
                sid,action,index,offset=meta.split()
                require(re.fullmatch('[a-f0-9]{32}',sid),'Invalid session')
                pos,ack=int(index),int(offset)
                require(len(data)<=(HTTPS_MAX_UPLOAD if action in ('push','shard') else HTTPS_PART) and min(pos,ack)>=0,'Invalid length')
                result=b''
                if action=='close':
                    stream=sessions.pop(sid,None)
                    if stream: stream.close()
                elif action=='open':
                    require(pos<len(HTTPS_HOSTS),'Unknown host')
                    if sid not in sessions:
                        require(len(sessions)<64,'Busy')
                        sessions[sid]=HttpsSession(HTTPS_HOSTS[pos])
                    await asyncio.shield(sessions[sid].connection)
                else:
                    result=await sessions[sid].exchange(action,pos,ack,data)
                if sealed: result=envelope.reply(request_id,result)
                writer.write(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n'%len(result)+result)
                await writer.drain()
        except (KeyError,ValueError,OSError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):
            writer.write(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        finally: writer.close()
    require(not iran and os.environ.get('LISTEN_FDS')=='1','Expected exit socket')
    server=await asyncio.start_unix_server(handle,sock=socket.socket(fileno=3),limit=8192)
    async with server:
        while True:
            await asyncio.sleep(15)
            for sid in list(sessions):
                if time.monotonic()-sessions[sid].last>75: sessions.pop(sid).close()

class UploadWindow:
    """One controller per TLS stream. Reduce pressure after a slow or retried batch."""
    def __init__(self):
        self.width=HTTPS_MAX_UPLOAD
        self.workers=12
        self.limit=HTTPS_MAX_UPLOAD
        self.clean=0
        self.repair=0
        self.probes=0
        self.retry_count=0
        self.position=0

    def sample(self,retries,elapsed):
        self.retry_count+=retries
        if retries: self.repair=3
        elif self.repair: self.repair-=1
        if retries or elapsed>1.35:
            self.probes=0
            if retries>=max(2,self.workers//3) or elapsed>2:
                self.width=max(HTTPS_PART,self.width//2)
                self.limit=self.width
                self.workers=max(6,self.workers-2)
            else:
                self.workers=max(6,self.workers-1)
            self.clean=0
        else:
            self.clean+=1
            self.probes+=1
            if self.probes>=5:
                self.limit=HTTPS_MAX_UPLOAD
                self.probes=0
            if self.clean>=1:
                self.width=min(self.limit,self.width*2)
                self.workers=min(16,self.workers+2)
                self.clean=0

class HttpsRelay:
    def __init__(self,config):
        import ssl,asyncio
        self.ctx=ssl.create_default_context(cadata=config['cert'])
        self.token=config['token']
        self.routes=None
        if config.get('cdn_edges'):
            self.cdn=config['cdn_host']
            require(re.fullmatch(r'[a-zA-Z0-9.-]+',self.cdn),'Invalid CDN host')
            self.envelope=RelayEnvelope(self.token)
            self.edge_ctx=ssl.create_default_context()
            self.routes=RelayRoutes(config['cdn_edges'])
        self.slots=asyncio.Semaphore(20)
        self.pool=config.get('edge_pool',False)
        self.fec=config.get('fec',False)
        self.idle={}
        self.reuse=config.get('reuse',False)
        self.cooldown={}
        self.next_start=0
        self.rate=56

    def release(self,edge,r,w):
        import asyncio
        if len(self.idle)>=8 or time.monotonic()<self.cooldown.get(edge,0) or r.at_eof() or w.is_closing():
            w.close()
            return
        timer=asyncio.get_running_loop().call_later(2,self.expire,w)
        self.idle[w]=(edge,r,timer)

    def quarantine(self,edge):
        self.cooldown[edge]=time.monotonic()+30
        for w,(target,_,timer) in list(self.idle.items()):
            if target==edge:
                timer.cancel()
                self.expire(w)

    def expire(self,w):
        if self.idle.pop(w,None) is not None: w.close()

    def acquire(self,edge):
        # Never send direct credentials on an edge connection.
        for w in reversed(list(self.idle)):
            target,r,timer=self.idle[w]
            if target!=edge: continue
            timer.cancel()
            del self.idle[w]
            if not r.at_eof() and not w.is_closing(): return r,w
            w.close()

    async def request(self,sid,action,pos=0,ack=0,data=b'',errors=None):
        import asyncio
        tries={'close':1,'block':2,'shard':1}.get(action,5)
        alternate=bool(self.routes and action=='push' and len(data)>HTTPS_PART)
        if action=='push':
            tries=2 if alternate else 1
            if len(data)<=HTTPS_PART: tries=12
        previous=False
        for attempt in range(tries):
            # Limit fresh connections shared by all active uploads.
            if action in ('push','shard'):
                now=time.monotonic()
                scheduled=max(now,self.next_start)
                self.next_start=scheduled+1/self.rate
                await asyncio.sleep(scheduled-now)
            reused=False
            try:
                # Retry the same offset on another path before splitting the payload.
                timeout=1.35 if action=='push' and attempt<2 else 3
                if (action=='shard' and not errors) or (alternate and not attempt): timeout=.65
                async with self.slots,asyncio.timeout(timeout):
                    edge=self.routes.choose(previous) if self.routes else None
                    previous=edge
                    started=time.monotonic()
                    host=self.cdn if edge else HTTPS_NAME
                    eligible=self.pool and action in ('push','shard') if edge else self.reuse
                    keep=eligible and started>=self.cooldown.get(edge,0) and not attempt
                    pair=self.acquire(edge) if keep else None
                    if pair:
                        r,w=pair
                        reused=True
                    else:
                        r,w=await asyncio.open_connection(edge or c['REMOTE_IP'],443,ssl=self.edge_ctx if edge else self.ctx,server_hostname=host,limit=8192)
                    try:
                        if hasattr(socket,'TCP_USER_TIMEOUT'):
                            w.get_extra_info('socket').setsockopt(socket.IPPROTO_TCP,socket.TCP_USER_TIMEOUT,12000)
                        connection='keep-alive' if keep else 'close'
                        meta=f'{sid} {action} {pos} {ack}'
                        if edge:
                            request_id,payload=self.envelope.pack(meta,data)
                            route='sealed'
                            extra='Content-Type: application/octet-stream\r\nCache-Control: no-store\r\n'
                        else:
                            payload=data
                            route='relay'
                            extra=f'Authorization: Bearer {self.token}\r\nX-Transfer: {meta}\r\n'
                        header=(f'POST /{route} HTTP/1.1\r\nHost: {host}\r\n{extra}'
                                f'Connection: {connection}\r\nContent-Length: {len(payload)}\r\n\r\n').encode()
                        w.write(header+payload)
                        await w.drain()
                        response=await r.readuntil(b'\r\n\r\n')
                        length=re.search(rb'(?im)^content-length: (\d+)\r$',response)
                        if not response.startswith(b'HTTP/1.1 200 ') or not length or int(length[1])>HTTPS_DOWNLOAD+2+(28 if edge else 0):
                            raise OSError('HTTPS relay rejected request')
                        result=await r.readexactly(int(length[1]))
                        if edge: result=self.envelope.verify(request_id,result)
                        if self.routes and (data or len(result)>2 or action=='open'):
                            self.routes.sample(edge,time.monotonic()-started,len(data)+len(result))
                        if keep and b'connection: close' not in response.lower():
                            self.release(edge,r,w)
                            w=None
                        return result
                    finally:
                        if w: w.close()
            except (OSError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):
                if self.routes: self.routes.sample(edge,0,0,True)
                if errors is not None: errors.append(1)
                if reused: self.quarantine(edge)
                await asyncio.sleep(.08*(attempt+1))
        raise OSError('HTTPS relay unavailable')

    async def send_part(self,sid,pos,data,errors):
        try: await self.request(sid,'push',pos,0,data,errors)
        except OSError:
            if len(data)<=HTTPS_PART: raise
            # Retransmit the same byte range in smaller pieces, even if its ACK was lost.
            mid=len(data)//2
            await self.send_part(sid,pos,data[:mid],errors)
            await self.send_part(sid,pos+mid,data[mid:],errors)

    async def send_group(self,sid,pos,data,errors):
        import asyncio
        width=len(data)//FEC_COUNT
        parts=[data[i:i+width] for i in range(0,len(data),width)]
        parts.append(parity(parts,width))
        # Only a committed group is acknowledged. A late shard is idempotent.
        missing=list(range(len(parts)))
        for attempt in range(6):
            tasks={asyncio.create_task(self.request(sid,'shard',pos,i,parts[i],errors)):i
                   for i in missing}
            missing=[]
            try:
                waiting=set(tasks)
                while waiting:
                    done,waiting=await asyncio.wait(waiting,return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        try: result=task.result()
                        except OSError: missing.append(tasks[task])
                        else:
                            if result==b'1': return
                            if result!=b'0': raise OSError('Invalid shard response')
            finally:
                for task in tasks: task.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
            if not missing: raise OSError('Missing group acknowledgement')
            await asyncio.sleep(.08*(attempt+1))
        raise OSError('FEC group unavailable')

    async def upload(self,sid,reader,window):
        import asyncio
        # Track the contiguous acknowledged prefix, even when later pieces finish first.
        offset=window.position
        pending={}
        confirmed={}
        read=None
        eof=False
        completed=failures=0
        durations=[]
        read_width=0
        async def transmit(pos,data,group):
            errors=[]
            started=time.monotonic()
            send=self.send_group if group else self.send_part
            await send(sid,pos,data,errors)
            return len(errors),time.monotonic()-started

        try:
            while not eof or pending:
                # The peer accepts at most 48 full-sized pieces beyond a missing byte.
                free=window.workers-sum(item[2] for item in pending.values())
                protect=getattr(self,'fec',False) and window.repair
                if (not eof and read is None and free>=(FEC_COUNT+1 if protect else 1)
                        and offset-window.position<32*HTTPS_MAX_UPLOAD):
                    read_width=window.width
                    size=read_width*FEC_COUNT if protect else read_width
                    read=asyncio.create_task(asyncio.wait_for(reader.read(size),600))
                waiting=list(pending)
                if read: waiting.append(read)
                done,_=await asyncio.wait(waiting,return_when=asyncio.FIRST_COMPLETED)
                if read in done:
                    done.remove(read)
                    data=read.result()
                    read=None
                    if data:
                        group=len(data)==read_width*FEC_COUNT
                        step=len(data) if group else read_width
                        for i in range(0,len(data),step):
                            part=data[i:i+step]
                            task=asyncio.create_task(transmit(offset,part,group))
                            pending[task]=(offset,len(part),FEC_COUNT+1 if group else 1)
                            offset+=len(part)
                    else: eof=True
                for task in done:
                    retries,elapsed=task.result()
                    pos,length,weight=pending.pop(task)
                    confirmed[pos]=length
                    while window.position in confirmed:
                        window.position+=confirmed.pop(window.position)
                    failures+=retries
                    completed+=weight
                    durations.extend([elapsed]*weight)
                    if completed>=window.workers or (eof and not pending):
                        window.sample(failures,sorted(durations)[(len(durations)-1)*9//10])
                        durations.clear()
                        if failures>1: self.rate=max(20,self.rate-5)
                        elif not failures: self.rate=min(64,self.rate+3)
                        completed=failures=0
            window.retry_count+=failures
        finally:
            outstanding=list(pending)
            if read: outstanding.append(read)
            for task in outstanding: task.cancel()
            await asyncio.gather(*outstanding,return_exceptions=True)

    async def download(self,sid,writer):
        import asyncio
        from collections import deque
        # The exit advertises complete blocks beyond each reply. Only speculate
        # inside that range, and acknowledge bytes in stream order.
        pending=deque()
        offset=available=0
        try:
            while True:
                while len(pending)<10:
                    pos=offset+len(pending)*HTTPS_DOWNLOAD
                    if pending and pos+HTTPS_DOWNLOAD>available: break
                    pending.append(asyncio.create_task(self.request(sid,'block',pos,offset)))
                try:
                    reply=await pending.popleft()
                except OSError:
                    # Preserve later blocks while repairing just the missing range.
                    size=HTTPS_DOWNLOAD if available>=offset+HTTPS_DOWNLOAD else HTTPS_PART
                    parts=await asyncio.gather(*(self.request(sid,'get',offset+i,offset)
                                                 for i in range(0,size,HTTPS_PART)),return_exceptions=True)
                    for part in parts:
                        if isinstance(part,BaseException): raise part
                        require(2<=len(part)<=HTTPS_PART+2,'Invalid repair')
                        if size>HTTPS_PART: require(len(part)==HTTPS_PART+2,'Short repair')
                        writer.write(part[2:])
                        offset+=len(part)-2
                        available=max(available,offset+min(7,part[1])*HTTPS_PART)
                        if part[0]:
                            await writer.drain()
                            return
                else:
                    require(2<=len(reply)<=HTTPS_DOWNLOAD+2,'Invalid response')
                    if pending: require(len(reply)==HTTPS_DOWNLOAD+2,'Short block')
                    writer.write(reply[2:])
                    offset+=len(reply)-2
                    available=max(available,offset+min(7,reply[1])*HTTPS_DOWNLOAD)
                    if reply[0]:
                        await writer.drain()
                        return
                await writer.drain()
        finally:
            for task in pending: task.cancel()
            await asyncio.gather(*pending,return_exceptions=True)

    async def serve(self,host,reader,writer):
        import asyncio
        sid=secrets.token_hex(16)
        tasks=[]
        try:
            await self.request(sid,'open',HTTPS_HOSTS.index(host))
            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await writer.drain()
            tasks=[asyncio.create_task(self.upload(sid,reader,UploadWindow())),asyncio.create_task(self.download(sid,writer))]
            done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            for task in done: task.result()
        finally:
            for task in tasks: task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            writer.close()
            try: await self.request(sid,'close')
            except OSError: pass


async def worker(opt):
    import asyncio
    route={'active':'off'}
    credential=Path(os.environ.get('CREDENTIALS_DIRECTORY','/nonexistent'))/'https.json'
    relay=HttpsRelay(json.loads(credential.read_text())) if iran and credential.is_file() else None
    count=0
    async def handle(reader,writer,kind,peer):
        nonlocal count
        count+=1
        upstream=None
        try:
            if count>128 or (peer and writer.get_extra_info('peername')[0]!=peer): return
            if kind=='dashboard':
                request=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),10)
                import hmac
                auth=b'Basic '+base64.b64encode(('admin:'+opt['dashboard']).encode())
                valid=any(h.lower().startswith(b'authorization:') and hmac.compare_digest(h.partition(b':')[2].strip(),auth) for h in request.split(b'\r\n')[1:])
                if valid:
                    import html
                    state=html.escape(json.dumps(json.loads(text(VIEW) or '{}'),indent=2))
                    payload=('<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="15">'
                             '<meta name="viewport" content="width=device-width,initial-scale=1">'
                             '<title>HiTunnel</title><style>body{background:#0b1320;color:#e2edf7;font:16px/1.6 system-ui;margin:6vh auto;padding:0 20px;max-width:780px}'
                             'h1{margin:0;color:#62e4cf}p{color:#acc2d5}pre{padding:20px;border:1px solid #32475e;border-radius:12px;background:#122234;white-space:pre-wrap;overflow-wrap:anywhere}</style>'
                             '<h1>HiTunnel</h1><p>Read only / refresh 15s</p><pre>'+state+'</pre>').encode()
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n'+payload)
                else: writer.write(b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="HiTunnel"\r\nConnection: close\r\n\r\n')
                await writer.drain()
                return
            if kind=='exit':
                try:
                    host,port,request=proxy_request(await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),15))
                    remote,upstream=await asyncio.wait_for(connect_public(host,port),20)
                except (OSError,ValueError,asyncio.TimeoutError):
                    writer.write(b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
                    await writer.drain()
                    return
                if request:
                    upstream.write(request)
                    await pump(remote,writer)
                    return
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            elif kind=='backend':
                require(opt.get('independent_hooks') or json.loads(text(VIEW) or '{}').get('mode') in ('wg','gre','auto'),'Disabled')
                remote,upstream=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',opt['hooks']),5)
            else:
                header=None
                if kind=='client' and relay and json.loads(text(VIEW) or '{}').get('proxy_mode')=='auto':
                    header=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),15)
                    host,port,_=proxy_request(header)
                    if port==443 and host in HTTPS_HOSTS:
                        if route['active'] in NAMES and time.monotonic()>=route.get('retry_at',{}).get(host,0):
                            try:
                                remote,upstream,reply=await primary_connect(route,header)
                            except (OSError,asyncio.IncompleteReadError,asyncio.LimitOverrunError):
                                route.setdefault('retry_at',{})[host]=time.monotonic()+5
                                print('Primary CONNECT unavailable, using HTTPS fallback',flush=True)
                            else:
                                writer.write(reply)
                        if upstream is None:
                            await relay.serve(host,reader,writer)
                            return
                if upstream is None:
                    remote,upstream=await peer_link(13129 if kind=='client' else 19444,route)
                    if header: upstream.write(header)
            tasks=[asyncio.create_task(pump(reader,upstream)),asyncio.create_task(pump(remote,writer))]
            try: await asyncio.gather(*tasks)
            finally:
                for task in tasks: task.cancel()
        except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError,asyncio.LimitOverrunError): pass
        finally:
            count-=1
            if upstream: upstream.close()
            writer.close()
    servers=[]
    async def listen(host,port,kind,peer=None):
        servers.append(await asyncio.start_server(lambda r,w:handle(r,w,kind,peer),host,port,limit=32768))
    if opt.get('proxy'):
        if iran:
            await listen('127.0.0.1',13128,'client')
            bridge=opt.get('bridge')
            if bridge:
                # A missing bridge must not bring down the host proxy.
                try:
                    with socket.socket() as sock:
                        sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,bridge['dev'].encode()+b'\0')
                        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                        sock.bind((bridge['gateway'],13128))
                        servers.append(await asyncio.start_server(
                            lambda r,w:handle(r,w,'client',bridge['peer']),sock=sock.dup(),limit=32768))
                except OSError as err:
                    print('Bridge proxy unavailable:',err.errno,flush=True)
        else:
            for k in NAMES: await listen(addr(k),13129,'exit',addr(k,True))
    if opt.get('hooks'):
        if iran:
            for k in NAMES: await listen(addr(k),19444,'backend',addr(k,True))
        else: await listen('127.0.0.1',19443,'hooks')
    if opt.get('dashboard'): await listen('127.0.0.1',18787,'dashboard')
    tasks=[server.serve_forever() for server in servers]
    if iran and opt.get('proxy'): tasks.append(monitor_proxy(route))
    await asyncio.gather(*tasks)

def proxy_mode():
    # Older installations retain their last policy until explicitly migrated.
    return text(D/'proxy-mode') or text(D/'mode') or 'off'

def set_proxy_mode(value):
    require(iran and options().get('proxy') and value in MODES,'Enable the Iran proxy first. Use auto, wg, gre or off')
    require(value!='off' or (not integrations() and not options().get('bridge')),'Remove managed proxy integrations before disabling the proxy')
    put(D/'proxy-mode',value)
    snapshot()
    field('Proxy policy',value,36)

def snapshot():
    if not (D/'worker.json').exists(): return
    data=dict(role=c['ROLE'],proxy_mode=proxy_mode(),mode=text(D/'mode'),active=text(RUN/'active'),updated=time.strftime('%FT%TZ',time.gmtime()))
    if options().get('dashboard'):
        data['monitor']=json.loads(text(RUN/'status') or '{}')
        data['interfaces']={dev:{key:text(Path('/sys/class/net',dev,'statistics',key)) for key in ('rx_bytes','tx_bytes')} for dev in DEV.values()}
    put(VIEW,json.dumps(data),0o644)

def configure_worker(key,value,users=None,*,dedicated=False):
    opt=options()
    if value and not opt.get(key):
        port={'proxy':13128 if iran else 13129,'hooks':19444 if iran else 19443,'dashboard':18787}[key]
        require(not run('ss','-H','-lnt','sport','=',':'+str(port)),'TCP port already in use: '+str(port))
    if value: opt[key]=value
    else: opt.pop(key,None)
    if key=='hooks':
        if dedicated and iran and value: opt['independent_hooks']=True
        else: opt.pop('independent_hooks',None)
    if key=='hooks' and not iran:
        if value: opt['hook_uids']=sorted(set([0]+users))
        else: opt.pop('hook_uids',None)
    if key=='proxy' and iran:
        if value:
            require(not integrations() or set(opt.get('uids',[]))<=set([0]+users),'Remove integrations before revoking users')
            opt['uids']=sorted(set([0]+users))
        else:
            opt.pop('uids',None)
            opt.pop('bridge',None)
    import grp
    grp.getgrnam('proxy')
    opt['config']=c
    enabled=any(opt.get(k) for k in ('proxy','hooks','dashboard'))
    if not dedicated: require(yes('Apply changes and briefly restart active tunnels on this host?'),'Canceled')
    backup()
    previous=text(D/'worker.json')
    running=active(BASE)
    def apply(raw):
        if raw:
            put(D/'worker.json',raw)
            put(UNIT/WORKER,WORKER_UNIT,0o644)
            service('daemon-reload')
            service('enable',WORKER)
        else:
            if (UNIT/WORKER).exists(): service('disable','--now',WORKER)
            (D/'worker.json').unlink(missing_ok=True)
            VIEW.unlink(missing_ok=True)
        if running:
            start(True)
            if raw:
                service('start',WORKER)
                time.sleep(1)
                require(active(WORKER),'Check journalctl -u '+WORKER)
    try:
        apply(json.dumps(opt) if enabled else '')
        timer_sync()
    except BaseException:
        apply(previous)
        timer_sync()
        raise

def enable_proxy():
    import pwd
    users=[]
    if iran:
        names=ask('Additional local users, comma separated (root always allowed): ').strip()
        for name in filter(None,names.split(',')): users.append(pwd.getpwnam(name.strip()).pw_uid)
    configure_worker('proxy',True,users)
    if iran and not (D/'proxy-mode').exists(): set_proxy_mode('auto')
    print(PROXY if iran else 'Private proxy enabled for Iran.')

def dedicated_hooks():
    require(len(sys.argv)==3 and sys.argv[2] in ('origin','edge','disable'),'Use hooks-managed origin|edge|disable')
    role=sys.argv[2]
    opt=options()
    if role=='disable':
        if opt.get('hooks'): configure_worker('hooks',False,dedicated=True)
        return
    require((role=='origin')==iran,'Wrong HiTunnel role')
    port=19445 if iran else True
    if iran:
        with socket.create_connection(('127.0.0.1',port),3): pass
    if opt.get('hooks'):
        require((opt['hooks']==port and opt.get('independent_hooks')) if iran else opt.get('hook_uids')==[0],
                'Existing relay differs. Review it before switching.')
        require(active(WORKER),'Relay worker inactive')
        return
    configure_worker('hooks',port,[],dedicated=True)

def hooks():
    import pwd
    users=[]
    port=True
    if iran:
        port=int(ask('Dedicated webhook backend on 127.0.0.1, port: '))
        require(1024<=port<=65535 and port not in (13128,13129,18787,19443,19444),'Invalid backend port')
        with socket.create_connection(('127.0.0.1',port),3): pass
    else:
        notice('Forward only verified webhook paths from your HTTPS server to 127.0.0.1:19443.','INFO')
        users.append(pwd.getpwnam(ask('Web server user [www-data]: ').strip() or 'www-data').pw_uid)
    configure_worker('hooks',port,users)

def dashboard():
    token=secrets.token_urlsafe(24)
    configure_worker('dashboard',token)
    print('SSH -L 18787:127.0.0.1:18787 | http://127.0.0.1:18787 | admin | password:',token)

def integrations():
    return json.loads(text(D/'integrations') or '{}')

def require_proxy(uid):
    opt=options()
    require(iran and opt.get('proxy') and uid in opt['uids'],'Enable proxy and include this Linux user first')
    require(proxy_mode()!='off','Set proxy-mode auto first')
    require(active(WORKER),'Start HiTunnel and its proxy first')

def git_proxy(enable):
    import pwd
    name=ask('Git Linux user [root]: ').strip() or 'root'
    user=pwd.getpwnam(name)
    host=ask('HTTPS domain (blank for all): ').strip()
    key='http.'+('https://'+domain(host)+'.' if host else '')+'proxy'
    args=['runuser','-u',user.pw_name,'--','env','-i','HOME='+user.pw_dir,'PATH=/usr/bin:/bin','git','config','--global']
    current=run(*args,'--get-all',key,check=False)
    state=integrations()
    tag='git:'+name+':'+host
    if enable:
        require_proxy(user.pw_uid)
        require(not current and tag not in state,'Existing Git proxy setting, left untouched')
        run(*args,'--add',key,PROXY)
        state[tag]=[name,key]
    else:
        require(tag in state and current==PROXY,'No matching managed Git setting')
        run(*args,'--unset-all',key)
        del state[tag]
    put(D/'integrations',json.dumps(state))

def managed_file(name,exclude=''):
    excluded=[domain(x.strip().lstrip('.')) for x in exclude.split(',')] if exclude else []
    require(len(excluded)<=64,'Too many excluded domains')

    if name=='apt':
        return Path('/etc/apt/apt.conf.d/99dualpath'),f'Acquire::http::Proxy "{PROXY}";\nAcquire::https::Proxy "{PROXY}";\nAcquire::http::Pipeline-Depth "0";'+''.join(
            f'\nAcquire::{scheme}::Proxy::{host} "DIRECT";' for host in excluded for scheme in ('http','https'))
    require(re.fullmatch('[a-zA-Z0-9_@.-]+[.]service',name) and not name.startswith('dualpath'),'Invalid application service')
    lines=['[Service]']
    for key,value in [('http_proxy',PROXY),('https_proxy',PROXY),('no_proxy',','.join(['localhost','127.0.0.1','::1']+excluded))]:
        for k in (key,key.upper()): lines.append(f'Environment="{k}={value}"')
    return UNIT/(name+'.d')/'90-dualpath.conf','\n'.join(lines)

def integrate(name,enable,exclude=''):
    import pwd
    state=integrations()
    if not enable and isinstance(state.get(name),dict): exclude=state[name].get('exclude','')
    path,body=managed_file(name,exclude)
    restart=False
    if enable:
        require(not path.exists() and not path.is_symlink() and name not in state,'Existing file left untouched')
        if name=='apt': user='_apt'
        else:
            require(run('systemctl','show','-p','LoadState','--value',name)=='loaded','Service not installed')
            user=run('systemctl','show','-p','User','--value',name) or 'root'
        require_proxy(int(user) if user.isdigit() else pwd.getpwnam(user).pw_uid)
    else:
        require(name in state and not path.is_symlink() and text(path)==body,'Missing or modified managed file, left untouched')
    if name!='apt' and active(name):
        restart=yes('Restart '+name+' now? This can interrupt jobs or containers.')
    if enable:
        path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
        put(path,body,0o644)
        state[name]={'exclude':exclude} if exclude else True
    else:
        path.unlink()
        del state[name]
    put(D/'integrations',json.dumps(state))
    if name!='apt':
        service('daemon-reload')
        if restart: service('restart',name)
        else: notice('Effective on next service start.','INFO')

def proxy_test(speed=False):
    require_proxy(0)
    if speed:
        require(yes('Download 25 MB twice, including a DIRECT connection?'),'Canceled')
    urls=['https://speed.cloudflare.com/__down?bytes=25000000'] if speed else ['https://'+h+'/' for h in ('api.telegram.org','github.com','gitlab.com')]
    for url in urls:
        for via in ([PROXY,''] if speed else [PROXY]):
            result=sp.run(['curl','-q','-sS','-o','/dev/null','--noproxy','','--proxy',via,'--max-time','60','-w','%{http_code} %{speed_download}',url],text=True,capture_output=True)
            section(url.split('/')[2])
            field('Route',via or 'Direct')
            if result.returncode: field('Failed',result.stderr.strip(),31)
            else:
                code,rate=result.stdout.split()
                field('HTTP status',code,32 if code.startswith(('2','3')) else 33 if code.startswith('4') else 31)
                field('Download',rate+' B/s')

HTTPS_SOCKET='hitunnel-https.socket'
HTTPS_SERVICE='hitunnel-https.service'
HTTPS_CREDENTIAL='[Service]\nLoadCredential=https.json:/etc/dualpath/https.json'

def https_enabled():
    if iran:
        return text(UNIT/(WORKER+'.d')/'https.conf')==HTTPS_CREDENTIAL
    return active(HTTPS_SOCKET)

def https_status():
    section('HTTPS fallback')
    flag('Credentials',(D/'https.json').is_file())
    flag('Enabled',https_enabled())
    if iran:
        field('Proxy mode',proxy_mode())
        field('Last primary check',proxy_sample())
        field('Adaptive upload',f'{HTTPS_PART}-{HTTPS_MAX_UPLOAD} bytes')
        field('Download',f'{HTTPS_DOWNLOAD} bytes with {HTTPS_PART} byte retry')
        field('Activation','Auto mode when both TLS probes fail')
    else:
        flag('Exit process',active(HTTPS_SERVICE))
    for host in HTTPS_HOSTS: field('CONNECT 443',host)

def https_switch(enable):
    if enable:
        require((D/'https.json').is_file(),'Provision HTTPS credentials first')
        cfg=json.loads(text(D/'https.json'))
        require(re.fullmatch('[0-9a-f]{64}',cfg.get('token','')),'Invalid relay token')
    if not iran:
        require((UNIT/HTTPS_SOCKET).exists() and (UNIT/HTTPS_SERVICE).exists(),'Provision exit units first')
        if enable: service('enable','--now',HTTPS_SOCKET)
        else:
            service('disable','--now',HTTPS_SOCKET)
            if active(HTTPS_SERVICE): service('stop',HTTPS_SERVICE)
        return
    if enable:
        require(options().get('proxy') and proxy_mode()=='auto','Enable the proxy and select auto first')
        HttpsRelay(cfg)
    path=UNIT/(WORKER+'.d')/'https.conf'
    require(not path.exists() or https_enabled(),'Unrecognized worker override')
    if enable==https_enabled(): return
    path.parent.mkdir(mode=0o755,exist_ok=True)
    running=active(WORKER)
    def apply(on):
        if on: put(path,HTTPS_CREDENTIAL,0o644)
        else: path.unlink(missing_ok=True)
        service('daemon-reload')
        if running: service('restart',WORKER)
    try: apply(enable)
    except BaseException:
        apply(not enable)
        raise

def https_command():
    cmd=sys.argv[2:] or ['status']
    require(len(cmd)==1 and cmd[0] in ('status','enable','disable'),'Use https status|enable|disable')
    if cmd[0]!='status': https_switch(cmd[0]=='enable')
    https_status()


def proxy_menu():
    items=[('Enable / change allowed users',enable_proxy),('Disable proxy',disable_proxy),('Status',tools_status)]
    if iran:
        items.append(('Container proxy on a dedicated bridge',docker_proxy))
        items.append(('Proxy route',[(v,lambda value=v:set_proxy_mode(value)) for v in MODES]))
        items.extend([('Test Telegram, GitHub, GitLab',proxy_test),('Speed comparison',lambda:proxy_test(True)),
                      ('Enable Git HTTPS',lambda:git_proxy(True)),('Disable Git HTTPS',lambda:git_proxy(False))])
        for label,name in [('APT','apt'),('GitLab Runner','gitlab-runner.service'),('Docker','docker.service'),('Telegram bot / custom service','')]:
            def change(on,n=name): integrate(n or ask('Systemd unit (example: bot.service): ').strip(),on,ask('Direct domains, comma separated (blank for none): ').strip() if on else '')
            items.append((label,[('Enable',lambda fn=change:fn(True)),('Disable',lambda fn=change:fn(False))]))
    items.append(('HTTPS fallback',[('Status',https_status),('Enable',lambda:https_switch(True)),
                                    ('Disable',lambda:https_switch(False))]))
    page('Proxy',items)

def disable_proxy():
    require(not integrations() and not options().get('bridge'),'Remove managed integrations and bridge before disabling proxy')
    configure_worker('proxy',False)

def tools_status():
    opt=options()
    section('Local services')
    needed=any(opt.get(k) for k in ('proxy','hooks','dashboard'))
    if needed: flag('Worker',active(WORKER),True)
    else: field('Worker','Running' if active(WORKER) else 'Idle')
    flag('Proxy',opt.get('proxy'))
    hooks_port=opt.get('hooks')
    if type(hooks_port) is int and hooks_port: field('Webhook port',hooks_port)
    else: flag('Webhooks',hooks_port)
    flag('Web dashboard',opt.get('dashboard'))
    flag('Watchdog',(D/'watchdog').exists())
    if not iran: return
    ddns=json.loads(text(D/'ddns') or '[]')
    field('DDNS',' / '.join(ddns) if ddns else 'Off')
    if opt.get('proxy'):
        section('Outbound proxy')
        field('Endpoint',PROXY)
        field('Allowed UIDs',', '.join(map(str,opt.get('uids',[]))) or 'None')
        field('Policy',proxy_mode())
        bridge=opt.get('bridge') or {}
        field('Docker bridge',bridge.get('dev','Off'))
        if proxy_mode()=='auto':
            sample=proxy_sample()
            match=re.fullmatch(r'Last TLS   WG (\w+) / GRE (\w+) ms [|] preferred (\w+)',sample)
            if match:
                wg,gre,route=match.groups()
                for label,value in [('WireGuard TLS',wg),('GRE / IPsec TLS',gre)]:
                    field(label,value+' ms' if value.isdigit() else 'Probe failed',32 if value.isdigit() else 31)
                field('Preferred path',route,36)
            else: field('Latest TLS probe',sample or 'Unavailable',31 if 'failed' in sample else 33)
    section('Managed clients')
    clients=integrations()
    if not clients: field('Clients','None')
    for name in clients:
        if name.endswith('.service'): flag(name[:-8],active(name),True)
        elif name.startswith('git:'):
            _,user,host=name.split(':',2)
            field('Git / '+user,host or 'Default proxy')
        else: field(name,'Configured',36)


def timer_sync():
    if (D/'watchdog').exists() or (D/'ddns').exists() or options().get('dashboard'):
        put(UNIT/HEALTH,HEALTH_UNIT,0o644)
        put(UNIT/TIMER,TIMER_UNIT,0o644)
        service('daemon-reload')
        service('enable','--now',TIMER)
    elif (UNIT/TIMER).exists(): service('disable','--now',TIMER)

def watchdog():
    if (D/'watchdog').exists(): (D/'watchdog').unlink()
    else: put(D/'watchdog','yes')
    timer_sync()
    tools_status()

def resolve_client(host):
    return sorted({public_ip(r[4][0])+'/32' for r in socket.getaddrinfo(domain(host),None,socket.AF_INET,socket.SOCK_STREAM)})

def ddns():
    require(iran,'Only on Iran')
    host=ask('DDNS hostname (blank to stop refresh and keep current IPs): ').strip()
    if not host:
        (D/'ddns').unlink(missing_ok=True)
    else:
        current=ports()
        print(', '.join(specs(current)))
        item=ask('One protocol/port to replace its client list: ').strip()
        require(item in specs(current),'Unknown port')
        sources=resolve_client(host)
        require(sources and yes('Replace allowed clients of '+item+' with '+str(sources)+' and trust future DNS answers?'),'Canceled')
        backup()
        refresh_ddns(host,item,sources)
        put(D/'ddns',json.dumps([host,item]))
    timer_sync()

def refresh_ddns(host,item,sources=None):
    old=ports()
    require(item in specs(old),'DDNS port missing')
    sources=sources or resolve_client(host)
    require(sources,'No addresses, keeping previous ACL')
    new=sorted(set([row for row in old if f'{row[0]}/{row[1]}'!=item]+make_rows([item],sources)))
    if new!=old: apply_clients(old,new)

def health():
    if not active(BASE): return
    snapshot()
    if (D/'watchdog').exists() and not (iran and text(D/'mode')=='off' and proxy_mode()=='off'):
        alive=any('ttl=' in run('ping','-4','-n','-I',DEV[k],'-c','3','-W','2',addr(k,True),check=False) for k in NAMES)
        if not alive and time.monotonic()-float(text(RUN/'retry') or '-300')>=300:
            put(RUN/'retry',str(time.monotonic()))
            if active(BASE): start(True)
    if iran and (D/'ddns').exists(): refresh_ddns(*json.loads(text(D/'ddns')))

def tune_mtu():
    value=ask('MTU 1280..1400, blank to probe both paths: ').strip()
    if not value:
        for size in range(1400,1279,-10):
            if all('ttl=' in run('ping','-4','-M','do','-s',str(size-28),'-c','1','-W','1','-I',DEV[k],addr(k,True),check=False) for k in NAMES):
                value=str(size)
                break
    require(value.isdigit() and 1280<=int(value)<=1400,'No usable MTU')
    require(yes('Apply MTU '+value+' on both interfaces? Set the peer too.'),'Canceled')
    if active(BASE):
        previous=text(D/'mtu') or '1360'
        try:
            for dev in DEV.values(): run('ip','link','set',dev,'mtu',value)
        except BaseException:
            for dev in DEV.values(): run('ip','link','set',dev,'mtu',previous,check=False)
            raise
    put(D/'mtu',value)

def wg_port():
    port=int(text(D/'wg-port') or '51871')
    require(1024<=port<=65535 and port!=4500,'Invalid WireGuard port')
    return port

def transport():
    require(not active(BASE),'Stop both hosts first, then configure identical settings on both.')
    value=int(ask('WireGuard UDP port ['+str(wg_port())+']: ').strip() or wg_port())
    require(1024<=value<=65535 and value not in (4500,13128,13129,18787,19443,19444),'Invalid or reserved UDP port')
    require(not run('ss','-H','-lun','sport','=',':'+str(value)),'Port in use')
    mode=ask('IPsec encapsulation (udp / esp): ').strip()
    require(mode in ('udp','esp'),'Choose udp or esp')
    previous=text(SW)
    require('encap = ' in previous and yes('Apply on this stopped host? Update both firewalls before starting.'),'Canceled')
    old=wg_port()
    backup()
    try:
        put(D/'wg-port',str(value))
        put(SW,re.sub('encap = (yes|no)','encap = '+('yes' if mode=='udp' else 'no'),previous))
        verify()
    except BaseException:
        put(D/'wg-port',str(old))
        put(SW,previous)
        raise

def ike_secret(show=False):
    require(sys.stdin.isatty() and sys.stdout.isatty(),'Private terminal required')
    old=re.search(r'secret = 0x([0-9a-f]{64})',text(SW))
    require(old,'Missing IKE secret')
    if show:
        if yes('Reveal private IKE key on this terminal?'): print(old[1])
        return
    require(not active(BASE),'Stop both tunnels first. Set the same key on Outside and Iran, then start both.')
    new=getpass.getpass('New shared IKE key (64 lowercase hex digits): ')
    require(re.fullmatch('[0-9a-f]{64}',new),'Invalid key')
    backup()
    previous=text(SW)
    try:
        put(SW,previous.replace(old[0],'secret = 0x'+new))
        if iran: put(D/'psk',new)
        verify()
    except BaseException:
        put(SW,previous)
        if iran: put(D/'psk',old[1])
        raise

def audit():
    rows=verify()
    require(active(BASE),'Tunnel stopped')
    owned=json.loads(text(RUN/'owned'))
    for t,ch,v in rules(rows):
        require([t,ch,v] in owned,'Firewall state differs, restart HiTunnel')
        ipt(t,'-C',ch,*v)
    section('Security audit')
    field('Keys and firewall','Checked',32)
    up=installed()
    field('IPsec','Installed' if up else 'Unavailable',32 if up else 31)
    if iran and any(src=='0.0.0.0/0' for _,_,src in rows): print(color(' Warning: unrestricted IPv4 clients',33))
    tools_status()

def uninstall():
    require(not integrations() and not options().get('bridge'),'Remove bridge and managed Git and service proxy settings first')
    require(ask('Stop and remove HiTunnel, keeping backup and shared packages? Type REMOVE: ')=='REMOVE','Canceled')
    backup()
    if (UNIT/TIMER).exists(): service('disable','--now',TIMER)
    stop()
    for unit in (WORKER,MON,BASE):
        if (UNIT/unit).exists(): service('disable',unit)
    for unit in (WORKER,HEALTH,TIMER,MON,BASE): (UNIT/unit).unlink(missing_ok=True)
    service('daemon-reload')
    VIEW.unlink(missing_ok=True)
    alias=BIN.with_name('hitunnel')
    if alias.is_symlink() and Path(os.readlink(alias))==BIN: alias.unlink()
    BIN.unlink(missing_ok=True)
    shutil.rmtree(D)
    notice('Removed HiTunnel. Backups, shared packages and AppArmor local settings kept.','OK')
    raise SystemExit(0)

def tools_menu():
    items=[('Status',tools_status),('Outbound proxy',proxy_menu),('Inbound webhooks',[('Enable',hooks),('Disable',lambda:configure_worker('hooks',False))]),
           ('Dashboard',[('Enable / reset password',dashboard),('Disable',lambda:configure_worker('dashboard',False))]),
           ('Security audit',audit),('MTU',tune_mtu),('Toggle watchdog',watchdog),
           ('IPsec transport / WireGuard UDP port',transport),('Show IKE secret',lambda:ike_secret(True)),('Rotate IKE secret',ike_secret)]
    if iran: items.append(('DDNS client',ddns))
    items.extend([('Panel / client help',lambda:notice('Use the Iran public IP and the same application port on both servers. Bind the exit application to both tunnel IPs. Never forward SSH or panel admin ports.','WARNING')),
                  ('Uninstall',uninstall)])
    page('Services and maintenance',items)


def ensure_command():
    alias=BIN.with_name('hitunnel')
    if alias.is_symlink() and Path(os.readlink(alias))==BIN: return
    require(not alias.exists() and not alias.is_symlink(),'Command hitunnel already exists')
    alias.symlink_to(BIN)

def live_upgrade():
    import hashlib
    current=hashlib.sha256(BIN.read_bytes()).hexdigest()
    if current in ('039dd2165632b10eaf03147d9d189396a2268256cb2dedc1e0a02733ddbcb625',
                    'a1564e77ec2c4eef5d4b86666d3426ce65dbea4c1a7ecd01a9984363a2360fb5',
                    '1d0a514b8ec7a6df73b21e6c781f5eef6b0d94867203fe5cc8c5244b7d8c7990',
                    '3e5190b2e4e0b7658cceea4b011de22e8d86fc200012b88e51c564a9ef2352e9'):
        verify()
        saved=backup()
        ensure_command()
        unit=WORKER if iran else HTTPS_SERVICE
        restart=active(unit) and (D/'https.json').is_file()
        try:
            put(BIN,Path(__file__).read_text(),0o755)
            if restart:
                service('restart',unit)
                time.sleep(1)
                require(active(unit),'Relay failed to start')
        except BaseException:
            put(BIN,(saved/BIN.relative_to('/')).read_text(),0o755)
            if restart: service('restart',unit)
            raise
        notice('HiTunnel '+VERSION+' installed. Tunnel interfaces preserved.','OK')
        return
    ui_only=current=='1c6969db10420c7aa3911df6c1362dd75b75bc27536364a16f8411d45c0f9714'
    if ui_only or current in (
        'c3f75102f06d2f284a29216fc6ad0ad922021cbfa5ea4fcb8307c527bcc37a83',
        'b4cfce5c55c6cc14509198394075a7a3a1b6bd6ea7e0b6c9f65f6ac0a6ab528e',
        '3690fdfe340a18835267ba6128b5a088c0f2e86a94e05e854ac931882bacd8c9',
        '4d2a796259920a7bc64a3abbb8aaa0d366419008349b7e24ec409ff12f7d775c',
        'e1af889272c96fcb472830e3d5a73b424c8aed641e78624e7047fcd83e7c124f',
        '4b396c7820a577b1e403ee97e4ed484d3fc9aab8a8f02389d4570b32bcc6618b'):
        verify()
        from zoneinfo import ZoneInfo
        ZoneInfo('Asia/Tehran')
        saved=backup()
        ensure_command()
        refresh=not ui_only and iran and active(MON)
        put(BIN,Path(__file__).read_text(),0o755)
        if refresh:
            try:
                (RUN/'status').unlink(missing_ok=True)
                service('restart',MON)
                wait_monitor()
            except BaseException:
                put(BIN,(saved/BIN.relative_to('/')).read_text(),0o755)
                service('restart',MON)
                raise
        notice('HiTunnel '+VERSION+' installed. Tunnel interfaces preserved.','OK')
        return
    if BIN.read_bytes()==Path(__file__).read_bytes():
        ensure_command()
        notice('Already installed.','OK')
        return
    require(hashlib.sha256(BIN.read_bytes()).hexdigest() in ('8824be4527f7b6c6e61048584929cd9a875501f9df467772fa33ac2068c98274','0011497c9a01b92efb56a73117a39747af1a6f50dc71d3ffdf06198979b6357a','8b14bddf172f74002d8841e774357421d1032aeb92ddabca60931bfff88d5d0d','5a2c9a87c75b410edb7cb86559630ab1b9c2aead06e9bc91719518a01e5730c1'),'Expected stock 2.0.1, 2.1.0, 2.2.0 or 2.3.0. No changes made.')
    verify()
    saved=backup()
    refresh=iran and active(BASE)
    refresh_worker=active(WORKER)
    try:
        put(BIN,Path(__file__).read_text(),0o755)
        ensure_command()
        put(UNIT/BASE,MAIN_UNIT.replace('[Unit]','[Unit]\nWants=dualpath-monitor.service') if iran else MAIN_UNIT,0o644)
        service('daemon-reload')
        if refresh:
            (RUN/'status').unlink(missing_ok=True)
            service('restart',MON)
            wait_monitor()
        if refresh_worker:
            service('restart',WORKER)
            time.sleep(1)
            require(active(WORKER),'Worker restart failed')
    except BaseException:
        for f,m in ((BIN,0o755),(UNIT/BASE,0o644)):
            put(f,(saved/f.relative_to('/')).read_text(),m)
        service('daemon-reload')
        if refresh: service('restart',MON)
        if refresh_worker: service('restart',WORKER)
        raise
    notice('HiTunnel '+VERSION+' installed. Tunnel interfaces preserved.','OK')

def main():
    cmd=sys.argv[1] if len(sys.argv)>1 else ('menu' if Path(__file__).resolve()==BIN else 'install')
    if cmd in ('--version','version'):
        print('HiTunnel',VERSION)
        return
    if cmd in ('-h','--help','help'):
        print(__doc__)
        if sys.stdout.isatty():
            section('Commands')
            for name,commands in [
                ('Setup','setup install code finish'),
                ('Control','start stop restart enable disable menu'),
                ('Diagnostics','status test check audit traffic services'),
                ('Quality','history [1|24|168]'),
                ('Forwarding','ports clients client-port mode wg|gre|auto|off'),
                ('Proxy','proxy proxy-test https proxy-mode auto|wg|gre|off'),
                ('Webhooks','hooks hooks-managed origin|edge|disable'),
                ('Maintenance','tools backup backups update')]:
                field(name,commands)
            return
        print('history [1|24|168] | traffic | services | backups | setup | update | install | code | finish | start | restart | stop | status | test | check | menu | ports | clients | client-port | tools | proxy | proxy-mode auto|wg|gre|off | proxy-test | https status|enable|disable | hooks | hooks-managed origin|edge|disable | audit | mode wg|gre|auto|off | enable | disable | backup')
        return
    if cmd=='_https-exit':
        require(os.geteuid()!=0,'Unprivileged exit required')
        import asyncio
        opt=json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'https.json').read_text())
        context(opt['config'])
        return asyncio.run(https_exit(opt))
    if cmd=='_serve':
        require(os.geteuid()!=0,'Worker requires an unprivileged user')
        import asyncio
        opt=json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'worker.json').read_text())
        context(opt['config'])
        return asyncio.run(worker(opt))
    require(os.geteuid()==0,'Use sudo')
    os.umask(0o077)
    for p in (D,RUN):
        p.mkdir(mode=0o700,exist_ok=True)
        require(not p.is_symlink() and p.stat().st_uid==0,'Unsafe directory '+str(p))
        p.chmod(0o700)
    if cmd=='_upgrade':
        context(json.loads((D/'config').read_text()))
        return apply_update()
    lock=(RUN/('lock' if cmd in ('up','down') else 'monitor.lock' if cmd=='monitor' else 'admin.lock')).open('a')
    try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        if cmd=='_health': return
        raise RuntimeError('Another HiTunnel operation is running. Close the other menu.')
    if cmd=='live-upgrade':
        context(json.loads(text(D/'config')))
        return live_upgrade()
    if cmd=='_batch': return unattended(json.load(sys.stdin))
    if cmd=='setup': return launch()
    if cmd=='install': return install()
    context(json.loads((D/'config').read_text()))
    ops={'https':https_command,'history':lambda:history(int(sys.argv[2]) if len(sys.argv)>2 else 24),'traffic':traffic,'services':connected,'backups':recovery,'proxy-mode':lambda:set_proxy_mode(sys.argv[2] if len(sys.argv)==3 else ''),'tools':tools_menu,'proxy':proxy_menu,'proxy-test':proxy_test,'hooks':hooks,'hooks-managed':dedicated_hooks,'audit':audit,'_health':health,'update':update,'up':setup,'down':down,'monitor':monitor,'menu':menu,'status':status,'code':token,'finish':finish,'start':start,'stop':stop,'restart':lambda:start(True),'check':lambda:print(verify()),'ports':edit,'clients':change_clients,'client-port':lambda:change_clients(True),'test':diagnose,'enable':lambda:boot(True),'disable':lambda:boot(False),'backup':backup,'mode':lambda:mode(sys.argv[2] if len(sys.argv)==3 else '')}
    require(cmd in ops,'See hitunnel help')
    ops[cmd]()

if __name__=='__main__':
    try: main()
    except (ValueError,RuntimeError,OSError,KeyError,sp.SubprocessError,EOFError,SyntaxError) as exc:
        sys.exit('HiTunnel: '+str(exc))
    except KeyboardInterrupt: sys.exit(130)
