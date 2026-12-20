#!/usr/bin/python3 -I
"""DualPath 2 | Ubuntu IPv4 | python3 -I dualpath.py setup
Run on the exit host first, then Iran. Requires an exclusive
charon-systemd instance. Do not send pairing codes or private files to others.
"""
import base64, fcntl, getpass, ipaddress as ip, json, os, re, secrets, shutil
import socket, subprocess as sp, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
VERSION='2.0.0'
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
BACK=Path('/root/dualpath-backups')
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
    return input(question+' [y/N] ').strip().lower()=='y'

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
    require(rows,'No ports configured')
    return sorted(set(rows))

def ports(raw=None):
    reserved={2053,2096,3128,41820,51871,8787,4500}
    reserved.update(map(int,re.findall(r'(?m)^(?:PROXY_PORT|WEB_PORT|ENC_UDP_PORT)="(\d+)"$',text(OLD/'gre.conf'))))
    if shutil.which('sshd'):
        reserved.update(int(s.split()[1]) for s in run('sshd','-T').splitlines() if s.startswith('port '))
    for line in run('ss','-H','-lntup').splitlines():
        if re.search(r'"(?:x-ui|sshd|sshd-session)"',line):
            reserved.add(int(line.split()[4].rsplit(':',1)[1]))
    return parse(text(D/'ports') if raw is None else raw,text(OLD/'ports.list'),reserved)

def format_rows(rows):
    return '\n'.join(f'{proto} {p} {src}' for proto,p,src in rows)

def specs(rows):
    return sorted(set(f'{proto}/{p}' for proto,p,_ in rows))

def make_rows(items,sources):
    lines=[]
    for item in items:
        require(re.fullmatch('(tcp|udp)/[0-9]{1,5}',item),'Example: tcp/18443,udp/20000')
        for src in sources:
            lines.append(item.replace('/',' ')+' '+src)
    return ports('\n'.join(lines))

def get_sources():
    s=input('Allowed client IPv4 or CIDRs, comma separated: ').strip()
    sources=[str(ip.IPv4Network(v.strip())) for v in s.split(',')]
    if '0.0.0.0/0' in sources:
        require(yes('Allow access from ALL IPv4 addresses?'),'Canceled')
    return sources

def token():
    require(sys.stdout.isatty(),'Use a private interactive SSH terminal')
    obj=[c['ROLE'],c['LOCAL_IP'],c['REMOTE_IP'],text(D/'public'),specs(ports())]
    if iran:
        require(SW.exists(),'Pair Iran first')
        print('SECRET return code. Paste only on Outside. Clear clipboard afterward.')
        obj.extend([text(D/'peer'),text(D/'psk')])
    else:
        print('Public setup code for Iran:')
    print('DP1.'+base64.urlsafe_b64encode(json.dumps(obj).encode()).decode())

def receive(private=False):
    require(sys.stdin.isatty(),'SSH terminal required')
    s=(getpass.getpass('Paste SECRET return code from Iran (hidden): ') if private else input('Paste public code from Outside: ')).strip()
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
            print('Existing pairing, keys and ports kept.')
            return
        if not iran: return
    role='2' if iran else input('Role: 1 Outside, 2 Iran [1]: ').strip() or '1'
    require(role in ('1','2'),'Choose 1 or 2')
    if role=='2':
        _,remote,local,pub,items=receive()
        new=dict(ROLE='iran',LOCAL_IP=local,REMOTE_IP=remote)
        require(not c or c==new,'Pairing endpoint mismatch')
        context(new)
        validate_local()
        print('Outside:',remote,'Ports:',items)
        rows=make_rows(items,get_sources())
        require(yes('Trust these endpoints and forward only these application ports?'),'Canceled')
        put(D/'config',json.dumps(c))
        keys()
        provision_secret=text(D/'psk')
        put(D/'ports',format_rows(rows))
        put(D/'mode','wg')
        provision(pub,provision_secret)
    else:
        print('Local IPv4 addresses:',sorted(local_ip()))
        ips=sorted(local_ip())
        if len(ips)==1:
            local=input('Exit IPv4 ['+ips[0]+']: ').strip() or ips[0]
        else: local=input('Exit public IPv4: ').strip()
        remote=input('Iran public IPv4: ').strip()
        context(dict(ROLE='turkey',LOCAL_IP=local,REMOTE_IP=remote))
        validate_local()
        items=input('Application ports only, e.g. tcp/18443,udp/20000: ').lower().replace(' ','').split(',')
        rows=make_rows(items,['192.0.2.25/32'])
        print('Only tunnel peers can use these inbound rules. Source ACL is enforced in Iran.')
        put(D/'ports',format_rows(rows))
        put(D/'mode','wg')
        keys()
        put(D/'config',json.dumps(c))

def finish():
    require(not iran and not SW.exists(),'Only for unpaired Outside')
    _,remote,local,pub,items,peer,secret=receive(True)
    require((local,remote,peer,items)==(c['LOCAL_IP'],c['REMOTE_IP'],text(D/'public'),specs(ports())),'Return code does not match this host and port list')
    provision(pub,secret)
    print('Paired successfully.')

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
    for port in (500,4500,51871):
        f('INPUT',f'-s {R} -d {L} -p udp --dport {port} -j ACCEPT')
        f('INPUT',f'-d {L} -p udp --dport {port} -j DROP')
    f('INPUT',f'-p gre -s {b} -d {a} -m policy --dir in --pol ipsec --reqid 24731 -j ACCEPT')
    f('INPUT',f'-p gre -d {a} -j DROP')
    f('OUTPUT',f'-p gre -s {a} -m policy --dir out --pol none -j DROP')
    for k in NAMES:
        dev=DEV[k]; x,y=addr(k),addr(k,True)
        base=f'-i {dev} -s {y} -d {x}'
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
    require(not re.search(r'\breqid 24731\b',run('ip','xfrm','state','list','nokeys')),'XFRM reqid conflict')
    require(not any('dualpath4' in ipt(t,'-S') for t in ('filter','mangle','nat')),'Stale rules')
    require(not run('ss','-H','-lun','sport','=',':51871'),'UDP 51871 already in use')
    changing=iran and text(FWD)!='1'
    if iran:
        for proto,p,src in rows:
            require(not run('ss','-H','-ln'+('t' if proto=='tcp' else 'u'),'sport','=',':'+str(p)),'Local listener on port '+str(p))
        if changing:
            require(text(D/'forward-consent')=='yes','IPv4 forwarding disabled. Run dualpath install on Iran.')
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
        run('wg','set','dp-wg','private-key','/dev/stdin','listen-port','51871','peer',text(D/'peer'),'allowed-ips',addr('wg',True)+'/32','endpoint',c['REMOTE_IP']+':51871','persistent-keepalive','25',data=(D/'private').read_text())
        run('ip','tunnel','add','dp-gre','mode','gre','local',addr('outer'),'remote',addr('outer',True),'ttl','64')
        for k in NAMES:
            if Path('/proc/sys/net/ipv6/conf',DEV[k],'disable_ipv6').exists():
                run('sysctl','-qw','net.ipv6.conf.'+DEV[k]+'.disable_ipv6=1')
            run('ip','addr','add',addr(k)+'/30','dev',DEV[k])
            run('ip','link','set',DEV[k],'mtu','1360','up')
        load_ike()
        if iran: select('off',rows)
    except BaseException:
        down()
        raise

def down():
    if not (RUN/'owned').exists(): return
    if iran and 'DP_PICK' in ipt('nat','-S'): select('off',[])
    for d in DEV.values():
        if Path('/sys/class/net',d).exists(): run('ip','link','del',d)
    run('ip','addr','del',addr('outer')+'/32','dev','lo',check=False)
    run('swanctl','--terminate','--ike','dualpath','--timeout','3',check=False)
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
def measure(k,rows):
    if k=='gre' and not installed(): return None
    dest=addr(k,True)
    out=run('ping','-4','-n','-I',DEV[k],'-c','5','-i','0.4','-W','1','-w','5',dest,check=False)
    samples=[float(x) for x in re.findall(r'time[=<]([0-9.]+) ms',out)]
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
            scores=dict(zip(NAMES,pool.map(lambda k:measure(k,rows),NAMES))) if mode=='auto' else dict.fromkeys(NAMES)
            active=(RUN/'active').read_text().strip()
            now=time.monotonic()
            new=picker.choose(active,scores,mode,now)
            if new=='gre' and not installed(): new='off'
            if mode!='off' and now-last_retry>120 and not installed():
                last_retry=now
                run('swanctl','--initiate','--child','dp-child','--timeout','3',check=False)
            if new!=active:
                select(new,rows)
                picker.changed(now)
                print('new flows:',active,'->',new,'scores',scores,flush=True)
            put(RUN/'status',json.dumps(dict(time_utc=time.strftime('%FT%TZ',time.gmtime()),mode=mode,new_flows=new,scores=scores)))
            time.sleep(10)

MAIN_UNIT="""[Unit]
Description=DualPath IPv4 interfaces
After=network-online.target strongswan.service gre-manager.service docker.service ufw.service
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
Description=DualPath new-flow selector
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
    dest=BACK/(time.strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(3))
    dest.mkdir(parents=True,mode=0o700)
    for p in (BIN,UNIT/BASE,UNIT/MON,LOCAL,D):
        if p.exists():
            target=dest/p.relative_to('/')
            target.parent.mkdir(parents=True,exist_ok=True)
            if p.is_dir(): shutil.copytree(p,target,symlinks=True)
            else: shutil.copy2(p,target)
    print('Root-only backup (contains keys):',dest)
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
    put(D/'mode','wg')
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
    print('Use only with dedicated strongSwan. Ports UDP 500,4500,51871. Direct IPv4 and Xray host required.')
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
    put(UNIT/BASE,MAIN_UNIT,0o644)
    put(UNIT/MON,MON_UNIT,0o644)
    service('daemon-reload')
    if iran and text(FWD)!='1' and not (RUN/'forward').exists():
        require(batch is not None or yes('Enable IPv4 forwarding while active and block unrelated transit on this non-router?'),'Not started. Re-run install to finish.')
        put(D/'forward-consent','yes')
    print('Installed',VERSION,'|',c['ROLE'])
    if batch is not None: return
    if not SW.exists() or (iran and not existing):
        token()
    if 'setup' in sys.argv: return
    if not iran and not SW.exists():
        print('Install on Iran next. Then run dualpath finish here.')
    elif iran and not existing:
        print('Run dualpath finish on Outside, then dualpath start on Outside and Iran in order.')
    else:
        print('Use dualpath menu. Existing services adopt updated code on next restart.')
        if iran: print('To repeat secret return code: dualpath code')
    print('Backup:',dest)

def status():
    print('DualPath',VERSION,c['ROLE'],'| service:',run('systemctl','is-active',BASE,check=False))
    print('Ports:',text(D/'ports') if iran else text(D/'ports').splitlines())
    if iran:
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
    print('Started. Check dualpath status after 20 seconds.')

def stop():
    if iran: service('stop',MON)
    service('stop',BASE)
    if (RUN/'owned').exists(): run(str(BIN),'down',timeout=130)
    print('Stopped. Configuration kept.')

def edit(acl=False):
    rows=ports()
    if acl:
        require(iran,'Client IP rules are managed on Iran')
        items=specs(rows)
    else:
        print('Current:',','.join(specs(rows)))
        items=input('Complete replacement list, e.g. tcp/18443,udp/20000: ').lower().replace(' ','').split(',')
    new=make_rows(items,get_sources() if iran else ['192.0.2.25/32'])
    print('New rules (Iran enforces client addresses):\n'+format_rows(new))
    require(yes('Save and restart DualPath if active? Brief interruption possible.'),'Canceled')
    previous=text(D/'ports')
    backup()
    running=active(BASE)
    put(D/'ports',format_rows(new))
    if running:
        try: start(True)
        except Exception:
            put(D/'ports',previous)
            print('Previous ports restored. Trying previous settings.')
            start(True)
            raise

def mode(value):
    require(iran and value in MODES,'On Iran: mode wg|auto|gre|off')
    put(D/'mode',value)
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
        if k=='gre' and not installed():
            print('GRE skipped: missing IPsec SA')
            continue
        print(k,run('ping','-n','-q','-I',DEV[k],'-c','8','-i','0.3','-W','1',addr(k,True),check=False))
        if iran: print('Pilot score (lower is better, None = unavailable):',measure(k,rows))
    print('No bandwidth test performed.')

REPO='hesami/gre-tunnel'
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
        print('No newer stable release available.'); return None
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
    put(UNIT/BASE,MAIN_UNIT,0o644)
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
        print('Update failed. Restoring saved program and service files.')
        for f,m in ((BIN,0o755),(UNIT/BASE,0o644),(UNIT/MON,0o644)):
            put(f,(dest/f.relative_to('/')).read_text(),m)
        service('daemon-reload')
        resume()
        raise
    print('Updated to',version,'| run dualpath to open the new menu.')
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
        print('Keep this terminal open. Run the same installer on Iran and paste its return code here.')
        finish()
    elif iran and not was_paired:
        print('Paste the secret code above on the exit server. It will start automatically.')
    verify()
    start(active(BASE))
    if iran: wait_monitor()
    boot(True)
    print('Services enabled for boot. Run dualpath to manage this host.')
    status()

def view_log():
    print(run('journalctl','-u',BASE,'-u',MON,'-n','25','--no-pager',check=False))

def menu():
    while True:
        role='IRAN  /  ENTRY' if iran else 'EXIT  /  OUTSIDE'
        print('\n  DualPath',VERSION,' | ',role,' | ',run('systemctl','is-active',BASE,check=False))
        print('  Peer:',c['REMOTE_IP'],' | Application ports:', ', '.join('/'.join(x.split()[:2]) for x in text(D/'ports').splitlines()))
        print('  1  Status and boot state      2  Start')
        print('  3  Stop                       4  Restart')
        print('  5  Test both paths            6  Application ports')
        print('  7  Enable at boot             8  Disable at boot')
        print('  9  Backup                     l  Recent logs')
        print('  u  Update from GitHub         0  Exit')
        if iran:
            print('  Client routing | mode:',text(D/'mode'),' | current:',text(RUN/'active') or '-')
            print('  a  Auto    w  WireGuard    g  GRE/IPsec    o  No new flows')
            print('  i  Change allowed client IPs')
        else:
            print('  Forwarding decisions are managed on the Iran server.')
            if not SW.exists(): print('  f  Finish pairing             c  Show public code')
        val=input('  Choose > ').lower().strip()
        if val=='0': return
        try:
            controls={'1':status,'2':start,'3':stop,'4':lambda:start(True),'5':diagnose,'6':edit,'7':lambda:boot(True),'8':lambda:boot(False),'9':backup,'l':view_log,'u':update}
            if iran: controls['i']=lambda:edit(True)
            elif not SW.exists(): controls.update(f=finish,c=token)
            if iran and val in ('a','w','g','o'): mode(dict(a='auto',w='wg',g='gre',o='off')[val])
            elif val in controls:
                if val not in ('3','4') or yes('Brief interruption. Continue?'): controls[val]()
            else: print('Unknown option.')
        except (ValueError,OSError,RuntimeError,sp.SubprocessError,KeyError,SyntaxError) as err: print('Error:',err)

def main():
    cmd=sys.argv[1] if len(sys.argv)>1 else ('menu' if Path(__file__).resolve()==BIN else 'install')
    if cmd in ('--version','version'):
        print('DualPath',VERSION)
        return
    if cmd in ('-h','--help','help'):
        print(__doc__)
        print('setup | update | install | code | finish | start | restart | stop | status | test | check | menu | ports | clients | mode wg|gre|auto|off | enable | disable | backup')
        return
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
    except BlockingIOError: raise RuntimeError('Another DualPath operation is running. Close the other menu.')
    if cmd=='_batch': return unattended(json.load(sys.stdin))
    if cmd=='setup': return launch()
    if cmd=='install': return install()
    context(json.loads((D/'config').read_text()))
    ops={'update':update,'up':setup,'down':down,'monitor':monitor,'menu':menu,'status':status,'code':token,'finish':finish,'start':start,'stop':stop,'restart':lambda:start(True),'check':lambda:print(verify()),'ports':edit,'clients':lambda:edit(True),'test':diagnose,'enable':lambda:boot(True),'disable':lambda:boot(False),'backup':backup,'mode':lambda:mode(sys.argv[2] if len(sys.argv)==3 else '')}
    require(cmd in ops,'See dualpath help')
    ops[cmd]()

if __name__=='__main__':
    try: main()
    except (ValueError,RuntimeError,OSError,KeyError,sp.SubprocessError,EOFError,SyntaxError) as exc:
        sys.exit('DualPath: '+str(exc))
    except KeyboardInterrupt: sys.exit(130)
