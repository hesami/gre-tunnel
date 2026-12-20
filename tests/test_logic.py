import dualpath as d
p=d.Picker()
def choice(x,y,a='wg',t=100): return p.choose(a,dict(wg=x,gre=y),'auto',t)
assert choice(40,60,'off')=='wg'
assert [choice(100,40) for _ in range(3)]==['wg','wg','gre']
p.changed(100)
assert all(choice(40,100,'gre',125)=='gre' for _ in range(5))
assert choice(40,100,'gre',191)=='wg'
p.changed(191)
assert choice(None,50)=='wg' and choice(None,50)=='gre'
assert choice(None,None)=='off'
assert p.choose('wg',{},'gre',10)=='gre'
assert p.choose('wg',{},'off',10)=='off'
rows=d.parse('tcp 18443 192.0.2.0/24\nudp 18443 192.0.2.0/24','443',set())
for raw in ['tcp 18443 0.0.0.0/0','udp 51871 0.0.0.0/0','tcp 22 0.0.0.0/0','tcp 1234 hostname','icmp 1234 0.0.0.0/0']:
    try: d.parse(raw,'18000:19000',{51871})
    except ValueError: pass
    else: raise AssertionError(raw)
d.c={'LOCAL_IP':'192.0.2.10','REMOTE_IP':'192.0.2.11'}
for d.iran in [True,False]:
    rules=d.rules(rows)
    assert any('none' in v for t,ch,v in rules)
    assert any('DP_PICK' in v for t,ch,v in rules)==d.iran
    assert d.addr('wg',True)!=d.addr('wg')
    assert len(set(str(x) for x in rules))==len(rules)
print('Tests passed')
import tempfile, pathlib
with tempfile.TemporaryDirectory() as tmp:
    d.RUN=pathlib.Path(tmp)
    captured=[]
    d.run=lambda *args,**kw: captured.append(kw['data'])
    for path in ['wg','gre','off']:
        d.select(path,rows)
        assert captured[-1].count('DNAT')==(0 if path=='off' else 2)
        assert ('192.0.2.0/24' in captured[-1])==(path!='off')
        assert captured[-1].endswith('COMMIT\n')
d.run=lambda *args,**kw:'time=50.2 ms\n'*5
assert d.measure('wg',[])==50.2
d.run=lambda *args,**kw:'time=50.2 ms\n'*2
assert d.measure('wg',[]) is None
print('DNAT and sample tests passed')
