"""Local relay integration without privileged sockets or external network calls."""
import asyncio, base64, json, tempfile
from pathlib import Path
from unittest.mock import patch
import dualpath as d

def refused(fn,*args):
    try: fn(*args)
    except ValueError: return
    raise AssertionError('Unexpected acceptance')

d.context(dict(ROLE='iran',LOCAL_IP='192.0.2.1',REMOTE_IP='192.0.2.2'))
for address in ('127.0.0.1','10.0.0.5','169.254.169.254','100.64.0.1','168.63.129.16','224.0.0.1','0.0.0.0'):
    refused(d.public_ip,address)
assert d.proxy_request(b'CONNECT api.telegram.org:443 HTTP/1.1\r\n\r\n')==('api.telegram.org',443,b'')
for request in ('CONNECT github.com:22','POST http://example.org/','GET http://example.org:23/'):
    refused(d.proxy_request,(request+' HTTP/1.1\r\n\r\n').encode())
host,port,data=d.proxy_request(b'GET http://example.org/file HTTP/1.1\r\nHost: fake\r\nRange: bytes=10-\r\nProxy-Authorization: secret\r\n\r\n')
assert (host,port)==('example.org',80) and b'Host: example.org' in data and b'Range:' in data and b'secret' not in data
refused(d.managed_file,'../../malicious.service')

async def loopback():
    listeners={}
    start=asyncio.start_server
    connect=asyncio.open_connection
    async def listen(callback,host,port,**kwargs):
        listeners[host,port]=await start(callback,'127.0.0.1',0,**kwargs)
        return listeners[host,port]
    async def dial(host,port,**kwargs):
        if 'local_addr' in kwargs: host=kwargs['local_addr'][0]
        if (host,port) not in listeners: raise ConnectionRefusedError
        return await connect('127.0.0.1',listeners[host,port].sockets[0].getsockname()[1])
    async def echo(r,w):
        while chunk:=await r.read(8192):
            w.write(chunk)
            await w.drain()
        w.close()
    await listen(echo,'127.0.0.1',18080)
    async def destination(host,port):
        assert (host,port)==('github.com',443)
        return await dial('127.0.0.1',18080)
    async def exchange(port,data):
        r,w=await dial('127.0.0.1',port)
        w.write(data)
        w.write_eof()
        reply=await asyncio.wait_for(r.read(),3)
        w.close()
        return reply
    def address(k,peer=False):
        if peer: return '127.0.0.1'
        return '127.0.0.2' if k=='wg' else '127.0.0.3'
    with patch.object(d,'addr',address),patch.object(asyncio,'start_server',listen),patch.object(asyncio,'open_connection',dial),patch.object(d,'connect_public',destination):
        d.put(d.VIEW,json.dumps(dict(active='gre',mode='auto')))
        d.iran=False
        exit_task=asyncio.create_task(d.worker(dict(proxy=True,hooks=True)))
        while ('127.0.0.1',19443) not in listeners: await asyncio.sleep(.001)
        d.iran=True
        settings=dict(proxy=True,hooks=18080,dashboard='password')
        entry_task=asyncio.create_task(d.worker(settings))
        while ('127.0.0.1',18787) not in listeners: await asyncio.sleep(.001)
        try:
            data=b'CONNECT github.com:443 HTTP/1.1\r\n\r\nhello'
            assert await exchange(13128,data)==b'HTTP/1.1 200 Connection Established\r\n\r\nhello'
            d.put(d.VIEW,json.dumps(dict(active='off',mode='off',proxy_mode='auto')))
            listeners.pop(('127.0.0.2',13129)).close()
            assert await exchange(13128,data)==b'HTTP/1.1 200 Connection Established\r\n\r\nhello'
            d.put(d.VIEW,json.dumps(dict(active='gre',mode='auto')))
            payload=b'POST /hooks/gitlab HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc'
            assert await exchange(19443,payload)==payload
            d.put(d.VIEW,json.dumps(dict(active='off',mode='off',proxy_mode='auto')))
            d.iran=False  # peer_link runs on the exit host
            try: assert await exchange(19443,payload)==b''
            except ConnectionResetError: pass
            settings['independent_hooks']=True
            listeners.pop(('127.0.0.2',19444)).close()
            assert await exchange(19443,payload)==payload
            d.iran=True
            assert b'401 Unauthorized' in await exchange(18787,b'GET / HTTP/1.1\r\n\r\n')
            auth=base64.b64encode(b'admin:password')
            assert b'200 OK' in await exchange(18787,b'GET / HTTP/1.1\r\nAuthorization: Basic '+auth+b'\r\n\r\n')
        finally:
            for task in (exit_task,entry_task): task.cancel()
            await asyncio.gather(exit_task,entry_task,return_exceptions=True)
            for listener in listeners.values(): listener.close()
        d.put(d.VIEW,json.dumps(dict(active='off',mode='off')))
        try: await d.peer_link(13129)
        except ValueError: pass
        else: raise AssertionError('Off mode ignored')

with tempfile.TemporaryDirectory() as tmp:
    d.D=d.UNIT=Path(tmp)
    d.SW=d.D/'ike'
    d.VIEW=d.D/'view'
    d.OLD=d.D/'old'
    d.run=lambda *a,**kw:''
    rows=d.make_rows(['tcp/8000:8100'],['192.0.2.10/32'])
    assert len(rows)==101
    assert d.ports(d.format_rows(d.make_rows(['none'],[])))==[]
    refused(d.ports,'')
    assert 'Proxy::example.com "DIRECT"' in d.managed_file('apt','example.com')[1]
    refused(d.managed_file,'apt','bad;host')
    assert '::1,example.com' in d.managed_file('docker.service','example.com')[1]
    d.RUN=d.D
    refused(d.make_rows,['udp/51870:51872'],['192.0.2.10/32'])
    d.put(d.D/'worker.json',json.dumps(dict(proxy=True,uids=[0,1000],hooks=18080)))
    policy=d.rules(rows[:1])
    assert any('13128' in v and '1000' in v for _,_,v in policy)
    assert any('19444' in v and 'dp-wg' in v and 'ACCEPT' in v for _,_,v in policy)
    assert not any('13129' in v and 'ACCEPT' in v for _,_,v in policy)
    d.run=lambda *a,**kw:'loaded' if 'LoadState' in a else ''
    d.active=lambda unit: unit==d.WORKER
    d.service=lambda *args:None
    d.put(d.D/'mode','off')
    d.set_proxy_mode('auto')
    assert json.loads(d.text(d.VIEW))['proxy_mode']=='auto'
    d.integrate('gitlab-runner.service',True)
    refused(d.set_proxy_mode,'off')
    refused(d.stop)
    file,_=d.managed_file('gitlab-runner.service')
    assert 'HTTPS_PROXY='+d.PROXY in d.text(file)
    d.integrate('gitlab-runner.service',False)
    assert not file.exists()
    d.put(file,'custom')
    refused(d.integrate,'gitlab-runner.service',True)
    assert d.text(file)=='custom'
    asyncio.run(asyncio.wait_for(loopback(),8))
print('Private proxy, webhook, dashboard and integration checks passed')
