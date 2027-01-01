"""Exercise replay, ordering and bounded HTTPS relay buffers without network access."""
import asyncio
from unittest.mock import AsyncMock,patch
import dualpath as d

async def check():
    reader=asyncio.StreamReader()
    writer=AsyncMock()
    writes=[]
    writer.write=writes.append
    writer.close=lambda:None
    with patch.object(d,'connect_public',AsyncMock(return_value=(reader,writer))):
        session=d.HttpsSession(d.HTTPS_HOSTS[0])
        try:
            for i in (2,0,2,1,0):
                await session.exchange('put',i,0,bytes([i]))
            assert b''.join(writes)==bytes(range(3))
            reader.feed_data(b'a'*d.HTTPS_DOWNLOAD+b'b'*d.HTTPS_DOWNLOAD+b'end')
            reader.feed_eof()
            first=await session.exchange('block',0,0,b'')
            assert first==await session.exchange('block',0,0,b'')
            assert first[:2]==bytes([0,1])
            second=await session.exchange('block',d.HTTPS_DOWNLOAD,d.HTTPS_DOWNLOAD,b'')
            assert second[2:]==b'b'*d.HTTPS_DOWNLOAD
            assert await session.exchange('block',2*d.HTTPS_DOWNLOAD,2*d.HTTPS_DOWNLOAD,b'')==bytes([1,0])+b'end'
            assert len(session.buffer)==3
            for action,pos in [('block',0),('put',99)]:
                try: await session.exchange(action,pos,0,b'x')
                except ValueError: continue
                raise AssertionError('Invalid window accepted')
        finally: session.close()

asyncio.run(check())

async def adaptive_upload():
    source=asyncio.StreamReader()
    out=AsyncMock()
    out.write=lambda b: received.extend(b)
    out.close=lambda:None
    received=bytearray()
    with patch.object(d,'connect_public',AsyncMock(return_value=(source,out))):
        session=d.HttpsSession(d.HTTPS_HOSTS[0])
        try:
            relay=object.__new__(d.HttpsRelay)
            relay.rate=32
            missed=set()
            async def send(sid,action,pos,ack,data,errors):
                await asyncio.sleep(0 if pos%2048 else .001)
                if pos==0 and not missed:
                    missed.add(pos)
                    errors.append(1)
                    await session.exchange(action,pos,ack,data)
                    raise OSError('Lost acknowledgement')
                if len(data)>1024:
                    errors.append(1)
                    raise OSError('Payload too large')
                return await session.exchange(action,pos,ack,data)
            relay.request=send
            window=d.UploadWindow()
            window.width=2048
            payload=bytes(range(251))*1079
            for chunk in (payload[:104857],payload[104857:]):
                reader=asyncio.StreamReader()
                reader.feed_data(chunk)
                reader.feed_eof()
                await relay.upload('test',reader,window)
            assert window.position==len(payload)
            assert received==payload and not session.pending and window.retry_count>0
        finally: session.close()
    window=d.UploadWindow()
    for _ in range(8): window.sample(0,.15)
    assert window.width==2048 and window.workers==16
    window.sample(12,3)
    assert window.width==1024 and window.workers<16

asyncio.run(adaptive_upload())
print('HTTPS adaptive upload, lost acknowledgements and byte offsets verified')

def check_menu():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as tmp, patch.object(d,'UNIT',Path(tmp)), \
         patch.object(d,'D',Path(tmp)), patch.object(d,'iran',True,create=True), \
         patch.object(d,'options',return_value={'proxy':True}), patch.object(d,'proxy_mode',return_value='auto'), \
         patch.object(d,'service') as service, patch.object(d,'active',return_value=True), patch.object(d,'HttpsRelay'):
        d.put(d.D/'https.json',d.json.dumps({'token':'a'*64}))
        assert not d.https_enabled()
        d.https_switch(True)
        assert d.https_enabled()
        d.https_switch(False)
        assert not d.https_enabled()
        assert service.call_count==4
        d.put(d.UNIT/(d.WORKER+'.d')/'https.conf','admin settings')
        try: d.https_switch(True)
        except ValueError: pass
        else: raise AssertionError('Replaced an unmanaged override')

check_menu()

async def test_slow_part():
    # Deliver later parts while the first one is still awaiting its response.
    data=bytes(range(256))*1024
    reader=asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    relay=object.__new__(d.HttpsRelay)
    relay.rate=44
    window=d.UploadWindow()
    sent={}
    gate=asyncio.Event()
    async def send(sid,pos,part,errors):
        if pos==0: await asyncio.wait_for(gate.wait(),2)
        if pos>=8192: gate.set()
        assert pos not in sent and pos-window.position<=48*d.HTTPS_MAX_UPLOAD
        sent[pos]=part
    relay.send_part=send
    await relay.upload('test',reader,window)
    assert window.position==len(data)
    assert b''.join(sent[i] for i in sorted(sent))==data

async def check_failover():
    from unittest.mock import Mock
    header=b'CONNECT gitlab.com:443 HTTP/1.1\r\n\r\n'
    for reply in [b'',b'HTTP/1.1 502 Bad Gateway\r\n\r\n',b'HTTP/1.1 200 OK\r\n\r\n']:
        writer=Mock()
        writer.drain=AsyncMock()
        reader=asyncio.StreamReader()
        reader.feed_data(reply)
        reader.feed_eof()
        with patch.object(d,'peer_link',AsyncMock(return_value=(reader,writer))):
            try: result=await d.primary_connect({},header)
            except (OSError,asyncio.IncompleteReadError):
                assert b'200' not in reply
                writer.close.assert_called_once()
            else:
                assert b'200' in reply and result==(reader,writer,reply)
                writer.close.assert_not_called()
        writer.write.assert_called_once_with(header)

asyncio.run(test_slow_part())
asyncio.run(check_failover())

async def test_worker_fallback():
    import tempfile,os
    from pathlib import Path
    from unittest.mock import Mock
    header=b'CONNECT gitlab.com:443 HTTP/1.1\r\n\r\n'
    started=asyncio.Event()
    callbacks=[]
    async def monitor(route):
        route['active']='gre'
        started.set()
        await asyncio.Future()
    async def listen(fn,*a,**kw):
        callbacks.append(fn)
        return Mock(serve_forever=AsyncMock())
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)
        (path/'https.json').write_text('{}')
        state=path/'status'
        state.write_text('{"proxy_mode":"auto"}')
        fallback=AsyncMock()
        async def open_fallback(host,reader,writer):
            assert host=='gitlab.com'
            assert await reader.read()==b'untouched'
        fallback.serve.side_effect=open_fallback
        with patch.dict(os.environ,{'CREDENTIALS_DIRECTORY':tmp}), patch.object(d,'iran',True,create=True), \
             patch.object(d,'VIEW',state),patch.object(d,'HttpsRelay',return_value=fallback), \
             patch.object(d,'monitor_proxy',monitor),patch.object(asyncio,'start_server',listen), \
             patch.object(d,'peer_link',AsyncMock(side_effect=ConnectionRefusedError)) as dial:
            task=asyncio.create_task(d.worker({'proxy':True}))
            await asyncio.wait_for(started.wait(),2)
            try:
                for mode in ('auto','auto','wg','off'):
                    state.write_text(d.json.dumps({'proxy_mode':mode}))
                    r=asyncio.StreamReader()
                    r.feed_data(header+b'untouched')
                    r.feed_eof()
                    await callbacks[0](r,Mock())
                assert fallback.serve.await_count==2
                assert dial.await_count==3
            finally:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)

asyncio.run(test_worker_fallback())

async def test_download_recovery():
    width=d.HTTPS_DOWNLOAD
    body=bytes(i%251 for i in range(19*width+57))
    for missing in (0,width,5*width,19*width,None):
        relay=object.__new__(d.HttpsRelay)
        received=bytearray()
        writer=AsyncMock()
        writer.write=received.extend
        calls=[]
        async def receive(sid,action,pos,ack):
            assert ack<=len(received) and ack<=pos<=len(body)
            calls.append((action,pos))
            if action=='block' and pos==missing: raise OSError()
            if pos==width: await asyncio.sleep(.01)
            n=width if action=='block' else d.HTTPS_PART
            data=body[pos:pos+n]
            left=len(body)-pos-len(data)
            return bytes([int(not left),min(7,left//n)])+data
        relay.request=receive
        await asyncio.wait_for(relay.download('sid',writer),2)
        assert received==body
        assert len(set(calls))==len(calls)
        if missing==width: assert calls.count(('get',width))==1

asyncio.run(test_download_recovery())

async def test_download_cancel():
    relay=object.__new__(d.HttpsRelay)
    writer=AsyncMock()
    writer.write=lambda data: None
    active=set()
    ready=asyncio.Event()
    async def receive(sid,action,pos,ack):
        if not pos: return bytes([0,7])+bytes(d.HTTPS_DOWNLOAD)
        active.add(pos)
        if len(active)==7: ready.set()
        try: await asyncio.Event().wait()
        finally: active.remove(pos)
    relay.request=receive
    task=asyncio.create_task(relay.download('sid',writer))
    await asyncio.wait_for(ready.wait(),2)
    task.cancel()
    await asyncio.gather(task,return_exceptions=True)
    assert task.cancelled() and not active

asyncio.run(test_download_cancel())

def test_cdn():
    token='a'*64
    sender=d.RelayEnvelope(token)
    receiver=d.RelayEnvelope(token)
    meta='b'*32+' push 0 0'
    data=bytes(range(256))*8
    header,packet=sender.pack(meta,data)
    assert token.encode() not in packet and meta.encode() not in packet
    assert receiver.unpack(packet)==(header,meta,data)
    other,second=sender.pack(meta,data)
    for bad in (packet,second[:-1]+bytes([second[-1]^1]),second[:20]):
        try: receiver.unpack(bad)
        except ValueError: pass
        else: raise AssertionError('Accepted replay or forgery')
    with patch.object(d.time,'time',return_value=d.time.time()+35):
        try: receiver.unpack(second)
        except ValueError: pass
        else: raise AssertionError('Accepted stale request')
    reply=receiver.reply(header,data)
    assert sender.verify(header,reply)==data
    for key,body in [(other,reply),(header,reply[:-1])]:
        try: sender.verify(key,body)
        except OSError: pass
        else: raise AssertionError('Accepted invalid response')
    routes=d.RelayRoutes(['1.1.1.1'])
    routes.sample(None,0,0,True)
    assert routes.choose(None)=='1.1.1.1'
    routes.sample('1.1.1.1',0,0,True)
    assert routes.choose('1.1.1.1') is None

test_cdn()

async def test_alternate_push():
    relay=object.__new__(d.HttpsRelay)
    relay.routes=d.RelayRoutes(['1.1.1.1'])
    relay.routes.cost[None]=1
    relay.next_start=0
    relay.rate=56
    relay.slots=asyncio.Semaphore(1)
    relay.reuse=False
    relay.pool=False
    relay.edge_ctx=relay.ctx=None
    relay.cdn='cdn.example'
    errors=[]
    with patch.dict(d.c,REMOTE_IP='192.0.2.1'),patch.object(asyncio,'open_connection',AsyncMock(side_effect=OSError)) as dial:
        try: await relay.request('0'*32,'push',0,0,b'x'*2048,errors)
        except OSError: pass
        else: raise AssertionError('missing failure')
        assert [a.args[0] for a in dial.await_args_list]==['1.1.1.1','192.0.2.1']
        assert len(errors)==2

asyncio.run(test_alternate_push())

async def test_repairs():
    source=asyncio.StreamReader()
    received=bytearray()
    out=AsyncMock()
    out.write=received.extend
    out.close=lambda:None
    with patch.object(d,'connect_public',AsyncMock(return_value=(source,out))):
        session=d.HttpsSession('example.org')
        try:
            relay=object.__new__(d.HttpsRelay)
            relay.fec=True
            relay.rate=56
            calls={}
            async def send(sid,action,pos,index,data,errors):
                if action=='shard':
                    calls[pos,index]=calls.get((pos,index),0)+1
                    if index in losses and calls[pos,index]==1:
                        errors.append(1)
                        raise OSError('dropped')
                    await asyncio.sleep(.001 if index==0 else 0)
                return await session.exchange(action,pos,index,data)
            relay.request=send
            expected=bytearray()
            for losses in [{i} for i in range(6)]+[{0,2},{1,3,5}]:
                data=d.os.urandom(5*2048)
                pos=len(expected)
                expected.extend(data)
                await relay.send_group('id',pos,data,[])
                assert received==expected
                assert await session.exchange('shard',pos,0,data[:2048])==b'1'
                if len(losses)==1: assert all(calls[pos,i]==1 for i in range(6))
            window=d.UploadWindow()
            window.position=len(expected)
            window.sample(1,.3)
            losses={2}
            reader=asyncio.StreamReader()
            payload=d.os.urandom(300117)
            expected.extend(payload)
            reader.feed_data(payload)
            reader.feed_eof()
            await asyncio.wait_for(relay.upload('id',reader,window),5)
            assert received==expected and not session.groups and not session.pending
            assert window.retry_count>1 and window.position==len(expected)
        finally: session.close()

async def test_edge_pool():
    from unittest.mock import Mock
    relay=object.__new__(d.HttpsRelay)
    relay.idle={}
    relay.cooldown={}
    r=asyncio.StreamReader()
    w=Mock()
    w.is_closing.return_value=False
    relay.release('a',r,w)
    assert relay.acquire('b') is None and relay.acquire(None) is None
    assert relay.acquire('a')==(r,w)
    relay.release('a',r,w)
    relay.quarantine('a')
    assert not relay.idle and w.close.called
    relay.release('a',r,w)
    assert not relay.idle

asyncio.run(test_repairs())
asyncio.run(test_edge_pool())
