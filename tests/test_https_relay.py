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
