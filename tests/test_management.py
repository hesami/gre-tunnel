from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch
import dualpath as d

with TemporaryDirectory() as tmp:
    d.D=Path(tmp)/'etc'
    d.D.mkdir()
    d.BACK=Path(tmp)/'backups'
    d.OLD=Path(tmp)/'old'
    d.iran=True
    d.run=lambda *a,**k:''
    d.active=lambda unit:False
    d.put(d.D/'ports','tcp 18001 192.0.2.1/32')
    d.put(d.D/'public','host')
    d.put(d.D/'peer','peer')
    def edit(action,*answers):
        with patch('builtins.input',side_effect=answers):
            d.edit(action=action)
    with patch.object(d,'backup'):
        edit('add','udp/18002','192.0.2.2','y')
        both=d.ports()
        assert both==[('tcp',18001,'192.0.2.1/32'),('udp',18002,'192.0.2.2/32')]
        edit('disable','tcp/18001','y')
        assert d.ports()==both[1:]
        edit('enable','tcp/18001','y')
        assert d.ports()==both
        with patch.object(d,'active',return_value=True),patch.object(d,'start',side_effect=[RuntimeError('failed'),None]):
            try: edit('disable','tcp/18001','y')
            except RuntimeError: pass
            else: raise AssertionError()
        assert d.ports()==both and d.text(d.D/'disabled-ports')=='# proxy-only'
        cfg=d.BACK/'20261230-123456-abcdef'/d.D.relative_to('/')
        cfg.mkdir(parents=True)
        for key in ('peer','public'): d.put(cfg/key,d.text(d.D/key))
        d.put(cfg/'ports',d.format_rows(both))
        edit('remove','udp/18002','y')
        assert d.ports()==both[:1]
        edit('restore','1','y')
        assert d.ports()==both
        d.put(cfg/'peer','other')
        try: edit('restore','1')
        except ValueError: pass
        else: raise AssertionError()
print('Port edits, rollback and scoped restore OK')
