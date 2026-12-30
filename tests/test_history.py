import io,tempfile
from contextlib import redirect_stdout
from unittest.mock import patch
from pathlib import Path
import dualpath as d
d.iran=True
with tempfile.TemporaryDirectory() as tmp:
    d.HISTORY=Path(tmp)
    now=1800000000
    scores={'wg':42,'gre':None}
    data={'wg':[40,42,44,46],'gre':None}
    d.save_quality(now-9*86400,'wg',scores,data)
    d.save_quality(now,'wg',scores,data)
    assert len(list(d.HISTORY.iterdir()))==1
    with patch('time.time',return_value=now),redirect_stdout(io.StringIO()) as buf:
        d.history()
    assert '20.0%' in buf.getvalue() and '43.0' in buf.getvalue()
    with patch.object(d,'run',return_value='5 packets transmitted, 0 received'):
        assert d.collect_quality('wg',[])==(None,[])
    with patch.object(d,'installed',return_value=False):
        assert d.collect_quality('gre',[])==(None,None)
print('Quality history OK')
