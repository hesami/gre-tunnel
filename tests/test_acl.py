import dualpath as d
from unittest.mock import patch
d.iran=True
d.c=dict(LOCAL_IP='192.0.2.1',REMOTE_IP='192.0.2.2')
old=d.rules([('tcp',18443,'192.0.2.3/32')])
new=d.rules([('tcp',18443,'192.0.2.4/32')])
with patch.object(d,'run') as call:
    d.replace_forward(old,new)
    assert call.call_count==2
    lines=call.call_args.kwargs['data']
    assert lines.count('-D FORWARD')==2 and lines.count('-I FORWARD')==2
    call.side_effect=['reqid 24731','']
    with patch('time.sleep'): d.wait_for_xfrm()
print('ACL and XFRM retry OK')
