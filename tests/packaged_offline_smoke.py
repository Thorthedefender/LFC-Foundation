import os,sys,tempfile
from pathlib import Path
if len(sys.argv)!=2:raise SystemExit("Expected package path.")
sys.path.insert(0,sys.argv[1])
from lfc_foundation.config import Config
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id
from lfc_foundation.offline import DeviceScope,OfflineLease,EnvelopeCipher,EncryptedQueueStore,OfflineQueue,SyntheticSyncProvider
c=Config(profile="test");s=DeviceScope(new_id(),new_id(),new_id(),new_id());l=OfflineLease(new_id(),s,1,100,("reg.badge.checkin",));rid=new_id()
with tempfile.TemporaryDirectory() as d:
    store=EncryptedQueueStore(c,Path(d),l,EnvelopeCipher(SecretValue(os.urandom(32))))
    q=OfflineQueue(store);q.enqueue("reg.badge.checkin",rid,0,now=2)
    p=SyntheticSyncProvider(c);p.register_lease(l);p.register_resource(s,rid,0)
    if q.sync(p,now=3)["pending"]!=0 or p.revision(s,rid)!=1:raise SystemExit("Packaged sync failure.")
print("Packaged encrypted offline sync fixture passed.")
