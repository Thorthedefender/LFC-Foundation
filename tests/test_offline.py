from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
import os
from lfc_foundation.config import Config
from lfc_foundation.security import SecretValue
from lfc_foundation.values import new_id
from lfc_foundation.offline import (DeviceScope,OfflineLease,QueueOperation,SyncOutcome,EnvelopeCipher,
    EncryptedQueueStore,OfflineQueue,SyntheticSyncProvider,OfflineError,SyncUnavailable)


NOW=1000
CFG=Config(profile="test")


def lease(scope=None):
    return OfflineLease(new_id(),scope or DeviceScope(new_id(),new_id(),new_id(),new_id()),NOW-1,NOW+100,("reg.badge.checkin",))


def cipher():
    return EnvelopeCipher(SecretValue(os.urandom(32)))


class OfflineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.lease=lease()
        self.cipher=cipher()
        self.store=EncryptedQueueStore(CFG,self.root,self.lease,self.cipher)
        self.queue=OfflineQueue(self.store)
        self.provider=SyntheticSyncProvider(CFG)
        self.provider.register_lease(self.lease)
        self.resource=new_id();self.provider.register_resource(self.lease.scope,self.resource,0)

    def tearDown(self):self.temp.cleanup()

    def enqueue(self,revision=0):
        return self.queue.enqueue("reg.badge.checkin",self.resource,revision,now=NOW)

    def test_encrypted_at_rest_and_reopen(self):
        op=self.enqueue()
        raw=(self.root/"queue.lfc").read_bytes()
        self.assertNotIn(op.id.encode(),raw);self.assertNotIn(self.resource.encode(),raw)
        self.assertEqual((self.root/"queue.lfc").stat().st_mode & 0o777,0o600)
        reopened=OfflineQueue(EncryptedQueueStore(CFG,self.root,self.lease,self.cipher))
        self.assertEqual(reopened.snapshot(),(op,))
        with self.assertRaises(OfflineError): OfflineQueue(EncryptedQueueStore(CFG,self.root,self.lease,cipher()))
        with self.assertRaises(OfflineError): OfflineQueue(EncryptedQueueStore(CFG,self.root,lease(),self.cipher))

    def test_tamper_and_nonce_distinct(self):
        self.enqueue()
        p=self.root/"queue.lfc";raw=p.read_bytes()
        self.enqueue()
        new=p.read_bytes();self.assertNotEqual(raw[5:17],new[5:17])
        p.write_bytes(new[:-1]+bytes([new[-1]^1]))
        with self.assertRaises(OfflineError) as e:self.store.load()
        self.assertEqual(e.exception.code,"QUEUE_INTEGRITY")

    def test_unavailable_then_lost_reply_replays(self):
        op=self.enqueue()
        class Down:
            def apply(self,*a,**k):raise SyncUnavailable()
        self.assertEqual(self.queue.sync(Down(),now=NOW)["pending"],1)
        provider=self.provider
        class Lost:
            def apply(self,*a,**k):provider.apply(*a,**k);raise SyncUnavailable()
        self.assertEqual(self.queue.sync(Lost(),now=NOW)["pending"],1)
        self.assertEqual(provider.revision(self.lease.scope,self.resource),1)
        self.assertEqual(self.queue.sync(provider,now=NOW)["pending"],0)
        self.assertEqual(provider.revision(self.lease.scope,self.resource),1)
        out=self.queue.snapshot()[0]
        self.assertEqual((out.id,out.status,out.result_revision),(op.id,"confirmed",1))
        self.assertEqual(self.queue.sync(provider,now=NOW)["processed"],0)

    def test_conflict_and_provider_revocation(self):
        self.enqueue(revision=1)
        self.assertEqual(self.queue.sync(self.provider,now=NOW)["pending"],0)
        self.assertEqual(self.queue.snapshot()[0].status,"conflict")
        self.assertEqual(self.provider.revision(self.lease.scope,self.resource),0)
        self.enqueue()
        self.provider.revoke(self.lease.id)
        self.queue.sync(self.provider,now=NOW)
        self.assertEqual(self.queue.snapshot()[-1].result_code,"LEASE_REVOKED")
        self.assertEqual(self.provider.revision(self.lease.scope,self.resource),0)

    def test_expiry_and_unapproved_action(self):
        for args in [("reg.refund.execute",self.resource,0),("reg.badge.checkin",self.resource,-1)]:
            with self.assertRaises(OfflineError):self.queue.enqueue(*args,now=NOW)
        with self.assertRaises(OfflineError):self.queue.enqueue("reg.badge.checkin",self.resource,0,now=NOW+100)
        self.enqueue()
        self.assertEqual(self.queue.sync(self.provider,now=NOW+100)["code"],"LEASE_DENIED")
        self.assertEqual(self.queue.snapshot()[0].status,"pending")
        self.assertEqual(self.queue.sync(self.provider,now=NOW,revoked=True)["pending"],1)

    def test_stale_writer_and_immutable_history(self):
        other=OfflineQueue(self.store)
        op=self.enqueue()
        with self.assertRaises(OfflineError) as e:other.enqueue("reg.badge.checkin",self.resource,0,now=NOW)
        self.assertEqual(e.exception.code,"QUEUE_CONFLICT")
        rev,_=self.store.load()
        with self.assertRaises(OfflineError):self.store.save(rev,())
        with self.assertRaises(OfflineError):self.store.save(rev,(replace(op,expected_revision=9),))
        self.queue.sync(self.provider,now=NOW)
        rev,completed=self.store.load()
        with self.assertRaises(OfflineError):self.store.save(rev,(op,))
        self.assertEqual(completed[0].status,"confirmed")

    def test_wrong_scope_and_key_conflict(self):
        op=self.enqueue()
        first=self.provider.apply(self.lease,op,now=NOW)
        self.assertEqual(first.status,"confirmed")
        conflict=self.provider.apply(self.lease,replace(op,expected_revision=1),now=NOW)
        self.assertEqual(conflict.code,"KEY_CONFLICT")
        forged=replace(self.lease,scope=DeviceScope(new_id(),new_id(),new_id(),new_id()))
        self.assertEqual(self.provider.apply(forged,op,now=NOW).code,"LEASE_REVOKED")
        wrong_event=lease(DeviceScope(new_id(),new_id(),new_id(),new_id()))
        self.provider.register_lease(wrong_event)
        self.assertEqual(self.provider.apply(wrong_event,op,now=NOW).code,"RESOURCE_DENIED")

    def test_invalid_provider_confirmation_preserves_pending(self):
        op=self.enqueue()
        class Invalid:
            def apply(self,*a,**kw):return SyncOutcome(op.id,"confirmed","CONFIRMED",9)
        self.assertEqual(self.queue.sync(Invalid(),now=NOW)["code"],"SYNC_UNAVAILABLE")
        self.assertEqual(self.queue.snapshot()[0].status,"pending")

    def test_file_mode_and_symlink_denied(self):
        self.enqueue();p=self.root/"queue.lfc";p.chmod(0o644)
        with self.assertRaises(OfflineError):self.store.load()
        p.chmod(0o600);p.unlink()
        other=self.root/"other";other.write_bytes(b"fixture");other.chmod(0o600);p.symlink_to(other)
        with self.assertRaises(OfflineError):self.store.load()

    def test_bad_key_and_test_profile(self):
        with self.assertRaises(OfflineError):EnvelopeCipher(SecretValue(b"short"))
        with self.assertRaises(OfflineError):EncryptedQueueStore(Config(profile="production"),self.root,self.lease,self.cipher)
        with self.assertRaises(OfflineError):SyntheticSyncProvider(Config())
