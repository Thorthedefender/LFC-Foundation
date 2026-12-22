"""Actual fixed TLS listener probe for the four exact native test lanes."""
from http.client import HTTPSConnection
from hashlib import sha256
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.ecosystem.manifest import NATIVE
from lfc_foundation.ecosystem.native_p256 import verify_p256_receipt

def verify_offer_listener(server,ca,release):
    by={p["id"]:p for p in release["artifacts"]}
    fields=server.profile_fields()
    def fetch(path,headers=None,method="GET"):
        conn=HTTPSConnection("127.0.0.1",server.server_port,context=TlsClientPolicy(ca_file=ca).context(),timeout=5)
        try:
            conn.request(method,path,headers=headers or {})
            reply=conn.getresponse();body=reply.read(64*1024*1024+1)
            return reply.status,body
        finally:conn.close()
    for lane in NATIVE:
        row=by[lane]
        meta,raw=fetch("/development-test/"+lane+".offer.json")
        status,sig=fetch("/development-test/"+lane+".offer.p256")
        assert meta==status==200
        result=verify_p256_receipt(raw,sig,bytes.fromhex(fields["update_public_point"]),host_key_id=fields["update_host_key_id"],
            lane=lane,identity=row["native"]["identity"],platform=row["platform"],channel=fields["update_channel"],host_platform=fields["update_host_platform"],
            installed_version="0.1.0-dev.0",installed_sha256="0"*64,minimum_sequence=fields["update_sequence"])
        assert result["status"]=="update-available-test-only" and result["receipt"]["manifest_sha256"]==fields["update_manifest_sha256"]
        status,data=fetch("/development-test/"+row["name"])
        assert status==200 and len(data)==row["size"] and sha256(data).hexdigest()==row["sha256"]
    status,_=fetch("/development-test/manifest.json");assert status==404
    status,_=fetch("/development-test/../manifest.json");assert status==404
    status,_=fetch("/development-test/staff-windows.offer.json",{"Authorization":"Bearer forbidden"});assert status==400
    status,_=fetch("/development-test/staff-windows.offer.json",method="POST");assert status==405
    status,_=fetch("/development-test/staff-windows.offer.json",{"Range":"bytes=0-2"});assert status==400
    print("Actual fixed TLS native offer listener: four exact signed metadata and artifact lanes, credential/path/range/method denial.",flush=True)
