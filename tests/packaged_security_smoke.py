import sys,ssl
if len(sys.argv)!=2:raise SystemExit("Expected package path.")
sys.path.insert(0,sys.argv[1])
from lfc_foundation.security import EnvironmentSecrets,SecretRef,TlsClientPolicy
s=EnvironmentSecrets({"LFC_FIXTURE"},environment={"LFC_FIXTURE":"SYNTHETIC"}).resolve(SecretRef.parse("env:LFC_FIXTURE"))
if "SYNTHETIC" in repr(s) or s.reveal_text()!="SYNTHETIC":raise SystemExit("Secret redaction failure.")
ctx=TlsClientPolicy().context()
if ctx.verify_mode!=ssl.CERT_REQUIRED or not ctx.check_hostname or ctx.minimum_version!=ssl.TLSVersion.TLSv1_3:raise SystemExit("TLS policy failure.")
print("Packaged secret reference and TLS verification policy passed.")
