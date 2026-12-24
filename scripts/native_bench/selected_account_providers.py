"""Selected-generation native accounts; free synthetic training only.

No paired HR, owner realm, payment rail, provider secret export or production.
The session root is temporary; all domain mutations use validated owning DBs.
"""
from contextlib import contextmanager, ExitStack
from pathlib import Path
from threading import Thread
from subprocess import run
from time import time


@contextmanager
def build_selected_accounts(work,stores,binding,*,prepare=False,clock=time,browser_assets=None,private_browser=False,recovery_artifacts=None,recovery_website_artifact=None):
    from lfc_foundation.data import LocalStore,StoreConfig
    from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from reg_system.identity.local_credentials import LocalAttendeeCredentials,OwningStoreIntrospector
    from reg_system.identity.local_server import LocalCredentialProvider,LocalCredentialServer
    from reg_system.webapi import RegistrationProvider,RegistrationServer
    from reg_system.badges.credential import BadgeCredential
    from reg_system.identity.session import ANDROID_CLIENT
    from staff_system.domain import EventScope
    from .selected_credentials import SelectedCredentialStores
    from .selected_training import prepare_staff_scope,prepare_reg_scope,read_training_scope
    from .selected_reference import start_reference
    from .local_staff_providers import start_selected_staff
    from .local_attendee_gateway import check_contracts
    from .selected_account_gateway import start_selected_gateway

    if type(stores) is not SelectedCredentialStores or type(prepare) is not bool or type(private_browser) is not bool or not isinstance(work,Path):
        raise ValueError("Explicit selected TEST account preparation required")
    if private_browser and browser_assets is None:raise ValueError("Private browser requires exact selected assets")
    if stores.recovery_generation!=(recovery_artifacts is not None):raise ValueError("Explicit selected recovery context and artifact pair required")
    if stores.recovery_generation:
        from .selected_recovery_providers import validate
        validate(stores,recovery_artifacts)
        if (browser_assets is not None)!=(recovery_website_artifact is not None):
            raise ValueError("Explicit selected recovery Website artifact required for browser")
        if recovery_website_artifact is not None:
            from .selected_recovery_browser import validate as validate_website
            validate_website(stores,recovery_website_artifact)
    elif recovery_website_artifact is not None:raise ValueError("Recovery browser requires selected v3")
    stores.require_lease()
    check_contracts()
    clock_fn=lambda:int(clock())
    plan=prepare_staff_scope(stores,confirm_test=True,clock=clock_fn) if prepare else read_training_scope(stores,clock=clock_fn)
    cert,key=work/"provider-ca.pem",work/"provider-key.pem"
    run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),
         "-days","1","-subj","/CN=LFC selected synthetic loopback","-addext","subjectAltName=IP:127.0.0.1",
         "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=90)
    key.chmod(0o600)
    tls,client_tls=TlsServerPolicy(cert,key),TlsClientPolicy(ca_file=cert)
    with ExitStack() as cleanup:
        def serve(server):
            cleanup.enter_context(server)
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def stop():
                server.shutdown();thread.join(3)
            cleanup.callback(stop)
            return f"https://127.0.0.1:{server.server_port}"
        staff_client=start_reference(stores,plan,tls,client_tls,serve,clock=clock_fn)
        if prepare:
            if prepare_reg_scope(stores,staff_client,confirm_test=True,clock=clock_fn)!=plan:
                raise ValueError("Persistent training scope changed")
        if read_training_scope(stores,clock=clock_fn)!=plan:
            raise ValueError("Persistent training scope changed")
        with LocalStore(StoreConfig(stores.reg,"LFC-Reg-System","test")) as store:
            trust=LocalAttendeeCredentials(store,clock=clock_fn).trust(ANDROID_CLIENT)
        badge_key=Ed25519PrivateKey.from_private_bytes(stores.badge_signing_key.reveal_bytes())
        badge_pub=badge_key.public_key().public_bytes_raw()
        credential=BadgeCredential(stores.badge_signing_key,badge_pub,profile="test")
        options={}
        if stores.recovery_generation:
            from .selected_recovery_providers import attendee_options
            options=attendee_options(stores,recovery_artifacts,clock_fn)
        cred_uri=serve(LocalCredentialServer(LocalCredentialProvider(stores.reg,profile="test",clock=clock_fn),tls,profile="test",**options))
        registration_uri=serve(RegistrationServer(RegistrationProvider(stores.reg,trust,
            OwningStoreIntrospector(stores.reg,ANDROID_CLIENT,clock=clock_fn),staff_client,profile="test",
            clock=clock_fn,badge_credential=credential,client=ANDROID_CLIENT),tls,profile="test"))
        attendee_ports=tuple(int(uri.rsplit(":",1)[1]) for uri in (cred_uri,registration_uri))
        staff_ports,training=start_selected_staff(stores,EventScope(plan["org"],plan["event"]),tls,serve,clock=clock_fn)
        recovery=None
        if stores.recovery_generation:
            from .selected_recovery_providers import staff_listener
            recovery=(recovery_artifacts["staff"],recovery_artifacts["reg"],staff_listener(stores,recovery_artifacts,tls,serve,clock_fn))
        gateway=cleanup.enter_context(start_selected_gateway(work,plan,binding,client_tls,attendee_ports,staff_ports,badge_pub.hex(),clock_fn,recovery=recovery))
        from .selected_data_status import inspect as inspect_data
        state={"gateway":gateway,"staff_training":training,"plan":plan,"badge_public_key":badge_pub.hex(),
               "data_status":lambda:inspect_data(stores,clock=clock_fn)}
        if browser_assets is not None:
            from .selected_browser import selected_browser
            state["browser"]=cleanup.enter_context(selected_browser(work,stores,plan,browser_assets,cred_uri,staff_client,
                tls,client_tls,credential,serve,gateway,clock=clock_fn,private_binding=binding if private_browser else None,recovery_artifact=recovery_website_artifact))
        yield state
