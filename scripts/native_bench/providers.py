"""Synthetic shared Staff/Reg/Website test providers. Import only verified historical Foundation."""
from contextlib import ExitStack,contextmanager
from pathlib import Path
from threading import Thread
from time import monotonic,time
from subprocess import run
import os,json

@contextmanager
def build_providers(root:Path, candidate:Path, lifetime:int, *, account_binding=None, owner_binding=None, public_website=False, round2_hr=False, hr_identity=False, level0_config=None, status_context=None, attendance=False, wake_context=None, wake_cohort=False, department_cohort=False, role_cohort=False, local_attendee=False, local_staff=False, staff_self_test=False):
    """Same event and owning stores; all provider listeners remain literal loopback."""
    from website.bootstrap import verified_foundation
    with verified_foundation(candidate) as (_,assets), ExitStack() as cleanup:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import SyntheticAuthority,TrustPolicy,SubjectBinding
        from lfc_foundation.permissions import Grant
        from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy,SecretValue
        from lfc_foundation.values import new_id
        from staff_system.domain import EventScope as StaffScope,StaffRepository,migrate as staff_migrate
        from staff_system.identity import StaffAuthority,Invitations,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.operations.shifts import Shifts
        from staff_system.program import Programs,PublicProgramProvider,PublicProgramServer
        from staff_system.vendors import Vendors
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from staff_system.integration.website_grants import WebsiteGrantProvider
        from staff_system.integration.website_grants_server import WebsiteGrantServer
        from staff_system.integration.desk_client import RegDeskClient
        from staff_system.console import ConsoleProvider,ConsoleServer
        from staff_system.logistics.provider import LogisticsProvider
        from staff_system.logistics.workboard import Workboard
        from staff_system.logistics.inventory import Inventory
        from staff_system.logistics.server import LogisticsServer
        from staff_system.offline import RegOfflineClient
        from staff_system.offline.gateway import OfflineGateway
        from staff_system.offline.gateway_server import OfflineGatewayServer
        from reg_system.domain import EventScope,RegRepository,migrate
        from reg_system.catalog import CatalogAdmin,CatalogStaffDirectory
        from reg_system.integration import StaffEventClient
        from reg_system.webapi import RegistrationProvider,RegistrationServer
        from reg_system.identity.session import ANDROID_CLIENT,ANDROID_AUDIENCE
        from reg_system.identity import AttendeeAuthority
        from reg_system.desk import DeskProvider,DeskServer
        from reg_system.offline.transport import OfflineProvider,OfflineServer
        from reg_system.payments import SyntheticRail
        from reg_system.badges.credential import BadgeCredential
        from website.editorial import migrate as web_migrate
        from website.editorial.authority import EditorialAuthority,StaffGrantClient,Scope
        from website.editorial.service import Editorial
        from website.integration.staff import PublicStaffClient
        from website.runtime import WebsiteRuntime
        from website.http_server import LocalServer
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        if not 60<=lifetime<=1200:raise ValueError("Bounded test fixture lifetime required.")
        wall=time();wall_base=int(wall);started=monotonic()-(wall-wall_base)
        # The historical pairing fixtures intentionally use a fixed synthetic event
        # clock. For the exact local Staff cohort all owning services must share
        # actual UTC: otherwise a paired HR role change could be recorded in the
        # future relative to a real authenticator and never admit a fresh proof.
        if local_staff:
            from datetime import datetime,timezone,timedelta
            epoch=wall_base;clock=lambda:int(time())
            midnight=datetime.fromtimestamp(epoch,timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
            start=midnight-timedelta(days=1);end=midnight+timedelta(days=330)
            def date(value):return value.isoformat(timespec="milliseconds").replace("+00:00","Z")
            event_start,event_end=date(start),date(end)
            morning=date(midnight+timedelta(days=-1,hours=9))
            program_end=date(midnight+timedelta(days=-1,hours=10))
            shift_end=date(midnight+timedelta(days=-1,hours=11))
        else:
            epoch=1800000000;clock=lambda:epoch+int(monotonic()-started)
            event_start,event_end="2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z"
            morning,program_end,shift_end="2027-01-01T09:00:00.000Z","2027-01-01T10:00:00.000Z","2027-01-01T11:00:00.000Z"
        org,con,venue,event,service_subject,service_actor,staff_subject,staff_actor,admin2_subject,admin2_actor=[new_id() for _ in range(10)]
        scope=EventScope(org,event);staff_scope=StaffScope(org,event)
        staffroot,regroot,webroot=(root/x for x in ("staff","reg","web"))
        issuer="https://staff.synthetic.invalid"
        staff_trust=TrustPolicy(issuer,"lfc-staff-android-api","staff",staff_acr="urn:lfc:test:mfa",max_access_seconds=1800)
        reg_trust=TrustPolicy(issuer,"lfc-reg-android-staff-api","staff",staff_acr=staff_trust.staff_acr,max_access_seconds=1800)
        legacy_trust=TrustPolicy(issuer,"lfc-staff-api","staff",staff_acr=staff_trust.staff_acr,max_access_seconds=1800)
        legacy_reg=TrustPolicy(issuer,"lfc-reg-api","staff",staff_acr=staff_trust.staff_acr,max_access_seconds=1800)
        website_trust=TrustPolicy(issuer,"lfc-website-api","staff",staff_acr=staff_trust.staff_acr,max_access_seconds=1800)
        authorities=[SyntheticAuthority(Config(profile="test"),t,clock=clock) for t in (staff_trust,reg_trust,legacy_trust,legacy_reg,website_trust)]
        si,ri,li,lri,wi=authorities
        actions=tuple(dict.fromkeys((*ADMIN_ACTIONS,"reg.catalog.manage")))
        explicit=" ".join(actions)
        st=si.issue(staff_subject,explicit).access;rt=ri.issue(staff_subject,explicit).access
        wt=li.issue(staff_subject,explicit).access;wrt=lri.issue(staff_subject,explicit).access
        admin2=li.issue(admin2_subject,explicit).access

        with LocalStore(StoreConfig(staffroot,"LFC-Staff-System","test")) as store:
            staff_migrate(store);r=StaffRepository(store)
            r.create_organization(org,"LFC Synthetic Organization");r.create_convention(org,con,"LFC Synthetic Test Convention")
            r.create_venue(org,venue,"Synthetic Test Venue")
            r.create_edition(staff_scope,con,venue,"LFC Test Event — no real registration",event_start,event_end)
            r.transition(staff_scope,0,"published")
            seed_test_operator(store,staff_trust,staff_scope,staff_subject,staff_actor,epoch+1800)
            seed_test_operator(store,staff_trust,staff_scope,admin2_subject,admin2_actor,epoch+1800)
            department=new_id();r.create_department(staff_scope,department,"Test Operations")
            shift_id=new_id()
            assert Shifts(StaffAuthority(store,staff_trust,si,clock=clock)).create(st,staff_scope,shift_id,department,"Test registration desk",morning,shift_end,4)=="created"
            auth=StaffAuthority(store,legacy_trust,li,clock=clock)
            member=store.connection.execute("SELECT id FROM staff_memberships WHERE actor_id=? AND org_id=? AND edition_id=?",(staff_actor,org,event)).fetchone()[0]
            board=Workboard(auth)
            assert board.create_task(wt,staff_scope,new_id(),department,member,"Test desk preparation")=="assigned"
            assert board.create_task(wt,staff_scope,new_id(),department,member,"Test Windows operations preparation")=="assigned"
            assert board.announce(wt,staff_scope,new_id(),"Test internal notice","Synthetic private workboard")=="published"
            assert Inventory(auth).create(wt,staff_scope,new_id(),department,"Test radio",2)=="created"

            program=Programs(auth);room,app,item=new_id(),new_id(),new_id()
            assert program.room(wt,staff_scope,room,"Test Main Hall",40)=="created"
            assert program.apply(admin2,staff_scope,app,"Welcome panel","Synthetic opening session",60)=="pending"
            assert program.review(wt,staff_scope,app,True)=="approved"
            assert program.schedule(wt,staff_scope,item,app,room,morning,program_end)=="scheduled"
            assert program.publish(wt,staff_scope,item,0)=="published"
            vendors=Vendors(auth);pool,application=new_id(),new_id()
            assert vendors.pool(wt,staff_scope,pool,"Test vendor booths",2,0)=="created"
            assert vendors.apply(admin2,staff_scope,application,pool,"Synthetic artist","artist",1)=="pending"
            assert vendors.review(wt,staff_scope,application,True)=="approved"
            assert vendors.publish(wt,staff_scope,application)=="published"
            invitations=Invitations(auth)
            def invite(role):
                subject=new_id();request=invitations.request(wt,staff_scope,subject,role,epoch+1500)
                assert invitations.approve(admin2,staff_scope,request)=="approved"
                gift=invitations.issue(wt,staff_scope,request)
                permits="website.content.edit website.content.publish"
                staffproof=li.issue(subject,permits).access;webproof=wi.issue(subject,permits).access
                assert invitations.accept(gift.secret,staffproof)=="accepted"
                return SecretValue(staffproof.encode()),SecretValue(webproof.encode())
            editor,publisher=invite("editor"),invite("publisher")
            if round2_hr:
                from staff_system.operations.hr import Personnel
                hr=Personnel(auth)
                volunteer_subject=new_id()
                request=invitations.request(wt,staff_scope,volunteer_subject,"volunteer",epoch+1500)
                assert invitations.approve(admin2,staff_scope,request)=="approved"
                gift=invitations.issue(wt,staff_scope,request)
                volunteer=li.issue(volunteer_subject,"staff.shift.read").access
                assert invitations.accept(gift.secret,volunteer)=="accepted"
                volunteer_member=next(row for row in hr.roster(wt,staff_scope)["personnel"] if row["role"]=="volunteer")
                assert hr.set_label(wt,staff_scope,volunteer_member["membership_id"],0,"Synthetic volunteer Rowan")=="updated"
                assert Shifts(auth).apply(volunteer,staff_scope,shift_id)["state"]=="pending"
            if role_cohort:
                role_subject=new_id()
                role_req=invitations.request(wt,staff_scope,role_subject,"volunteer",epoch+1500,display_name="Synthetic role review member")
                assert invitations.approve(admin2,staff_scope,role_req)=="approved"
                role_gift=invitations.issue(wt,staff_scope,role_req)
                assert invitations.accept(role_gift.secret,li.issue(role_subject,"staff.shift.read").access)=="accepted"

        class Directory:
            def resolve(self,seen_issuer,subject):
                people={staff_subject:staff_actor,admin2_subject:admin2_actor}
                return SubjectBinding(people[subject],"staff",True) if seen_issuer==issuer and subject in people else None
        grants=tuple(Grant(a,"staff",org,event,x,"allow",epoch+1800) for a in (staff_actor,admin2_actor) for x in actions)

        cert,key=root/"provider-ca.pem",root/"provider-key.pem"
        run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=LFC synthetic loopback","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=90)
        key.chmod(0o600);tls=TlsServerPolicy(cert,key);client_tls=TlsClientPolicy(ca_file=cert)
        def serve(server):
            cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def stop():server.shutdown();thread.join(3)
            cleanup.callback(stop)
            return f"https://127.0.0.1:{server.server_port}"
        service_trust=TrustPolicy("https://service.synthetic.invalid","lfc-staff-api","service",max_access_seconds=1800)
        service_issuer=SyntheticAuthority(Config(profile="test"),service_trust,clock=clock)
        service_proof=service_issuer.issue(service_subject,"staff.event.reference").access
        reference=serve(ReferenceServer(EventReferenceProvider(staffroot,service_trust,service_issuer,ServiceDirectory(service_trust.issuer,service_subject,service_actor),(Grant(service_actor,"service",org,event,"staff.event.reference","allow",epoch+1800),),profile="test",clock=clock),tls,profile="test"))
        staff_client=StaffEventClient(reference,lambda:SecretValue(service_proof.encode()),client_tls,profile="test")
        signing=Ed25519PrivateKey.generate()
        # The separate owning Reg summary test worker needs the same synthetic rail key, never sent to Master.
        fd=os.open(root/"rail-test.key",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"wb") as f:f.write(signing.private_bytes_raw())
        (root/"rail-test.pub").write_bytes(signing.public_key().public_bytes_raw())
        rail=SyntheticRail(root/"rail",SecretValue(signing.private_bytes_raw()),profile="test")
        badge_key=Ed25519PrivateKey.generate();credential=BadgeCredential(SecretValue(badge_key.private_bytes_raw()),badge_key.public_key().public_bytes_raw(),profile="test")
        with LocalStore(StoreConfig(regroot,"LFC-Reg-System","test")) as store:
            migrate(store);RegRepository(store).refresh_event(scope,staff_client,event_start)
            admin=CatalogAdmin(store,reg_trust,ri,CatalogStaffDirectory(issuer,staff_subject,staff_actor),(Grant(staff_actor,"staff",org,event,"reg.catalog.manage","allow",epoch+1800),),clock=clock)
            pool,tier=new_id(),new_id()
            assert admin.pool(rt,scope,pool,"Test registration capacity",30)=="created"
            assert admin.tier(rt,scope,tier,pool,"Synthetic weekend pass",1000,event_start,event_end,"verified-attendee")=="created"
            admin.fee_policy(rt,scope,1,0,0)
        attendee_trust=TrustPolicy("https://attendee.synthetic.invalid",ANDROID_AUDIENCE,"attendee",max_access_seconds=1800)
        ai=SyntheticAuthority(Config(profile="test"),attendee_trust,clock=clock)
        attendee_subject=new_id()
        ap=ai.issue(attendee_subject,"reg.attendee.read-self reg.order.read-self").access
        class AttendeeProof:
            def inspect(self,token):
                claims=ai.inspect(token);claims["lfc_account_verified"]=claims.get("active") is True;return claims
        attendee_proof=AttendeeProof()
        android_reg=serve(RegistrationServer(RegistrationProvider(regroot,attendee_trust,attendee_proof,staff_client,profile="test",clock=clock,rail=rail,settlement_key=signing.public_key().public_bytes_raw(),badge_credential=credential,client=ANDROID_CLIENT),tls,profile="test"))
        endpoints={"android-attendee":android_reg}
        local_attendee_ports=None
        if local_attendee:
            if not role_cohort or account_binding is None:raise ValueError("Exact reviewed bounded account fixture required.")
            from reg_system.identity.local_credentials import LocalAttendeeCredentials,OwningStoreIntrospector
            from reg_system.identity.local_server import LocalCredentialProvider,LocalCredentialServer
            from .local_attendee_gateway import check_contracts
            check_contracts()
            with LocalStore(StoreConfig(regroot,"LFC-Reg-System","test")) as store:
                local_trust=LocalAttendeeCredentials(store,clock=clock).trust(ANDROID_CLIENT)
            local_credentials=serve(LocalCredentialServer(LocalCredentialProvider(regroot,profile="test",clock=clock),tls,profile="test"))
            local_registration=serve(RegistrationServer(RegistrationProvider(regroot,local_trust,OwningStoreIntrospector(regroot,ANDROID_CLIENT,clock=clock),
                staff_client,profile="test",clock=clock,rail=rail,settlement_key=signing.public_key().public_bytes_raw(),
                badge_credential=credential,client=ANDROID_CLIENT),tls,profile="test"))
            local_attendee_ports=tuple(int(url.rsplit(":",1)[1]) for url in (local_credentials,local_registration))
        staff_local=None
        if local_staff:
            if not local_attendee:raise ValueError("Exact combined reviewed account fixture required.")
            from .local_staff_providers import start_local_staff
            staff_local,staff_training=start_local_staff(staffroot,staff_scope,tls,serve,self_test=staff_self_test)
        for native,s_trust,r_trust,s_issuer,r_issuer,tag in ((True,staff_trust,reg_trust,si,ri,"android"),(False,legacy_trust,legacy_reg,li,lri,"windows")):
            desk=serve(DeskServer(DeskProvider(regroot,r_trust,r_issuer,Directory(),grants,staff_client,credential,rail,signing.public_key().public_bytes_raw(),profile="test",clock=clock),tls,profile="test"))
            offline_key=Ed25519PrivateKey.generate()
            regoffline=serve(OfflineServer(OfflineProvider(regroot,r_trust,r_issuer,Directory(),grants,staff_client,credential,SecretValue(offline_key.private_bytes_raw()),profile="test",clock=clock),tls,profile="test"))
            console=ConsoleProvider(staffroot,s_trust,s_issuer,profile="test",clock=clock,reg_trust=r_trust,reg_introspector=r_issuer,reg_client=RegDeskClient(desk,client_tls,profile="test",api_version="1.2.0",native=native))
            endpoints[tag+"-staff"]=serve(ConsoleServer(console,tls,profile="test"))
            gateway=OfflineGateway(staffroot,s_trust,s_issuer,r_trust,r_issuer,RegOfflineClient(regoffline,client_tls,profile="test",native=native),offline_key.public_key().public_bytes_raw(),profile="test",clock=clock)
            endpoints[tag+"-offline"]=serve(OfflineGatewayServer(gateway,tls,profile="test"))
        endpoints["windows-logistics"]=serve(LogisticsServer(LogisticsProvider(staffroot,legacy_trust,li,profile="test",clock=clock),tls,profile="test"))
        public=serve(PublicProgramServer(PublicProgramProvider(staffroot,profile="test"),tls,profile="test"))
        endpoints["staff-public"]=public
        grants_url=serve(WebsiteGrantServer(WebsiteGrantProvider(staffroot,legacy_trust,li,profile="test",clock=clock),tls,profile="test"))
        with LocalStore(StoreConfig(webroot,"LFC-Website","test")) as store:
            web_migrate(store);ws=Scope(org,event)
            editorial=Editorial(store,EditorialAuthority(website_trust,wi,StaffGrantClient(grants_url,client_tls,profile="test"),clock=clock))
            for slug,title,body in (("venue-travel","Test venue information","This is synthetic test information."),("news-test","Welcome to the LFC test convention","No real convention data.")):
                page=new_id();assert editorial.draft(*editor,ws,page,slug,0,title,body)=="drafted"
                assert editorial.publish(*publisher,ws,page,1,published=True)=="published"
        runtime=WebsiteRuntime(Config(profile="test"));runtime.start();cleanup.callback(runtime.stop)
        public_client=PublicStaffClient(public,client_tls,profile="test",scopes=(Scope(org,event),))
        endpoints["website-public"]=serve(LocalServer(0,runtime,tls,assets,webroot,staff_public=public_client))

        state={"role_cohort":role_cohort,"department_cohort":department_cohort,"wake_cohort":wake_cohort,"round2_hr":round2_hr,"attendance":attendance,"hr_identity":hr_identity,"org":org,"event":event,"fixture_epoch_base":epoch,"wall_epoch_base":wall_base,"android_device":new_id(),"windows_device":new_id(),
               "badge_public_key":badge_key.public_key().public_bytes_raw().hex(),"ports":{k:int(v.rsplit(":",1)[1]) for k,v in endpoints.items()}}
        if account_binding is None:
            # Historical explicitly signed kit only; new account mode never creates these files.
            proof_dir=root/"proofs";proof_dir.mkdir(mode=0o700)
            proofs={"android-attendee":ap,"android-staff":st,"android-reg-staff":rt,"windows-staff":wt,"windows-reg-staff":wrt}
            for name,token in proofs.items():
                fd=os.open(proof_dir/(name+".txt"),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,"w") as f:f.write(token+"\n")
        else:
            from lfc_foundation.identity import IdentityValidator
            from .account_gateway import start_account_gateway
            with LocalStore(StoreConfig(regroot,"LFC-Reg-System","test")) as store:
                attendee_actor=AttendeeAuthority(store,attendee_trust,attendee_proof,clock=clock).onboard(ap)
            class AttendeeDirectory:
                def resolve(self,seen,subject):
                    return SubjectBinding(attendee_actor,"attendee",True) if (seen,subject)==(attendee_trust.issuer,attendee_subject) else None
            verified=lambda proof,trust,authority,directory: (SecretValue(proof.encode()),IdentityValidator(trust,authority,directory,clock=clock))
            staff_directory=Directory()
            credentials={
                "android-attendee":(attendee_actor,verified(ap,attendee_trust,attendee_proof,AttendeeDirectory()),None),
                "android-staff":(staff_actor,verified(st,staff_trust,si,staff_directory),verified(rt,reg_trust,ri,staff_directory)),
                "windows-staff":(staff_actor,verified(wt,legacy_trust,li,staff_directory),verified(wrt,legacy_reg,lri,staff_directory)),
            }
            state["gateway"]=cleanup.enter_context(start_account_gateway(root,state,account_binding,client_tls,credentials,clock,local_attendee_ports,staff_local))
            if local_staff:state["staff_training"]=staff_training
            if public_website:
                from website.public_bench import PublicBenchBinding,PublicBenchServer
                from website.integration.registration import RegistrationClient
                host,peers,_,probe=account_binding
                gateway=state["gateway"]
                binding=PublicBenchBinding(bind=host,peers=tuple(peers),lifetime=gateway.remaining(),loopback_probe=probe)
                public_tls=TlsServerPolicy(gateway.certificate.with_suffix(".pem"),gateway.certificate.parent/"server-key.pem")
                # Public catalog only; no browser role session or provider credential is exposed.
                reg_client=RegistrationClient(android_reg,android_reg,client_tls,profile="test",scope=Scope(org,event))
                web=cleanup.enter_context(PublicBenchServer(binding,0,runtime,public_tls,assets,webroot,staff_public=public_client,registration=reg_client))
                web_thread=Thread(target=web.serve_forever,daemon=True);web_thread.start()
                def stop_web():web.shutdown();web_thread.join(3)
                cleanup.callback(stop_web)
                state["public_website_origin"]=web.public_origin
            if owner_binding is not None:
                from .owner_account_gateway import start_owner_gateway
                update_reader=None
                if status_context is not None:
                    from .supervised_status import status_reader
                    update_reader=status_reader(*status_context)
                    state["supervised_update_reader"]=update_reader
                wake=None
                if wake_context is not None:
                    from .supervised_wake import wake_control
                    wake=wake_control(*wake_context)
                    state["supervised_wake_control"]=wake[0]
                state["owner_gateway"]=cleanup.enter_context(start_owner_gateway(root,state,owner_binding,tls,client_tls,
                    staffroot,regroot,rail,signing.public_key().public_bytes_raw(),level0_config=level0_config,update_reader=update_reader,wake=wake))
        if (owner_binding is not None or public_website) and account_binding is None:raise ValueError("Separate public/owner listener requires common account fixture.")
        yield state
