"""Selected synthetic Staff-owned event reference, literal TLS loopback only."""
def start_reference(stores, plan, tls, client_tls, serve, *, clock):
    from lfc_foundation.config import Config
    from lfc_foundation.identity import SyntheticAuthority, TrustPolicy
    from lfc_foundation.permissions import Grant
    from lfc_foundation.security import SecretValue
    from lfc_foundation.values import new_id
    from staff_system.integration import EventReferenceProvider, ServiceDirectory, ReferenceServer
    from reg_system.integration import StaffEventClient
    stores.require_lease()
    trust=TrustPolicy("https://selected-event-reference.synthetic.invalid","lfc-staff-api","service",max_access_seconds=1800)
    authority=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
    subject, actor = new_id(), new_id()
    proof=authority.issue(subject,"staff.event.reference").access
    provider=EventReferenceProvider(stores.staff,trust,authority,ServiceDirectory(trust.issuer,subject,actor),
        (Grant(actor,"service",plan["org"],plan["event"],"staff.event.reference","allow",int(clock())+1800),),
        profile="test",clock=clock)
    uri=serve(ReferenceServer(provider,tls,profile="test"))
    return StaffEventClient(uri,lambda:SecretValue(proof.encode()),client_tls,profile="test")
