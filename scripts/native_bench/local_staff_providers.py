"""Exact selected or disposable Staff local-account listeners and local-only enrollment."""
from dataclasses import dataclass,field
from contextlib import contextmanager
from secrets import token_bytes
from time import time

@dataclass
class FixtureClock:
    """Wall time for actual bench; only the local self-test may advance."""
    test:bool=False
    offset:int=0
    base:int=field(default_factory=lambda:int(time()))
    def __call__(self):return self.base+self.offset if self.test else int(time())
    def advance(self):
        if not self.test:raise ValueError("Not a local self-test.")
        self.offset+=30


class StaffTraining:
    def __init__(self,root,scope,key,clock,*,persistent=False,stores=None):
        self.root,self.scope,self.key,self.clock=root,scope,key,clock
        self.persistent,self.stores=persistent,stores

    def _reviewer_context(self,store,local):
        from lfc_foundation.config import Config
        from lfc_foundation.values import new_id
        from lfc_foundation.identity import SyntheticAuthority
        from staff_system.identity import StaffAuthority,seed_test_operator
        from staff_system.identity.directory import ADMIN_ACTIONS
        if self.persistent:
            from .selected_staff_reviewers import reviewers
            return reviewers(self.stores,self.scope,store,local,clock=self.clock)
        now=self.clock();trust=local.trust("windows-staff")
        synthetic=SyntheticAuthority(Config(profile="test"),trust,clock=self.clock)
        authority=StaffAuthority(store,trust,synthetic,clock=self.clock)
        tokens=[]
        for _ in range(2):
            subject=new_id()
            seed_test_operator(store,trust,self.scope,subject,new_id(),now+1600)
            tokens.append(synthetic.issue(subject," ".join(ADMIN_ACTIONS)).access)
        return authority,*tokens

    def enroll(self,handle,password,seed,code,role):
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.values import new_id
        from staff_system.identity import Invitations
        from staff_system.identity.local_credentials import LocalStaffCredentials,ROLES
        if role not in ROLES:raise ValueError("Ordinary synthetic role required")
        now=self.clock()
        with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
            local=LocalStaffCredentials(store,self.key,clock=self.clock)
            authority,a,b=self._reviewer_context(store,local)
            invitations=Invitations(authority)
            req=invitations.request(a,self.scope,new_id(),role,now+120,display_name="Synthetic local training member")
            if invitations.approve(b,self.scope,req)!="approved":raise ValueError("Training review denied")
            gift=invitations.issue(a,self.scope,req)
            return local.enroll(gift.secret,handle,password,seed,code)

    @contextmanager
    def role_review(self):
        from lfc_foundation.data import LocalStore,StoreConfig
        from staff_system.identity.local_credentials import LocalStaffCredentials
        from .selected_role_management import RoleReview
        if not self.persistent:raise ValueError("Selected TEST roles only")
        self.stores.require_lease()
        with LocalStore(StoreConfig(self.root,"LFC-Staff-System","test")) as store:
            local=LocalStaffCredentials(store,self.key,clock=self.clock)
            auth,a,b=self._reviewer_context(store,local)
            yield RoleReview(store,self.scope,auth,a,b,self.stores)


def start_local_staff(root,scope,tls,serve,*,self_test=False):
    from lfc_foundation.security import SecretValue
    return _start(root,scope,tls,serve,SecretValue(token_bytes(32)),FixtureClock(self_test),persistent=False)


def start_selected_staff(stores,scope,tls,serve,*,clock):
    from .selected_credentials import SelectedCredentialStores
    if type(stores) is not SelectedCredentialStores:raise ValueError("Selected credential stores required")
    stores.require_lease()
    return _start(stores.staff,scope,tls,serve,stores.staff_wrap_key,clock,persistent=True,stores=stores)


def _start(root,scope,tls,serve,key,clock,*,persistent,stores=None):
    from lfc_foundation.data import LocalStore,StoreConfig
    from staff_system.identity.local_credentials import LocalStaffCredentials
    from staff_system.identity.local_server import LocalCredentialProvider,LocalCredentialServer
    from staff_system.console import ConsoleProvider,ConsoleServer
    from .local_staff_gateway import CLIENTS,check_contracts
    check_contracts()
    credential=serve(LocalCredentialServer(LocalCredentialProvider(root,key,profile="test",clock=clock),tls,profile="test"))
    ports={}
    class OwningStoreIntrospector:
        def __init__(self,client):self.client=client
        def inspect(self,token):
            with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
                return LocalStaffCredentials(store,key,clock=clock).inspect(token,self.client)
    for client in CLIENTS:
        with LocalStore(StoreConfig(root,"LFC-Staff-System","test")) as store:
            trust=LocalStaffCredentials(store,key,clock=clock).trust(client)
        # Owning console only; deliberately no Registration client or proof.
        uri=serve(ConsoleServer(ConsoleProvider(root,trust,OwningStoreIntrospector(client),profile="test",clock=clock),tls,profile="test"))
        ports[client]=int(uri.rsplit(":",1)[1])
    return (int(credential.rsplit(":",1)[1]),ports,clock),StaffTraining(root,scope,key,clock,persistent=persistent,stores=stores)
