"""Separate scoped browser-account listener using the selected Staff owning store."""
from time import monotonic


def start_staff_browser(stores,plan,provider_tls,client_tls,serve,*,clock):
    from staff_system.identity.browser_local_server import BrowserCredentialProvider,BrowserCredentialServer
    from website.editorial.authority import Scope
    from website.integration.staff_account_client import StaffAccountClient
    from website.integration.staff_account_sessions import StaffAccountSessions
    from website.integration.staff_account_login import StaffAccountLogin

    stores.require_lease()
    origin=serve(BrowserCredentialServer(BrowserCredentialProvider(stores.staff,stores.staff_wrap_key,
        profile="test",clock=clock),provider_tls,profile="test"))
    client=StaffAccountClient(origin,client_tls,profile="test",scope=Scope(plan["org"],plan["event"]),clock=clock)
    sessions=StaffAccountSessions(client,profile="test",clock=clock)
    return StaffAccountLogin(sessions,profile="test")


def invalidate_sessions(sessions,client):
    """Clear browser cookies first; best-effort bounded upstream logout."""
    with sessions._lock:
        entries=tuple(sessions._entries.values());sessions._entries.clear()
    deadline=monotonic()+3
    for entry in entries:
        if monotonic()>=deadline:break
        try:client.logout(entry.token)
        except Exception:pass
