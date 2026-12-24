"""Selected local ordinary Staff role review. All mutations use Staff-owned APIs."""
from dataclasses import dataclass,field

ROLES=("volunteer","registration-desk","badge-operator")


def _require(condition):
    if not condition:raise ValueError("Exact selected ordinary role review required")


@dataclass(frozen=True)
class RolePreview:
    handle:str
    membership_id:str
    before:str
    after:str
    revision:int
    grant_expires_at:int
    review:str=field(repr=False)


class RoleReview:
    """Bounded local reviewer proof context, never a LAN/HTTP adapter."""

    def __init__(self,store,scope,authority,requester,approver,stores):
        from staff_system.operations.roles import RoleChanges
        self.store,self.scope,self.stores=store,scope,stores
        self._roles=RoleChanges(authority)
        self._requester,self._approver=requester,approver
        _require(requester!=approver)

    def _locals(self):
        self.stores.require_lease()
        return {row[0]:(row[1],row[2]) for row in self.store.connection.execute(
            "SELECT c.handle,m.id,m.role FROM staff_local_credentials c JOIN staff_memberships m "
            "ON m.id=c.invite_id AND m.actor_id=c.actor_id "
            "WHERE m.org_id=? AND m.edition_id=? AND m.state='active' ORDER BY c.handle",
            (self.scope.org_id,self.scope.edition_id)).fetchall() if row[2] in ROLES}

    def roster(self):
        locals_=self._locals()
        roster=self._roles.roster(self._requester,self.scope)
        _require(type(roster) is dict and not roster["limited"])
        by_member={row["membership_id"]:row for row in roster["personnel"]}
        return [{"handle":handle,"role":role,"options":[option["after"] for option in by_member[member]["options"]]}
                for handle,(member,role) in locals_.items() if member in by_member]

    def preview(self,handle,role):
        _require(type(handle) is str and role in ROLES)
        entry=self._locals().get(handle)
        _require(entry is not None and entry[1]!=role)
        member,old=entry
        result=self._roles.preview(self._requester,self.scope,member,role)
        _require(type(result) is dict and result["before"]==old and result["after"]==role and result["membership_id"]==member)
        return RolePreview(handle,member,old,role,result["revision"],result["grant_expires_at"],result["review"])

    def commit(self,preview,*,confirmed):
        _require(confirmed is True and type(preview) is RolePreview)
        _require(self.preview(preview.handle,preview.after)==preview)
        request=self._roles.request(self._requester,self.scope,preview.membership_id,preview.after,preview.review)
        _require(type(request) is dict and request["state"]=="pending")
        rid=request["request_id"]
        # Exact independent second review; requester never approves their own
        # request. Re-review the approved state before the owning commit.
        independent=self._roles.review(self._approver,self.scope,rid)
        _require(type(independent) is dict and independent["state"]=="pending"
                 and independent["membership_id"]==preview.membership_id
                 and (independent["before"],independent["after"])==(preview.before,preview.after))
        _require(self._roles.approve(self._approver,self.scope,rid,independent["review"])=="approved")
        approved=self._roles.review(self._requester,self.scope,rid)
        _require(type(approved) is dict and approved["state"]=="approved"
                 and approved["membership_id"]==preview.membership_id
                 and (approved["before"],approved["after"])==(preview.before,preview.after))
        _require(self._roles.commit(self._requester,self.scope,rid,approved["review"])=="updated")
        return {"handle":preview.handle,"role":preview.after,"state":"updated"}
