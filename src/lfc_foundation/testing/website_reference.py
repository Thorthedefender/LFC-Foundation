"""Reference consumer accesses only provider interfaces, never owning stores."""
class WebsiteReference:
    def __init__(self, staff, registration):
        self.staff, self.registration = staff, registration

    def public_page(self, event):
        projection = self.staff.public_event(event)
        catalog = self.registration.public_catalog(event)
        return {"event": projection, "catalog": catalog} if projection and catalog else None

    def attendee_order(self, order, principal):
        return self.registration.order(order, principal)

    def staff_checkin(self, event, badge, principal, grants):
        return self.registration.checkin(event, badge, principal, grants)
