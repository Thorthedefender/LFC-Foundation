"""Exact reviewed Staff-owned native account contract eligibility."""
from .local_attendee_pin import eligible as attendee_eligible

STAFF36="ceddd640162f17752171c68ce95f3a22144e5e0de970d3ea9ebc67448a005b30"


def eligible(reviewed):
    return attendee_eligible(reviewed) and reviewed["providers"]["staff"]=={
        "name":"lfc-staff-system-0.1.0-dev.36.pyz","version":"0.1.0-dev.36","sha256":STAFF36}
