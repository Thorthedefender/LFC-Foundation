"""Exact reviewed Staff-owned native account contract eligibility."""
from .local_attendee_pin import eligible as attendee_eligible,REG30,REG31

STAFF36="ceddd640162f17752171c68ce95f3a22144e5e0de970d3ea9ebc67448a005b30"
STAFF37="c603aeecd4aa15263044a796564a23b0b38d6178b24e0a851d27d2f3f2f8d267"


def eligible(reviewed):
    return attendee_eligible(reviewed) and any(
        reviewed["providers"]["staff"]=={
            "name":f"lfc-staff-system-0.1.0-dev.{version}.pyz",
            "version":f"0.1.0-dev.{version}","sha256":staff}
        and reviewed["providers"]["reg"]["sha256"]==reg
        for version,staff,reg in ((36,STAFF36,REG30),(37,STAFF37,REG31)))
