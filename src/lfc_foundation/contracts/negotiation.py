"""Explicit exact-tested version/capability negotiation, no optimistic upgrade."""
from .document import Contract
from .errors import ContractError
from ..governance.common import semver


def negotiate(provider: Contract, *, major: int, tested_versions: list[str],
              required_capabilities: list[str], allow_prerelease: bool = False) -> dict:
    if (type(major) is not int or major < 0 or type(tested_versions) is not list or not tested_versions
        or not all(semver(x) for x in tested_versions) or len(set(tested_versions)) != len(tested_versions)
        or type(required_capabilities) is not list or not all(type(x) is str for x in required_capabilities)
        or len(set(required_capabilities)) != len(required_capabilities) or type(allow_prerelease) is not bool):
        raise ContractError("NEGOTIATION_CONFIG","Explicit tested unique semantic versions and required capabilities needed.")
    reason=None
    if int(provider.version.split(".",1)[0]) != major:
        reason="MAJOR_UNSUPPORTED"
    elif "-" in provider.version.split("+",1)[0] and not allow_prerelease:
        reason="PRERELEASE_NOT_ALLOWED"
    elif provider.version not in tested_versions:
        reason="VERSION_NOT_TESTED"
    elif not set(required_capabilities)<=set(provider.capabilities):
        reason="CAPABILITY_MISSING"
    return {"compatible":reason is None,"code":reason or "COMPATIBLE",
            "provider":provider.provider,"version":provider.version}
