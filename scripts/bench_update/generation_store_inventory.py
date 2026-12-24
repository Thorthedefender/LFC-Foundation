"""Bounded, fixed local TEST store inventory tied to a verified generation."""
from hashlib import sha256
import sqlite3
import stat

from lfc_foundation.ecosystem.bench import SERVICES
from lfc_foundation.ecosystem.manifest import ReleaseError,SHA
from lfc_foundation.recovery.health import verify_connection
from lfc_foundation.values import decode_canonical,encode_canonical
from .migration_preview import _connect,_image,LIMIT
from .operator_status import _root,_private
from .persistent_runtime import private_read

OWNERS={store:owner for owner,_,store in SERVICES.values() if store}


def inventory(generation,continuity):
    """Caller holds existing update/session locks and independently verified lineage.

    Read only the exact three owning stores, with fixed schema and bounded
    image checks. Hashes/paths and raw database contents are not returned.
    """
    try:
        generation=_root(generation)
        marker=private_read(generation,"runtime-marker.json",2048)
        schemas=decode_canonical(marker)["schemas"]
        if (type(schemas) is not dict or set(schemas)!=set(OWNERS)
                or any(type(x) is not str or not SHA.fullmatch(x) for x in schemas.values())):
            raise ValueError("Invalid verified store schema")
        rows={};projection={}
        for name,owner in OWNERS.items():
            path=_root(generation/name)/(name+".sqlite3")
            info=_private(path,stat.S_ISREG)
            if not 100<=info.st_size<=LIMIT:raise ValueError("Invalid verified store size")
            with _connect(path) as conn:
                verify_connection(conn,owner,schemas[name])
                image=_image(conn)
                count,first,latest=conn.execute("SELECT count(*),coalesce(min(number),0),coalesce(max(number),0) FROM lfc_schema_migrations").fetchone()
                if (any(type(v) is not int for v in (count,first,latest)) or not 0<=count==latest<=1000
                        or first!=(1 if count else 0)):
                    raise ValueError("Invalid migration metadata")
                projection[name]=[schemas[name],sha256(image).hexdigest()]
                rows[name]={"owner":owner,"integrity":"verified","snapshot_bytes":len(image),
                            "applied_migrations":count,"latest_migration":latest}
        if (sha256(encode_canonical(projection)).hexdigest()!=continuity
                or private_read(generation,"runtime-marker.json",2048)!=marker):
            raise ValueError("Generation changed during inventory")
        return rows
    except (sqlite3.Error,OSError,ValueError,TypeError,KeyError,RuntimeError):
        raise ReleaseError("Exact read-only TEST store inventory unavailable") from None
