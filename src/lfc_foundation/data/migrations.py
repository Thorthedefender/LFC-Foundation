"""Ordered checksummed additive migration runner on an owning local store."""
from dataclasses import dataclass
from datetime import datetime,timezone
from hashlib import sha256
import re
from .errors import DataError
from .store import LocalStore
from ..values import encode_canonical,format_timestamp,ValueContractError

_IDENT=r"([A-Za-z][A-Za-z0-9_]{0,63})"
_CREATE_TABLE=re.compile(r"CREATE\s+TABLE\s+"+_IDENT+r"\s*\(",re.IGNORECASE)
_CREATE_INDEX=re.compile(r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+"+_IDENT+r"\s+ON\s+"+_IDENT+r"\s*\(",re.IGNORECASE)
_ADD_COLUMN=re.compile(r"ALTER\s+TABLE\s+"+_IDENT+r"\s+ADD\s+(?:COLUMN\s+)?"+_IDENT+r"\s+",re.IGNORECASE)


def _reserved(names):
    return any(name.lower().startswith(("lfc_","sqlite_")) for name in names)


def _check_statement(statement):
    if type(statement) is not str or not statement or len(statement)>16000 or statement!=statement.strip():
        raise DataError("MIGRATION_SQL","Invalid or oversized migration statement.")
    match=_CREATE_TABLE.match(statement) or _CREATE_INDEX.match(statement) or _ADD_COLUMN.match(statement)
    if not match or _reserved(match.groups()):
        raise DataError("MIGRATION_SQL","Only additive named table/index/column operations are allowed.")
    # execute() individually enforces single statement; no executescript(), transaction
    # directives, writable-schema/ATTACH or destructive operations in this profile.


@dataclass(frozen=True)
class Migration:
    number:int
    description:str
    statements:tuple[str,...]

    def __post_init__(self):
        if (type(self.number) is not int or not 1<=self.number<=10000 or type(self.description) is not str
            or not 0<len(self.description.strip())<=200 or type(self.statements) is not tuple
            or not 1<=len(self.statements)<=32):
            raise DataError("MIGRATION_SPEC","Invalid ordered migration declaration.")
        for statement in self.statements:_check_statement(statement)
        # Enforce total checksum profile/bounds on creation.
        self.checksum()

    def checksum(self):
        try:return sha256(encode_canonical({"number":self.number,"description":self.description,
                                    "statements":list(self.statements)})).hexdigest()
        except ValueContractError as exc:raise DataError("MIGRATION_SPEC","Migration exceeds checksum profile.") from exc


def _now():
    t=datetime.now(timezone.utc);return t.replace(microsecond=t.microsecond//1000*1000)


class MigrationRunner:
    def __init__(self,store:LocalStore,*,clock=_now):
        if type(store) is not LocalStore:
            raise DataError("MIGRATION_STORE","An owning local store is required.")
        self.store=store;self.clock=clock

    @staticmethod
    def _plan(migrations):
        if type(migrations) is not tuple or len(migrations)>1000 or any(type(x) is not Migration for x in migrations):
            raise DataError("MIGRATION_PLAN","Expected an ordered bounded migration tuple.")
        if any(m.number!=i for i,m in enumerate(migrations,1)):
            raise DataError("MIGRATION_ORDER","Migration numbers must be contiguous starting at 1.")
        return migrations

    def _history(self,conn,plan):
        rows=conn.execute("SELECT number,checksum FROM lfc_schema_migrations ORDER BY number").fetchall()
        if len(rows)>len(plan):
            raise DataError("MIGRATION_AHEAD","Database has migrations beyond application plan.")
        for i,(number,checksum) in enumerate(rows,1):
            if number!=i or checksum!=plan[i-1].checksum():
                raise DataError("MIGRATION_DRIFT","Applied migration sequence or checksum changed.")
        return len(rows)

    def apply(self,migrations):
        plan=self._plan(migrations)
        applied=[]
        with self.store.transaction() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS lfc_schema_migrations(number INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)")
            prior=self._history(conn,plan)
            for migration in plan[prior:]:
                for statement in migration.statements:
                    conn.execute(statement) # single statement only; transaction owned here
                timestamp=format_timestamp(self.clock())
                conn.execute("INSERT INTO lfc_schema_migrations VALUES(?,?,?)",(migration.number,migration.checksum(),timestamp))
                applied.append(migration.number)
        return {"already_applied":prior,"applied":applied,"current_version":len(plan)}
