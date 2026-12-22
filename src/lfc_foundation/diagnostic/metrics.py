"""Low-cardinality in-process counters for explicitly declared operations."""
from threading import Lock
from .catalog import OUTCOMES
from .events import _operation,_MAX_DURATION
from ..values import MAX_MINOR


class Metrics:
    def __init__(self,operations:tuple[str,...]):
        if (type(operations) is not tuple or len(operations)>128 or not all(_operation(x) for x in operations)
            or len(set(operations))!=len(operations)):
            raise ValueError("Invalid metric operation allowlist.")
        self._allowed=frozenset(operations)
        self._data={}
        self._lock=Lock()

    def observe(self,operation,outcome,duration_ms):
        if (type(operation) is not str or operation not in self._allowed or type(outcome) is not str
            or outcome not in OUTCOMES or type(duration_ms) is not int or not 0<=duration_ms<=_MAX_DURATION):
            return False
        with self._lock:
            item=self._data.setdefault((operation,outcome),[0,0,0])
            item[0]=min(MAX_MINOR,item[0]+1)
            item[1]=min(MAX_MINOR,item[1]+duration_ms)
            item[2]=max(item[2],duration_ms)
        return True

    def snapshot(self):
        with self._lock:
            return [{"operation":key[0],"outcome":key[1],"count":v[0],"total_ms":v[1],"max_ms":v[2]}
                    for key,v in sorted(self._data.items())]
