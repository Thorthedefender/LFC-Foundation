"""Synthetic local diagnostic reference, no real user/request details."""
import json
from ..values import new_id
from ..framework import FrameworkError
from ..version import VERSION
from .events import DiagnosticConfig, DiagnosticLogger, MemorySink
from .metrics import Metrics
from .problems import problem_for


def demo():
    operation="fixture.create"
    correlation=new_id()
    problem=problem_for(FrameworkError("ACCESS_DENIED","Synthetic untrusted details"),correlation_id=correlation)
    sink=MemorySink(4)
    logger=DiagnosticLogger(DiagnosticConfig("LFC-Foundation",VERSION,"test",(operation,)),sink)
    result=logger.emit({"event":"operation.rejected","severity":"WARN","correlation_id":correlation,
                        "operation":operation,"code":problem.code,"duration_ms":1,"outcome":"denied",
                        "password":"SYNTHETIC-DO-NOT-EMIT"})
    lines,_=sink.snapshot()
    if not result.accepted or len(lines)!=1:
        raise RuntimeError("Synthetic diagnostic failed.")
    metrics=Metrics((operation,));metrics.observe(operation,"denied",1)
    return {"event":json.loads(lines[0]),"problem":problem.as_dict(),"metrics":metrics.snapshot(),"synthetic":True}
