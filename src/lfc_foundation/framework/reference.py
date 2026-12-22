"""Runnable local synthetic reference application; not an auth or payment service."""
from dataclasses import dataclass
from ..config import Config
from ..values import new_id
from .components import ComponentSpec, OperationSpec
from .runtime import Application


class LocalRecords:
    def __init__(self):
        self.records=None

    def start(self, context):
        context.checkpoint()
        self.records={}

    def stop(self, context):
        self.records=None

    def healthy(self, context):
        return self.records is not None

    def create(self,label):
        value={"id":new_id(),"label":label}
        self.records[value["id"]]=value
        return dict(value)


@dataclass
class RecordService:
    ready: bool=False

    def start(self, context):
        if not context.require("store").healthy(context):
            raise RuntimeError("store not ready")
        self.ready=True

    def stop(self, context):
        self.ready=False

    def healthy(self, context):
        return self.ready


def _authorized(principal,payload):
    # Synthetic local fixture only. Never substitute this for authentication.
    return type(principal) is str and principal == "synthetic-reference-actor"


def _handle(context,payload):
    context.checkpoint()
    return context.require("store").create(payload["label"])


def create_reference(config: Config):
    app=Application(config)
    app.add_component(ComponentSpec("store",LocalRecords()))
    app.add_component(ComponentSpec("records",RecordService(),("store",)))
    app.add_operation(OperationSpec("fixture.create",("records","store"),_authorized,_handle,
        {"type":"object","properties":{"label":{"type":"string","minLength":1,"maxLength":80}},
         "required":["label"],"additionalProperties":False},
        {"type":"object","properties":{"id":{"type":"string","format":"lfc-uuid"},"label":{"type":"string","minLength":1,"maxLength":80}},
         "required":["id","label"],"additionalProperties":False}))
    return app


def run_reference(config: Config,label: str):
    app=create_reference(config)
    started=app.start()
    try:
        value=app.dispatch("fixture.create",{"label":label},"synthetic-reference-actor")
    finally:
        stopped=app.stop()
    return {"startup":started,"result":value,"shutdown":stopped,
            "synthetic":True,"network_enabled":False}
