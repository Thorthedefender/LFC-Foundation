from copy import deepcopy
import json
from pathlib import Path
import unittest

from lfc_foundation.contracts import ContractError, compile_contract, compile_schema, validate_payload, compare_contracts, negotiate

EXAMPLES=Path(__file__).resolve().parents[1]/"contracts"/"examples"


def load(name):
    return json.loads((EXAMPLES/name).read_text(encoding="utf-8"))


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.raw=load("demo-v1.json")
        self.contract=compile_contract(self.raw)

    def test_master_control_panel_provider_registered_but_unknown_repo_denied(self):
        raw=deepcopy(self.raw);raw["x-lfc-provider"]="LFC-Thor-Master-Control-Panel"
        self.assertEqual(compile_contract(raw).provider,"LFC-Thor-Master-Control-Panel")
        raw["x-lfc-provider"]="outside-control"
        with self.assertRaises(ContractError):compile_contract(raw)

    def test_schema_positive_and_negative(self):
        op=self.contract.operation("createDemoRegistration")
        payload=load("demo-request.json")
        self.assertEqual(validate_payload(op.request[1],payload),payload)
        for bad in ({"event_id":payload["event_id"]}, {"event_id":payload["event_id"],"count":True},
                    {"event_id":"bad","count":1}, {"event_id":payload["event_id"],"count":11},
                    {"event_id":payload["event_id"],"count":1,"role":"admin"}):
            with self.subTest(bad=bad):
                with self.assertRaises(ContractError): validate_payload(op.request[1],bad)

    def test_supported_schema_constructs(self):
        s=compile_schema({"type":"array","items":{"type":"object","properties":{"yes":{"type":"boolean"},"empty":{"type":"null"},"rank":{"type":"integer","enum":[1,2]}},
                          "required":["yes","empty","rank"],"additionalProperties":False},"minItems":1,"maxItems":2})
        self.assertEqual(validate_payload(s,[{"yes":True,"empty":None,"rank":1}]),[{"yes":True,"empty":None,"rank":1}])
        for bad in ([],[{"yes":True,"empty":None,"rank":3}],[{"yes":1,"empty":None,"rank":1}]):
            with self.assertRaises(ContractError): validate_payload(s,bad)
        date=compile_schema({"type":"string","format":"lfc-utc-millis"})
        validate_payload(date,"2026-12-22T06:40:00.000Z")
        with self.assertRaises(ContractError): validate_payload(date,"2026-02-30T06:40:00.000Z")

    def test_unsupported_schema_and_ref(self):
        for s in ({"type":"string","pattern":".*"},{"type":"number"},{"type":"object","properties":{}},
                  {"type":"integer","minimum":5,"maximum":3},{"type":"integer","enum":[1,1]},
                  {"type":"boolean","enum":[1]},{"$ref":"https://outside.invalid/schema"},{"$ref":"#/components/schemas/missing"}):
            with self.subTest(schema=s):
                with self.assertRaises(ContractError): compile_schema(s)
        with self.assertRaises(ContractError): compile_schema({"$ref":"#/components/schemas/loop"},{"loop":{"$ref":"#/components/schemas/loop"}})

    def test_contract_unknown_keys_and_provider(self):
        for patch in ({"servers":[]},{"x-lfc-provider":"external"},{"openapi":"3.0.0"},{"info":{"title":"x","version":"latest"}}):
            raw=deepcopy(self.raw);raw.update(patch)
            with self.assertRaises(ContractError): compile_contract(raw)

    def test_contract_security_and_path_bindings(self):
        raw=deepcopy(self.raw);raw["paths"]["/synthetic/v1/registrations"]["post"]["security"]=[]
        with self.assertRaises(ContractError): compile_contract(raw)
        raw=deepcopy(self.raw);raw["paths"]["/synthetic/v1/events/{event_id}"]["get"]["parameters"]=[]
        with self.assertRaises(ContractError): compile_contract(raw)
        raw=deepcopy(self.raw);raw["paths"]["/synthetic/v1/registrations"]["post"]["operationId"]="getDemoEvent"
        with self.assertRaises(ContractError): compile_contract(raw)
        raw=deepcopy(self.raw);raw["paths"]["/synthetic/v1/events/{event_id}"]["get"]["security"]=[{"missing":[]}]
        with self.assertRaises(ContractError): compile_contract(raw)

    def test_compatible_and_breaking(self):
        good=compare_contracts(self.contract,compile_contract(load("demo-v1-compatible.json")))
        self.assertTrue(good["compatible"])
        bad=compare_contracts(self.contract,compile_contract(load("demo-v1-breaking.json")))
        codes={i["code"] for i in bad["issues"]}
        self.assertTrue({"REQUEST_BODY_BREAK","RESPONSE_BODY_BREAK","SECURITY_CHANGED"}<=codes)

    def test_more_breaking_examples(self):
        for action in ("remove-op","new-required","closed-response","new-response-code","capability","major","version-reuse"):
            raw=deepcopy(self.raw)
            if action != "version-reuse": raw["info"]["version"]="1.1.0"
            if action=="remove-op": raw["paths"].pop("/synthetic/v1/events/{event_id}")
            elif action=="new-required":
                raw["components"]["schemas"]["Request"]["properties"]["note"]={"type":"string"}
                raw["components"]["schemas"]["Request"]["required"].append("note")
            elif action=="closed-response":
                # old strict client rejects a newly emitted field
                old=deepcopy(self.raw);old["components"]["schemas"]["Result"]["additionalProperties"]=False
                raw["components"]["schemas"]["Result"]["properties"]["note"]={"type":"string"}
                raw["components"]["schemas"]["Result"]["additionalProperties"]=False
                self.assertFalse(compare_contracts(compile_contract(old),compile_contract(raw))["compatible"])
                continue
            elif action=="new-response-code":
                raw["paths"]["/synthetic/v1/registrations"]["post"]["responses"]["202"]={"description":"Pending"}
            elif action=="capability": raw["x-lfc-capabilities"].remove("demo.create")
            elif action=="major": raw["info"]["version"]="2.0.0"
            elif action=="version-reuse": raw["x-lfc-capabilities"].append("new")
            with self.subTest(action=action): self.assertFalse(compare_contracts(self.contract,compile_contract(raw))["compatible"])

    def test_security_scheme_and_downgrade(self):
        raw=deepcopy(self.raw);raw["info"]["version"]="1.1.0"
        raw["components"]["securitySchemes"]["staffBearer"]["bearerFormat"]="DifferentFormat"
        codes={i["code"] for i in compare_contracts(self.contract,compile_contract(raw))["issues"]}
        self.assertIn("SECURITY_CHANGED",codes)
        raw=deepcopy(self.raw);raw["info"]["version"]="1.0.0-rc.1"
        codes={i["code"] for i in compare_contracts(self.contract,compile_contract(raw))["issues"]}
        self.assertIn("VERSION_DOWNGRADE",codes)

    def test_explicit_negotiation(self):
        allowed=negotiate(self.contract,major=1,tested_versions=["1.0.0"],required_capabilities=["catalog.read"])
        self.assertTrue(allowed["compatible"])
        for major, versions, caps, code in [(2,["1.0.0"],[],"MAJOR_UNSUPPORTED"),(1,["1.1.0"],[],"VERSION_NOT_TESTED"),(1,["1.0.0"],["other"],"CAPABILITY_MISSING")]:
            with self.subTest(code=code):
                self.assertEqual(negotiate(self.contract,major=major,tested_versions=versions,required_capabilities=caps)["code"],code)
        raw=deepcopy(self.raw); raw["info"]["version"]="1.0.0-dev.1"
        prerelease=compile_contract(raw)
        self.assertEqual(negotiate(prerelease,major=1,tested_versions=["1.0.0-dev.1"],required_capabilities=[])["code"],"PRERELEASE_NOT_ALLOWED")
        self.assertTrue(negotiate(prerelease,major=1,tested_versions=["1.0.0-dev.1"],required_capabilities=[],allow_prerelease=True)["compatible"])
