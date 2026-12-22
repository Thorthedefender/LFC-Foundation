"""Local-only contract tool commands, returning actionable nonzero statuses."""
import argparse
import json
from pathlib import Path
import sys

from ..governance.io import RegistryInputError, read_registry
from .document import compile_contract
from .errors import ContractError
from .schema import validate_payload
from .compatibility import compare_contracts
from .negotiation import negotiate


def register(commands):
    check=commands.add_parser("contract-check",help="Compile the LFC OpenAPI profile.")
    check.add_argument("--contract",type=Path,required=True)
    compare=commands.add_parser("contract-compare",help="Check backwards compatibility conservatively.")
    compare.add_argument("--old",type=Path,required=True)
    compare.add_argument("--new",type=Path,required=True)
    neg=commands.add_parser("contract-negotiate",help="Check explicit tested version and capabilities.")
    neg.add_argument("--contract",type=Path,required=True)
    neg.add_argument("--major",type=int,required=True)
    neg.add_argument("--tested-version",action="append",required=True)
    neg.add_argument("--require-capability",action="append",default=[])
    neg.add_argument("--allow-prerelease",action="store_true")
    payload=commands.add_parser("contract-payload",help="Validate request or response body against contract.")
    payload.add_argument("--contract",type=Path,required=True)
    payload.add_argument("--operation",required=True)
    payload.add_argument("--kind",choices=("request","response"),required=True)
    payload.add_argument("--status")
    payload.add_argument("--payload",type=Path,required=True)


def _load(path):
    return compile_contract(read_registry(path))


def handle(args):
    try:
        if args.command=="contract-compare":
            outcome=compare_contracts(_load(args.old),_load(args.new))
            ok=outcome["compatible"]
        else:
            contract=_load(args.contract)
            if args.command=="contract-check":
                outcome={"ok":True,"provider":contract.provider,"version":contract.version,
                         "operation_count":len(contract.operations),"capabilities":contract.capabilities}
                ok=True
            elif args.command=="contract-negotiate":
                outcome=negotiate(contract,major=args.major,tested_versions=args.tested_version,
                                  required_capabilities=args.require_capability,allow_prerelease=args.allow_prerelease)
                ok=outcome["compatible"]
            else:
                op=contract.operation(args.operation)
                if args.kind=="request":
                    if args.status is not None or op.request is None:
                        raise ContractError("PAYLOAD_CONTEXT","Request body is not documented for this context.")
                    schema=op.request[1]
                else:
                    schema=op.responses.get(args.status)
                    if schema is None:
                        raise ContractError("PAYLOAD_CONTEXT","Response body is not documented for this status.")
                validate_payload(schema,read_registry(args.payload))
                outcome={"ok":True,"operation":op.id}
                ok=True
    except RegistryInputError as exc:
        print(json.dumps({"code":"CONTRACT_INPUT_INVALID","message":str(exc)},sort_keys=True),file=sys.stderr)
        return 2
    except ContractError as exc:
        print(json.dumps({"ok":False,"issue":exc.as_dict()},sort_keys=True))
        return 3
    print(json.dumps(outcome,sort_keys=True))
    return 0 if ok else 3
