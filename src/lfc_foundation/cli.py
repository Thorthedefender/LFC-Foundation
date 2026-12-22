"""Documented local entry point for the Foundation scaffold."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from collections.abc import Sequence

from .config import ConfigError, load_config
from .diagnostics import report
from .version import VERSION
from .governance import validate_inventory
from .governance.io import RegistryInputError, read_registry
from .contracts.cli import register as register_contracts, handle as handle_contract
from .framework import FrameworkError
from .framework.reference import run_reference
from .permissions import describe_vocabulary
from .diagnostic.demo import demo as diagnostic_demo


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="lfc-foundation", description="LFC local engineering tools")
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("version", help="Print the development version.")
    doctor = commands.add_parser("doctor", help="Validate local configuration and runtime readiness.")
    doctor.add_argument("--config", type=Path, help="Path to a local-only JSON config.")
    validator = commands.add_parser('validate-governance', help='Validate local governance and dependency records.')
    validator.add_argument('--governance', type=Path, required=True)
    validator.add_argument('--dependencies', type=Path, required=True)
    demo=commands.add_parser('framework-demo', help='Run the local synthetic framework reference application.')
    demo.add_argument('--config',type=Path)
    demo.add_argument('--label',default='Synthetic fixture')
    register_contracts(commands)
    commands.add_parser('permissions',help='Print permission vocabulary and non-authorizing role templates.')
    commands.add_parser('diagnostic-demo',help='Run synthetic local logging, error and metric reference.')
    return root


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "version":
        print(VERSION)
        return 0
    if args.command == 'diagnostic-demo':
        print(json.dumps(diagnostic_demo(),sort_keys=True))
        return 0
    if args.command == 'permissions':
        print(json.dumps(describe_vocabulary(),sort_keys=True))
        return 0
    if args.command == 'framework-demo':
        try:
            result=run_reference(load_config(args.config),args.label)
        except ConfigError as exc:
            print(json.dumps({'code':'CONFIG_INVALID','message':str(exc)},sort_keys=True),file=sys.stderr)
            return 2
        except FrameworkError as exc:
            print(json.dumps(exc.as_dict(),sort_keys=True),file=sys.stderr)
            return 3
        print(json.dumps(result,sort_keys=True))
        return 0 if result['startup']['ready'] and result['shutdown']['state']=='STOPPED' and not result['shutdown']['cleanup_deadline_exceeded'] else 3
    if args.command.startswith('contract-'):
        return handle_contract(args)
    if args.command == 'validate-governance':
        try:
            result = validate_inventory(read_registry(args.governance), read_registry(args.dependencies))
        except RegistryInputError as exc:
            print(json.dumps({'code': 'REGISTRY_INPUT_INVALID', 'message': str(exc)}, sort_keys=True), file=sys.stderr)
            return 2
        print(json.dumps(result, sort_keys=True))
        return 0 if result['ok'] else 3
    try:
        result = report(load_config(args.config))
    except ConfigError as exc:
        print(json.dumps({"code": "CONFIG_INVALID", "message": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ready"] else 1
