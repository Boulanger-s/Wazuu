from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scanner import AuditError, load_cases, run_audit


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wazuu",
        description="Auditeur CLI ciblé des contrôles d’accès aux objets (IDOR/BOLA).",
        epilog="N’utiliser que sur des systèmes explicitement autorisés. Aucun balayage d’identifiants n’est effectué.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    audit = subparsers.add_parser("audit", help="Comparer l’accès propriétaire et compte de test à des objets connus.")
    audit.add_argument("--url-template", required=True, help="URL GET contenant exactement un {id}.")
    audit.add_argument("--allow-origin", required=True, help="Origine exacte autorisée, p. ex. https://api.example.test")
    audit.add_argument("--cases", required=True, type=Path, help="Fichier JSON des identifiants et variables de jetons propriétaires.")
    audit.add_argument("--test-token-env", required=True, help="Variable d’environnement du jeton du compte de test.")
    audit.add_argument("--delay", type=float, default=1.0, help="Pause en secondes (0 à 60), par défaut 1.")
    audit.add_argument("--output", type=Path, help="Fichier JSON de rapport; stdout par défaut.")
    audit.add_argument("--i-have-authorization", action="store_true", help="Confirmer l’autorisation de tester cette origine.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if not args.i_have_authorization:
        parser.error("confirmez l’autorisation avec --i-have-authorization")

    try:
        cases = load_cases(args.cases)
        report = run_audit(
            url_template=args.url_template,
            allowed_origin=args.allow_origin,
            cases=cases,
            test_token_env=args.test_token_env,
            delay_seconds=args.delay,
        )
        serialized = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            args.output.write_text(serialized, encoding="utf-8")
        else:
            sys.stdout.write(serialized)
        return 1 if report["summary"]["possible_idor"] else 0
    except AuditError as exc:
        print(f"wazuu: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"wazuu: impossible d’écrire le rapport : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
