from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scanner import AuditError, create_plan, load_cases, run_audit
from .source_audit import CONFIDENCE_RANK, SourceAuditError, scan_source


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
    audit.add_argument("--test-token-env", help="Variable d’environnement par défaut du jeton de test; surchargeable par cas.")
    audit.add_argument("--auth-header", default="Authorization", help="En-tête d’authentification (Authorization, Cookie ou X-*).")
    audit.add_argument("--auth-prefix", default="Bearer", help="Préfixe devant le jeton; chaîne vide pour une clé brute.")
    audit.add_argument("--success-text", help="Texte littéral attendu dans les réponses autorisées (lecture bornée à 64 KiB).")
    audit.add_argument("--denied-text", help="Texte littéral de refus; détecte aussi les refus renvoyés avec HTTP 2xx.")
    audit.add_argument("--delay", type=float, default=1.0, help="Pause en secondes (0 à 60), par défaut 1.")
    audit.add_argument("--format", choices=("json", "sarif"), default="json", help="Format du rapport (SARIF 2.1.0 ou JSON).")
    audit.add_argument("--output", type=Path, help="Fichier de rapport; stdout par défaut.")
    audit.add_argument("--dry-run", action="store_true", help="Valider la portée et afficher le plan sans envoyer de requête.")
    audit.add_argument("--i-have-authorization", action="store_true", help="Confirmer l’autorisation de tester cette origine.")
    source = subparsers.add_parser(
        "source-audit",
        help="Repérer localement des écarts de garde entre handlers Next.js voisins.",
    )
    source.add_argument("path", nargs="?", type=Path, default=Path("."), help="Dossier local à analyser.")
    source.add_argument("--min-confidence", choices=("low", "medium", "high"), default="low")
    source.add_argument("--fail-on", choices=("none", "low", "medium", "high"), default="high")
    source.add_argument("--format", choices=("json", "sarif"), default="json")
    source.add_argument("--output", type=Path, help="Fichier de rapport; stdout par défaut.")
    return parser


def _source_to_sarif(report: dict) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Wazuu",
                        "version": report["version"],
                        "rules": [
                            {
                                "id": "WAZUU002",
                                "name": "PossibleSourceAuthorizationGap",
                                "shortDescription": {
                                    "text": "Possible missing object-level authorization check"
                                },
                                "defaultConfiguration": {"level": "warning"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "WAZUU002",
                        "ruleIndex": 0,
                        "level": "warning",
                        "message": {"text": finding["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": finding["file"]},
                                    "region": {"startLine": finding["line"]},
                                }
                            }
                        ],
                        "properties": {
                            "confidence": finding["confidence"],
                            "score": finding["score"],
                            "resource": finding["resource"],
                            "guardedSiblings": finding["guarded_siblings"],
                        },
                    }
                    for finding in report["findings"]
                ],
                "properties": {
                    "frameworks": report["scope"]["frameworks"],
                    "networkRequestsSent": 0,
                },
            }
        ],
    }


def _to_sarif(report: dict) -> dict:
    findings = [
        {
            "ruleId": "WAZUU001",
            "ruleIndex": 0,
            "level": "warning",
            "message": {
                "text": (
                    f"Possible IDOR candidate in case {result['case']}: "
                    f"owner returned HTTP {result['owner_status']} and test account "
                    f"returned HTTP {result['test_status']}."
                )
            },
            "properties": {
                "case": result["case"],
                "ownerStatus": result["owner_status"],
                "testStatus": result["test_status"],
                "ownerSuccessTextMatched": result.get("owner_success_text_matched"),
                "ownerDeniedTextMatched": result.get("owner_denied_text_matched"),
                "testSuccessTextMatched": result.get("test_success_text_matched"),
                "testDeniedTextMatched": result.get("test_denied_text_matched"),
            },
        }
        for result in report["results"]
        if result["outcome"] == "possible_idor"
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Wazuu",
                        "version": report["version"],
                        "rules": [
                            {
                                "id": "WAZUU001",
                                "name": "PossibleIDOR",
                                "shortDescription": {
                                    "text": "Possible object-level authorization issue"
                                },
                                "defaultConfiguration": {"level": "warning"},
                            }
                        ],
                    }
                },
                "results": findings,
                "properties": {
                    "origin": report["scope"]["origin"],
                    "method": report["scope"]["method"],
                },
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "source-audit":
        try:
            report = scan_source(args.path, args.min_confidence)
            output_report = _source_to_sarif(report) if args.format == "sarif" else report
            serialized = json.dumps(output_report, indent=2, ensure_ascii=True) + "\n"
            if args.output:
                args.output.write_text(serialized, encoding="utf-8")
            else:
                sys.stdout.write(serialized)
            if args.fail_on == "none":
                return 0
            threshold = CONFIDENCE_RANK[args.fail_on]
            return int(any(
                CONFIDENCE_RANK[finding["confidence"]] >= threshold
                for finding in report["findings"]
            ))
        except SourceAuditError as exc:
            print(f"wazuu: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"wazuu: impossible d’écrire le rapport : {exc}", file=sys.stderr)
            return 2

    if not args.i_have_authorization:
        parser.error("confirmez l’autorisation avec --i-have-authorization")
    if args.dry_run and args.format != "json":
        parser.error("--dry-run ne prend en charge que le format JSON")

    try:
        cases = load_cases(args.cases)
        if args.dry_run:
            report = create_plan(
                url_template=args.url_template,
                allowed_origin=args.allow_origin,
                cases=cases,
                test_token_env=args.test_token_env,
                delay_seconds=args.delay,
                auth_header=args.auth_header,
                auth_prefix=args.auth_prefix,
                success_text=args.success_text,
                denied_text=args.denied_text,
            )
        else:
            report = run_audit(
                url_template=args.url_template,
                allowed_origin=args.allow_origin,
                cases=cases,
                test_token_env=args.test_token_env,
                delay_seconds=args.delay,
                auth_header=args.auth_header,
                auth_prefix=args.auth_prefix,
                success_text=args.success_text,
                denied_text=args.denied_text,
            )
        output_report = _to_sarif(report) if args.format == "sarif" else report
        serialized = json.dumps(output_report, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            args.output.write_text(serialized, encoding="utf-8")
        else:
            sys.stdout.write(serialized)
        if args.dry_run:
            return 0
        return 1 if report["summary"]["possible_idor"] else 0
    except AuditError as exc:
        print(f"wazuu: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"wazuu: impossible d’écrire le rapport : {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
