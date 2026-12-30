from __future__ import annotations

import json
import os
import re
import ssl
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import __version__

MAX_CASES = 100
MAX_DELAY_SECONDS = 60
REQUEST_TIMEOUT_SECONDS = 10
ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
ALLOWED_AUTH_HEADERS = {"authorization", "cookie"}


class AuditError(Exception):
    """An invalid audit configuration or failed request."""


@dataclass(frozen=True)
class AuditCase:
    object_id: str
    owner_token_env: str
    test_token_env: str | None = None


@dataclass(frozen=True)
class CaseResult:
    case: int
    outcome: str
    owner_status: int | None
    test_status: int | None


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        return None


def _validate_origin(url_template: str, allowed_origin: str) -> tuple[str, str, int]:
    if url_template.count("{id}") != 1:
        raise AuditError("L’URL doit contenir exactement un marqueur {id}.")
    remainder = url_template.replace("{id}", "")
    if "{" in remainder or "}" in remainder:
        raise AuditError("Seul le marqueur {id} est accepté dans l’URL.")

    try:
        target = urlsplit(url_template.replace("{id}", "wazuu-placeholder"))
        allowed = urlsplit(allowed_origin)
        target_hostname = target.hostname
        allowed_hostname = allowed.hostname
        target_port = target.port
        allowed_port = allowed.port
    except ValueError as exc:
        raise AuditError(f"Configuration d’URL invalide : {exc}") from exc
    if not target.scheme or not target_hostname or not allowed.scheme or not allowed_hostname:
        raise AuditError("L’URL et l’origine autorisée doivent être absolues.")
    if target.username or target.password or target.query or target.fragment:
        raise AuditError("L’URL ne doit pas contenir d’identifiants, de query ou de fragment.")
    if allowed.username or allowed.password or allowed.path not in ("", "/") or allowed.query or allowed.fragment:
        raise AuditError("L’origine autorisée doit contenir uniquement le schéma et l’hôte.")
    if target.scheme.lower() != allowed.scheme.lower() or target_hostname.lower().rstrip(".") != allowed_hostname.lower().rstrip("."):
        raise AuditError("L’URL cible ne correspond pas exactement à l’origine autorisée.")

    target_port = target_port if target_port is not None else (443 if target.scheme.lower() == "https" else 80)
    allowed_port = allowed_port if allowed_port is not None else (443 if allowed.scheme.lower() == "https" else 80)
    if target_port == 0 or allowed_port == 0:
        raise AuditError("Le port 0 n’est pas une cible valide.")
    if target_port != allowed_port:
        raise AuditError("Le port de l’URL cible ne correspond pas à l’origine autorisée.")
    if target.scheme.lower() != "https" and target_hostname.lower() not in ("localhost", "127.0.0.1", "::1"):
        raise AuditError("HTTPS est obligatoire, sauf pour les cibles locales.")
    return target.scheme.lower(), target_hostname.lower().rstrip("."), target_port


def load_cases(path: Path) -> list[AuditCase]:
    try:
        raw_cases = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuditError(f"Impossible de lire le fichier de cas JSON : {exc}") from exc
    if not isinstance(raw_cases, list) or not raw_cases:
        raise AuditError("Le fichier doit contenir une liste JSON non vide.")
    if len(raw_cases) > MAX_CASES:
        raise AuditError(f"Maximum {MAX_CASES} cas par exécution.")

    cases: list[AuditCase] = []
    for index, raw in enumerate(raw_cases, start=1):
        if not isinstance(raw, dict):
            raise AuditError(f"Le cas {index} doit être un objet JSON.")
        object_id = raw.get("id")
        owner_env = raw.get("owner_token_env")
        test_env = raw.get("test_token_env")
        if not isinstance(object_id, (str, int)) or isinstance(object_id, bool) or not str(object_id):
            raise AuditError(f"Le cas {index} doit fournir un id texte ou numérique non vide.")
        if not isinstance(owner_env, str) or not ENV_NAME_PATTERN.fullmatch(owner_env):
            raise AuditError(f"Le cas {index} doit fournir un owner_token_env valide.")
        if test_env is not None and (
            not isinstance(test_env, str) or not ENV_NAME_PATTERN.fullmatch(test_env)
        ):
            raise AuditError(f"Le cas {index} doit fournir un test_token_env valide.")
        cases.append(AuditCase(str(object_id), owner_env, test_env))
    return cases


def _validate_auth_header(auth_header: str, auth_prefix: str) -> None:
    if not HEADER_NAME_PATTERN.fullmatch(auth_header):
        raise AuditError("Nom d’en-tête d’authentification invalide.")
    normalized_header = auth_header.lower()
    if normalized_header not in ALLOWED_AUTH_HEADERS and not normalized_header.startswith("x-"):
        raise AuditError("Utilisez Authorization, Cookie ou un en-tête personnalisé X-*.")
    if (
        len(auth_prefix) > 128
        or any(not 0x20 <= ord(character) <= 0x7E for character in auth_prefix)
    ):
        raise AuditError("Préfixe d’authentification invalide.")


def _validate_configuration(
    url_template: str,
    allowed_origin: str,
    cases: list[AuditCase],
    test_token_env: str | None,
    delay_seconds: float,
    auth_header: str,
    auth_prefix: str,
) -> tuple[str, str, int]:
    origin = _validate_origin(url_template, allowed_origin)
    if not cases:
        raise AuditError("Au moins un cas de test est requis.")
    if len(cases) > MAX_CASES:
        raise AuditError(f"Maximum {MAX_CASES} cas par exécution.")
    if test_token_env is not None and not ENV_NAME_PATTERN.fullmatch(test_token_env):
        raise AuditError("Le nom de variable du jeton de test est invalide.")
    if not 0 <= delay_seconds <= MAX_DELAY_SECONDS:
        raise AuditError(f"Le délai doit être compris entre 0 et {MAX_DELAY_SECONDS} secondes.")
    _validate_auth_header(auth_header, auth_prefix)

    for index, case in enumerate(cases, start=1):
        if not ENV_NAME_PATTERN.fullmatch(case.owner_token_env):
            raise AuditError(f"Le nom de variable du jeton propriétaire du cas {index} est invalide.")
        case_test_env = case.test_token_env or test_token_env
        if case_test_env is None or not ENV_NAME_PATTERN.fullmatch(case_test_env):
            raise AuditError(f"Le cas {index} doit définir un jeton de test valide.")
    return origin


def _request_status(url: str, token: str, opener: Any, auth_header: str, auth_prefix: str) -> int:
    if any(not 0x20 <= ord(character) <= 0x7E for character in token):
        raise AuditError("Un jeton contient des caractères d’en-tête interdits.")
    request = Request(
        url,
        headers={
            auth_header: f"{auth_prefix} {token}" if auth_prefix else token,
            "Accept": "application/json",
            "User-Agent": f"Wazuu/{__version__} (authorized IDOR audit)",
        },
        method="GET",
    )
    try:
        response = opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS)
    except HTTPError as exc:
        try:
            return exc.code
        finally:
            exc.close()
    except (URLError, TimeoutError, ssl.SSLError, OSError) as exc:
        raise AuditError(f"Échec de la requête HTTP : {exc.reason if isinstance(exc, URLError) else exc}") from exc
    try:
        return response.status
    finally:
        response.close()


def create_plan(
    url_template: str,
    allowed_origin: str,
    cases: list[AuditCase],
    test_token_env: str | None = None,
    delay_seconds: float = 1.0,
    auth_header: str = "Authorization",
    auth_prefix: str = "Bearer",
) -> dict[str, Any]:
    scheme, host, port = _validate_configuration(
        url_template, allowed_origin, cases, test_token_env,
        delay_seconds, auth_header, auth_prefix,
    )
    display_host = f"[{host}]" if ":" in host else host
    credentials = sorted({
        env_name
        for case in cases
        for env_name in (case.owner_token_env, case.test_token_env or test_token_env)
        if env_name is not None
    })
    return {
        "tool": "Wazuu",
        "version": __version__,
        "mode": "dry-run",
        "scope": {
            "origin": f"{scheme}://{display_host}:{port}",
            "method": "GET",
            "cases_planned": len(cases),
            "maximum_requests": len(cases) * 2,
            "delay_seconds": delay_seconds,
            "auth_header": auth_header,
        },
        "credentials_required": credentials,
        "network_requests_sent": 0,
    }


def run_audit(
    url_template: str,
    allowed_origin: str,
    cases: list[AuditCase],
    test_token_env: str | None = None,
    delay_seconds: float = 1.0,
    auth_header: str = "Authorization",
    auth_prefix: str = "Bearer",
) -> dict[str, Any]:
    scheme, host, port = _validate_configuration(
        url_template, allowed_origin, cases, test_token_env,
        delay_seconds, auth_header, auth_prefix,
    )

    try:
        opener = build_opener(_NoRedirectHandler())
        display_host = f"[{host}]" if ":" in host else host
        origin = f"{scheme}://{display_host}:{port}"
        results: list[CaseResult] = []

        for index, case in enumerate(cases, start=1):
            owner_token = os.environ.get(case.owner_token_env)
            if not owner_token:
                raise AuditError(f"La variable d’environnement {case.owner_token_env} du cas {index} est absente ou vide.")
            test_env = case.test_token_env or test_token_env
            if test_env is None:
                raise AuditError(f"Le cas {index} ne définit pas de jeton de test.")
            test_token = os.environ.get(test_env)
            if not test_token:
                raise AuditError(f"La variable d’environnement {test_env} du cas {index} est absente ou vide.")
            if owner_token == test_token:
                raise AuditError(f"Le cas {index} utilise le même jeton pour le propriétaire et le compte de test.")

            url = url_template.replace("{id}", quote(case.object_id, safe=""))
            owner_status = _request_status(url, owner_token, opener, auth_header, auth_prefix)
            if not 200 <= owner_status < 300:
                results.append(CaseResult(index, "inconclusive", owner_status, None))
                if delay_seconds and index < len(cases):
                    time.sleep(delay_seconds)
                continue

            if delay_seconds:
                time.sleep(delay_seconds)
            test_status = _request_status(url, test_token, opener, auth_header, auth_prefix)

            if 200 <= test_status < 300:
                outcome = "possible_idor"
            elif test_status in (401, 403, 404):
                outcome = "access_denied"
            else:
                outcome = "inconclusive"
            results.append(CaseResult(index, outcome, owner_status, test_status))
            if delay_seconds and index < len(cases):
                time.sleep(delay_seconds)

        counts = {name: sum(result.outcome == name for result in results)
                  for name in ("possible_idor", "access_denied", "inconclusive")}
        return {
            "tool": "Wazuu",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scope": {
                "origin": origin,
                "method": "GET",
                "cases_tested": len(results),
                "auth_header": auth_header,
            },
            "summary": counts,
            "results": [asdict(result) for result in results],
            "note": "A 2xx response from the test account is a finding candidate, not proof; verify account separation and application semantics.",
        }
    except ValueError as exc:
        raise AuditError("Paramètre de requête HTTP invalide (détails sensibles masqués).") from exc
