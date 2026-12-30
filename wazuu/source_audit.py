from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import __version__

METHODS = "GET|HEAD|POST|PUT|PATCH|DELETE"
HANDLER_PATTERN = re.compile(
    rf"\bexport\s+(?:(?:async)\s+)?function\s+({METHODS})\b"
    rf"|\bexport\s+const\s+({METHODS})\s*=",
    re.IGNORECASE,
)
RESOURCE_PATTERN = re.compile(
    r"(?:\bprisma|this\.prisma|\bdb|\btx)\s*\.\s*([A-Za-z_$][\w$]*)"
    r"\s*\.\s*(?:find\w*|count|aggregate|update\w*|delete\w*|create\w*)\s*\(",
    re.IGNORECASE,
)
SERVICE_RESOURCE_PATTERN = re.compile(
    r"\b(?:this\.)?([A-Za-z_$][\w$]*?)(?:Service|Repository|Repo|Model)"
    r"\s*\.\s*(?:get|find|load|read|download|fetch|list|update|delete)\w*\s*\(",
    re.IGNORECASE,
)
QUERY_PATTERN = re.compile(
    r"\.(?:find\w*|count|aggregate|update\w*|delete\w*|create\w*|list\w*)\s*\(",
    re.IGNORECASE,
)
SCOPE_KEY_PATTERN = re.compile(
    r"\b(userId|ownerId|createdById|authorId|teamId|workspaceId|projectId|"
    r"accountId|organizationId|orgId|tenantId|memberId|customerId|companyId)"
    r"(?=\s*:|\s*[,}])",
    re.IGNORECASE,
)
GUARD_CALL_PATTERN = re.compile(
    r"\b(?:verify\w*(?:access|owner|permission|membership)|"
    r"assert\w*(?:access|owner|permission|membership)|"
    r"authorize\w*|check\w*(?:access|owner|permission|membership)|"
    r"ensure\w*(?:access|owner|permission|membership)|"
    r"require\w*(?:access|permission|membership)|canAccess\w*)\s*\(",
    re.IGNORECASE,
)
IGNORED_PARTS = {
    ".git", ".next", "build", "coverage", "dist", "node_modules", "test",
    "tests", "__tests__",
}
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


class SourceAuditError(Exception):
    """An invalid local source-audit request or unreadable project."""


@dataclass(frozen=True)
class SourceHandler:
    file: str
    line: int
    method: str
    route: str
    path_params: tuple[str, ...]
    resources: tuple[str, ...]
    guards: tuple[str, ...]
    suppression_reason: str | None = None


@dataclass(frozen=True)
class SourceFinding:
    confidence: str
    score: float
    file: str
    line: int
    method: str
    route: str
    resource: str
    guarded_siblings: tuple[str, ...]
    message: str


@dataclass(frozen=True)
class SuppressedFinding:
    file: str
    line: int
    method: str
    route: str
    resource: str
    reason: str


def _mask_comments_and_strings(source: str) -> str:
    masked = list(source)
    index = 0
    state = "code"
    quote = ""
    while index < len(source):
        char = source[index]
        next_char = source[index + 1] if index + 1 < len(source) else ""
        if state == "code":
            if char == "/" and next_char in ("/", "*"):
                state = "line_comment" if next_char == "/" else "block_comment"
                masked[index] = masked[index + 1] = " "
                index += 2
                continue
            if char in ("'", '"', "`"):
                quote = char
                state = "string"
                masked[index] = " "
                index += 1
                continue
            index += 1
            continue
        if char == "\n":
            if state == "line_comment":
                state = "code"
            index += 1
            continue
        if state == "string":
            if char == "\\":
                masked[index] = " "
                if index + 1 < len(source):
                    if source[index + 1] != "\n":
                        masked[index + 1] = " "
                    index += 2
                    continue
            elif char == quote:
                masked[index] = " "
                state = "code"
                index += 1
                continue
        elif state == "block_comment" and char == "*" and next_char == "/":
            masked[index] = masked[index + 1] = " "
            state = "code"
            index += 2
            continue
        masked[index] = " "
        index += 1
    return "".join(masked)


def _matching_brace(masked: str, open_index: int) -> int | None:
    depth = 0
    for index in range(open_index, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def _matching_paren(masked: str, open_index: int) -> int | None:
    depth = 0
    for index in range(open_index, len(masked)):
        if masked[index] == "(":
            depth += 1
        elif masked[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _handler_body(source: str, masked: str, match: re.Match[str]) -> tuple[str, int] | None:
    if match.group(1):
        params_start = masked.find("(", match.end())
        params_end = _matching_paren(masked, params_start) if params_start != -1 else None
        if params_end is None:
            return None
        open_index = masked.find("{", params_end + 1)
    else:
        arrow_index = masked.find("=>", match.end())
        if arrow_index == -1:
            return None
        open_index = masked.find("{", arrow_index + 2)
        next_semicolon = masked.find(";", arrow_index + 2)
        next_handler = HANDLER_PATTERN.search(masked, arrow_index + 2)
        if next_semicolon != -1 and next_semicolon < open_index:
            return None
        if next_handler and next_handler.start() < open_index:
            return None
    if open_index == -1:
        return None
    close_index = _matching_brace(masked, open_index)
    if close_index is None:
        return None
    start_line = source.count("\n", 0, match.start()) + 1
    return source[open_index + 1:close_index], start_line


def _normalize_resource(resource: str) -> str:
    value = resource.replace("_", "").replace("-", "").lower()
    return value[:-1] if value.endswith("s") else value


def _route_path(root: Path, file_path: Path) -> str:
    relative = file_path.relative_to(root)
    parts = list(relative.parts[:-1])
    if parts and parts[0] in ("app", "src"):
        parts.pop(0)
    if parts and parts[0] == "app":
        parts.pop(0)
    if parts and parts[-1] == "api":
        parts.pop()
    route_parts = ["/" if part.startswith("(") and part.endswith(")") else part for part in parts]
    route = "/" + "/".join(part for part in route_parts if part != "/")
    route = re.sub(r"\[([^\]]+)\]", r":\1", route)
    return route.rstrip("/") or "/"


def _route_resource_names(route: str) -> tuple[str, ...]:
    segments = [segment for segment in route.split("/") if segment]
    candidates = []
    for index, segment in enumerate(segments):
        if not segment.startswith(":") or index == 0:
            continue
        previous = segments[index - 1]
        if previous.startswith(":") or previous.lower() == "api":
            continue
        parameter_name = segment[1:].lower()
        resource_name = _normalize_resource(previous)
        parameter_resource = _normalize_resource(re.sub(r"id$", "", parameter_name))
        if index == len(segments) - 1 or parameter_resource == resource_name:
            candidates.append(resource_name)
    return (candidates[-1],) if candidates and len(candidates[-1]) > 1 else ()


def _resource_names(body: str) -> tuple[str, ...]:
    resources = {
        _normalize_resource(match.group(1))
        for match in RESOURCE_PATTERN.finditer(body)
        if len(_normalize_resource(match.group(1))) > 1
    }
    resources.update(
        _normalize_resource(match.group(1))
        for match in SERVICE_RESOURCE_PATTERN.finditer(body)
        if len(_normalize_resource(match.group(1))) > 1
    )
    return tuple(sorted(resources))


def _guard_signals(body: str) -> tuple[str, ...]:
    signals = {
        f"call:{match.group(0).split('(')[0].strip()}"
        for match in GUARD_CALL_PATTERN.finditer(body)
    }
    query_ranges = [
        (match.start(), min(len(body), match.start() + 1200))
        for match in QUERY_PATTERN.finditer(body)
    ]
    for match in SCOPE_KEY_PATTERN.finditer(body):
        if any(start <= match.start() <= end for start, end in query_ranges):
            signals.add(f"scope:{match.group(1)}")
    return tuple(sorted(signals))


def _scan_file(root: Path, path: Path) -> list[SourceHandler]:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SourceAuditError(f"Impossible de lire {path.relative_to(root)} : {exc}") from exc
    masked = _mask_comments_and_strings(source)
    route = _route_path(root, path)
    path_params = tuple(re.findall(r":([^/]+)", route))
    lines = source.splitlines()
    handlers: list[SourceHandler] = []
    for match in HANDLER_PATTERN.finditer(masked):
        extracted = _handler_body(source, masked, match)
        if extracted is None:
            continue
        body, line = extracted
        resources = tuple(sorted(set(
            _resource_names(_mask_comments_and_strings(body))
            + _route_resource_names(route)
        )))
        if not resources:
            continue
        previous_line = line - 2
        while previous_line >= 0 and not lines[previous_line].strip():
            previous_line -= 1
        suppression_reason = None
        if previous_line >= 0:
            directive = re.fullmatch(
                r"\s*//\s*wazuu:ignore-next-line\s+--\s*(\S(?:.*\S)?)\s*",
                lines[previous_line],
                re.IGNORECASE,
            )
            if directive:
                suppression_reason = directive.group(1)
        handlers.append(SourceHandler(
            file=path.relative_to(root).as_posix(),
            line=line,
            method=(match.group(1) or match.group(2)).upper(),
            route=route,
            path_params=path_params,
            resources=resources,
            guards=_guard_signals(_mask_comments_and_strings(body)),
            suppression_reason=suppression_reason,
        ))
    return handlers


def scan_source(
    root: Path,
    min_confidence: str = "low",
) -> dict[str, Any]:
    if min_confidence not in CONFIDENCE_RANK:
        raise SourceAuditError("La confiance minimale doit être low, medium ou high.")
    try:
        resolved_root = root.expanduser().resolve(strict=True)
    except OSError as exc:
        raise SourceAuditError(f"Chemin de projet invalide : {exc}") from exc
    if not resolved_root.is_dir():
        raise SourceAuditError("Le chemin source doit désigner un dossier local.")

    handlers: list[SourceHandler] = []
    for path in sorted(resolved_root.rglob("route.ts")):
        if any(part in IGNORED_PARTS for part in path.relative_to(resolved_root).parts):
            continue
        handlers.extend(_scan_file(resolved_root, path))

    groups: dict[str, list[SourceHandler]] = {}
    for handler in handlers:
        for resource in handler.resources:
            groups.setdefault(resource, []).append(handler)

    best: dict[tuple[str, int, str], SourceFinding] = {}
    suppressed: dict[tuple[str, int, str], SuppressedFinding] = {}
    for resource, group in groups.items():
        if len(group) < 2:
            continue
        guarded = [handler for handler in group if handler.guards]
        if not guarded:
            continue
        group_size = len(group)
        ratio = len(guarded) / group_size
        for handler in group:
            if handler.guards or not handler.path_params:
                continue
            if handler.suppression_reason is not None:
                key = (handler.file, handler.line, resource)
                suppressed[key] = SuppressedFinding(
                    file=handler.file,
                    line=handler.line,
                    method=handler.method,
                    route=handler.route,
                    resource=resource,
                    reason=handler.suppression_reason,
                )
                continue
            score = min(
                1.0,
                ratio + (0.15 if handler.method in {"POST", "PUT", "PATCH", "DELETE"} else 0)
                + (0.15 if len(guarded) >= 2 else 0) + 0.1,
            )
            confidence = "low"
            if len(guarded) >= 2 and ratio >= 0.6:
                confidence = "high"
            elif ratio >= 0.4:
                confidence = "medium"
            if CONFIDENCE_RANK[confidence] < CONFIDENCE_RANK[min_confidence]:
                continue
            siblings = tuple(
                f"{item.method} {item.route} ({', '.join(item.guards)})"
                for item in guarded[:3]
            )
            finding = SourceFinding(
                confidence=confidence,
                score=round(score, 2),
                file=handler.file,
                line=handler.line,
                method=handler.method,
                route=handler.route,
                resource=resource,
                guarded_siblings=siblings,
                message=(
                    f"{handler.method} {handler.route} touche « {resource} » sans signal "
                    f"d’autorisation détecté, alors que {len(guarded)} handler(s) voisin(s) "
                    "en ont un. Vérification manuelle requise."
                ),
            )
            key = (finding.file, finding.line, resource)
            previous = best.get(key)
            if previous is None or finding.score > previous.score:
                best[key] = finding

    findings = sorted(best.values(), key=lambda item: (-item.score, item.file, item.line))
    report = {
        "tool": "Wazuu",
        "version": __version__,
        "mode": "local-source-audit",
        "scope": {
            "root": str(resolved_root),
            "frameworks": ["Next.js App Router"],
            "handlers_analyzed": len(handlers),
            "network_requests_sent": 0,
        },
        "summary": {
            confidence: sum(finding.confidence == confidence for finding in findings)
            for confidence in ("high", "medium", "low")
        },
        "findings": [asdict(finding) for finding in findings],
        "suppressed_findings": [
            asdict(item) for item in sorted(suppressed.values(), key=lambda item: (item.file, item.line, item.resource))
        ],
    }
    report["summary"]["suppressed"] = len(suppressed)
    report["note"] = "Heuristic leads only: inspect each handler and its authorization flow manually."
    return report
