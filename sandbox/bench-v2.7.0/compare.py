"""Compare Veilmcp findings from the vulnerable and patched reference servers.

The catalog in ``advisories.json`` is the verified list. A rule id on an
advisory means a finding with that ``owasp`` value counts as a detection.
``veilmcp_rule: null`` stays "not detected yet" even when other rules fire.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

NOT_DETECTED = "not detected yet"
SIDES = ("vulnerable", "patched")
BENCH = Path(__file__).resolve().parent
CATALOG_PATH = BENCH / "advisories.json"
GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")
SEVERITIES = ("critical", "high", "medium", "low")


def load_catalog(path: Path | None = None) -> dict:
    return json.loads((path or CATALOG_PATH).read_text(encoding="utf-8"))


def parse_version(value: str) -> tuple[int, ...]:
    """Numeric components, so 2026.11.4 sorts before 2026.11.27."""
    parts = value.split(".")
    if not parts or any(not part.isdigit() for part in parts):
        raise ValueError(f"not a numeric version: {value!r}")
    return tuple(int(part) for part in parts)


def version_in_range(version: str, bounds: dict) -> bool:
    """True when ``version`` sits in the advisory's affected bounds.

    Bounds use ``equal``, ``min_inclusive``, ``max_inclusive`` and
    ``max_exclusive``. At least one key is required.
    """
    if not bounds:
        raise ValueError("empty version range")
    allowed = {"equal", "min_inclusive", "max_inclusive", "max_exclusive"}
    unknown = set(bounds) - allowed
    if unknown:
        raise ValueError(f"unknown range keys: {sorted(unknown)}")
    current = parse_version(version)
    if "equal" in bounds and current != parse_version(bounds["equal"]):
        return False
    if "min_inclusive" in bounds and current < parse_version(bounds["min_inclusive"]):
        return False
    if "max_inclusive" in bounds and current > parse_version(bounds["max_inclusive"]):
        return False
    if "max_exclusive" in bounds and current >= parse_version(bounds["max_exclusive"]):
        return False
    return True


def validate_catalog(catalog: dict) -> list[str]:
    """Return human-readable problems. An empty list means the catalog is usable."""
    problems: list[str] = []
    servers = catalog.get("servers") or {}
    advisories = catalog.get("advisories") or []
    extra = catalog.get("not_in_bench") or []
    seen: set[str] = set()
    for item in [*advisories, *extra]:
        gid = item.get("id")
        if not isinstance(gid, str) or GHSA_RE.fullmatch(gid) is None:
            problems.append(f"bad advisory id: {gid!r}")
            continue
        if gid in seen:
            problems.append(f"duplicate advisory {gid}")
        seen.add(gid)
        if item.get("severity") not in SEVERITIES:
            problems.append(f"{gid} has no severity")
        if not item.get("summary"):
            problems.append(f"{gid} has no summary")
        if item.get("cve_id"):
            problems.append(f"{gid} has a CVE id this catalog does not expect: {item['cve_id']}")
        try:
            if not version_in_range(_pinned_vulnerable(item, servers), item.get("range") or {}):
                problems.append(f"{gid} vulnerable pin is outside {item.get('vulnerable_version_range')}")
            patched = _pinned_patched(item, servers)
            if version_in_range(patched, item.get("range") or {}):
                problems.append(f"{gid} patched version {patched} is still inside the affected range")
        except (KeyError, ValueError) as exc:
            problems.append(f"{gid} range check failed: {exc}")
    expected = catalog.get("verified") or {}
    counts = {name: 0 for name in SEVERITIES}
    for item in [*advisories, *extra]:
        if item.get("severity") in counts:
            counts[item["severity"]] += 1
    if len(advisories) + len(extra) != expected.get("advisory_count"):
        problems.append(
            f"advisory count is {len(advisories) + len(extra)}, catalog says {expected.get('advisory_count')}"
        )
    for name in SEVERITIES:
        if counts[name] != expected.get(name):
            problems.append(f"{name} count is {counts[name]}, catalog says {expected.get(name)}")
    for name, spec in servers.items():
        if spec.get("vulnerable") == spec.get("patched"):
            problems.append(f"{name} vulnerable and patched versions are the same")
        owned = [item for item in advisories if item.get("server") == name]
        if not owned:
            problems.append(f"{name} has no advisories")
    return problems


def _pinned_vulnerable(item: dict, servers: dict) -> str:
    server = item.get("server")
    if server in servers:
        return servers[server]["vulnerable"]
    # The everything advisory is outside the bench images. Its patched release
    # is recorded on the advisory; the last version before that is not run here.
    if item.get("range", {}).get("max_exclusive"):
        return _version_before(item["range"]["max_exclusive"])
    raise KeyError(server)


def _version_before(patched: str) -> str:
    """A synthetic predecessor used only to check an out-of-bench range parses.

    The real vulnerable pin for in-bench servers comes from ``servers``.
    """
    parts = list(parse_version(patched))
    if parts[-1] == 0:
        raise ValueError(f"cannot step back from {patched}")
    parts[-1] -= 1
    return ".".join(str(part) for part in parts)


def _pinned_patched(item: dict, servers: dict) -> str:
    server = item.get("server")
    if server in servers:
        patched = servers[server]["patched"]
        if patched != item.get("patched_versions"):
            raise ValueError(f"pin {patched} != advisory patched {item.get('patched_versions')}")
        return patched
    return str(item["patched_versions"])


def finding_key(finding: dict) -> tuple[str, str, str]:
    return (
        str(finding.get("owasp") or ""),
        str(finding.get("name") or ""),
        str(finding.get("severity") or ""),
    )


def diff_payloads(before: dict, after: dict) -> dict:
    """Findings present only before, only after, or on both sides.

    Identity is ``(owasp, name, severity)``. Detail text is kept from the
    before side when both exist, so a score change does not look like a new
    finding when the rule and the tool stayed the same. A changed detail is
    recorded separately.
    """
    before_findings = list(before.get("findings") or [])
    after_findings = list(after.get("findings") or [])
    before_index = {finding_key(item): item for item in before_findings}
    after_index = {finding_key(item): item for item in after_findings}
    only_before = [before_index[key] for key in before_index if key not in after_index]
    only_after = [after_index[key] for key in after_index if key not in before_index]
    unchanged = []
    detail_changed = []
    for key in before_index:
        if key not in after_index:
            continue
        left = before_index[key]
        right = after_index[key]
        if (left.get("detail") or "") == (right.get("detail") or ""):
            unchanged.append(left)
        else:
            detail_changed.append({"before": left, "after": right})
    return {
        "before_summary": before.get("summary"),
        "after_summary": after.get("summary"),
        "only_before": [_public_finding(item) for item in only_before],
        "only_after": [_public_finding(item) for item in only_after],
        "unchanged": [_public_finding(item) for item in unchanged],
        "detail_changed": [
            {"before": _public_finding(item["before"]), "after": _public_finding(item["after"])}
            for item in detail_changed
        ],
        "rules_before": sorted({item.get("owasp") for item in before_findings if item.get("owasp")}),
        "rules_after": sorted({item.get("owasp") for item in after_findings if item.get("owasp")}),
    }


def _public_finding(finding: dict) -> dict:
    return {
        "owasp": finding.get("owasp"),
        "name": finding.get("name"),
        "severity": finding.get("severity"),
        "detail": finding.get("detail"),
    }


def advisory_status(advisory: dict, before_findings: list[dict], after_findings: list[dict]) -> dict:
    """Detection is a matching rule id. A null rule is not detected on either side."""
    rule = advisory.get("veilmcp_rule")

    def detected(findings: list[dict]) -> bool:
        if not rule:
            return False
        return any(item.get("owasp") == rule and item.get("severity") != "error" for item in findings)

    before = detected(before_findings)
    after = detected(after_findings)
    return {
        "id": advisory["id"],
        "server": advisory.get("server"),
        "severity": advisory.get("severity"),
        "summary": advisory.get("summary"),
        "veilmcp_rule": rule or NOT_DETECTED,
        "gap": advisory.get("gap"),
        "candidate": advisory.get("candidate"),
        "before": "detected" if before else NOT_DETECTED,
        "after": "detected" if after else NOT_DETECTED,
        "fixed_in_scan": bool(before and not after),
    }


def server_report(server: str, catalog: dict, before: dict, after: dict) -> dict:
    spec = catalog["servers"][server]
    diff = diff_payloads(before, after)
    advisories = [
        advisory_status(item, list(before.get("findings") or []), list(after.get("findings") or []))
        for item in catalog.get("advisories") or []
        if item.get("server") == server
    ]
    return {
        "server": server,
        "package": spec["package"],
        "vulnerable": spec["vulnerable"],
        "patched": spec["patched"],
        "diff": diff,
        "advisories": advisories,
        "detected_before": sum(1 for item in advisories if item["before"] == "detected"),
        "detected_after": sum(1 for item in advisories if item["after"] == "detected"),
    }


def render_markdown(report: dict) -> str:
    diff = report["diff"]
    lines = [
        f"# {report['server']}: {report['vulnerable']} → {report['patched']}",
        "",
        f"Package `{report['package']}`. Passive Veilmcp scan, without `--active`.",
        "A finding that is present on both sides is something the rules saw in the tool",
        "surface. It is not, by itself, a detection of an advisory below.",
        "",
        "## Scan",
        "",
        "| Side | Alerts | Info | Errors |",
        "| --- | --- | --- | --- |",
        _summary_row("before", diff.get("before_summary")),
        _summary_row("after", diff.get("after_summary")),
        "",
        f"Rules before: {_rule_list(diff.get('rules_before'))}",
        f"Rules after: {_rule_list(diff.get('rules_after'))}",
        "",
        "### Only before the fix",
        "",
        *_finding_lines(diff.get("only_before") or []),
        "",
        "### Only after the fix",
        "",
        *_finding_lines(diff.get("only_after") or []),
        "",
        "### On both sides",
        "",
        *_finding_lines(diff.get("unchanged") or []),
        "",
        "### Same rule and tool, different detail",
        "",
        *_detail_lines(diff.get("detail_changed") or []),
        "",
        "## Advisories",
        "",
        "| Advisory | Severity | Veilmcp | Before | After | Missing check |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in report["advisories"]:
        lines.append(
            "| {id} | {severity} | {rule} | {before} | {after} | {candidate} |".format(
                id=item["id"],
                severity=item["severity"],
                rule=_cell(item["veilmcp_rule"]),
                before=_cell(item["before"]),
                after=_cell(item["after"]),
                candidate=_cell(item.get("candidate") or ""),
            )
        )
    lines.append("")
    return "\n".join(lines)


def render_summary(reports: list[dict], catalog: dict) -> str:
    lines = [
        "# Veilmcp before/after, reference servers v2.7.0",
        "",
        catalog.get("verified", {}).get("note", ""),
        "",
        "| Server | Vulnerable | Patched | Advisories | Detected before | Detected after | Only before | Only after |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for report in reports:
        diff = report["diff"]
        lines.append(
            "| {server} | {vulnerable} | {patched} | {count} | {before} | {after} | {left} | {right} |".format(
                server=report["server"],
                vulnerable=report["vulnerable"],
                patched=report["patched"],
                count=len(report["advisories"]),
                before=report["detected_before"],
                after=report["detected_after"],
                left=len(diff.get("only_before") or []),
                right=len(diff.get("only_after") or []),
            )
        )
    lines.extend(["", "Per-advisory rows are in each server report. `not detected yet` is a gap, not a pass.", ""])
    return "\n".join(lines)


def _summary_row(side: str, summary: dict | None) -> str:
    summary = summary or {}
    return f"| {side} | {summary.get('alerts', '')} | {summary.get('info', '')} | {summary.get('errors', '')} |"


def _rule_list(rules: list[str] | None) -> str:
    return ", ".join(rules) if rules else "(none)"


def _finding_lines(findings: list[dict]) -> list[str]:
    if not findings:
        return ["- none"]
    lines = []
    for item in findings:
        detail = _one_line(item.get("detail") or "")
        lines.append(f"- `{item.get('owasp')}` `{item.get('name')}` {item.get('severity')}: {detail}")
    return lines


def _detail_lines(pairs: list[dict]) -> list[str]:
    if not pairs:
        return ["- none"]
    lines = []
    for pair in pairs:
        before = pair["before"]
        after = pair["after"]
        left = _one_line(before.get("detail") or "")
        right = _one_line(after.get("detail") or "")
        lines.append(f"- `{before.get('owasp')}` `{before.get('name')}`: {left} → {right}")
    return lines


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _cell(text: str) -> str:
    return str(text).replace("|", "/")
