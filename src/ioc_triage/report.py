"""Render the Markdown SOC report."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone

from .kql import build_query, huntable
from .models import IOCType, Status, TriagedIOC

_VERDICT_ORDER = ("malicious", "suspicious", "unknown", "benign")
_CONFIDENCE_ORDER = ("high", "medium", "low")
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]<>|#~])")


def defang(value: str, kind: IOCType) -> str:
    if kind in (IOCType.IPV4, IOCType.DOMAIN):
        return value.replace(".", "[.]")
    if kind is IOCType.URL:
        scheme, _, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        return f"{scheme.replace('tt', 'xx')}://{host.replace('.', '[.]')}{slash}{path}"
    return value


def _code(value: str) -> str:
    """Inline code that is safe inside a table cell."""
    return f"`{value.replace('`', '%60').replace('|', '%7C')}`"


def _prose(text: str, items: Sequence[TriagedIOC]) -> str:
    """Make model or API text safe to render: one line, no live links, no markup."""
    text = " ".join(text.split())
    for item in sorted(items, key=lambda i: -len(i.ioc.value)):
        text = text.replace(item.ioc.value, defang(item.ioc.value, item.ioc.type))
    text = re.sub(r"\bhttp(s?)://", r"hxxp\1://", text, flags=re.I)
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def _technique_link(technique_id: str) -> str:
    path = technique_id.replace(".", "/")
    return f"[{technique_id}](https://attack.mitre.org/techniques/{path}/)"


def build_report(
    items: Sequence[TriagedIOC],
    source_name: str,
    warnings: Sequence[str] = (),
    lookback_days: int = 14,
    generated_at: datetime | None = None,
) -> str:
    generated_at = generated_at or datetime.now(timezone.utc)
    ranked = sorted(
        items,
        key=lambda i: (
            _VERDICT_ORDER.index(i.verdict.verdict),
            _CONFIDENCE_ORDER.index(i.verdict.confidence),
        ),
    )
    counts = Counter(i.verdict.verdict for i in items)
    origins = sorted({i.verdict.origin for i in items})

    out = [
        "# IOC Triage Report",
        "",
        f"- **Generated:** {generated_at:%Y-%m-%d %H:%M} UTC",
        f"- **Input:** {_prose(source_name, ())}",
        f"- **Verdicts by:** {', '.join(origins) or 'none'}",
        f"- **Result:** {len(items)} IOCs: "
        + ", ".join(f"{counts[v]} {v}" for v in _VERDICT_ORDER),
        "",
        "> Verdicts are decision support. Confirm them before blocking anything.",
        "",
    ]

    unavailable = Counter(
        (r.source, r.summary)
        for i in items
        for r in i.enriched.results
        if r.status is Status.UNAVAILABLE
    )
    if warnings or unavailable:
        out += ["## Coverage gaps", ""]
        out += [f"- {_prose(w, ())}" for w in warnings]
        out += [
            f"- {source} unavailable for {count} IOC(s): {_prose(reason, ())}"
            for (source, reason), count in unavailable.items()
        ]
        out.append("")

    out += ["## Summary", "", "| Verdict | Confidence | Type | Indicator |", "|---|---|---|---|"]
    for i in ranked:
        out.append(
            f"| {i.verdict.verdict} | {i.verdict.confidence} | {i.ioc.type.value} "
            f"| {_code(defang(i.ioc.value, i.ioc.type))} |"
        )
    out.append("")

    techniques: dict[str, tuple[str, int]] = {}
    for i in ranked:
        for t in i.verdict.techniques:
            name, count = techniques.get(t.id, (t.name, 0))
            techniques[t.id] = (name, count + 1)
    if techniques:
        out += ["## MITRE ATT&CK", "", "| Technique | Name | IOCs |", "|---|---|---|"]
        for technique_id, (name, count) in sorted(techniques.items()):
            out.append(f"| {_technique_link(technique_id)} | {_prose(name, ())} | {count} |")
        out.append("")

    out += ["## Findings", ""]
    for number, i in enumerate(ranked, 1):
        out += [
            f"### {number}. {_code(defang(i.ioc.value, i.ioc.type))}",
            "",
            f"- **Verdict:** {i.verdict.verdict} ({i.verdict.confidence} confidence, "
            f"by {i.verdict.origin})",
            f"- **Why:** {_prose(i.verdict.rationale, items)}",
            f"- **Recommended action:** {_prose(i.verdict.recommended_action, items)}",
        ]
        if i.verdict.techniques:
            links = ", ".join(_technique_link(t.id) for t in i.verdict.techniques)
            out.append(f"- **ATT&CK:** {links}")
        for r in i.enriched.results:
            if r.status is not Status.SKIPPED:
                out.append(f"- **{r.source}:** {_prose(r.summary, items)}")
        out.append("")

    out += ["## Microsoft Sentinel hunting query", ""]
    query = build_query(huntable(items), lookback_days)
    if query is None:
        out += ["Nothing to hunt for: every IOC is benign or internal.", ""]
    else:
        out += [
            "Benign and internal indicators are left out. Values below are live, not defanged.",
            "",
            "```kusto",
            query,
            "```",
            "",
        ]
    return "\n".join(out)
