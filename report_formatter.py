from __future__ import annotations

from typing import List, Dict

from analysis_model import AnalysisReport, AnalyzerResult, AnalyzerIssue


SEVERITY_ORDER = ["high", "medium", "low", "info"]


def _format_issue(issue: AnalyzerIssue) -> str:
    return f"- [{issue.severity}] {issue.description}"


def _group_issues_by_severity(results: List[AnalyzerResult]) -> Dict[str, List[AnalyzerIssue]]:
    grouped: Dict[str, List[AnalyzerIssue]] = {s: [] for s in SEVERITY_ORDER}
    for res in results:
        for issue in res.issues:
            sev = issue.severity if issue.severity in grouped else "info"
            grouped[sev].append(issue)
    return grouped


def _format_iocs(results: List[AnalyzerResult]) -> str:
    all_iocs: Dict[str, List[str]] = {}

    for res in results:
        for kind, values in res.iocs.items():
            if kind not in all_iocs:
                all_iocs[kind] = []
            for v in values:
                if v not in all_iocs[kind]:
                    all_iocs[kind].append(v)

    if not all_iocs:
        return "Brak wyodrębnionych IOC (adresów URL, domen, itp.)."

    lines: List[str] = []
    for kind, values in all_iocs.items():
        lines.append(f"{kind}:")
        for v in values:
            lines.append(f"  - {v}")
    return "\n".join(lines)


def format_report_text(report: AnalysisReport) -> str:
    lines: List[str] = []

    lines.append("=== PODSUMOWANIE OGÓLNE ===")
    lines.append(f"Łączny score ryzyka: {report.total_score}")
    lines.append(f"Werdykt: {report.verdict}")
    lines.append("")

    lines.append("=== PUNKTY Z POSZCZEGÓLNYCH ANALYZERÓW ===")
    for res in report.results:
        lines.append(f"- {res.name}: {res.score} pkt")
    lines.append("")

    lines.append("=== NAJWAŻNIEJSZE OBSERWACJE ===")
    grouped = _group_issues_by_severity(report.results)

    for sev in SEVERITY_ORDER:
        issues = grouped[sev]
        if not issues:
            continue
        lines.append(f"{sev.upper()}:")
        for issue in issues:
            lines.append(_format_issue(issue))
        lines.append("")

    lines.append("=== WYODRĘBNIONE IOC (wskazówki techniczne) ===")
    lines.append(_format_iocs(report.results))

    return "\n".join(lines)
