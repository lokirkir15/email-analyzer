from __future__ import annotations

from dataclasses import asdict
from typing import List, Dict, Any

from email_model import EmailMessageData
from analyzers_base import Analyzer
from analysis_model import AnalysisReport, AnalyzerResult


def run_analysis(
    email: EmailMessageData,
    analyzers: List[Analyzer],
) -> AnalysisReport:
    """
    Odpala wszystkie analyzery na EmailMessageData, sumuje ich wyniki, wylicza werdykt.
    (bez post-analyzerów typu VirusTotal)
    """
    results: List[AnalyzerResult] = []
    total_score = 0

    for analyzer in analyzers:
        res = analyzer.analyze(email)
        total_score += max(res.score, 0)
        results.append(res)

    # tymczasowy raport (bez post-analyzerów)
    report = AnalysisReport(
        total_score=total_score,
        verdict="",
        results=results,
    )

    # na razie werdykt policzymy tutaj, ale po dodaniu post-analyzerów zrobimy osobną funkcję
    report.verdict = calculate_verdict(report.total_score)
    return report


def calculate_verdict(total_score: int) -> str:
    if total_score < 20:
        return "benign"
    elif total_score < 50:
        return "suspicious"
    else:
        return "malicious"


def recalculate_score_and_verdict(report: AnalysisReport) -> None:
    """
    Po dodaniu post-analyzerów (np. VirusTotal) przeliczamy total_score i verdict.
    Modyfikuje raport IN-PLACE.
    """
    total = 0
    for res in report.results:
        total += max(res.score, 0)
    report.total_score = total
    report.verdict = calculate_verdict(total)


def report_to_dict(report: AnalysisReport) -> Dict[str, Any]:
    """
    Konwersja raportu do zwykłego słownika (np. do JSON).
    """
    return asdict(report)
