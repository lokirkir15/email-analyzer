from __future__ import annotations

from typing import Dict, List

from analysis_model import AnalysisReport


def collect_all_iocs(report: AnalysisReport) -> Dict[str, List[str]]:
    """
    Zbiera wszystkie IOC ze wszystkich analyzerów w raporcie.
    Zwraca słownik: typ -> lista wartości (bez duplikatów).
    """
    result: Dict[str, List[str]] = {}

    for res in report.results:
        for kind, values in res.iocs.items():
            if kind not in result:
                result[kind] = []
            for v in values:
                if v not in result[kind]:
                    result[kind].append(v)

    return result
