from dataclasses import dataclass, field
from typing import List, Dict


@dataclass
class AnalyzerIssue:
    """
    Pojedynczy “problem” wykryty przez analyzer.
    """
    id: str                 # skrócona nazwa, np. "url_mismatch_domain"
    description: str        # opis po ludzku
    severity: str           # "info", "low", "medium", "high"


@dataclass
class AnalyzerResult:
    """
    Wynik działania pojedynczego analyzera.
    """
    name: str               # nazwa analyzera
    score: int              # ile punktów ryzyka dodał ten analyzer
    issues: List[AnalyzerIssue] = field(default_factory=list)
    iocs: Dict[str, List[str]] = field(default_factory=dict)  # np. {"urls": [...], "domains": [...]}

    def add_ioc(self, kind: str, value: str) -> None:
        if kind not in self.iocs:
            self.iocs[kind] = []
        if value not in self.iocs[kind]:
            self.iocs[kind].append(value)


@dataclass
class AnalysisReport:
    """
    Końcowy raport z całej analizy maila.
    """
    total_score: int
    verdict: str            # "benign", "suspicious", "malicious"
    results: List[AnalyzerResult] = field(default_factory=list)
