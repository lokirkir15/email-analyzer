from __future__ import annotations

import os
import time
from typing import List

import requests

from analysis_model import AnalyzerResult, AnalyzerIssue, AnalysisReport
from ioc_utils import collect_all_iocs


VT_API_URL = "https://www.virustotal.com/api/v3/urls"
VT_API_KEY_ENV = "VT_API_KEY"


class VirusTotalAnalyzer:
    """
    Post-analyzer: działa na całym raporcie (AnalysisReport), a nie na pojedynczym mailu.
    Sprawdza URL-e w VirusTotal i dodaje nowy AnalyzerResult do report.results.
    """

    name = "virustotal_analyzer"

    def __init__(self, max_urls: int = 5, sleep_between: float = 0.0):
        """
        max_urls – ile URL-i maksymalnie sprawdzamy na jedno uruchomienie
        sleep_between – opcjonalna przerwa między zapytaniami (w sekundach)
        """
        self.max_urls = max_urls
        self.sleep_between = sleep_between

    def is_enabled(self) -> bool:
        return bool(os.getenv(VT_API_KEY_ENV))

    def analyze_report(self, report: AnalysisReport) -> None:
        """
        Modyfikuje przekazany report IN-PLACE: dokleja własny AnalyzerResult.
        Jeśli VT_API_KEY nie jest ustawiony – dodaje tylko informację, że VT jest nieaktywne.
        """
        result = AnalyzerResult(name=self.name, score=0)

        api_key = os.getenv(VT_API_KEY_ENV)
        if not api_key:
            result.issues.append(
                AnalyzerIssue(
                    id="vt_disabled",
                    description=(
                        "VirusTotalAnalyzer jest wyłączony – brak zmiennej środowiskowej VT_API_KEY. "
                        "Ustaw VT_API_KEY, aby aktywować sprawdzanie URL-i w VirusTotal."
                    ),
                    severity="info",
                )
            )
            report.results.append(result)
            return

        all_iocs = collect_all_iocs(report)
        urls: List[str] = all_iocs.get("urls", [])

        if not urls:
            result.issues.append(
                AnalyzerIssue(
                    id="vt_no_urls",
                    description="Brak URL-i do sprawdzenia w VirusTotal.",
                    severity="info",
                )
            )
            report.results.append(result)
            return

        urls_to_check = urls[: self.max_urls]
        result.issues.append(
            AnalyzerIssue(
                id="vt_urls_checked",
                description=f"Sprawdzono w VirusTotal do {len(urls_to_check)} URL-i (z maksymalnie {self.max_urls}).",
                severity="info",
            )
        )

        headers = {
            "x-apikey": api_key,
        }

        malicious_count = 0
        suspicious_count = 0

        for url in urls_to_check:
            try:
                url_id = self._url_to_vt_id(url)
                resp = requests.get(f"{VT_API_URL}/{url_id}", headers=headers, timeout=10)
                if resp.status_code == 404:
                    # brak danych o tym URL – to też informacja
                    result.issues.append(
                        AnalyzerIssue(
                            id="vt_url_not_found",
                            description=f"VirusTotal nie ma danych o URL: {url}",
                            severity="info",
                        )
                    )
                    continue
                if resp.status_code != 200:
                    result.issues.append(
                        AnalyzerIssue(
                            id="vt_http_error",
                            description=f"VirusTotal zwrócił błąd HTTP {resp.status_code} dla URL: {url}",
                            severity="low",
                        )
                    )
                    continue

                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))

                if mal > 0 or susp > 0:
                    # zwiększamy score w zależności od tego, co widzi VT
                    score_add = mal * 5 + susp * 2
                    result.score += score_add
                    malicious_count += mal
                    suspicious_count += susp

                    descr = (
                        f"VirusTotal: URL {url} – malicious={mal}, suspicious={susp}. "
                        "To może wskazywać na złośliwy lub podejrzany adres."
                    )
                    result.issues.append(
                        AnalyzerIssue(
                            id="vt_url_malicious",
                            description=descr,
                            severity="high" if mal > 0 else "medium",
                        )
                    )
                else:
                    result.issues.append(
                        AnalyzerIssue(
                            id="vt_url_clean",
                            description=f"VirusTotal: URL {url} – brak wykryć (malicious/suspicious).",
                            severity="info",
                        )
                    )

            except Exception as e:
                result.issues.append(
                    AnalyzerIssue(
                        id="vt_exception",
                        description=f"Błąd podczas sprawdzania URL w VirusTotal ({url}): {e}",
                        severity="low",
                    )
                )
            finally:
                if self.sleep_between > 0:
                    time.sleep(self.sleep_between)

        if malicious_count > 0 or suspicious_count > 0:
            result.issues.append(
                AnalyzerIssue(
                    id="vt_summary",
                    description=(
                        f"Podsumowanie VirusTotal: łączna liczba wykryć – malicious={malicious_count}, "
                        f"suspicious={suspicious_count}."
                    ),
                    severity="high" if malicious_count > 0 else "medium",
                )
            )

        # Doklejamy wynik analyzera do raportu
        report.results.append(result)

    def _url_to_vt_id(self, url: str) -> str:
        """
        VirusTotal API v3 dla URL-i używa ID będącego URL-em zbase64owanym w formacie URL-safe, bez '='.
        Żeby nie mieszać za bardzo, użyjemy prostego kodowania tutaj.
        """
        import base64

        url_bytes = url.encode("utf-8")
        b64 = base64.urlsafe_b64encode(url_bytes).decode("ascii")
        return b64.strip("=")
