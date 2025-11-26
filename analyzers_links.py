from __future__ import annotations

import re
from urllib.parse import urlparse
from email.utils import parseaddr

from email_model import EmailMessageData
from analysis_model import AnalyzerResult, AnalyzerIssue
from analyzers_base import Analyzer


URL_REGEX = re.compile(r"https?://[^\s\"'>)]+", re.IGNORECASE)


def _extract_domain_from_email(address: str) -> str:
    """
    Z adresu typu 'Imię <user@example.com>' wyciąga 'example.com'.
    Jeśli się nie uda, zwraca pusty string.
    """
    if not address:
        return ""
    _, email = parseaddr(address)
    if "@" not in email:
        return ""
    return email.split("@", 1)[1].lower()


def _extract_domain_from_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


class SimpleLinkAnalyzer(Analyzer):
    name = "simple_link_analyzer"

    def analyze(self, email: EmailMessageData) -> AnalyzerResult:
        result = AnalyzerResult(name=self.name, score=0)

        # Łączymy tekst z części tekstowej i HTML (bez parsowania HTML, na razie prosto)
        combined_text = (email.text_body or "") + "\n" + (email.html_body or "")
        urls = URL_REGEX.findall(combined_text)

        if not urls:
            # Brak linków – to też informacja, ale bez punktów
            result.issues.append(
                AnalyzerIssue(
                    id="no_urls",
                    description="W treści wiadomości nie znaleziono żadnych URL.",
                    severity="info",
                )
            )
            return result

        # Dodajemy wszystkie URL jako IOC
        for url in urls:
            result.add_ioc("urls", url)

        # Prosty scoring: sam fakt, że są linki, dodaje trochę punktów
        base_score = 10
        result.score += base_score

        # Sprawdzamy, czy domeny linków pasują do domeny nadawcy
        from_domain = _extract_domain_from_email(email.from_addr)

        if from_domain:
            mismatched_domains = set()
            for url in urls:
                url_domain = _extract_domain_from_url(url)
                if not url_domain:
                    continue
                # bardzo prosta logika: domena linku nie kończy się na domenę nadawcy
                if not url_domain.endswith(from_domain):
                    mismatched_domains.add(url_domain)

            if mismatched_domains:
                # jeśli są linki prowadzące na inne domeny niż domena nadawcy – dokładamy punkty
                result.score += 15
                descr = (
                    "Znaleziono URL prowadzące na domeny inne niż domena nadawcy: "
                    + ", ".join(sorted(mismatched_domains))
                    + ". Może to wskazywać na phishing lub zewnętrzne serwisy."
                )
                result.issues.append(
                    AnalyzerIssue(
                        id="url_mismatch_domain",
                        description=descr,
                        severity="medium",
                    )
                )
        else:
            # jeśli nie potrafimy odczytać domeny nadawcy, zaznaczamy to
            result.issues.append(
                AnalyzerIssue(
                    id="from_domain_unknown",
                    description=(
                        "Nie udało się jednoznacznie odczytać domeny nadawcy, "
                        "więc nie porównano jej z domenami URL."
                    ),
                    severity="info",
                )
            )

        # Informacyjna wzmianka, ile było linków
        result.issues.append(
            AnalyzerIssue(
                id="urls_found",
                description=f"Znaleziono {len(urls)} URL w treści wiadomości.",
                severity="info",
            )
        )

        return result
