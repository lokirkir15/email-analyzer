from __future__ import annotations

import re
from email.utils import parseaddr

from email_model import EmailMessageData
from analysis_model import AnalyzerResult, AnalyzerIssue
from analyzers_base import Analyzer


SUSPICIOUS_URGENCY_WORDS = [
    "pilne",
    "ważny",
    "ważne",
    "natychmiast",
    "urgent",
    "immediately",
]

SUSPICIOUS_FINANCE_WORDS = [
    "faktura",
    "invoice",
    "płatność",
    "payment",
    "rachunek",
]

FREE_EMAIL_DOMAINS = [
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "wp.pl",
    "onet.pl",
    "interia.pl",
]


def _extract_domain_from_email(address: str) -> str:
    _, email = parseaddr(address)
    if "@" not in email:
        return ""
    return email.split("@", 1)[1].lower()


class BasicMetaAnalyzer(Analyzer):
    name = "basic_meta_analyzer"

    def analyze(self, email: EmailMessageData) -> AnalyzerResult:
        result = AnalyzerResult(name=self.name, score=0)

        subject = (email.subject or "").lower()

        # 1. Słowa sugerujące pilność
        urgency_hits = [
            w for w in SUSPICIOUS_URGENCY_WORDS
            if re.search(r"\b" + re.escape(w) + r"\b", subject)
        ]
        if urgency_hits:
            result.score += 10
            result.issues.append(
                AnalyzerIssue(
                    id="subject_urgency",
                    description=f"W temacie znaleziono słowa sugerujące pilność: {', '.join(urgency_hits)}.",
                    severity="medium",
                )
            )

        # 2. Słowa związane z płatnościami / fakturami
        finance_hits = [
            w for w in SUSPICIOUS_FINANCE_WORDS
            if re.search(r"\b" + re.escape(w) + r"\b", subject)
        ]
        if finance_hits:
            result.score += 10
            result.issues.append(
                AnalyzerIssue(
                    id="subject_finance",
                    description=f"W temacie znaleziono słowa związane z płatnościami/fakturami: {', '.join(finance_hits)}.",
                    severity="medium",
                )
            )

        # 3. Nadawca z darmowej domeny
        from_domain = _extract_domain_from_email(email.from_addr)
        if from_domain:
            if from_domain in FREE_EMAIL_DOMAINS:
                # to nie jest z automatu złe, ale warto odnotować
                result.score += 5
                result.issues.append(
                    AnalyzerIssue(
                        id="from_free_domain",
                        description=f"Nadawca korzysta z darmowej domeny e-mail: {from_domain}.",
                        severity="low",
                    )
                )
        else:
            result.issues.append(
                AnalyzerIssue(
                    id="from_invalid",
                    description="Nie udało się jednoznacznie odczytać adresu nadawcy.",
                    severity="low",
                )
            )

        # 4. Informacyjnie: brak tematu
        if not email.subject:
            result.issues.append(
                AnalyzerIssue(
                    id="no_subject",
                    description="Wiadomość nie ma tematu (Subject).",
                    severity="info",
                )
            )

        return result
