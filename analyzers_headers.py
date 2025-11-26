from __future__ import annotations

import re
from email.utils import parseaddr

from email_model import EmailMessageData
from analysis_model import AnalyzerResult, AnalyzerIssue
from analyzers_base import Analyzer


def _extract_domain_from_email(address: str) -> str:
    _, email = parseaddr(address)
    if "@" not in email:
        return ""
    return email.split("@", 1)[1].lower()


class HeadersAnalyzer(Analyzer):
    name = "headers_analyzer"

    def analyze(self, email: EmailMessageData) -> AnalyzerResult:
        result = AnalyzerResult(name=self.name, score=0)

        headers = email.headers or {}

        # Ujednolicamy dostęp do nagłówków – wszystko w lowercase
        def get_header(name: str) -> str:
            return headers.get(name.lower(), "")

        from_addr = email.from_addr
        from_domain = _extract_domain_from_email(from_addr)

        # 1. Reply-To różny od From
        reply_to = get_header("reply-to")
        if reply_to:
            reply_to_domain = _extract_domain_from_email(reply_to)
            if reply_to_domain and from_domain and reply_to_domain != from_domain:
                result.score += 15
                result.issues.append(
                    AnalyzerIssue(
                        id="reply_to_mismatch",
                        description=(
                            "Nagłówek Reply-To wskazuje na inną domenę niż From "
                            f"({from_domain} vs {reply_to_domain}). To częsty wzorzec w phishingu."
                        ),
                        severity="medium",
                    )
                )

        # 2. Return-Path różny od From
        return_path = get_header("return-path")
        if return_path:
            rp_domain = _extract_domain_from_email(return_path)
            if rp_domain and from_domain and rp_domain != from_domain:
                result.score += 10
                result.issues.append(
                    AnalyzerIssue(
                        id="return_path_mismatch",
                        description=(
                            "Nagłówek Return-Path ma inną domenę niż nadawca (From): "
                            f"{from_domain} vs {rp_domain}."
                        ),
                        severity="low",
                    )
                )

        # 3. SPF / DKIM z Authentication-Results
        auth_results = get_header("authentication-results")
        received_spf = get_header("received-spf")

        spf_status = _parse_spf_status(auth_results, received_spf)
        dkim_status = _parse_dkim_status(auth_results)

        if spf_status:
            if spf_status in ("fail", "softfail"):
                result.score += 20
                result.issues.append(
                    AnalyzerIssue(
                        id="spf_fail",
                        description=f"SPF wygląda na niepoprawny (status: {spf_status}).",
                        severity="high",
                    )
                )
            elif spf_status in ("none", "neutral"):
                result.score += 5
                result.issues.append(
                    AnalyzerIssue(
                        id="spf_neutral",
                        description=f"SPF nie zwraca jednoznacznie pozytywnego wyniku (status: {spf_status}).",
                        severity="low",
                    )
                )
            elif spf_status == "pass":
                result.issues.append(
                    AnalyzerIssue(
                        id="spf_pass",
                        description="SPF wygląda poprawnie (pass).",
                        severity="info",
                    )
                )

        if dkim_status:
            if dkim_status == "fail":
                result.score += 20
                result.issues.append(
                    AnalyzerIssue(
                        id="dkim_fail",
                        description="DKIM wygląda na niepoprawny (fail).",
                        severity="high",
                    )
                )
            elif dkim_status == "pass":
                result.issues.append(
                    AnalyzerIssue(
                        id="dkim_pass",
                        description="DKIM wygląda poprawnie (pass).",
                        severity="info",
                    )
                )

        if not auth_results and not received_spf:
            result.issues.append(
                AnalyzerIssue(
                    id="no_auth_headers",
                    description=(
                        "Nie znaleziono nagłówków Authentication-Results ani Received-SPF. "
                        "Nie można ocenić SPF/DKIM."
                    ),
                    severity="info",
                )
            )

        return result


def _parse_spf_status(auth_results: str, received_spf: str) -> str | None:
    """
    Bardzo proste parsowanie SPF.
    Zwraca 'pass', 'fail', 'softfail', 'neutral', 'none' lub None.
    """
    text = (auth_results or "") + "\n" + (received_spf or "")
    text = text.lower()

    # szukamy fragmentów typu "spf=pass" itd.
    m = re.search(r"spf=(pass|fail|softfail|neutral|none)", text)
    if m:
        return m.group(1)
    return None


def _parse_dkim_status(auth_results: str) -> str | None:
    """
    Proste parsowanie DKIM z Authentication-Results.
    Zwraca 'pass', 'fail' lub None.
    """
    if not auth_results:
        return None

    text = auth_results.lower()
    m = re.search(r"dkim=(pass|fail)", text)
    if m:
        return m.group(1)
    return None
