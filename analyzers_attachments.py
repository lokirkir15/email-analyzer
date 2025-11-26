from __future__ import annotations

from email_model import EmailMessageData
from analysis_model import AnalyzerResult, AnalyzerIssue
from analyzers_base import Analyzer


DANGEROUS_EXTENSIONS = {
    "exe", "js", "vbs", "scr", "bat", "cmd", "com", "jar", "ps1", "lnk",
}

MACRO_DOC_EXTENSIONS = {
    "docm", "xlsm", "pptm",
}

ARCHIVE_EXTENSIONS = {
    "zip", "rar", "7z", "gz", "tar",
}


def _get_extension(filename: str) -> str:
    filename = filename.lower()
    if "." not in filename:
        return ""
    return filename.rsplit(".", 1)[1]


class AttachmentsAnalyzer(Analyzer):
    name = "attachments_analyzer"

    def analyze(self, email: EmailMessageData) -> AnalyzerResult:
        result = AnalyzerResult(name=self.name, score=0)

        attachments = email.attachments

        if not attachments:
            result.issues.append(
                AnalyzerIssue(
                    id="no_attachments",
                    description="Wiadomość nie zawiera załączników.",
                    severity="info",
                )
            )
            return result

        result.issues.append(
            AnalyzerIssue(
                id="attachments_present",
                description=f"Wiadomość zawiera {len(attachments)} załącznik(ów).",
                severity="info",
            )
        )

        dangerous_found = []
        macro_found = []
        archive_found = []

        for att in attachments:
            ext = _get_extension(att.filename)
            if not ext:
                continue

            if ext in DANGEROUS_EXTENSIONS:
                dangerous_found.append(att.filename)
            elif ext in MACRO_DOC_EXTENSIONS:
                macro_found.append(att.filename)
            elif ext in ARCHIVE_EXTENSIONS:
                archive_found.append(att.filename)

        if dangerous_found:
            # bardzo podejrzane
            result.score += 40
            result.issues.append(
                AnalyzerIssue(
                    id="dangerous_attachments",
                    description=(
                        "Znaleziono załączniki z potencjalnie niebezpiecznymi "
                        f"rozszerzeniami: {', '.join(dangerous_found)}."
                    ),
                    severity="high",
                )
            )

        if macro_found:
            result.score += 20
            result.issues.append(
                AnalyzerIssue(
                    id="macro_attachments",
                    description=(
                        "Znaleziono dokumenty Office z makrami (docm/xlsm/pptm): "
                        f"{', '.join(macro_found)}."
                    ),
                    severity="medium",
                )
            )

        if archive_found:
            # umiarkowanie podejrzane – w archiwach często ukrywa się malware
            result.score += 10
            result.issues.append(
                AnalyzerIssue(
                    id="archive_attachments",
                    description=(
                        "Znaleziono załączniki będące archiwami: "
                        f"{', '.join(archive_found)}. W ich zawartości mogą być inne pliki."
                    ),
                    severity="low",
                )
            )

        return result
