import json
import sys
from pathlib import Path

from email_parser import parse_email
from engine import run_analysis, report_to_dict, recalculate_score_and_verdict
from analyzers_links import SimpleLinkAnalyzer
from analyzers_basic_meta import BasicMetaAnalyzer
from analyzers_attachments import AttachmentsAnalyzer
from analyzers_headers import HeadersAnalyzer
from analyzers_virustotal import VirusTotalAnalyzer
from report_formatter import format_report_text


def main():
    if len(sys.argv) > 1:
        path = sys.argv[1]
        print(f"Analizuję plik: {path}")
    else:
        path = input("Podaj ścieżkę do pliku .eml albo .msg: ").strip()

    if not Path(path).exists():
        print(f"Błąd: plik nie istnieje: {path}")
        sys.exit(1)

    email_data = parse_email(path)

    analyzers = [
        HeadersAnalyzer(),
        BasicMetaAnalyzer(),
        SimpleLinkAnalyzer(),
        AttachmentsAnalyzer(),
    ]

    report = run_analysis(email_data, analyzers)

    vt_analyzer = VirusTotalAnalyzer(max_urls=5, sleep_between=0.0)
    vt_analyzer.analyze_report(report)

    recalculate_score_and_verdict(report)

    report_dict = report_to_dict(report)

    print()
    print(format_report_text(report))

    print("\n=== Pełny raport JSON (do integracji / debugowania) ===")
    print(json.dumps(report_dict, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
