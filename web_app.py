from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile

from flask import Flask, request, render_template_string, redirect, url_for, flash

from email_parser import parse_email
from engine import run_analysis, report_to_dict, recalculate_score_and_verdict
from analyzers_links import SimpleLinkAnalyzer
from analyzers_basic_meta import BasicMetaAnalyzer
from analyzers_attachments import AttachmentsAnalyzer
from analyzers_headers import HeadersAnalyzer
from analyzers_virustotal import VirusTotalAnalyzer
from report_formatter import format_report_text


app = Flask(__name__)
app.secret_key = "change-me-in-production"  # w dev może być dowolny string


HTML_TEMPLATE = """
<!doctype html>
<html lang="pl">
<head>
  <meta charset="utf-8">
  <title>Analiza wiadomości e-mail</title>
  <style>
    body { font-family: sans-serif; margin: 20px; background-color: #f5f5f5; }
    .container { max-width: 1000px; margin: 0 auto; }
    .card { background: #ffffff; border: 1px solid #ddd; border-radius: 8px; padding: 16px; margin-top: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.05); }
    textarea { width: 100%; height: 280px; font-family: monospace; font-size: 12px; }
    pre { white-space: pre-wrap; word-wrap: break-word; font-family: monospace; font-size: 13px; }
    .flash { color: #b00020; margin-top: 10px; }
    h1 { margin-bottom: 0.5rem; }
    h2 { margin-top: 0; }
    .small { color: #555; font-size: 0.9rem; }
    .form-row { margin-top: 12px; margin-bottom: 8px; }
    button { padding: 6px 12px; border-radius: 4px; border: 1px solid #444; background: #333; color: #fff; cursor: pointer; }
    button:hover { background: #000; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Analiza wiadomości e-mail</h1>
    <p class="small">
      Wybierz plik <code>.eml</code> lub <code>.msg</code>, a narzędzie wykona analizę treści, nagłówków,
      załączników i (opcjonalnie) sprawdzi URL-e w VirusTotal (jeśli ustawiono <code>VT_API_KEY</code>).
    </p>

    <form action="{{ url_for('analyze') }}" method="post" enctype="multipart/form-data">
      <div class="form-row">
        <input type="file" name="file" accept=".eml,.msg" required>
      </div>
      <button type="submit">Przeanalizuj</button>
    </form>

    {% with messages = get_flashed_messages() %}
      {% if messages %}
        <div class="flash">
          {% for msg in messages %}
            <div>{{ msg }}</div>
          {% endfor %}
        </div>
      {% endif %}
    {% endwith %}

    {% if report %}
      <div class="card">
        <h2>Wynik ogólny</h2>
        <p><strong>Score:</strong> {{ report.total_score }}</p>
        <p><strong>Werdykt:</strong> {{ report.verdict }}</p>
      </div>

      <div class="card">
        <h2>Raport tekstowy</h2>
        <pre>{{ report_text }}</pre>
      </div>

      <div class="card">
        <h2>Raport JSON (techniczne szczegóły)</h2>
        <textarea readonly>{{ report_json }}</textarea>
      </div>
    {% endif %}
  </div>
</body>
</html>
"""


def get_analyzers():
    """Lista standardowych analyzerów działających na EmailMessageData."""
    return [
        HeadersAnalyzer(),
        BasicMetaAnalyzer(),
        SimpleLinkAnalyzer(),
        AttachmentsAnalyzer(),
    ]


@app.route("/", methods=["GET"])
def index():
    return render_template_string(
        HTML_TEMPLATE,
        report=None,
        report_text="",
        report_json="",
    )


@app.route("/", methods=["POST"])
def analyze():
    if "file" not in request.files:
        flash("Nie przesłano pliku.")
        return redirect(url_for("index"))

    uploaded = request.files["file"]

    if uploaded.filename == "":
        flash("Nie wybrano pliku.")
        return redirect(url_for("index"))

    suffix = Path(uploaded.filename).suffix
    if suffix.lower() not in [".eml", ".msg"]:
        flash("Obsługiwane są tylko pliki .eml i .msg.")
        return redirect(url_for("index"))

    tmp_path = None
    try:
        # zapis pliku do katalogu tymczasowego
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp_path = tmp.name
            uploaded.save(tmp_path)

        # podstawowa analiza (nagłówki, meta, linki, załączniki)
        email_data = parse_email(tmp_path)
        analyzers = get_analyzers()
        report = run_analysis(email_data, analyzers)

        # post-analyzer VirusTotal (jeśli VT_API_KEY jest ustawione)
        vt_analyzer = VirusTotalAnalyzer(max_urls=5, sleep_between=0.0)
        vt_analyzer.analyze_report(report)

        # przeliczenie łącznego score i werdyktu po dodaniu VT
        recalculate_score_and_verdict(report)

        report_dict = report_to_dict(report)
        report_text = format_report_text(report)
        report_json = json.dumps(report_dict, indent=2, ensure_ascii=False)

        return render_template_string(
            HTML_TEMPLATE,
            report=report,
            report_text=report_text,
            report_json=report_json,
        )

    except Exception as e:
        flash(f"Błąd podczas analizy: {e}")
        return redirect(url_for("index"))

    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


if __name__ == "__main__":
    # uruchomienie lokalne w trybie developerskim
    app.run(debug=True)
