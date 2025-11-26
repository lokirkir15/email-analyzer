# Email Analyzer

Proste narzędzie do analizy wiadomości e-mail w formatach `.eml` i `.msg`.

Funkcje:
- parsowanie `.eml` i `.msg` do wspólnego modelu,
- analiza:
  - nagłówków (From / Reply-To / Return-Path, SPF/DKIM),
  - tematu i nadawcy (słowa typu "pilne", domeny free-mail),
  - treści (URL-e, domeny),
  - załączników (rozszerzenia potencjalnie niebezpieczne),
- prosty system punktacji i werdykt (`benign`, `suspicious`, `malicious`),
- opcjonalna integracja z VirusTotal (sprawdzanie URL-i),
- interfejs web (Flask) – upload pliku i raport w przeglądarce,
- wersja CLI do uruchamiania z linii komend.

## Wymagania

- Python 3.10+
- pip

## Instalacja (lokalnie)

```bash
python -m venv venv
# Windows PowerShell:
venv\Scripts\Activate.ps1
# albo CMD:
venv\Scripts\activate.bat

pip install -r requirements.txt
