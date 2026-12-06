# Phishing URL Detector

A Flask-based academic demonstration that performs static, rule-based analysis of submitted URLs. The application does not visit, open, download, or execute submitted URLs.

## Project Structure

- `app.py` - Flask application, routes, form handling, and flash messages.
- `database.py` - SQLite connection, schema creation, history queries, deletion, and dashboard counts.
- `detector.py` - URL validation and explainable phishing-risk analysis.
- `templates/` - Scanner, result, dashboard, history, and shared layout pages.
- `static/css/style.css` - Responsive cybersecurity-themed interface.
- `static/js/script.js` - Scan progress and mobile navigation interactions.
- `tests/test_detector.py` - Detector validation and classification tests.
- `tests/test_app.py` - Flask route and SQLite integration tests.
- `tests/test_evaluation.py` - Labelled accuracy, precision, recall, F1, and false-positive-rate example.

## Setup

Windows PowerShell:

```powershell
cd "C:\Users\abdur\OneDrive\Desktop\Phishing\phishing_url_detector"
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## Testing

```powershell
python -m pytest -q
```

## Detection Behaviour

The detector validates HTTP/HTTPS URLs, calculates a bounded 0-100 risk score, and assigns:

- `Low Risk` for few or no significant indicators.
- `Medium Risk` for notable suspicious indicators.
- `High Risk` for a concentration or combination of strong indicators.

The result does not guarantee that a URL is safe. Users should verify unexpected links through official channels and avoid entering credentials or personal information on unverified pages.

## Safety and Data

- Submitted URLs are analysed in memory and are never requested by the application.
- SQLite writes and deletes use parameterised queries.
- Embedded credentials, control characters, unsupported schemes, malformed hostnames, and excessively long input are rejected.
- Scan history is stored locally in `scan_history.db`.
