# AI-Based Fake Government Scheme Website Detector

A cybersecurity and machine-learning web application built with **Python 3.12**, **FastAPI**, **Scikit-learn**, **Jinja2**, and **SQLite** to help users check government scheme links, page text, and QR codes for warning signs before paying fees or sharing OTPs, PINs, or banking details.

## Main Features

1. **Homepage, Navigation & About Page**: Clean, beginner-friendly UI with Home, Scan History, and About pages.
2. **URL Scanning & SSRF-Safe Text Extraction**: Validates HTTP/HTTPS URLs, blocks localhost/private IPs and unsafe redirects, enforces timeouts and 500 KB response limits, and never executes JavaScript or submits forms.
3. **Machine Learning Detection**: TF-IDF character n-gram + Logistic Regression classifier trained on URL patterns.
4. **Official Government Domain Verification**:
   - Uses a separate, validated allowlist in `official_domains.json` (including `india.gov.in`, `myscheme.gov.in`, `pmkisan.gov.in`, `sevasindhu.karnataka.gov.in`).
   - Matches exact domains and legitimate subdomains only; rejects lookalikes and credential-prefix tricks.
   - Displays three clear categories: **VERIFIED OFFICIAL DOMAIN**, **LIKELY SUSPICIOUS**, and **UNABLE TO VERIFY**.
   - Shows an **Open Official Website** button only when the domain is verified and passes safety validation (including HTTPS).
5. **Payment, OTP & Form Trap Detector**:
   - Passively inspects webpage text, HTML form labels/placeholders, and user-pasted text for 13 trap types: registration fees, processing fees, advance payments, UPI payment demands, bank account details, debit/credit card details, OTP requests, ATM/UPI PIN requests, password requests, sensitive personal information, guaranteed free money, fake reward claims, and urgent payment demands.
   - Integrates unique trap warnings into the 0–100 risk score without duplicate counting and never stores passwords, OTPs, PINs, or banking details.
6. **WhatsApp Warning Sharing**:
   - Generates factual, result-based warning messages (including URL, verdict, risk score, and key warning signs) in English, Kannada, and Hindi.
   - Requires the user to review and confirm before opening a properly encoded `https://wa.me/?text=...` link (no WhatsApp API credentials needed) and provides a **Copy Warning** button.
7. **QR Code & Screenshot Scanner**:
   - Safely validates PNG, JPG, and JPEG uploads (extension, magic bytes, Pillow image verification, max 5 MB).
   - Decodes single or multiple QR codes using **OpenCV (`opencv-python-headless`)** and **Pillow** (Python 3.12 compatible, no external ZBar DLL needed).
   - Displays extracted URLs first with a separate **Scan Extracted URL** button; never opens extracted links automatically.
8. **Explainable Risk Scoring (0–100)**: Combines URL patterns, suspicious keywords, content patterns, payment/OTP/form traps, ML lean, and HTTPS status into Low Risk (0–34), Medium Risk (35–64), and High Risk (65–100).
9. **SQLite Scan History**: Records URL and QR scans with backward-compatible schema migration, **View Result**, and **Clear History**.
10. **Trilingual Interface**: Full **English**, **Kannada (ಕನ್ನಡ)**, and **Hindi (हिन्दी)** support across all pages.

## Technologies Used

- Python 3.12
- FastAPI & Uvicorn
- Scikit-learn, Pandas, NumPy, SciPy, Joblib
- Jinja2, HTML5, CSS3, Vanilla JavaScript
- SQLite (`scan_history.db`)
- Pillow & OpenCV (`opencv-python-headless`) for QR image validation and decoding

## Project Folder Structure

```text
AI_Based_Fake_Government_Detector/
├── main.py
├── train_model.py
├── dataset.csv
├── official_domains.json
├── requirements.txt
├── setup.bat
├── run.bat
├── README.md
├── VIVA_QUESTIONS.md
├── models/
│   ├── model.pkl
│   └── metrics.txt
├── modules/
│   ├── __init__.py
│   ├── ai_explanation.py
│   ├── content_analysis.py
│   ├── content_extractor.py
│   ├── domain_verifier.py
│   ├── history.py
│   ├── https_checker.py
│   ├── keyword_detection.py
│   ├── language_support.py
│   ├── ml_detection.py
│   ├── preprocessing.py
│   ├── qr_scanner.py
│   ├── risk_score.py
│   ├── trap_detector.py
│   ├── url_checker.py
│   └── whatsapp_share.py
├── static/
│   ├── script.js
│   └── style.css
├── templates/
│   ├── about.html
│   ├── history.html
│   ├── index.html
│   └── result.html
└── tests/
    ├── __init__.py
    ├── test_detection.py
    └── test_new_features.py
```

## Windows Setup and Run Instructions (PowerShell)

Requires **Python 3.12** (with "Add Python to PATH" checked).

1. Open PowerShell and navigate to the project folder:

```powershell
cd AI_Based_Fake_Government_Detector
```

2. Create and activate a virtual environment:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

3. Install dependencies (including `pillow`, `opencv-python-headless`, and `qrcode` for Python 3.12):

```powershell
python -m pip install -r requirements.txt
```

4. (Optional) Retrain the ML model (`models\model.pkl` is already included, and metrics are written to `models\metrics.txt`):

```powershell
python train_model.py
```

5. Start the local FastAPI server:

```powershell
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

6. Open your browser to:

```text
http://127.0.0.1:8000
```

*(Alternatively, on Windows you can run `.\setup.bat` once and then `.\run.bat`.)*

## Running Tests (PowerShell)

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -t . -v
```

## Official Domain Verification Explained

- Official domain verification checks the URL's hostname against `official_domains.json`.
- Every domain in the allowlist is validated for strict ASCII DNS syntax and official `.gov.in` / `.nic.in` suffixes before being loaded.
- Only **exact matches** (e.g., `india.gov.in`) and **true subdomains** (e.g., `services.india.gov.in`) match.
- Lookalike domains (e.g., `india.gov.in.fake.example`, `fake-india.gov.in`, `myscheme-gov.example`), punycode domains, and `@` credential-prefix URLs are never marked as verified.
- Domain verification is kept strictly separate from ML predictions and risk scoring.

## Limitations of ML Predictions and Risk Scoring

- **Low risk does NOT guarantee authenticity**: A scam site with HTTPS, a clean-looking domain name, and no pasted text can still receive a Low Risk score, which is why unverified sites are classified as **UNABLE TO VERIFY**, never as official.
- **Small illustrative ML dataset**: The TF-IDF + Logistic Regression model is trained on a small synthetic dataset (`dataset.csv`) and serves only as one supporting signal—never as proof of legitimacy or fraud.
- **English text rules**: Keyword and trap rules analyse English text and HTML form labels; the user interface and WhatsApp messages support English, Kannada, and Hindi.
- **Static HTML extraction**: Pages built entirely with client-side JavaScript cannot be extracted because JavaScript is intentionally never executed; paste suspicious page text manually for full analysis.
