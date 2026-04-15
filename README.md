# CyberGuardianApp

A Flask web app that helps you detect **phishing vs legitimate** URLs using a pre-trained ML model, plus a few basic cybersecurity utilities (file scan, QR scan, DNS/WHOIS, ping).

## Features

- **URL scan**: Enter a URL → get `phishing` / `legitimate` prediction.
- **File scan**: Upload a file → extract URLs → classify each URL.
- **QR scan**: Upload a QR image → decode URL → classify it.
- **Network tools**: DNS lookup, WHOIS lookup, ping.
- **User pages**: login/signup + basic usage logging (local files under `backend/`).

## How It Works (High Level)

- The ML model lives in `backend/phishing_rf_model.pkl` and is loaded with `joblib`.
- When you scan a URL, the app extracts features (length, entropy, keyword patterns, trusted-domain signal, etc.) and runs `model.predict(...)`.
- For file scans, `backend/file_detector.py` extracts URLs from the uploaded file and classifies them one-by-one.
- For QR scans, `backend/app.py` decodes the QR image (OpenCV QR detector, with optional PyZBar) and then classifies the URL.

## Project Structure

- `backend/app.py` — Flask server entrypoint
- `templates/` — HTML pages (Jinja2)
- `static/` — CSS/JS/images/audio
- `backend/phishing_rf_model.pkl` — trained model used for predictions
- `backend/legimate_links.csv` — trusted domains list (used in features)
- `backend/users.json` — local user database (generated locally; not committed)
- `requirements.txt` — Python dependencies (core + optional)

## Run Locally

Important: run the server **from the `backend/` folder** (because templates/static paths are configured relative to it).

### Windows (Command Prompt / cmd)

```bat
cd /d ".\backend"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r ..\requirements.txt
.\.venv\Scripts\python.exe app.py
```

### Windows (PowerShell)

```powershell
cd .\backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r ..\requirements.txt
.\.venv\Scripts\python.exe .\app.py
```

Open `http://127.0.0.1:5000` in your browser.

If you need a starter user DB file, copy `backend/users.example.json` to `backend/users.json`.

## Optional Dependencies (Enable More Features)

`requirements.txt` lists core dependencies. To enable extra features:

- **QR scanning** (recommended):
  - `pip install opencv-python`
  - (optional) `pip install pyzbar` (may require installing **ZBar** on Windows)
- **PDF scanning**:
  - `pip install PyMuPDF`
- **DOCX scanning**:
  - `pip install python-docx`

## GitHub Upload

From the project root (`CyberGuardianApp_Final`):

```bat
git remote add origin https://github.com/<YOUR-USERNAME>/<REPO>.git
git push -u origin main
```

## Troubleshooting

- **`No module named flask`**: install dependencies into the same venv you run with (use `.\.venv\Scripts\python.exe -m pip ...`).
- **scikit-learn warning while loading the model**: the model file was saved with a different scikit-learn version. It may still work, but for best results, use the same version that was used when the model was trained/saved (or retrain and re-export the model).
