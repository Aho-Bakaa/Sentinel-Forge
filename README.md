# Security Analysis AI Service

Python service for AI-assisted web security analysis with two public flows:

- `POST /api/v1/analyze-visual`
  - baseline visual analysis for forms, CAPTCHA signals, and security-related UI
- `POST /api/v1/scan`
  - extended multi-agent scan that now also includes the visual-analysis result in `gap_analysis` responses

## Setup

```powershell
C:\Users\anmol\OneDrive\Desktop\Work\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Create `.env` from `.env.example` and set:

- `GROQ_API_KEY`
- `GOOGLE_API_KEY`
- `AUTHORIZED_TESTING_CONFIRMED=false`

## Run

```powershell
C:\Users\anmol\OneDrive\Desktop\Work\.venv\Scripts\python.exe main.py
```

Docs:

- [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- [http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)

## Test

```powershell
C:\Users\anmol\OneDrive\Desktop\Work\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py" -v
```

## QA Harness

```powershell
C:\Users\anmol\OneDrive\Desktop\Work\.venv\Scripts\python.exe -m streamlit run qa_streamlit.py
```

## Key Files

- `core/pipeline.py`
- `core/browser.py`
- `core/visual_analysis.py`
- `agents/agent05_http_probe.py`
- `agents/agent5_summarizer.py`
- `api/routes.py`
