# Virus detection system

A full-stack **Virus detection system** for scanning **PE (Win32 / Win64)** and **PDF** files using machine learning and deep learning models, featuring a FastAPI web dashboard, quarantine management, incident tracking, and automated PDF reporting.

---

## Features

- **Dual-Family Static Scanning**: Supports Windows Portable Executable (`.exe`, `.dll`) and `.pdf` files with separate feature extractors and model pipelines.
- **ML + DL Ensemble Scoring**: Combines calibrated **LightGBM** (0.7 weight) with a **PyTorch MLP** (0.3 weight) alongside **XGBoost** and **Random Forest** benchmarks.
- **Three-Tier Classification**: Routes borderline scores to a **Suspicious / Uncertain** review band rather than forcing binary decisions.
- **Web Platform (FastAPI + SQLite)**:
  - Role-based dashboards for **Standard Users** and **Security Administrators**
  - File upload scanner with extension/content mismatch detection and hash blocklist checks
  - Quarantine vault and incident management workflow
  - Automated downloadable **PDF scan reports** (ReportLab)
  - User profile & password management with signed session cookies
- **Model Explainability**: SHAP feature importance analysis and ROC/confusion matrix artifacts included in `docs/` and `model/artifacts/`.
- **Ready-to-Use Test Samples**: Curated benign, marker, disguised, and invalid files in `test_samples/` for quick verification.

---

## Project Structure

```text
Virus-detection-system/
├── model/
│   ├── artifacts/
│   │   ├── pe/              # Trained PE models, scalers, calibrators, model card & ROC plot
│   │   └── pdf/             # Trained PDF models, scalers, calibrators, model card & ROC plot
│   ├── configs/
│   │   └── pdf_features.json
│   ├── features_meta.py     # Feature metadata helpers
│   ├── prepare_data.py      # Dataset preparation script
│   ├── train_ml.py          # LightGBM, XGBoost, and Random Forest training
│   └── train_dl.py          # PyTorch MLP training & ML/DL ensemble evaluation
├── platform/
│   ├── app/
│   │   ├── analyzer.py      # Feature extraction, scoring & verdict logic
│   │   ├── config.py        # Paths, upload limits & session config
│   │   ├── database.py      # SQLAlchemy ORM models
│   │   ├── main.py          # FastAPI routes & startup seeding
│   │   ├── reporting.py     # PDF report generator
│   │   └── security.py      # Password hashing & session tokens
│   ├── frontend/            # HTML, CSS & vanilla JS web interface
│   ├── tests/
│   │   └── test_platform.py # Automated test suite
│   ├── launch.py            # One-click Uvicorn + browser launcher
│   └── requirements.txt     # Web platform dependencies
├── docs/                    # Architecture diagrams, UI screenshots & benchmark charts
├── test_samples/            # Sample PE & PDF files for testing
├── Start_Virus_Detection_System.bat
└── .gitignore
```

> **Note:** Raw datasets (`data/`, `data_subset/`), virtual environments (`.venv/`), and runtime storage (`platform/storage/` including the SQLite database, uploads, quarantine files, and session secret) are intentionally excluded via `.gitignore`.

---

## Model Performance

Models were trained and evaluated on subsets of the [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) feature dataset (`PE`: 2,568 features, 162,000 train / 18,000 val / 60,000 test / 4,039 challenge; `PDF`: 696 features, 93,600 train / 10,400 val / 24,000 test / 805 challenge).

### PE Files (Win32 / Win64) — Test Set (60,000 samples)

| Model | ROC-AUC | PR-AUC | F1 | Precision | Recall | FPR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **LightGBM** *(best ML)* | **0.9967** | **0.9969** | 0.9715 | 0.9814 | **0.9617** | 1.81% |
| **XGBoost** | 0.9964 | 0.9966 | 0.9708 | 0.9816 | 0.9603 | 1.79% |
| **Random Forest** | 0.9900 | 0.9904 | 0.9461 | 0.9640 | 0.9288 | 3.45% |
| **PyTorch MLP (DL)** | 0.9929 | 0.9936 | 0.9631 | 0.9751 | 0.9513 | 2.41% |
| **Ensemble (0.7 ML + 0.3 DL)** | 0.9963 | 0.9966 | **0.9718** | **0.9837** | 0.9601 | **1.58%** |

*Thresholds:* Benign `< 0.45` · Suspicious `[0.45, 0.60)` · Malicious `>= 0.60`

### PDF Files — Test Set (24,000 samples)

| Model | ROC-AUC | PR-AUC | F1 | Precision | Recall | FPR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **LightGBM** *(best ML)* | **0.9918** | **0.9936** | **0.9573** | 0.9934 | **0.9238** | 0.62% |
| **XGBoost** | 0.9914 | 0.9933 | 0.9553 | 0.9912 | 0.9218 | 0.82% |
| **Random Forest** | 0.9896 | 0.9916 | 0.9429 | 0.9928 | 0.8978 | 0.65% |
| **PyTorch MLP (DL)** | 0.9781 | 0.9846 | 0.9480 | 0.9863 | 0.9125 | 1.27% |
| **Ensemble (0.7 ML + 0.3 DL)** | 0.9888 | 0.9917 | 0.9569 | **0.9937** | 0.9227 | **0.58%** |

*Thresholds:* Benign `< 0.45` · Suspicious `[0.45, 0.70)` · Malicious `>= 0.70`

*(Detailed calibrated, subtype, and challenge-set metrics are available in [`model/artifacts/pe/model_card.json`](model/artifacts/pe/model_card.json), [`model/artifacts/pdf/model_card.json`](model/artifacts/pdf/model_card.json), and the corresponding `dl_report.json` files.)*

---

## Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/hamdyahmed0809/Virus-detection-system.git
cd Virus-detection-system
```

### Option A — Automatic one-click setup (Windows)

Just double-click **`Start_Virus_Detection_System.bat`**:
- If `.venv` already exists, the server launches immediately and opens the browser.
- On a new PC (no `.venv` yet), it checks for **Python 3.11+**, creates `.venv`, installs `platform/requirements.txt` (including `signify==0.7.1`), `thrember` (EMBER2024), and **PyTorch (CPU)** automatically, saves a completion marker (`.venv/.vds_setup_done`), and then launches the app.

> First run on a new PC requires **Python 3.11+** (with *Add python.exe to PATH* checked) and an internet connection. Subsequent runs start offline in seconds.

### Option B — Manual setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r platform\requirements.txt
pip install "https://github.com/FutureComputing4AI/EMBER2024/archive/refs/heads/main.zip"
pip install torch --index-url https://download.pytorch.org/whl/cpu
.\.venv\Scripts\python.exe platform\launch.py
```

The server starts at **http://127.0.0.1:8000** and opens automatically in your browser.

---

## Default Demo Accounts

Seeded automatically on first startup:

| Role | Username | Password |
| --- | --- | --- |
| Admin | `admin` | `Admin@123` |
| Standard User | `user` | `User@123` |

*(Change these credentials or configure `VDS_SECRET_KEY` before deploying outside a local environment.)*

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///platform/storage/virus_detection.db` | SQLAlchemy database connection URL |
| `VDS_SECRET_KEY` | Auto-generated in `.session_secret` | Secret key for signing session cookies |
| `VDS_MAX_UPLOAD_MB` | `25` | Maximum uploaded file size (MB) |
| `VDS_NO_BROWSER` | unset | Set to `1` to disable auto-opening the browser |

---

## Screenshots

| User Dashboard | File Scanner |
| :---: | :---: |
| ![User Dashboard](docs/ch4_06_ui_user_dashboard.png) | ![File Scanner](docs/ch4_07_ui_user_scanner.png) |

| Admin Dashboard | Model Benchmark Comparison |
| :---: | :---: |
| ![Admin Dashboard](docs/ch4_12_ui_admin_dashboard.png) | ![Model Comparison](docs/ch5_02_model_comparison_benchmark.png) |

---

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest platform\tests\test_platform.py
```
