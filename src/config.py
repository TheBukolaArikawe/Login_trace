import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_RAW_DIR = BASE_DIR / "data" / "raw"
DATA_PROCESSED_DIR = BASE_DIR / "data" / "processed"
REPORTS_DIR = BASE_DIR / "reports"
EVIDENCE_DIR = BASE_DIR / "evidence"

RAW_LOGS_PATH = DATA_RAW_DIR / "synthetic_login_logs.csv"
PROCESSED_LOGS_PATH = DATA_PROCESSED_DIR / "processed_login_logs.csv"
ALERTS_OUTPUT_PATH = DATA_PROCESSED_DIR / "detected_alerts.json"

RANDOM_SEED = int(os.getenv("DATASET_RANDOM_SEED", 42))
RECORD_COUNT = int(os.getenv("DATASET_RECORD_COUNT", 1200))

BRUTE_FORCE_WINDOW_MINUTES = int(os.getenv("BRUTE_FORCE_WINDOW_MINUTES", 10))
BRUTE_FORCE_FAILURE_THRESHOLD = int(os.getenv("BRUTE_FORCE_FAILURE_THRESHOLD", 5))

PASSWORD_SPRAY_WINDOW_MINUTES = int(os.getenv("PASSWORD_SPRAY_WINDOW_MINUTES", 10))
PASSWORD_SPRAY_ACCOUNT_THRESHOLD = int(os.getenv("PASSWORD_SPRAY_ACCOUNT_THRESHOLD", 5))

SUCCESS_AFTER_FAILURE_WINDOW_MINUTES = int(os.getenv("SUCCESS_AFTER_FAILURE_WINDOW_MINUTES", 15))
SUCCESS_AFTER_FAILURE_THRESHOLD = int(os.getenv("SUCCESS_AFTER_FAILURE_THRESHOLD", 5))

IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH = float(os.getenv("IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH", 900.0))

SCORE_LOW_MAX = 29
SCORE_MEDIUM_MAX = 59
SCORE_HIGH_MAX = 79

AI_PROVIDER = os.getenv("AI_PROVIDER", "none").lower()
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini")

for p in [DATA_RAW_DIR, DATA_PROCESSED_DIR, REPORTS_DIR, EVIDENCE_DIR]:
    p.mkdir(parents=True, exist_ok=True)
