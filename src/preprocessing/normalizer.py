import pandas as pd
from pathlib import Path
from src.config import RAW_LOGS_PATH, PROCESSED_LOGS_PATH

REQUIRED_COLUMNS = [
    "event_id", "timestamp", "username", "source_ip",
    "country", "city", "device", "user_agent",
    "status", "failure_reason", "application", "mfa_used"
]

class PreprocessingError(Exception):
    pass

def load_and_normalize_logs(input_path: Path = RAW_LOGS_PATH) -> pd.DataFrame:
    if not input_path.exists():
        raise FileNotFoundError(f"Raw log file not found at {input_path}")

    df = pd.read_csv(input_path)

    missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        raise PreprocessingError(f"Dataset missing required schema columns: {missing_cols}")

    df = df.drop_duplicates(subset=["event_id"]).copy()
    
    df["username"] = df["username"].fillna("UNKNOWN_USER").astype(str).str.strip().str.lower()
    df["source_ip"] = df["source_ip"].fillna("0.0.0.0").astype(str).str.strip()
    df["status"] = df["status"].fillna("UNKNOWN").astype(str).str.upper().str.strip()
    df["country"] = df["country"].fillna("Unknown").astype(str).str.strip()
    df["city"] = df["city"].fillna("Unknown").astype(str).str.strip()
    df["device"] = df["device"].fillna("Unknown_Device").astype(str).str.strip()

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["timestamp"]).copy()

    df = df.sort_values("timestamp").reset_index(drop=True)

    PROCESSED_LOGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(PROCESSED_LOGS_PATH, index=False)
    
    return df

if __name__ == "__main__":
    processed_df = load_and_normalize_logs()
    print(f"[+] Normalization completed: {len(processed_df)} records saved to {PROCESSED_LOGS_PATH}")
