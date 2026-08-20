import json
import pandas as pd
from typing import Dict, Any

from src.ingestion.generate_dataset import run_generator
from src.preprocessing.normalizer import load_and_normalize_logs
from src.detection.engine import DetectionEngine
from src.scoring.risk_engine import RiskEngine
from src.config import ALERTS_OUTPUT_PATH, REPORTS_DIR

def evaluate_performance(df: pd.DataFrame, alerts: list) -> Dict[str, Any]:
    alerted_event_ids = set()
    for alert in alerts:
        alerted_event_ids.update(alert.get("related_event_ids", []))

    df["detected"] = df["event_id"].isin(alerted_event_ids)
    
    tp = len(df[(df["ground_truth"] == "suspicious") & (df["detected"] == True)])
    fp = len(df[(df["ground_truth"] == "normal") & (df["detected"] == True)])
    tn = len(df[(df["ground_truth"] == "normal") & (df["detected"] == False)])
    fn = len(df[(df["ground_truth"] == "suspicious") & (df["detected"] == False)])

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "True Positives (TP)": tp,
        "False Positives (FP)": fp,
        "True Negatives (TN)": tn,
        "False Negatives (FN)": fn,
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "F1 Score": round(f1, 4)
    }

def main():
    print("[1/5] Generating Synthetic Authentication Dataset...")
    run_generator()

    print("\n[2/5] Normalizing & Preprocessing Logs...")
    df_processed = load_and_normalize_logs()

    print("\n[3/5] Running Rule-Based Detection Engine...")
    engine = DetectionEngine(df_processed)
    raw_alerts = engine.run_all_rules()

    print("\n[4/5] Scoring Risk & Enriching Alerts...")
    enriched_alerts = RiskEngine.enrich_alerts(raw_alerts)

    with open(ALERTS_OUTPUT_PATH, "w") as f:
        json.dump(enriched_alerts, f, indent=2)

    print(f"[+] Saved {len(enriched_alerts)} alerts to {ALERTS_OUTPUT_PATH}")

    print("\n[5/5] Performance Evaluation against Ground Truth:")
    metrics = evaluate_performance(df_processed, enriched_alerts)
    
    print("=" * 50)
    for k, v in metrics.items():
        print(f"  {k:<22} : {v}")
    print("=" * 50)

    with open(REPORTS_DIR / "evaluation_summary.json", "w") as f:
        json.dump(metrics, f, indent=2)

if __name__ == "__main__":
    main()
