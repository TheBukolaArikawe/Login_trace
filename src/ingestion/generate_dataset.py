import uuid
import random
from datetime import datetime, timedelta
import pandas as pd
import numpy as np
from src.config import RAW_LOGS_PATH, RANDOM_SEED, RECORD_COUNT

TEST_IP_GEO = {
    "192.0.2.10": {"country": "Nigeria", "city": "Lagos", "lat": 6.5244, "lon": 3.3792},
    "192.0.2.15": {"country": "Nigeria", "city": "Abuja", "lat": 9.0765, "lon": 7.3986},
    "192.0.2.20": {"country": "Nigeria", "city": "Port Harcourt", "lat": 4.8156, "lon": 7.0498},
    "198.51.100.5": {"country": "United Kingdom", "city": "London", "lat": 51.5074, "lon": -0.1278},
    "198.51.100.50": {"country": "United States", "city": "New York", "lat": 40.7128, "lon": -74.0060},
    "203.0.113.88": {"country": "Singapore", "city": "Singapore", "lat": 1.3521, "lon": 103.8198},
    "203.0.113.199": {"country": "Germany", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821},
}

DEFAULT_USERNAMES = [f"user_{i:03d}" for i in range(1, 25)] + [f"analyst_{i:03d}" for i in range(1, 5)] + ["admin_corp", "customer_001"]
DEVICES = ["Windows_11_Workstation", "MacBook_Pro_16", "iPhone_15_Pro", "Ubuntu_Desktop_22.04", "Android_Galaxy_S23"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/17.2",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) Mobile/15E148"
]
APPLICATIONS = ["Corporate_Portal", "Fintech_Core_API", "VPN_Gateway", "HR_SelfService"]

def generate_synthetic_data(seed: int = RANDOM_SEED, total_records: int = RECORD_COUNT) -> pd.DataFrame:
    random.seed(seed)
    np.random.seed(seed)
    records = []
    base_time = datetime(2026, 8, 10, 8, 0, 0)
    
    normal_count = int(total_records * 0.75)
    for i in range(normal_count):
        dt = base_time + timedelta(seconds=random.randint(1, 86400 * 3))
        user = random.choice(DEFAULT_USERNAMES)
        ip = random.choice(["192.0.2.10", "192.0.2.15", "192.0.2.20"])
        geo = TEST_IP_GEO[ip]
        status = "SUCCESS" if random.random() > 0.15 else "FAILURE"
        failure_reason = "INVALID_CREDENTIALS" if status == "FAILURE" else "NONE"
        mfa = "SUCCESS" if status == "SUCCESS" and random.random() > 0.3 else ("NOT_PROMPTED" if status == "FAILURE" else "FAILED")

        records.append({
            "event_id": f"EVT-{uuid.uuid4().hex[:8]}",
            "timestamp": dt.isoformat(),
            "username": user,
            "source_ip": ip,
            "country": geo["country"],
            "city": geo["city"],
            "latitude": geo["lat"],
            "longitude": geo["lon"],
            "device": random.choice(DEVICES[:3]),
            "user_agent": random.choice(USER_AGENTS[:2]),
            "status": status,
            "failure_reason": failure_reason,
            "application": random.choice(APPLICATIONS),
            "mfa_used": mfa,
            "ground_truth": "normal",
            "scenario": "baseline_normal"
        })

    def inject_event(ts, user, ip, status, reason, dev, app, gt, sc):
        geo = TEST_IP_GEO.get(ip, TEST_IP_GEO["192.0.2.10"])
        records.append({
            "event_id": f"EVT-{uuid.uuid4().hex[:8]}",
            "timestamp": ts.isoformat(),
            "username": user,
            "source_ip": ip,
            "country": geo["country"],
            "city": geo["city"],
            "latitude": geo["lat"],
            "longitude": geo["lon"],
            "device": dev,
            "user_agent": USER_AGENTS[0],
            "status": status,
            "failure_reason": reason,
            "application": app,
            "mfa_used": "SUCCESS" if status == "SUCCESS" else "NOT_PROMPTED",
            "ground_truth": gt,
            "scenario": sc
        })

    # Brute Force
    bf_start = base_time + timedelta(hours=14)
    for i in range(8):
        inject_event(bf_start + timedelta(seconds=i * 20), "user_005", "198.51.100.50", "FAILURE", "INVALID_CREDENTIALS", "Script_Runner", "Corporate_Portal", "suspicious", "brute_force")

    # Password Spraying
    ps_start = base_time + timedelta(hours=22)
    spray_ip = "203.0.113.88"
    for idx, vic in enumerate([f"user_{i:03d}" for i in range(10, 18)]):
        inject_event(ps_start + timedelta(seconds=idx * 15), vic, spray_ip, "FAILURE", "INVALID_CREDENTIALS", "Python_Requests", "Fintech_Core_API", "suspicious", "password_spray")

    # Success After Failure
    saf_start = base_time + timedelta(hours=30)
    for i in range(6):
        inject_event(saf_start + timedelta(seconds=i * 30), "admin_corp", "198.51.100.5", "FAILURE", "INVALID_CREDENTIALS", "Workstation", "VPN_Gateway", "suspicious", "success_after_failure")
    inject_event(saf_start + timedelta(seconds=200), "admin_corp", "198.51.100.5", "SUCCESS", "NONE", "Workstation", "VPN_Gateway", "suspicious", "success_after_failure")

    # Impossible Travel
    it_start = base_time + timedelta(hours=40)
    inject_event(it_start, "analyst_001", "192.0.2.10", "SUCCESS", "NONE", "MacBook_Pro", "Corporate_Portal", "suspicious", "impossible_travel")
    inject_event(it_start + timedelta(minutes=15), "analyst_001", "203.0.113.199", "SUCCESS", "NONE", "Linux_Workstation", "Corporate_Portal", "suspicious", "impossible_travel")

    # Unusual Behavior
    u_start = base_time + timedelta(days=2, hours=3, minutes=15)
    inject_event(u_start, "customer_001", "203.0.113.88", "SUCCESS", "NONE", "Unrecognized_Device", "Fintech_Core_API", "suspicious", "unusual_behaviour")

    df = pd.DataFrame(records)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)
    df["timestamp"] = df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    return df

def run_generator():
    df = generate_synthetic_data()
    RAW_LOGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(RAW_LOGS_PATH, index=False)
    print(f"[+] Synthetic dataset generated successfully: {len(df)} records at {RAW_LOGS_PATH}")

if __name__ == "__main__":
    run_generator()
