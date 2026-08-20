import pytest
import pandas as pd
from datetime import datetime, timedelta
from src.detection.engine import DetectionEngine
from src.scoring.risk_engine import RiskEngine

def test_brute_force_rule():
    base_time = datetime(2026, 8, 10, 10, 0, 0)
    records = []
    for i in range(6):
        records.append({
            "event_id": f"EVT-BF-{i}",
            "timestamp": (base_time + timedelta(minutes=i)).isoformat(),
            "username": "target_user",
            "source_ip": "192.0.2.10",
            "country": "Nigeria",
            "city": "Lagos",
            "status": "FAILURE",
            "failure_reason": "INVALID_CREDENTIALS",
            "device": "Workstation",
            "user_agent": "Test",
            "application": "Portal",
            "mfa_used": "NOT_PROMPTED"
        })
    df = pd.DataFrame(records)
    engine = DetectionEngine(df)
    alerts = engine.detect_brute_force()
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-001"
    assert alerts[0]["username"] == "target_user"

def test_password_spray_rule():
    base_time = datetime(2026, 8, 10, 10, 0, 0)
    records = []
    for i in range(6):
        records.append({
            "event_id": f"EVT-PS-{i}",
            "timestamp": (base_time + timedelta(seconds=i * 10)).isoformat(),
            "username": f"user_spray_{i}",
            "source_ip": "198.51.100.50",
            "country": "United States",
            "city": "New York",
            "status": "FAILURE",
            "failure_reason": "INVALID_CREDENTIALS",
            "device": "ScriptRunner",
            "user_agent": "Python",
            "application": "API",
            "mfa_used": "NOT_PROMPTED"
        })
    df = pd.DataFrame(records)
    engine = DetectionEngine(df)
    alerts = engine.detect_password_spray()
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-002"
    assert alerts[0]["affected_accounts"] == 6

def test_risk_scoring():
    sample_alert = {"rule_id": "AUTH-002", "affected_accounts": 8, "event_count": 20}
    score, severity, factors = RiskEngine.calculate_risk(sample_alert)
    assert score == 100
    assert severity == "CRITICAL"
