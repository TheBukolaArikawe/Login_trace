import math
import pandas as pd
from typing import List, Dict, Any
from datetime import timedelta
from src.config import (
    BRUTE_FORCE_WINDOW_MINUTES, BRUTE_FORCE_FAILURE_THRESHOLD,
    PASSWORD_SPRAY_WINDOW_MINUTES, PASSWORD_SPRAY_ACCOUNT_THRESHOLD,
    SUCCESS_AFTER_FAILURE_WINDOW_MINUTES, SUCCESS_AFTER_FAILURE_THRESHOLD,
    IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH
)

def haversine_distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    R = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = math.sin(dlat / 2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2)**2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

class DetectionEngine:
    def __init__(self, df: pd.DataFrame):
        self.df = df.copy()
        if not self.df.empty and not pd.api.types.is_datetime64_any_dtype(self.df["timestamp"]):
            self.df["timestamp"] = pd.to_datetime(self.df["timestamp"], utc=True)

    def detect_brute_force(self) -> List[Dict[str, Any]]:
        alerts = []
        failures = self.df[self.df["status"] == "FAILURE"].sort_values("timestamp")
        
        for username, group in failures.groupby("username"):
            group = group.reset_index(drop=True)
            for i in range(len(group)):
                start_time = group.loc[i, "timestamp"]
                end_time = start_time + timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
                window = group[(group["timestamp"] >= start_time) & (group["timestamp"] <= end_time)]
                
                if len(window) >= BRUTE_FORCE_FAILURE_THRESHOLD:
                    ip_list = window["source_ip"].unique().tolist()
                    alerts.append({
                        "rule_id": "AUTH-001",
                        "rule_name": "Brute Force Attack",
                        "timestamp": window.iloc[-1]["timestamp"].isoformat(),
                        "username": username,
                        "source_ip": ip_list[0] if len(ip_list) == 1 else "MULTIPLE_IPS",
                        "event_count": int(len(window)),
                        "affected_accounts": 1,
                        "evidence": [
                            f"{len(window)} consecutive failed logins for user '{username}' within {BRUTE_FORCE_WINDOW_MINUTES} minutes.",
                            f"Involved IP address(es): {', '.join(ip_list)}",
                            f"Window start: {start_time.isoformat()}, end: {window.iloc[-1]['timestamp'].isoformat()}"
                        ],
                        "related_event_ids": window["event_id"].tolist()
                    })
                    break
        return alerts

    def detect_password_spray(self) -> List[Dict[str, Any]]:
        alerts = []
        failures = self.df[self.df["status"] == "FAILURE"].sort_values("timestamp")

        for source_ip, group in failures.groupby("source_ip"):
            group = group.reset_index(drop=True)
            for i in range(len(group)):
                start_time = group.loc[i, "timestamp"]
                end_time = start_time + timedelta(minutes=PASSWORD_SPRAY_WINDOW_MINUTES)
                window = group[(group["timestamp"] >= start_time) & (group["timestamp"] <= end_time)]
                
                distinct_users = window["username"].nunique()
                if distinct_users >= PASSWORD_SPRAY_ACCOUNT_THRESHOLD:
                    affected = window["username"].unique().tolist()
                    alerts.append({
                        "rule_id": "AUTH-002",
                        "rule_name": "Password Spraying",
                        "timestamp": window.iloc[-1]["timestamp"].isoformat(),
                        "username": None,
                        "source_ip": source_ip,
                        "event_count": int(len(window)),
                        "affected_accounts": int(distinct_users),
                        "evidence": [
                            f"{len(window)} failed login attempts originating from IP {source_ip}.",
                            f"{distinct_users} distinct targeted accounts: {', '.join(affected[:5])}{'...' if len(affected)>5 else ''}.",
                            f"Activity occurred within a {PASSWORD_SPRAY_WINDOW_MINUTES}-minute window."
                        ],
                        "related_event_ids": window["event_id"].tolist()
                    })
                    break
        return alerts

    def detect_success_after_failure(self) -> List[Dict[str, Any]]:
        alerts = []
        df_sorted = self.df.sort_values("timestamp").reset_index(drop=True)
        successes = df_sorted[df_sorted["status"] == "SUCCESS"]

        for idx, succ_row in successes.iterrows():
            succ_time = succ_row["timestamp"]
            user = succ_row["username"]
            start_window = succ_time - timedelta(minutes=SUCCESS_AFTER_FAILURE_WINDOW_MINUTES)

            prior_failures = df_sorted[
                (df_sorted["username"] == user) &
                (df_sorted["status"] == "FAILURE") &
                (df_sorted["timestamp"] >= start_window) &
                (df_sorted["timestamp"] < succ_time)
            ]

            if len(prior_failures) >= SUCCESS_AFTER_FAILURE_THRESHOLD:
                alerts.append({
                    "rule_id": "AUTH-003",
                    "rule_name": "Successful Login After Repeated Failures",
                    "timestamp": succ_time.isoformat(),
                    "username": user,
                    "source_ip": succ_row["source_ip"],
                    "event_count": int(len(prior_failures) + 1),
                    "affected_accounts": 1,
                    "evidence": [
                        f"User '{user}' successfully logged in from {succ_row['source_ip']} after {len(prior_failures)} prior failed attempts.",
                        f"Failures occurred within {SUCCESS_AFTER_FAILURE_WINDOW_MINUTES} minutes prior to success.",
                        f"Successful login event ID: {succ_row['event_id']}"
                    ],
                    "related_event_ids": prior_failures["event_id"].tolist() + [succ_row["event_id"]]
                })
        return alerts

    def detect_impossible_travel(self) -> List[Dict[str, Any]]:
        alerts = []
        successes = self.df[self.df["status"] == "SUCCESS"].sort_values("timestamp")

        for username, group in successes.groupby("username"):
            group = group.reset_index(drop=True)
            if len(group) < 2:
                continue

            for i in range(len(group) - 1):
                e1 = group.iloc[i]
                e2 = group.iloc[i + 1]

                t1, t2 = e1["timestamp"], e2["timestamp"]
                time_diff_hours = (t2 - t1).total_seconds() / 3600.0

                if time_diff_hours <= 0:
                    continue

                if "latitude" in e1 and "longitude" in e1 and pd.notna(e1["latitude"]) and pd.notna(e2["latitude"]):
                    dist_km = haversine_distance_km(e1["latitude"], e1["longitude"], e2["latitude"], e2["longitude"])
                else:
                    dist_km = 0.0 if e1["country"] == e2["country"] else 1500.0

                if dist_km > 100:
                    speed = dist_km / time_diff_hours
                    if speed > IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH:
                        alerts.append({
                            "rule_id": "AUTH-004",
                            "rule_name": "Impossible-Travel Indicator",
                            "timestamp": t2.isoformat(),
                            "username": username,
                            "source_ip": e2["source_ip"],
                            "event_count": 2,
                            "affected_accounts": 1,
                            "evidence": [
                                f"User '{username}' logged in from {e1['city']}, {e1['country']} ({e1['source_ip']}) and subsequently from {e2['city']}, {e2['country']} ({e2['source_ip']}).",
                                f"Distance: {dist_km:.1f} km, Time elapsed: {time_diff_hours*60:.1f} minutes.",
                                f"Calculated travel speed ({speed:.1f} km/h) exceeds maximum speed threshold ({IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH} km/h)."
                            ],
                            "related_event_ids": [e1["event_id"], e2["event_id"]]
                        })
        return alerts

    def detect_unusual_behaviour(self) -> List[Dict[str, Any]]:
        alerts = []
        for idx, row in self.df.iterrows():
            ts = pd.to_datetime(row["timestamp"])
            if ts.hour in [1, 2, 3, 4] and row["status"] == "SUCCESS" and "Unrecognized" in str(row["device"]):
                alerts.append({
                    "rule_id": "AUTH-005",
                    "rule_name": "Unusual Login Behaviour",
                    "timestamp": ts.isoformat(),
                    "username": row["username"],
                    "source_ip": row["source_ip"],
                    "event_count": 1,
                    "affected_accounts": 1,
                    "evidence": [
                        f"Successful login for user '{row['username']}' at unusual hour ({ts.hour:02d}:00 UTC).",
                        f"Unrecognized device detected: '{row['device']}'.",
                        f"Source IP: {row['source_ip']} ({row['city']}, {row['country']})."
                    ],
                    "related_event_ids": [row["event_id"]]
                })
        return alerts

    def run_all_rules(self) -> List[Dict[str, Any]]:
        all_alerts = []
        all_alerts.extend(self.detect_brute_force())
        all_alerts.extend(self.detect_password_spray())
        all_alerts.extend(self.detect_success_after_failure())
        all_alerts.extend(self.detect_impossible_travel())
        all_alerts.extend(self.detect_unusual_behaviour())
        
        for idx, alert in enumerate(all_alerts, 1):
            alert["alert_id"] = f"ALERT-{idx:04d}"
            alert["status"] = "NEW"
        return all_alerts
