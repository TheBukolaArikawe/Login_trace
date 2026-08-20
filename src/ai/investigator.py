import json
import urllib.request
import urllib.error
from typing import Dict, Any
from src.config import AI_PROVIDER, LLM_API_KEY, LLM_MODEL

AI_SYSTEM_PROMPT = """You are a Senior Cybersecurity SOC Analyst assistant embedded in LOGIN//TRACE.
Your objective is to assist junior SOC analysts by investigating suspicious authentication alerts.

CRITICAL CONSTRAINTS & ANTI-HALLUCINATION RULES:
1. Use ONLY the supplied structured detection evidence and log-derived facts.
2. NEVER invent users, IP addresses, timestamps, event counts, or external threat intelligence facts.
3. Distinguish observed log facts from security interpretation.
4. Treat detections as security indicators, NOT absolute proof of malicious compromise.
5. You MUST return a single valid JSON object adhering strictly to the requested schema.
"""

class AIInvestigator:
    def __init__(self, provider: str = AI_PROVIDER, api_key: str = LLM_API_KEY, model: str = LLM_MODEL):
        self.provider = provider
        self.api_key = api_key
        self.model = model

    def analyze_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        if not self.api_key or self.provider == "none":
            return self._fallback_analysis(alert_data, "AI provider not configured or API key missing.")

        prompt = f"""Investigate the following authentication alert and provide a structured JSON analysis.

ALERT DATA:
{json.dumps(alert_data, indent=2)}

Respond ONLY in valid JSON format using this exact schema:
{{
  "assessment": "High level explanation of what occurred",
  "likely_behavior": "Identified adversary tactic/technique (e.g. Brute Force Credential Access)",
  "severity_interpretation": "Contextual reason for assigned severity",
  "evidence_summary": ["List of core observable facts from evidence"],
  "investigation_steps": ["Step 1...", "Step 2..."],
  "recommended_actions": ["Action 1...", "Action 2..."],
  "uncertainties": ["What cannot be confirmed from these logs alone"],
  "confidence": "HIGH | MEDIUM | LOW"
}}
"""

        try:
            if self.provider == "openai":
                return self._call_openai(prompt)
            else:
                return self._fallback_analysis(alert_data, f"Unsupported provider '{self.provider}'.")
        except Exception as e:
            return self._fallback_analysis(alert_data, f"AI service error: {str(e)}")

    def _call_openai(self, prompt: str) -> Dict[str, Any]:
        url = "https://api.openai.com/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": AI_SYSTEM_PROMPT},
                {"role": "user", "content": prompt}
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.2
        }
        
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        
        try:
            with urllib.request.urlopen(req, timeout=12) as response:
                res_body = response.read().decode("utf-8")
                resp_json = json.loads(res_body)
                content = resp_json["choices"][0]["message"]["content"]
                return json.loads(content)
        except urllib.error.HTTPError as e:
            return self._fallback_analysis({}, f"OpenAI API returned HTTP {e.code}")
        except Exception as e:
            return self._fallback_analysis({}, f"Network error: {str(e)}")

    def _fallback_analysis(self, alert_data: Dict[str, Any], reason: str) -> Dict[str, Any]:
        rule_name = alert_data.get("rule_name", "Authentication Threat")
        evidence = alert_data.get("evidence", [])
        
        return {
            "assessment": f"AI analysis unavailable ({reason}). Rule-based detection and evidence remain fully verified.",
            "likely_behavior": f"Automated rule match: {rule_name}",
            "severity_interpretation": f"Severity derived from deterministic scoring matrix (Score: {alert_data.get('risk_score', 'N/A')}).",
            "evidence_summary": evidence,
            "investigation_steps": [
                "Verify source IP ownership and geolocation in corporate network logs.",
                "Contact affected account owner via out-of-band communication channel.",
                "Review active user session tokens and revoke if suspicious activity is confirmed."
            ],
            "recommended_actions": [
                "Temporarily block source IP address at boundary firewall/WAF.",
                "Enforce mandatory Password Reset and MFA challenge for affected user account."
            ],
            "uncertainties": [
                "Whether the authentication attempt originated from a legitimate corporate VPN node.",
                "Whether account credentials were stolen or leaked online."
            ],
            "confidence": "MEDIUM (Deterministic Heuristic Fallback)"
        }
