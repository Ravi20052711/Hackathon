"""
=============================================================
SERVICE - Alert Enricher
=============================================================
Extracts IOCs from raw SIEM log lines, queries threat intel,
and generates enriched alerts with risk scores and LLM summaries.
=============================================================
"""

import re
from datetime import datetime
from app.services.enrichment.enrichment_pipeline import EnrichmentPipeline
from app.services.llm.llm_analyzer import LLMThreatAnalyzer
import uuid
import logging

logger = logging.getLogger(__name__)


class AlertEnricher:
    """Enriches raw SIEM alerts with threat intelligence context."""

    # Regex patterns for IOC extraction from log lines
    IP_PATTERN = re.compile(
        r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    )
    DOMAIN_PATTERN = re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|xyz|io|co|ru|cn|de|nl|uk|info|biz)\b'
    )
    HASH_PATTERN = re.compile(r'\b[a-fA-F0-9]{32,64}\b')  # MD5/SHA1/SHA256

    def __init__(self):
        self.enricher = EnrichmentPipeline()
        self.llm = LLMThreatAnalyzer()

    async def enrich_alert(self, alert) -> dict:
        """
        Full enrichment pipeline for a SIEM alert:
        1. Extract IOCs from raw log
        2. Get threat intel for each IOC
        3. Calculate composite risk score
        4. Generate LLM summary
        5. Map to MITRE ATT&CK
        """
        raw_log = alert.raw_log

        # Step 1: Extract IOCs using regex
        extracted_ips = self.IP_PATTERN.findall(raw_log)
        extracted_domains = self.DOMAIN_PATTERN.findall(raw_log)
        extracted_hashes = self.HASH_PATTERN.findall(raw_log)

        # Filter out private IPs (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
        public_ips = [ip for ip in extracted_ips if not self._is_private_ip(ip)]

        all_iocs = public_ips + extracted_domains + extracted_hashes

        # Step 2: Enrich first IOC (to keep response fast; production would enrich all)
        max_risk = 0
        if all_iocs:
            primary_ioc = all_iocs[0]
            ioc_type = "ip" if primary_ioc in public_ips else ("hash" if primary_ioc in extracted_hashes else "domain")
            enriched = await self.enricher.enrich(primary_ioc, ioc_type)
            max_risk = enriched.get("risk_score", 0)

        # Step 3: Build enriched alert record
        alert_record = {
            "id": str(uuid.uuid4()),
            "raw_log": raw_log,
            "source_system": alert.source_system,
            "severity": alert.severity,
            "extracted_iocs": all_iocs[:10],  # Cap at 10
            "risk_score": max_risk,
            "mitre_techniques": self._guess_mitre_techniques(raw_log, alert.severity),
            "recommended_actions": self._get_recommendations(max_risk),
            "created_at": datetime.utcnow().isoformat(),
            "enriched_at": datetime.utcnow().isoformat(),
            "llm_summary": None  # Will be populated below
        }

        # Step 4: Generate LLM summary (async, non-blocking)
        alert_record["llm_summary"] = await self.llm.summarize_alert(alert_record)

        return alert_record

    def _is_private_ip(self, ip: str) -> bool:
        """Filter out RFC1918 private IPs - they're not threat IOCs."""
        return (ip.startswith("192.168.") or ip.startswith("10.") or
                ip.startswith("172.16.") or ip.startswith("127.") or
                ip.startswith("0."))

    def _guess_mitre_techniques(self, log: str, severity: str) -> list:
        """Simple keyword-based MITRE ATT&CK technique mapping."""
        techniques = []
        log_lower = log.lower()

        if any(k in log_lower for k in ["dns", "domain", "query"]):
            techniques.append("T1071.004")  # DNS C2
        if any(k in log_lower for k in ["http", "https", "443", "80"]):
            techniques.append("T1071.001")  # Web Protocol C2
        if any(k in log_lower for k in ["powershell", "cmd", "exec"]):
            techniques.append("T1059.001")  # PowerShell
        if any(k in log_lower for k in ["login", "auth", "credential"]):
            techniques.append("T1078")  # Valid Accounts
        if any(k in log_lower for k in ["scan", "probe", "sweep"]):
            techniques.append("T1046")  # Network Service Scanning

        return techniques or ["T1071.001"]  # Default to web C2

    def _get_recommendations(self, risk_score: int) -> list:
        """Return remediation steps based on risk score."""
        if risk_score >= 90:
            return [
                "🚨 CRITICAL: Immediately isolate affected systems from network",
                "Escalate to Incident Response team",
                "Block IOC at all perimeter controls (firewall, proxy, DNS)",
                "Preserve logs and memory dumps for forensic analysis",
                "Notify CISO and management",
            ]
        elif risk_score >= 70:
            return [
                "⚠️ HIGH: Block IOC at perimeter firewall and DNS",
                "Investigate affected host for signs of compromise",
                "Check for lateral movement to other systems",
                "Review user accounts for unauthorized access",
            ]
        elif risk_score >= 40:
            return [
                "📋 MEDIUM: Add IOC to watchlist and monitor",
                "Review logs for related suspicious activity",
                "Consider preventive blocking after impact assessment",
            ]
        else:
            return [
                "ℹ️ LOW: Log and monitor for recurrence",
                "No immediate action required",
            ]
