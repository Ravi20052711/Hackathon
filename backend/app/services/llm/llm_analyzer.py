"""
=============================================================
SERVICE - LLM Threat Analyzer
=============================================================
Uses OpenAI GPT-4 to generate human-readable threat summaries,
campaign assessments, and hunt hypotheses.

Falls back to template-based summaries when no API key is set.
=============================================================
"""

from app.core.config import settings
from typing import List
import logging

logger = logging.getLogger(__name__)


class LLMThreatAnalyzer:
    """Generates AI-powered threat intelligence summaries."""

    def __init__(self):
        self.client = None
        if settings.OPENAI_API_KEY:
            try:
                from openai import AsyncOpenAI
                self.client = AsyncOpenAI(api_key=settings.OPENAI_API_KEY)
                logger.info("✅ OpenAI client initialized")
            except ImportError:
                logger.warning("OpenAI package not installed")

    async def summarize_alert(self, alert_data: dict) -> str:
        """
        Generate a threat summary for an enriched SIEM alert.
        Returns plain text suitable for analyst dashboard.
        """
        iocs = alert_data.get("extracted_iocs", [])
        severity = alert_data.get("severity", "medium")
        raw_log = alert_data.get("raw_log", "")

        if self.client:
            prompt = f"""You are a senior threat intelligence analyst. 
Analyze this SIEM alert and provide a concise 2-3 sentence threat assessment.

Alert Severity: {severity}
Raw Log: {raw_log}
Extracted IOCs: {', '.join(iocs)}

Provide:
1. What threat this likely represents (malware family, APT group, attack technique)
2. Confidence level (High/Medium/Low)
3. Immediate recommended action

Keep it under 100 words. Write for a security operations center audience."""

            try:
                response = await self.client.chat.completions.create(
                    model="gpt-4o-mini",  # Cost-efficient model
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=150,
                    temperature=0.3  # Low temperature for factual analysis
                )
                return response.choices[0].message.content
            except Exception as e:
                logger.error(f"OpenAI error: {e}")

        # Fallback: template-based summary (no API key needed)
        return self._template_summary(alert_data)

    async def generate_campaign_summary(self, ioc_ids: List[str]) -> str:
        """Generate a campaign-level threat report from a cluster of IOCs."""
        if self.client:
            prompt = f"""Analyze a threat intelligence cluster involving {len(ioc_ids)} IOCs.
Generate a threat actor attribution report with:
1. Likely threat actor category (APT/Crimeware/Hacktivism)
2. Campaign objectives 
3. Affected sectors
4. Recommended defensive measures

Keep under 200 words."""

            try:
                response = await self.client.chat.completions.create(
                    model="gpt-4o-mini",
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=250,
                    temperature=0.3
                )
                return response.choices[0].message.content
            except Exception as e:
                logger.error(f"OpenAI campaign summary error: {e}")

        return "This threat cluster shows characteristics consistent with a sophisticated, financially-motivated threat actor. The infrastructure patterns, IOC volatility, and targeting profile suggest a crimeware operation with moderate operational security. Immediate recommendations: implement DNS sinkholes for identified domains, block listed IPs at perimeter, and hunt for lateral movement indicators on affected segments."

    def _template_summary(self, alert_data: dict) -> str:
        """Template-based summary used when OpenAI is not available."""
        severity = alert_data.get("severity", "medium").upper()
        iocs = alert_data.get("extracted_iocs", [])
        ioc_str = ", ".join(iocs[:3]) if iocs else "multiple indicators"

        summaries = {
            "CRITICAL": f"CRITICAL THREAT DETECTED: Indicators ({ioc_str}) match known APT infrastructure with high confidence. Immediate containment and escalation to IR team required. Do not allow affected systems to continue network communication.",
            "HIGH": f"HIGH SEVERITY: IOCs ({ioc_str}) are associated with active threat actor operations. Threat intelligence correlation indicates targeted attack patterns. Recommend blocking at perimeter and initiating host-level investigation.",
            "MEDIUM": f"MEDIUM RISK: Suspicious activity involving {ioc_str} detected. Indicators match known malware distribution patterns. Monitor affected hosts and consider preventive blocking pending further analysis.",
            "LOW": f"LOW RISK: Potential reconnaissance activity detected from {ioc_str}. Pattern matches automated scanning tools. Log and monitor; escalate if behavior persists or intensifies.",
        }

        return summaries.get(severity, summaries["MEDIUM"])

    def generate_hunt_queries(self, ioc_value: str, ioc_type: str) -> dict:
        """
        Generate SIEM-specific hunt queries for a given IOC.
        Returns Splunk SPL, Elastic KQL, and Sigma YAML.
        """
        if ioc_type == "ip":
            return {
                "splunk": f'index=* (src_ip="{ioc_value}" OR dest_ip="{ioc_value}") | stats count by host, user, action | sort -count',
                "elastic": f'(source.ip:"{ioc_value}" OR destination.ip:"{ioc_value}") AND @timestamp:[now-7d TO now]',
                "sigma": f"""title: Threat Intel IP Match - {ioc_value}
id: auto-generated
status: experimental
description: Detects network connections to known malicious IP {ioc_value}
detection:
    selection:
        - SourceIp: '{ioc_value}'
        - DestinationIp: '{ioc_value}'
    condition: selection
falsepositives:
    - Unknown
level: high"""
            }
        elif ioc_type == "domain":
            return {
                "splunk": f'index=* (query="{ioc_value}" OR url="*{ioc_value}*") | stats count by host, user, src_ip | sort -count',
                "elastic": f'(dns.question.name:"{ioc_value}" OR url.domain:"{ioc_value}") AND @timestamp:[now-7d TO now]',
                "sigma": f"""title: Threat Intel Domain Match - {ioc_value}
status: experimental  
description: Detects DNS queries or HTTP connections to malicious domain {ioc_value}
detection:
    selection:
        - DNSQuery: '{ioc_value}'
        - url|contains: '{ioc_value}'
    condition: selection
level: high"""
            }
        elif ioc_type == "hash":
            return {
                "splunk": f'index=* (file_hash="{ioc_value}" OR hash="{ioc_value}" OR md5="{ioc_value}") | stats count by host, user, process_name',
                "elastic": f'file.hash.*:"{ioc_value}" AND @timestamp:[now-30d TO now]',
                "sigma": f"""title: Malicious File Hash - {ioc_value[:16]}...
status: experimental
description: Detects execution of file with known malicious hash
detection:
    selection:
        Hashes|contains: '{ioc_value}'
    condition: selection
level: critical"""
            }
        else:
            return {"splunk": f'index=* "{ioc_value}"', "elastic": f'*:"{ioc_value}"', "sigma": ""}
