"""
=============================================================
SERVICE - Threat Hunt Engine
=============================================================
Auto-generates threat hunting hypotheses and SIEM queries
from threat intelligence data.
=============================================================
"""

from app.services.llm.llm_analyzer import LLMThreatAnalyzer
from datetime import datetime
import uuid

llm = LLMThreatAnalyzer()


class HuntEngine:
    """Generates and manages threat hunting queries."""

    def get_all_hunts(self) -> list:
        """Return demo hunting queries."""
        return [
            {
                "id": "h1",
                "name": "C2 Beaconing Detection",
                "hypothesis": "Hosts infected with malware may beacon to C2 at regular intervals",
                "query_splunk": 'index=proxy | bucket span=1h _time | stats count by src_ip, dest_domain | where count > 10 | eventstats stdev(count) as std by src_ip | where abs(count - avg(count)) < std',
                "query_elastic": 'network.protocol:http AND event.outcome:success | agg by source.ip, destination.domain',
                "data_sources": ["proxy_logs", "firewall_logs"],
                "triggered_by_ioc": "192.168.1.100",
                "created_at": "2024-06-20T08:00:00Z"
            },
            {
                "id": "h2",
                "name": "Ransomware File Extension Changes",
                "hypothesis": "Ransomware modifies file extensions in bulk across shared drives",
                "query_splunk": 'index=sysmon EventCode=11 | stats count by ComputerName, User, TargetFilename | where count > 100 | eval ext=mvindex(split(TargetFilename,"."), -1) | search NOT ext IN ("tmp","log","bak")',
                "query_elastic": 'event.code:11 AND file.extension:("encrypted" OR "locked" OR "ransom")',
                "data_sources": ["sysmon", "edr_logs"],
                "triggered_by_ioc": "a3f5d8e9b2c1f0a7",
                "created_at": "2024-06-20T09:00:00Z"
            },
            {
                "id": "h3",
                "name": "DGA Domain Detection",
                "hypothesis": "Malware using DGA (Domain Generation Algorithm) generates many NXDomain responses",
                "query_splunk": 'index=dns record_type=A | stats count(eval(answer="NXDOMAIN")) as nx_count, count as total by src_ip | where nx_count/total > 0.5 AND total > 50',
                "query_elastic": 'dns.response_code:NXDOMAIN | agg by source.ip | having count > 50',
                "data_sources": ["dns_logs"],
                "triggered_by_ioc": "evil-domain.xyz",
                "created_at": "2024-06-20T10:00:00Z"
            }
        ]

    def generate_hunt_queries(self, ioc_value: str, ioc_type: str, risk_score: int) -> dict:
        """Generate hunt queries for a specific IOC."""
        queries = llm.generate_hunt_queries(ioc_value, ioc_type)
        return {
            "id": str(uuid.uuid4()),
            "name": f"Hunt: {ioc_value}",
            "hypothesis": f"Systems may be communicating with malicious {ioc_type}: {ioc_value} (risk: {risk_score})",
            **queries,
            "data_sources": self._get_data_sources(ioc_type),
            "triggered_by_ioc": ioc_value,
            "created_at": datetime.utcnow().isoformat()
        }

    def get_templates(self) -> list:
        """Pre-built hunt templates for common scenarios."""
        return [
            {"id": "t1", "name": "Living Off The Land (LOLBin)", "technique": "T1218",
             "description": "Detect abuse of legitimate Windows binaries"},
            {"id": "t2", "name": "Pass-the-Hash", "technique": "T1550.002",
             "description": "Detect lateral movement using NTLM hash"},
            {"id": "t3", "name": "Kerberoasting", "technique": "T1558.003",
             "description": "Detect SPN ticket requests for offline cracking"},
            {"id": "t4", "name": "Data Exfiltration via DNS", "technique": "T1048.003",
             "description": "Detect large DNS TXT record queries for data exfil"},
        ]

    def _get_data_sources(self, ioc_type: str) -> list:
        sources = {
            "ip": ["firewall_logs", "netflow", "proxy_logs"],
            "domain": ["dns_logs", "proxy_logs", "web_filter"],
            "hash": ["edr_logs", "sysmon", "windows_events"],
            "url": ["proxy_logs", "web_filter", "browser_history"],
        }
        return sources.get(ioc_type, ["all_logs"])
