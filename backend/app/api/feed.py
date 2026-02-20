"""
=============================================================
API ROUTER - Threat Intelligence Feed
=============================================================
Returns live threat feed items from OSINT sources.
Also supports simulated feed for demo mode.
"""

from fastapi import APIRouter
from app.core.supabase_client import get_supabase
from datetime import datetime
import uuid
import random

router = APIRouter()

DEMO_SOURCES = ["AlienVault OTX", "URLhaus", "MalwareBazaar", "AbuseIPDB", "VirusTotal", "MISP"]
DEMO_EVENTS = [
    ("new_c2_ip", "high", "New C2 Server Identified", "Botnet command-and-control infrastructure detected"),
    ("malware_hash", "critical", "Novel Ransomware Variant", "Zero-day ransomware targeting healthcare sector"),
    ("phishing_domain", "medium", "Phishing Campaign Active", "Spear-phishing campaign impersonating Microsoft"),
    ("apt_ioc", "high", "APT Activity Detected", "Lazarus Group TTPs observed in financial sector"),
    ("vuln_exploit", "critical", "Active Exploitation Detected", "CVE-2024-xxxx being actively exploited in the wild"),
]


@router.get("/")
async def get_feed(limit: int = 30):
    """
    Return recent threat feed items.
    In demo mode, generates realistic simulated feed data.
    """
    supabase = get_supabase()

    if supabase:
        try:
            result = supabase.table("feed_items").select("*").order("timestamp", desc=True).limit(limit).execute()
            if result.data:
                return result.data
        except Exception:
            pass

    # Demo mode: generate fake but realistic feed
    return _generate_demo_feed(limit)


def _generate_demo_feed(count: int = 30):
    """Generate simulated threat feed entries."""
    items = []
    for i in range(count):
        event = random.choice(DEMO_EVENTS)
        items.append({
            "id": str(uuid.uuid4()),
            "event_type": event[0],
            "severity": event[1],
            "title": event[2],
            "description": event[3],
            "ioc_value": f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
            "risk_score": random.randint(40, 99),
            "source": random.choice(DEMO_SOURCES),
            "timestamp": datetime.utcnow().isoformat(),
            "tags": random.sample(["apt", "ransomware", "phishing", "c2", "exploit"], k=random.randint(1, 3))
        })
    return items
