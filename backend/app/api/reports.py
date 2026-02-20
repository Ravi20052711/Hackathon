"""
=============================================================
API ROUTER - Reports
=============================================================
Generate threat intelligence reports and export them.
"""

from fastapi import APIRouter
from app.services.llm.llm_analyzer import LLMThreatAnalyzer
from datetime import datetime

router = APIRouter()
llm = LLMThreatAnalyzer()


@router.get("/")
async def list_reports():
    """Return list of generated reports."""
    return [
        {"id": "r1", "title": "APT-29 Campaign Analysis", "type": "campaign",
         "created_at": "2024-06-20T08:00:00Z", "severity": "critical"},
        {"id": "r2", "title": "Monthly Threat Summary - June 2024", "type": "summary",
         "created_at": "2024-06-01T00:00:00Z", "severity": "high"},
    ]


@router.post("/generate")
async def generate_report(report_type: str = "campaign", ioc_ids: list = []):
    """
    Generate an AI-powered threat report.
    Uses LLM to create executive summaries and technical details.
    """
    summary = await llm.generate_campaign_summary(ioc_ids)
    return {
        "id": "r-new",
        "title": f"Threat Report - {datetime.utcnow().strftime('%Y-%m-%d')}",
        "type": report_type,
        "executive_summary": summary,
        "created_at": datetime.utcnow().isoformat()
    }
