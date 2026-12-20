"""Scan lifecycle API routes (/scan, /scans, /scan/{scan_id}, /scan/{scan_id}/results)."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from auth_service.security import get_current_user
from database import get_db, get_scan_results_collection
import models
from orchestrator.crawler import validate_target_url
from report_generator.pdf_generator import get_reports_dir
from tasks import run_all_scanners

router = APIRouter(tags=["Scans"])


class ScanRequest(BaseModel):
    url: str
    cookies: Optional[dict[str, str]] = None
    max_pages: int = Field(default=5, ge=1, le=10)


def _get_owned_scan(scan_id: str, user_id: str, db: Session) -> models.Scan:
    scan = (
        db.query(models.Scan)
        .filter(models.Scan.id == scan_id, models.Scan.user_id == user_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan ID not found")
    return scan


def _serialize_finding(finding: models.Finding, raw_extra: dict | None = None) -> dict:
    raw_extra = raw_extra or {}
    return {
        "id": str(finding.id),
        "type": finding.vuln_type,
        "vuln_type": finding.vuln_type,
        "severity": finding.severity,
        "cvss_score": finding.cvss_score,
        "description": finding.description,
        "evidence": finding.evidence,
        "payload_used": finding.payload_used,
        "request_url": finding.request_url,
        "request_method": finding.request_method,
        "ai_score": finding.ai_score,
        "ai_label": finding.ai_label,
        "ai_reasoning": finding.ai_reasoning,
        "nlp_summary": finding.nlp_summary,
        "confirmed": finding.confirmed,
        "ai_analysis": raw_extra.get("ai_analysis"),
        "nlp_analysis": raw_extra.get("nlp_analysis"),
    }


@router.post("/scan", status_code=status.HTTP_202_ACCEPTED)
def start_scan(
    request: ScanRequest,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        validated_url = validate_target_url(request.url)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    new_scan = models.Scan(
        user_id=current_user.id,
        target_url=validated_url,
        status="queued",
        scanners_run=0,
        scanners_total=7,
    )
    db.add(new_scan)
    db.commit()
    db.refresh(new_scan)

    run_all_scanners.delay(
        new_scan.id,
        validated_url,
        cookies=request.cookies,
        max_pages=request.max_pages,
    )

    return {
        "scan_id": str(new_scan.id),
        "target": validated_url,
        "status": new_scan.status,
        "scanners_total": new_scan.scanners_total,
        "message": f"Scan queued for {validated_url}",
    }


@router.get("/scans")
def list_scans(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scans = (
        db.query(models.Scan)
        .filter(models.Scan.user_id == current_user.id)
        .order_by(models.Scan.created_at.desc())
        .all()
    )

    items = []
    for scan in scans:
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in scan.findings:
            key = f.severity if f.severity in severity_counts else "Info"
            severity_counts[key] += 1

        latest_report = (
            db.query(models.Report)
            .filter(models.Report.scan_id == scan.id)
            .order_by(models.Report.created_at.desc())
            .first()
        )
        items.append({
            "scan_id": str(scan.id),
            "target_url": scan.target_url,
            "status": scan.status,
            "scanners_run": scan.scanners_run,
            "scanners_total": scan.scanners_total,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "total_findings": len(scan.findings),
            "severity_counts": severity_counts,
            "report_status": latest_report.status if latest_report else None,
        })

    return {"scans": items}


@router.get("/scan/{scan_id}")
def get_scan_status(
    scan_id: str,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _get_owned_scan(scan_id, current_user.id, db)
    return {
        "scan_id": str(scan.id),
        "target": scan.target_url,
        "status": scan.status,
        "scanners_run": scan.scanners_run,
        "scanners_total": scan.scanners_total,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


@router.get("/scan/{scan_id}/results")
def get_scan_results(
    scan_id: str,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _get_owned_scan(scan_id, current_user.id, db)
    if scan.status != "completed":
        return {
            "scan_id": str(scan.id),
            "status": scan.status,
            "scanners_run": scan.scanners_run,
            "scanners_total": scan.scanners_total,
            "message": f"Scan is currently {scan.status}. Check back shortly.",
        }

    mongo_doc = None
    try:
        mongo_doc = get_scan_results_collection().find_one({"scan_id": scan_id}, {"_id": 0})
    except Exception:
        mongo_doc = None

    raw_findings = (mongo_doc or {}).get("findings", [])
    findings_payload = [
        _serialize_finding(finding, raw_findings[idx] if idx < len(raw_findings) else None)
        for idx, finding in enumerate(scan.findings)
    ]

    latest_report = (
        db.query(models.Report)
        .filter(models.Report.scan_id == scan.id)
        .order_by(models.Report.created_at.desc())
        .first()
    )

    return {
        "scan_id": str(scan.id),
        "target_url": scan.target_url,
        "status": scan.status,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "crawled_urls": (mongo_doc or {}).get("crawled_urls", [scan.target_url]),
        "scanner_summary": (mongo_doc or {}).get("scanner_summary", []),
        "findings": findings_payload,
        "report": {
            "status": latest_report.status,
            "download_url": latest_report.s3_url,
            "generated_at": latest_report.generated_at.isoformat() if latest_report.generated_at else None,
        }
        if latest_report
        else None,
    }


@router.delete("/scan/{scan_id}", status_code=status.HTTP_200_OK)
def delete_scan(
    scan_id: str,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _get_owned_scan(scan_id, current_user.id, db)

    try:
        get_scan_results_collection().delete_many({"scan_id": scan_id})
    except Exception:
        pass

    pdf_file = get_reports_dir() / f"{scan_id}.pdf"
    if pdf_file.exists():
        pdf_file.unlink(missing_ok=True)

    db.delete(scan)
    db.commit()
    return {"message": f"Scan {scan_id} deleted"}
