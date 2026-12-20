"""PDF report generation and download endpoints."""

from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from auth_service.security import get_current_user
from database import get_db, get_scan_results_collection
import models
from report_generator.pdf_generator import generate_scan_pdf

router = APIRouter(tags=["Reports"])


def _get_completed_owned_scan(scan_id: str, user_id: str, db: Session) -> models.Scan:
    scan = (
        db.query(models.Scan)
        .filter(models.Scan.id == scan_id, models.Scan.user_id == user_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan ID not found")
    if scan.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot generate report while scan status is '{scan.status}'",
        )
    return scan


def _load_mongo_doc(scan_id: str) -> dict | None:
    try:
        return get_scan_results_collection().find_one({"scan_id": scan_id}, {"_id": 0})
    except Exception:
        return None


@router.post("/scans/{scan_id}/report")
def create_scan_report(
    scan_id: str,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _get_completed_owned_scan(scan_id, current_user.id, db)
    mongo_doc = _load_mongo_doc(scan_id)
    report, _ = generate_scan_pdf(db, scan, scan.findings, mongo_doc=mongo_doc)
    return {
        "report_id": str(report.id),
        "scan_id": str(report.scan_id),
        "status": report.status,
        "download_url": report.s3_url,
        "generated_at": report.generated_at.isoformat() if report.generated_at else None,
    }


@router.get("/scans/{scan_id}/report/download")
def download_scan_report(
    scan_id: str,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = _get_completed_owned_scan(scan_id, current_user.id, db)
    existing_report = (
        db.query(models.Report)
        .filter(models.Report.scan_id == scan.id, models.Report.status == "ready")
        .order_by(models.Report.created_at.desc())
        .first()
    )

    if existing_report and existing_report.s3_key and Path(existing_report.s3_key).exists():
        pdf_path = Path(existing_report.s3_key)
    else:
        mongo_doc = _load_mongo_doc(scan_id)
        _, pdf_path = generate_scan_pdf(db, scan, scan.findings, mongo_doc=mongo_doc)

    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=f"vulkn-report-{scan_id[:8]}.pdf",
    )


@router.get("/reports")
def list_user_reports(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    reports = (
        db.query(models.Report)
        .join(models.Scan, models.Report.scan_id == models.Scan.id)
        .filter(models.Scan.user_id == current_user.id)
        .order_by(models.Report.created_at.desc())
        .all()
    )
    return {
        "reports": [
            {
                "report_id": str(r.id),
                "scan_id": str(r.scan_id),
                "target_url": r.scan.target_url if r.scan else None,
                "status": r.status,
                "download_url": r.s3_url,
                "generated_at": r.generated_at.isoformat() if r.generated_at else None,
            }
            for r in reports
        ]
    }
