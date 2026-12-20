"""Celery worker entry point for VULKN background security scans."""

import os
from celery import Celery
from dotenv import load_dotenv

from orchestrator.runner import execute_scan

load_dotenv()

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
celery_app = Celery("vulkn_tasks", broker=REDIS_URL, backend=REDIS_URL)


@celery_app.task(name="run_all_scanners")
def run_all_scanners(
    scan_id: str,
    url: str,
    cookies: dict | None = None,
    max_pages: int = 5,
):
    """Background Celery task executing the full orchestrated VULKN scan."""
    return execute_scan(scan_id=scan_id, url=url, cookies=cookies, max_pages=max_pages)
