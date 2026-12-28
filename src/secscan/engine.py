import asyncio
import time
import httpx
from secscan.checks.base import BaseCheck
from secscan.models import Finding, ScanReport, Severity

class ScanEngine:
    def __init__(self, checks: list[BaseCheck], max_concurrency: int = 5, timeout: float = 10.0):
        self.checks = checks
        self.semaphore = asyncio.Semaphore(max_concurrency)
        self.timeout = timeout

    async def _run_single(
            self, client: httpx.AsyncClient, check: BaseCheck, target_url: str
    ) -> list[Finding]:
        async with self.semaphore:
            try:
                return await check.run(client, target_url)
            except Exception as exc:
                return [
                    Finding(
                        check_name=check.name,
                        severity=Severity.INFO,
                        title=f"Check Error ({check.name})",
                        description=f"Failed to complete check: {exc}",
                        recommendation="Verify target reachability and SSL configuration.",
                    )
                ]

    async def scan(self, target_url: str) -> ScanReport:
        start = time.perf_counter()
        report = ScanReport(target=target_url)

        async with httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": "SecScan/0.1 (Authorised Audit)"},
        ) as client:
            tasks = [self._run_single(client, check, target_url) for check in self.checks]
            results = await asyncio.gather(*tasks)

        for finding_list in results:
            report.findings.extend(finding_list)

        report.duration_seconds = round(time.perf_counter() - start, 2)
        return report