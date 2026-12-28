import asyncio
from urllib.parse import urljoin

import httpx
from secscan.checks.base import BaseCheck
from secscan.models import Finding, Severity

SENSITIVE_PATHS = {
    "/.env": (Severity.CRITICAL, "Exposed .env File", "="),
    "/.git/config": (Severity.HIGH, "Exposed .git/config", "[core]"),
    "/robots.txt": (Severity.INFO, "robots.txt Found", "user-agent"),
}

class ExposedPathsCheck(BaseCheck):
    name = "exposed_paths"

    async def _probe(
            self, client: httpx.AsyncClient, base_url: str, path: str, severity:Severity, title: str, sig: str
    ) -> Finding | None:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        response = await client.get(url, follow_redirects=False)

        if response.status_code != 200:
            return None

        content_type = response.headers.get("content-type", "").lower()
        body_lower = response.text[:1000].lower()

        if "text/html" in content_type and path != "/robots.txt":
            return None
        if sig.lower() not in body_lower:
            return None
        return Finding(
            check_name=self.name,
            severity=severity,
            title=title,
            description=f"Accessible sensitive/metadata file detected at {url}.",
            recommendation=f"Restrict public access to {path} in your web service config.",
            evidence=f"HTTP {response.status_code} ({content_type or 'unknown content-type'})",
        )

    async def run(self, client: httpx.AsyncClient, target_url: str) -> list[Finding]:
        tasks = [
            self._probe(client, target_url, path, sev, title, sig)
            for path, (sev, title, sig) in SENSITIVE_PATHS.items()
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return [r for r in results if isinstance(r, Finding)]
    