import httpx
from secscan.checks.base import BaseCheck
from secscan.models import Finding,Severity

REQUIRED_HEADERS = {
    "strict-transport-security": (
        Severity.HIGH,
        "Missing HSTS Header",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    ),
    "content-security-policy": (
        Severity.MEDIUM,
        "Missing Content-Security-Policy (CSP)",
        "Define a CSP header to mitigate XSS and data injection attacks.",
    ),
    "x-frame-options": (
        Severity.MEDIUM,
        "Missing X-Frame-Options",
        "Set to 'DENY' or 'SAMEORIGIN' to prevent clickjacking.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Missing X-Content-Type-Options",
        "Set to 'nosniff' to prevent MIME-type sniffing.",
    ),
}

class SecurityHeadersCheck(BaseCheck):
    name = "security_headers"

    async def run(self, client: httpx.AsyncClient, target_url: str) -> list[Finding]:
        findings: list[Finding] = []
        response = await client.get(target_url, follow_redirects=True)
        headers = {k.lower(): v for k, v in response.headers.items()}

        for header, (severity, title, rec) in REQUIRED_HEADERS.items():
            if header not in headers:
                findings.append(
                    Finding(
                        check_name=self.name,
                        severity=severity,
                        title=title,
                        description=f"The response from {target_url} is missing '{header}'.",
                        recommendation=rec,
                    )
                )

        if "server" in headers:
            findings.append(
                Finding(
                    check_name=self.name,
                    severity=Severity.INFO,
                    title="Server Header Exposed",
                    description="The server discloses its software/version in the HTTP response.",
                    recommendation="Suppress or generalize the 'Server' header in prduction.",
                    evidence=f"Server: {headers['server']}",
                )
            )
        return findings
    