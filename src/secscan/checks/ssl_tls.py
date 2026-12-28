import asyncio
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from secscan.checks.base import BaseCheck
from secscan.models import Finding, Severity

class SSLTLSCheck(BaseCheck):
    name = "ssl_tls"

    def _inspect_cert(self, hostname: str, port: int) -> list[Finding]:
        findings: list[Finding] = []
        context = ssl.create_default_context()

        try:
            with socket.create_connection((hostname, port), timeout=5.0) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
        except ssl.SSLCertVerificationError as exc:
            return [
                Finding(
                    check_name=self.name,
                    severity=Severity.HIGH,
                    title="Invalid SSL/TLS Certification",
                    description=f"Certificate verification failed: {exc}",
                    recommendation="Install a valid certificate from a trusted CA (e.g., Let's Encrypt).",
                )
            ]

        if tls_version in ("TLSv1", "TLSv1"):
            findings.append(
                Finding(
                    check_name=self.name,
                    severity=Severity.HIGH,
                    title=f"Deprecated TLS Version ({tls_version})",
                    description=f"The server negotiated {tls_version}, which is outdated and insecure.",
                    recommendation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                    evidence=f"Negotiated: {tls_version}",
                )
            )

        not_after_str = cert.get("notAfter")
        if not_after_str:
            expires_at = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_left = (expires_at - datetime.now(timezone.utc)).days

            if days_left < 0:
                findings.append(
                    Finding(
                        check_name=self.name,
                        severity=Severity.MEDIUM,
                        title="SSL Certificate Expired",
                        description=f"The certificate expired {abs(days_left)} days ago.",
                        recommendation="Renew the SSL/TLS certificate immediately.",
                        evidence=f"notAfter: {not_after_str}",
                    )
                )

            elif days_left <= 30:
                findings.append(
                    Finding(
                        check_name=self.name,
                        severity=Severity.MEDIUM,
                        title="SSL Certificate Expiring Soon.",
                        description=f"The certificate expires in {days_left} days.",
                        recommendation="Renew the certificate or verify auto-renewal.",
                        evidence=f"notAfter: {not_after_str}",
                    )
                )

        return findings
    async def run(self, client: httpx.AsyncClient, target_url: str) -> list[Finding]:
        parsed = urlparse(target_url)
        if parsed.scheme != "https":
            return [
                Finding(
                    check_name=self.name,
                    severity=Severity.HIGH,
                    title="Unencrypted HTTP Target",
                    description=f"{target_url} does not use HTTPS.",
                    recommendation="Serve the application over HTTPS and redirect all HTTP traffic.",
                )
            ]

        hostname = parsed.hostname
        if not hostname:
            return []
        port = parsed.port or 443

        return await asyncio.to_thread(self._inspect_cert, hostname, port)
    