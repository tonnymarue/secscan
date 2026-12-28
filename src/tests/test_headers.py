import httpx
import pytest
from secscan.checks.headers import SecurityHeadersCheck
from secscan.models import Severity

@pytest.mark.asyncio
async def test_missing_headers_flagged():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={"Server": "Apache/2.4.54"},
            text="hello",
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        check = SecurityHeadersCheck()
        findings = await check.run(client, "https://example.test")

    titles = {f.title for f in findings}
    assert "Missing HSTS Header" in titles
    assert "Missing Content-Security-Policy (CSP)" in titles
    assert "Missing X-Frame-Options" in titles
    assert "Missing X-Content-Type-Options" in titles
    assert "Server Header Exposed" in titles

@pytest.mark.asyncio
async def test_all_headers_present_returns_no_findings():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
            },
            text="secure",
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        check = SecurityHeadersCheck()
        findings = await check.run(client, "https://example.test")

    assert findings == []

@pytest.mark.asyncio
async def test_severity_of_missing_hsts_is_high():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code=200, headers={})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await SecurityHeadersCheck().run(client, "https://example.test")

    hsts = next(f for f in findings if f.title == "Missing HSTS Header")
    assert hsts.severity == Severity.HIGH
