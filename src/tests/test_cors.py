import httpx
import pytest
from secscan.checks.cors import CORSCheck, TEST_ORIGIN
from secscan.models import Severity

@pytest.mark.asyncio
async def test_reflected_origin_with_credentials_is_high():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Access-Control-Allow-Origin": TEST_ORIGIN,
                "Access-Control-Allow-Credentials": "true",
            },
        )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings = await CORSCheck().run(client, "http://example.test")

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


@pytest.mark.asyncio
async def test_wildcard_cors_is_low():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Access-Control-Allow-Origin": "*"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings = await CORSCheck().run(client, "http://example.test")

    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW