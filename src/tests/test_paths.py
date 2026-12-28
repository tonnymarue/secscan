import httpx
import pytest
from secscan.checks.paths import ExposedPathsCheck
from secscan.models import Severity

@pytest.mark.asyncio
async def test_exposed_env_file_flagged():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                text="MONGO_URI=mongodb://secret\n",
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings = await ExposedPathsCheck().run(client, "http://example.test")

    assert len(findings) == 1
    assert findings[0].title == "Exposed .env File"
    assert findings[0].severity == Severity.CRITICAL

@pytest.mark.asyncio
async def test_soft_404_html_ignored():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text="<html><body>Not found: x=1</body></html>",
        )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        findings = await ExposedPathsCheck().run(client, "http://example.test")

    assert findings == []