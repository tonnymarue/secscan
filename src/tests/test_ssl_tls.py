import httpx
import pytest
from secscan.checks.ssl_tls import SSLTLSCheck
from secscan.models import Severity

@pytest.mark.asyncio
async def test_http_target_flagged_without_network():
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        findings = await SSLTLSCheck().run(client, "http://example.test")

    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].title == "Unencrypted HTTP Target"
