import httpx
from secscan.checks.base import BaseCheck
from secscan.models import Finding, Severity

TEST_ORIGIN = "https://untrusted.example"

class CORSCheck(BaseCheck):
    name = "cors"

    async def run(self, client: httpx.AsyncClient, target_url: str) -> list[Finding]:
        findings: list[Finding] = []
        response = await client.get(
            target_url,
            headers={"Origin": TEST_ORIGIN},
            follow_redirects=True,
        )
        headers = {k.lower(): v for k, v in response.headers.items()}
        acao = headers.get("access-control-allow-origin")
        acac = headers.get("access-control-allow-credentials", "").lower()

        if acao == TEST_ORIGIN and acac == "true":
            findings.append(
                Finding(
                    check_name=self.name,
                    severity=Severity.HIGH,
                    title="Reflected Origin with Credentials Enabled",
                    description="The server reflects arbitrary Origins while allowing credetials.",
                    recommendation="Validate Origin against an expllcit allowlist instead of reflecting it.",
                    evidence=f"ACAO: {acao}, ACAC: {acac}",
                )
            )
        elif acao == TEST_ORIGIN:
            findings.append(
                Finding(
                    check_name=self.name,
                    severity=Severity.MEDIUM,
                    title="Arbitrary CORS Origin Reflected",
                    description="The server echoes back an untrusted Origin header.",
                    recommendation="Restrict Access-Control-Allow-Origin to known trusted domains.",
                    evidence=f"ACAO: {acao}",
                )
            )

        elif acao == "*":
            findings.append(
                Finding(
                    check_name=self.name,
                    severity=Severity.LOW,
                    title="Wildcard CORS Policy (*)",
                    description="Any website can read responses from this endpoint.",
                    recommendation="Use an explicit allowlist if the endpoint serves non-public data.",
                    evidence="ACAO: *",
                )
            )

        return findings
    