from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field

class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class Finding(BaseModel):
    check_name: str
    severity: Severity
    title: str
    description: str
    recommendation: str
    evidence: str | None = None

class ScanReport(BaseModel):
    target: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    duration_seconds: float = 0.0
    findings: list[Finding] = Field(default_factory=list)

    @property
    def score(self) -> int:
        penalties = {
            Severity.CRITICAL: 30,
            Severity.HIGH: 20,
            Severity.MEDIUM: 10,
            Severity.LOW: 5,
            Severity.INFO: 0,
        }
        total = sum(penalties[f.severity] for f in self.findings)
        return max(0, 100 - total)
    