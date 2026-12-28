from abc import ABC, abstractmethod
import httpx
from secscan.models import Finding

class BaseCheck(ABC):
    name: str = "base_check"

    @abstractmethod
    async def run(self, client: httpx.AsyncClient, target_url: str) -> list[Finding]:
        raise NotImplementedError