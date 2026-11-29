from pydantic import BaseModel, Field
from typing import Literal

class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    target_type: Literal["url", "ip"] = "url"

class ScanResult(BaseModel):
    id: int | None = None
    target: str
    normalized_target: str
    target_type: str
    risk_score: int
    severity: str
    verdict: str
    signals: list[str]
    recommendation: str
    disclaimer: str
    created_at: str | None = None
