from typing import Literal

from pydantic import BaseModel, Field, field_validator


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    display_name: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def normalise_email(cls, value: str) -> str:
        value = value.strip().lower()
        if "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError("Enter a valid email address")
        return value


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    target_type: Literal["url", "ip"] = "url"
    enrich: bool = True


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
    ml: dict | None = None
    threat_intel: dict | None = None
    domain_intel: dict | None = None
