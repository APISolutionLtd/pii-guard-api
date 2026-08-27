from typing import List, Optional
from pydantic import BaseModel, Field


class DetectRequest(BaseModel):
    text: str = Field(..., max_length=20_000, description="Text to scan for PII")
    include_names: bool = Field(True, description="Include low-confidence name heuristic")
    include_addresses: bool = Field(True, description="Include street address heuristic")


class EntityOut(BaseModel):
    type: str
    value: str
    start: int
    end: int
    confidence: float


class DetectResponse(BaseModel):
    entities: List[EntityOut]
    entity_count: int


class RedactRequest(DetectRequest):
    mask: str = Field("type", description="'type' -> [EMAIL] style, 'stars' -> ****")


class RedactResponse(BaseModel):
    redacted_text: str
    entities: List[EntityOut]
    entity_count: int


class CreateKeyRequest(BaseModel):
    email: str
    plan: Optional[str] = "free"


class CreateKeyResponse(BaseModel):
    api_key: str
    plan: str
    note: str = "Store this key securely - it will not be shown again."


class UsageResponse(BaseModel):
    plan: str
    calls_today: int
    daily_limit: Optional[int]
