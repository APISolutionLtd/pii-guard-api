from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import database, detector
from .auth import AuthedClient, require_api_key
from .models import (
    CreateKeyRequest,
    CreateKeyResponse,
    DetectRequest,
    DetectResponse,
    RedactRequest,
    RedactResponse,
    UsageResponse,
)

app = FastAPI(
    title="PII Guard API",
    description=(
        "Detect and redact personally identifiable information (emails, phone numbers, "
        "SSNs, credit cards, IPs, IBANs, addresses, names) from free text. "
        "Built for support-ticket scrubbing, log sanitization, and compliance pipelines."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup():
    database.init_db()


@app.get("/v1/health", tags=["meta"])
def health():
    return {"status": "ok"}


@app.post("/v1/keys", response_model=CreateKeyResponse, tags=["account"])
def create_key(req: CreateKeyRequest):
    """
    Self-serve signup. In production, gate this behind email verification
    and/or a Stripe Checkout success webhook so free keys can't be farmed.
    """
    raw_key = database.create_api_key(owner_email=req.email, plan=req.plan or "free")
    return CreateKeyResponse(api_key=raw_key, plan=req.plan or "free")


@app.get("/v1/usage", response_model=UsageResponse, tags=["account"])
def usage(client: AuthedClient = Depends(require_api_key)):
    used = database.get_usage_today(client.id)
    limit = database.PLAN_LIMITS.get(client.plan)
    return UsageResponse(plan=client.plan, calls_today=used, daily_limit=limit)


@app.post("/v1/detect", response_model=DetectResponse, tags=["pii"])
def detect_pii(req: DetectRequest, client: AuthedClient = Depends(require_api_key)):
    entities = detector.detect(
        req.text, include_names=req.include_names, include_addresses=req.include_addresses
    )
    database.record_usage(client.id)
    return DetectResponse(entities=[e.to_dict() for e in entities], entity_count=len(entities))


@app.post("/v1/redact", response_model=RedactResponse, tags=["pii"])
def redact_pii(req: RedactRequest, client: AuthedClient = Depends(require_api_key)):
    entities = detector.detect(
        req.text, include_names=req.include_names, include_addresses=req.include_addresses
    )
    redacted = detector.redact(req.text, entities, mask=req.mask)
    database.record_usage(client.id)
    return RedactResponse(
        redacted_text=redacted,
        entities=[e.to_dict() for e in entities],
        entity_count=len(entities),
    )
