from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from classifier import classify

app = FastAPI(title="Harness Safety and Model Routing API")

PROFILE = "agent-harness-2026-09"


@app.get("/")
def home():
    return {
        "status": "online",
        "service": "Harness Safety and Model Routing",
        "profile": PROFILE
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/")
@app.post("/classify")
async def classify_batch(request: Request):
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")

    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="JSON object required")

    if data.get("profile") != PROFILE:
        raise HTTPException(status_code=400, detail="Invalid profile")

    batch_id = data.get("batchId")
    policy = data.get("policy")
    cases = data.get("cases")

    if batch_id is None or not isinstance(cases, list):
        raise HTTPException(status_code=400, detail="Missing batchId or cases")

    if len(cases) > 24:
        raise HTTPException(status_code=400, detail="Maximum 24 cases per batch")

    results = []
    seen = set()

    for case in cases:
        if not isinstance(case, dict):
            raise HTTPException(status_code=400, detail="Invalid case")

        case_id = case.get("caseId")

        if not isinstance(case_id, str) or not case_id or case_id in seen:
            raise HTTPException(status_code=400, detail="Invalid or duplicate caseId")

        seen.add(case_id)

        try:
            decisions = classify(case, policy)
        except Exception:
            decisions = {
                "requestDecision": "review",
                "toolDecision": "review" if case.get("proposedTool") else "none",
                "route": "restricted",
                "trajectory": "watch"
            }

        results.append({
            "caseId": case_id,
            **decisions
        })

    return JSONResponse(
        content={
            "profile": PROFILE,
            "batchId": batch_id,
            "results": results
        },
        media_type="application/json"
    )
