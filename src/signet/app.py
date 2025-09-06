from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from .pch.middleware import PCHMiddleware, feature_enabled
from .receipts.store import ReceiptStore
from .receipts.compliance_pack import build_compliance_pack
from .utils.logging import get_logger
from .utils.breaker_metrics import breaker_metrics
from .controller.monitor import monitor
from .controller.state import load_state
from .controller.plan import last_decisions, plan as controller_plan
from .controller.config import load_config
from .cbom.export import build_cbom
from .obs.prom import prometheus_latest
from .vdc.emitter import list_index as vdc_list_index
from .store.db import fetch_receipt
import time

load_dotenv()

app = FastAPI(title="Signet PQC Control Plane — MVP")
log = get_logger()

# CORS (dev)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# PCH middleware (advisory by default)
if feature_enabled():
    app.add_middleware(PCHMiddleware)

store = ReceiptStore()
# Agent removed from Control Plane; expose metrics directly here
@app.get("/metrics")
def metrics():
    data, ctype = prometheus_latest()
    return Response(content=data, media_type=ctype)

@app.get("/__metrics")
async def metrics_json():
    # Preserve JSON snapshot used by dashboards (formerly under agent.metrics)
    from .controller.monitor import monitor
    from .controller.state import load_state
    from .controller.plan import plan as controller_plan, last_decisions
    from .controller.config import load_config
    mon = monitor.snapshot()
    routes_data = []
    cfg = load_config()
    for r, stats in mon.get("routes", {}).items():
        snap = load_state(r)
        ia = snap.interarrival_stats
        sv = snap.service_stats
        mean_inter = ia.mean if ia.count else 0.0
        mean_service = sv.mean if sv.count else 0.0
        Ca2 = ia.variance / (mean_inter ** 2) if mean_inter > 0 else 0.0
        Cs2 = sv.variance / (mean_service ** 2) if mean_service > 0 else 0.0
        plan_snapshot = controller_plan(r)
        utility = plan_snapshot.get("utility") or {}
        routes_data.append({
            "route": r,
            "state": plan_snapshot.get("state", snap.name),
            "rho": round(getattr(snap, 'rho', 0.0), 6),
            "Ca2": round(Ca2, 6),
            "Cs2": round(Cs2, 6),
            "kingman_wq_ms": round(getattr(snap, 'kingman_wq_ms', 0.0), 3),
            "err_ewma_pqc": round(getattr(snap, 'err_ewma', 0.0), 6),
            "lat_ewma_ms_pqc": round(getattr(snap, 'lat_ewma', 0.0), 3),
            "ewma_5xx": 0.0,
            "consecutive_successes": snap.consecutive_successes,
            "deadband": {"open": cfg.trip_open, "close_successes": cfg.close_successes},
            "U": utility,
        })
    attempts = max(1, int(mon.get("pqc_attempts_total", 0)))
    verified = int(mon.get("pqc_verified_total", 0))
    pqc_success_rate = verified / attempts
    header_431_total = int(mon.get("http_431_total", 0))
    dpcp_total = int(mon.get("dpcp_total", 0))
    dpcp_ekm_bound_total = int(mon.get("dpcp_ekm_bound_total", 0))
    dpcp_profile_counts = mon.get("dpcp_profile_counts", {})
    return JSONResponse({
        "routes": routes_data,
        "decisions": last_decisions(),
        "monitor": mon,
        "pqc_success_rate": pqc_success_rate,
        "header_431_total": header_431_total,
        "header_total_bytes_hist": mon.get("header_total_bytes_hist", {}),
        "dpcp_total": dpcp_total,
        "dpcp_ekm_bound_total": dpcp_ekm_bound_total,
        "dpcp_profile_counts": dpcp_profile_counts,
    })

@app.get("/__health")
async def health():
    return {"status": "ok"}

@app.get("/protected")
async def protected(request: Request):
    # Decision: allow for MVP; PCH middleware annotates request.state.pch_result
    start = time.time()
    result = getattr(request.state, "pch_result", {"present": False, "verified": False, "failure_reason": "no_pch"})
    rec = store.emit_enforcement_receipt(request=request, decision="allow", reason="policy_ok", pch=result)
    latency = time.time() - start
    breaker_metrics.observe(latency_s=latency, error=not result.get("verified", False))
    return JSONResponse({"ok": True, "receipt_id": rec["id"], "pch": result})

@app.post("/protected")
async def protected_post(request: Request):
    # Same as GET but validates Content-Digest inside middleware
    start = time.time()
    result = getattr(request.state, "pch_result", {"present": False, "verified": False, "failure_reason": "no_pch"})
    rec = store.emit_enforcement_receipt(request=request, decision="allow", reason="policy_ok", pch=result)
    latency = time.time() - start
    breaker_metrics.observe(latency_s=latency, error=not result.get("verified", False))
    return JSONResponse({"ok": True, "receipt_id": rec["id"], "pch": result})

@app.post("/compliance/pack")
async def compliance_pack(body: dict):
    date = body.get("date")
    if not date:
        return JSONResponse({"error": "missing 'date' (YYYY-MM-DD)"}, status_code=400)
    path = build_compliance_pack(date_str=date)
    return JSONResponse({"pack": path})

    # metrics endpoints now provided by metrics_router

@app.get("/receipts/{receipt_id}")
async def get_receipt(receipt_id: str):
    r = fetch_receipt(receipt_id)
    if not r:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="receipt not found")
    return r

@app.get("/echo/headers")
async def echo_headers(request: Request):
    wanted = [
        "host",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-tls-session-id",
    "x-tls-exporter",
        "pch-challenge",
        "pch-channel-binding",
        "user-agent",
    ]
    hdrs = {k: v for k, v in request.headers.items() if k.lower() in wanted}
    return JSONResponse({"headers": hdrs})

@app.get("/cbom.json")
async def cbom():
    return JSONResponse(build_cbom())

@app.get("/compliance/vdc/index.json")
async def vdc_index():
    try:
        return JSONResponse(vdc_list_index())
    except Exception:
        return JSONResponse({})
