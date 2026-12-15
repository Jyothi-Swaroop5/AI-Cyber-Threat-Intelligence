from contextlib import asynccontextmanager
import os
import logging

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from database import initialize_database, get_history
from threat_engine import analyze_ip


# Logging configuration
logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)


# Application startup and shutdown
@asynccontextmanager
async def lifespan(app: FastAPI):

    initialize_database()

    logger.info("Database initialized successfully")

    yield

    logger.info("Cyber Threat Intelligence API stopped")


# FastAPI application
app = FastAPI(
    title="AI Cyber Threat Intelligence API",
    description="Backend API for IP-based cyber threat analysis and adaptive defense decision support",
    version="1.0.0",
    lifespan=lifespan
)


# CORS configuration
# Supports localhost during development and configured frontend domains in deployment.

frontend_origins = os.getenv(
    "FRONTEND_ORIGINS",
    "http://localhost:5173"
)

allowed_origins = [
    origin.strip()
    for origin in frontend_origins.split(",")
    if origin.strip()
]


app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"]
)


# Request model
class IPRequest(BaseModel):

    ip: str = Field(
        ...,
        min_length=1,
        max_length=45,
        description="IPv4 or IPv6 address"
    )


# Health check
@app.get("/api/health")
def health_check():

    return {
        "status": "online",
        "message": "Cyber Threat Intelligence API is running",
        "version": "1.0.0"
    }


# IP threat analysis
@app.post("/api/analyze")
def analyze(request: IPRequest):

    try:

        logger.info("Received IP analysis request")

        result = analyze_ip(request.ip.strip())

        if not isinstance(result, dict):
            raise HTTPException(
                status_code=500,
                detail="Invalid response from threat analysis engine"
            )

        if "error" in result:

            raise HTTPException(
                status_code=400,
                detail=result["error"]
            )

        return result

    except HTTPException:
        raise

    except Exception:

        logger.exception("IP analysis failed")

        raise HTTPException(
            status_code=500,
            detail="Internal server error during IP analysis"
        )


# Investigation history
@app.get("/api/history")
def history():

    try:

        df = get_history()

        # Convert NaN values into JSON-compatible None
        df = df.astype(object).where(df.notna(), None)

        return df.to_dict(orient="records")

    except Exception:

        logger.exception("Failed to retrieve investigation history")

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve investigation history"
        )
    # Dashboard statistics
@app.get("/api/dashboard-stats")
def dashboard_stats():

    try:
        df = get_history()

        if df.empty:
            return {
                "total_investigations": 0,
                "total_abuse_reports": 0,
                "average_abuse_score": 0,
                "total_otx_pulses": 0,
                "abuseipdb_success": 0,
                "otx_success": 0,
                "location_success": 0
            }

        return {
            "total_investigations": len(df),
            "total_abuse_reports": int(
                df["total_reports"].fillna(0).sum()
            ),
            "average_abuse_score": round(
                df["abuse_score"].mean(), 2
            ) if df["abuse_score"].notna().any() else 0,
            "total_otx_pulses": int(
                df["otx_pulses"].fillna(0).sum()
            ),
            "abuseipdb_success": int(
                (df["abuseipdb_status"] == "Success").sum()
            ),
            "otx_success": int(
                (df["otx_status"] == "Success").sum()
            )
        }

    except Exception:
        logger.exception("Dashboard statistics failed")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve dashboard statistics"
        )