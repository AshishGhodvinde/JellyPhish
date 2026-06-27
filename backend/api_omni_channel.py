"""
Omni-Channel Protection API Endpoints
RESTful endpoints for email client and web app phishing detection
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import List, Dict, Optional
import asyncio
import logging

# Import omni-channel protection service
try:
    from services.omni_channel_protection import omni_channel_protection
except ImportError:
    # Fallback for when running as module
    from .services.omni_channel_protection import omni_channel_protection

logger = logging.getLogger(__name__)

# Request/Response models
class EmailChannelRequest(BaseModel):
    provider: str
    email_address: str
    password: str

class WebAppChannelRequest(BaseModel):
    app_name: str
    content: str

class DetectionResponse(BaseModel):
    detection_id: str
    channel: str
    type: str
    risk_score: int
    timestamp: str
    details: Dict

class ChannelStatusResponse(BaseModel):
    is_monitoring: bool
    total_detections: int
    email_detections: int
    web_app_detections: int

# API endpoints
def setup_omni_channel_routes(app: FastAPI):
    """Setup omni-channel protection API routes"""
    
    @app.post("/v1/omni-channel/start")
    async def start_omni_channel_monitoring():
        """Start omni-channel phishing protection monitoring"""
        try:
            await omni_channel_protection.start_monitoring()
            return {"status": "success", "message": "Omni-channel monitoring started"}
        except Exception as e:
            logger.error(f"Failed to start omni-channel monitoring: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to start monitoring: {str(e)}")
    
    @app.post("/v1/omni-channel/stop")
    async def stop_omni_channel_monitoring():
        """Stop omni-channel phishing protection monitoring"""
        try:
            await omni_channel_protection.stop_monitoring()
            return {"status": "success", "message": "Omni-channel monitoring stopped"}
        except Exception as e:
            logger.error(f"Failed to stop omni-channel monitoring: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to stop monitoring: {str(e)}")
    
    @app.post("/v1/omni-channel/analyze/email")
    async def analyze_email_channel(request: EmailChannelRequest):
        """Analyze emails from a specific email client"""
        try:
            detections = await omni_channel_protection.analyze_email_channel(
                request.provider,
                request.email_address,
                request.password
            )
            return {
                "status": "success",
                "detections_found": len(detections),
                "detections": detections
            }
        except Exception as e:
            logger.error(f"Failed to analyze email channel: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to analyze email channel: {str(e)}")
    
    @app.post("/v1/omni-channel/analyze/web-app")
    async def analyze_web_app_channel(request: WebAppChannelRequest):
        """Analyze content from a web application"""
        try:
            detections = await omni_channel_protection.analyze_web_app_channel(
                request.app_name,
                request.content
            )
            return {
                "status": "success",
                "detections_found": len(detections),
                "detections": detections
            }
        except Exception as e:
            logger.error(f"Failed to analyze web app channel: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to analyze web app channel: {str(e)}")
    
    @app.get("/v1/omni-channel/detections")
    async def get_all_detections(limit: int = 100):
        """Get all phishing detections across all channels"""
        try:
            detections = omni_channel_protection.get_all_detections(limit)
            return {
                "status": "success",
                "detection_count": len(detections),
                "detections": detections
            }
        except Exception as e:
            logger.error(f"Failed to get detections: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to get detections: {str(e)}")
    
    @app.get("/v1/omni-channel/detections/{channel}")
    async def get_detections_by_channel(channel: str):
        """Get phishing detections for a specific channel"""
        try:
            detections = omni_channel_protection.get_detections_by_channel(channel)
            return {
                "status": "success",
                "detection_count": len(detections),
                "channel": channel,
                "detections": detections
            }
        except Exception as e:
            logger.error(f"Failed to get detections for channel {channel}: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to get detections: {str(e)}")
    
    @app.get("/v1/omni-channel/detections/risk/{min_risk_score}")
    async def get_detections_by_risk_level(min_risk_score: int):
        """Get phishing detections above a minimum risk score"""
        try:
            detections = omni_channel_protection.get_detections_by_risk_level(min_risk_score)
            return {
                "status": "success",
                "detection_count": len(detections),
                "min_risk_score": min_risk_score,
                "detections": detections
            }
        except Exception as e:
            logger.error(f"Failed to get high-risk detections: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to get high-risk detections: {str(e)}")
    
    @app.delete("/v1/omni-channel/detections")
    async def clear_detections():
        """Clear all stored phishing detections"""
        try:
            omni_channel_protection.clear_detections()
            return {"status": "success", "message": "All detections cleared"}
        except Exception as e:
            logger.error(f"Failed to clear detections: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to clear detections: {str(e)}")
    
    @app.get("/v1/omni-channel/status")
    async def get_channel_status():
        """Get omni-channel protection status"""
        try:
            all_detections = omni_channel_protection.get_all_detections()
            email_detections = omni_channel_protection.get_detections_by_channel('email')
            web_app_detections = omni_channel_protection.get_detections_by_channel('web_app')
            
            return ChannelStatusResponse(
                is_monitoring=omni_channel_protection.is_monitoring,
                total_detections=len(all_detections),
                email_detections=len(email_detections),
                web_app_detections=len(web_app_detections)
            )
        except Exception as e:
            logger.error(f"Failed to get channel status: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to get channel status: {str(e)}")