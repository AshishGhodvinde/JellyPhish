"""
JellyPhish Backend API
Advanced AI/ML Phishing Detection & Prevention System with Comprehensive Security Analysis
"""

from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
import json
import os
from datetime import datetime
import logging
import asyncio
import hashlib
import hmac
from pathlib import Path

# Import v1 API functions
from api_v1 import (
    URLAnalysisRequest, TextAnalysisRequest, FusionAnalysisRequest, 
    ResolveButtonRequest, OverrideRequest,
    analyze_url as v1_analyze_url,
    analyze_text as v1_analyze_text,
    analyze_fusion as v1_analyze_fusion,
    resolve_button as v1_resolve_button,
    get_scan as v1_get_scan,
    get_report as v1_get_report,
    override_scan as v1_override_scan
)

# Import omni-channel API functions
from api_omni_channel import setup_omni_channel_routes

# Try to import PDF generation libraries with fallback
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

# Import the URL feature extraction functions
# Using absolute imports for when running as script
try:
    from features.url_features import extract_url_features, get_feature_vector
except ImportError:
    # Fallback for when running as module
    from .features.url_features import extract_url_features, get_feature_vector

# Import the XGBoost model
try:
    from models.xgb_model import URLModel
    from models.nlp_model import TextModel
except ImportError:
    # Fallback for when running as module
    from .models.xgb_model import URLModel
    from .models.nlp_model import TextModel

# Import new advanced analysis services
try:
    from services.threat_intel import threat_intel_service
    from services.advanced_url_analyzer import advanced_url_analyzer
    from services.advanced_content_analyzer import advanced_content_analyzer
    from services.graph_ml_analyzer import graph_ml_analyzer
    from services.comprehensive_logger import comprehensive_logger
    from services.sandbox_integration import sandbox_integration, HAS_SANDBOX
    # Import XAI explainer
    try:
        from services.xai_explainer import xai_explainer
        HAS_XAI = True
    except ImportError:
        xai_explainer = None
        HAS_XAI = False
        print("Warning: XAI explainer not available")
except ImportError:
    # Fallback for when running as module
    from .services.threat_intel import threat_intel_service
    from .services.advanced_url_analyzer import advanced_url_analyzer
    from .services.advanced_content_analyzer import advanced_content_analyzer
    from .services.graph_ml_analyzer import graph_ml_analyzer
    from .services.comprehensive_logger import comprehensive_logger
    from .services.sandbox_integration import sandbox_integration, HAS_SANDBOX
    # Import XAI explainer
    try:
        from .services.xai_explainer import xai_explainer
        HAS_XAI = True
    except ImportError:
        xai_explainer = None
        HAS_XAI = False
        print("Warning: XAI explainer not available")

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="JellyPhish API", version="1.0.0")

# Enable CORS for Chrome extension
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify your extension ID
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Setup omni-channel protection routes
setup_omni_channel_routes(app)

# Initialize real models
url_model = URLModel()
text_model = TextModel()

# Data store file path
DATA_STORE_PATH = "data_store.json"

# Request/Response models (existing models)
class URLAnalysisRequestOld(BaseModel):
    url: str

class TextAnalysisRequestOld(BaseModel):
    text: str

class FusionAnalysisRequestOld(BaseModel):
    url: str
    text: Optional[str] = None

class ComprehensiveAnalysisRequest(BaseModel):
    url: str
    content: Optional[str] = None
    content_type: Optional[str] = "webpage"
    sender: Optional[str] = None
    subject: Optional[str] = None

class LogResultRequest(BaseModel):
    result: Dict[str, Any]

class BlockchainRecordRequest(BaseModel):
    data: Dict[str, Any]

def load_data_store() -> List[Dict]:
    """Load existing data from JSON store"""
    if os.path.exists(DATA_STORE_PATH):
        try:
            with open(DATA_STORE_PATH, 'r') as f:
                return json.load(f)
        except json.JSONDecodeError:
            return []
    return []

def save_to_data_store(data: Dict):
    """Save data to JSON store with atomic writes"""
    import tempfile
    import shutil
    
    store = load_data_store()
    data['timestamp'] = datetime.now().isoformat()
    
    # Ensure scan_id is included at the top level
    if 'scan_id' not in data and 'result' in data:
        if isinstance(data['result'], dict) and 'scan_id' in data['result']:
            data['scan_id'] = data['result']['scan_id']
        else:
            # Generate a scan_id if not present
            import hashlib
            import time
            scan_data = str(data.get('url', '')) + str(time.time())
            data['scan_id'] = hashlib.sha256(scan_data.encode()).hexdigest()[:16]
    elif 'scan_id' not in data:
        # Generate a scan_id if not present
        import hashlib
        import time
        scan_data = str(data.get('url', '')) + str(time.time())
        data['scan_id'] = hashlib.sha256(scan_data.encode()).hexdigest()[:16]
    
    store.append(data)
    
    # Atomic write using temporary file
    temp_file = tempfile.NamedTemporaryFile(mode='w', delete=False, dir=os.path.dirname(DATA_STORE_PATH))
    try:
        json.dump(store, temp_file, indent=2)
        temp_file.flush()
        os.fsync(temp_file.fileno())
        temp_file.close()
        shutil.move(temp_file.name, DATA_STORE_PATH)
    except Exception as e:
        # Clean up temp file if something went wrong
        try:
            os.unlink(temp_file.name)
        except:
            pass
        raise e

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "ok", "service": "JellyPhish API"}

# V1 API Endpoints
@app.post("/v1/analyze/url")
async def analyze_url_v1(request: URLAnalysisRequest):
    """POST /v1/analyze/url - Quick URL analysis"""
    return await v1_analyze_url(request)

@app.post("/v1/analyze/text")
async def analyze_text_v1(request: TextAnalysisRequest):
    """POST /v1/analyze/text - Text analysis"""
    return await v1_analyze_text(request)

@app.post("/v1/analyze/fusion")
async def analyze_fusion_v1(request: FusionAnalysisRequest):
    """POST /v1/analyze/fusion - Combined URL and text analysis"""
    return await v1_analyze_fusion(request)

@app.post("/v1/resolve/button")
async def resolve_button_v1(request: ResolveButtonRequest):
    """POST /v1/resolve/button - Resolve JS-only element target"""
    return await v1_resolve_button(request)

@app.get("/v1/scan/{scan_id}")
async def get_scan_v1(scan_id: str):
    """GET /v1/scan/{scan_id} - Get full scan analysis"""
    return await v1_get_scan(scan_id)

@app.get("/v1/report/{scan_id}")
async def get_report_v1(scan_id: str, format: str = "pdf"):
    """GET /v1/report/{scan_id} - Get report in specified format"""
    return await v1_get_report(scan_id, format)

@app.post("/v1/override/{scan_id}")
async def override_scan_v1(scan_id: str, request: OverrideRequest):
    """POST /v1/override/{scan_id} - Record user override"""
    return await v1_override_scan(scan_id, request)

# Existing endpoints (keeping for backward compatibility)
@app.post("/analyze_url")
async def analyze_url(request: URLAnalysisRequestOld):
    """Analyze single URL for phishing detection"""
    try:
        result = do_analyze_url(request.url.strip())
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"URL analysis failed: {str(e)}")

@app.post("/analyze_text")
async def analyze_text(request: TextAnalysisRequestOld):
    """Analyze text content for phishing indicators"""
    try:
        result = do_analyze_text(request.text.strip() if request.text else "")
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Text analysis failed: {str(e)}")

def do_analyze_url(url: str):
    features = extract_url_features(url)
    url_score = url_model.predict_url_score(features)  # Pass the features dict directly

    if url_score < 40:
        verdict = "safe"
    elif url_score < 75:
        verdict = "suspicious"
    else:
        verdict = "malicious"

    reasons = []
    if features.get('entropy', 0) > 3.5:
        reasons.append("high_entropy")
    if features.get('has_ip', 0) > 0:
        reasons.append("ip_address")
    if features.get('num_subdomains', 0) > 3:
        reasons.append("many_subdomains")
    if features.get('is_https', 0) == 0:
        reasons.append("no_https")
    if features.get('suspicious_tld', 0) > 0:
        reasons.append("suspicious_tld")
    if features.get('has_suspicious_keywords', 0) > 0:
        reasons.append("phishing_keywords")
    if features.get('url_shortener', 0) > 0:
        reasons.append("url_shortener")
    if features.get('is_new_domain', 0) > 0:
        reasons.append("new_domain")

    return {
        "heuristics": features,
        "url_score": int(url_score),
        "verdict": verdict,
        "reasons": reasons,
        "model_used": "enhanced_ml" if url_model.is_loaded else "heuristic"
    }

def do_analyze_text(text: str):
    nlp_score, keywords = text_model.predict_text_score(text)

    if nlp_score < 40:
        verdict = "safe"
    elif nlp_score < 75:
        verdict = "suspicious"
    else:
        verdict = "malicious"

    return {
        "nlp_score": int(nlp_score),
        "keywords": keywords,
        "verdict": verdict,
        "model_used": "real_ml" if text_model.is_loaded else "keyword_fallback"
    }


@app.post("/analyze_batch")
async def analyze_batch_urls(request: List[URLAnalysisRequest]):
    """
    Analyze multiple URLs in batch for comprehensive page scanning
    """
    try:
        results = []
        for url_request in request[:20]:  # Limit to 20 URLs to prevent overload
            try:
                result = do_analyze_url(url_request.url.strip())
                results.append({
                    "url": url_request.url,
                    "analysis": result,
                    "status": "success"
                })
            except Exception as e:
                results.append({
                    "url": url_request.url,
                    "analysis": None,
                    "status": "error",
                    "error": str(e)
                })
        
        # Calculate summary statistics
        successful_analyses = [r for r in results if r["status"] == "success"]
        risk_scores = [r["analysis"]["url_score"] for r in successful_analyses]
        
        summary = {
            "total_urls": len(request),
            "analyzed_urls": len(successful_analyses),
            "failed_urls": len(results) - len(successful_analyses),
            "average_risk": sum(risk_scores) / len(risk_scores) if risk_scores else 0,
            "high_risk_count": len([s for s in risk_scores if s > 70]),
            "medium_risk_count": len([s for s in risk_scores if 40 <= s <= 70]),
            "low_risk_count": len([s for s in risk_scores if s < 40])
        }
        
        return {
            "results": results,
            "summary": summary,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Batch analysis failed: {str(e)}")

@app.post("/comprehensive_analysis")
async def comprehensive_analysis(request: ComprehensiveAnalysisRequest):
    """
    Comprehensive phishing detection with all security checks:
    - Threat Intelligence (PhishTank, VirusTotal)
    - Advanced URL Analysis (homoglyph, entropy, subdomain abuse)
GEMINI_API_KEY=your_actual_gemini_api_key_heremoglyph, entropy, subdomain abuse)
    - Content Analysis (NLP sentiment, urgency detection)
    - Graph ML (infrastructure clustering)
    - Visual Analysis (brand impersonation, form analysis)
    """
    try:
        # Generate scan ID
        import hashlib
        scan_id = hashlib.sha256(f"{request.url}_{datetime.now().isoformat()}".encode()).hexdigest()[:16]
        
        results = {
            "url": request.url,
            "scan_id": scan_id,
            "timestamp": datetime.now().isoformat(),
            "comprehensive_analysis": {
                "threat_intelligence": {},
                "advanced_url_analysis": {},
                "content_analysis": {},
                "infrastructure_cluster": {},
                "traditional_analysis": {}
            },
            "unified_risk_assessment": {},
            "explanations": [],
            "recommendations": []
        }
        
        # Run all analyses in parallel for efficiency
        tasks = [
            threat_intel_service.check_url_reputation(request.url),
            advanced_url_analyzer.analyze_url_comprehensive(request.url),
            graph_ml_analyzer.analyze_infrastructure_cluster(request.url.split('/')[2] if '://' in request.url else request.url)
        ]
        
        # Add content analysis if content is provided
        if request.content:
            tasks.append(
                advanced_content_analyzer.analyze_content_comprehensive(
                    request.content, 
                    request.content_type or "webpage",
                    request.sender,
                    request.subject
                )
            )
        
        # Execute all analyses
        analysis_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Process results
        results["comprehensive_analysis"]["threat_intelligence"] = analysis_results[0] if not isinstance(analysis_results[0], Exception) else {"error": str(analysis_results[0])}
        results["comprehensive_analysis"]["advanced_url_analysis"] = analysis_results[1] if not isinstance(analysis_results[1], Exception) else {"error": str(analysis_results[1])}
        results["comprehensive_analysis"]["infrastructure_cluster"] = analysis_results[2] if not isinstance(analysis_results[2], Exception) else {"error": str(analysis_results[2])}
        
        if len(analysis_results) > 3:
            results["comprehensive_analysis"]["content_analysis"] = analysis_results[3] if not isinstance(analysis_results[3], Exception) else {"error": str(analysis_results[3])}
        
        # Add traditional analysis for comparison
        results["comprehensive_analysis"]["traditional_analysis"] = do_analyze_url(request.url)
        
        # Calculate unified risk assessment
        unified_risk = calculate_unified_risk_score(results["comprehensive_analysis"])
        results["unified_risk_assessment"] = unified_risk
        
        # Generate explanations and recommendations
        explanations, recommendations = generate_comprehensive_explanations(results)
        results["explanations"] = explanations[:10]  # Limit to top 10
        results["recommendations"] = recommendations[:8]  # Limit to top 8
        
        # Add XAI explanations if available
        if HAS_XAI and xai_explainer:
            try:
                xai_results = xai_explainer.explain_url_prediction(request.url)
                results["xai_explanation"] = xai_results
            except Exception as e:
                logger.warning(f"XAI explanation failed: {e}")
        
        # Add risk score and verdict at the top level for easier access
        results["risk_score"] = unified_risk.get("unified_risk_score", 0)
        results["verdict"] = unified_risk.get("verdict", "unknown")
        
        # Log comprehensive analysis
        user_context = {
            "action": "analysis_requested",
            "ip_address": "127.0.0.1",  # In production, get from request
            "session_id": "demo_session"  # In production, get from request
        }
        
        entry_id = await comprehensive_logger.log_comprehensive_analysis(
            request.url, results, user_context
        )
        results["log_entry_id"] = entry_id
        
        # Save to data store
        save_to_data_store({"url": request.url, "scan_id": scan_id, "result": results})
        
        return results
        
    except Exception as e:
        logger.error(f"Comprehensive analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Comprehensive analysis failed: {str(e)}")

def calculate_unified_risk_score(analyses: Dict) -> Dict:
    """
    Calculate unified risk score from all analysis modules
    """
    risk_components = {
        "threat_intelligence": 0,
        "url_analysis": 0,
        "content_analysis": 0,
        "infrastructure_analysis": 0,
        "traditional_analysis": 0
    }
    
    # Increased weight for threat intelligence to prioritize known threats
    weights = {
        "threat_intelligence": 0.40,  # Increased from 0.25 to prioritize known threats
        "url_analysis": 0.25,
        "content_analysis": 0.15,
        "infrastructure_analysis": 0.15,
        "traditional_analysis": 0.05   # Reduced from 0.10
    }
    
    explanations = []
    
    # Threat Intelligence Score - Give higher priority to confirmed threats
    threat_intel = analyses.get("threat_intelligence", {})
    if threat_intel.get("threat_score"):
        risk_components["threat_intelligence"] = min(threat_intel["threat_score"], 100)
        if threat_intel["threat_score"] > 50:
            explanations.extend(threat_intel.get("explanations", []))
        
        # Special handling for confirmed phishing (PhishTank database hits)
        if isinstance(threat_intel.get("sources"), dict):
            pt_result = threat_intel["sources"].get("phishtank", {})
            if pt_result.get("in_database"):
                # Strongly weight confirmed phishing
                risk_components["threat_intelligence"] = max(risk_components["threat_intelligence"], 85)
                explanations.append("CONFIRMED PHISHING: URL found in PhishTank database")
    
    # Advanced URL Analysis Score
    url_analysis = analyses.get("advanced_url_analysis", {})
    if url_analysis.get("risk_score"):
        risk_components["url_analysis"] = min(url_analysis["risk_score"], 100)
        if url_analysis["risk_score"] > 40:
            explanations.extend(url_analysis.get("explanations", []))
    
    # Content Analysis Score
    content_analysis = analyses.get("content_analysis", {})
    if content_analysis.get("risk_score"):
        risk_components["content_analysis"] = min(content_analysis["risk_score"], 100)
        if content_analysis["risk_score"] > 30:
            explanations.extend(content_analysis.get("explanations", []))
    
    # Infrastructure Cluster Analysis Score
    infra_analysis = analyses.get("infrastructure_cluster", {})
    if infra_analysis.get("risk_assessment", {}).get("risk_score"):
        risk_components["infrastructure_analysis"] = min(infra_analysis["risk_assessment"]["risk_score"], 100)
        if infra_analysis["risk_assessment"]["risk_score"] > 30:
            explanations.extend(infra_analysis["risk_assessment"].get("explanations", []))
    
    # Traditional Analysis Score
    traditional = analyses.get("traditional_analysis", {})
    if traditional.get("url_score"):
        risk_components["traditional_analysis"] = min(traditional["url_score"], 100)
    
    # Calculate weighted unified score
    unified_score = sum(
        risk_components[component] * weights[component] 
        for component in risk_components
    )
    
    # Determine final verdict - Lower thresholds for better detection
    if unified_score >= 65:  # Lowered from 75
        verdict = "malicious"
        threat_level = "HIGH"
    elif unified_score >= 40:  # Lowered from 50
        verdict = "suspicious"
        threat_level = "MEDIUM"
    elif unified_score >= 20:  # Lowered from 25
        verdict = "potentially_suspicious"
        threat_level = "LOW"
    else:
        verdict = "safe"
        threat_level = "MINIMAL"
    
    return {
        "unified_risk_score": round(unified_score, 2),
        "verdict": verdict,
        "threat_level": threat_level,
        "risk_components": risk_components,
        "component_weights": weights,
        "confidence": calculate_confidence_score(analyses),
        "explanations": explanations[:5]  # Top 5 explanations
    }

def calculate_confidence_score(analyses: Dict) -> float:
    """
    Calculate confidence score based on available analysis data
    """
    confidence_factors = {
        "threat_intelligence": 0.3 if analyses.get("threat_intelligence", {}).get("sources") else 0,
        "url_analysis": 0.25 if analyses.get("advanced_url_analysis", {}).get("url_checks") else 0,
        "content_analysis": 0.2 if analyses.get("content_analysis", {}).get("text_analysis") else 0,
        "infrastructure": 0.15 if analyses.get("infrastructure_cluster", {}).get("graph_features") else 0,
        "traditional": 0.1 if analyses.get("traditional_analysis", {}).get("heuristics") else 0
    }
    
    return min(sum(confidence_factors.values()), 1.0)

def generate_comprehensive_explanations(results: Dict) -> tuple[List[str], List[str]]:
    """
    Generate comprehensive explanations and recommendations
    """
    explanations = []
    recommendations = []
    
    analyses = results.get("comprehensive_analysis", {})
    unified_risk = results.get("unified_risk_assessment", {})
    
    # Collect explanations from all modules
    for analysis_type, analysis_data in analyses.items():
        if isinstance(analysis_data, dict) and "explanations" in analysis_data:
            explanations.extend(analysis_data["explanations"])
    
    # Add unified explanations
    if unified_risk.get("explanations"):
        explanations.extend(unified_risk["explanations"])
    
    # Generate recommendations based on threat level
    threat_level = unified_risk.get("threat_level", "MINIMAL")
    
    if threat_level == "HIGH":
        recommendations.extend([
            "🚫 DO NOT visit this website or enter any information",
            "🚫 DO NOT download files or click links from this source",
            "📧 Report this URL to your IT security team immediately",
            "🛡️ Run additional security scans on your system",
            "📞 Contact the legitimate organization directly if this claims to be from them"
        ])
    elif threat_level == "MEDIUM":
        recommendations.extend([
            "⚠️ Exercise extreme caution with this website",
            "🔍 Verify the website's authenticity through official channels",
            "🚫 Avoid entering sensitive information (passwords, credit cards)",
            "👥 Consult with security personnel before proceeding",
            "🛡️ Use additional security tools for verification"
        ])
    elif threat_level == "LOW":
        recommendations.extend([
            "⚠️ Proceed with caution and verify legitimacy",
            "👁️ Monitor for any suspicious behavior or requests",
            "🔒 Ensure HTTPS connection before entering information",
            "📋 Double-check URLs and sender information"
        ])
    else:
        recommendations.extend([
            "✅ Website appears to be safe based on current analysis",
            "🛡️ Continue with normal security practices",
            "👁️ Remain vigilant for any unusual requests",
            "🔄 Keep security tools updated"
        ])
    
    return list(set(explanations)), recommendations  # Remove duplicates from explanations

@app.post("/interstitial_check")
async def interstitial_check(request: URLAnalysisRequest):
    """
    Quick check for browser interstitial warning system
    Returns immediate decision for blocking/warning
    """
    try:
        # Fast parallel check using threat intelligence and basic analysis
        threat_check_task = threat_intel_service.check_url_reputation(request.url)
        
        # Create basic analysis as coroutine
        async def basic_analysis():
            return do_analyze_url(request.url)
        
        basic_analysis_task = basic_analysis()
        
        threat_result, basic_result = await asyncio.gather(
            threat_check_task, basic_analysis_task, return_exceptions=True
        )
        
        # Determine action based on quick analysis
        action = "allow"  # Default action
        warning_level = "none"
        message = ""
        
        # Check threat intelligence results - Give higher priority to confirmed threats
        if not isinstance(threat_result, Exception):
            threat_score = threat_result.get("threat_score", 0) if isinstance(threat_result, dict) else 0
            
            # Special handling for confirmed phishing
            sources = threat_result.get("sources", {}) if isinstance(threat_result, dict) else {}
            pt_result = sources.get("phishtank", {}) if isinstance(sources, dict) else {}
            
            if pt_result.get("in_database"):
                # Confirmed phishing - block immediately
                action = "block"
                warning_level = "high"
                message = "CONFIRMED PHISHING: This website is listed in security databases as malicious."
            elif threat_score > 70:
                action = "block"
                warning_level = "high"
                message = "This website has been identified as malicious by security databases."
            elif threat_score > 40:
                action = "warn"
                warning_level = "medium"
                message = "This website has been flagged as suspicious by security services."
        
        # Check basic analysis results
        if not isinstance(basic_result, Exception) and isinstance(basic_result, dict):
            if basic_result.get("verdict") == "malicious" and action == "allow":
                action = "block"
                warning_level = "high"
                message = "This website exhibits characteristics of a phishing or malicious site."
            elif basic_result.get("verdict") == "suspicious" and action == "allow":
                action = "warn"
                warning_level = "medium"
                message = "This website has suspicious characteristics. Proceed with caution."
        
        # Get safe values for response
        threat_score = 0
        basic_verdict = "unknown"
        
        if not isinstance(threat_result, Exception) and isinstance(threat_result, dict):
            threat_score = threat_result.get("threat_score", 0)
            
        if not isinstance(basic_result, Exception) and isinstance(basic_result, dict):
            basic_verdict = basic_result.get("verdict", "unknown")
        
        return {
            "action": action,  # "allow", "warn", "block"
            "warning_level": warning_level,  # "none", "low", "medium", "high"
            "message": message,
            "details": {
                "threat_score": threat_score,
                "basic_verdict": basic_verdict,
                "confidence": 0.9 if action != "allow" else 0.3,  # Higher confidence when threat detected
                "threat_sources": threat_result.get("sources", {}) if isinstance(threat_result, dict) else {}
            },
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Interstitial check failed: {e}")
        # On error, default to warning for safety
        return {
            "action": "warn",
            "warning_level": "medium",
            "message": "Unable to verify website safety. Please proceed with caution.",
            "details": {"error": str(e)},
            "timestamp": datetime.now().isoformat()
        }

@app.get("/comprehensive_stats")
async def get_comprehensive_stats():
    """
    Get comprehensive statistics from logging system
    """
    try:
        stats = await comprehensive_logger.get_comprehensive_stats()
        return {
            "status": "success",
            "statistics": stats,
            "generated_at": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Stats retrieval failed: {str(e)}")

@app.get("/analysis_log/{entry_id}")
async def get_analysis_log(entry_id: str):
    """
    Get detailed analysis log by entry ID
    """
    try:
        log_data = await comprehensive_logger.get_detailed_analysis_log(entry_id)
        if log_data:
            return {
                "status": "success",
                "log_data": log_data
            }
        else:
            raise HTTPException(status_code=404, detail="Log entry not found")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Log retrieval failed: {str(e)}")

@app.post("/log_user_action")
async def log_user_action(request: Dict[str, Any]):
    """
    Log user actions for behavioral analysis
    """
    try:
        await comprehensive_logger.log_user_action(
            session_id=request.get("session_id", "unknown"),
            url=request.get("url", ""),
            action=request.get("action", ""),
            threat_level=request.get("threat_level", "unknown"),
            ip_address=request.get("ip_address")
        )
        
        return {
            "status": "logged",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"User action logging failed: {str(e)}")

@app.post("/fusion")
async def fusion_analysis(request: FusionAnalysisRequest):
    try:
        url_result = do_analyze_url(request.url.strip())
        text_result = do_analyze_text(request.text.strip() if request.text else "")

        url_weight = 0.6
        text_weight = 0.4
        risk_score = round(url_result["url_score"] * url_weight + text_result["nlp_score"] * text_weight)

        if risk_score < 40:
            final_verdict = "safe"
        elif risk_score < 75:
            final_verdict = "suspicious"
        else:
            final_verdict = "malicious"

        explanation = url_result.get("reasons", [])[:3]
        if text_result.get("keywords"):
            explanation.append(f"Text keywords: {', '.join(text_result['keywords'][:5])}")

        # Generate scan ID
        import hashlib
        scan_id = hashlib.sha256(f"{request.url}_{datetime.now().isoformat()}".encode()).hexdigest()[:16]
        
        result = {
            "scan_id": scan_id,
            "risk_score": risk_score,
            "final_verdict": final_verdict,
            "explanation": explanation,
            "url_analysis": url_result,
            "text_analysis": text_result,
            "fusion_weights": {"url": url_weight, "text": text_weight},
            "models_used": {"url": url_result['model_used'], "text": text_result['model_used']}
        }
        
        # Save to data store
        save_to_data_store({"url": request.url, "scan_id": scan_id, "result": result})
        
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Fusion analysis failed: {str(e)}")


@app.get("/detailed_report/{url_hash}")
async def get_detailed_report(url_hash: str):
    """
    Generate detailed security report for a previously analyzed URL
    """
    try:
        # In a real implementation, you'd look up the analysis from storage
        report_template = {
            "report_type": "JellyPhish Detailed Security Analysis",
            "version": "1.0.0", 
            "generated_at": datetime.now().isoformat(),
            "capabilities": {
                "url_analysis_features": [
                    "Domain entropy analysis", "WHOIS domain age verification",
                    "Suspicious TLD detection", "IP address validation",
                    "URL shortener identification", "Phishing keyword detection",
                    "Brand impersonation analysis", "Subdomain abuse detection"
                ],
                "ml_models": {
                    "url_classifier": "XGBoost/RandomForest with 22 features",
                    "text_classifier": "TF-IDF + Logistic Regression"
                }
            }
        }
        return report_template
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Report generation failed: {str(e)}")

@app.post("/log_result")
async def log_result(request: LogResultRequest):
    """
    Log analysis result to data store with timestamp
    Appends full JSON result to backend/data_store.json
    """
    try:
        # Add timestamp to the result
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "result": request.result
        }
        
        save_to_data_store(log_entry)
        logger.info("Result logged to data store with timestamp")
        
        return {
            "status": "logged", 
            "timestamp": log_entry["timestamp"],
            "entry_id": len(load_data_store())  # Simple ID based on count
        }
        
    except Exception as e:
        logger.error(f"Error logging result: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Logging failed: {str(e)}")

@app.post("/blockchain_record")
async def blockchain_record(request: BlockchainRecordRequest):
    """
    Mock blockchain recording endpoint
    TODO: Replace with real blockchain integration (Ethereum, Polygon, etc.)
    """
    try:
        # Mock blockchain transaction
        mock_tx_hash = f"0xMOCK{hash(str(request.data)) % 1000000:06d}"
        
        logger.info(f"Mock blockchain record created: {mock_tx_hash}")
        
        result = {
            "tx_hash": mock_tx_hash,
            "status": "recorded",
            "network": "mock_testnet",
            "gas_used": "21000",
            "timestamp": datetime.now().isoformat()
        }
        
        return result
        
    except Exception as e:
        logger.error(f"Error recording to blockchain: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Blockchain recording failed: {str(e)}")

@app.get("/stats")
async def get_stats():
    """
    Get analysis statistics from data store
    Returns aggregated counts from logged results
    """
    try:
        store = load_data_store()
        
        total_analyses = len(store)
        safe_count = 0
        suspicious_count = 0
        malicious_count = 0
        
        # Count verdicts from logged results
        for entry in store:
            result = entry.get('result', {})
            
            # Check different possible verdict locations
            verdict = None
            if 'final_verdict' in result:
                verdict = result['final_verdict']
            elif 'verdict' in result:
                verdict = result['verdict']
            elif 'url_analysis' in result and 'verdict' in result['url_analysis']:
                verdict = result['url_analysis']['verdict']
            
            if verdict == 'safe':
                safe_count += 1
            elif verdict == 'suspicious':
                suspicious_count += 1
            elif verdict == 'malicious':
                malicious_count += 1
        
        # Calculate additional stats
        model_usage = {"real_ml": 0, "heuristic": 0, "mixed": 0}
        recent_analyses = []
        
        for entry in store[-10:]:  # Last 10 entries
            result = entry.get('result', {})
            recent_analyses.append({
                "timestamp": entry.get('timestamp'),
                "verdict": result.get('final_verdict', result.get('verdict', 'unknown')),
                "risk_score": result.get('risk_score', result.get('url_score', 0))
            })
            
            # Track model usage
            models_used = result.get('models_used', {})
            if models_used:
                if 'real_ml' in str(models_used).lower():
                    model_usage["real_ml"] += 1
                elif 'heuristic' in str(models_used).lower():
                    model_usage["heuristic"] += 1
                else:
                    model_usage["mixed"] += 1
        
        return {
            "total_analyses": total_analyses,
            "safe": safe_count,
            "suspicious": suspicious_count,
            "malicious": malicious_count,
            "model_usage": model_usage,
            "recent_analyses": recent_analyses,
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error getting stats: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Stats retrieval failed: {str(e)}")

def generate_mock_signature(data: str) -> str:
    """
    Generate a mock signature for report integrity (in production, use a real secret)
    """
    # In a real implementation, you would use a secret key stored securely
    secret_key = os.getenv('REPORT_SIGNATURE_SECRET', 'jellyphish_secret_key')
    signature = hmac.new(secret_key.encode(), data.encode(), hashlib.sha256).hexdigest()
    return f"mock_signature_{signature[:16]}"

def generate_pdf_report(report_data: Dict) -> bytes:
    """
    Generate a PDF report from scan data
    """
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    
    # Create a buffer to store PDF content
    from io import BytesIO
    buffer = BytesIO()
    
    # Create PDF document
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    
    # Title
    title = Paragraph("JellyPhish Security Analysis Report", styles['Title'])
    story.append(title)
    story.append(Spacer(1, 12))
    
    # Executive Summary
    summary_title = Paragraph("Executive Summary", styles['Heading2'])
    story.append(summary_title)
    
    # Extract key information for summary
    url = report_data.get('url', 'N/A')
    risk_score = report_data.get('risk_score', report_data.get('url_score', 0))
    verdict = report_data.get('final_verdict', report_data.get('verdict', 'unknown'))
    scan_id = report_data.get('scan_id', 'N/A')
    timestamp = report_data.get('timestamp', 'N/A')
    
    summary_text = f"""
    <b>URL:</b> {url}<br/>
    <b>Risk Score:</b> {risk_score}/100<br/>
    <b>Verdict:</b> {verdict.upper()}<br/>
    <b>Scan ID:</b> {scan_id}<br/>
    <b>Timestamp:</b> {timestamp}<br/>
    """
    summary_para = Paragraph(summary_text, styles['Normal'])
    story.append(summary_para)
    story.append(Spacer(1, 12))
    
    # Detailed Analysis
    analysis_title = Paragraph("Detailed Analysis", styles['Heading2'])
    story.append(analysis_title)
    
    # URL Analysis
    if 'url_analysis' in report_data:
        url_analysis_title = Paragraph("URL Analysis", styles['Heading3'])
        story.append(url_analysis_title)
        url_analysis = report_data['url_analysis']
        url_score = url_analysis.get('url_score', 'N/A')
        url_verdict = url_analysis.get('verdict', 'N/A')
        url_text = f"<b>URL Score:</b> {url_score}/100<br/><b>Verdict:</b> {url_verdict.upper()}"
        url_para = Paragraph(url_text, styles['Normal'])
        story.append(url_para)
        story.append(Spacer(1, 12))
        
        # URL Heuristics
        if 'heuristics' in url_analysis:
            heuristics_title = Paragraph("URL Heuristics", styles['Heading3'])
            story.append(heuristics_title)
            heuristics = url_analysis['heuristics']
            heuristics_text = "<br/>".join([f"<b>{key}:</b> {value}" for key, value in list(heuristics.items())[:10]])
            heuristics_para = Paragraph(heuristics_text, styles['Normal'])
            story.append(heuristics_para)
            story.append(Spacer(1, 12))
    
    # Text Analysis
    if 'text_analysis' in report_data:
        text_analysis_title = Paragraph("Text Analysis", styles['Heading3'])
        story.append(text_analysis_title)
        text_analysis = report_data['text_analysis']
        nlp_score = text_analysis.get('nlp_score', 'N/A')
        text_verdict = text_analysis.get('verdict', 'N/A')
        text_text = f"<b>NLP Score:</b> {nlp_score}/100<br/><b>Verdict:</b> {text_verdict.upper()}"
        text_para = Paragraph(text_text, styles['Normal'])
        story.append(text_para)
        story.append(Spacer(1, 12))
        
        # Keywords
        if 'keywords' in text_analysis and text_analysis['keywords']:
            keywords_title = Paragraph("Suspicious Keywords", styles['Heading3'])
            story.append(keywords_title)
            keywords_text = ", ".join(text_analysis['keywords'][:10])
            keywords_para = Paragraph(keywords_text, styles['Normal'])
            story.append(keywords_para)
            story.append(Spacer(1, 12))
    
    # Explanations/Reasons
    if 'explanation' in report_data and report_data['explanation']:
        explanations_title = Paragraph("Security Explanations", styles['Heading3'])
        story.append(explanations_title)
        for explanation in report_data['explanation'][:10]:  # Limit to top 10
            explanation_para = Paragraph(f"• {explanation}", styles['Normal'])
            story.append(explanation_para)
        story.append(Spacer(1, 12))
    elif 'reasons' in report_data and report_data['reasons']:
        reasons_title = Paragraph("Security Reasons", styles['Heading3'])
        story.append(reasons_title)
        for reason in report_data['reasons'][:10]:  # Limit to top 10
            reason_para = Paragraph(f"• {reason}", styles['Normal'])
            story.append(reason_para)
        story.append(Spacer(1, 12))
    
    # Report Integrity
    integrity_title = Paragraph("Report Integrity", styles['Heading2'])
    story.append(integrity_title)
    integrity_text = f"""
    <b>Report Hash (SHA256):</b> {report_data.get('report_hash', 'N/A')}<br/>
    <b>Digital Signature:</b> {report_data.get('signature', 'N/A')}<br/>
    """
    integrity_para = Paragraph(integrity_text, styles['Normal'])
    story.append(integrity_para)
    
    # Build PDF
    doc.build(story)
    pdf_content = buffer.getvalue()
    buffer.close()
    
    return pdf_content

# Import the Deep URL Analyzer
try:
    from services.deep_url_analyzer import DeepUrlAnalyzer
except ImportError:
    from .services.deep_url_analyzer import DeepUrlAnalyzer

# Import Continuous Learning Pipeline
try:
    from services.continuous_learning import continuous_learning_pipeline
except ImportError:
    from .services.continuous_learning import continuous_learning_pipeline

# Initialize the deep URL analyzer
deep_url_analyzer = DeepUrlAnalyzer()

@app.get("/download_report/{scan_id}")
async def download_report(scan_id: str = "latest", force: bool = False):
    """
    Download security report for a scan in PDF format only
    
    Args:
        scan_id: Scan ID to download report for (default: "latest")
        force: Force regeneration of report (default: False)
        
    Returns:
        PDF report file
    """
    try:
        # Import with fallback for when running as script
        try:
            from services.report_generator import (
                convert_scan_to_forensic_report_format, 
                save_pdf_report,
                generate_report_hash,
                generate_mock_signature,
                canonicalize_json
            )
        except (ImportError, ModuleNotFoundError):
            # Fallback for when running as module
            from .services.report_generator import (
                convert_scan_to_forensic_report_format, 
                save_pdf_report,
                generate_report_hash,
                generate_mock_signature,
                canonicalize_json
            )
        
        # Load data store
        store = load_data_store()
        
        if not store:
            raise HTTPException(status_code=404, detail="No scan data available")
        
        # Find the requested scan
        target_scan = None
        if scan_id == "latest":
            target_scan = store[-1]  # Get the most recent scan
        else:
            # Search for scan by ID
            for entry in store:
                # Check at the top level first
                if entry.get('scan_id') == scan_id:
                    target_scan = entry
                    break
                # Check in the result object
                result = entry.get('result', {})
                if isinstance(result, dict) and result.get('scan_id') == scan_id:
                    target_scan = entry
                    break
        
        if not target_scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        # Convert to report format
        report_data = convert_scan_to_forensic_report_format(target_scan)
        
        # Generate report hash and signature
        report_hash = generate_report_hash(report_data)
        signature = generate_mock_signature(canonicalize_json(report_data))
        
        # Add integrity information
        report_with_integrity = report_data.copy()
        report_with_integrity['report_hash'] = report_hash
        report_with_integrity['signature'] = signature
        
        # Check if report already exists and force regeneration is not requested
        report_filename = f"{report_data['scan_id']}.pdf"
        report_path = Path("reports") / report_filename
        
        if report_path.exists() and not force:
            # Return existing report
            headers = {
                'Content-Disposition': f'attachment; filename="{report_filename}"',
                'Content-Type': 'application/pdf'
            }
            with open(report_path, 'rb') as f:
                content = f.read()
            return Response(content=content, headers=headers)
        
        # Generate new PDF report
        pdf_path = save_pdf_report(report_with_integrity, report_data['scan_id'])
        
        # Return PDF response
        headers = {
            'Content-Disposition': f'attachment; filename="{report_filename}"',
            'Content-Type': 'application/pdf'
        }
        with open(pdf_path, 'rb') as f:
            content = f.read()
        return Response(content=content, headers=headers)
            
    except HTTPException:
        # Re-raise HTTP exceptions
        raise
    except Exception as e:
        logger.error(f"Report download failed: {e}")
        raise HTTPException(status_code=500, detail=f"Report download failed: {str(e)}")

@app.post("/deep_analyze")
async def deep_analyze(request: URLAnalysisRequest):
    """
    Perform comprehensive deep analysis of a URL with multiple security checks:
    - URL canonicalization
    - URL heuristic extraction
    - DNS resolution
    - Redirect tracking
    - SSL certificate analysis
    - WHOIS lookup
    - GeoIP lookup
    - Threat-intel lookups (PhishTank, VirusTotal)
    - DOM heuristics
    - Graph feature extraction
    - NLP analysis
    """
    try:
        # Perform deep analysis
        result = await deep_url_analyzer.analyze_url_deep(request.url.strip())
        
        # Save to data store
        save_to_data_store({"url": request.url, "scan_id": result.get('scan_id'), "result": result})
        
        return result
    except Exception as e:
        logger.error(f"Deep analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Deep analysis failed: {str(e)}")

@app.post("/continuous_learning/update")
async def trigger_continuous_learning():
    """
    Trigger a continuous learning cycle to update models with new samples
    """
    try:
        await continuous_learning_pipeline.run_continuous_learning_cycle()
        return {"status": "success", "message": "Continuous learning cycle completed"}
    except Exception as e:
        logger.error(f"Continuous learning failed: {e}")
        raise HTTPException(status_code=500, detail=f"Continuous learning failed: {str(e)}")

@app.get("/continuous_learning/status")
async def get_learning_status():
    """
    Get the status of the continuous learning system
    """
    try:
        status = continuous_learning_pipeline.get_performance_report()
        return status
    except Exception as e:
        logger.error(f"Failed to get learning status: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get learning status: {str(e)}")

@app.post("/continuous_learning/add_sample")
async def add_learning_sample(sample: Dict[str, Any]):
    """
    Add a sample to the continuous learning buffer
    
    Args:
        sample: Dict containing 'type' ('url' or 'text'), 'features', 'label', and optionally 'text'
    """
    try:
        sample_type = sample.get('type')
        features = sample.get('features', [])
        label = sample.get('label')
        text = sample.get('text')
        
        if not sample_type or label is None:
            raise HTTPException(status_code=400, detail="Missing required fields: type and label")
        
        continuous_learning_pipeline.add_sample_to_buffer(sample_type, features, label, text)
        
        return {"status": "success", "message": f"Sample added to {sample_type} buffer"}
    except Exception as e:
        logger.error(f"Failed to add learning sample: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to add learning sample: {str(e)}")

@app.post("/sandbox/analyze")
async def analyze_in_sandbox(request: URLAnalysisRequest):
    """
    Analyze URL in sandbox environment for advanced threat detection
    
    Args:
        request: URL analysis request
        
    Returns:
        Dict containing sandbox analysis results
    """
    try:
        if not HAS_SANDBOX or not sandbox_integration:
            raise HTTPException(status_code=501, detail="Sandbox integration not available")
        
        result = await sandbox_integration.analyze_url_in_sandbox(request.url)
        return result
    except Exception as e:
        logger.error(f"Sandbox analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sandbox analysis failed: {str(e)}")

@app.get("/sandbox/report/{analysis_id}")
async def get_sandbox_report(analysis_id: str):
    """
    Get detailed sandbox analysis report
    
    Args:
        analysis_id: Sandbox analysis ID
        
    Returns:
        Dict containing detailed sandbox report
    """
    try:
        if not HAS_SANDBOX or not sandbox_integration:
            raise HTTPException(status_code=501, detail="Sandbox integration not available")
        
        report = await sandbox_integration.get_sandbox_report(analysis_id)
        if not report:
            raise HTTPException(status_code=404, detail="Sandbox report not found")
        
        return report
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get sandbox report: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get sandbox report: {str(e)}")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8001, reload=False)