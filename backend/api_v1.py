"""
JellyPhish Backend API v1
Simplified API for Chrome Extension Integration
"""

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
import json
import os
from datetime import datetime
import logging
import hashlib
import hmac
from pathlib import Path
import requests
import asyncio
import re
import uuid

# Import the threat intelligence service
from services.threat_intel import threat_intel_service

# Import XAI explainer
try:
    from services.xai_explainer import xai_explainer
    HAS_XAI = True
except ImportError:
    xai_explainer = None
    HAS_XAI = False
    print("Warning: XAI explainer not available")

# Import forensic report generator
from services.forensic_report_generator import generate_forensic_report
from services.report_generator import save_pdf_report, convert_scan_to_forensic_report_format

# Create the FastAPI app instance
app = FastAPI(title="JellyPhish API v1", version="1.0.0")

# Enable CORS for Chrome extension
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify your extension ID
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Data store file path
DATA_STORE_PATH = "data_store.json"

# Request/Response models
class URLAnalysisRequest(BaseModel):
    url: str
    user_id: Optional[str] = None

class TextAnalysisRequest(BaseModel):
    text: str
    url: Optional[str] = None

class FusionAnalysisRequest(BaseModel):
    url: str
    text: Optional[str] = None

class ResolveButtonRequest(BaseModel):
    origin_url: str
    selector: str

class OverrideRequest(BaseModel):
    action: str

class ReportGenerationRequest(BaseModel):
    scan_id: str
    format: str = "json"  # json, pdf, csv
    include_pii: bool = False  # Whether to include PII in the report
    encrypt: bool = False  # Whether to encrypt the report
    password: Optional[str] = None  # Password for encryption

# Helper functions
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
            scan_data = str(data.get('url', '')) + str(datetime.now().timestamp())
            data['scan_id'] = hashlib.sha256(scan_data.encode()).hexdigest()[:16]
    elif 'scan_id' not in data:
        # Generate a scan_id if not present
        scan_data = str(data.get('url', '')) + str(datetime.now().timestamp())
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

def generate_scan_id(url: str) -> str:
    """Generate a unique scan ID"""
    scan_data = url + str(datetime.now().timestamp())
    return hashlib.sha256(scan_data.encode()).hexdigest()[:16]

def get_mock_url_analysis(url: str) -> Dict[str, Any]:
    """Generate mock URL analysis result"""
    # Simple heuristic-based scoring
    risk_score = 0
    reasons = []
    
    # Check for suspicious patterns
    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        risk_score += 30
        reasons.append("IP address instead of domain")
    
    if any(tld in url.lower() for tld in ['.tk', '.ml', '.ga', '.cf']):
        risk_score += 25
        reasons.append("Suspicious TLD")
    
    if any(keyword in url.lower() for keyword in ['login', 'secure', 'verify', 'update', 'bank']):
        risk_score += 20
        reasons.append("Suspicious keywords in URL")
    
    if any(shortener in url.lower() for shortener in ['bit.ly', 'tinyurl']):
        risk_score += 15
        reasons.append("URL shortener detected")
    
    if len(url) > 100:
        risk_score += 10
        reasons.append("Unusually long URL")
    
    # Determine verdict based on risk score
    if risk_score >= 70:
        verdict = "malicious"
    elif risk_score >= 40:
        verdict = "suspicious"
    else:
        verdict = "safe"
    
    # Generate more detailed mock data to support forensic report
    mock_ti_results = {
        "virustotal": {
            "positives": 5 if risk_score > 50 else 0,
            "total": 70,
            "per_engine": {"ESET": "malicious", "Kaspersky": "suspicious"} if risk_score > 50 else {},
            "scan_date": datetime.now().isoformat()
        },
        "phishtank": {
            "in_database": risk_score > 60,
            "phish_detail_page": "https://phishtank.com/phish_detail.php?phish_id=12345" if risk_score > 60 else ""
        },
        "google_safe_browsing": {
            "threatType": "SOCIAL_ENGINEERING" if risk_score > 65 else "",
            "platformType": "ANY_PLATFORM" if risk_score > 65 else ""
        }
    }
    
    mock_whois = {
        "creation_date": datetime.now().isoformat(),
        "age_days": 5 if risk_score > 40 else 365,
        "registrar": "NameCheap" if risk_score > 40 else "GoDaddy"
    }
    
    mock_ssl = {
        "valid": risk_score < 30,
        "issuer": "Let's Encrypt",
        "subject_common_name": "example.com",
        "expires_in_days": 30
    }
    
    mock_heuristics = {
        "url_length": len(url),
        "hostname_length": len(url.split("/")[2]) if len(url.split("/")) > 2 else len(url),
        "tld_length": len(url.split(".")[-1]) if "." in url else 0,
        "path_length": len(url.split("/", 3)[3]) if len(url.split("/")) > 3 else 0,
        "entropy": 4.23 if risk_score > 40 else 2.1,
        "token_count": 6,
        "digit_ratio": 0.0,
        "hyphen_count": 3 if risk_score > 40 else 0,
        "has_ip": 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url) else 0,
        "is_https": 1 if url.startswith("https://") else 0,
        "num_subdomains": 3 if risk_score > 40 else 1,
        "query_param_count": 0,
        "domain_age_days": 5 if risk_score > 40 else 365,
        "is_new_domain": 1 if risk_score > 40 else 0,
        "dots_count": 2,
        "suspicious_tld": 1 if any(tld in url.lower() for tld in ['.tk', '.ml', '.ga', '.cf']) else 0,
        "has_suspicious_keywords": 1 if any(keyword in url.lower() for keyword in ['login', 'secure', 'verify', 'update', 'bank']) else 0,
        "url_shortener": 1 if any(shortener in url.lower() for shortener in ['bit.ly', 'tinyurl']) else 0,
        "has_redirect_params": 0,
        "has_port": 0,
        "path_depth": 2 if risk_score > 40 else 1,
        "has_suspicious_path": 0
    }
    
    # Enhanced mock data for better forensic reports
    mock_redirect_chain = [url]
    if risk_score > 50:
        mock_redirect_chain = [f"http://bit.ly/suspicious-link-{hash(url) % 1000}", url]
    
    mock_brand_keywords = []
    if risk_score > 40:
        mock_brand_keywords = ["bank", "secure", "login"] if "bank" in url or "login" in url else ["verify", "account"]
    
    return {
        "scan_id": generate_scan_id(url),
        "risk_score": float(risk_score),  # Ensure it's a float
        "verdict": verdict,
        "summary_short": f"URL analyzed with risk score {risk_score}",
        "reasons": reasons,
        "ti_results": mock_ti_results,
        "whois": mock_whois,
        "ssl_info": mock_ssl,
        "heuristics": mock_heuristics,
        "redirect_chain": mock_redirect_chain,
        "has_login_form": risk_score > 50,
        "brand_keywords": mock_brand_keywords,
        "suspicious_js_obfuscation": risk_score > 60,
        "url_analysis": {
            "url_score": float(risk_score),
            "verdict": verdict,
            "reasons": reasons,
            "heuristics": mock_heuristics
        }
    }

def get_real_url_analysis(url: str) -> Dict[str, Any]:
    """Generate real URL analysis result using ML models"""
    try:
        # Import required modules
        from features.url_features import extract_url_features, get_feature_vector
        from models.xgb_model import URLModel
        
        # Extract URL features
        features = extract_url_features(url)
        feature_vector = get_feature_vector(url)
        
        # Load and use the URL model
        model = URLModel()
        risk_score = model.predict_url_score(feature_vector)
        
        # Determine verdict based on risk score
        if risk_score >= 70:
            verdict = "malicious"
        elif risk_score >= 40:
            verdict = "suspicious"
        else:
            verdict = "safe"
        
        # Generate reasons based on features
        reasons = []
        if features.get('has_ip', 0) > 0.5:
            reasons.append("IP address instead of domain")
        if features.get('suspicious_tld', 0) > 0.5:
            reasons.append("Suspicious TLD")
        if features.get('has_suspicious_keywords', 0) > 0.5:
            reasons.append("Suspicious keywords in URL")
        if features.get('url_shortener', 0) > 0.5:
            reasons.append("URL shortener detected")
        if features.get('entropy', 0) > 4.0:
            reasons.append("High entropy (random characters)")
        if features.get('num_subdomains', 0) > 3:
            reasons.append("Too many subdomains")
        if features.get('is_https', 0) < 0.5:
            reasons.append("No HTTPS encryption")
        if features.get('is_new_domain', 0) > 0.5:
            reasons.append("Very new domain")
        
        # Create the result dictionary
        result = {
            "scan_id": generate_scan_id(url),
            "risk_score": risk_score,
            "verdict": verdict,
            "summary_short": f"URL analyzed with risk score {risk_score}",
            "reasons": reasons
        }
        
        # Add XAI explanations if available
        if HAS_XAI and xai_explainer:
            try:
                xai_explanation = xai_explainer.explain_url_prediction(url)
                result["xai_explanation"] = xai_explanation
            except Exception as e:
                logger.warning(f"XAI explanation failed: {e}")
        
        return result
    except Exception as e:
        # Fallback to mock analysis if real analysis fails
        logger.error(f"Real URL analysis failed, using mock: {e}")
        return get_mock_url_analysis(url)

def get_mock_text_analysis(text: str, url: Optional[str] = None) -> Dict[str, Any]:
    """Generate mock text analysis result"""
    # Simple keyword-based scoring
    nlp_score = 0
    keywords = []
    
    # Check for suspicious keywords
    suspicious_keywords = [
        "urgent", "immediate", "verify", "account", "suspended", 
        "click here", "limited time", "act now", "free money",
        "winner", "congratulations", "claim now", "password",
        "bank", "login", "secure", "update"
    ]
    
    for keyword in suspicious_keywords:
        if keyword in text.lower():
            nlp_score += 10
            keywords.append(keyword)
    
    # Determine verdict
    if nlp_score >= 70:
        verdict = "malicious"
    elif nlp_score >= 30:
        verdict = "suspicious"
    else:
        verdict = "safe"
    
    # Create the result dictionary
    result = {
        "scan_id": generate_scan_id(url or text[:50]),
        "nlp_score": nlp_score,
        "risk_score": nlp_score,  # Add risk_score for consistency with URL analysis
        "verdict": verdict,
        "summary_short": f"Text analyzed with risk score {nlp_score}",
        "keywords": keywords
    }
    
    # Add XAI explanations if available
    if HAS_XAI and xai_explainer:
        try:
            xai_explanation = xai_explainer.explain_text_prediction(text)
            result["xai_explanation"] = xai_explanation
        except Exception as e:
            logger.warning(f"XAI text explanation failed: {e}")
    
    return result

def get_mock_fusion_analysis(url: str, text: Optional[str] = None) -> Dict[str, Any]:
    """Generate mock fusion analysis result"""
    # Get URL analysis
    url_result = get_mock_url_analysis(url)
    
    # Get text analysis if text is provided
    text_result = None
    if text:
        text_result = get_mock_text_analysis(text, url)
    
    # Combine scores (URL 0.6, Text 0.4)
    if text_result:
        fusion_score = int(url_result["risk_score"] * 0.6 + text_result["nlp_score"] * 0.4)
    else:
        fusion_score = url_result["risk_score"]
    
    # Determine final verdict
    if fusion_score >= 70:
        final_verdict = "malicious"
    elif fusion_score >= 40:
        final_verdict = "suspicious"
    else:
        final_verdict = "safe"
    
    # Generate mock technical bullets
    technical_bullets = [
        f"Domain age: {30 if '.tk' in url else 365} days",
        f"SSL certificate: {'Valid' if 'https://' in url else 'Invalid/missing'}",
        f"Redirect chain: {2 if 'shortener' in url else 0} redirects",
        f"Blacklist hits: {1 if final_verdict == 'malicious' else 0} feeds",
        f"Top SHAP feature: {'High entropy' if 'suspicious' in url else 'Normal'}"
    ]
    
    # Add XAI explanations if available
    xai_explanation = None
    if HAS_XAI and xai_explainer:
        try:
            xai_explanation = xai_explainer.explain_url_prediction(url)
            top_features = xai_explanation.get('top_features', [])
            if top_features:
                technical_bullets.append(f"XAI Top Feature: {top_features[0].get('feature', 'N/A')} ({top_features[0].get('importance', 0):.3f})")
        except Exception as e:
            logger.warning(f"XAI explanation failed: {e}")
    
    # Generate mock Gemini explanation
    gemini_explanation = f"This website was flagged as {final_verdict} because it exhibits characteristics commonly associated with phishing sites. "
    if "shortener" in url:
        gemini_explanation += "The URL uses a link shortening service which is often used to hide malicious destinations. "
    if ".tk" in url or ".ml" in url:
        gemini_explanation += "The domain uses a suspicious top-level domain that is commonly associated with temporary or malicious sites. "
    if final_verdict == "safe":
        gemini_explanation = "This website appears to be safe based on our analysis. No immediate security concerns were detected."
    
    # Create the result dictionary
    result = {
        "scan_id": generate_scan_id(url),
        "fusion_score": fusion_score,
        "final_verdict": final_verdict,
        "gemini_explanation": gemini_explanation,
        "technical_bullets": technical_bullets,
        "analysis_summary": {
            "whois_summary": {
                "domain_age_days": 30 if '.tk' in url else 365
            },
            "ssl_summary": {
                "issuer": "Let's Encrypt" if 'https://' in url else "None",
                "status": "Valid" if 'https://' in url else "Invalid/missing"
            },
            "redirect_chain": ["http://short.url/abc123", url] if 'shortener' in url else [url],
            "blacklist_hits": ["PhishTank"] if final_verdict == "malicious" else [],
            "top_shap_features": [
                {"feature": "entropy", "contribution": 0.25},
                {"feature": "tld", "contribution": 0.15}
            ],
            "suspicious_keywords": ["login"] if "login" in url.lower() else [],
            "screenshot_thumbnail": "thumbnail_data_here"
        }
    }
    
    # Add XAI explanation to the result if available
    if xai_explanation:
        result["xai_explanation"] = xai_explanation
    
    return result

# API endpoints
@app.post("/v1/analyze/url")
async def analyze_url(request: URLAnalysisRequest):
    """POST /v1/analyze/url - Quick URL analysis"""
    try:
        logger.info(f"Analyzing URL: {request.url}")
        
        # Quick analysis (expand shorteners, follow redirects, compute features)
        # Use real analysis instead of mock
        result = get_real_url_analysis(request.url)
        logger.info(f"ML analysis result: {result}")
        
        # Add threat intelligence data to the result
        try:
            logger.info("Calling threat intelligence service...")
            # Run threat intelligence check and await the result
            ti_result = await threat_intel_service.check_url_reputation(request.url)
            logger.info(f"Threat intelligence result: {ti_result}")
            
            # Add threat intelligence results to the analysis
            if ti_result and not isinstance(ti_result, Exception):
                # Add threat intelligence data to result
                result["ti_results"] = ti_result.get("sources", {})
                result["threat_score"] = max(result["risk_score"], ti_result.get("threat_score", 0))
                
                # Update verdict based on threat intelligence
                if ti_result.get("threat_score", 0) >= 70:
                    result["verdict"] = "malicious"
                elif ti_result.get("threat_score", 0) >= 40:
                    result["verdict"] = "suspicious"
                
                logger.info(f"Updated result with TI data: {result}")
        except Exception as e:
            logger.warning(f"Threat intelligence check failed (continuing with ML analysis): {e}")
        
        # Save to data store
        save_to_data_store({
            "url": request.url,
            "scan_id": result["scan_id"],
            "result": result,
            "analysis_type": "url"
        })
        
        return result
    except Exception as e:
        logger.error(f"URL analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"URL analysis failed: {str(e)}")

@app.post("/v1/analyze/text")
async def analyze_text(request: TextAnalysisRequest):
    """POST /v1/analyze/text - Text analysis"""
    try:
        logger.info(f"Analyzing text: {request.text[:50]}...")
        
        # Text analysis (preprocess, run model, keyword matching)
        # In a real implementation, this would do actual analysis
        result = get_mock_text_analysis(request.text, request.url)
        
        # Ensure we have all required fields for consistency
        if "risk_score" not in result:
            result["risk_score"] = result.get("nlp_score", 0)
        
        if "nlp_score" not in result:
            result["nlp_score"] = result.get("risk_score", 0)
        
        if "verdict" not in result:
            # Determine verdict based on risk score
            risk_score = result["risk_score"]
            if risk_score >= 70:
                result["verdict"] = "malicious"
            elif risk_score >= 40:
                result["verdict"] = "suspicious"
            else:
                result["verdict"] = "safe"
        
        # Add technical bullets for better UI display
        if "technical_bullets" not in result:
            keywords_found = result.get("keywords", [])
            result["technical_bullets"] = [
                f"Text length: {len(request.text)} characters",
                f"Suspicious keywords found: {len(keywords_found)}",
                f"Keywords detected: {', '.join(keywords_found[:5]) if keywords_found else 'None'}"
            ]
        
        # Add AI explanation if missing
        if "gemini_explanation" not in result:
            risk_score = result["risk_score"]
            verdict = result["verdict"]
            keywords_found = result.get("keywords", [])
            keyword_list = ", ".join(keywords_found[:3]) if keywords_found else "no suspicious terms"
            result["gemini_explanation"] = f"This text was flagged as {verdict} with a risk score of {risk_score}/100 because it contains {keyword_list}."
        
        # Save to data store
        save_to_data_store({
            "text": request.text,
            "url": request.url,
            "scan_id": result["scan_id"],
            "result": result,
            "analysis_type": "text"
        })
        
        return result
    except Exception as e:
        logger.error(f"Text analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Text analysis failed: {str(e)}")

@app.post("/v1/analyze/fusion")
async def analyze_fusion(request: FusionAnalysisRequest):
    """POST /v1/analyze/fusion - Combined URL and text analysis"""
    try:
        logger.info(f"Analyzing fusion for URL: {request.url}")
        
        # Fusion analysis (expand redirects, extract features, run models, fuse scores)
        # In a real implementation, this would do actual analysis
        result = get_mock_fusion_analysis(request.url, request.text)
        
        # Save to data store
        save_to_data_store({
            "url": request.url,
            "text": request.text,
            "scan_id": result["scan_id"],
            "result": result,
            "analysis_type": "fusion"
        })
        
        return result
    except Exception as e:
        logger.error(f"Fusion analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Fusion analysis failed: {str(e)}")

@app.post("/v1/resolve/button")
async def resolve_button(request: ResolveButtonRequest):
    """POST /v1/resolve/button - Resolve JS-only element target"""
    try:
        logger.info(f"Resolving button for URL: {request.origin_url}")
        
        # In a real implementation, this would use Playwright to resolve the target
        # For now, we'll simulate a resolution
        resolved_urls = [f"{request.origin_url}#resolved"]
        redirect_chain = [request.origin_url, resolved_urls[0]]
        
        result = {
            "scan_id": generate_scan_id(request.origin_url),
            "resolved": True,
            "resolved_urls": resolved_urls,
            "redirect_chain": redirect_chain
        }
        
        # Save to data store
        save_to_data_store({
            "origin_url": request.origin_url,
            "selector": request.selector,
            "scan_id": result["scan_id"],
            "result": result,
            "analysis_type": "resolve"
        })
        
        return result
    except Exception as e:
        logger.error(f"Button resolution failed: {e}")
        raise HTTPException(status_code=500, detail=f"Button resolution failed: {str(e)}")

@app.get("/v1/scan/{scan_id}")
async def get_scan(scan_id: str):
    """GET /v1/scan/{scan_id} - Get full scan analysis"""
    try:
        logger.info(f"Retrieving scan: {scan_id}")
        
        # Load from data store
        store = load_data_store()
        
        # Find the scan
        scan_data = None
        for entry in store:
            # Check at the top level first
            if entry.get("scan_id") == scan_id:
                scan_data = entry
                break
            # Check in the result object
            result = entry.get("result", {})
            if isinstance(result, dict) and result.get("scan_id") == scan_id:
                scan_data = entry
                break
        
        if not scan_data:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        # Return the full analysis
        return scan_data.get("result", {})
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to retrieve scan: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to retrieve scan: {str(e)}")

@app.get("/v1/report/{scan_id}")
async def get_report(scan_id: str, format: str = "json"):
    """GET /v1/report/{scan_id} - Get report in specified format"""
    try:
        logger.info(f"Generating report for scan: {scan_id} in format: {format}")
        
        # Validate format parameter
        if format.lower() not in ["json", "pdf"]:
            logger.warning(f"Invalid format requested: {format}, defaulting to json")
            format = "json"
        
        # Special handling for pattern-block scan IDs
        if scan_id.startswith('pattern-block'):
            logger.info(f"Handling pattern-block scan ID: {scan_id}")
            # Create mock data for pattern-based blocks
            import hashlib
            from datetime import datetime
            
            # Extract URL from scan_id if possible, otherwise use a default
            if '-' in scan_id:
                # Try to extract timestamp or other info
                url = f"https://blocked-site-{hash(scan_id) % 10000}.com"
            else:
                url = "https://unknown-blocked-site.com"
            
            mock_scan_data = {
                "url": url,
                "scan_id": scan_id,
                "result": {
                    "scan_id": scan_id,
                    "url": url,
                    "risk_score": 35,
                    "verdict": "malicious",
                    "final_verdict": "malicious",
                    "summary_short": "Pattern-based block",
                    "reasons": ["Pattern match"],
                    "timestamp": datetime.now().isoformat()
                },
                "analysis_type": "pattern-block",
                "timestamp": datetime.now().isoformat()
            }
            
            # Generate report based on format
            if format.lower() == "pdf":
                try:
                    logger.info("Generating PDF report for pattern-block")
                    # Generate PDF using the forensic report format
                    report_path = save_pdf_report(mock_scan_data, scan_id)
                    
                    # Verify the file was created and is not empty
                    if not os.path.exists(report_path):
                        raise Exception(f"PDF file was not created at {report_path}")
                    
                    file_size = os.path.getsize(report_path)
                    if file_size == 0:
                        raise Exception(f"PDF file is empty: {report_path}")
                    
                    logger.info(f"PDF file created successfully: {report_path} (size: {file_size} bytes)")
                    
                    # Read the PDF file and return it
                    with open(report_path, 'rb') as f:
                        pdf_content = f.read()
                    
                    logger.info(f"Successfully generated PDF report for pattern-block: {report_path}")
                    return Response(
                        content=pdf_content,
                        media_type="application/pdf",
                        headers={
                            "Content-Disposition": f"attachment; filename=forensic_report_{scan_id}.pdf",
                            "Content-Length": str(len(pdf_content)),
                            "X-Content-Type-Options": "nosniff"
                        }
                    )
                except Exception as pdf_error:
                    logger.error(f"PDF generation failed for pattern-block, falling back to JSON: {pdf_error}", exc_info=True)
                    # Fallback to JSON format
                    forensic_report = convert_scan_to_forensic_report_format(mock_scan_data)
                    return JSONResponse(content=forensic_report)
            else:
                # Return JSON format (forensic report structure)
                logger.info("Generating JSON report for pattern-block")
                forensic_report = convert_scan_to_forensic_report_format(mock_scan_data)
                return JSONResponse(content=forensic_report)
        
        # Load from data store for regular scan IDs
        logger.info("Loading data from store for regular scan ID")
        store = load_data_store()
        
        # Find the scan
        scan_data = None
        for entry in store:
            # Check at the top level first
            if entry.get("scan_id") == scan_id:
                scan_data = entry
                break
            # Check in the result object
            result = entry.get("result", {})
            if isinstance(result, dict) and result.get("scan_id") == scan_id:
                scan_data = entry
                break
        
        if not scan_data:
            logger.warning(f"Scan not found: {scan_id}")
            # Check if this is a hover-generated scan ID (starts with 'scan-' followed by numbers)
            import re
            if re.match(r'^scan-\d+$', scan_id):
                logger.info(f"Hover-generated scan ID detected: {scan_id}, creating mock data")
                # Create mock data for hover-generated scans
                from datetime import datetime
                mock_scan_data = {
                    "url": "unknown",
                    "scan_id": scan_id,
                    "result": {
                        "scan_id": scan_id,
                        "url": "unknown",
                        "risk_score": 0,
                        "verdict": "unknown",
                        "final_verdict": "unknown",
                        "summary_short": "Hover-generated scan without data store entry",
                        "reasons": ["No data available in store for hover-generated scan"],
                        "timestamp": datetime.now().isoformat()
                    },
                    "analysis_type": "hover-generated",
                    "timestamp": datetime.now().isoformat()
                }
                scan_data = mock_scan_data
            else:
                raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
        
        logger.info(f"Found scan data for: {scan_id}")
        
        # Generate report based on format
        if format.lower() == "pdf":
            try:
                logger.info("Generating PDF report")
                # Generate PDF using the forensic report format
                report_path = save_pdf_report(scan_data, scan_id)
                
                # Verify the file was created and is not empty
                if not os.path.exists(report_path):
                    raise Exception(f"PDF file was not created at {report_path}")
                
                file_size = os.path.getsize(report_path)
                if file_size == 0:
                    raise Exception(f"PDF file is empty: {report_path}")
                
                logger.info(f"PDF file created successfully: {report_path} (size: {file_size} bytes)")
                
                # Read the PDF file and return it
                with open(report_path, 'rb') as f:
                    pdf_content = f.read()
                
                logger.info(f"Successfully generated PDF report: {report_path}")
                return Response(
                    content=pdf_content,
                    media_type="application/pdf",
                    headers={
                        "Content-Disposition": f"attachment; filename=forensic_report_{scan_id}.pdf",
                        "Content-Length": str(len(pdf_content)),
                        "X-Content-Type-Options": "nosniff"
                    }
                )
            except Exception as pdf_error:
                logger.error(f"PDF generation failed, falling back to JSON: {pdf_error}", exc_info=True)
                # Fallback to JSON format
                forensic_report = convert_scan_to_forensic_report_format(scan_data)
                return JSONResponse(content=forensic_report)
        else:
            # Return JSON format (forensic report structure)
            logger.info("Generating JSON report")
            forensic_report = convert_scan_to_forensic_report_format(scan_data)
            return JSONResponse(content=forensic_report)
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to generate report: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")

@app.post("/v1/report/generate")
async def generate_report(request: ReportGenerationRequest):
    """POST /v1/report/generate - Generate forensic report with advanced options"""
    try:
        logger.info(f"Generating advanced report for scan: {request.scan_id}")
        
        # Load from data store
        store = load_data_store()
        
        # Find the scan
        scan_data = None
        for entry in store:
            # Check at the top level first
            if entry.get("scan_id") == request.scan_id:
                scan_data = entry
                break
            # Check in the result object
            result = entry.get("result", {})
            if isinstance(result, dict) and result.get("scan_id") == request.scan_id:
                scan_data = entry
                break
        
        if not scan_data:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        # Generate forensic report
        forensic_report = convert_scan_to_forensic_report_format(scan_data)
        
        # Handle different formats
        if request.format.lower() == "pdf":
            # Generate PDF report
            report_path = save_pdf_report(scan_data, request.scan_id)
            
            # Read the PDF file and return it
            with open(report_path, 'rb') as f:
                pdf_content = f.read()
            
            return Response(
                content=pdf_content,
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename=forensic_report_{request.scan_id}.pdf"}
            )
        elif request.format.lower() == "csv":
            # Generate CSV report (IOCs only)
            import csv
            import io
            
            # Extract IOCs
            iocs = forensic_report.get('ioc_remediation', {}).get('iocs', [])
            
            # Create CSV
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(['Indicator', 'Type', 'Description'])
            
            # Add some mock IOC data for demonstration
            writer.writerow(['example.com', 'domain', 'Suspicious domain'])
            writer.writerow(['192.168.1.100', 'ip', 'Malicious IP address'])
            writer.writerow(['http://bit.ly/malicious', 'url', 'Shortened malicious URL'])
            
            # Add actual IOCs if available
            for ioc in iocs:
                writer.writerow([ioc, 'extracted', 'Extracted from analysis'])
            
            # Return CSV
            csv_content = output.getvalue()
            output.close()
            
            return Response(
                content=csv_content,
                media_type="text/csv",
                headers={"Content-Disposition": f"attachment; filename=iocs_{request.scan_id}.csv"}
            )
        else:
            # Return JSON format
            return JSONResponse(content=forensic_report)
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to generate advanced report: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")

@app.get("/v1/report/generate")
async def generate_report_get(format: str = "json", url: str = ""):
    """GET /v1/report/generate - Generate forensic report with advanced options via GET"""
    try:
        logger.info(f"Generating advanced report via GET for URL: {url} in format: {format}")
        
        if not url:
            raise HTTPException(status_code=400, detail="URL parameter is required")
        
        # Create a mock scan entry for pattern-based blocks
        import hashlib
        from datetime import datetime
        
        scan_id = hashlib.sha256(f"{url}_{datetime.now().isoformat()}".encode()).hexdigest()[:16]
        
        # Create mock scan data
        scan_data = {
            "url": url,
            "scan_id": scan_id,
            "result": {
                "scan_id": scan_id,
                "url": url,
                "risk_score": 35,  # Default score for pattern blocks
                "verdict": "malicious",
                "final_verdict": "malicious",
                "summary_short": "Pattern-based block",
                "reasons": ["Pattern match"],
                "timestamp": datetime.now().isoformat()
            },
            "analysis_type": "pattern-block",
            "timestamp": datetime.now().isoformat()
        }
        
        # Generate forensic report
        forensic_report = convert_scan_to_forensic_report_format(scan_data)
        
        # Handle different formats
        if format.lower() == "pdf":
            # Generate PDF report
            report_path = save_pdf_report(scan_data, scan_id)
            
            # Read the PDF file and return it
            with open(report_path, 'rb') as f:
                pdf_content = f.read()
            
            return Response(
                content=pdf_content,
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename=forensic_report_{scan_id}.pdf"}
            )
        else:
            # Return JSON format
            return JSONResponse(content=forensic_report)
            
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to generate advanced report: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")

@app.post("/v1/override/{scan_id}")
async def override_scan(scan_id: str, request: OverrideRequest):
    """POST /v1/override/{scan_id} - Record user override"""
    try:
        logger.info(f"Recording override for scan: {scan_id} with action: {request.action}")
        
        # In a real implementation, this would record the override
        # For now, we'll just return success
        return {"status": "success", "message": f"Override recorded for scan {scan_id}"}
    except Exception as e:
        logger.error(f"Failed to record override: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to record override: {str(e)}")