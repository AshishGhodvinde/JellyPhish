# 🪼 JellyPhish

**Real-Time AI/ML Phishing Detection & Prevention System**

A comprehensive, demo-ready system combining machine learning, Chrome extension technology, and advanced threat detection to protect users from phishing attacks in real-time.

## ✅ System Status: **FULLY OPERATIONAL**

Your JellyPhish system has been successfully set up and tested. All components are working properly:

- ✅ Backend API running on `http://localhost:8000`
- ✅ Chrome Extension ready for installation
- ✅ AI/ML models loaded (with fallback support)
- ✅ All dependencies resolved
- ✅ System validated and tested

## 🚀 Quick Start Guide

### Prerequisites
- Python 3.10+ ✅ 
- Chrome/Chromium browser ✅
- Git ✅

### Step 1: Start Backend (2 minutes)
```powershell
# Navigate to project directory
cd a:\Programming\Projects\JellyPhish

# Activate virtual environment (if not already active)
.\venv\Scripts\Activate.ps1

# Start the backend server
python .\backend\app.py
```

**Expected Output:**
```
INFO:     Uvicorn running on http://0.0.0.0:8000
INFO:     Application startup complete.
```

Backend will be available at: `http://localhost:8000`  
API Documentation: `http://localhost:8000/docs`

### Step 2: Install Chrome Extension (2 minutes)
1. Open Google Chrome
2. Navigate to `chrome://extensions/`
3. Enable **"Developer mode"** (toggle in top-right corner)
4. Click **"Load unpacked"**
5. Select folder: `a:\Programming\Projects\JellyPhish\extension`
6. The 🪼 JellyPhish icon should appear in your toolbar

### Step 3: Test the System (1 minute)
1. Click the JellyPhish extension icon
2. **Test Safe URL**: Enter `https://www.google.com` → Should show **low risk score**
3. **Test Malicious URL**: Enter `http://secure-bank-verify.tk/login` → Should show **high risk score**
4. Try the **"Scan Page"** feature on any website

**🎉 System is ready for demonstration!**

## 🔧 Environment Variables

To enable real threat intelligence services, set these environment variables:

```
PHISHTANK_KEY=your_phishtank_api_key
VIRUSTOTAL_KEY=your_virustotal_api_key
```

Create a `.env` file in the project root directory with your API keys for enhanced detection capabilities.

## 📁 Project Structure

```
JellyPhish/
├─ extension/                    # Chrome Extension (Manifest v3) ✅
│  ├─ manifest.json            # Extension configuration
│  ├─ background.js            # Service worker (Manifest v3 compatible)
│  ├─ popup.html               # Extension popup UI
│  └─ popup.js                 # Popup interaction logic
├─ backend/                     # FastAPI Backend ✅
│  ├─ app.py                   # Main API server
│  ├─ requirements.txt         # Python dependencies
│  ├─ features/
│  │  └─ url_features.py        # URL feature extraction (22 features)
│  ├─ models/
│  │  ├─ xgb_model.py           # XGBoost model (with fallback)
│  │  └─ nlp_model.py           # NLP text analysis
│  └─ services/                # Advanced analysis services
│     ├─ threat_intel.py        # Threat intelligence integration
│     ├─ advanced_url_analyzer.py
│     ├─ deep_url_analyzer.py   # Deep URL analysis pipeline
│     └─ comprehensive_logger.py
├─ ml_models/
│  ├─ train_url_model.py       # URL model training script
│  └─ train_text_model.py      # Text model training script  
├─ data/
│  ├─ sample_urls.csv          # Training dataset
│  └─ sample_urls_for_scan.csv # Test URLs for deep scanning
└─ README.md                   # This comprehensive guide
```

## 🛡️ Core Features

### 1. Advanced Multi-Layer Detection
- **URL Analysis**: 22+ engineered features including entropy, domain age, suspicious TLDs
- **Content Analysis**: NLP-based text analysis with phishing keyword detection  
- **Threat Intelligence**: **Real integration with PhishTank and VirusTotal APIs** (previously mock)
- **Behavioral Analysis**: User interaction patterns and suspicious form detection
- **Fusion Analysis**: Weighted combination of all detection methods
- **Deep Analysis**: Comprehensive security checks including SSL, WHOIS, DNS, and more

### 2. Real-Time Browser Protection
- **Link Interception**: Analyzes URLs before navigation
- **Form Protection**: Detects suspicious login/payment forms
- **Dynamic Content**: Monitors SPA route changes and AJAX requests
- **Visual Warnings**: Color-coded risk indicators and blocking overlays

### 3. Chrome Extension Features
- **Manifest v3 Compatible**: Modern Chrome extension architecture
- **Service Worker**: Background threat monitoring
- **Real-Time UI**: Risk scores with professional interface
- **User Controls**: Configurable protection levels and settings
- **History Tracking**: Analysis results storage and review
- **Report Download**: Export detailed security reports in JSON or PDF format

### 4. Advanced Analysis Services
- **Graph ML**: Infrastructure clustering and relationship analysis
- **Comprehensive Logging**: Detailed audit trails and analytics
- **Batch Processing**: Multiple URL analysis for webpage scanning
- **API Integration**: RESTful endpoints for external systems
- **Deep URL Analysis**: Comprehensive security pipeline with 10+ security checks
- **Report Generation**: Detailed security reports with integrity verification

## 🔗 API Endpoints

**Base URL**: `http://localhost:8000`

| Endpoint | Method | Description | Status |
|----------|--------|-------------|--------|
| `/health` | GET | System health check | ✅ |
| `/analyze_url` | POST | Analyze single URL | ✅ |
| `/analyze_text` | POST | Analyze text content | ✅ |
| `/analyze_url_deep` | POST | Deep URL analysis with comprehensive checks | ✅ |
| `/fusion` | POST | Combined URL + text analysis | ✅ |
| `/analyze_batch` | POST | Analyze multiple URLs | ✅ |
| `/comprehensive_analysis` | POST | Full security analysis | ✅ |
| `/interstitial_check` | POST | Quick threat check | ✅ |
| `/download_report/{scan_id}` | GET | Download security report (JSON/PDF) | ✅ |
| `/log_result` | POST | Store analysis results | ✅ |
| `/stats` | GET | System statistics | ✅ |
| `/blockchain_record` | POST | Mock blockchain recording | ✅ |

### API Testing Examples

```powershell
# Test system health
Invoke-RestMethod -Uri "http://localhost:8000/health" -Method GET

# Test URL analysis
$body = @{ url = "https://www.google.com" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/analyze_url" -Method POST -Body $body -ContentType "application/json"

# Test suspicious URL
$body = @{ url = "http://secure-bank-verify.tk/login" } | ConvertTo-Json  
Invoke-RestMethod -Uri "http://localhost:8000/analyze_url" -Method POST -Body $body -ContentType "application/json"

# Test deep URL analysis
$body = @{ url = "https://www.google.com" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost:8000/analyze_url_deep" -Method POST -Body $body -ContentType "application/json"

# Download latest report in JSON format
Invoke-RestMethod -Uri "http://localhost:8000/download_report/latest?format=json" -Method GET

# Download latest report in PDF format
Invoke-RestMethod -Uri "http://localhost:8000/download_report/latest?format=pdf" -Method GET
```

## 🎯 Demo Scenarios

### Scenario 1: URL Risk Detection
1. Open extension popup
2. Enter: `http://secure-bank-login-verify.tk`
3. **Expected Result**: High risk score (70-90+), reasons: suspicious TLD, phishing keywords

### Scenario 2: Safe Website Verification  
1. Enter: `https://www.google.com`
2. **Expected Result**: Low risk score (0-30), verdict: "safe"

### Scenario 3: Text Content Analysis
1. Click "Scan Page" on any webpage
2. **Expected Result**: Content analysis for phishing indicators, keyword detection

### Scenario 4: Batch URL Analysis
1. Navigate to a page with multiple links
2. Extension automatically scans all links
3. **Expected Result**: Risk assessment for each URL found

### Scenario 5: Deep URL Analysis
1. Use the `/analyze_url_deep` endpoint for comprehensive security checks
2. **Expected Result**: Detailed analysis including SSL, WHOIS, DNS, and threat intelligence

### Scenario 6: Report Download
1. Perform any analysis
2. Click "Download Report" in the extension
3. Choose format (JSON/PDF)
4. **Expected Result**: Detailed security report with integrity verification

## 🔒 Security & Privacy Features

### PII Redaction
All text content is automatically redacted to protect personal information:
- Email addresses
- Phone numbers
- Credit card numbers
- Social security numbers

### Secure Report Generation
- SHA256 hash verification for report integrity
- Digital signature for authenticity (mock implementation)
- No sensitive data sent to external services

### Privacy Controls
- Local processing by default
- Optional threat intelligence integration
- No data collection without explicit consent

## ⚙️ Deep Analysis Pipeline

The deep URL analysis pipeline performs comprehensive security checks:

1. **URL Canonicalization**: Standardize URL format
2. **URL Heuristics**: Length, entropy, token count, digit ratio, subdomain analysis
3. **DNS Resolution**: A/CNAME records with fallback to socket resolution
4. **Redirect Tracking**: Full redirect chain analysis
5. **SSL Certificate Analysis**: Issuer, validity, self-signed detection
6. **WHOIS Lookup**: Domain age and registration information
7. **GeoIP Lookup**: Geographic location data (when available)
8. **Threat Intelligence**: PhishTank and VirusTotal checks
9. **DOM Analysis**: Form detection, base64 images, text content
10. **Graph Features**: Infrastructure relationship analysis
11. **NLP Analysis**: Text-based phishing detection

## 📊 Report Features

### JSON Reports
- Complete analysis data
- Risk scores and explanations
- Integrity verification (SHA256 hash + digital signature)
- Structured format for programmatic processing

### PDF Reports
- Professional formatted security analysis
- Executive summary with key findings
- Detailed technical analysis
- Report integrity verification section

## 🧪 Testing & Validation

### Sample URLs
The system includes 60+ sample URLs for testing:
- 30 legitimate websites
- 30 phishing/malicious URLs

File: `data/sample_urls_for_scan.csv`

### Test Commands
```bash
# Start backend server
python backend/app.py

# Test deep analysis endpoint
curl -X POST "http://localhost:8000/analyze_url_deep" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://www.google.com"}'

# Download latest report
curl -X GET "http://localhost:8000/download_report/latest?format=json" \
  -o report.json

# Download PDF report
curl -X GET "http://localhost:8000/download_report/latest?format=pdf" \
  -o report.pdf
```

## 🚀 Future Enhancements

### Blockchain Integration
- Permanent threat recording
- Decentralized threat intelligence sharing
- Immutable audit trails

### Deep Sandboxing
- JavaScript execution analysis
- Behavioral analysis in isolated environments
- Advanced malware detection

### Advanced Threat Intelligence
- Integration with additional threat feeds
- Real-time threat updates
- Collaborative threat detection

## API Key Configuration

### Required API Keys

JellyPhish uses external threat intelligence services to enhance phishing detection capabilities. To use these services, you need to obtain API keys from the respective providers.

### 1. VirusTotal API Key

- **Purpose**: URL and domain reputation checking
- **Provider**: [VirusTotal](https://www.virustotal.com/)
- **How to get**: 
  1. Sign up for a free account at https://www.virustotal.com/
  2. Navigate to your profile settings
  3. Find your API key in the "API key" section

### 2. PhishTank API Key

- **Purpose**: Phishing URL database lookup
- **Provider**: [PhishTank](https://www.phishtank.com/)
- **How to get**:
  1. Sign up for a free account at https://www.phishtank.com/
  2. Navigate to the developer info page: https://www.phishtank.com/developer_info.php
  3. Register your application to get an API key

### 3. Gemini API Key (Optional)

- **Purpose**: Generate user-friendly explanations for why websites are flagged
- **Provider**: [Google AI Studio](https://aistudio.google.com/)
- **How to get**:
  1. Sign up for Google AI Studio
  2. Create an API key in the API keys section

### Configuration

#### Step 1: Create .env file

Copy the [.env.example](.env.example) file to create a new file named `.env`:

```bash
cp .env.example .env
```

#### Step 2: Add your API keys

Edit the `.env` file and replace the placeholder values with your actual API keys:

```env
# VirusTotal API Key
VIRUSTOTAL_API_KEY=your_actual_virustotal_api_key_here

# PhishTank API Key
PHISHTANK_API_KEY=your_actual_phishtank_api_key_here

# Gemini API Key (Optional)
GEMINI_API_KEY=your_actual_gemini_api_key_here

# Set to False to disable real API calls (for testing)
USE_REAL_APIS=True
```

#### Step 3: Restart the application

After configuring your API keys, restart the JellyPhish backend service for the changes to take effect:

```bash
cd backend
python app.py
```

## Dependencies

The system uses the following libraries for PDF generation:
- `weasyprint` (preferred)
- `reportlab` (fallback)

If neither is available, reports will be generated as JSON files.

## Running Tests

To run the report download tests:

```bash
python backend/run_report_test.py
```

This script will:
1. Test JSON report download
2. Test PDF report download
3. Test latest report download
4. Verify report content and file sizes.