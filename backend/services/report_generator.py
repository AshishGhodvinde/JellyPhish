"""
Report Generator Service for JellyPhish
Handles PDF report generation from scan results
"""

import os
import json
import hashlib
import hmac
import base64
import logging
import re
from typing import Dict, Any, Optional, List
from datetime import datetime
from pathlib import Path
import yaml
import uuid

logger = logging.getLogger(__name__)

# Reports directory
REPORTS_DIR = Path(__file__).parent.parent / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

# Load configuration
CONFIG_PATH = Path(__file__).parent.parent / "config.yaml"
try:
    with open(CONFIG_PATH, 'r') as f:
        CONFIG = yaml.safe_load(f)
except Exception as e:
    logger.warning(f"Could not load config.yaml, using defaults: {e}")
    CONFIG = {
        "test_weights": {
            "virustotal_aggregate": 30,
            "openphish": 20,
            "phishtank": 20,
            "domain_age": 10,
            "ssl_issues": 10,
            "url_heuristics": 15,
            "ml_model_url": 25,
            "ml_model_text": 15,
            "visual_similarity": 20,
            "sandbox_behaviour": 40
        },
        "domain_age_threshold_days": 30,
        "url_heuristics_threshold": 50,
        "ml_model_threshold": 0.7,
        "visual_similarity_threshold": 0.7,
        "ssl_expiration_threshold_days": 7
    }

# Import the forensic report generator
from .forensic_report_generator import generate_forensic_report, get_test_weight, is_test_triggered, calculate_test_contribution, get_short_reason, get_gemini_explanation

def redact_pii(text: str) -> tuple[str, List[Dict[str, str]]]:
    """
    Redact PII from text content
    
    Args:
        text: Text to redact
        
    Returns:
        Tuple of (redacted_text, list of redacted fields)
    """
    if not text:
        return text, []
    
    redacted_fields = []
    
    # Email addresses
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    def redact_email(match):
        email = match.group()
        parts = email.split('@')
        if len(parts) == 2:
            local, domain = parts
            redacted_fields.append({"field": "email", "type": "email"})
            return f"{local[:2]}***@***.{domain.split('.')[-1]}"
        return "***@***.***"
    
    text = re.sub(email_pattern, redact_email, text)
    
    # Phone numbers (various formats)
    phone_patterns = [
        r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
        r'\b\(\d{3}\)\s*\d{3}[-.]?\d{4}\b',
        r'\b\d{3}\s\d{3}\s\d{4}\b'
    ]
    
    def redact_phone(match):
        redacted_fields.append({"field": "phone", "type": "phone"})
        return "***-***-****"
    
    for pattern in phone_patterns:
        text = re.sub(pattern, redact_phone, text)
    
    # Credit card numbers (simplified)
    cc_pattern = r'\b(?:\d{4}[-\s]?){3}\d{4}\b'
    def redact_cc(match):
        cc = match.group()
        redacted_fields.append({"field": "credit_card", "type": "credit_card"})
        # Show only last 4 digits
        digits_only = re.sub(r'[^\d]', '', cc)
        if len(digits_only) >= 4:
            return f"****-****-****-{digits_only[-4:]}"
        return "****-****-****-****"
    
    text = re.sub(cc_pattern, redact_cc, text)
    
    # Social security numbers
    ssn_pattern = r'\b\d{3}-\d{2}-\d{4}\b'
    def redact_ssn(match):
        redacted_fields.append({"field": "ssn", "type": "ssn"})
        return "***-**-****"
    
    text = re.sub(ssn_pattern, redact_ssn, text)
    
    return text, redacted_fields

def generate_mock_signature(data: str, secret: Optional[str] = None) -> str:
    """
    Generate a mock signature for report integrity
    
    Args:
        data: Data to sign
        secret: Secret key (from env or default)
        
    Returns:
        HMAC signature
    """
    if secret is None:
        secret = os.getenv('REPORT_SECRET', 'JellyPhishTestSecret')
    
    signature = hmac.new(secret.encode(), data.encode(), hashlib.sha256).hexdigest()
    return f"mock_signature_{signature[:32]}"

def canonicalize_json(data: Dict[str, Any]) -> str:
    """
    Canonicalize JSON data for hashing
    
    Args:
        data: JSON data to canonicalize
        
    Returns:
        Canonicalized JSON string
    """
    return json.dumps(data, sort_keys=True, separators=(',', ':'))

def generate_report_hash(report_data: Dict[str, Any]) -> str:
    """
    Generate SHA256 hash of report data
    
    Args:
        report_data: Report data to hash
        
    Returns:
        SHA256 hash hex string
    """
    canonical_json = canonicalize_json(report_data)
    return hashlib.sha256(canonical_json.encode()).hexdigest()

# Check for PDF generation libraries
HAS_WEASYPRINT = False
HAS_REPORTLAB = False
PDF_LIBRARY = None

# Try to import weasyprint
try:
    import weasyprint  # type: ignore
    HAS_WEASYPRINT = True
    PDF_LIBRARY = "weasyprint"
except ImportError:
    weasyprint = None
    HAS_WEASYPRINT = False
    PDF_LIBRARY = None

# Try to import reportlab if weasyprint is not available
if not HAS_WEASYPRINT:
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib import colors
        HAS_REPORTLAB = True
        PDF_LIBRARY = "reportlab"
    except ImportError:
        HAS_REPORTLAB = False
        PDF_LIBRARY = None

def convert_scan_to_forensic_report_format(scan_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert raw scan data to forensic report format using the forensic report generator
    """
    # Handle inconsistent data structure in data store - use the same logic as forensic report generator
    result_data = scan_data
    url = 'unknown'
    scan_id = 'unknown'
    timestamp = datetime.now().isoformat()
    
    # Try to extract data from various possible structures
    if isinstance(scan_data, dict):
        # Get scan_id from top level or nested levels
        scan_id = (scan_data.get('scan_id') or 
                  scan_data.get('result', {}).get('scan_id') or
                  scan_data.get('result', {}).get('result', {}).get('scan_id', 'unknown'))
        
        # Get timestamp
        timestamp = (scan_data.get('timestamp') or 
                    scan_data.get('result', {}).get('timestamp') or
                    datetime.now().isoformat())
        
        # Get URL from various possible locations
        url = (scan_data.get('url') or 
              scan_data.get('result', {}).get('url') or
              scan_data.get('result', {}).get('result', {}).get('url', 'unknown'))
        
        # Get the actual result data
        if 'result' in scan_data:
            if isinstance(scan_data['result'], dict):
                if 'result' in scan_data['result'] and isinstance(scan_data['result']['result'], dict):
                    result_data = scan_data['result']['result']
                else:
                    result_data = scan_data['result']
            else:
                result_data = scan_data
    
    # Create a properly structured data object for the forensic report generator
    structured_data = {
        'scan_id': scan_id,
        'timestamp': timestamp,
        'url': url,
        'result': result_data
    }
    
    return generate_forensic_report(structured_data)

def generate_html_template(report_data: Dict[str, Any]) -> str:
    """
    Generate HTML template for PDF report following the forensic report structure
    
    Args:
        report_data: Report data to render
        
    Returns:
        HTML string
    """
    # Extract key information
    url = report_data.get('url', 'N/A')
    risk_score = report_data.get('risk_score', 0)
    verdict = report_data.get('final_verdict', 'unknown')
    timestamp = report_data.get('generated_timestamp', 'N/A')
    scan_id = report_data.get('report_id', 'N/A')
    top_explanation = report_data.get('top_explanation', '')
    domain = report_data.get('domain', 'N/A')
    
    # Determine risk level and color
    if risk_score >= 75:
        risk_level = "HIGH"
        risk_color = "#f44336"  # Red
        verdict_text = "MALICIOUS"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
        risk_color = "#ff9800"  # Orange
        verdict_text = "SUSPICIOUS"
    else:
        risk_level = "LOW"
        risk_color = "#4caf50"  # Green
        verdict_text = "SAFE"
    
    # Generate HTML
    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>JellyPhish Forensic Security Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                margin: 20px;
                line-height: 1.4;
            }}
            .header {{
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 20px;
                border-radius: 8px;
                text-align: center;
                margin-bottom: 20px;
            }}
            .verdict-box {{
                background-color: {risk_color};
                color: white;
                padding: 15px;
                border-radius: 5px;
                text-align: center;
                font-weight: bold;
                margin: 15px 0;
                font-size: 18px;
            }}
            .summary-table {{
                width: 100%;
                border-collapse: collapse;
                margin: 15px 0;
            }}
            .summary-table td {{
                padding: 10px;
                border: 1px solid #ddd;
            }}
            .summary-table tr:nth-child(even) {{
                background-color: #f9f9f9;
            }}
            .section {{
                margin: 25px 0;
                padding: 20px;
                border: 1px solid #eee;
                border-radius: 5px;
                background-color: #fafafa;
            }}
            .section h2 {{
                color: #333;
                border-bottom: 2px solid #667eea;
                padding-bottom: 10px;
                margin-top: 0;
            }}
            .test-item {{
                background: #f9f9f9;
                padding: 15px;
                margin: 10px 0;
                border-radius: 5px;
                border-left: 4px solid {risk_color};
            }}
            .test-item h3 {{
                margin-top: 0;
                color: #555;
            }}
            .contribution-bar {{
                height: 20px;
                background-color: #e0e0e0;
                border-radius: 10px;
                margin: 10px 0;
                overflow: hidden;
            }}
            .contribution-fill {{
                height: 100%;
                background-color: {risk_color};
                width: {min(100, max(10, risk_score))}%;
                border-radius: 10px;
            }}
            .footer {{
                text-align: center;
                margin-top: 30px;
                padding-top: 15px;
                border-top: 1px solid #eee;
                color: #666;
                font-size: 12px;
            }}
            .tech-details {{
                background: #f5f5f5;
                padding: 15px;
                border-radius: 5px;
                margin: 15px 0;
            }}
            .tech-details h4 {{
                margin: 5px 0;
                color: #555;
            }}
            .explanation-box {{
                background: #e3f2fd;
                padding: 15px;
                border-radius: 5px;
                border-left: 4px solid #2196f3;
                margin: 15px 0;
            }}
            .ioc-list {{
                background: #fff3e0;
                padding: 15px;
                border-radius: 5px;
                margin: 15px 0;
                border-left: 4px solid #ff9800;
            }}
        </style>
    </head>
    <body>
        <div class="header">
            <h1>🪼 JellyPhish Forensic Security Analysis Report</h1>
            <p>Generated: {timestamp}</p>
        </div>
        
        <div class="verdict-box">
            <h2>{verdict_text} (Risk Level: {risk_level})</h2>
            <p>Risk Score: {risk_score}/100</p>
        </div>
        
        <div class="section">
            <h2>Executive Summary</h2>
            <table class="summary-table">
                <tr>
                    <td><strong>Report ID:</strong></td>
                    <td>{scan_id}</td>
                </tr>
                <tr>
                    <td><strong>URL:</strong></td>
                    <td>{url}</td>
                </tr>
                <tr>
                    <td><strong>Domain:</strong></td>
                    <td>{domain}</td>
                </tr>
                <tr>
                    <td><strong>Verdict:</strong></td>
                    <td>{verdict_text}</td>
                </tr>
                <tr>
                    <td><strong>Risk Score:</strong></td>
                    <td>{risk_score}/100</td>
                </tr>
                <tr>
                    <td><strong>Analysis Timestamp:</strong></td>
                    <td>{timestamp}</td>
                </tr>
            </table>
        </div>
        
        {f'''
        <div class="section">
            <h2>Security Analysis Explanation</h2>
            <div class="explanation-box">
                <p>{top_explanation}</p>
            </div>
        </div>
        ''' if top_explanation else ''}
        
        <div class="section">
            <h2>Top Contributing Security Tests</h2>
            <p>These are the key security tests that contributed most to the final risk score:</p>
    """
    
    # Add top contributing tests with visual contribution indicators
    top_tests = report_data.get('top_contributing_tests', [])
    if top_tests:
        for i, test in enumerate(top_tests[:10]):  # Top 10 tests
            contribution_percentage = min(100, max(10, int((test['contribution'] / 50) * 100)))  # Scale for visualization
            html += f"""
            <div class="test-item">
                <h3>Test {i+1}: {test['test_name']}</h3>
                <p><strong>Reason:</strong> {test['short_reason']}</p>
                <p><strong>Contribution Score:</strong> {test['contribution']}</p>
                <div class="contribution-bar">
                    <div class="contribution-fill" style="width: {contribution_percentage}%"></div>
                </div>
            </div>
            """
    else:
        html += "<p>No specific tests triggered.</p>"
    
    # Add detailed test results
    html += """
        </div>
        
        <div class="section">
            <h2>Detailed Test Results</h2>
            <p>Complete results from all security tests performed:</p>
    """
    
    # Group tests by type
    test_results = report_data.get('test_results', [])
    test_groups = {}
    for test in test_results:
        test_type = test.get('type', 'other')
        if test_type not in test_groups:
            test_groups[test_type] = []
        test_groups[test_type].append(test)
    
    for test_type, tests in test_groups.items():
        html += f"<h3>{test_type.replace('_', ' ').title()} Tests</h3>"
        for test in tests:
            status = test.get('status', 'unknown')
            status_color = "#4caf50" if status == "ok" else "#f44336" if status == "triggered" else "#9e9e9e"
            html += f"""
            <div class="tech-details">
                <h4>{test['test_name']} <span style="color: {status_color};">[{status.upper()}]</span></h4>
                <div style="margin-left: 15px;">
            """
            
            # Add details
            details = test.get('details', {})
            if details:
                for key, value in details.items():
                    if isinstance(value, (str, int, float, bool)):
                        html += f"<p><strong>{key.replace('_', ' ').title()}:</strong> {value}</p>"
                    elif isinstance(value, list) and len(value) > 0:
                        if len(value) <= 5:
                            html += f"<p><strong>{key.replace('_', ' ').title()}:</strong> {', '.join(str(v) for v in value)}</p>"
                        else:
                            html += f"<p><strong>{key.replace('_', ' ').title()}:</strong> {len(value)} items (showing first 5): {', '.join(str(v) for v in value[:5])}</p>"
            
            html += """
                </div>
            </div>
            """
    
    # Add IOCs and Remediation
    iocs = report_data.get('ioc_remediation', {}).get('iocs', [])
    remediation_actions = report_data.get('ioc_remediation', {}).get('remediation_actions', [])
    severity = report_data.get('ioc_remediation', {}).get('recommended_severity', 'Low')
    
    html += f"""
        </div>
        
        <div class="section">
            <h2>Indicators of Compromise (IOCs) & Remediation</h2>
            <p><strong>Recommended Severity:</strong> {severity}</p>
    """
    
    if iocs:
        html += """
            <div class="ioc-list">
                <h3>Indicators of Compromise</h3>
        """
        for ioc in iocs:
            html += f"<p>• {ioc}</p>"
        html += "</div>"
    
    if remediation_actions:
        html += """
            <div class="ioc-list">
                <h3>Recommended Remediation Actions</h3>
        """
        for action in remediation_actions:
            html += f"<p>• {action}</p>"
        html += "</div>"
    
    html += """
        </div>
        
        <div class="section">
            <h2>Raw Forensic Data</h2>
            <p>Technical data collected during analysis:</p>
    """
    
    # Add raw forensic data
    raw_forensics = report_data.get('raw_forensics', {})
    if raw_forensics:
        for key, value in raw_forensics.items():
            if isinstance(value, (str, int, float, bool)) and value:
                html += f"<p><strong>{key.replace('_', ' ').title()}:</strong> {value}</p>"
            elif isinstance(value, list) and len(value) > 0:
                if len(value) <= 3:
                    html += f"<p><strong>{key.replace('_', ' ').title()}:</strong> {', '.join(str(v) for v in value)}</p>"
                else:
                    html += f"<p><strong>{key.replace('_', ' ').title()}:</strong> {len(value)} items (showing first 3): {', '.join(str(v) for v in value[:3])}</p>"
            elif isinstance(value, dict) and value:
                html += f"<p><strong>{key.replace('_', ' ').title()}:</strong></p>"
                html += "<div style='margin-left: 20px;'>"
                for sub_key, sub_value in value.items():
                    if isinstance(sub_value, (str, int, float, bool)):
                        html += f"<p><strong>{sub_key.replace('_', ' ').title()}:</strong> {sub_value}</p>"
                    elif isinstance(sub_value, list) and len(sub_value) > 0:
                        html += f"<p><strong>{sub_key.replace('_', ' ').title()}:</strong> {', '.join(str(v) for v in sub_value[:3])}</p>"
                html += "</div>"
    
    html += """
        </div>
        
        <div class="footer">
            <p>Report generated by JellyPhish AI/ML Phishing Detection System</p>
            <p>This report provides a detailed forensic analysis of security threats detected on the analyzed URL.</p>
            <p>For more information visit: https://github.com/jellyphish</p>
        </div>
    </body>
    </html>
    """
    
    return html

def save_pdf_report(report_data: Dict[str, Any], scan_id: str) -> str:
    """
    Save PDF report to file using the forensic report format
    
    Args:
        report_data: Report data to save
        scan_id: Scan ID for filename
        
    Returns:
        Path to saved report file
    """
    try:
        # Use the forensic report format
        forensic_report = convert_scan_to_forensic_report_format(report_data)
        html_content = generate_html_template(forensic_report)
        report_path = REPORTS_DIR / f"forensic_report_{scan_id}.pdf"
        
        # Log the report generation process
        logger.info(f"Generating PDF report for scan_id: {scan_id}")
        logger.info(f"Report path: {report_path}")
        
        try:
            if HAS_WEASYPRINT and weasyprint is not None:
                # Use weasyprint if available
                logger.info("Using WeasyPrint for PDF generation")
                html_doc = weasyprint.HTML(string=html_content)
                html_doc.write_pdf(report_path)
            elif HAS_REPORTLAB:
                # Fallback to reportlab
                logger.info("Using ReportLab for PDF generation")
                from io import BytesIO
                
                # Import reportlab components
                from reportlab.lib.pagesizes import letter
                from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
                from reportlab.lib.styles import getSampleStyleSheet
                from reportlab.lib import colors
                
                # Create PDF document
                buffer = BytesIO()
                doc = SimpleDocTemplate(buffer, pagesize=letter)
                styles = getSampleStyleSheet()
                story = []
                
                # Title
                title = Paragraph("JellyPhish Forensic Security Analysis Report", styles['Title'])
                story.append(title)
                story.append(Spacer(1, 12))
                
                # Executive Summary
                summary_title = Paragraph("Executive Summary", styles['Heading2'])
                story.append(summary_title)
                
                # Extract key information
                url = forensic_report.get('url', 'N/A')
                risk_score = forensic_report.get('risk_score', 0)
                verdict = forensic_report.get('final_verdict', 'unknown')
                report_id = forensic_report.get('report_id', 'N/A')
                timestamp = forensic_report.get('generated_timestamp', 'N/A')
                top_explanation = forensic_report.get('top_explanation', '')
                domain = forensic_report.get('domain', 'N/A')
                
                # Summary table
                summary_data = [
                    ['Field', 'Value'],
                    ['Report ID', report_id],
                    ['URL', url],
                    ['Domain', domain],
                    ['Risk Score', f"{risk_score}/100"],
                    ['Verdict', verdict.upper()],
                    ['Timestamp', timestamp]
                ]
                
                summary_table = Table(summary_data)
                summary_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 14),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                
                story.append(summary_table)
                story.append(Spacer(1, 12))
                
                # Gemini explanation if available
                if top_explanation:
                    gemini_title = Paragraph("Why This Website Was Flagged", styles['Heading2'])
                    story.append(gemini_title)
                    gemini_para = Paragraph(top_explanation, styles['Normal'])
                    story.append(gemini_para)
                    story.append(Spacer(1, 12))
                
                # Top Contributing Tests
                top_tests_title = Paragraph("Top Contributing Security Tests", styles['Heading2'])
                story.append(top_tests_title)
                
                top_tests = forensic_report.get('top_contributing_tests', [])
                if top_tests:
                    for i, test in enumerate(top_tests[:10]):  # Top 10 tests
                        test_text = f"{i+1}. {test['test_name']} (Contribution: {test['contribution']}) - {test['short_reason']}"
                        test_para = Paragraph(test_text, styles['Normal'])
                        story.append(test_para)
                        story.append(Spacer(1, 6))
                else:
                    no_tests = Paragraph("No specific tests triggered.", styles['Normal'])
                    story.append(no_tests)
                
                # Detailed Test Results Section
                detailed_title = Paragraph("Detailed Test Results", styles['Heading2'])
                story.append(detailed_title)
                
                # Group tests by type
                test_results = forensic_report.get('test_results', [])
                test_groups = {}
                for test in test_results:
                    test_type = test.get('type', 'other')
                    if test_type not in test_groups:
                        test_groups[test_type] = []
                    test_groups[test_type].append(test)
                
                for test_type, tests in test_groups.items():
                    type_title = Paragraph(f"{test_type.replace('_', ' ').title()} Tests", styles['Heading3'])
                    story.append(type_title)
                    
                    for test in tests:
                        status = test.get('status', 'unknown')
                        status_text = f"[{status.upper()}]"
                        test_heading = Paragraph(f"{test['test_name']} {status_text}", styles['Normal'])
                        story.append(test_heading)
                        
                        # Add details
                        details = test.get('details', {})
                        if details:
                            for key, value in details.items():
                                if isinstance(value, (str, int, float, bool)):
                                    detail_text = f"<b>{key.replace('_', ' ').title()}:</b> {value}"
                                    detail_para = Paragraph(detail_text, styles['Normal'])
                                    story.append(detail_para)
                                elif isinstance(value, list) and len(value) > 0:
                                    list_text = f"<b>{key.replace('_', ' ').title()}:</b> {', '.join(str(v) for v in value[:5])}"
                                    list_para = Paragraph(list_text, styles['Normal'])
                                    story.append(list_para)
                        
                        story.append(Spacer(1, 6))
                
                # IOCs and Remediation
                ioc_title = Paragraph("Indicators of Compromise & Remediation", styles['Heading2'])
                story.append(ioc_title)
                
                severity = forensic_report.get('ioc_remediation', {}).get('recommended_severity', 'Low')
                severity_para = Paragraph(f"Recommended Severity: {severity}", styles['Normal'])
                story.append(severity_para)
                
                iocs = forensic_report.get('ioc_remediation', {}).get('iocs', [])
                if iocs:
                    ioc_list_title = Paragraph("Indicators of Compromise:", styles['Heading3'])
                    story.append(ioc_list_title)
                    for ioc in iocs:
                        ioc_para = Paragraph(f"• {ioc}", styles['Normal'])
                        story.append(ioc_para)
                
                remediation_actions = forensic_report.get('ioc_remediation', {}).get('remediation_actions', [])
                if remediation_actions:
                    remediation_title = Paragraph("Recommended Remediation Actions:", styles['Heading3'])
                    story.append(remediation_title)
                    for action in remediation_actions:
                        action_para = Paragraph(f"• {action}", styles['Normal'])
                        story.append(action_para)
                
                # Build PDF
                doc.build(story)
                pdf_content = buffer.getvalue()
                buffer.close()
                
                # Save to file
                with open(report_path, 'wb') as f:
                    f.write(pdf_content)
            else:
                # If neither library is available, create a simple text file
                logger.warning("No PDF generation library available, creating JSON file instead")
                text_path = report_path.with_suffix('.json')
                with open(text_path, 'w') as f:
                    json.dump(forensic_report, f, indent=2)
                return str(text_path)
            
            logger.info(f"Successfully saved PDF report to {report_path}")
            return str(report_path)
            
        except Exception as pdf_error:
            logger.error(f"PDF generation failed: {pdf_error}", exc_info=True)
            # Try to create a simple JSON report as fallback
            json_path = report_path.with_suffix('.json')
            try:
                with open(json_path, 'w') as f:
                    json.dump(forensic_report, f, indent=2)
                logger.info(f"Created JSON fallback report at {json_path}")
                return str(json_path)
            except Exception as json_error:
                logger.error(f"JSON fallback also failed: {json_error}", exc_info=True)
                raise Exception(f"Both PDF and JSON report generation failed. PDF error: {pdf_error}, JSON error: {json_error}")
        
    except Exception as e:
        logger.error(f"Failed to generate PDF report: {e}", exc_info=True)
        raise

# Test the functions
if __name__ == "__main__":
    # Test redact_pii function
    test_text = "Contact us at john.doe@example.com or call 555-123-4567. CC: 1234-5678-9012-3456"
    redacted_text, redacted_fields = redact_pii(test_text)
    print(f"Original: {test_text}")
    print(f"Redacted: {redacted_text}")
    print(f"Fields: {redacted_fields}")