# JellyPhish Technical Workflow: End-to-End Phishing Protection System

## Overview

JellyPhish is a comprehensive AI/ML-powered phishing detection system that operates through a Chrome extension frontend and a sophisticated backend analysis pipeline. The system provides real-time protection by analyzing URLs, email content, and web pages to detect and prevent phishing attacks before they can compromise users.

## 1. Frontend (Browser Extension)

### Content Scripts Architecture

The Chrome extension uses a modular content script architecture with specialized components:

#### Email Auto-Scan (`email_auto_scan.js`)
- Automatically detects when users are viewing emails in Gmail, Outlook, or Office 365
- Dynamically attaches to email content containers using DOM observers
- Extracts email metadata (sender, subject, date) and body content (HTML/text)
- Works with both plain text and rich HTML emails

#### Email Click Listener (`email_click_listener.js`)
- Monitors all link clicks within email interfaces
- Intercepts navigation attempts before they reach the destination
- Extracts complete email context when a link is clicked:
  - Full email HTML structure
  - Plain text content
  - Sender information
  - Subject line
- Sends this rich context to the backend for comprehensive analysis

#### Hover Detector (`hover_detector.js`)
- Provides real-time risk assessment when users hover over links
- Shows interactive tooltips with:
  - Risk scores (0-100 scale)
  - Key risk factors
  - Domain information
  - Security indicators (HTTPS status, domain age)
- Features "View Details" links that open comprehensive forensic reports
- Works on all web pages, not just email interfaces

#### Link Interceptor (`link_interceptor.js`)
- Captures all link navigation attempts across the web
- Performs immediate local analysis using lightweight ML models
- Shows detailed blocking overlays for high-risk destinations:
  - Clear risk explanations
  - Technical indicators
  - "Proceed Anyway" option with security warnings
  - Report functionality for false positives

### Data Capture Mechanisms

The extension captures multiple data types for analysis:

1. **URL Data**: Full URLs including query parameters, fragments, and redirect chains
2. **Email Content**: Complete email body with both HTML and plain text representations
3. **Hover Context**: Real-time link information during user interaction
4. **Metadata**: Sender information, timestamps, email subjects, and technical headers

### Local ML Models

For privacy-preserving analysis, the extension includes lightweight models:

- **URL Classifier**: Fast heuristic-based URL risk scoring
- **NLP Detector**: Text analysis for phishing language patterns
- **Performance Cache**: Caching layer to reduce redundant API calls
- **Performance Optimization**: Debouncing and timeout mechanisms to maintain responsiveness

## 2. Backend Communication

### API Architecture

The backend uses a FastAPI-based REST API with the following key endpoints:

- `/v1/analyze/url` - URL risk analysis
- `/v1/analyze/text` - Email/text content analysis
- `/v1/analyze/fusion` - Combined URL + content analysis
- `/v1/report/{scan_id}` - Detailed forensic reports
- `/v1/omni-channel/*` - Multi-channel threat detection

### Data Transmission

The extension communicates securely with the backend using:

1. **Minimal Data Principle**: Only essential information is transmitted
2. **Structured Requests**: JSON payloads with clear field organization
3. **Metadata Enrichment**: Additional context like user settings and browser information
4. **Error Handling**: Graceful fallbacks when network connectivity is limited

### External API Integration

The backend integrates with multiple threat intelligence sources:

- **VirusTotal**: Aggregated antivirus scanning results
- **PhishTank**: Community-driven phishing database
- **Google Safe Browsing**: Real-time threat detection
- **WHOIS**: Domain registration and age information
- **SSL Checkers**: Certificate validation and security assessment

## 3. Detection Pipeline

### Multi-Layered Analysis Framework

The backend applies a sophisticated multi-layered analysis approach:

#### Layer 1: URL Heuristics
- **Entropy Analysis**: Detects randomly generated subdomains
- **TLD Reputation**: Flags suspicious top-level domains (.tk, .ml, etc.)
- **Keyword Detection**: Identifies phishing-related terms in URLs
- **URL Structure**: Analyzes length, depth, and complexity patterns
- **Shortener Expansion**: Follows redirect chains from shortened URLs

#### Layer 2: Natural Language Processing
- **BERT/RoBERTa Models**: Advanced text analysis for phishing language
- **Keyword Matching**: Suspicious term detection in email content
- **Urgency Detection**: Identifies high-pressure language patterns
- **Social Engineering Indicators**: Recognizes manipulation techniques

#### Layer 3: Vision Analysis
- **CNN Models**: Visual similarity detection for brand impersonation
- **Logo Matching**: Compares page elements to known legitimate brands
- **Layout Analysis**: Identifies phishing page structures
- **pHash Comparison**: Detects visual cloning of legitimate sites

#### Layer 4: Graph Machine Learning
- **GNN Models**: Maps domain-IP relationship networks
- **Reputation Propagation**: Spreads trust/distrust through network connections
- **Cluster Analysis**: Identifies phishing campaign groups
- **Behavioral Patterns**: Detects coordinated attack infrastructure

#### Layer 5: Explainable AI (XAI)
- **SHAP Values**: Quantifies feature contributions to risk scores
- **Feature Importance**: Identifies key risk indicators
- **Decision Trees**: Provides clear reasoning paths
- **Natural Language Explanations**: Human-readable analysis summaries

### Risk Scoring System

Each analysis layer contributes to a composite risk score:

1. **Weighted Contributions**: Different tests have varying importance
2. **Dynamic Thresholds**: Adjustable sensitivity based on user preferences
3. **Confidence Intervals**: Uncertainty quantification for each score
4. **Temporal Factors**: Recent threat intelligence given higher weight

## 4. Sandbox Execution

### Isolated Analysis Environment

For high-risk URLs, the system employs sandbox analysis:

#### Chromium/Playwright Sandbox
- **Headless Browsing**: Automated navigation without user risk
- **Behavioral Monitoring**: Tracks page interactions and redirects
- **Credential Form Detection**: Identifies fake login pages
- **Network Traffic Analysis**: Monitors suspicious data exfiltration
- **Screenshot Capture**: Visual evidence of page content

#### Advanced Tracking Capabilities
- **JavaScript Execution**: Monitors client-side behavior
- **Form Interaction**: Detects credential harvesting attempts
- **Redirect Chains**: Follows complex navigation paths
- **Resource Loading**: Analyzes external resource requests
- **Timing Analysis**: Identifies suspicious delays or behaviors

#### Security Isolation
- **Containerized Execution**: Complete system isolation
- **Resource Limits**: Prevents resource exhaustion attacks
- **Time Constraints**: Automatic termination of long-running analyses
- **Network Segmentation**: Controlled internet access

## 5. Report Generation & Blockchain Logging

### Forensic Report Creation

The system generates comprehensive forensic reports containing:

#### Executive Summary
- Overall risk assessment
- Key findings and indicators
- Recommended actions
- Technical metadata

#### Detailed Analysis
- All test results with explanations
- Feature contributions and importance
- Raw forensic evidence
- Behavioral observations

#### Indicators of Compromise (IOCs)
- Suspicious domains and IPs
- Malicious file hashes
- Network signatures
- Behavioral patterns

#### Remediation Guidance
- Immediate protection steps
- Long-term security recommendations
- Technical mitigation measures

### Blockchain Integration

For tamper-proof verification, reports are logged to blockchain:

#### Immutable Evidence
- **SHA-256 Hashing**: Cryptographic report fingerprints
- **Smart Contract Storage**: Ethereum-based evidence logging
- **Timestamp Verification**: Immutable analysis timestamps
- **Audit Trail**: Complete chain of custody records

#### Verification Process
- **Hash Comparison**: Report integrity validation
- **Blockchain Lookup**: Public verification of analysis
- **Non-Repudiation**: Provable analysis completion
- **Legal Admissibility**: Court-ready evidence format

## 6. Output & Visualization

### User Interface Elements

#### Alert Banner System
- **Real-time Notifications**: Immediate threat warnings
- **Color-coded Risk Levels**: Visual risk categorization
- **Quick Actions**: One-click blocking and reporting
- **Contextual Information**: Relevant threat details

#### Tooltip Details
- **Hover-based Information**: Instant risk insights
- **Key Metrics Display**: Critical security indicators
- **Expandable Content**: Detailed technical information
- **Actionable Links**: Direct access to reports and tools

#### Blocking Screen
- **Clear Warnings**: Unambiguous threat notifications
- **Risk Explanation**: Detailed reason for blocking
- **Override Options**: Controlled bypass with warnings
- **Reporting Tools**: Easy false positive submission

#### SOC Dashboard
- **Threat Overview**: Organization-wide security status
- **Incident Timeline**: Chronological threat history
- **Trend Analysis**: Pattern recognition and forecasting
- **Team Collaboration**: Shared investigation tools

### Report Distribution

Users can access forensic reports in multiple formats:

1. **Interactive HTML**: Browser-based detailed analysis
2. **PDF Documents**: Printable professional reports
3. **JSON Data**: Machine-readable forensic evidence
4. **CSV Exports**: Simple indicator lists for tools

### Administrative Features

#### Download Capabilities
- **Individual Reports**: Single analysis exports
- **Bulk Operations**: Multiple report downloads
- **Format Selection**: Choose appropriate output formats
- **Security Options**: Encrypted report distribution

#### Integration Points
- **SIEM Compatibility**: Standardized log formats
- **Ticketing Systems**: Automated incident creation
- **Threat Intelligence Sharing**: Community contribution
- **Compliance Reporting**: Regulatory requirement fulfillment

## Conclusion

JellyPhish represents a state-of-the-art approach to phishing protection, combining real-time browser analysis with sophisticated backend detection capabilities. The system's multi-layered approach ensures comprehensive threat coverage while maintaining user privacy and system performance. Through its innovative use of AI/ML models, sandbox analysis, and blockchain verification, JellyPhish provides both immediate protection and long-term forensic capabilities essential for modern cybersecurity defense.