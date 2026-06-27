/**
 * JellyPhish Background Script - Manifest V3 Compatible
 * Simplified AI/ML Phishing Detection with Navigation Interception
 */

// Global variables for modules
let URLValidator, performanceCache, urlAnalyzer;
let localInference;

// Track recently allowed URLs to prevent infinite blocking loops
const recentlyAllowedUrls = new Set();
const RECENTLY_ALLOWED_TTL = 30000; // 30 seconds

// Track bypassed URLs using chrome.storage for persistence across tabs
const bypassedUrls = new Set();

// Load bypassed URLs from storage on startup
chrome.storage.local.get(['jellyphish_bypass_list'], (result) => {
    if (result.jellyphish_bypass_list) {
        try {
            const bypassList = JSON.parse(result.jellyphish_bypass_list);
            bypassList.forEach(url => bypassedUrls.add(url));
            console.log('Loaded bypass list from storage:', bypassList);
        } catch (e) {
            console.warn('Failed to parse bypass list from storage:', e);
        }
    }
});

// Load modules with error handling
try {
    importScripts('url_validator.js');
    URLValidator = self.URLValidator;
    console.log('URLValidator loaded successfully');
} catch (e) {
    console.error('Failed to load URLValidator:', e);
    URLValidator = { validate: (url) => ({ isValid: true, url }) }; // Minimal fallback
}

try {
    importScripts('performance_cache.js');
    performanceCache = self.performanceCache;
    console.log('PerformanceCache loaded successfully');
} catch (e) {
    console.error('Failed to load PerformanceCache:', e);
    performanceCache = { 
        get: () => null, 
        set: () => {}, 
        clear: () => {},
        getStats: () => ({}),
        prefetch: () => Promise.resolve()
    }; // Minimal fallback
}

try {
    importScripts('url_analyzer.js');
    urlAnalyzer = self.urlAnalyzer;
    console.log('URLAnalyzer loaded successfully');
} catch (e) {
    console.error('Failed to load URLAnalyzer:', e);
    // Create a fallback that makes real API calls
    urlAnalyzer = {
        analyzeURL: async (url) => {
            const response = await fetch('http://localhost:8001/v1/analyze/url', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            return await response.json();
        },
        getStats: () => ({}),
        clear: () => {}
    };
    console.log('Using fallback URLAnalyzer with direct API calls');
}

// Try to load local inference module
try {
    importScripts('models/local_inference.js');
    localInference = self;
    console.log('LocalInference loaded successfully');
    
    // Initialize local models
    localInference.initializeLocalModels().then(success => {
        if (success) {
            console.log('Local inference models initialized');
        } else {
            console.warn('Failed to initialize local inference models');
        }
    });
} catch (e) {
    console.error('Failed to load LocalInference:', e);
    localInference = null;
    console.log('Local inference not available');
}

// Backend API configuration
const API_BASE_URL = 'http://localhost:8001';

// Risk threshold for blocking - will be updated based on user settings
let BLOCK_THRESHOLD = 40;

// Load user settings
async function loadUserSettings() {
  try {
    const result = await chrome.storage.local.get(['jellyphishSettings']);
    const settings = result.jellyphishSettings || {};
    
    // Update block threshold based on sensitivity setting
    if (settings.sensitivity) {
      switch (settings.sensitivity) {
        case 'safe':
          BLOCK_THRESHOLD = 80; // Only block high-risk sites
          break;
        case 'standard':
          BLOCK_THRESHOLD = 50; // Block moderate to high-risk sites
          break;
        case 'strict':
          BLOCK_THRESHOLD = 30; // Block low to high-risk sites
          break;
        default:
          BLOCK_THRESHOLD = 50; // Default to standard
      }
    }
    
    console.log('User settings loaded. Block threshold set to:', BLOCK_THRESHOLD);
  } catch (error) {
    console.warn('Failed to load user settings, using default threshold:', error);
  }
}

// Load settings on startup
loadUserSettings();

// Listen for settings changes
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.jellyphishSettings) {
    // Reload settings when they change
    loadUserSettings();
  }
});

// Listen for navigation events with improved logic to reduce false positives
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    // Only handle main frame navigations
    if (details.frameId !== 0) return;
    
    const url = details.url;
    
    // Skip local/chrome URLs
    if (url.startsWith('chrome://') || url.startsWith('chrome-extension://') || 
        url.startsWith('file://') || url.startsWith('about:')) {
        return;
    }
    
    // Validate URL
    const validation = URLValidator.validate(url);
    if (!validation.isValid) {
        console.log('Skipping invalid URL:', url);
        return;
    }
    
    try {
        // Use local inference if available for privacy-preserving analysis
        let result;
        if (localInference && localInference.isLocalInferenceAvailable && localInference.isLocalInferenceAvailable()) {
            console.log('Using local inference for URL analysis:', url);
            try {
                const localResult = await localInference.runLocalURLAnalysis(url);
                result = {
                    risk_score: localResult.riskScore,
                    verdict: localResult.verdict,
                    confidence: localResult.confidence,
                    model_used: localResult.modelUsed,
                    local_analysis: true
                };
                console.log('Local URL analysis result:', result);
            } catch (localError) {
                console.error('Local inference failed, falling back to cloud:', localError);
                result = await urlAnalyzer.analyzeURL(url);
            }
        } else {
            // Use optimized URL analyzer with caching and debouncing
            console.log('Analyzing URL for navigation blocking:', url);
            result = await urlAnalyzer.analyzeURL(url);
            console.log('URL analysis result for navigation blocking:', result);
        }
        
        // Block navigation if risk score exceeds threshold or verdict is malicious
        if (!result) {
            console.warn('No result from URL analysis, skipping navigation blocking');
            return;
        }
        
        // Extract and validate risk score
        const riskScore = typeof result.risk_score === 'number' ? result.risk_score : 
                         (result.risk_score ? parseFloat(result.risk_score) : 0);
        
        // Extract and validate verdict
        const verdict = (result.verdict || result.final_verdict || 'safe').toLowerCase();
        
        console.log('Extracted values - Risk score:', riskScore, 'Verdict:', verdict);
        
        // Enhanced blocking logic with reduced false positives
        // Use dynamic threshold based on user settings
        const shouldBlock = 
            (riskScore >= BLOCK_THRESHOLD && verdict !== 'safe') ||  // Moderate risk threshold with safe exception
            verdict === 'malicious' || 
            verdict === 'phishing' ||
            (verdict === 'suspicious' && riskScore >= (BLOCK_THRESHOLD - 20)) ||  // Lower threshold for suspicious
            // Heuristic patterns (high confidence only)
            url.toLowerCase().includes('fake-login') ||
            url.toLowerCase().includes('spoof') ||
            // Known malicious TLDs (high confidence)
            url.toLowerCase().match(/\.(tk|ml|ga|cf|gq|pw)$/i);
        
        // Extended whitelist for known safe domains (to prevent false positives)
        const whitelist = [
            'google.com', 'youtube.com', 'facebook.com', 'amazon.com',
            'microsoft.com', 'apple.com', 'github.com', 'stackoverflow.com',
            'wikipedia.org', 'reddit.com', 'twitter.com', 'instagram.com',
            'linkedin.com', 'netflix.com', 'spotify.com', 'paypal.com',
            'phishtank.org', 'cloudflare.com', 'mozilla.org', 'apache.org',
            'www.cloudflare.com', 'learning.cloudflare.com',
            // Additional safe domains
            'microsoft.com', 'office.com', 'live.com', 'outlook.com',
            'gmail.com', 'yahoo.com', 'bing.com', 'duckduckgo.com',
            'dropbox.com', 'slack.com', 'zoom.us', 'skype.com',
            'adobe.com', 'oracle.com', 'ibm.com', 'intel.com',
            'cisco.com', 'salesforce.com', 'atlassian.com', 'trello.com',
            'notion.so', 'figma.com', 'canva.com', 'shopify.com'
        ];
        
        // Improved whitelist checking with more precise matching
        const isWhitelisted = whitelist.some(domain => {
            try {
                const urlObj = new URL(url);
                const hostname = urlObj.hostname.toLowerCase();
                return hostname === domain.toLowerCase() || 
                       hostname.endsWith('.' + domain.toLowerCase());
            } catch (e) {
                return false;
            }
        });

        // Check if URL was recently allowed (to prevent infinite blocking loops)
        const isRecentlyAllowed = recentlyAllowedUrls.has(url);
        
        // Check if URL is in the bypass list (from 'Proceed Anyway' button)
        const isBypassed = bypassedUrls.has(url);

        if (shouldBlock && !isWhitelisted && !isRecentlyAllowed && !isBypassed) {
            console.log('BLOCKING navigation to:', url, 'Risk score:', riskScore, 'Verdict:', verdict);
            chrome.tabs.update(details.tabId, { 
                url: chrome.runtime.getURL('blocked.html') + 
                `?scan_id=${encodeURIComponent(result.scan_id || 'unknown')}` +
                `&risk_score=${encodeURIComponent(riskScore)}` +
                `&verdict=${encodeURIComponent(verdict)}` +
                `&url=${encodeURIComponent(url)}`
            });
        } else {
            console.log('ALLOWING navigation to:', url, 'Risk score:', riskScore, 'Verdict:', verdict, 'Whitelisted:', isWhitelisted, 'Bypassed:', isBypassed);
            // Add to recently allowed set
            recentlyAllowedUrls.add(url);
            // Remove after TTL
            setTimeout(() => {
                recentlyAllowedUrls.delete(url);
            }, RECENTLY_ALLOWED_TTL);
        }
    } catch (error) {
        console.error('Navigation interception failed:', error);
        // Even if analysis fails, we should be cautious with suspicious URLs
        // But with reduced sensitivity to avoid blocking safe sites
        const suspiciousPatterns = [
            'phish', 'fake-login', 'spoof', 
            '.tk', '.ml', '.ga', '.cf' // Known malicious TLDs
        ];
        
        const isSuspicious = suspiciousPatterns.some(pattern => 
            url.toLowerCase().includes(pattern)
        );
        
        // Only block on clear suspicious patterns, not on analysis failure
        if (isSuspicious) {
            console.log('Blocking suspicious URL due to clear pattern:', url);
            chrome.tabs.update(details.tabId, { 
                url: chrome.runtime.getURL('blocked.html') + 
                `?scan_id=pattern-block&reason=suspicious-pattern` +
                `&url=${encodeURIComponent(url)}`
            });
        } else {
            console.log('Allowing navigation (analysis failed but no clear suspicious patterns):', url);
        }
    }
});

// Omni-channel protection state
let omniChannelMonitoring = false;
let omniChannelInterval = null;

// Create context menu on installation
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "analyzePastedLink",
    title: "Analyze pasted link with JellyPhish",
    contexts: ["editable"]
  });
});

// Handle context menu clicks
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "analyzePastedLink") {
    // Send message to content script to handle paste analysis
    chrome.tabs.sendMessage(tab.id, {
      type: "ANALYZE_PASTE_CONTEXT_MENU"
    }).catch(error => {
      console.error('JellyPhish: Failed to send context menu message', error);
    });
  }
});

// Listen for messages from popup
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    console.log('Background: Received message:', request.type || request.event, 'from sender:', sender);
    
    // Handle both type and event properties for backward compatibility
    const messageType = request.type || request.event;
    
    switch (messageType) {
        case 'ANALYZE_CURRENT_URL':
            console.log('Background: Handling ANALYZE_CURRENT_URL request:', request);
            handleAnalyzeCurrentUrl(request, sendResponse);
            return true;
            
        case 'ANALYZE_SELECTED_TEXT':
            console.log('Background: Handling ANALYZE_SELECTED_TEXT request:', request);
            handleAnalyzeSelectedText(request, sendResponse);
            return true;
            
        case 'RESOLVE_TARGET':
            console.log('Background: Handling RESOLVE_TARGET request:', request);
            handleResolveTarget(request, sendResponse);
            return true;
            
        case 'DOWNLOAD_REPORT':
            console.log('Background: Handling DOWNLOAD_REPORT request:', request);
            handleDownloadReport(request, sendResponse);
            return true;
            
        case 'DOWNLOAD_FORENSIC_REPORT':
            console.log('Background: Handling DOWNLOAD_FORENSIC_REPORT request:', request);
            handleDownloadForensicReport(request, sendResponse);
            return true;
            
        case 'GET_PERFORMANCE_STATS':
            console.log('Background: Handling GET_PERFORMANCE_STATS request:', request);
            handleGetPerformanceStats(request, sendResponse);
            return true;
            
        case 'CLEAR_CACHE':
            console.log('Background: Handling CLEAR_CACHE request:', request);
            handleClearCache(request, sendResponse);
            return true;
            
        case 'START_OMNI_CHANNEL':
            console.log('Background: Handling START_OMNI_CHANNEL request:', request);
            handleStartOmniChannel(request, sendResponse);
            return true;
            
        case 'STOP_OMNI_CHANNEL':
            console.log('Background: Handling STOP_OMNI_CHANNEL request:', request);
            handleStopOmniChannel(request, sendResponse);
            return true;
            
        case 'CHECK_OMNI_CHANNEL_STATUS':
            console.log('Background: Handling CHECK_OMNI_CHANNEL_STATUS request:', request);
            handleCheckOmniChannelStatus(request, sendResponse);
            return true;
            
        case 'ANALYZE_EMAIL_CHANNEL':
            console.log('Background: Handling ANALYZE_EMAIL_CHANNEL request:', request);
            handleAnalyzeEmailChannel(request, sendResponse);
            return true;
            
        case 'ANALYZE_WEB_APP_CHANNEL':
            console.log('Background: Handling ANALYZE_WEB_APP_CHANNEL request:', request);
            handleAnalyzeWebAppChannel(request, sendResponse);
            return true;
            
        case 'email_link_clicked':
        case 'EMAIL_LINK_CLICKED':
            console.log('Background: Handling EMAIL_LINK_CLICKED request:', request);
            handleEmailLinkClicked(request, sendResponse);
            return true;
            
        case 'OPEN_REPORT':
            console.log('Background: Handling OPEN_REPORT request:', request);
            return handleOpenReport(request, sendResponse);
            
        case 'ANALYZE_URL':
            console.log('Background: Handling ANALYZE_URL request:', request);
            handleAnalyzeUrl(request, sendResponse);
            return true;
            
        case 'ANALYZE_TEXT':
            console.log('Background: Handling ANALYZE_TEXT request:', request);
            handleAnalyzeText(request, sendResponse);
            return true;
            
        case 'REPORT_SUSPICIOUS_URL':
            console.log('Background: Handling REPORT_SUSPICIOUS_URL request:', request);
            handleReportSuspiciousUrl(request, sendResponse);
            return true;
            
        case 'DEBUG_AUTO_SCAN':
            console.log('Background: Handling DEBUG_AUTO_SCAN request:', request);
            // Just send a simple response for debugging
            sendResponse({ success: true, message: 'Debug message received', service: request.service });
            return true;
            
        default:
            console.log('Background: Unknown message type:', messageType);
            sendResponse({ success: false, error: 'Unknown message type: ' + messageType });
    }
});

/**
 * Start omni-channel protection monitoring
 */
async function handleStartOmniChannel(request, sendResponse) {
    try {
        console.log('Background: Starting omni-channel monitoring');
        
        // Start monitoring via backend API
        const response = await fetch(`${API_BASE_URL}/v1/omni-channel/start`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const result = await response.json();
        omniChannelMonitoring = true;
        
        // Set up periodic checking (every 5 minutes)
        if (omniChannelInterval) {
            clearInterval(omniChannelInterval);
        }
        omniChannelInterval = setInterval(checkOmniChannelDetections, 300000); // 5 minutes
        
        console.log('Background: Omni-channel monitoring started');
        sendResponse({ success: true, result: result });
        
    } catch (error) {
        console.error('Background: Failed to start omni-channel monitoring:', error);
        sendResponse({ success: false, error: error.message });
    }
}

/**
 * Stop omni-channel protection monitoring
 */
async function handleStopOmniChannel(request, sendResponse) {
    try {
        console.log('Background: Stopping omni-channel monitoring');
        
        // Stop monitoring via backend API
        const response = await fetch(`${API_BASE_URL}/v1/omni-channel/stop`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const result = await response.json();
        omniChannelMonitoring = false;
        
        // Clear interval
        if (omniChannelInterval) {
            clearInterval(omniChannelInterval);
            omniChannelInterval = null;
        }
        
        console.log('Background: Omni-channel monitoring stopped');
        sendResponse({ success: true, result: result });
        
    } catch (error) {
        console.error('Background: Failed to stop omni-channel monitoring:', error);
        sendResponse({ success: false, error: error.message });
    }
}

/**
 * Check omni-channel protection status
 */
async function handleCheckOmniChannelStatus(request, sendResponse) {
    try {
        console.log('Background: Checking omni-channel status');
        
        // Get status via backend API
        const response = await fetch(`${API_BASE_URL}/v1/omni-channel/status`);
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const status = await response.json();
        
        console.log('Background: Omni-channel status:', status);
        sendResponse({ success: true, status: status });
        
    } catch (error) {
        console.error('Background: Failed to check omni-channel status:', error);
        sendResponse({ success: false, error: error.message });
    }
}

/**
 * Analyze email channel
 */
async function handleAnalyzeEmailChannel(request, sendResponse) {
    try {
        console.log('Background: Analyzing email channel:', request.provider);
        
        // Analyze email channel via backend API
        const response = await fetch(`${API_BASE_URL}/v1/omni-channel/analyze/email`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                provider: request.provider,
                email_address: request.emailAddress,
                password: request.password
            })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const result = await response.json();
        
        console.log('Background: Email channel analysis result:', result);
        sendResponse({ success: true, result: result });
        
    } catch (error) {
        console.error('Background: Failed to analyze email channel:', error);
        sendResponse({ success: false, error: error.message });
    }
}

/**
 * Analyze web app channel
 */
async function handleAnalyzeWebAppChannel(request, sendResponse) {
    try {
        console.log('Background: Analyzing web app channel:', request.appName);
        
        // Analyze web app channel via backend API
        const response = await fetch(`${API_BASE_URL}/v1/omni-channel/analyze/web-app`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                app_name: request.appName,
                content: request.content
            })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const result = await response.json();
        
        console.log('Background: Web app channel analysis result:', result);
        sendResponse({ success: true, result: result });
        
    } catch (error) {
        console.error('Background: Failed to analyze web app channel:', error);
        sendResponse({ success: false, error: error.message });
    }
}

/**
 * Check for new omni-channel detections and show notifications
 */
async function checkOmniChannelDetections() {
    if (!omniChannelMonitoring) return;
    
    try {
        console.log('Background: Checking for omni-channel detections');
        
        // Get high-risk detections via backend API
        const response = await fetch(`${API_BASE_URL}/v1/omni-channel/detections/risk/70`);
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const result = await response.json();
        const detections = result.detections || [];
        
        // Show notifications for new detections
        for (const detection of detections) {
            const timestamp = new Date(detection.timestamp).toLocaleString();
            let message = '';
            
            if (detection.channel === 'email') {
                message = `Phishing email detected from ${detection.analysis.sender || 'unknown sender'} at ${timestamp}`;
            } else if (detection.channel === 'web_app') {
                message = `Phishing content detected in ${detection.app_name || 'web app'} at ${timestamp}`;
            }
            
            if (message) {
                chrome.notifications.create({
                    type: 'basic',
                    iconUrl: 'icon48.png',
                    title: 'JellyPhish Alert',
                    message: message,
                    priority: 2
                });
            }
        }
        
    } catch (error) {
        console.error('Background: Failed to check omni-channel detections:', error);
    }
}

/**
 * Analyze current URL with enhanced error handling and logging
 */
async function handleAnalyzeCurrentUrl(request, sendResponse) {
    try {
        console.log('Background: Analyzing URL:', request.url);
        
        // Validate input
        if (!request.url || typeof request.url !== 'string') {
            throw new Error('Invalid URL provided for analysis');
        }
        
        // Use optimized URL analyzer
        const result = await urlAnalyzer.analyzeURL(request.url);
        console.log('Background: URL analysis result:', result);
        
        // Add robust validation
        if (!result) {
            throw new Error('No result from URL analysis');
        }
        
        // Ensure risk_score is properly formatted
        if (typeof result.risk_score !== 'number' || isNaN(result.risk_score)) {
            console.warn('Background: Invalid risk_score in result, using 0:', result.risk_score);
            result.risk_score = 0;
        }
        
        // Ensure risk_score is between 0 and 100
        result.risk_score = Math.max(0, Math.min(100, result.risk_score));
        
        // Ensure we have a verdict
        if (!result.verdict || typeof result.verdict !== 'string') {
            console.warn('Background: Invalid verdict in result, using "unknown":', result.verdict);
            result.verdict = 'unknown';
        }
        
        // Convert verdict to lowercase for consistency
        result.verdict = result.verdict.toLowerCase();
        
        // Special handling for known malicious verdicts
        if (result.verdict === 'malicious' || result.verdict === 'phishing') {
            result.risk_score = Math.max(result.risk_score, 75); // Ensure high risk score for malicious
        }
        
        console.log('Background: Processed result:', result);
        sendResponse({ success: true, result: result });
        console.log('Background: Sent response for URL analysis');
        
    } catch (error) {
        console.error('Background: URL analysis failed:', error);
        sendResponse({ 
            success: false, 
            error: error.message || 'Unknown error occurred during URL analysis'
        });
    }
}

/**
 * Analyze selected text with enhanced error handling and logging
 */
async function handleAnalyzeSelectedText(request, sendResponse) {
    try {
        console.log('Background: Analyzing selected text:', request.text);
        
        // Validate input
        if (!request.text || typeof request.text !== 'string') {
            throw new Error('Invalid text provided for analysis');
        }
        
        // Use local inference if available for privacy-preserving analysis
        let result;
        if (localInference && localInference.isLocalInferenceAvailable && localInference.isLocalInferenceAvailable()) {
            console.log('Using local inference for text analysis');
            try {
                const localResult = await localInference.runLocalTextAnalysis(request.text);
                result = {
                    nlp_score: localResult.riskScore,
                    risk_score: localResult.riskScore, // Ensure we have risk_score for consistency
                    verdict: localResult.verdict,
                    confidence: localResult.confidence,
                    model_used: localResult.modelUsed,
                    local_analysis: true,
                    scan_id: 'local-' + Date.now() // Generate a scan ID
                };
                console.log('Local text analysis result:', result);
            } catch (localError) {
                console.error('Local inference failed, falling back to cloud:', localError);
                // Use the backend API to analyze the text
                const response = await fetch(`${API_BASE_URL}/v1/analyze/text`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ 
                        text: request.text,
                        url: request.currentUrl || 'unknown'
                    })
                });
                
                if (!response.ok) {
                    throw new Error(`HTTP ${response.status}: ${response.statusText}`);
                }
                
                result = await response.json();
            }
        } else {
            // Use the backend API to analyze the text
            const response = await fetch(`${API_BASE_URL}/v1/analyze/text`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    text: request.text,
                    url: request.currentUrl || 'unknown'
                })
            });
            
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            
            result = await response.json();
        }
        console.log('Background: Text analysis result:', result);
        
        // Add robust validation
        if (!result) {
            throw new Error('No result from text analysis');
        }
        
        // Ensure we have a scan_id
        if (!result.scan_id) {
            result.scan_id = 'text-' + Date.now();
        }
        
        // Ensure risk_score is properly formatted
        const nlpScore = result.nlp_score || result.risk_score || 0;
        if (typeof nlpScore !== 'number' || isNaN(nlpScore)) {
            console.warn('Background: Invalid nlp_score in result, using 0:', nlpScore);
            result.nlp_score = 0;
            result.risk_score = 0;
        } else {
            // Ensure risk_score is between 0 and 100
            result.nlp_score = Math.max(0, Math.min(100, nlpScore));
            result.risk_score = result.nlp_score; // Ensure consistency
        }
        
        // Ensure we have a verdict
        if (!result.verdict || typeof result.verdict !== 'string') {
            console.warn('Background: Invalid verdict in result, using "unknown":', result.verdict);
            result.verdict = 'unknown';
        }
        
        // Convert verdict to lowercase for consistency
        result.verdict = result.verdict.toLowerCase();
        
        // Special handling for known malicious verdicts
        if (result.verdict === 'malicious' || result.verdict === 'phishing') {
            result.risk_score = Math.max(result.risk_score, 75); // Ensure high risk score for malicious
            result.nlp_score = result.risk_score; // Ensure consistency
        }
        
        // Add a summary if missing
        if (!result.summary_short) {
            result.summary_short = `Text analyzed with risk score ${result.risk_score}`;
        }
        
        // Add technical bullets if missing
        if (!result.technical_bullets && !result.reasons) {
            result.technical_bullets = [
                `Text length: ${request.text.length} characters`,
                `Suspicious keywords found: ${result.keywords ? result.keywords.length : 0}`,
                `Confidence level: ${Math.round((result.confidence || 0.5) * 100)}%`
            ];
        }
        
        console.log('Background: Processed result:', result);
        sendResponse({ success: true, result: result });
        console.log('Background: Sent response for text analysis');
        
    } catch (error) {
        console.error('Background: Text analysis failed:', error);
        sendResponse({ 
            success: false, 
            error: error.message || 'Unknown error occurred during text analysis'
        });
    }
}

/**
 * Resolve target with enhanced error handling and logging
 */
async function handleResolveTarget(request, sendResponse) {
    try {
        console.log('Background: Resolving target:', request.target);
        
        // Validate input
        if (!request.target || typeof request.target !== 'string') {
            throw new Error('Invalid target provided for resolution');
        }
        
        // Use the backend API to resolve the target
        const response = await fetch(`${API_BASE_URL}/v1/resolve/target`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target: request.target })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const result = await response.json();
        console.log('Background: Target resolution result:', result);
        
        // Add robust validation
        if (!result) {
            throw new Error('No result from target resolution');
        }
        
        // Ensure we have a resolved URL
        if (!result.resolved_url || typeof result.resolved_url !== 'string') {
            console.warn('Background: Invalid resolved_url in result:', result.resolved_url);
            result.resolved_url = request.target; // Fallback to original target
        }
        
        console.log('Background: Processed result:', result);
        sendResponse({ success: true, result: result });
        console.log('Background: Sent response for target resolution');
        
    } catch (error) {
        console.error('Background: Target resolution failed:', error);
        sendResponse({ 
            success: false, 
            error: error.message || 'Unknown error occurred during target resolution'
        });
    }
}

/**
 * Download report with enhanced error handling and logging
 */
async function handleDownloadReport(request, sendResponse) {
    try {
        console.log('Background: Downloading report for scan ID:', request.scanId);
        
        // Validate input
        if (!request.scanId || typeof request.scanId !== 'string') {
            throw new Error('Invalid scan ID provided for report download');
        }
        
        // Use the backend API to get the report
        const response = await fetch(`${API_BASE_URL}/v1/report/${request.scanId}?format=${request.format || 'pdf'}`);
        
        console.log('Background: Report API response status:', response.status);
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        // Get the report content as array buffer
        const arrayBuffer = await response.arrayBuffer();
        const contentType = response.headers.get('content-type') || 'application/pdf';
        
        console.log('Background: Report data size:', arrayBuffer.byteLength);
        
        // Send the data back to the popup for handling
        sendResponse({ 
            success: true, 
            data: arrayBuffer,
            contentType: contentType,
            filename: `jellyphish_report_${request.scanId}.pdf`
        });
        
        console.log('Background: Sent report data to popup');
        
    } catch (error) {
        console.error('Background: Report download failed:', error);
        sendResponse({ 
            success: false, 
            error: error.message || 'Unknown error occurred during report download'
        });
    }
}

/**
 * Download forensic report with enhanced error handling and logging
 */
async function handleDownloadForensicReport(request, sendResponse) {
    try {
        console.log('Background: Downloading forensic report for scan ID:', request.scanId);
        
        // Validate input
        if (!request.scanId || typeof request.scanId !== 'string') {
            throw new Error('Invalid scan ID provided for forensic report download');
        }
        
        const format = request.format || 'json';
        const filename = request.filename || `forensic_report_${request.scanId}.${format}`;
        
        console.log('Background: Requesting forensic report with format:', format);
        
        // Use the backend API to get the forensic report
        const response = await fetch(`${API_BASE_URL}/v1/report/${request.scanId}?format=${format}`);
        
        console.log('Background: Forensic report API response status:', response.status);
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        // Get the report content
        let arrayBuffer;
        let contentType;
        if (format === 'pdf') {
            arrayBuffer = await response.arrayBuffer();
            contentType = 'application/pdf';
        } else {
            // For JSON, we need to handle it differently
            const jsonData = await response.json();
            const jsonStr = JSON.stringify(jsonData, null, 2);
            const textEncoder = new TextEncoder();
            arrayBuffer = textEncoder.encode(jsonStr).buffer;
            contentType = 'application/json';
        }
        
        console.log('Background: Forensic report data size:', arrayBuffer.byteLength);
        
        // Send the data back to the popup for handling
        sendResponse({ 
            success: true, 
            data: arrayBuffer,
            contentType: contentType,
            filename: filename
        });
        
        console.log('Background: Sent forensic report data to popup');
        
    } catch (error) {
        console.error('Background: Forensic report download failed:', error);
        sendResponse({ 
            success: false, 
            error: error.message || 'Unknown error occurred during forensic report download'
        });
    }
}

/**
 * Get performance stats with enhanced error handling and logging
 */
function handleGetPerformanceStats(request, sendResponse) {
    try {
        console.log('Background: Getting performance stats');
        
        // Get stats from both modules
        const urlAnalyzerStats = urlAnalyzer.getStats ? urlAnalyzer.getStats() : {};
        const performanceCacheStats = performanceCache.getStats ? performanceCache.getStats() : {};
        
        const stats = {
            urlAnalyzer: urlAnalyzerStats,
            performanceCache: performanceCacheStats
        };
        
        console.log('Background: Performance stats:', stats);
        sendResponse({ success: true, stats: stats });
        console.log('Background: Sent response for performance stats');
        
    } catch (error) {
        console.error('Background: Failed to get performance stats:', error);
        sendResponse({ 
            success: false, 
            error: error.message || 'Unknown error occurred while getting performance stats'
        });
    }
}

/**
 * Clear cache with enhanced error handling and logging
 */
function handleClearCache(request, sendResponse) {
    try {
        console.log('Background: Clearing cache');
        
        // Clear both caches
        if (urlAnalyzer.clear) {
            urlAnalyzer.clear();
        }
        if (performanceCache.clear) {
            performanceCache.clear();
        }
        
        console.log('Background: Cache cleared');
        sendResponse({ success: true });
        console.log('Background: Sent response for cache clearing');
        
    } catch (error) {
        console.error('Background: Failed to clear cache:', error);
        sendResponse({ 
            success: false, 
            error: error.message || 'Unknown error occurred while clearing cache'
        });
    }
}

/**
 * Handle email link clicked event
 */
async function handleEmailLinkClicked(request, sendResponse) {
    try {
        console.log('Background: Handling email link clicked:', request.url);
        
        // Import required modules
        const { extractUrlFeatures } = await import('./src/features/extract_url_features.js');
        const { extractEmailFeatures } = await import('./src/features/extract_email_features.js');
        const { mergeFeatures } = await import('./src/features/merge_features.js');
        const { inferCombinedScore } = await import('./src/inference/infer_combined_score.js');
        const { getTopContributions } = await import('./src/explainability/get_top_contributions.js');
        const { saveEvidence } = await import('./src/storage/evidence_store.js');
        
        // Extract features
        const urlFeatures = extractUrlFeatures(request.url);
        const emailFeatures = extractEmailFeatures(request.email_text, request.email_html, request.email_meta);
        const mergedFeatures = mergeFeatures(urlFeatures, emailFeatures);
        
        // Run inference
        const inferenceResults = await inferCombinedScore(mergedFeatures);
        
        // Get top contributions for explainability
        const topContributions = getTopContributions(mergedFeatures);
        
        // Prepare evidence for storage
        const evidence = {
            url_clicked: request.url,
            email_meta: request.email_meta,
            email_html_snippet: request.email_html.substring(0, 10240), // First 10KB
            features: mergedFeatures,
            model_scores: inferenceResults,
            top_features_contributions: topContributions,
            final_resolved_url: request.url // Will be updated if redirects are followed
        };
        
        // Save evidence
        const evidenceId = await saveEvidence(evidence);
        console.log('Background: Evidence saved with ID:', evidenceId);
        
        // Take action based on score
        const { p_combined } = inferenceResults;
        
        // Send response with results
        sendResponse({ 
            success: true, 
            score: p_combined,
            evidenceId: evidenceId,
            topContributions: topContributions
        });
        
        // Take UI action based on score
        if (p_combined >= 0.8) {
            // High risk - show blocking banner
            await showBlockingBanner(request.url, p_combined, evidenceId);
        } else if (p_combined >= 0.5) {
            // Medium risk - show warning
            await showWarningBanner(request.url, p_combined, evidenceId);
        }
        // Low risk - allow normal navigation
        
        console.log('Background: Email link analysis completed');
        
    } catch (error) {
        console.error('Background: Failed to handle email link clicked:', error);
        sendResponse({ 
            success: false, 
            error: error.message 
        });
    }
}

/**
 * Show blocking banner on target page
 */
async function showBlockingBanner(url, score, evidenceId) {
    try {
        // Create a tab with the blocked page
        const blockedUrl = chrome.runtime.getURL('blocked.html') + 
            `?url=${encodeURIComponent(url)}&risk_score=${score}&verdict=phishing&scan_id=email-${evidenceId}&source=email`;
        
        const tab = await chrome.tabs.create({ url: blockedUrl });
        console.log('Background: Blocking banner shown in new tab:', tab.id);
    } catch (error) {
        console.error('Background: Failed to show blocking banner:', error);
    }
}

/**
 * Show warning banner on target page
 */
async function showWarningBanner(url, score, evidenceId) {
    try {
        // For now, we'll show a notification
        await chrome.notifications.create({
            type: 'basic',
            iconUrl: chrome.runtime.getURL('icon128.png'),
            title: 'JellyPhish Warning',
            message: `Suspicious link detected in email (score: ${score.toFixed(2)}). Please proceed with caution.`,
            priority: 1
        });
        
        console.log('Background: Warning banner shown for URL:', url);
    } catch (error) {
        console.error('Background: Failed to show warning banner:', error);
    }
}

/**
 * Handle open report request
 */
async function handleOpenReport(request, sendResponse) {
    try {
        console.log('Background: Handling open report request:', request);
        
        // Create a new tab with the report.html to show detailed report
        const reportUrl = chrome.runtime.getURL('report.html');
        
        // Create URL parameters with the report data
        const urlParams = new URLSearchParams();
        
        // Add data based on what's available in the request
        if (request.url) {
            urlParams.append('url', request.url);
        }
        
        if (request.text) {
            urlParams.append('text', request.text);
        }
        
        if (request.emailId) {
            urlParams.append('emailId', request.emailId);
        }
        
        if (request.result) {
            // Ensure result has a scan_id
            const result = {...request.result};
            if (!result.scan_id) {
                result.scan_id = 'scan-' + Date.now();
            }
            
            // Serialize the result object as JSON
            urlParams.append('result', JSON.stringify(result));
            // If result has a scan_id, add it separately for report downloading
            if (result.scan_id) {
                urlParams.append('scanId', result.scan_id);
            }
        }
        
        if (request.scanResult) {
            // Ensure scanResult has a scan_id
            const scanResult = {...request.scanResult};
            if (!scanResult.scan_id) {
                scanResult.scan_id = 'scan-' + Date.now();
            }
            
            // Serialize the scanResult object as JSON
            urlParams.append('scanResult', JSON.stringify(scanResult));
            // If scanResult has a scan_id, add it separately for report downloading
            if (scanResult.scan_id) {
                urlParams.append('scanId', scanResult.scan_id);
            }
        }
        
        const fullUrl = reportUrl + (urlParams.toString() ? '?' + urlParams.toString() : '');
        
        // Open the report in a new tab
        chrome.tabs.create({ url: fullUrl }, (tab) => {
            if (chrome.runtime.lastError) {
                console.error('Background: Failed to create tab:', chrome.runtime.lastError);
                // Fallback to notification
                chrome.notifications.create({
                    type: 'basic',
                    iconUrl: 'icon48.png',
                    title: 'JellyPhish Report',
                    message: 'Phishing risk detected! Risk Score: ' + 
                             (request.scanResult ? Math.round((request.scanResult.riskScore || 0) * 100) : 
                              request.result ? Math.round((request.result.risk_score || 0) * 100) : 'Unknown'),
                    priority: 2
                }).then(() => {
                    console.log('Background: Notification created as fallback');
                    sendResponse({ success: true });
                }).catch(notificationError => {
                    console.error('Background: Failed to create notification:', notificationError);
                    sendResponse({ success: false, error: notificationError.message });
                });
            } else {
                console.log('Background: Report tab created:', tab.id);
                sendResponse({ success: true, tabId: tab.id });
            }
        });
        
        // Return true to indicate we'll send a response asynchronously
        return true;
        
    } catch (error) {
        console.error('Background: Failed to handle open report request:', error);
        // Always send a response
        sendResponse({ 
            success: false, 
            error: error.message 
        });
    }
}

/**
 * Handle URL analysis request with improved performance
 */
async function handleAnalyzeUrl(request, sendResponse) {
  try {
    console.log('Background: Analyzing URL:', request.url);
    
    // Validate input
    if (!request.url || typeof request.url !== 'string') {
      throw new Error('Invalid URL provided for analysis');
    }
    
    // Check cache first for faster response
    const cachedResult = performanceCache.get(request.url);
    if (cachedResult) {
      console.log('Background: Returning cached result for', request.url);
      sendResponse({ 
        success: true, 
        result: cachedResult
      });
      return;
    }
    
    // Use local inference if available for privacy-preserving analysis
    let result;
    if (localInference && localInference.isLocalInferenceAvailable && localInference.isLocalInferenceAvailable()) {
      console.log('Using local inference for URL analysis:', request.url);
      try {
        const localResult = await localInference.runLocalURLAnalysis(request.url);
        result = {
          risk_score: localResult.riskScore,
          verdict: localResult.verdict,
          confidence: localResult.confidence,
          model_used: localResult.modelUsed,
          local_analysis: true
        };
        console.log('Local URL analysis result:', result);
      } catch (localError) {
        console.error('Local inference failed, falling back to cloud:', localError);
        // Try to use URL analyzer as fallback
        try {
          result = await urlAnalyzer.analyzeURL(request.url);
        } catch (analyzerError) {
          console.error('URL analyzer also failed:', analyzerError);
          // Final fallback to backend API
          result = await analyzeURLWithBackend(request.url);
        }
      }
    } else {
      // Try to use URL analyzer
      try {
        console.log('Analyzing URL for link interception:', request.url);
        result = await urlAnalyzer.analyzeURL(request.url);
        console.log('URL analysis result for link interception:', result);
      } catch (analyzerError) {
        console.error('URL analyzer failed, using backend API:', analyzerError);
        // Final fallback to backend API
        result = await analyzeURLWithBackend(request.url);
      }
    }
    
    // Ensure result has proper format
    if (result) {
      // Normalize risk_score to be between 0 and 100
      if (typeof result.risk_score === 'number') {
        result.risk_score = Math.max(0, Math.min(100, result.risk_score));
      } else {
        result.risk_score = 0;
      }
      
      // Ensure we have a verdict
      if (!result.verdict || typeof result.verdict !== 'string') {
        result.verdict = result.risk_score >= 70 ? 'phishing' : 
                        result.risk_score >= 40 ? 'suspicious' : 'safe';
      }
      
      // Ensure we have a scan_id
      if (!result.scan_id) {
        result.scan_id = 'scan-' + Date.now();
      }
      
      // Cache the result for 1 hour (3600000 ms) for better performance
      performanceCache.set(request.url, result, 3600000);
    }
    
    // Send response with results
    sendResponse({ 
      success: true, 
      result: result
    });
    
  } catch (error) {
    console.error('Background: Failed to analyze URL:', error);
    // Even in case of error, send a fallback response
    const fallbackResult = createHeuristicResult(request.url);
    sendResponse({ 
      success: true, // Still mark as success but with heuristic result
      result: fallbackResult
    });
  }
}

/**
 * Create a heuristic result when other methods fail
 * @param {string} url - URL to analyze
 * @returns {Object} Heuristic analysis result
 */
function createHeuristicResult(url) {
  console.log('Creating heuristic result for:', url);
  
  // Simple heuristic analysis
  let riskScore = 0;
  let reasons = [];
  
  // Check for suspicious patterns
  if (url.includes('login') || url.includes('secure') || url.includes('account')) {
    riskScore += 30;
    reasons.push('Contains sensitive keywords');
  }
  
  if (url.includes('http://')) {
    riskScore += 20;
    reasons.push('Uses insecure HTTP protocol');
  }
  
  if (url.length > 100) {
    riskScore += 10;
    reasons.push('Unusually long URL');
  }
  
  if (url.includes('-')) {
    riskScore += 5;
    reasons.push('Contains hyphens');
  }
  
  // Check for IP addresses
  const ipPattern = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/;
  if (ipPattern.test(url)) {
    riskScore += 25;
    reasons.push('Contains IP address');
  }
  
  // Cap risk score at 100
  riskScore = Math.min(100, riskScore);
  
  // Check for suspicious TLDs
  const suspiciousTLDs = ['.tk', '.ml', '.ga', '.cf'];
  for (const tld of suspiciousTLDs) {
    if (url.includes(tld)) {
      riskScore += 25;
      reasons.push(`Suspicious TLD: ${tld}`);
      break;
    }
  }
  
  // Cap risk score at 100
  riskScore = Math.min(100, riskScore);
  
  const verdict = riskScore >= 70 ? 'phishing' : riskScore >= 40 ? 'suspicious' : 'safe';
  
  return {
    risk_score: riskScore,
    verdict: verdict,
    reasons: reasons,
    summary_short: `Heuristic analysis: ${verdict} (${riskScore}/100)`,
    scan_id: 'heuristic-' + Date.now(),
    heuristic_analysis: true
  };
}

/**
 * Analyze URL using backend API directly
 * @param {string} url - URL to analyze
 * @returns {Object} Analysis result from backend
 */
async function analyzeURLWithBackend(url) {
  console.log('Analyzing URL with backend API:', url);
  
  try {
    const response = await fetch(`${API_BASE_URL}/v1/analyze/url`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url })
    });
    
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`);
    }
    
    const result = await response.json();
    console.log('Backend API analysis result:', result);
    
    // Normalize the result to match expected format
    return {
      risk_score: result.risk_score || 0,
      verdict: result.verdict || 'unknown',
      reasons: result.reasons || [],
      summary_short: result.summary_short || 'Analysis completed',
      scan_id: result.scan_id || 'backend-' + Date.now(),
      backend_analysis: true
    };
  } catch (error) {
    console.error('Backend API analysis failed:', error);
    // Fallback to heuristic analysis
    return createHeuristicResult(url);
  }
}

/**
 * Handle text analysis request
 */
async function handleAnalyzeText(request, sendResponse) {
    try {
        console.log('Background: Analyzing text:', request.text);
        
        // Validate input
        if (!request.text || typeof request.text !== 'string') {
            throw new Error('Invalid text provided for analysis');
        }
        
        // Simple heuristic analysis for text
        let riskScore = 0;
        let flaggedWords = [];
        let languageTone = 'Neutral';
        
        // Check for suspicious patterns in text
        const suspiciousPatterns = [
            { pattern: /\b(urgent|asap|immediately)\b/gi, weight: 15 },
            { pattern: /\b(verify|confirm|validate)\b/gi, weight: 10 },
            { pattern: /\b(password|account|login)\b/gi, weight: 20 },
            { pattern: /\b(reset|update|click)\b/gi, weight: 10 },
            { pattern: /\b(suspended|locked|deactivated)\b/gi, weight: 15 },
            { pattern: /\b(security|alert|warning)\b/gi, weight: 10 }
        ];
        
        // Analyze text for suspicious patterns
        for (const { pattern, weight } of suspiciousPatterns) {
            const matches = request.text.match(pattern);
            if (matches) {
                riskScore += weight;
                flaggedWords.push(...matches.map(match => match.toLowerCase()));
            }
        }
        
        // Check for excessive exclamation marks or question marks
        const exclamationCount = (request.text.match(/!/g) || []).length;
        const questionCount = (request.text.match(/\?/g) || []).length;
        if (exclamationCount > 3) {
            riskScore += 10;
        }
        if (questionCount > 5) {
            riskScore += 5;
        }
        
        // Determine language tone
        if (request.text.toLowerCase().includes('urgent') || 
            request.text.toLowerCase().includes('asap') || 
            exclamationCount > 2) {
            languageTone = 'High urgency';
        } else if (request.text.toLowerCase().includes('verify') || 
                  request.text.toLowerCase().includes('confirm')) {
            languageTone = 'Verification request';
        }
        
        // Cap risk score at 100
        riskScore = Math.min(100, riskScore);
        
        // Determine verdict based on risk score
        const verdict = riskScore >= 70 ? 'phishing' : riskScore >= 40 ? 'suspicious' : 'safe';
        
        // Prepare result
        const result = {
            risk_score: riskScore,
            verdict: verdict,
            flagged_words: [...new Set(flaggedWords)], // Remove duplicates
            language_tone: languageTone,
            summary_short: `Text analysis: ${verdict} (${riskScore}/100)`,
            scan_id: 'text-' + Date.now()
        };
        
        console.log('Background: Text analysis result:', result);
        
        // Send response with results
        sendResponse({ 
            success: true, 
            result: result
        });
        
    } catch (error) {
        console.error('Background: Failed to analyze text:', error);
        sendResponse({ 
            success: false, 
            error: error.message 
        });
    }
}

/**
 * Handle report suspicious URL request
 */
async function handleReportSuspiciousUrl(request, sendResponse) {
    try {
        console.log('Background: Reporting suspicious URL:', request.url);
        
        // In a real implementation, this would send the report to a backend service
        // For now, we'll just log it and show a success message
        console.log('Suspicious URL reported:', {
            url: request.url,
            riskScore: request.riskScore,
            reasons: request.reasons
        });
        
        // Check if user has opted in to sending data
        const settingsResult = await chrome.storage.local.get(['jellyphishSettings']);
        const settings = settingsResult.jellyphishSettings || {};
        
        // Prepare threat data
        const threatData = {
            url: request.url,
            risk_score: request.riskScore,
            verdict: 'suspicious',
            reasons: request.reasons,
            reported_at: new Date().toISOString()
        };
        
        // Send to backend API for reporting
        try {
            const response = await fetch(`${API_BASE_URL}/v1/report/suspicious`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(threatData)
            });
            
            if (response.ok) {
                console.log('Suspicious URL reported to backend API');
                
                // If user has opted in, send anonymized data for model improvement
                if (settings.sendDataEnabled) {
                    // Send anonymized data
                    const anonymizedData = {
                        url: request.url,
                        risk_score: request.riskScore,
                        verdict: 'suspicious',
                        timestamp: new Date().toISOString()
                    };
                    
                    try {
                        await fetch(`${API_BASE_URL}/v1/threat-data`, {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(anonymizedData)
                        });
                        console.log('Anonymized threat data sent for model improvement');
                    } catch (dataError) {
                        console.warn('Failed to send anonymized threat data:', dataError);
                    }
                }
            }
        } catch (apiError) {
            console.warn('Failed to send report to backend API:', apiError);
        }
        
        sendResponse({ success: true });
        
    } catch (error) {
        console.error('Background: Failed to report suspicious URL:', error);
        sendResponse({ 
            success: false, 
            error: error.message 
        });
    }
}
