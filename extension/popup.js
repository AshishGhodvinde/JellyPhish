/**
 * JellyPhish Popup Script
 * Handles popup UI interactions and communication with background script
 */

// Fallback URL validation function (defined first so it's always available)
const fallbackURLValidator = {
    validate: function(urlString) {
        if (!urlString || typeof urlString !== 'string') {
            return {
                isValid: false,
                error: 'Invalid URL format. Please enter a full link like https://example.com/login'
            };
        }

        urlString = urlString.trim();

        // Simple validation
        if (!urlString.includes('.') || 
            (!urlString.startsWith('http://') && !urlString.startsWith('https://'))) {
            // Try to prepend https://
            if (!urlString.startsWith('http://') && !urlString.startsWith('https://')) {
                urlString = 'https://' + urlString;
            }
        }

        try {
            new URL(urlString);
            return {
                isValid: true,
                url: urlString
            };
        } catch (e) {
            return {
                isValid: false,
                error: 'Invalid URL format. Please enter a full link like https://example.com/login'
            };
        }
    }
};

// Initialize URLValidator with fallback
let URLValidator = fallbackURLValidator;

// Try to import URL validator in a Manifest V3 compatible way
try {
    // In Manifest V3, we need to dynamically import the script
    if (typeof chrome !== 'undefined' && chrome.runtime) {
        // This is a browser extension popup, URL validator should be available through background
        console.log('Using background script for URL validation');
    } else {
        // Try direct import for other contexts
        if (typeof importScripts !== 'undefined') {
            importScripts('url_validator.js');
            URLValidator = self?.URLValidator || window?.URLValidator || fallbackURLValidator;
        }
    }
} catch (e) {
    console.warn('Failed to import URL validator, using fallback:', e);
    URLValidator = fallbackURLValidator;
}

// DOM elements
const analyzeUrlBtn = document.getElementById('analyze-url-btn');
const analyzeTextBtn = document.getElementById('analyze-text-btn');
const resolveTargetBtn = document.getElementById('resolve-target-btn');
const downloadReportBtn = document.getElementById('download-report-btn');
const downloadForensicPdfBtn = document.getElementById('download-forensic-pdf-btn');
const downloadForensicJsonBtn = document.getElementById('download-forensic-json-btn');
const resultsContent = document.getElementById('results-content');
const urlInput = document.getElementById('url-input');
const checkUrlBtn = document.getElementById('check-url-btn');

// Performance stats elements
const performanceStatsBtn = document.getElementById('performance-stats-btn');
const clearCacheBtn = document.getElementById('clear-cache-btn');

// Omni-channel elements
const startOmniBtn = document.getElementById('start-omni-btn');
const stopOmniBtn = document.getElementById('stop-omni-btn');
const checkOmniStatusBtn = document.getElementById('check-omni-status-btn');
const omniStatus = document.getElementById('omni-status');

// Debug logging
console.log('DOM Elements:');
console.log('analyzeUrlBtn:', analyzeUrlBtn);
console.log('analyzeTextBtn:', analyzeTextBtn);
console.log('downloadReportBtn:', downloadReportBtn);
console.log('downloadForensicPdfBtn:', downloadForensicPdfBtn);
console.log('downloadForensicJsonBtn:', downloadForensicJsonBtn);
console.log('performanceStatsBtn:', performanceStatsBtn);
console.log('clearCacheBtn:', clearCacheBtn);
console.log('startOmniBtn:', startOmniBtn);
console.log('stopOmniBtn:', stopOmniBtn);
console.log('checkOmniStatusBtn:', checkOmniStatusBtn);

// Current analysis result
let currentAnalysisResult = null;

// Initialize popup
document.addEventListener('DOMContentLoaded', async () => {
    console.log('🪼 JellyPhish popup initializing...');
    
    try {
        // Setup event listeners
        setupEventListeners();
        console.log('✅ Event listeners configured');
        
        // Check if we were opened with URL parameters (from View Details button)
        const urlParams = new URLSearchParams(window.location.search);
        
        if (urlParams.has('url') || urlParams.has('text') || urlParams.has('emailId') || 
            urlParams.has('result') || urlParams.has('scanResult')) {
            // We were opened from View Details button, show the report
            await handleViewDetailsReport(urlParams);
        } else {
            // Show ready status
            if (resultsContent) {
                resultsContent.innerHTML = `
                    <div class="status safe">
                        ✅ JellyPhish Ready
                    </div>
                    <div style="margin-top: 10px; font-size: 11px; opacity: 0.8;">
                        Click "Analyze current URL" or select text and click "Analyze selected text".
                    </div>
                `;
            }
        }
            
        console.log('🎉 JellyPhish popup loaded successfully');
        
    } catch (error) {
        console.error('❌ JellyPhish popup initialization failed:', error);
        
        // Show error state to user
        if (resultsContent) {
            resultsContent.innerHTML = `
                <div class="status danger">
                    ❌ Initialization Failed
                </div>
                <div style="margin-top: 10px; font-size: 11px; opacity: 0.8;">
                    ${error.message}
                    <br><br>
                    Please reload the extension or try again.
                </div>
            `;
        }
    }
});

/**
 * Setup all event listeners
 */
function setupEventListeners() {
    console.log('Setting up event listeners...');
    
    // URL Analysis Button
    if (analyzeUrlBtn) {
        analyzeUrlBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleAnalyzeCurrentUrl();
            } catch (error) {
                console.error('URL analysis button error:', error);
                showMessage('URL analysis failed to start', 'error');
            }
        });
        console.log('✅ URL analysis button listener added');
    }
    
    // Text Analysis Button
    if (analyzeTextBtn) {
        analyzeTextBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleAnalyzeSelectedText();
            } catch (error) {
                console.error('Text analysis button error:', error);
                showMessage('Text analysis failed to start', 'error');
            }
        });
        console.log('✅ Text analysis button listener added');
    }
    
    // Resolve Target Button
    if (resolveTargetBtn) {
        resolveTargetBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleResolveTarget();
            } catch (error) {
                console.error('Resolve target button error:', error);
                showMessage('Target resolution failed', 'error');
            }
        });
        console.log('✅ Resolve target button listener added');
    }
    
    // Download Report Button (downloads PDF)
    if (downloadReportBtn) {
        downloadReportBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            console.log('Download report button clicked');
            try {
                await handleDownloadReport();
            } catch (error) {
                console.error('Download report button error:', error);
                showMessage('Report download failed', 'error');
            }
        });
        console.log('✅ Download report button listener added');
    }
    

    
    // Download Forensic PDF Button
    if (downloadForensicPdfBtn) {
        downloadForensicPdfBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            console.log('Download forensic PDF button clicked');
            try {
                await handleDownloadForensicReport('pdf');
            } catch (error) {
                console.error('Download forensic PDF button error:', error);
                showMessage('Forensic PDF download failed', 'error');
            }
        });
        console.log('✅ Download forensic PDF button listener added');
    }
    
    // Download Forensic JSON Button
    if (downloadForensicJsonBtn) {
        downloadForensicJsonBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            console.log('Download forensic JSON button clicked');
            try {
                await handleDownloadForensicReport('json');
            } catch (error) {
                console.error('Download forensic JSON button error:', error);
                showMessage('Forensic JSON download failed', 'error');
            }
        });
        console.log('✅ Download forensic JSON button listener added');
    }
    
    // Performance Stats Button
    if (performanceStatsBtn) {
        performanceStatsBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleShowPerformanceStats();
            } catch (error) {
                console.error('Performance stats button error:', error);
                showMessage('Failed to get performance stats', 'error');
            }
        });
        console.log('✅ Performance stats button listener added');
    }
    
    // Clear Cache Button
    if (clearCacheBtn) {
        clearCacheBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleClearCache();
            } catch (error) {
                console.error('Clear cache button error:', error);
                showMessage('Failed to clear cache', 'error');
            }
        });
        console.log('✅ Clear cache button listener added');
    }
    
    // Check URL Button
    if (checkUrlBtn) {
        checkUrlBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleCheckUrl();
            } catch (error) {
                console.error('Check URL button error:', error);
                showMessage('URL check failed to start', 'error');
            }
        });
        console.log('✅ Check URL button listener added');
    }
    
    // Omni-channel Buttons
    if (startOmniBtn) {
        startOmniBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleStartOmniChannel();
            } catch (error) {
                console.error('Start omni-channel button error:', error);
                showMessage('Failed to start omni-channel monitoring', 'error');
            }
        });
        console.log('✅ Start omni-channel button listener added');
    }
    
    if (stopOmniBtn) {
        stopOmniBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleStopOmniChannel();
            } catch (error) {
                console.error('Stop omni-channel button error:', error);
                showMessage('Failed to stop omni-channel monitoring', 'error');
            }
        });
        console.log('✅ Stop omni-channel button listener added');
    }
    
    if (checkOmniStatusBtn) {
        checkOmniStatusBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleCheckOmniChannelStatus();
            } catch (error) {
                console.error('Check omni-channel status button error:', error);
                showMessage('Failed to check omni-channel status', 'error');
            }
        });
        console.log('✅ Check omni-channel status button listener added');
    }
    
    console.log('✅ All event listeners configured');
}

/**
 * Handle analyze current URL
 */
async function handleAnalyzeCurrentUrl() {
    console.log('Popup: Starting URL analysis...');
    showLoading();
    hideMessages();
    
    try {
        // Get current tab
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.url) {
            throw new Error('Could not get current tab URL');
        }
        
        // Show loading message
        if (resultsContent) {
            resultsContent.innerHTML = `
                <div class="loading">
                    <div class="spinner"></div>
                    <div>Analyzing current URL...</div>
                </div>
            `;
        }
        
        console.log('Popup: Sending message to background for URL:', tab.url);
        // Send message to background script for URL analysis
        const response = await sendMessage({
            type: 'ANALYZE_CURRENT_URL',
            url: tab.url
        });
        console.log('Popup: Received response from background:', response);
        
        if (response && response.success && response.result) {
            console.log('Popup: URL analysis completed successfully:', response.result);
            // Log specific values
            console.log('Popup: risk_score:', response.result.risk_score, 'type:', typeof response.result.risk_score);
            console.log('Popup: verdict:', response.result.verdict, 'type:', typeof response.result.verdict);
            
            currentAnalysisResult = response.result;
            displayResults(response.result);
            
            // Enable download button
            if (downloadReportBtn) {
                downloadReportBtn.disabled = false;
            }
            
            // Show success message
            const riskScore = response.result.risk_score || 0;
            const verdict = response.result.verdict || 'unknown';
            showMessage(`Analysis complete! Risk: ${riskScore}/100 (${verdict.toUpperCase()})`, 'success');
            
        } else {
            throw new Error(response?.error || 'Invalid response from analysis service');
        }
        
    } catch (error) {
        console.error('Popup: URL analysis failed:', error);
        showMessage(`Analysis failed: ${error.message}`, 'error');
    } finally {
        hideLoading();
    }
}

/**
 * Handle analyze selected text
 */
async function handleAnalyzeSelectedText() {
    console.log('Starting text analysis...');
    showLoading();
    hideMessages();
    
    try {
        // Get current tab
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.url) {
            throw new Error('Could not get current tab');
        }
        
        // Get selected text from the active tab
        let selectedText = '';
        try {
            // Execute script to get selected text
            const results = await chrome.scripting.executeScript({
                target: { tabId: tab.id },
                func: () => window.getSelection().toString()
            });
            
            if (results && results[0] && results[0].result) {
                selectedText = results[0].result;
            }
        } catch (scriptError) {
            console.warn('Could not get selected text:', scriptError);
        }
        
        // If no selected text, show error
        if (!selectedText || selectedText.trim().length === 0) {
            throw new Error('No text selected. Please select some text on the page and try again.');
        }
        
        // Show loading message
        if (resultsContent) {
            resultsContent.innerHTML = `
                <div class="loading">
                    <div class="spinner"></div>
                    <div>Analyzing selected text...</div>
                </div>
            `;
        }
        
        // Send message to background script for text analysis
        const response = await sendMessage({
            type: 'ANALYZE_SELECTED_TEXT',
            text: selectedText,
            currentUrl: tab.url
        });
        
        if (response && response.success && response.result) {
            console.log('Text analysis completed successfully:', response.result);
            currentAnalysisResult = response.result;
            
            // Ensure we have proper values for display
            const nlpScore = response.result.nlp_score || response.result.risk_score || 0;
            const verdict = response.result.verdict || 'unknown';
            
            // Update the result object with proper values
            response.result.risk_score = nlpScore;
            response.result.verdict = verdict;
            
            displayResults(response.result);
            
            // Enable download button
            if (downloadReportBtn) {
                downloadReportBtn.disabled = false;
            }
            
            // Show success message
            showMessage(`Text analysis complete! Risk: ${nlpScore}/100 (${verdict.toUpperCase()})`, 'success');
            
        } else {
            throw new Error(response?.error || 'Invalid response from text analysis service');
        }
        
    } catch (error) {
        console.error('Text analysis failed:', error);
        showMessage(`Text analysis failed: ${error.message}`, 'error');
    } finally {
        hideLoading();
    }
}

/**
 * Handle check URL
 */
async function handleCheckUrl() {
    console.log('Popup: Starting URL check...');
    showLoading();
    hideMessages();
    
    try {
        // Get URL from input
        const url = urlInput?.value?.trim();
        if (!url) {
            throw new Error('Please enter a URL to check');
        }
        
        // Validate URL format using our validator (should never be null now)
        if (!URLValidator) {
            console.error('URLValidator is null, using fallback validation');
            // Fallback validation
            try {
                new URL(url);
                // If we get here, it's a valid URL
            } catch (e) {
                throw new Error('Invalid URL format. Please enter a full link like https://example.com/login');
            }
        } else {
            const validation = URLValidator.validate(url);
            if (!validation.isValid) {
                throw new Error(validation.error);
            }
        }
        
        // For simplicity, we'll just check if it's a valid URL format
        let validatedUrl = url;
        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            validatedUrl = 'https://' + url;
        }
        
        // Show loading message
        if (resultsContent) {
            resultsContent.innerHTML = `
                <div class="loading">
                    <div class="spinner"></div>
                    <div>Checking URL...</div>
                </div>
            `;
        }
        
        console.log('Popup: Sending message to background for URL:', validatedUrl);
        // Send message to background script for URL analysis
        const response = await sendMessage({
            type: 'ANALYZE_CURRENT_URL',
            url: validatedUrl
        });
        console.log('Popup: Received response from background:', response);
        
        if (response && response.success && response.result) {
            console.log('Popup: URL check completed successfully:', response.result);
            currentAnalysisResult = response.result;
            displayResults(response.result);
            
            // Enable download button
            if (downloadReportBtn) {
                downloadReportBtn.disabled = false;
            }
            
            // Show success message
            const riskScore = response.result.risk_score || 0;
            const verdict = response.result.verdict || 'unknown';
            showMessage(`URL check complete! Risk: ${riskScore}/100 (${verdict.toUpperCase()})`, 'success');
            
        } else {
            throw new Error(response?.error || 'Invalid response from analysis service');
        }
        
    } catch (error) {
        console.error('Popup: URL check failed:', error);
        showMessage(`URL check failed: ${error.message}`, 'error');
    } finally {
        hideLoading();
    }
}

/**
 * Handle resolve target
 */
async function handleResolveTarget() {
    console.log('Starting target resolution...');
    showLoading();
    hideMessages();
    
    try {
        // Show loading message
        if (resultsContent) {
            resultsContent.innerHTML = `
                <div class="loading">
                    <div class="spinner"></div>
                    <div>Resolving target...</div>
                </div>
            `;
        }
        
        // Send message to background script for target resolution
        const response = await sendMessage({
            type: 'RESOLVE_TARGET',
            originUrl: currentAnalysisResult?.url || '',
            selector: '' // In a real implementation, this would be the element selector
        });
        
        if (response && response.success && response.result) {
            console.log('Target resolution completed successfully:', response.result);
            displayResults(response.result);
            
            // Show success message
            showMessage('Target resolved successfully', 'success');
            
        } else {
            throw new Error(response?.error || 'Invalid response from resolution service');
        }
        
    } catch (error) {
        console.error('Target resolution failed:', error);
        showMessage(`Target resolution failed: ${error.message}`, 'error');
    } finally {
        hideLoading();
    }
}

/**
 * Handle download report
 */
async function handleDownloadReport() {
    console.log('handleDownloadReport called');
    if (!currentAnalysisResult) {
        console.log('No analysis result available for download');
        showMessage('No analysis result available for download', 'error');
        return;
    }
    
    // If we don't have a scan_id, we can't download a report from the backend
    // In this case, we'll show an error message
    if (!currentAnalysisResult.scan_id) {
        console.log('No scan ID available for report download');
        showMessage('Report not available for this analysis result', 'error');
        return;
    }
    
    try {
        showMessage('Downloading report...', 'info');
        
        // Send message to background script to get report data
        const response = await sendMessage({
            type: 'DOWNLOAD_REPORT',
            scanId: currentAnalysisResult.scan_id,
            format: 'pdf'
        });
        
        console.log('Download report response:', response);
        if (response && response.success && response.data) {
            // Create blob from array buffer
            const blob = new Blob([response.data], { type: response.contentType });
            
            // Create download link
            const url = URL.createObjectURL(blob);
            
            // Create temporary link and trigger download
            const a = document.createElement('a');
            a.href = url;
            a.download = response.filename || `jellyphish_report_${currentAnalysisResult.scan_id}.pdf`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            
            // Clean up the object URL after a delay
            setTimeout(() => URL.revokeObjectURL(url), 10000);
            
            showMessage('Report downloaded!', 'success');
        } else {
            throw new Error(response?.error || 'Failed to download report');
        }
        
    } catch (error) {
        console.error('Report download failed:', error);
        showMessage(`Failed to download report: ${error.message}`, 'error');
    }
}

/**
 * Handle download forensic report (PDF or JSON)
 */
async function handleDownloadForensicReport(format) {
    console.log('handleDownloadForensicReport called with format:', format);
    if (!currentAnalysisResult) {
        console.log('No analysis result available for download');
        showMessage('No analysis result available for download', 'error');
        return;
    }
    
    // If we don't have a scan_id, we can't download a report from the backend
    // In this case, we'll show an error message
    if (!currentAnalysisResult.scan_id) {
        console.log('No scan ID available for forensic report download');
        showMessage('Forensic report not available for this analysis result', 'error');
        return;
    }
    
    try {
        showMessage(`Generating ${format.toUpperCase()} forensic report...`, 'info');
        
        // Generate filename with timestamp
        const domain = new URL(currentAnalysisResult.url).hostname;
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-').replace('T', '_').slice(0, 19);
        const filename = `jellyphish_forensic_${domain}_${timestamp}.${format}`;
        
        // Send message to background script to generate and download forensic report
        const response = await sendMessage({
            type: 'DOWNLOAD_FORENSIC_REPORT',
            scanId: currentAnalysisResult.scan_id,
            format: format,
            filename: filename
        });
        
        console.log('Download forensic report response:', response);
        if (response && response.success && response.data) {
            // Create blob from array buffer
            const blob = new Blob([response.data], { type: response.contentType });
            
            // Create download link
            const url = URL.createObjectURL(blob);
            
            // Create temporary link and trigger download
            const a = document.createElement('a');
            a.href = url;
            a.download = response.filename || filename;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            
            // Clean up the object URL after a delay
            setTimeout(() => URL.revokeObjectURL(url), 10000);
            
            showMessage(`${format.toUpperCase()} forensic report downloaded!`, 'success');
        } else {
            throw new Error(response?.error || `Failed to download ${format} report`);
        }
        
    } catch (error) {
        console.error('Forensic report download failed:', error);
        showMessage(`Failed to download ${format} report: ${error.message}`, 'error');
    }
}

/**
 * Handle show performance stats
 */
async function handleShowPerformanceStats() {
    try {
        // Send message to background script to get performance stats
        const response = await sendMessage({
            type: 'GET_PERFORMANCE_STATS'
        });
        
        if (response && response.success && response.stats) {
            displayPerformanceStats(response.stats);
        } else {
            throw new Error(response?.error || 'Failed to get performance stats');
        }
        
    } catch (error) {
        console.error('Failed to get performance stats:', error);
        showMessage(`Failed to get performance stats: ${error.message}`, 'error');
    }
}

/**
 * Handle clear cache
 */
async function handleClearCache() {
    try {
        const response = await sendMessage({
            type: 'CLEAR_CACHE'
        });
        
        if (response && response.success) {
            showMessage('Cache cleared successfully!', 'success');
        } else {
            throw new Error(response?.error || 'Failed to clear cache');
        }
        
    } catch (error) {
        console.error('Failed to clear cache:', error);
        showMessage(`Failed to clear cache: ${error.message}`, 'error');
    }
}

/**
 * Handle start omni-channel monitoring
 */
async function handleStartOmniChannel() {
    try {
        const response = await sendMessage({
            type: 'START_OMNI_CHANNEL'
        });
        
        if (response && response.success) {
            showMessage('Omni-channel monitoring started!', 'success');
            // Update status display
            if (omniStatus) {
                omniStatus.innerHTML = '<span style="color: #4caf50;">🟢 Monitoring Active</span>';
            }
        } else {
            throw new Error(response?.error || 'Failed to start omni-channel monitoring');
        }
        
    } catch (error) {
        console.error('Failed to start omni-channel monitoring:', error);
        showMessage(`Failed to start monitoring: ${error.message}`, 'error');
    }
}

/**
 * Handle stop omni-channel monitoring
 */
async function handleStopOmniChannel() {
    try {
        const response = await sendMessage({
            type: 'STOP_OMNI_CHANNEL'
        });
        
        if (response && response.success) {
            showMessage('Omni-channel monitoring stopped!', 'success');
            // Update status display
            if (omniStatus) {
                omniStatus.innerHTML = '<span style="color: #f44336;">🔴 Monitoring Inactive</span>';
            }
        } else {
            throw new Error(response?.error || 'Failed to stop omni-channel monitoring');
        }
        
    } catch (error) {
        console.error('Failed to stop omni-channel monitoring:', error);
        showMessage(`Failed to stop monitoring: ${error.message}`, 'error');
    }
}

/**
 * Handle check omni-channel status
 */
async function handleCheckOmniChannelStatus() {
    try {
        const response = await sendMessage({
            type: 'CHECK_OMNI_CHANNEL_STATUS'
        });
        
        if (response && response.success && response.status) {
            const status = response.status;
            const statusText = status.is_monitoring 
                ? `<span style="color: #4caf50;">🟢 Active</span> | ` +
                  `Email: ${status.email_detections} | Web: ${status.web_app_detections}`
                : `<span style="color: #f44336;">🔴 Inactive</span>`;
            
            if (omniStatus) {
                omniStatus.innerHTML = `Status: ${statusText}<br>Total Detections: ${status.total_detections}`;
            }
            
            showMessage(`Status checked successfully`, 'success');
        } else {
            throw new Error(response?.error || 'Failed to check omni-channel status');
        }
        
    } catch (error) {
        console.error('Failed to check omni-channel status:', error);
        showMessage(`Failed to check status: ${error.message}`, 'error');
    }
}

/**
 * Display analysis results with inline explainability
 */
function displayResults(result) {
    console.log('Popup: displayResults called with:', result);
    
    if (!resultsContent) return;
    
    // Extract and validate scores and verdict
    const riskScore = typeof result.risk_score === 'number' ? result.risk_score : 
                     (result.risk_score ? parseFloat(result.risk_score) : 0);
    const verdict = (result.verdict || result.final_verdict || 
                    (riskScore >= 70 ? 'malicious' : riskScore >= 50 ? 'suspicious' : 'safe')).toLowerCase();
    
    // Get explanation and technical details
    const geminiExplanation = result.gemini_explanation || result.explanation || 
                             result.summary_short || 'No detailed explanation available.';
    const technicalBullets = Array.isArray(result.technical_bullets) ? result.technical_bullets :
                            Array.isArray(result.reasons) ? result.reasons : [];
    
    // Get top contributions for inline explainability
    const topContributions = result.top_features_contributions || result.topContributions || [];
    
    console.log('Popup: Processed values - riskScore:', riskScore, 'verdict:', verdict);
    
    // Determine status class and icon with enhanced logic - matching background script logic
    let statusClass = 'status safe';
    let statusIcon = '✅';
    let statusText = 'Safe';
    
    // Industry-ready classification logic:
    // 1. Malicious/Phishing sites (regardless of score)
    // 2. High risk sites (score >= 70)
    // 3. Suspicious sites with moderate risk (score >= 50)
    // 4. Everything else is safe
    if (verdict === 'malicious' || verdict === 'phishing' || riskScore >= 70) {
        statusClass = 'status danger';
        statusIcon = '❌';
        statusText = 'Malicious';
    } else if (verdict === 'suspicious' || riskScore >= 50) {
        statusClass = 'status warning';
        statusIcon = '⚠️';
        statusText = 'Suspicious';
    }
    
    // Build inline explainability HTML
    let explainabilityHtml = '';
    if (topContributions.length > 0) {
        explainabilityHtml = `
          <div style="margin-top: 15px; padding: 10px; background: rgba(255,255,255,0.1); border-radius: 5px;">
            <div style="margin-bottom: 10px;"><strong>Key Risk Factors:</strong></div>
            <ul style="font-size: 11px; line-height: 1.4; margin: 0; padding-left: 20px;">
              ${topContributions.slice(0, 3).map(contribution => 
                `<li>${contribution.feature}: ${Math.abs(contribution.contribution).toFixed(2)} impact</li>`
              ).join('')}
            </ul>
          </div>
        `;
    }
    
    // Build technical bullets HTML
    let bulletsHtml = '';
    if (technicalBullets.length > 0) {
        bulletsHtml = '<div style="margin-top: 15px;"><strong>Technical Evidence:</strong><ul class="technical-bullets">';
        technicalBullets.slice(0, 8).forEach(bullet => {
            // Sanitize bullet content
            const sanitizedBullet = bullet.toString().replace(/</g, '&lt;').replace(/>/g, '&gt;');
            bulletsHtml += `<li>${sanitizedBullet}</li>`;
        });
        bulletsHtml += '</ul></div>';
    }
    
    // Build results HTML with industry-level presentation
    let resultsHtml = `
        <div class="${statusClass}">
            ${statusIcon} ${statusText} (Risk Score: ${riskScore}/100)
        </div>
        
        <div style="margin-top: 15px; padding: 10px; background: rgba(255,255,255,0.1); border-radius: 5px;">
            <div style="margin-bottom: 10px;"><strong>AI Analysis:</strong></div>
            <div style="font-size: 11px; line-height: 1.4;">${geminiExplanation}</div>
        </div>
        
        ${explainabilityHtml}
        
        ${bulletsHtml}
        
        <div style="margin-top: 15px; font-size: 10px; opacity: 0.7;">
            Scan ID: ${result.scan_id || 'unknown'} | Verdict: ${verdict}
        </div>
    `;
    
    // Update results content
    resultsContent.innerHTML = resultsHtml;
    console.log('Popup: Results displayed');
    
    // Enable download buttons if we have a valid scan ID
    console.log('Checking if buttons should be enabled, scan_id:', result.scan_id);
    if (result.scan_id) {
        console.log('Enabling download buttons');
        if (downloadReportBtn) {
            console.log('Enabling downloadReportBtn');
            downloadReportBtn.disabled = false;
        }
        if (downloadForensicPdfBtn) {
            console.log('Enabling downloadForensicPdfBtn');
            downloadForensicPdfBtn.disabled = false;
        }
        if (downloadForensicJsonBtn) {
            console.log('Enabling downloadForensicJsonBtn');
            downloadForensicJsonBtn.disabled = false;
        }
        // Store the current result for download functions
        currentAnalysisResult = result;
    } else {
        console.log('Not enabling download buttons, no scan_id');
    }
}

/**
 * Display performance statistics
 */
function displayPerformanceStats(stats) {
    if (!resultsContent) return;
    
    const urlAnalyzerStats = stats.urlAnalyzer || {};
    const performanceCacheStats = stats.performanceCache || {};
    
    const statsHtml = `
        <div class="status safe">
            📊 Performance Statistics
        </div>
        
        <div style="margin-top: 15px;">
            <h3>URL Analyzer</h3>
            <div style="font-size: 12px; line-height: 1.6;">
                <div><strong>Total Analyses:</strong> ${urlAnalyzerStats.totalAnalyses || 0}</div>
                <div><strong>Queued Analyses:</strong> ${urlAnalyzerStats.queuedAnalyses || 0}</div>
                <div><strong>Batched Analyses:</strong> ${urlAnalyzerStats.batchedAnalyses || 0}</div>
                <div><strong>Average Analysis Time:</strong> ${Math.round(urlAnalyzerStats.avgAnalysisTime || 0)}ms</div>
                <div><strong>Error Count:</strong> ${urlAnalyzerStats.errorCount || 0}</div>
                <div><strong>Active Analyses:</strong> ${urlAnalyzerStats.activeAnalyses || 0}</div>
                <div><strong>Queue Size:</strong> ${urlAnalyzerStats.queueSize || 0}</div>
            </div>
            
            <h3 style="margin-top: 15px;">Performance Cache</h3>
            <div style="font-size: 12px; line-height: 1.6;">
                <div><strong>Cache Size:</strong> ${performanceCacheStats.cacheSize || 0}</div>
                <div><strong>Cache Hits:</strong> ${performanceCacheStats.metrics?.hits || 0}</div>
                <div><strong>Cache Misses:</strong> ${performanceCacheStats.metrics?.misses || 0}</div>
                <div><strong>Evictions:</strong> ${performanceCacheStats.metrics?.evictions || 0}</div>
                <div><strong>Average Response Time:</strong> ${Math.round(performanceCacheStats.metrics?.avgResponseTime || 0)}ms</div>
                <div><strong>Total Requests:</strong> ${performanceCacheStats.metrics?.totalRequests || 0}</div>
            </div>
        </div>
    `;
    
    resultsContent.innerHTML = statsHtml;
}

/**
 * Show loading indicator
 */
function showLoading() {
    // Implementation would go here if needed
}

/**
 * Hide loading indicator
 */
function hideLoading() {
    // Implementation would go here if needed
}

/**
 * Hide all messages
 */
function hideMessages() {
    // Clear any existing error or success messages from results content
    if (resultsContent) {
        // Remove any status messages but keep analysis results
        const statusElements = resultsContent.querySelectorAll('.status');
        statusElements.forEach(el => {
            if (el.textContent.includes('error') || el.textContent.includes('failed') || 
                el.textContent.includes('success') || el.textContent.includes('completed')) {
                el.remove();
            }
        });
    }
}

/**
 * Show message with proper styling - ENHANCED to make it permanently visible with close button
 */
function showMessage(message, type = 'info', autoHide = false) {
    if (!resultsContent) return;
    
    let className = 'status';
    let icon = 'ℹ️';
    
    switch (type) {
        case 'success':
            className = 'status safe';
            icon = '✅';
            break;
        case 'error':
            className = 'status danger';
            icon = '❌';
            break;
        case 'warning':
            className = 'status warning';
            icon = '⚠️';
            break;
    }
    
    // Create message element
    const messageEl = document.createElement('div');
    messageEl.className = className;
    messageEl.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <span>${icon} ${message}</span>
            <button class="dismiss-btn" style="background: none; border: none; color: inherit; font-size: 16px; cursor: pointer; padding: 0; width: 20px; height: 20px; display: flex; align-items: center; justify-content: center;">×</button>
        </div>
    `;
    
    // Add event listener to close button
    messageEl.querySelector('.dismiss-btn').addEventListener('click', () => {
        messageEl.remove();
    });
    
    // Insert at the beginning of results content
    resultsContent.insertBefore(messageEl, resultsContent.firstChild);
    
    // Auto-hide after delay ONLY if autoHide is true
    if (autoHide) {
        setTimeout(() => {
            if (messageEl.parentNode) {
                messageEl.remove();
            }
        }, type === 'error' ? 5000 : 3000);
    }
}

/**
 * Handle View Details report when popup is opened from a View Details button
 */
async function handleViewDetailsReport(urlParams) {
    console.log('Popup: Handling View Details report with params:', Object.fromEntries(urlParams));
    
    try {
        showLoading();
        
        // Show loading message
        if (resultsContent) {
            resultsContent.innerHTML = `
                <div class="loading">
                    <div class="spinner"></div>
                    <div>Loading report details...</div>
                </div>
            `;
        }
        
        // Parse the data from URL parameters
        let result = null;
        
        // Try to get result from scanResult first (email reports)
        if (urlParams.has('scanResult')) {
            try {
                result = JSON.parse(urlParams.get('scanResult'));
                console.log('Popup: Parsed scanResult:', result);
            } catch (e) {
                console.error('Popup: Failed to parse scanResult:', e);
            }
        }
        
        // Try to get result from result (URL/text reports)
        if (!result && urlParams.has('result')) {
            try {
                result = JSON.parse(urlParams.get('result'));
                console.log('Popup: Parsed result:', result);
            } catch (e) {
                console.error('Popup: Failed to parse result:', e);
            }
        }
        
        // If we have a scanId parameter, add it to the result
        if (urlParams.has('scanId') && result) {
            result.scan_id = urlParams.get('scanId');
        }
        
        // If we have result data, display it
        if (result) {
            currentAnalysisResult = result;
            displayResults(result);
            
            // Enable download buttons
            if (downloadReportBtn) downloadReportBtn.disabled = false;
            if (downloadForensicPdfBtn) downloadForensicPdfBtn.disabled = false;
            if (downloadForensicJsonBtn) downloadForensicJsonBtn.disabled = false;
            
            showMessage('Report loaded successfully', 'success', true);
        } else {
            // If no result data, show error
            if (resultsContent) {
                resultsContent.innerHTML = `
                    <div class="status danger">
                        ❌ No report data available
                    </div>
                    <div style="margin-top: 10px; font-size: 11px; opacity: 0.8;">
                        The report data could not be loaded. Please try again.
                    </div>
                `;
            }
        }
        
    } catch (error) {
        console.error('Popup: Failed to handle View Details report:', error);
        if (resultsContent) {
            resultsContent.innerHTML = `
                <div class="status danger">
                    ❌ Failed to load report
                </div>
                <div style="margin-top: 10px; font-size: 11px; opacity: 0.8;">
                    ${error.message}
                    <br><br>
                    Please try again.
                </div>
            `;
        }
    } finally {
        hideLoading();
    }
}

/**
 * Send message to background script with detailed logging
 */
function sendMessage(message) {
    return new Promise((resolve, reject) => {
        console.log('Popup: Sending message to background:', message);
        
        chrome.runtime.sendMessage(message, (response) => {
            if (chrome.runtime.lastError) {
                console.error('Popup: Error sending message to background:', chrome.runtime.lastError);
                reject(new Error(chrome.runtime.lastError.message));
            } else {
                console.log('Popup: Received response from background:', response);
                resolve(response);
            }
        });
    });
}
