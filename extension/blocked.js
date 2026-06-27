// Get URL parameters
const urlParams = new URLSearchParams(window.location.search);
const scanId = urlParams.get('scan_id') || '';
const riskScoreParam = urlParams.get('risk_score') || '';
const verdictParam = urlParams.get('verdict') || '';
const originalUrl = urlParams.get('url') || 'Unknown URL';

// DOM elements
const suspiciousUrl = document.getElementById('suspiciousUrl');
const riskBadge = document.getElementById('riskBadge');
const riskScoreElement = document.getElementById('riskScore');
const finalVerdict = document.getElementById('finalVerdict');
const aiExplanation = document.getElementById('aiExplanation');
const technicalEvidenceList = document.getElementById('technicalEvidenceList');
const toggleTechnicalEvidence = document.getElementById('toggleTechnicalEvidence');
const technicalEvidenceContent = document.getElementById('technicalEvidenceContent');
const chevronIcon = document.getElementById('chevronIcon');
const proceedBtn = document.getElementById('proceedBtn');
const backBtn = document.getElementById('backBtn');
const downloadBtn = document.getElementById('downloadBtn');

// New forensic report buttons
const viewDetailedReportBtn = document.getElementById('viewDetailedReportBtn');
const pdfReportBtn = document.getElementById('pdfReportBtn');
const jsonDataBtn = document.getElementById('jsonDataBtn');

// XAI elements
const toggleXAIExplanation = document.getElementById('toggleXAIExplanation');
const xaiExplanationContent = document.getElementById('xaiExplanationContent');
const xaiChevronIcon = document.getElementById('xaiChevronIcon');
const xaiExplanationList = document.getElementById('xaiExplanationList');

// Set the URL immediately
suspiciousUrl.textContent = originalUrl;

// Toggle technical evidence section
toggleTechnicalEvidence.addEventListener('click', () => {
    technicalEvidenceContent.classList.toggle('expanded');
    chevronIcon.classList.toggle('rotate-180');
});

// Toggle XAI explanation section
toggleXAIExplanation.addEventListener('click', () => {
    xaiExplanationContent.classList.toggle('expanded');
    xaiChevronIcon.classList.toggle('rotate-180');
});

// Load scan data from backend
async function loadScanData() {
    try {
        // If we have URL parameters, use them directly
        if (riskScoreParam && verdictParam) {
            const data = {
                url: originalUrl,
                risk_score: parseFloat(riskScoreParam),
                verdict: verdictParam,
                gemini_explanation: `This URL was flagged as ${verdictParam} with a risk score of ${riskScoreParam}/100. Proceed with caution.`
            };
            updateUI(data);
            return;
        }
        
        // Validate scanId
        if (!scanId) {
            throw new Error('No scan ID provided. Please refresh the page or contact support.');
        }
        
        const response = await fetch(`http://localhost:8001/v1/scan/${scanId}`);
        if (!response.ok) {
            throw new Error(`Failed to load scan data: ${response.status} ${response.statusText}`);
        }
        
        const data = await response.json();
        updateUI(data);
    } catch (error) {
        // Show error state with URL parameters if available
        suspiciousUrl.textContent = originalUrl || 'Unknown URL';
        riskScoreElement.textContent = riskScoreParam || 'Error';
        finalVerdict.textContent = verdictParam || 'Failed to load data';
        aiExplanation.textContent = `Could not load detailed scan data: ${error.message}`;
        technicalEvidenceList.innerHTML = '<li class="text-gray-500">Failed to load technical details.</li>';
        
        // Update risk badge styling based on parameters
        if (riskScoreParam) {
            const riskScore = parseFloat(riskScoreParam);
            if (riskScore >= 70) {
                riskBadge.className = 'risk-badge bg-red-100 text-red-800';
            } else if (riskScore >= 40) {
                riskBadge.className = 'risk-badge bg-yellow-100 text-yellow-800';
            } else {
                riskBadge.className = 'risk-badge bg-green-100 text-green-800';
            }
            riskScoreElement.textContent = `${riskScoreParam}/100 - ${verdictParam || 'Unknown'}`;
        }
    }
}

// Update UI with scan data
function updateUI(data) {
    // Update URL
    suspiciousUrl.textContent = data.url || originalUrl || 'Unknown URL';
    
    // Update risk score and verdict
    const riskScore = data.fusion_score || data.risk_score || 0;
    const verdict = data.final_verdict || data.verdict || 'Unknown';
    
    riskScoreElement.textContent = `${riskScore}/100 - ${verdict}`;
    
    if (riskScore >= 70) {
        riskBadge.className = 'risk-badge bg-red-100 text-red-800';
    } else if (riskScore >= 40) {
        riskBadge.className = 'risk-badge bg-yellow-100 text-yellow-800';
    } else {
        riskBadge.className = 'risk-badge bg-green-100 text-green-800';
    }
    
    finalVerdict.textContent = verdict.charAt(0).toUpperCase() + verdict.slice(1);
    
    // Update AI explanation
    aiExplanation.textContent = data.gemini_explanation || 
        `This URL was flagged as ${verdict} with a risk score of ${riskScore}/100. Proceed with caution.`;
    
    // Update technical evidence
    updateTechnicalEvidence(data);
    
    // Update XAI explanations
    updateXAIExplanation(data);
}

// Update technical evidence section
function updateTechnicalEvidence(data) {
    technicalEvidenceList.innerHTML = '';
    
    // Add some default evidence if we don't have detailed data
    if (!data.analysis_summary) {
        const defaultEvidence = [
            "Suspicious URL pattern detected",
            "Domain reputation check flagged concerns",
            "AI analysis indicates potential risk"
        ];
        
        defaultEvidence.forEach(item => {
            const li = document.createElement('li');
            li.className = 'flex items-start';
            li.innerHTML = `
                <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
                <span>${item}</span>
            `;
            technicalEvidenceList.appendChild(li);
        });
        return;
    }
    
    // Domain age
    if (data.analysis_summary && data.analysis_summary.whois_summary) {
        const domainAge = data.analysis_summary.whois_summary.domain_age_days;
        if (domainAge !== undefined) {
            const li = document.createElement('li');
            li.className = 'flex items-start';
            li.innerHTML = `
                <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
                <span><strong>Domain Age:</strong> ${domainAge} days</span>
            `;
            technicalEvidenceList.appendChild(li);
        }
    }
    
    // SSL certificate
    if (data.analysis_summary && data.analysis_summary.ssl_summary) {
        const ssl = data.analysis_summary.ssl_summary;
        const li = document.createElement('li');
        li.className = 'flex items-start';
        li.innerHTML = `
            <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
            <span><strong>SSL Certificate:</strong> Issuer: ${ssl.issuer || 'Unknown'}, Status: ${ssl.status || 'Unknown'}</span>
        `;
        technicalEvidenceList.appendChild(li);
    }
    
    // Redirect chain
    if (data.analysis_summary && data.analysis_summary.redirect_chain) {
        const li = document.createElement('li');
        li.className = 'flex items-start';
        li.innerHTML = `
            <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
            <span><strong>Redirect Chain:</strong> ${data.analysis_summary.redirect_chain.length} redirects</span>
        `;
        technicalEvidenceList.appendChild(li);
    }
    
    // Blacklist hits
    if (data.analysis_summary && data.analysis_summary.blacklist_hits) {
        const li = document.createElement('li');
        li.className = 'flex items-start';
        li.innerHTML = `
            <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
            <span><strong>Blacklist Hits:</strong> ${data.analysis_summary.blacklist_hits.join(', ')}</span>
        `;
        technicalEvidenceList.appendChild(li);
    }
    
    // SHAP features
    if (data.analysis_summary && data.analysis_summary.top_shap_features) {
        const features = data.analysis_summary.top_shap_features.slice(0, 5);
        features.forEach(feature => {
            const li = document.createElement('li');
            li.className = 'flex items-start';
            li.innerHTML = `
                <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
                <span><strong>${feature.feature}:</strong> ${feature.contribution}</span>
            `;
            technicalEvidenceList.appendChild(li);
        });
    }
    
    // Suspicious keywords
    if (data.analysis_summary && data.analysis_summary.suspicious_keywords) {
        const li = document.createElement('li');
        li.className = 'flex items-start';
        li.innerHTML = `
            <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
            <span><strong>Suspicious Keywords:</strong> ${data.analysis_summary.suspicious_keywords.join(', ')}</span>
        `;
        technicalEvidenceList.appendChild(li);
    }
    
    // Screenshot thumbnail
    if (data.analysis_summary && data.analysis_summary.screenshot_thumbnail) {
        const li = document.createElement('li');
        li.className = 'flex items-start';
        li.innerHTML = `
            <i class="fas fa-circle text-gray-400 text-xs mt-1.5 mr-2"></i>
            <span><strong>Screenshot:</strong> Available</span>
        `;
        technicalEvidenceList.appendChild(li);
    }
    
    if (technicalEvidenceList.children.length === 0) {
        const li = document.createElement('li');
        li.className = 'text-gray-400';
        li.textContent = 'No technical details available.';
        technicalEvidenceList.appendChild(li);
    }
}

// Update XAI explanation section
function updateXAIExplanation(data) {
    xaiExplanationList.innerHTML = '';
    
    // Check for XAI explanation data
    const xaiData = data.xai_explanation || data.xai || null;
    
    if (!xaiData) {
        xaiExplanationList.innerHTML = '<p class="text-gray-400">No XAI explanation available for this analysis.</p>';
        return;
    }
    
    // Add human-readable explanations
    const explanations = xaiData.explanations || [];
    if (explanations.length > 0) {
        const explanationDiv = document.createElement('div');
        explanationDiv.className = 'mb-4';
        explanationDiv.innerHTML = `
            <h4 class="font-semibold mb-2">AI Decision Explanation:</h4>
            <ul class="space-y-2">
        `;
        
        explanations.forEach(exp => {
            const li = document.createElement('li');
            li.className = 'flex items-start';
            li.innerHTML = `
                <i class="fas fa-lightbulb text-yellow-500 text-xs mt-1.5 mr-2"></i>
                <span>${exp}</span>
            `;
            explanationDiv.appendChild(li);
        });
        
        explanationDiv.innerHTML += `</ul>`;
        xaiExplanationList.appendChild(explanationDiv);
    }
    
    // Add top features
    const topFeatures = xaiData.top_features || xaiData.feature_importance || [];
    if (topFeatures.length > 0) {
        const featuresDiv = document.createElement('div');
        featuresDiv.className = 'border-t border-yellow-200 pt-4';
        featuresDiv.innerHTML = `
            <h4 class="font-semibold mb-2">Key Contributing Factors:</h4>
            <ul class="space-y-2">
        `;
        
        // Show top 5 features
        topFeatures.slice(0, 5).forEach(feature => {
            const li = document.createElement('li');
            li.className = 'flex items-start';
            
            // Get feature name and importance
            const featureName = feature.feature || 'Unknown Feature';
            const importance = feature.importance || feature.abs_importance || 0;
            
            // Create visual indicator for importance
            const importanceBar = Math.round(Math.abs(importance) * 100);
            
            li.innerHTML = `
                <i class="fas fa-chart-line text-yellow-500 text-xs mt-1.5 mr-2"></i>
                <div class="flex-1">
                    <div class="flex justify-between mb-1">
                        <span class="font-medium">${featureName}</span>
                        <span class="text-sm">${importance >= 0 ? '+' : ''}${importance.toFixed(3)}</span>
                    </div>
                    <div class="w-full bg-gray-200 rounded-full h-2">
                        <div class="bg-yellow-500 h-2 rounded-full" style="width: ${importanceBar}%"></div>
                    </div>
                </div>
            `;
            featuresDiv.appendChild(li);
        });
        
        featuresDiv.innerHTML += `</ul>`;
        xaiExplanationList.appendChild(featuresDiv);
    }
    
    // Add confidence information
    if (xaiData.confidence) {
        const confidenceDiv = document.createElement('div');
        confidenceDiv.className = 'border-t border-yellow-200 pt-4 mt-4 text-sm';
        confidenceDiv.innerHTML = `
            <div class="flex items-center">
                <i class="fas fa-shield-alt text-yellow-500 mr-2"></i>
                <span>Explanation Confidence: <strong>${(xaiData.confidence * 100).toFixed(1)}%</strong></span>
            </div>
            <div class="text-xs text-gray-500 mt-1">Based on ${xaiData.methods_used ? xaiData.methods_used.join(', ') : 'heuristic'} analysis</div>
        `;
        xaiExplanationList.appendChild(confidenceDiv);
    }
    
    if (xaiExplanationList.children.length === 0) {
        xaiExplanationList.innerHTML = '<p class="text-gray-400">No XAI explanation data available.</p>';
    }
}

// Button event listeners
proceedBtn.addEventListener('click', async () => {
    const proceed = confirm(
        '⚠️ FINAL WARNING ⚠️\n\n' +
        'You are about to visit a potentially dangerous website.\n\n' +
        '🚫 DO NOT enter personal information\n' +
        '🚫 DO NOT download files\n' +
        '🚫 DO NOT enter passwords or credit card details\n\n' +
        'Are you sure you want to continue at your own risk?'
    );
    
    if (proceed) {
        try {
            // Record override to backend if we have a scan ID
            if (scanId && scanId !== 'pattern-block') {
                await fetch(`http://localhost:8001/v1/override/${scanId}`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        action: 'proceed_anyway',
                        url: originalUrl
                    })
                });
            }
            
            // Add the URL to a bypass list in chrome.storage to prevent re-blocking
            try {
                // Get current bypass list
                const result = await chrome.storage.local.get(['jellyphish_bypass_list']);
                const bypassList = result.jellyphish_bypass_list ? JSON.parse(result.jellyphish_bypass_list) : [];
                
                // Add URL if not already in list
                if (!bypassList.includes(originalUrl)) {
                    bypassList.push(originalUrl);
                    await chrome.storage.local.set({ 'jellyphish_bypass_list': JSON.stringify(bypassList) });
                }
            } catch (storageError) {
                console.warn('Could not store bypass list:', storageError);
            }
            
            // Navigate to the original URL
            if (originalUrl && originalUrl !== 'Unknown URL') {
                window.location.href = originalUrl;
            } else {
                alert('Cannot proceed: Original URL not available.');
            }
        } catch (error) {
            console.error('Failed to record override:', error);
            // Still proceed even if we can't record the override
            if (originalUrl && originalUrl !== 'Unknown URL') {
                window.location.href = originalUrl;
            } else {
                alert('Cannot proceed: Original URL not available.');
            }
        }
    }
});

backBtn.addEventListener('click', () => {
    // Try to go back, but if that fails, close the tab
    try {
        if (window.history.length > 1) {
            window.history.back();
        } else {
            // If no history, try to close the tab (this might not work due to browser security)
            window.close();
            // Fallback: redirect to a safe page
            window.location.href = 'about:blank';
        }
    } catch (e) {
        // Fallback: redirect to a safe page
        window.location.href = 'about:blank';
    }
});

downloadBtn.addEventListener('click', async () => {
    try {
        // Show clear options for different report formats with a custom modal
        const format = await showFormatSelectionDialog();
        
        if (!format) return; // User cancelled
        
        const reportFormat = format.toLowerCase();
        
        // Instead of opening in a new tab, download the file directly
        let reportUrl;
        if (scanId && scanId !== 'pattern-block') {
            reportUrl = `http://localhost:8001/v1/report/${scanId}?format=${reportFormat}`;
        } else {
            // For pattern-based blocks, we need to first analyze the URL to get a proper scan ID
            // Create a basic report for pattern-based blocks
            try {
                // First, analyze the URL to get a proper scan ID
                const analyzeResponse = await fetch('http://localhost:8001/v1/analyze/url', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ url: originalUrl })
                });
                
                if (analyzeResponse.ok) {
                    const analyzeData = await analyzeResponse.json();
                    const newScanId = analyzeData.scan_id || 'unknown';
                    reportUrl = `http://localhost:8001/v1/report/${newScanId}?format=${reportFormat}`;
                } else {
                    // Fallback to using a mock scan ID
                    reportUrl = `http://localhost:8001/v1/report/pattern-block-${Date.now()}?format=${reportFormat}`;
                }
            } catch (analyzeError) {
                console.error('Analysis failed:', analyzeError);
                // If analysis fails, use a fallback URL
                reportUrl = `http://localhost:8001/v1/report/pattern-block-${Date.now()}?format=${reportFormat}`;
            }
        }
        
        // Show loading indicator
        const originalText = downloadBtn.innerHTML;
        downloadBtn.innerHTML = '<i class="fas fa-spinner fa-spin mr-2"></i>Preparing Report...';
        downloadBtn.disabled = true;
        
        try {
            console.log('Fetching report from:', reportUrl);
            const response = await fetch(reportUrl);
            
            if (!response.ok) {
                const errorText = await response.text();
                throw new Error(`HTTP ${response.status}: ${response.statusText}\n${errorText}`);
            }
            
            const arrayBuffer = await response.arrayBuffer();
            const contentType = response.headers.get('content-type') || '';
            const contentDisposition = response.headers.get('content-disposition') || '';
            
            console.log('Response content type:', contentType);
            console.log('Response content disposition:', contentDisposition);
            console.log('ArrayBuffer size:', arrayBuffer.byteLength);
            
            // Check if the response is empty
            if (arrayBuffer.byteLength === 0) {
                throw new Error('Received empty report file. The report generation may have failed.');
            }
            
            // Create blob from array buffer
            const blob = new Blob([arrayBuffer], { type: contentType });
            
            // Determine file extension based on content type or format
            let extension = reportFormat;
            if (contentType.includes('application/pdf')) {
                extension = 'pdf';
            } else if (contentType.includes('application/json')) {
                extension = 'json';
            }
            
            const filename = `forensic_report_${scanId || 'unknown'}.${extension}`;
            
            // Always use forced download approach
            forceDownload(blob, filename);
        } catch (downloadError) {
            console.error('Download failed:', downloadError);
            alert(`Failed to download report: ${downloadError.message}

Please make sure the JellyPhish backend server is running on port 8001.

If the problem persists, try:
1. Restarting the backend server
2. Checking if the scan ID exists
3. Contacting support.`);
        } finally {
            // Restore button state
            downloadBtn.innerHTML = originalText;
            downloadBtn.disabled = false;
        }
    } catch (error) {
        console.error('Report preparation failed:', error);
        alert(`Failed to prepare report: ${error.message}\n\nPlease make sure the JellyPhish backend server is running.`);
    }
});

// New forensic report button event listeners
viewDetailedReportBtn.addEventListener('click', async () => {
    await downloadReport('pdf', true); // View in browser
});

pdfReportBtn.addEventListener('click', async () => {
    await downloadReport('pdf', false); // Download
});

jsonDataBtn.addEventListener('click', async () => {
    await downloadReport('json', false); // Download
});

// Download report function
async function downloadReport(format, viewInBrowser = false) {
    try {
        let reportUrl;
        if (scanId && scanId !== 'pattern-block') {
            reportUrl = `http://localhost:8001/v1/report/${scanId}?format=${format}`;
        } else {
            // For pattern-based blocks, we need to first analyze the URL to get a proper scan ID
            try {
                // First, analyze the URL to get a proper scan ID
                const analyzeResponse = await fetch('http://localhost:8001/v1/analyze/url', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ url: originalUrl })
                });
                
                if (analyzeResponse.ok) {
                    const analyzeData = await analyzeResponse.json();
                    const newScanId = analyzeData.scan_id || 'unknown';
                    reportUrl = `http://localhost:8001/v1/report/${newScanId}?format=${format}`;
                } else {
                    // Fallback to using a mock scan ID
                    reportUrl = `http://localhost:8001/v1/report/pattern-block-${Date.now()}?format=${format}`;
                }
            } catch (analyzeError) {
                console.error('Analysis failed:', analyzeError);
                // If analysis fails, use a fallback URL
                reportUrl = `http://localhost:8001/v1/report/pattern-block-${Date.now()}?format=${format}`;
            }
        }
        
        console.log('Fetching report from:', reportUrl);
        const response = await fetch(reportUrl);
        
        if (!response.ok) {
            const errorText = await response.text();
            throw new Error(`HTTP ${response.status}: ${response.statusText}\n${errorText}`);
        }
        
        const arrayBuffer = await response.arrayBuffer();
        const contentType = response.headers.get('content-type') || '';
        
        console.log('Response content type:', contentType);
        console.log('ArrayBuffer size:', arrayBuffer.byteLength);
        
        // Check if the response is empty
        if (arrayBuffer.byteLength === 0) {
            throw new Error('Received empty report file. The report generation may have failed.');
        }
        
        // Create blob from array buffer
        const blob = new Blob([arrayBuffer], { type: contentType });
        
        const filename = `forensic_report_${scanId || 'unknown'}.${format}`;
        
        if (viewInBrowser) {
            // Open in browser tab for viewing
            const url = URL.createObjectURL(blob);
            window.open(url, '_blank');
        } else {
            // Force download
            forceDownload(blob, filename);
        }
    } catch (error) {
        console.error('Report operation failed:', error);
        alert(`Failed to ${viewInBrowser ? 'view' : 'download'} report: ${error.message}

Please make sure the JellyPhish backend server is running on port 8001.

If the problem persists, try:
1. Restarting the backend server
2. Checking if the scan ID exists
3. Contacting support.`);
    }
}

// Force download function - ensures file is downloaded, not opened in browser
function forceDownload(blob, filename) {
    try {
        // Create a temporary URL for the blob
        const url = URL.createObjectURL(blob);
        
        // Create a temporary anchor element
        const a = document.createElement('a');
        a.style.display = 'none';
        a.href = url;
        a.download = filename; // This forces download instead of opening in browser
        
        // Append to document, click, and remove
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        
        // Clean up the URL after a delay
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        
        console.log('Download initiated for:', filename);
    } catch (error) {
        console.error('Force download failed:', error);
        alert(`Download failed: ${error.message}\n\nTry right-clicking the download button and selecting "Save Link As..."`);
    }
}

// Custom format selection dialog
function showFormatSelectionDialog() {
    return new Promise((resolve) => {
        // Create modal dialog for format selection
        const modal = document.createElement('div');
        modal.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0, 0, 0, 0.7);
            display: flex;
            justify-content: center;
            align-items: center;
            z-index: 10000;
        `;
        
        const dialog = document.createElement('div');
        dialog.style.cssText = `
            background: var(--bg-secondary);
            border-radius: 8px;
            padding: 2rem;
            width: 90%;
            max-width: 400px;
            border: 1px solid var(--border-color);
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.5);
            color: var(--text-primary);
        `;
        
        dialog.innerHTML = `
            <h2 style="margin-top: 0; color: var(--text-primary);">Select Report Format</h2>
            <p style="color: var(--text-secondary); margin-bottom: 1.5rem;">Choose the format for your forensic report:</p>
            <div style="display: flex; flex-direction: column; gap: 1rem;">
                <button id="pdfOption" class="modern-button btn-primary" style="width: 100%; justify-content: center;">
                    <i class="fas fa-file-pdf mr-2"></i>
                    PDF Report
                </button>
                <button id="jsonOption" class="modern-button btn-secondary" style="width: 100%; justify-content: center;">
                    <i class="fas fa-file-code mr-2"></i>
                    JSON Data
                </button>
                <button id="cancelOption" class="modern-button btn-danger" style="width: 100%; justify-content: center;">
                    <i class="fas fa-times mr-2"></i>
                    Cancel
                </button>
            </div>
        `;
        
        modal.appendChild(dialog);
        document.body.appendChild(modal);
        
        // Add event listeners using event delegation
        dialog.addEventListener('click', (e) => {
            if (e.target.id === 'pdfOption') {
                document.body.removeChild(modal);
                resolve('pdf');
            } else if (e.target.id === 'jsonOption') {
                document.body.removeChild(modal);
                resolve('json');
            } else if (e.target.id === 'cancelOption') {
                document.body.removeChild(modal);
                resolve(null);
            }
        });
        
        // Close on escape key
        modal.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                document.body.removeChild(modal);
                resolve(null);
            }
        });
    });
}

// Load scan data when page loads
document.addEventListener('DOMContentLoaded', loadScanData);