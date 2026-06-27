/**
 * JellyPhish Report Page Script
 * Handles report display and download functionality
 */

// DOM elements
const reportDetails = document.getElementById('report-details');
const downloadPdfBtn = document.getElementById('download-pdf-btn');
const downloadJsonBtn = document.getElementById('download-json-btn');
const closeBtn = document.getElementById('close-btn');

// Current report data
let currentReportData = null;

// Initialize report page
document.addEventListener('DOMContentLoaded', async () => {
    console.log('🪼 JellyPhish report page initializing...');
    
    try {
        // Setup event listeners
        setupEventListeners();
        console.log('✅ Event listeners configured');
        
        // Load report data from URL parameters
        await loadReportData();
        console.log('🎉 JellyPhish report page loaded successfully');
        
    } catch (error) {
        console.error('❌ JellyPhish report page initialization failed:', error);
        
        // Show error state to user
        if (reportDetails) {
            reportDetails.innerHTML = `
                <div class="status danger">
                    ❌ Report Loading Failed
                </div>
                <div style="margin-top: 15px; font-size: 14px; opacity: 0.8;">
                    ${error.message}
                    <br><br>
                    Please try opening the report again.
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
    
    // Download PDF Button
    if (downloadPdfBtn) {
        downloadPdfBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleDownloadReport('pdf');
            } catch (error) {
                console.error('Download PDF button error:', error);
                showMessage('PDF download failed', 'error');
            }
        });
        console.log('✅ Download PDF button listener added');
    }
    
    // Download JSON Button
    if (downloadJsonBtn) {
        downloadJsonBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            try {
                await handleDownloadReport('json');
            } catch (error) {
                console.error('Download JSON button error:', error);
                showMessage('JSON download failed', 'error');
            }
        });
        console.log('✅ Download JSON button listener added');
    }
    
    // Close Button
    if (closeBtn) {
        closeBtn.addEventListener('click', (e) => {
            e.preventDefault();
            try {
                window.close();
            } catch (error) {
                console.error('Close button error:', error);
                // If window.close() fails, redirect to about:blank
                window.location.href = 'about:blank';
            }
        });
        console.log('✅ Close button listener added');
    }
    
    // Listen for messages from background script
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
        if (request.type === 'GET_CURRENT_REPORT_DATA') {
            // Send current report data back to background script
            sendResponse({
                success: true,
                data: currentReportData
            });
            return true; // Keep message channel open for async response
        }
    });
    
    console.log('✅ All event listeners configured');
}

/**
 * Load report data from URL parameters
 */
async function loadReportData() {
    console.log('Loading report data from URL parameters...');
    
    try {
        // Show loading message
        if (reportDetails) {
            reportDetails.innerHTML = `
                <div style="text-align: center; padding: 40px;">
                    <div style="font-size: 24px; margin-bottom: 15px;">🔍</div>
                    <div>Loading report details...</div>
                </div>
            `;
        }
        
        // Get URL parameters
        const urlParams = new URLSearchParams(window.location.search);
        console.log('URL parameters:', Object.fromEntries(urlParams));
        
        // Parse the data from URL parameters
        let result = null;
        
        // Try to get result from scanResult first (email reports)
        if (urlParams.has('scanResult')) {
            try {
                result = JSON.parse(urlParams.get('scanResult'));
                console.log('Parsed scanResult:', result);
            } catch (e) {
                console.error('Failed to parse scanResult:', e);
            }
        }
        
        // Try to get result from result (URL/text reports)
        if (!result && urlParams.has('result')) {
            try {
                result = JSON.parse(urlParams.get('result'));
                console.log('Parsed result:', result);
            } catch (e) {
                console.error('Failed to parse result:', e);
            }
        }
        
        // If we have a scanId parameter, add it to the result
        if (urlParams.has('scanId') && result) {
            result.scan_id = urlParams.get('scanId');
        }
        
        // If we have result data, display it
        if (result) {
            currentReportData = result;
            displayReport(result);
        } else {
            // If no result data, show error
            if (reportDetails) {
                reportDetails.innerHTML = `
                    <div class="status danger">
                        ❌ No Report Data Available
                    </div>
                    <div style="margin-top: 15px; font-size: 14px; opacity: 0.8;">
                        The report data could not be loaded. Please try opening the report again.
                    </div>
                `;
            }
        }
        
    } catch (error) {
        console.error('Failed to load report data:', error);
        if (reportDetails) {
            reportDetails.innerHTML = `
                <div class="status danger">
                    ❌ Failed to Load Report
                </div>
                <div style="margin-top: 15px; font-size: 14px; opacity: 0.8;">
                    ${error.message}
                    <br><br>
                    Please try opening the report again.
                </div>
            `;
        }
    }
}

/**
 * Display report data
 */
function displayReport(result) {
    console.log('Displaying report with data:', result);
    
    if (!reportDetails) return;
    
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
    
    console.log('Processed values - riskScore:', riskScore, 'verdict:', verdict);
    
    // Determine status class and icon with enhanced logic
    let statusClass = 'status safe';
    let statusIcon = '✅';
    let statusText = 'Safe';
    
    // Classification logic:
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
    
    // Determine risk level class for score display
    let riskLevelClass = 'risk-low';
    if (riskScore >= 70) {
        riskLevelClass = 'risk-high';
    } else if (riskScore >= 50) {
        riskLevelClass = 'risk-medium';
    }
    
    // Build inline explainability HTML
    let explainabilityHtml = '';
    if (topContributions.length > 0) {
        explainabilityHtml = `
          <div style="margin-top: 20px;">
            <div class="section-title">
                <i class="fas fa-chart-bar"></i>
                <span>Key Risk Factors</span>
            </div>
            <div style="background: var(--bg-tertiary); border-radius: 6px; padding: 15px; border: 1px solid var(--border-color);">
              <ul style="font-size: 13px; line-height: 1.6; margin: 0; padding-left: 20px;">
                ${topContributions.slice(0, 5).map(contribution => 
                  `<li><strong>${contribution.feature}:</strong> ${Math.abs(contribution.contribution).toFixed(2)} impact</li>`
                ).join('')}
              </ul>
            </div>
          </div>
        `;
    }
    
    // Build technical bullets HTML
    let bulletsHtml = '';
    if (technicalBullets.length > 0) {
        bulletsHtml = `
          <div style="margin-top: 20px;">
            <div class="section-title">
                <i class="fas fa-list"></i>
                <span>Technical Evidence</span>
            </div>
            <ul class="technical-bullets">
        `;
        technicalBullets.slice(0, 10).forEach(bullet => {
            // Sanitize bullet content
            const sanitizedBullet = bullet.toString().replace(/</g, '&lt;').replace(/>/g, '&gt;');
            bulletsHtml += `<li>${sanitizedBullet}</li>`;
        });
        bulletsHtml += '</ul></div>';
    }
    
    // Get URL or text content for display
    let contentPreview = '';
    if (result.url) {
        contentPreview = result.url;
    } else if (result.text) {
        contentPreview = result.text.substring(0, 200) + (result.text.length > 200 ? '...' : '');
    }
    
    // Build report HTML
    let reportHtml = `
        <div class="${statusClass}">
            ${statusIcon} ${statusText} <span class="risk-score ${riskLevelClass}">${riskScore}/100</span>
        </div>
        
        <div class="details-grid">
            <div class="detail-card">
                <div class="detail-title">Scan ID</div>
                <div class="detail-value">${result.scan_id || 'N/A'}</div>
            </div>
            <div class="detail-card">
                <div class="detail-title">Verdict</div>
                <div class="detail-value">${verdict.charAt(0).toUpperCase() + verdict.slice(1)}</div>
            </div>
            ${result.url ? `
            <div class="detail-card">
                <div class="detail-title">URL Analyzed</div>
                <div class="detail-value">${result.url}</div>
            </div>
            ` : ''}
            ${result.text ? `
            <div class="detail-card">
                <div class="detail-title">Content Analyzed</div>
                <div class="detail-value">${contentPreview}</div>
            </div>
            ` : ''}
        </div>
        
        <div class="section">
            <div class="section-title">
                <i class="fas fa-robot"></i>
                <span>AI Analysis</span>
            </div>
            <div class="explanation">
                ${geminiExplanation}
            </div>
        </div>
        
        ${explainabilityHtml}
        
        ${bulletsHtml}
        
        <div style="margin-top: 25px; font-size: 12px; opacity: 0.7; text-align: center;">
            Report generated by JellyPhish AI/ML Phishing Detection
        </div>
    `;
    
    // Update report content
    reportDetails.innerHTML = reportHtml;
    console.log('Report displayed');
    
    // Enable download buttons if we have a scan ID
    console.log('Checking if download buttons should be enabled, scan_id:', result.scan_id);
    if (result.scan_id) {
        console.log('Enabling download buttons');
        if (downloadPdfBtn) downloadPdfBtn.disabled = false;
        if (downloadJsonBtn) downloadJsonBtn.disabled = false;
    } else {
        console.log('Disabling download buttons, no scan_id');
        if (downloadPdfBtn) downloadPdfBtn.disabled = true;
        if (downloadJsonBtn) downloadJsonBtn.disabled = true;
    }
}

/**
 * Handle download report
 */
async function handleDownloadReport(format) {
    console.log('handleDownloadReport called with format:', format);
    if (!currentReportData || !currentReportData.scan_id) {
        console.log('No report data or scan ID available for download');
        showMessage('Report not available for download', 'error');
        return;
    }
    
    try {
        showMessage(`Generating ${format.toUpperCase()} report...`, 'info');
        
        // Generate filename with timestamp
        let filename = `jellyphish_report_${currentReportData.scan_id}.${format}`;
        if (currentReportData.url) {
            try {
                const domain = new URL(currentReportData.url).hostname;
                const timestamp = new Date().toISOString().replace(/[:.]/g, '-').replace('T', '_').slice(0, 19);
                filename = `jellyphish_${domain}_${timestamp}.${format}`;
            } catch (e) {
                // Use default filename if URL parsing fails
            }
        }
        
        // Send message to background script to generate and download report
        const response = await sendMessage({
            type: 'DOWNLOAD_FORENSIC_REPORT',
            scanId: currentReportData.scan_id,
            format: format,
            filename: filename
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
            a.download = response.filename || filename;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            
            // Clean up the object URL after a delay
            setTimeout(() => URL.revokeObjectURL(url), 10000);
            
            showMessage(`${format.toUpperCase()} report downloaded!`, 'success');
        } else {
            // Check if this is a scan not found error (hover-generated scans)
            if (response?.error?.includes('SCAN_NOT_FOUND')) {
                // For hover-generated scans, generate a report on-the-fly
                showMessage(`Generating ${format.toUpperCase()} report from current data...`, 'info');
                
                // Generate a forensic report using the current data
                const reportResponse = await fetch(`http://localhost:8001/v1/report/generate?format=${format}&url=${encodeURIComponent(currentReportData.url || 'unknown')}`);
                
                if (reportResponse.ok) {
                    let blob;
                    if (format === 'pdf') {
                        const arrayBuffer = await reportResponse.arrayBuffer();
                        blob = new Blob([arrayBuffer], { type: 'application/pdf' });
                    } else {
                        const jsonData = await reportResponse.json();
                        const jsonStr = JSON.stringify(jsonData, null, 2);
                        const textEncoder = new TextEncoder();
                        const arrayBuffer = textEncoder.encode(jsonStr).buffer;
                        blob = new Blob([arrayBuffer], { type: 'application/json' });
                    }
                    
                    // Create download link
                    const url = URL.createObjectURL(blob);
                    
                    // Create temporary link and trigger download
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = filename;
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    
                    // Clean up the object URL after a delay
                    setTimeout(() => URL.revokeObjectURL(url), 10000);
                    
                    showMessage(`${format.toUpperCase()} report downloaded!`, 'success');
                } else {
                    throw new Error(`Failed to generate ${format} report: ${reportResponse.status}`);
                }
            } else {
                throw new Error(response?.error || `Failed to download ${format} report`);
            }
        }
        
    } catch (error) {
        console.error('Report download failed:', error);
        showMessage(`Failed to download ${format} report: ${error.message}`, 'error');
    }
}

/**
 * Show message with proper styling
 */
function showMessage(message, type = 'info') {
    // Create message element
    const messageEl = document.createElement('div');
    messageEl.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 15px 20px;
        border-radius: 6px;
        font-size: 14px;
        font-weight: 500;
        z-index: 10000;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
        max-width: 400px;
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
    `;
    
    let backgroundColor, borderColor, icon;
    
    switch (type) {
        case 'success':
            backgroundColor = 'rgba(46, 160, 67, 0.15)';
            borderColor = 'rgba(46, 160, 67, 0.4)';
            icon = '✅';
            break;
        case 'error':
            backgroundColor = 'rgba(248, 81, 73, 0.15)';
            borderColor = 'rgba(248, 81, 73, 0.4)';
            icon = '❌';
            break;
        case 'warning':
            backgroundColor = 'rgba(187, 128, 9, 0.15)';
            borderColor = 'rgba(187, 128, 9, 0.4)';
            icon = '⚠️';
            break;
        default:
            backgroundColor = 'rgba(56, 139, 253, 0.15)';
            borderColor = 'rgba(56, 139, 253, 0.4)';
            icon = 'ℹ️';
    }
    
    messageEl.style.background = backgroundColor;
    messageEl.style.border = `1px solid ${borderColor}`;
    messageEl.style.color = 'var(--text-primary)';
    
    messageEl.innerHTML = `
        <div style="display: flex; align-items: center; gap: 10px;">
            <span>${icon}</span>
            <span>${message}</span>
        </div>
    `;
    
    // Add to document
    document.body.appendChild(messageEl);
    
    // Auto-hide after delay
    setTimeout(() => {
        if (messageEl.parentNode) {
            messageEl.parentNode.removeChild(messageEl);
        }
    }, type === 'error' ? 5000 : 3000);
}

/**
 * Send message to background script
 */
function sendMessage(message) {
    return new Promise((resolve, reject) => {
        console.log('Sending message to background:', message);
        
        if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
            chrome.runtime.sendMessage(message, (response) => {
                if (chrome.runtime.lastError) {
                    console.error('Error sending message to background:', chrome.runtime.lastError);
                    reject(new Error(chrome.runtime.lastError.message));
                } else {
                    console.log('Received response from background:', response);
                    resolve(response);
                }
            });
        } else {
            reject(new Error('Chrome runtime not available'));
        }
    });
}