/**
 * Link Interceptor for JellyPhish
 * Intercepts all link clicks and performs phishing analysis before navigation
 */

// Prevent multiple loading of the same script
(function() {
  if (window.JellyPhishLinkInterceptorLoaded) {
    console.log('JellyPhish: link_interceptor.js already loaded, skipping');
    return;
  }
  window.JellyPhishLinkInterceptorLoaded = true;

  // Debug: Add unique identifier to track script loading
  console.log('JellyPhish: Loading link_interceptor.js - Legacy version');

  // State management
  let isIntercepting = false;
  let pasteTimeout = null;

  // Configuration
  const CONFIG = {
    DEBOUNCE_DELAY: 300, // 300ms debounce delay
    DEMO_MODE: false, // Demo mode disabled by default
    ANALYSIS_TIMEOUT: 5000 // 5 second timeout for analysis
  };

/**
 * Check if URL is in demo mode (always returns false since demo mode is disabled)
 * @param {string} url - The URL to check
 * @returns {boolean} - False (demo mode disabled)
 */
function isDemoUrl(url) {
  return false; // Demo mode is permanently disabled
}

/**
 * Extract URLs from text
 * @param {string} text - Text to extract URLs from
 * @returns {string[]} - Array of extracted URLs
 */
function extractUrlsFromText(text) {
  if (!text) return [];
  
  // Regex to match URLs
  const urlRegex = /(?:https?:\/\/)?(?:www\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z]{2,})+(?:\/[^\s]*)?/g;
  const matches = text.match(urlRegex) || [];
  
  // Filter and format URLs
  return matches
    .map(url => {
      // Add protocol if missing
      if (!url.startsWith('http://') && !url.startsWith('https://')) {
        return 'http://' + url;
      }
      return url;
    })
    .filter(url => {
      try {
        new URL(url);
        return true;
      } catch (e) {
        return false;
      }
    });
}

/**
 * Show paste analysis result - ENHANCED to make it persistent with close button
 * @param {string} url - The URL analyzed
 * @param {Object} result - The analysis result
 * @param {HTMLElement} targetElement - The element where paste occurred
 */
function showPasteAnalysisResult(url, result, targetElement) {
  // Remove existing paste result
  const existingResult = document.getElementById('jellyphish-paste-result');
  if (existingResult) {
    existingResult.remove();
  }
  
  // Create result element
  const resultEl = document.createElement('div');
  resultEl.id = 'jellyphish-paste-result';
  resultEl.style.cssText = `
    position: fixed;
    background: rgba(0, 0, 0, 0.9);
    color: white;
    padding: 10px;
    border-radius: 4px;
    font-family: Arial, sans-serif;
    font-size: 12px;
    z-index: 100000;
    max-width: 300px;
    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.3);
    word-wrap: break-word;
  `;
  
  if (result && result.success && result.result) {
    const riskScore = result.result.risk_score || 0;
    const riskLabel = riskScore < 40 ? 'Low' : riskScore < 70 ? 'Medium' : 'High';
    resultEl.innerHTML = `
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <div><strong>Paste Analysis: ${riskLabel} Risk (${Math.round(riskScore)}/100)</strong></div>
          <div>${url}</div>
        </div>
        <button id="jellyphish-paste-result-close" style="
          background: none;
          border: none;
          color: white;
          font-size: 18px;
          cursor: pointer;
          padding: 0;
          width: 24px;
          height: 24px;
          display: flex;
          align-items: center;
          justify-content: center;
          margin-left: 10px;
        " title="Close">×</button>
      </div>
    `;
  } else {
    resultEl.innerHTML = `
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <div><strong>Paste Analysis: Unable to analyze</strong></div>
          <div>${url}</div>
        </div>
        <button id="jellyphish-paste-result-close" style="
          background: none;
          border: none;
          color: white;
          font-size: 18px;
          cursor: pointer;
          padding: 0;
          width: 24px;
          height: 24px;
          display: flex;
          align-items: center;
          justify-content: center;
          margin-left: 10px;
        " title="Close">×</button>
      </div>
    `;
  }
  
  // Position near target element
  const targetRect = targetElement.getBoundingClientRect();
  resultEl.style.left = `${Math.min(targetRect.left, window.innerWidth - 310)}px`;
  resultEl.style.top = `${targetRect.bottom + 5}px`;
  
  // Add to document
  document.body.appendChild(resultEl);
  
  // Add event listener to close button
  document.getElementById('jellyphish-paste-result-close').addEventListener('click', () => {
    resultEl.remove();
  });
  
  // Do NOT auto-remove after delay - keep it persistent until user closes it
  // The alert will only be removed when the user clicks the close button
}

/**
 * Show blocking overlay modal
 * @param {string} url - The URL that was blocked
 * @param {number} riskScore - The risk score
 * @param {Array} reasons - The reasons for blocking
 * @param {Array} contributions - The feature contributions for explainability
 */
function showBlockingOverlay(url, riskScore, reasons, contributions) {
  // Remove existing overlay if any
  const existingOverlay = document.getElementById('jellyphish-overlay');
  if (existingOverlay) {
    existingOverlay.remove();
  }
  
  // Create overlay element
  const overlay = document.createElement('div');
  overlay.id = 'jellyphish-overlay';
  overlay.style.cssText = `
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(0, 0, 0, 0.8);
    z-index: 1000000;
    display: flex;
    justify-content: center;
    align-items: center;
    font-family: Arial, sans-serif;
  `;
  
  // Get user settings for override count
  chrome.storage.local.get(['jellyphishSettings'], (settingsResult) => {
    const settings = settingsResult.jellyphishSettings || {};
    const overrideCount = settings.overrideCount || 0;
    const maxOverrides = settings.maxOverrides || 3;
    
    // Check if we should show a learning nudge
    const showNudge = overrideCount >= maxOverrides;
    
    // Create modal content
    let modalContent = `
      <div style="
        background: white;
        padding: 30px;
        border-radius: 8px;
        max-width: 500px;
        width: 90%;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
      ">
        <h2 style="margin-top: 0; color: #d32f2f;">⚠️ Phishing Risk Detected</h2>
        <p>This link has been identified as potentially unsafe:</p>
        <div style="
          background: #ffebee;
          padding: 15px;
          border-radius: 4px;
          margin: 15px 0;
          word-break: break-all;
          font-size: 14px;
        ">${url}</p>
        <p><strong>Risk Score:</strong> ${Math.round(riskScore)}/100</p>
    `;
    
    // Add inline explainability
    if (contributions && contributions.length > 0) {
      modalContent += `
        <div style="margin: 15px 0;">
          <strong>Key Risk Factors:</strong>
          <ul style="margin: 10px 0; padding-left: 20px;">
            ${contributions.slice(0, 3).map(contrib => 
              `<li>${contrib.feature}: ${Math.abs(contrib.contribution).toFixed(2)} impact</li>`
            ).join('')}
          </ul>
        </div>
      `;
    }
    
    // Add reasons
    if (reasons && reasons.length > 0) {
      modalContent += `
        <div style="margin: 15px 0;">
          <strong>Reasons:</strong>
          <ul style="margin: 10px 0; padding-left: 20px;">
            ${reasons.slice(0, 3).map(reason => `<li style="margin: 5px 0;">${reason}</li>`).join('')}
          </ul>
        </div>
      `;
    }
    
    // Add learning nudge if needed
    if (showNudge) {
      modalContent += `
        <div style="
          background: #fff8e1;
          padding: 15px;
          border-radius: 4px;
          margin: 15px 0;
          border-left: 4px solid #ffc107;
        ">
          <strong>💡 Security Tip:</strong>
          <p style="margin: 10px 0; font-size: 13px;">
            Phishing sites often mimic real login pages. Always double-check the URL and look for 
            HTTPS encryption before entering sensitive information.
          </p>
        </div>
      `;
    }
    
    // Add action buttons
    modalContent += `
      <div style="display: flex; justify-content: space-between; margin-top: 20px;">
        <button id="jellyphish-go-back" style="
          background: #f5f5f5;
          border: 1px solid #ccc;
          padding: 10px 20px;
          border-radius: 4px;
          cursor: pointer;
        ">Go Back Safely</button>
        <button id="jellyphish-proceed" style="
          background: #d32f2f;
          color: white;
          border: none;
          padding: 10px 20px;
          border-radius: 4px;
          cursor: pointer;
        ">Proceed Anyway</button>
        <button id="jellyphish-report" style="
          background: #1976d2;
          color: white;
          border: none;
          padding: 10px 20px;
          border-radius: 4px;
          cursor: pointer;
        ">Report</button>
      </div>
    `;
    
    modalContent += `</div>`;
    
    overlay.innerHTML = modalContent;
    
    // Add to document
    document.body.appendChild(overlay);
    
    // Add event listeners
    document.getElementById('jellyphish-go-back').addEventListener('click', () => {
      overlay.remove();
    });
    
    document.getElementById('jellyphish-proceed').addEventListener('click', () => {
      // Increment override count
      chrome.storage.local.get(['jellyphishSettings'], (settingsResult) => {
        const settings = settingsResult.jellyphishSettings || {};
        settings.overrideCount = (settings.overrideCount || 0) + 1;
        chrome.storage.local.set({ jellyphishSettings: settings });
      });
      
      // Store in bypass list
      chrome.storage.local.get(['jellyphish_bypass_list'], (result) => {
        let bypassList = result.jellyphish_bypass_list ? JSON.parse(result.jellyphish_bypass_list) : [];
        if (!bypassList.includes(url)) {
          bypassList.push(url);
          chrome.storage.local.set({ jellyphish_bypass_list: JSON.stringify(bypassList) });
        }
      });
      
      // Navigate to the URL
      window.location.href = url;
    });
    
    document.getElementById('jellyphish-report').addEventListener('click', () => {
      // Send report to background
      chrome.runtime.sendMessage({
        type: 'REPORT_SUSPICIOUS_URL',
        url: url,
        riskScore: riskScore,
        reasons: reasons
      }).catch(error => {
        console.error('JellyPhish: Failed to send report', error);
      });
      
      showMessage('URL reported to JellyPhish team', 'success');
    });
  });
}

/**
 * Show message to user - ENHANCED to make it persistent with close button
 * @param {string} message - The message to show
 * @param {string} type - The type of message (success, error, warning, info)
 */
function showMessage(message, type) {
  // Remove existing message if any
  const existingMessage = document.getElementById('jellyphish-message');
  if (existingMessage) {
    existingMessage.remove();
  }
  
  // Create message element
  const messageEl = document.createElement('div');
  messageEl.id = 'jellyphish-message';
  messageEl.style.cssText = `
    position: fixed;
    top: 20px;
    right: 20px;
    padding: 15px;
    border-radius: 4px;
    z-index: 1000001;
    font-family: Arial, sans-serif;
    font-size: 14px;
    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
    ${type === 'success' ? 'background: #4caf50; color: white;' : 
      type === 'error' ? 'background: #f44336; color: white;' : 
      type === 'warning' ? 'background: #ff9800; color: white;' : 
      'background: #2196f3; color: white;'}
  `;
  
  // Add close button
  messageEl.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: center;">
      <span>${message}</span>
      <button id="jellyphish-message-close" style="
        background: none;
        border: none;
        color: white;
        font-size: 18px;
        cursor: pointer;
        padding: 0;
        width: 24px;
        height: 24px;
        display: flex;
        align-items: center;
        justify-content: center;
        margin-left: 10px;
      " title="Close">×</button>
    </div>
  `;
  
  // Add to document
  document.body.appendChild(messageEl);
  
  // Add event listener to close button
  document.getElementById('jellyphish-message-close').addEventListener('click', () => {
    messageEl.remove();
  });
  
  // Do NOT auto-remove after delay - keep it persistent until user closes it
  // The alert will only be removed when the user clicks the close button
}

/**
 * Handle link click event with optimized performance
 * @param {Event} event - The click event
 */
async function handleLinkClick(event) {
  // Only handle left-clicks on anchor tags
  if (event.target.tagName !== 'A' || event.button !== 0) return;
  
  const link = event.target;
  const url = link.href;
  
  // Skip if no URL or it's a mailto/tel link
  if (!url || url.startsWith('mailto:') || url.startsWith('tel:')) return;
  
  // Find the message container for this link
  let messageContainer = link.closest('[role="main"], .ReadMessageWindow, [itemprop="articleBody"], .adM, .ii.gt');
  
  // If we can't find a specific container, use document body
  if (!messageContainer) {
    messageContainer = document.body;
  }
  
  // Check if URL is in demo mode - if so, don't rely on Chrome Safe Browsing
  const isDemo = isDemoUrl(url);
  
  // For demo URLs, always proceed with our analysis
  if (!isDemo) {
    // Check if URL is in bypass list for non-demo URLs
    try {
      const bypassListResult = await new Promise(resolve => {
        chrome.storage.local.get(['jellyphish_bypass_list'], resolve);
      });
      
      const bypassList = bypassListResult.jellyphish_bypass_list ? 
        JSON.parse(bypassListResult.jellyphish_bypass_list) : [];
        
      if (bypassList.includes(url)) {
        return; // Allow navigation
      }
    } catch (error) {
      console.warn('JellyPhish: Failed to check bypass list, proceeding with analysis', error);
    }
  }
  
  // Prevent default navigation
  event.preventDefault();
  
  try {
    // Show loading indicator immediately
    showMessage('Analyzing link for phishing risk...', 'info');
    
    // Send message to background script for analysis with timeout
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), CONFIG.ANALYSIS_TIMEOUT);
    
    try {
      const response = await new Promise((resolve, reject) => {
        const timeoutCheck = setTimeout(() => {
          reject(new Error('Analysis timeout'));
        }, CONFIG.ANALYSIS_TIMEOUT);
        
        chrome.runtime.sendMessage({
          type: 'ANALYZE_URL',
          url: url
        }, (response) => {
          clearTimeout(timeoutCheck);
          if (chrome.runtime.lastError) {
            reject(chrome.runtime.lastError);
          } else {
            resolve(response);
          }
        });
      });
      
      clearTimeout(timeoutId);
      
      if (response && response.success && response.result) {
        const riskScore = response.result.risk_score || 0;
        const reasons = response.result.reasons || [];
        const contributions = response.result.top_features_contributions || [];
        
        // If risk score is high, show blocking overlay
        // Risk score is between 0-100 from backend, so we use 80 as threshold for blocking
        if (riskScore >= 80) {
          showBlockingOverlay(url, riskScore, reasons, contributions);
        } else {
          // Allow navigation for low risk
          window.location.href = url;
        }
      } else {
        // If analysis failed, allow navigation as fallback
        console.warn('JellyPhish: URL analysis failed, allowing navigation as fallback');
        window.location.href = url;
      }
    } catch (error) {
      if (error.name === 'AbortError') {
        console.warn('JellyPhish: URL analysis timeout, allowing navigation as fallback');
        showMessage('Analysis timeout - proceeding with caution', 'warning');
        window.location.href = url;
      } else {
        console.error('JellyPhish: Failed to analyze URL, allowing navigation as fallback', error);
        // Allow navigation as fallback to prevent page hang
        window.location.href = url;
      }
    }
  } catch (error) {
    console.error('JellyPhish: Failed to analyze URL, allowing navigation as fallback', error);
    // Allow navigation as fallback to prevent page hang
    window.location.href = url;
  }
}

/**
 * Attach click event to a link element
 * @param {HTMLElement} link - The link element
 */
function attachLinkClickEvent(link) {
  // Check if events are already attached using a more reliable method
  if (link._jellyphishClickEventsAttached) return;
  
  link.addEventListener('click', handleLinkClick, true);
  link._jellyphishClickEventsAttached = true;
}

/**
 * Initialize link interception with optimized performance
 */
function init() {
  // No enhanced interceptor check needed anymore
  // All enhanced scripts have been removed
  
  // Mark that interceptor is active
  window.JellyPhishInterceptor = true;
  console.log('JellyPhish: Initializing link interceptor');
  
  // Reset state if already initialized
  isIntercepting = false;
  
  // Use mutation observer to attach events to links as they are added to the DOM
  const observer = new MutationObserver((mutations) => {
    mutations.forEach((mutation) => {
      mutation.addedNodes.forEach((node) => {
        if (node.nodeType === Node.ELEMENT_NODE) {
          // Check if the node itself is a link
          if (node.tagName === 'A' && node.href) {
            attachLinkClickEvent(node);
          }
          
          // Check if the node contains links
          const links = node.querySelectorAll('a[href]');
          links.forEach(attachLinkClickEvent);
        }
      });
    });
  });
  
  // Start observing
  observer.observe(document.body, {
    childList: true,
    subtree: true
  });
  
  // Attach to existing links
  const existingLinks = document.querySelectorAll('a[href]');
  existingLinks.forEach(attachLinkClickEvent);
  
  // Add paste listener to document for paste analysis
  document.addEventListener('paste', handlePaste, true);
  
  isIntercepting = true;
  
  console.log('JellyPhish: Link interceptor initialized with', existingLinks.length, 'links attached');
}

  // Initialize when script loads
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  // Also initialize after a short delay to ensure proper loading
  setTimeout(() => {
    if (!isIntercepting) {
      console.log('JellyPhish: Initializing link interceptor after delay');
      init();
    }
  }, 1000);
})();