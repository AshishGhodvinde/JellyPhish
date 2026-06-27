/**
 * Automatic Email Scanning for JellyPhish
 * Automatically scans email content for phishing indicators without user interaction
 */

// Prevent multiple loading of the same script
(function() {
  if (window.JellyPhishEmailAutoScanLoaded) {
    console.log('JellyPhish: email_auto_scan.js already loaded, skipping');
    return;
  }
  window.JellyPhishEmailAutoScanLoaded = true;

  // Debug: Add unique identifier to track script loading
  console.log('JellyPhish: Loading email_auto_scan.js - Legacy version');

  // Configuration
  const CONFIG = {
    // Risk thresholds
    LOW_RISK_THRESHOLD: 0.4,
    SUSPICIOUS_THRESHOLD: 0.5,
    HIGH_RISK_THRESHOLD: 1.0,
    
    // Scan timing
    SCAN_DELAY: 500, // Reduced to 500ms for faster response
    RESCAN_DELAY: 3000, // Reduced to 3 seconds for faster rescans
    
    // Banner settings - Make banners persistent
    BANNER_DURATION: 0, // 0 means persistent (no auto-remove)
    MAX_BANNER_SHOWS: 10, // Increased to allow more persistent banners
    
    // User preferences
    DEFAULT_SENSITIVITY: 'standard', // 'safe', 'standard', 'strict'
  };

// State management
let currentEmailId = null;
let currentScanResult = null;
let bannerShownCount = {};
let isScanning = false;
let scanTimeout = null;
let mutationObserver = null;

// Gmail selectors for automatic scanning (improved robust detection)
const GMAIL_AUTO_SCAN_SELECTORS = {
  emailContainer: 'div[role="main"]',
  emailBody: [
    // Standard Gmail selectors
    'div[role="main"] div[class*="a3s"]',
    'div[role="main"] div[class*="gs"]',
    'div[role="main"] div[dir="ltr"]',
    'div[role="main"] .adM',
    'div[role="main"] .ii.gt',
    'div[role="main"] .a3s',
    'div.a3s',
    '.a3s',
    
    // Alternative Gmail selectors
    '.ii.gt div[dir="ltr"]',
    '.gs div[dir="ltr"]',
    'div[data-message-id] div[dir="ltr"]',
    '.nH .nn div[dir="ltr"]',
    
    // Broader selectors for iframe context
    'div[class*="a3s"]',
    'div[class*="gs"]',
    'div[dir="ltr"]',
    '.ii.gt',
    '.adM',
    
    // Gmail conversation view selectors
    '.nH .hx',
    '.nH .ip',
    '.nH .io',
    
    // Fallback selectors for any content-rich div
    'div:has(p):not(header):not(nav):not(footer)',
    'div:has(span):not(header):not(nav):not(footer)'
  ],
  emailSubject: [
    'h2[data-legacy-thread-id]',
    'h2[data-thread-perm-id]',
    'h2',
    '.hP',
    '.nH .ha h2'
  ],
  emailSender: [
    'span[email]',
    'div[data-hovercard-id]',
    '.gD',
    '.nH .gD'
  ]
};

// Outlook selectors for automatic scanning (improved robust detection)
const OUTLOOK_AUTO_SCAN_SELECTORS = {
  emailContainer: 'div[role="main"]',
  emailBody: [
    'div[itemprop="articleBody"]',         // Main email body
    'div[role="main"] div[contenteditable="false"]', // Read-only email body
    'div[data-testid="rendered-content-container"]',  // Modern Outlook
    'div.ReadMessageWindow',                // Outlook message window
    'div[role="document"]'                 // Outlook document role
  ],
  emailSubject: [
    'div[data-testid="subject-line"]',     // Subject line
    'div[role="main"] h1',                 // Alternative subject
    'div[role="main"] .l0'                 // Outlook subject class
  ],
  emailSender: [
    'div[data-testid="sender-name"]',      // Sender name
    'div[role="main"] span[email]',        // Sender email
    'div[role="main"] .oZ.xT'              // Outlook sender class
  ]
};

// Current selectors based on detected email service
let CURRENT_AUTO_SCAN_SELECTORS = null;

/**
 * Detect which email service is being used
 * @returns {string|null} - 'gmail', 'outlook', or null
 */
function detectEmailService() {
  const hostname = window.location.hostname;
  
  if (hostname.includes('mail.google.com')) {
    CURRENT_AUTO_SCAN_SELECTORS = GMAIL_AUTO_SCAN_SELECTORS;
    console.log('JellyPhish: Detected Gmail service');
    return 'gmail';
  }
  
  if (hostname.includes('outlook.live.com') || hostname.includes('outlook.office.com')) {
    CURRENT_AUTO_SCAN_SELECTORS = OUTLOOK_AUTO_SCAN_SELECTORS;
    console.log('JellyPhish: Detected Outlook service');
    return 'outlook';
  }
  
  console.log('JellyPhish: No supported email service detected on', hostname);
  return null;
}

/**
 * Generate a unique ID for the current email
 * @param {string} service - The email service
 * @returns {string} - Unique email ID
 */
function generateEmailId(service) {
  if (service === 'gmail') {
    // Try to get Gmail's thread ID
    const threadIdElement = document.querySelector('h2[data-legacy-thread-id]');
    if (threadIdElement) {
      return threadIdElement.getAttribute('data-legacy-thread-id');
    }
  } else if (service === 'outlook') {
    // Try to get Outlook's conversation ID
    const conversationIdMeta = document.querySelector('meta[name="conversation-id"]');
    if (conversationIdMeta) {
      return conversationIdMeta.getAttribute('content');
    }
  }
  
  // Fallback to URL-based ID
  return btoa(window.location.href).slice(0, 16);
}

/**
 * Extract text content from HTML while preserving structure
 * @param {HTMLElement} element - The element to extract text from
 * @returns {string} - Plain text content
 */
function extractPlainText(element) {
  if (!element) return '';
  
  // Clone the element to avoid modifying the original
  const clone = element.cloneNode(true);
  
  // Remove script and style elements
  const scripts = clone.querySelectorAll('script, style');
  scripts.forEach(script => script.remove());
  
  // Convert block elements to newlines
  const blockElements = clone.querySelectorAll('div, p, br, li, h1, h2, h3, h4, h5, h6');
  blockElements.forEach(el => {
    if (el.tagName === 'BR') {
      el.parentNode.replaceChild(document.createTextNode('\n'), el);
    } else {
      el.appendChild(document.createTextNode('\n'));
    }
  });
  
  // Get text content and clean it up
  let text = clone.textContent || clone.innerText || '';
  // Replace multiple consecutive newlines with double newlines
  const regex = new RegExp('\n\\s*\n\\s*\n', 'g');
  return text.replace(regex, '\n\n').trim();
}

/**
 * Extract email metadata (from, subject, date)
 * @param {string} service - The email service ('gmail' or 'outlook')
 * @returns {Object} - Email metadata
 */
function extractEmailMeta(service) {
  const meta = {
    from: '',
    subject: '',
    date: new Date().toISOString()
  };
  
  if (!CURRENT_AUTO_SCAN_SELECTORS) {
    console.log('JellyPhish: No current selectors defined for metadata extraction');
    return meta;
  }
  
  console.log('JellyPhish: Extracting email metadata for service:', service);
  
  if (service === 'gmail') {
    // Try to find sender
    for (const selector of GMAIL_AUTO_SCAN_SELECTORS.emailSender) {
      try {
        const senderElement = document.querySelector(selector);
        if (senderElement) {
          meta.from = senderElement.getAttribute('email') || senderElement.textContent.trim();
          console.log('JellyPhish: Found sender:', meta.from);
          break;
        }
      } catch (error) {
        console.log('JellyPhish: Error querying sender selector', selector, ':', error.message);
      }
    }
    
    // Try to find subject
    for (const selector of GMAIL_AUTO_SCAN_SELECTORS.emailSubject) {
      try {
        const subjectElement = document.querySelector(selector);
        if (subjectElement) {
          meta.subject = subjectElement.textContent.trim();
          console.log('JellyPhish: Found subject:', meta.subject);
          break;
        }
      } catch (error) {
        console.log('JellyPhish: Error querying subject selector', selector, ':', error.message);
      }
    }
  } else if (service === 'outlook') {
    // Try to find sender
    for (const selector of OUTLOOK_AUTO_SCAN_SELECTORS.emailSender) {
      try {
        const senderElement = document.querySelector(selector);
        if (senderElement) {
          meta.from = senderElement.getAttribute('email') || senderElement.textContent.trim();
          console.log('JellyPhish: Found sender:', meta.from);
          break;
        }
      } catch (error) {
        console.log('JellyPhish: Error querying sender selector', selector, ':', error.message);
      }
    }
    
    // Try to find subject
    for (const selector of OUTLOOK_AUTO_SCAN_SELECTORS.emailSubject) {
      try {
        const subjectElement = document.querySelector(selector);
        if (subjectElement) {
          meta.subject = subjectElement.textContent.trim();
          console.log('JellyPhish: Found subject:', meta.subject);
          break;
        }
      } catch (error) {
        console.log('JellyPhish: Error querying subject selector', selector, ':', error.message);
      }
    }
  }
  
  console.log('JellyPhish: Extracted email metadata:', meta);
  return meta;
}

/**
 * Find the current email body element with enhanced detection for Gmail iframes
 * @param {string} service - The email service ('gmail' or 'outlook')
 * @returns {HTMLElement|null} - Email body element or null
 */
function findEmailBody(service) {
  if (!CURRENT_AUTO_SCAN_SELECTORS) {
    console.log('JellyPhish: No current selectors defined');
    return null;
  }
  
  const selectors = CURRENT_AUTO_SCAN_SELECTORS.emailBody || [];
  console.log('JellyPhish: Searching for email body with', selectors.length, 'selectors');
  
  // Try each selector
  for (const selector of selectors) {
    try {
      const elements = document.querySelectorAll(selector);
      for (let i = 0; i < elements.length; i++) {
        const element = elements[i];
        // Check if element has substantial content and is likely an email body
        if (element.textContent && element.textContent.length > 200) {
          // Additional checks to ensure it's an email body and not UI element
          const linkCount = element.querySelectorAll('a').length;
          const isLikelyEmailBody = linkCount > 0 || element.textContent.length > 500;
          
          if (isLikelyEmailBody) {
            console.log('JellyPhish: Found email body with selector:', selector);
            console.log('JellyPhish: Email body text length:', element.textContent.length);
            console.log('JellyPhish: Email body link count:', linkCount);
            return element;
          }
        }
      }
    } catch (error) {
      console.log('JellyPhish: Error querying selector', selector, ':', error.message);
    }
  }
  
  // If no selectors worked, try a more comprehensive search
  console.log('JellyPhish: No email body found with standard selectors, trying comprehensive search');
  
  // Look for elements with substantial text content that might be email bodies
  const candidates = Array.from(document.querySelectorAll('div'));
  const textRichElements = candidates.filter(el => {
    // Filter for elements with significant text content
    return el.textContent && el.textContent.length > 300 && 
           // Exclude navigation and UI elements
           !el.closest('header, nav, footer, .header, .nav, .footer, script, style') &&
           // Exclude elements with mostly links (likely navigation)
           el.querySelectorAll('a').length < el.textContent.length / 50 && // Less than 2% of content should be links
           // Exclude elements with very short text segments (likely UI)
           !Array.from(el.childNodes).every(node => 
             node.nodeType === Node.TEXT_NODE && node.textContent.trim().length < 10);
  });
  
  // Sort by text length (descending) and return the richest one
  textRichElements.sort((a, b) => b.textContent.length - a.textContent.length);
  
  if (textRichElements.length > 0) {
    const bestCandidate = textRichElements[0];
    console.log('JellyPhish: Found email body candidate with', bestCandidate.textContent.length, 'characters');
    console.log('JellyPhish: Candidate class list:', Array.from(bestCandidate.classList));
    console.log('JellyPhish: Candidate parent chain:', 
      Array.from(bestCandidate.parentElement ? bestCandidate.parentElement.classList : []));
    return bestCandidate;
  }
  
  // Final fallback: look for any div with significant content
  const allDivs = Array.from(document.querySelectorAll('div'));
  const contentDivs = allDivs.filter(el => 
    el.textContent && el.textContent.length > 500 && 
    el.querySelectorAll('a').length > 0
  );
  
  if (contentDivs.length > 0) {
    contentDivs.sort((a, b) => b.textContent.length - a.textContent.length);
    const fallback = contentDivs[0];
    console.log('JellyPhish: Using fallback email body with', fallback.textContent.length, 'characters');
    return fallback;
  }
  
  console.log('JellyPhish: No email body found with any selector or comprehensive search');
  return null;
}

/**
 * Perform lightweight phishing evaluation locally
 * @param {string} emailText - The email body text
 * @param {string} emailHtml - The email body HTML
 * @param {Object} emailMeta - The email metadata
 * @returns {Promise<Object>} - Scan result with risk score and findings
 */
async function performLocalScan(emailText, emailHtml, emailMeta) {
  // This is a simplified local scan - in a real implementation, this would use
  // the existing model API or a cached version for faster evaluation
  
  // Simple heuristic-based scoring for demonstration
  let riskScore = 0;
  const findings = [];
  
  // Check for suspicious keywords
  const suspiciousKeywords = [
    'urgent', 'immediate', 'verify', 'account', 'suspended', 
    'click here', 'limited time', 'act now', 'free money',
    'winner', 'congratulations', 'claim now', 'password',
    'bank', 'login', 'secure', 'update', 'confirm',
    'verification', 'suspicious', 'alert', 'warning', 'locked'
  ];
  
  const textLower = emailText.toLowerCase();
  for (const keyword of suspiciousKeywords) {
    if (textLower.includes(keyword)) {
      riskScore += 0.1;
      findings.push(`Contains suspicious keyword: ${keyword}`);
    }
  }
  
  // Check for suspicious sender patterns
  if (emailMeta.from) {
    const senderLower = emailMeta.from.toLowerCase();
    if (senderLower.includes('noreply') || senderLower.includes('no-reply')) {
      riskScore += 0.05;
      findings.push('Sender uses generic "noreply" address');
    }
    
    // Check for suspicious domains
    if (senderLower.includes('.tk') || senderLower.includes('.ml') || 
        senderLower.includes('.ga') || senderLower.includes('.cf')) {
      riskScore += 0.2;
      findings.push('Sender domain is suspicious TLD');
    }
    
    // Check for fake bank domains
    const fakeBankDomains = [
      'secure-login-bank', 'bank-verification', 'secure-bank-login',
      'verification-bank', 'bank-secure-login'
    ];
    for (const domain of fakeBankDomains) {
      if (senderLower.includes(domain)) {
        riskScore += 0.3;
        findings.push(`Sender contains fake bank domain: ${domain}`);
        break;
      }
    }
  }
  
  // Check for excessive exclamation marks
  const exclamationCount = (emailText.match(/!/g) || []).length;
  if (exclamationCount > 5) {
    riskScore += Math.min(0.2, exclamationCount * 0.02);
    findings.push(`Contains ${exclamationCount} exclamation marks`);
  }
  
  // Check for ALL CAPS text
  const capsWords = (emailText.match(/\b[A-Z]{3,}\b/g) || []).length;
  if (capsWords > 3) {
    riskScore += Math.min(0.15, capsWords * 0.03);
    findings.push(`Contains ${capsWords} ALL CAPS words`);
  }
  
  // Check for URLs in email
  const urlCount = (emailText.match(/https?:\/\//g) || []).length;
  if (urlCount > 0) {
    riskScore += Math.min(0.3, urlCount * 0.1);
    findings.push(`Contains ${urlCount} URLs`);
    
    // Check for suspicious URLs
    const suspiciousUrlPatterns = [
      'secure-login-bank', 'bank-verification', 'verification123',
      '.tk', '.ml', '.ga', '.cf'
    ];
    
    for (const pattern of suspiciousUrlPatterns) {
      if (emailText.toLowerCase().includes(pattern)) {
        riskScore += 0.2;
        findings.push(`Contains suspicious URL pattern: ${pattern}`);
        break;
      }
    }
  }
  
  // Cap the risk score
  riskScore = Math.min(1.0, riskScore);
  
  return {
    riskScore,
    findings,
    verdict: riskScore >= CONFIG.HIGH_RISK_THRESHOLD ? 'high' : 
             riskScore >= CONFIG.SUSPICIOUS_THRESHOLD ? 'suspicious' : 'safe'
  };
}

/**
 * Show a persistent banner at the top of the email with close button
 * @param {Object} scanResult - The scan result
 * @param {string} emailId - The email ID
 * @param {HTMLElement} emailContainer - The email container element
 */
function showBanner(scanResult, emailId, emailContainer) {
  console.log('JellyPhish: Attempting to show persistent banner for email', emailId, 'with risk score', scanResult.riskScore);
  
  // Remove the caching mechanism that prevents repeated alerts
  // Always show the banner when called, regardless of previous shows
  // Delete the bannerShownCount[emailId] entry to reset the count
  delete bannerShownCount[emailId];
  
  // Check if banner already exists and remove it
  const existingBanner = document.getElementById('jellyphish-banner');
  if (existingBanner) {
    console.log('JellyPhish: Removing existing banner');
    existingBanner.remove();
  }
  
  // Create banner element with persistent styling
  const banner = document.createElement('div');
  banner.id = 'jellyphish-banner';
  banner.className = 'jellyphish-alert-banner';
  
  // Add CSS styles for the banner
  if (!document.getElementById('jellyphish-ui-styles')) {
    const link = document.createElement('link');
    link.id = 'jellyphish-ui-styles';
    link.rel = 'stylesheet';
    link.href = chrome.runtime.getURL('content_scripts/jellyphish_ui.css');
    document.head.appendChild(link);
  }
  
  // Set risk level class
  const riskLevel = scanResult.riskScore >= 0.8 ? 'high-risk' : 
                   scanResult.riskScore >= 0.6 ? 'medium-risk' : 'low-risk';
  banner.classList.add(riskLevel);
  
  // Banner content with close button
  const riskPercentage = Math.round(scanResult.riskScore * 100);
  const riskLabel = scanResult.riskScore >= 0.8 ? 'High' : 
                   scanResult.riskScore >= 0.6 ? 'Medium' : 'Low';
  
  banner.innerHTML = `
    <div class="jellyphish-banner-content">
      <div class="jellyphish-banner-icon">
        ${scanResult.riskScore >= 0.8 ? '🚨' : scanResult.riskScore >= 0.6 ? '⚠️' : '🛡️'}
      </div>
      <div class="jellyphish-banner-text">
        <div class="jellyphish-banner-title">JellyPhish Security Alert</div>
        <div class="jellyphish-banner-details">
          Possible phishing risk detected (${riskPercentage}/100 - ${riskLabel})
        </div>
      </div>
    </div>
    <div class="jellyphish-banner-actions">
      <button id="jellyphish-view-details" class="jellyphish-banner-btn" style="pointer-events: auto; z-index: 1000001;">View Details</button>
      <button id="jellyphish-dismiss-banner" class="jellyphish-banner-btn dismiss" title="Close" style="pointer-events: auto; z-index: 1000001;">×</button>
    </div>
  `;
  
  // Insert banner at the top of the email container
  if (emailContainer.firstChild) {
    emailContainer.insertBefore(banner, emailContainer.firstChild);
  } else {
    emailContainer.appendChild(banner);
  }
  console.log('JellyPhish: Persistent banner added to email container');
  
  // Add event listeners with a more robust approach using global functions
  setTimeout(() => {
    attachBannerEventListeners(scanResult, emailId);
  }, 100);
  
  // Re-attach listeners after a short delay to ensure DOM is stable
  setTimeout(() => {
    attachBannerEventListeners(scanResult, emailId);
  }, 300);
  
  // Do NOT auto-remove banner - make it persistent until user closes it
  // The banner will only be removed when the user clicks the close button
}

/**
 * Attach event listeners to banner buttons with global functions to avoid scope issues
 * @param {Object} scanResult - The scan result
 * @param {string} emailId - The email ID
 */
function attachBannerEventListeners(scanResult, emailId) {
  try {
    // Get the buttons
    const viewDetailsButton = document.getElementById('jellyphish-view-details');
    const dismissButton = document.getElementById('jellyphish-dismiss-banner');
    
    // Remove any existing event listeners by cloning and replacing elements
    if (viewDetailsButton) {
      // Create new button with same content
      const newViewDetailsButton = viewDetailsButton.cloneNode(true);
      viewDetailsButton.parentNode.replaceChild(newViewDetailsButton, viewDetailsButton);
      
      // Define global click handler function
      window.jellyPhishViewDetailsClick = function(event) {
        event.preventDefault();
        event.stopPropagation();
        console.log('JellyPhish: View details button clicked');
        
        // Open extension popup or full report page
        if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
          // Ensure scanResult has a scan_id
          const result = {...scanResult};
          if (!result.scan_id) {
            result.scan_id = 'email-scan-' + Date.now();
          }
          
          chrome.runtime.sendMessage({
            type: 'OPEN_REPORT',
            emailId: emailId,
            scanResult: result
          }, (response) => {
            if (chrome.runtime.lastError) {
              console.error('JellyPhish: Failed to send OPEN_REPORT message:', chrome.runtime.lastError);
              
              // Fallback: Open popup directly
              try {
                chrome.runtime.openOptionsPage();
              } catch (fallbackError) {
                console.error('JellyPhish: Fallback failed:', fallbackError);
              }
            } else {
              console.log('JellyPhish: OPEN_REPORT response:', response);
            }
          });
        }
      };
      
      // Add click handler using global function
      newViewDetailsButton.addEventListener('click', window.jellyPhishViewDetailsClick);
      console.log('JellyPhish: View Details button event listener attached');
    }
    
    if (dismissButton) {
      // Create new button with same content
      const newDismissButton = dismissButton.cloneNode(true);
      dismissButton.parentNode.replaceChild(newDismissButton, dismissButton);
      
      // Define global click handler function
      window.jellyPhishDismissClick = function(event) {
        event.preventDefault();
        event.stopPropagation();
        console.log('JellyPhish: Dismiss button clicked');
        
        // Remove the banner
        const currentBanner = document.getElementById('jellyphish-banner');
        if (currentBanner && currentBanner.parentNode) {
          currentBanner.parentNode.removeChild(currentBanner);
        }
      };
      
      // Add click handler using global function
      newDismissButton.addEventListener('click', window.jellyPhishDismissClick);
      console.log('JellyPhish: Dismiss button event listener attached');
    }
  } catch (error) {
    console.error('JellyPhish: Error attaching event listeners to banner buttons:', error);
  }
}

/**
 * Scan the current email
 */
async function scanCurrentEmail() {
  console.log('JellyPhish: Starting email scan');
  
  if (isScanning) {
    console.log('JellyPhish: Scan already in progress, skipping');
    return;
  }
  
  isScanning = true;
  
  try {
    const service = detectEmailService();
    if (!service) {
      console.log('JellyPhish: No supported email service detected, skipping scan');
      isScanning = false;
      return;
    }
    
    // Generate email ID
    const emailId = generateEmailId(service);
    console.log('JellyPhish: Generated email ID', emailId);
    
    // Update current email ID (but don't skip if it's the same)
    // Always scan the email, even if it's the same one
    currentEmailId = emailId;
    
    // Try to find the email body with retry logic
    let emailBody = null;
    let attempts = 0;
    const maxAttempts = 5;
    
    while (!emailBody && attempts < maxAttempts) {
      emailBody = findEmailBody(service);
      if (!emailBody) {
        attempts++;
        console.log('JellyPhish: Email body not found, attempt', attempts, 'of', maxAttempts);
        if (attempts < maxAttempts) {
          // Wait before retrying
          await new Promise(resolve => setTimeout(resolve, 1000));
        }
      }
    }
    
    if (!emailBody) {
      console.log('JellyPhish: Could not find email body after', maxAttempts, 'attempts, skipping scan');
      isScanning = false;
      return;
    }
    
    console.log('JellyPhish: Found email body element');
    
    // Extract email content
    const emailHtml = emailBody.innerHTML || '';
    const emailText = extractPlainText(emailBody);
    const emailMeta = extractEmailMeta(service);
    
    console.log('JellyPhish: Extracted email metadata', emailMeta);
    
    // Perform local scan
    const scanResult = await performLocalScan(emailText, emailHtml, emailMeta);
    currentScanResult = scanResult;
    
    console.log('JellyPhish: Scan result', scanResult);
    
    // Show persistent banner if risk is above threshold
    if (scanResult.riskScore >= CONFIG.SUSPICIOUS_THRESHOLD) {
      console.log('JellyPhish: Risk score above threshold, showing persistent banner');
      showBanner(scanResult, emailId, emailBody);
    } else {
      console.log('JellyPhish: Risk score below threshold, not showing banner');
    }
    
    console.log('JellyPhish: Email scan completed for', service, 'with risk score:', scanResult.riskScore);
    
  } catch (error) {
    console.error('JellyPhish: Failed to scan email', error);
  } finally {
    isScanning = false;
  }
}

/**
 * Initialize automatic email scanning
 */
function init() {
  // No enhanced scanner check needed anymore
  // All enhanced scripts have been removed
  
  // Mark that scanner is active
  window.JellyPhishScanner = true;
  console.log('JellyPhish: Initializing auto-scan');
  
  const service = detectEmailService();
  if (!service) {
    console.log('JellyPhish: Not on supported email service, auto-scan not initializing');
    return;
  }
  
  console.log('JellyPhish: Initializing auto-scan for', service);
  
  // Wait for the page to load
  if (document.readyState === 'loading') {
    console.log('JellyPhish: Document still loading, waiting for DOMContentLoaded');
    document.addEventListener('DOMContentLoaded', () => {
      console.log('JellyPhish: DOM loaded, scheduling initial scan');
      // Delay initial scan to allow content to load
      setTimeout(() => {
        console.log('JellyPhish: Running initial scan after DOM load delay');
        scanCurrentEmail();
      }, CONFIG.SCAN_DELAY);
    });
  } else {
    console.log('JellyPhish: Document already loaded, scheduling initial scan');
    // Delay initial scan to allow content to load
    setTimeout(() => {
      console.log('JellyPhish: Running initial scan');
      scanCurrentEmail();
    }, CONFIG.SCAN_DELAY);
  }
  
  // Listen for navigation changes to rescan
  if (mutationObserver) {
    console.log('JellyPhish: Disconnecting existing mutation observer');
    mutationObserver.disconnect();
  }
  
  console.log('JellyPhish: Creating new mutation observer');
  mutationObserver = new MutationObserver(mutations => {
    // Check if we're still on an email service
    if (!detectEmailService()) {
      console.log('JellyPhish: No longer on email service, ignoring mutations');
      return;
    }
    
    console.log('JellyPhish: Detected DOM mutations, scheduling rescan');
    
    // Clear any existing scan timeout
    if (scanTimeout) {
      clearTimeout(scanTimeout);
    }
    
    // Schedule a rescan with delay
    scanTimeout = setTimeout(() => {
      console.log('JellyPhish: Running scheduled rescan');
      scanCurrentEmail();
    }, CONFIG.RESCAN_DELAY);
  });
  
  // Observe changes to the document body
  console.log('JellyPhish: Starting mutation observer');
  mutationObserver.observe(document.body, {
    childList: true,
    subtree: true
  });
  
  // ADDITIONAL: Set up periodic scanning for Gmail iframe context
  if (service === 'gmail') {
    console.log('JellyPhish: Setting up periodic scanning for Gmail');
    const periodicScanInterval = setInterval(() => {
      // Only scan if we haven't scanned recently
      if (!isScanning) {
        console.log('JellyPhish: Running periodic scan for Gmail');
        scanCurrentEmail();
      }
    }, 10000); // Scan every 10 seconds
    
    // Clear interval when script is unloaded
    window.addEventListener('beforeunload', () => {
      clearInterval(periodicScanInterval);
    });
  }
  
  console.log('JellyPhish: Auto-scan initialized for', service);
}

// Initialize when script loads
console.log('JellyPhish: Email auto-scan script loaded, document readyState:', document.readyState);
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    console.log('JellyPhish: DOMContentLoaded event fired');
    init();
  });
} else {
  console.log('JellyPhish: Initializing immediately');
  init();
}

  // Also initialize after a short delay to ensure proper loading
  setTimeout(() => {
    if (!mutationObserver) {
      console.log('JellyPhish: Initializing email auto-scan after delay');
      init();
    }
  }, 1000);
})();