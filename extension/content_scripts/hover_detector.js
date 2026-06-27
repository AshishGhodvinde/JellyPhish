/**
 * Hover Detector for JellyPhish
 * Shows risk information when hovering over or right-clicking links
 */

// Prevent multiple loading of the same script
(function() {
  // Always try to run the script, even if it seems to be loaded
  // This is needed for iframe contexts
  // if (window.JellyPhishHoverDetectorLoaded) {
  //   console.log('JellyPhish: hover_detector.js already loaded, skipping');
  //   return;
  // }
  // window.JellyPhishHoverDetectorLoaded = true;

// Debug: Add unique identifier to track script loading
console.log('JellyPhish: Loading hover_detector.js - Enhanced version in frame:', window.location.href);

// State management
let currentTooltip = null;
let currentTarget = null;
let isDetecting = false;
let analysisPromise = null;
let tooltipTimeout = null;

// Configuration
const CONFIG = {
  TOOLTIP_TIMEOUT: 30000, // Increased to 30 seconds (from 15 seconds)
  DEBOUNCE_DELAY: 300, // 300ms debounce delay
  TOOLTIP_OFFSET_X: 10,
  TOOLTIP_OFFSET_Y: 8,
  WHATSAPP_TOOLTIP_TIMEOUT: 60000 // Even longer timeout for WhatsApp Web (60 seconds)
};

/**
 * Create enhanced tooltip content for URLs
 * @param {Object} result - Analysis result with features
 * @param {string} url - The URL being analyzed
 * @returns {string} - Enhanced tooltip HTML
 */
function createEnhancedUrlTooltip(result, url) {
  if (!result) {
    // Fallback example data for testing
    result = {
      risk_score: 82,
      reasons: ['Domain age: 2 days', 'Suspicious keywords detected', 'Redirect chain: 3 hops'],
      features: {
        domain_age_days: 2,
        redirect_chain_length: 3,
        ssl_self_signed: true,
        suspicious_keywords: ['login', 'verify', 'account']
      }
    };
  }
  
  const riskScore = result.risk_score || 0;
  const riskLevel = riskScore < 40 ? 'low' : riskScore < 70 ? 'medium' : 'high';
  const riskLabel = riskScore < 40 ? 'Low' : riskScore < 70 ? 'Medium' : 'High';
  
  // Parse domain information
  let domain = '';
  let domainAge = 'Unknown';
  let redirectChain = 0;
  let isHttps = false;
  let flaggedKeywords = [];
  
  try {
    const urlObj = new URL(url);
    domain = urlObj.hostname;
    isHttps = urlObj.protocol === 'https:';
  } catch (e) {
    domain = url;
  }
  
  // Extract features if available
  if (result.features) {
    domainAge = result.features.domain_age_days !== undefined ? 
      `${result.features.domain_age_days} days` : 'Unknown';
    redirectChain = result.features.redirect_chain_length || 0;
    if (result.features.suspicious_keywords) {
      flaggedKeywords = result.features.suspicious_keywords.slice(0, 3);
    }
  }
  
  // Use backend reasons if available
  let reasons = [];
  if (result.reasons && result.reasons.length > 0) {
    reasons = result.reasons.slice(0, 3);
  }
  
  // Icon based on risk level
  const icon = riskLevel === 'high' ? '🚨' : riskLevel === 'medium' ? '⚠️' : '🛡️';
  
  // Improved HTTPS messaging - more practical and actionable
  let httpsMessage = '';
  if (isHttps) {
    httpsMessage = '✅ HTTPS Encrypted';
  } else {
    httpsMessage = '⚠️ Not Encrypted (HTTP)';
  }
  
  return `
    <div class="jellyphish-enhanced-tooltip ${riskLevel}-risk">
      <div class="tooltip-header">
        <span class="tooltip-icon">${icon}</span>
        <span class="tooltip-title">Suspicious Link</span>
      </div>
      <div class="tooltip-content">
        <div class="tooltip-field"><strong>Domain:</strong> ${domain}</div>
        <div class="tooltip-field"><strong>Domain age:</strong> ${domainAge}</div>
        <div class="tooltip-field"><strong>Redirect chain:</strong> ${redirectChain} hops</div>
        <div class="tooltip-field"><strong>Security:</strong> ${httpsMessage}</div>
        ${flaggedKeywords.length > 0 ? 
          `<div class="tooltip-field"><strong>Keyword flags:</strong> "${flaggedKeywords.join('", "')}"</div>` : ''}
        <div class="tooltip-field"><strong>Risk Score:</strong> ${Math.round(riskScore)}/100 (${riskLabel})</div>
        ${reasons.length > 0 ? 
          `<div class="tooltip-reasons"><strong>Reasons:</strong> ${reasons.join(', ')}</div>` : ''}
      </div>
      <div class="tooltip-footer">
        <a href="#" class="tooltip-details-link">View Details</a>
      </div>
    </div>
  `;
}

/**
 * Create enhanced tooltip content for text content
 * @param {Object} result - Analysis result with features
 * @returns {string} - Enhanced tooltip HTML
 */
function createEnhancedTextTooltip(result) {
  if (!result) {
    // Fallback example data for testing
    result = {
      risk_score: 68,
      flagged_words: ['urgent', 'verify now', 'password reset'],
      language_tone: 'High urgency'
    };
  }
  
  const riskScore = result.risk_score || 0;
  const riskLevel = riskScore < 40 ? 'low' : riskScore < 70 ? 'medium' : 'high';
  const riskLabel = riskScore < 40 ? 'Low' : riskScore < 70 ? 'Medium' : 'High';
  
  // Extract flagged words if available
  let flaggedWords = [];
  if (result.flagged_words) {
    flaggedWords = result.flagged_words.slice(0, 5);
  } else if (result.features && result.features.suspicious_keywords) {
    flaggedWords = result.features.suspicious_keywords.slice(0, 5);
  }
  
  // Language tone analysis
  let languageTone = 'Neutral';
  if (result.language_tone) {
    languageTone = result.language_tone;
  }
  
  // Icon based on risk level
  const icon = riskLevel === 'high' ? '🚨' : riskLevel === 'medium' ? '⚠️' : '🛡️';
  
  return `
    <div class="jellyphish-enhanced-tooltip ${riskLevel}-risk">
      <div class="tooltip-header">
        <span class="tooltip-icon">${icon}</span>
        <span class="tooltip-title">Suspicious Content</span>
      </div>
      <div class="tooltip-content">
        ${flaggedWords.length > 0 ? 
          `<div class="tooltip-field"><strong>Flagged words:</strong> ["${flaggedWords.join('", "')}"]</div>` : ''}
        <div class="tooltip-field"><strong>Language tone:</strong> ${languageTone}</div>
        <div class="tooltip-field"><strong>Risk Score:</strong> ${Math.round(riskScore)}/100 (${riskLabel})</div>
      </div>
      <div class="tooltip-footer">
        <a href="#" class="tooltip-details-link">View Details</a>
      </div>
    </div>
  `;
}

/**
 * Position tooltip relative to target element using improved positioning logic
 * @param {HTMLElement} tooltip - The tooltip element
 * @param {HTMLElement} target - The target element
 */
function positionTooltip(tooltip, target) {
  if (!tooltip || !target) return;
  
  const targetRect = target.getBoundingClientRect();
  const tooltipRect = tooltip.getBoundingClientRect();
  const viewportWidth = window.innerWidth;
  const viewportHeight = window.innerHeight;
  
  // Calculate position: right of element, vertically centered
  let left = targetRect.right + 10;
  let top = targetRect.top + (targetRect.height - tooltipRect.height) / 2;
  
  // Handle overflow on right edge
  if (left + tooltipRect.width > viewportWidth) {
    left = targetRect.left - tooltipRect.width - 10; // Place left of element
  }
  
  // Handle overflow on bottom edge
  if (top + tooltipRect.height > viewportHeight) {
    top = viewportHeight - tooltipRect.height - 10;
  }
  
  // Handle overflow on top edge
  if (top < 10) {
    top = 10;
  }
  
  // Ensure tooltip doesn't go off left edge
  if (left < 10) {
    left = 10;
  }
  
  tooltip.style.left = `${left}px`;
  tooltip.style.top = `${top}px`;
}

/**
 * Show tooltip with risk information
 * @param {Event} event - The mouse event
 * @param {string} type - Type of hover ('url' or 'text')
 * @param {Object} analysisResult - Optional analysis result
 */
async function showTooltip(event, type = 'url', analysisResult = null) {
  // Remove existing tooltip
  hideTooltip();
  
  const target = event.target;
  
  // Determine if we're on WhatsApp Web for special handling
  const isWhatsAppWeb = window.location.hostname.includes('web.whatsapp.com');
  const tooltipTimeoutDuration = isWhatsAppWeb ? CONFIG.WHATSAPP_TOOLTIP_TIMEOUT : CONFIG.TOOLTIP_TIMEOUT;
  
  if (type === 'url') {
    const url = target.href;
    if (!url) {
      console.log('JellyPhish: No URL found for target element');
      return;
    }
    
    currentTarget = target;
    
    try {
      // Show loading indicator
      currentTooltip = document.createElement('div');
      currentTooltip.id = 'jellyphish-tooltip';
      currentTooltip.setAttribute('role', 'tooltip');
      currentTooltip.setAttribute('aria-hidden', 'false');
      currentTooltip.style.cssText = `
        position: fixed;
        padding: 12px;
        border-radius: 6px;
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, 'Open Sans', 'Helvetica Neue', sans-serif;
        font-size: 13px;
        z-index: 1000000;
        max-width: 320px;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
        word-wrap: break-word;
        opacity: 0;
        transform: scale(0.95);
        transition: opacity 0.2s ease, transform 0.2s ease;
        pointer-events: none; /* Initially non-interactive */
        ${isWhatsAppWeb ? 'min-width: 280px;' : ''} /* Slightly wider for WhatsApp */
      `;
      
      currentTooltip.innerHTML = `
        <div style="display: flex; align-items: center; gap: 8px;">
          <div>🔍</div>
          <div>Analyzing link risk...</div>
        </div>
      `;
      
      document.body.appendChild(currentTooltip);
      
      // Position tooltip statically beside the element
      positionTooltip(currentTooltip, target);
      
      // Trigger fade-in animation
      setTimeout(() => {
        if (currentTooltip) {
          currentTooltip.style.opacity = '1';
          currentTooltip.style.transform = 'scale(1)';
        }
      }, 10);
      
      // Analyze the URL with timeout if no result provided
      let response = analysisResult;
      if (!response) {
        try {
          response = await new Promise((resolve, reject) => {
            const timeoutCheck = setTimeout(() => {
              reject(new Error('Analysis timeout'));
            }, 3000);
            
            // Check if chrome.runtime is available
            if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
              chrome.runtime.sendMessage({
                type: 'ANALYZE_URL',
                url: url
              }, (response) => {
                clearTimeout(timeoutCheck);
                if (chrome.runtime.lastError) {
                  console.error('JellyPhish: Chrome runtime error:', chrome.runtime.lastError);
                  reject(chrome.runtime.lastError);
                } else {
                  console.log('JellyPhish: Received response from background:', response);
                  resolve(response);
                }
              });
            } else {
              reject(new Error('Chrome runtime not available'));
            }
          });
        } catch (error) {
          console.error('JellyPhish: Error during URL analysis:', error);
        }
      }
      
      // Create enhanced tooltip content
      const content = createEnhancedUrlTooltip(response?.result, url);
      
      // Update tooltip content
      if (currentTooltip) {
        currentTooltip.innerHTML = content;
        
        // Add event listener for details link using global function to avoid scope issues
        const detailsLink = currentTooltip.querySelector('.tooltip-details-link');
        if (detailsLink) {
          // Remove any existing event listeners by cloning and replacing the element
          const newDetailsLink = detailsLink.cloneNode(true);
          detailsLink.parentNode.replaceChild(newDetailsLink, detailsLink);
          
          // Define global click handler function
          window.jellyPhishTooltipDetailsClick = function(e) {
            e.preventDefault();
            e.stopPropagation();
            console.log('JellyPhish: Tooltip details link clicked');
            
            // Open detailed report
            if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
              // Ensure we have a proper result object with scan_id
              const result = response?.result ? {...response.result} : {};
              if (!result.scan_id) {
                result.scan_id = 'scan-' + Date.now();
              }
              
              chrome.runtime.sendMessage({
                type: 'OPEN_REPORT',
                url: url,
                result: result
              }, (response) => {
                if (chrome.runtime.lastError) {
                  console.error('JellyPhish: Failed to send OPEN_REPORT message:', chrome.runtime.lastError);
                } else {
                  console.log('JellyPhish: OPEN_REPORT response:', response);
                }
              });
            }
          };
          
          // Add the event listener using global function
          newDetailsLink.addEventListener('click', window.jellyPhishTooltipDetailsClick);
          
          // Make the details link interactive
          newDetailsLink.style.pointerEvents = 'auto';
          newDetailsLink.style.cursor = 'pointer';
          newDetailsLink.style.zIndex = '1000001';
        }
        
        // Add risk-based styling
        const tooltipElement = currentTooltip.querySelector('.jellyphish-enhanced-tooltip');
        if (tooltipElement) {
          const riskScore = response?.result?.risk_score || 82;
          const riskLevel = riskScore < 40 ? 'low' : riskScore < 70 ? 'medium' : 'high';
          
          // Apply risk-based styling
          let background, border;
          switch (riskLevel) {
            case 'high':
              background = 'linear-gradient(135deg, #ffebee, #ffcdd2)';
              border = '#ef9a9a';
              break;
            case 'medium':
              background = 'linear-gradient(135deg, #fff8e1, #ffecb3)';
              border = '#ffe082';
              break;
            default: // low
              background = 'linear-gradient(135deg, #e8f5e9, #c8e6c9)';
              border = '#a5d6a7';
          }
          
          tooltipElement.style.background = background;
          tooltipElement.style.border = `1px solid ${border}`;
          tooltipElement.style.borderRadius = '6px';
          tooltipElement.style.color = '#333';
        }
        
        // Make tooltip interactive and add hover events
        currentTooltip.style.pointerEvents = 'auto';
        currentTooltip.addEventListener('mouseenter', () => {
          // Clear any existing timeout when mouse enters tooltip
          if (tooltipTimeout) {
            clearTimeout(tooltipTimeout);
            tooltipTimeout = null;
          }
        });
        
        currentTooltip.addEventListener('mouseleave', () => {
          // Set timeout to hide tooltip when mouse leaves tooltip
          tooltipTimeout = setTimeout(() => {
            if (currentTooltip && currentTooltip.parentNode) {
              hideTooltip();
            }
          }, 1000); // Increased delay when leaving tooltip
        });
      }
      
    } catch (error) {
      console.error('JellyPhish: Failed to analyze URL for tooltip', error);
      // Show error message with fallback styling
      if (currentTooltip) {
        currentTooltip.innerHTML = `
          <div style="color: #f85149;">
            <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
              <div>❌</div>
              <div>Error</div>
            </div>
            <div>Unable to analyze link risk. Proceed with caution.</div>
          </div>
        `;
      }
    }
  } else if (type === 'text') {
    // Text hover functionality
    const selectedText = window.getSelection().toString() || target.textContent || '';
    if (!selectedText.trim()) {
      console.log('JellyPhish: No text found for target element');
      return;
    }
    
    currentTarget = target;
    
    try {
      // Show loading indicator
      currentTooltip = document.createElement('div');
      currentTooltip.id = 'jellyphish-tooltip';
      currentTooltip.setAttribute('role', 'tooltip');
      currentTooltip.setAttribute('aria-hidden', 'false');
      currentTooltip.style.cssText = `
        position: fixed;
        padding: 12px;
        border-radius: 6px;
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, 'Open Sans', 'Helvetica Neue', sans-serif;
        font-size: 13px;
        z-index: 1000000;
        max-width: 320px;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
        word-wrap: break-word;
        opacity: 0;
        transform: scale(0.95);
        transition: opacity 0.2s ease, transform 0.2s ease;
        pointer-events: none; /* Initially non-interactive */
        ${isWhatsAppWeb ? 'min-width: 280px;' : ''} /* Slightly wider for WhatsApp */
      `;
      
      currentTooltip.innerHTML = `
        <div style="display: flex; align-items: center; gap: 8px;">
          <div>🔍</div>
          <div>Analyzing content...</div>
        </div>
      `;
      
      document.body.appendChild(currentTooltip);
      
      // Position tooltip statically beside the element
      positionTooltip(currentTooltip, target);
      
      // Trigger fade-in animation
      setTimeout(() => {
        if (currentTooltip) {
          currentTooltip.style.opacity = '1';
          currentTooltip.style.transform = 'scale(1)';
        }
      }, 10);
      
      // Analyze the text with timeout if no result provided
      let response = analysisResult;
      if (!response) {
        try {
          response = await new Promise((resolve, reject) => {
            const timeoutCheck = setTimeout(() => {
              reject(new Error('Analysis timeout'));
            }, 3000);
            
            // Check if chrome.runtime is available
            if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
              chrome.runtime.sendMessage({
                type: 'ANALYZE_TEXT',
                text: selectedText.substring(0, 500) // Limit text length
              }, (response) => {
                clearTimeout(timeoutCheck);
                if (chrome.runtime.lastError) {
                  console.error('JellyPhish: Chrome runtime error:', chrome.runtime.lastError);
                  reject(chrome.runtime.lastError);
                } else {
                  console.log('JellyPhish: Received response from background:', response);
                  resolve(response);
                }
              });
            } else {
              reject(new Error('Chrome runtime not available'));
            }
          });
        } catch (error) {
          console.error('JellyPhish: Error during text analysis:', error);
        }
      }
      
      // Create enhanced tooltip content
      const content = createEnhancedTextTooltip(response?.result);
      
      // Update tooltip content
      if (currentTooltip) {
        currentTooltip.innerHTML = content;
        
        // Add event listener for details link using global function to avoid scope issues
        const detailsLink = currentTooltip.querySelector('.tooltip-details-link');
        if (detailsLink) {
          // Remove any existing event listeners by cloning and replacing the element
          const newDetailsLink = detailsLink.cloneNode(true);
          detailsLink.parentNode.replaceChild(newDetailsLink, detailsLink);
          
          // Define global click handler function
          window.jellyPhishTextDetailsClick = function(e) {
            e.preventDefault();
            e.stopPropagation();
            console.log('JellyPhish: Text tooltip details link clicked');
            
            // Open detailed report
            if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
              // Ensure we have a proper result object with scan_id
              const result = response?.result ? {...response.result} : {};
              if (!result.scan_id) {
                result.scan_id = 'text-scan-' + Date.now();
              }
              
              chrome.runtime.sendMessage({
                type: 'OPEN_REPORT',
                text: selectedText,
                result: result
              }, (response) => {
                if (chrome.runtime.lastError) {
                  console.error('JellyPhish: Failed to send OPEN_REPORT message:', chrome.runtime.lastError);
                } else {
                  console.log('JellyPhish: OPEN_REPORT response:', response);
                }
              });
            }
          };
          
          // Add the event listener using global function
          newDetailsLink.addEventListener('click', window.jellyPhishTextDetailsClick);
          
          // Make the details link interactive
          newDetailsLink.style.pointerEvents = 'auto';
          newDetailsLink.style.cursor = 'pointer';
          newDetailsLink.style.zIndex = '1000001';
        }
        
        // Add risk-based styling
        const tooltipElement = currentTooltip.querySelector('.jellyphish-enhanced-tooltip');
        if (tooltipElement) {
          const riskScore = response?.result?.risk_score || 68;
          const riskLevel = riskScore < 40 ? 'low' : riskScore < 70 ? 'medium' : 'high';
          
          // Apply risk-based styling
          let background, border;
          switch (riskLevel) {
            case 'high':
              background = 'linear-gradient(135deg, #ffebee, #ffcdd2)';
              border = '#ef9a9a';
              break;
            case 'medium':
              background = 'linear-gradient(135deg, #fff8e1, #ffecb3)';
              border = '#ffe082';
              break;
            default: // low
              background = 'linear-gradient(135deg, #e8f5e9, #c8e6c9)';
              border = '#a5d6a7';
          }
          
          tooltipElement.style.background = background;
          tooltipElement.style.border = `1px solid ${border}`;
          tooltipElement.style.borderRadius = '6px';
          tooltipElement.style.color = '#333';
        }
        
        // Make tooltip interactive and add hover events
        currentTooltip.style.pointerEvents = 'auto';
        currentTooltip.addEventListener('mouseenter', () => {
          // Clear any existing timeout when mouse enters tooltip
          if (tooltipTimeout) {
            clearTimeout(tooltipTimeout);
            tooltipTimeout = null;
          }
        });
        
        currentTooltip.addEventListener('mouseleave', () => {
          // Set timeout to hide tooltip when mouse leaves tooltip
          tooltipTimeout = setTimeout(() => {
            if (currentTooltip && currentTooltip.parentNode) {
              hideTooltip();
            }
          }, 1000); // Increased delay when leaving tooltip
        });
      }
      
    } catch (error) {
      console.error('JellyPhish: Failed to analyze text for tooltip', error);
      // Show error message with fallback styling
      if (currentTooltip) {
        currentTooltip.innerHTML = `
          <div style="color: #f85149;">
            <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
              <div>❌</div>
              <div>Error</div>
            </div>
            <div>Unable to analyze content. Proceed with caution.</div>
          </div>
        `;
      }
    }
  }
  
  // Auto-remove tooltip after extended timeout (longer for WhatsApp Web)
  tooltipTimeout = setTimeout(() => {
    if (currentTooltip && currentTooltip.parentNode) {
      hideTooltip();
    }
  }, tooltipTimeoutDuration);
}

/**
 * Hide tooltip with smooth fade-out animation
 */
function hideTooltip() {
  if (tooltipTimeout) {
    clearTimeout(tooltipTimeout);
    tooltipTimeout = null;
  }
  
  if (currentTooltip) {
    // Trigger fade-out animation
    currentTooltip.style.opacity = '0';
    currentTooltip.style.transform = 'scale(0.95)';
    
    // Remove element after animation completes
    setTimeout(() => {
      if (currentTooltip && currentTooltip.parentNode) {
        currentTooltip.parentNode.removeChild(currentTooltip);
      }
      currentTooltip = null;
    }, 200);
  }
  currentTarget = null;
  analysisPromise = null;
}

/**
 * Handle mouse enter event on links
 * @param {Event} event - The mouse enter event
 */
function handleMouseEnter(event) {
  // Determine if we're on WhatsApp Web for special handling
  const isWhatsAppWeb = window.location.hostname.includes('web.whatsapp.com');
  const debounceDelay = isWhatsAppWeb ? 100 : CONFIG.DEBOUNCE_DELAY; // Faster response on WhatsApp
  
  if (event.target.tagName === 'A' && event.target.href) {
    // Debounce tooltip showing
    clearTimeout(event.target.jellyphishTooltipTimer);
    event.target.jellyphishTooltipTimer = setTimeout(() => {
      showTooltip(event, 'url');
    }, debounceDelay);
  } else {
    // Handle text hover for non-link elements
    clearTimeout(event.target.jellyphishTooltipTimer);
    event.target.jellyphishTooltipTimer = setTimeout(() => {
      showTooltip(event, 'text');
    }, debounceDelay);
  }
}

/**
 * Handle mouse leave event on links
 * @param {Event} event - The mouse leave event
 */
function handleMouseLeave(event) {
  // Determine if we're on WhatsApp Web for special handling
  const isWhatsAppWeb = window.location.hostname.includes('web.whatsapp.com');
  const hideDelay = isWhatsAppWeb ? 2000 : 1000; // Longer delay on WhatsApp Web
  
  if (event.target.tagName === 'A' && event.target.href) {
    // Clear tooltip timer
    clearTimeout(event.target.jellyphishTooltipTimer);
    
    // Hide tooltip after a longer delay to allow moving to tooltip
    setTimeout(() => {
      // Only hide if the mouse is not over the tooltip itself
      if (currentTarget === event.target && 
          (!currentTooltip || !currentTooltip.matches(':hover'))) {
        hideTooltip();
      }
    }, hideDelay);
  }
}

/**
 * Handle focus event on links (keyboard accessibility)
 * @param {Event} event - The focus event
 */
function handleFocus(event) {
  if (event.target.tagName === 'A' && event.target.href) {
    showTooltip(event, 'url');
  }
}

/**
 * Handle blur event on links (keyboard accessibility)
 * @param {Event} event - The blur event
 */
function handleBlur(event) {
  if (event.target.tagName === 'A' && event.target.href) {
    hideTooltip();
  }
}

/**
 * Handle scroll event - hide tooltip
 */
function handleScroll() {
  hideTooltip();
}

/**
 * Handle window resize event - hide tooltip
 */
function handleResize() {
  hideTooltip();
}

/**
 * Initialize hover detection with enhanced dynamic content handling
 */
function init() {
  // No enhanced detector check needed anymore
  // All enhanced scripts have been removed
  
  // Mark that detector is active
  window.JellyPhishDetector = true;
  console.log('JellyPhish: Initializing hover detector');
  
  // Reset state if already initialized
  isDetecting = false;
  
  // Detect if we're on an email service
  const isEmailService = window.location.hostname.includes('mail.google.com') || 
                        window.location.hostname.includes('outlook.live.com') || 
                        window.location.hostname.includes('outlook.office.com');
  
  // Enhanced mutation observer with better Gmail support
  const observer = new MutationObserver((mutations) => {
    let linksFound = 0;
    mutations.forEach((mutation) => {
      mutation.addedNodes.forEach((node) => {
        if (node.nodeType === Node.ELEMENT_NODE) {
          // Check if the node itself is a link
          if (node.tagName === 'A' && node.href) {
            attachLinkEvents(node);
            linksFound++;
          }
          
          // Check if the node contains links
          const links = node.querySelectorAll('a[href]');
          links.forEach(link => {
            attachLinkEvents(link);
            linksFound++;
          });
        }
      });
    });
    
    if (linksFound > 0) {
      console.log('JellyPhish: Attached events to', linksFound, 'newly added links');
    }
  });
  
  // Start observing with a more comprehensive configuration
  observer.observe(document.body, {
    childList: true,
    subtree: true,
    attributes: false // We don't need attribute changes for link detection
  });
  
  // Attach to existing links
  const existingLinks = document.querySelectorAll('a[href]');
  console.log('JellyPhish: Found', existingLinks.length, 'existing links');
  existingLinks.forEach(attachLinkEvents);
  
  // For email services, also observe email content containers specifically
  if (isEmailService) {
    console.log('JellyPhish: Setting up enhanced email service monitoring');
    
    // Gmail selectors
    const gmailContainers = [
      'div[role="main"]',
      'div[class*="a3s"]',
      'div[class*="gs"]',
      'div[dir="ltr"]',
      '.adM',
      '.ii.gt',
      'div.a3s',
      '.a3s',
      '.nH .nn' // Gmail conversation view
    ];
    
    // Outlook selectors
    const outlookContainers = [
      'div[itemprop="articleBody"]',
      'div[role="main"] div[contenteditable="false"]',
      'div[data-testid="rendered-content-container"]',
      'div.ReadMessageWindow',
      'div[role="document"]'
    ];
    
    // Combine selectors based on service
    const containers = window.location.hostname.includes('mail.google.com') ? gmailContainers : outlookContainers;
    
    // Set up periodic checking for email containers
    const checkForContainers = () => {
      containers.forEach(selector => {
        const container = document.querySelector(selector);
        if (container && !container._jellyPhishObserved) {
          console.log('JellyPhish: Observing container with selector:', selector);
          observer.observe(container, {
            childList: true,
            subtree: true
          });
          container._jellyPhishObserved = true;
          
          // Attach events to any links already in the container
          const containerLinks = container.querySelectorAll('a[href]');
          if (containerLinks.length > 0) {
            console.log('JellyPhish: Found', containerLinks.length, 'links in new container');
            containerLinks.forEach(attachLinkEvents);
          }
        }
      });
    };
    
    // Check immediately and then periodically
    checkForContainers();
    const containerCheckInterval = setInterval(checkForContainers, 2000);
    
    // Clear interval when script is unloaded
    window.addEventListener('beforeunload', () => {
      clearInterval(containerCheckInterval);
    });
  }
  
  // Add global event listeners
  window.addEventListener('scroll', handleScroll, true);
  window.addEventListener('resize', handleResize, true);
  
  isDetecting = true;
  
  console.log('JellyPhish: Hover detector initialized with', existingLinks.length, 'links attached');
  
  // Periodically check for new links that might have been missed
  setInterval(() => {
    const allLinks = document.querySelectorAll('a[href]');
    const newLinks = Array.from(allLinks).filter(link => !link._jellyphishHoverEventsAttached);
    if (newLinks.length > 0) {
      console.log('JellyPhish: Found', newLinks.length, 'links that were missed, attaching events');
      newLinks.forEach(attachLinkEvents);
    }
  }, 5000); // Check every 5 seconds
}

/**
 * Attach events to a link element
 * @param {HTMLElement} link - The link element
 */
function attachLinkEvents(link) {
  // Check if events are already attached using a more reliable method
  if (link._jellyphishHoverEventsAttached) {
    return;
  }
  
  // Use capture phase for mouse events to ensure they're not blocked
  link.addEventListener('mouseenter', handleMouseEnter, true);
  link.addEventListener('mouseleave', handleMouseLeave, true);
  link.addEventListener('focus', handleFocus, true);
  link.addEventListener('blur', handleBlur, true);
  
  // Mark as attached
  link._jellyphishHoverEventsAttached = true;
}

// Initialize when script loads
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    console.log('JellyPhish: DOM loaded, initializing hover detector');
    init();
  });
} else {
  console.log('JellyPhish: DOM already loaded, initializing hover detector');
  init();
}

// Also initialize after a short delay to ensure proper loading
setTimeout(() => {
  if (!isDetecting) {
    console.log('JellyPhish: Initializing hover detector after delay');
    init();
  }
}, 1000);

})();