/**
 * Email Click Listener for JellyPhish
 * Detects when a user clicks a link in an email and intercepts it for phishing analysis
 */

// Prevent multiple loading of the same script
(function() {
  // Always try to run the script, even if it seems to be loaded
  // This is needed for iframe contexts
  // if (window.JellyPhishEmailClickListenerLoaded) {
  //   console.log('JellyPhish: email_click_listener.js already loaded, skipping');
  //   return;
  // }
  // window.JellyPhishEmailClickListenerLoaded = true;

// State management
let currentEmailBody = null;
let currentEmailMeta = null;
let isListenerAttached = false;

// Debug: Add unique identifier to track script loading
console.log('JellyPhish: Loading email_click_listener.js in frame:', window.location.href);

// Gmail selectors
const GMAIL_SELECTORS = {
  emailBody: [
    'div[role="main"] div[class*="a3s"]', // Main email body container
    'div[role="main"] div[class*="gs"]',   // Alternative Gmail body selector
    'div[role="main"] div[dir="ltr"]'      // Generic LTR container
  ],
  emailSubject: [
    'h2[data-legacy-thread-id]',           // Thread subject
    'h2[data-thread-perm-id]',             // Alternative subject
    'h2'                                   // Generic h2
  ],
  emailSender: [
    'span[email]',                         // Sender email
    'div[data-hovercard-id]'               // Alternative sender
  ]
};

// Outlook selectors
const OUTLOOK_SELECTORS = {
  emailBody: [
    'div[itemprop="articleBody"]',         // Main email body
    'div[role="main"] div[contenteditable="false"]', // Read-only email body
    'div[data-testid="rendered-content-container"]'  // Modern Outlook
  ],
  emailSubject: [
    'div[data-testid="subject-line"]',     // Subject line
    'div[role="main"] h1'                  // Alternative subject
  ],
  emailSender: [
    'div[data-testid="sender-name"]',      // Sender name
    'div[role="main"] span[email]'         // Sender email
  ]
};

// Current selectors based on detected email service
let CURRENT_SELECTORS = null;

/**
 * Detect which email service is being used
 * @returns {string|null} - 'gmail', 'outlook', or null
 */
function detectEmailService() {
  const hostname = window.location.hostname;
  
  if (hostname.includes('mail.google.com')) {
    CURRENT_SELECTORS = GMAIL_SELECTORS;
    return 'gmail';
  }
  
  if (hostname.includes('outlook.live.com') || hostname.includes('outlook.office.com')) {
    CURRENT_SELECTORS = OUTLOOK_SELECTORS;
    return 'outlook';
  }
  
  return null;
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
  
  if (service === 'gmail') {
    // Try to find sender
    for (const selector of GMAIL_SELECTORS.emailSender) {
      const senderElement = document.querySelector(selector);
      if (senderElement) {
        meta.from = senderElement.getAttribute('email') || senderElement.textContent.trim();
        break;
      }
    }
    
    // Try to find subject
    for (const selector of GMAIL_SELECTORS.emailSubject) {
      const subjectElement = document.querySelector(selector);
      if (subjectElement) {
        meta.subject = subjectElement.textContent.trim();
        break;
      }
    }
  } else if (service === 'outlook') {
    // Try to find sender
    for (const selector of OUTLOOK_SELECTORS.emailSender) {
      const senderElement = document.querySelector(selector);
      if (senderElement) {
        meta.from = senderElement.getAttribute('email') || senderElement.textContent.trim();
        break;
      }
    }
    
    // Try to find subject
    for (const selector of OUTLOOK_SELECTORS.emailSubject) {
      const subjectElement = document.querySelector(selector);
      if (subjectElement) {
        meta.subject = subjectElement.textContent.trim();
        break;
      }
    }
  }
  
  return meta;
}

/**
 * Find the current email body element with retry logic
 * @param {string} service - The email service ('gmail' or 'outlook')
 * @returns {HTMLElement|null} - Email body element or null
 */
function findEmailBody(service) {
  const selectors = CURRENT_SELECTORS?.emailBody || [];
  
  for (const selector of selectors) {
    const element = document.querySelector(selector);
    if (element) {
      return element;
    }
  }
  
  return null;
}

/**
 * Attach click listener to email body links
 * @param {HTMLElement} emailBody - The email body element
 */
function attachClickListener(emailBody) {
  if (!emailBody || isListenerAttached) return;
  
  // Use event delegation to handle links
  emailBody.addEventListener('click', handleLinkClick, true);
  isListenerAttached = true;
}

/**
 * Remove click listener from email body
 * @param {HTMLElement} emailBody - The email body element
 */
function removeClickListener(emailBody) {
  if (!emailBody || !isListenerAttached) return;
  
  emailBody.removeEventListener('click', handleLinkClick, true);
  isListenerAttached = false;
}

/**
 * Handle link click event
 * @param {Event} event - The click event
 */
function handleLinkClick(event) {
  // Only handle left-clicks on anchor tags
  if (event.target.tagName !== 'A' || event.button !== 0) return;
  
  const link = event.target;
  const url = link.href;
  
  // Skip if no URL or it's a mailto link
  if (!url || url.startsWith('mailto:')) return;
  
  // Prevent default navigation
  event.preventDefault();
  
  // Extract email content
  const emailBodyElement = findEmailBody(detectEmailService());
  if (!emailBodyElement) {
    console.warn('JellyPhish: Could not find email body for content extraction');
    // Still proceed with just the URL
    sendEmailLinkData(url, '', '', extractEmailMeta(detectEmailService()));
    return;
  }
  
  // Extract email content
  const emailHtml = emailBodyElement.innerHTML || '';
  const emailText = extractPlainText(emailBodyElement);
  const emailMeta = extractEmailMeta(detectEmailService());
  
  // Send data to background script
  sendEmailLinkData(url, emailHtml, emailText, emailMeta);
}

/**
 * Send email link data to background script
 * @param {string} url - The clicked URL
 * @param {string} emailHtml - The email body HTML
 * @param {string} emailText - The email body text
 * @param {Object} emailMeta - The email metadata
 */
function sendEmailLinkData(url, emailHtml, emailText, emailMeta) {
  // Check if chrome.runtime is available
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
    chrome.runtime.sendMessage({
      event: "email_link_clicked",
      url: url,
      email_html: emailHtml,
      email_text: emailText,
      email_meta: emailMeta
    }).catch(error => {
      console.error('JellyPhish: Failed to send email link data to background script', error);
    });
  } else {
    console.warn('JellyPhish: chrome.runtime not available, cannot send email link data');
  }
}

/**
 * Initialize the listener for the current email with retry logic
 */
function initializeListener() {
  const service = detectEmailService();
  if (!service) return;
  
  // Try to find the email body with retry logic
  let emailBody = null;
  let attempts = 0;
  const maxAttempts = 5;
  
  while (!emailBody && attempts < maxAttempts) {
    emailBody = findEmailBody(service);
    if (!emailBody) {
      attempts++;
      console.log('JellyPhish: Email body not found for click listener, attempt', attempts, 'of', maxAttempts);
      if (attempts < maxAttempts) {
        // Wait before retrying
        setTimeout(() => {}, 1000);
      }
    }
  }
  
  if (!emailBody) {
    console.log('JellyPhish: Could not find email body for click listener after', maxAttempts, 'attempts');
    return;
  }
  
  // Remove existing listener if any
  removeClickListener(currentEmailBody);
  
  // Attach new listener
  attachClickListener(emailBody);
  
  // Update current email reference
  currentEmailBody = emailBody;
  currentEmailMeta = extractEmailMeta(service);
  
  console.log('JellyPhish: Click listener initialized successfully');
}

/**
 * Initialize the email click listener
 */
function init() {
  const service = detectEmailService();
  if (!service) return;
  
  // Wait for the page to load
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initializeListener);
  } else {
    initializeListener();
  }
  
  // Also listen for navigation changes with better handling
  const observer = new MutationObserver(mutations => {
    // Check if we're still on an email service
    if (!detectEmailService()) return;
    
    // Use a debounce to avoid too many reinitializations
    clearTimeout(window._jellyPhishReinitTimeout);
    window._jellyPhishReinitTimeout = setTimeout(() => {
      console.log('JellyPhish: Reinitializing click listener due to DOM changes');
      initializeListener();
    }, 1000);
  });
  
  observer.observe(document.body, {
    childList: true,
    subtree: true
  });
}

// Initialize when script loads
init();

})();