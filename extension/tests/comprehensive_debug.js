/**
 * Comprehensive debug script for JellyPhish hover and auto-scan functionality
 */

console.log('JellyPhish Comprehensive Debug: Starting tests');

// Test 1: Check if required APIs are available
function testAPIs() {
  console.log('JellyPhish Debug: Testing API availability');
  
  // Check Chrome APIs
  const chromeAvailable = typeof chrome !== 'undefined';
  console.log('JellyPhish Debug: Chrome available:', chromeAvailable);
  
  if (chromeAvailable) {
    console.log('JellyPhish Debug: Chrome runtime available:', !!chrome.runtime);
    console.log('JellyPhish Debug: Chrome tabs available:', !!chrome.tabs);
    console.log('JellyPhish Debug: Chrome storage available:', !!chrome.storage);
    
    if (chrome.runtime) {
      console.log('JellyPhish Debug: Chrome runtime sendMessage available:', !!chrome.runtime.sendMessage);
    }
  }
  
  // Check document state
  console.log('JellyPhish Debug: Document readyState:', document.readyState);
  console.log('JellyPhish Debug: Document location:', window.location.href);
}

// Test 2: Check hover functionality
function testHoverFunctionality() {
  console.log('JellyPhish Debug: Testing hover functionality');
  
  // Check for links
  const links = document.querySelectorAll('a[href]');
  console.log('JellyPhish Debug: Found', links.length, 'links');
  
  if (links.length > 0) {
    const firstLink = links[0];
    console.log('JellyPhish Debug: First link:', firstLink.href);
    console.log('JellyPhish Debug: First link events attached:', !!firstLink.jellyphishEventsAttached);
    
    // Try to send a test message
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
      try {
        chrome.runtime.sendMessage({
          type: 'ANALYZE_URL',
          url: 'https://example.com'
        }, (response) => {
          if (chrome.runtime.lastError) {
            console.log('JellyPhish Debug: Error sending ANALYZE_URL message:', chrome.runtime.lastError);
          } else {
            console.log('JellyPhish Debug: ANALYZE_URL response:', response);
          }
        });
      } catch (error) {
        console.log('JellyPhish Debug: Exception sending ANALYZE_URL message:', error);
      }
    }
  } else {
    console.log('JellyPhish Debug: No links found on page');
  }
}

// Test 3: Check auto-scan functionality
function testAutoScanFunctionality() {
  console.log('JellyPhish Debug: Testing auto-scan functionality');
  
  // Check current hostname
  const hostname = window.location.hostname;
  console.log('JellyPhish Debug: Current hostname:', hostname);
  
  // Check if we're on an email service
  let service = null;
  if (hostname.includes('mail.google.com')) {
    service = 'gmail';
  } else if (hostname.includes('outlook.live.com') || hostname.includes('outlook.office.com')) {
    service = 'outlook';
  }
  
  console.log('JellyPhish Debug: Detected email service:', service);
  
  if (service) {
    // Try to detect email elements
    let selectors = null;
    if (service === 'gmail') {
      selectors = {
        emailContainer: 'div[role="main"]',
        emailBody: [
          'div[role="main"] div[class*="a3s"]',
          'div[role="main"] div[class*="gs"]',
          'div[role="main"] div[dir="ltr"]'
        ]
      };
    } else if (service === 'outlook') {
      selectors = {
        emailContainer: 'div[role="main"]',
        emailBody: [
          'div[itemprop="articleBody"]',
          'div[role="main"] div[contenteditable="false"]',
          'div[data-testid="rendered-content-container"]'
        ]
      };
    }
    
    if (selectors) {
      console.log('JellyPhish Debug: Using selectors for', service);
      
      // Try to find email container
      const container = document.querySelector(selectors.emailContainer);
      console.log('JellyPhish Debug: Email container found:', !!container);
      
      // Try to find email body
      let bodyFound = false;
      for (const selector of selectors.emailBody) {
        const body = document.querySelector(selector);
        if (body) {
          console.log('JellyPhish Debug: Email body found with selector:', selector);
          console.log('JellyPhish Debug: Email body content length:', body.textContent.length);
          bodyFound = true;
          break;
        }
      }
      
      if (!bodyFound) {
        console.log('JellyPhish Debug: No email body found with any selector');
      }
      
      // Try to send a test scan message
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        try {
          chrome.runtime.sendMessage({
            type: 'DEBUG_AUTO_SCAN',
            service: service
          }, (response) => {
            if (chrome.runtime.lastError) {
              console.log('JellyPhish Debug: Error sending DEBUG_AUTO_SCAN message:', chrome.runtime.lastError);
            } else {
              console.log('JellyPhish Debug: DEBUG_AUTO_SCAN response:', response);
            }
          });
        } catch (error) {
          console.log('JellyPhish Debug: Exception sending DEBUG_AUTO_SCAN message:', error);
        }
      }
    }
  }
}

// Test 4: Check content script injection
function testContentScriptInjection() {
  console.log('JellyPhish Debug: Testing content script injection');
  
  // Check for JellyPhish elements or variables
  const tooltip = document.getElementById('jellyphish-tooltip');
  console.log('JellyPhish Debug: Tooltip element exists:', !!tooltip);
  
  const banner = document.getElementById('jellyphish-banner');
  console.log('JellyPhish Debug: Banner element exists:', !!banner);
  
  // Check for global variables that should be defined by content scripts
  console.log('JellyPhish Debug: Window.jellyphish variables:', Object.keys(window).filter(key => key.includes('jelly') || key.includes('Jelly')));
}

// Run all tests
function runAllTests() {
  console.log('JellyPhish Comprehensive Debug: Running all tests');
  
  testAPIs();
  testHoverFunctionality();
  testAutoScanFunctionality();
  testContentScriptInjection();
  
  console.log('JellyPhish Comprehensive Debug: All tests completed');
}

// Run tests after a delay to allow scripts to load
setTimeout(runAllTests, 3000);

console.log('JellyPhish Comprehensive Debug: Script loaded, tests will run in 3 seconds');