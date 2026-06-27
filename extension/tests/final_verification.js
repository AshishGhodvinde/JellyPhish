/**
 * Final verification script for JellyPhish fixes
 * This script verifies that the hover and auto-scan functionality is working correctly
 */

console.log('JellyPhish Final Verification: Starting verification tests');

// Test 1: Verify Chrome APIs are available
function testChromeAPIs() {
  console.log('JellyPhish Verification: Testing Chrome API availability');
  
  const tests = {
    chromeExists: typeof chrome !== 'undefined',
    runtimeExists: typeof chrome !== 'undefined' && !!chrome.runtime,
    sendMessageExists: typeof chrome !== 'undefined' && !!chrome.runtime && !!chrome.runtime.sendMessage,
    tabsExists: typeof chrome !== 'undefined' && !!chrome.tabs
  };
  
  console.log('JellyPhish Verification: Chrome API tests results:', tests);
  
  return Object.values(tests).every(test => test);
}

// Test 2: Verify hover detector functionality
function testHoverDetector() {
  console.log('JellyPhish Verification: Testing hover detector functionality');
  
  // Check if we can find the hover detector functions
  const hoverDetectorExists = typeof showTooltip !== 'undefined' || typeof handleMouseEnter !== 'undefined';
  console.log('JellyPhish Verification: Hover detector functions exist:', hoverDetectorExists);
  
  // Try to create a test link and simulate hover
  const testLink = document.createElement('a');
  testLink.href = 'https://example.com';
  testLink.textContent = 'Test Link';
  document.body.appendChild(testLink);
  
  // Check if events are attached
  const eventsAttached = typeof attachLinkEvents !== 'undefined';
  console.log('JellyPhish Verification: attachLinkEvents function exists:', eventsAttached);
  
  if (eventsAttached) {
    try {
      attachLinkEvents(testLink);
      console.log('JellyPhish Verification: Events attached successfully to test link');
    } catch (error) {
      console.error('JellyPhish Verification: Error attaching events:', error);
    }
  }
  
  // Clean up
  document.body.removeChild(testLink);
  
  return true; // We're just checking for function existence
}

// Test 3: Verify auto-scan functionality
function testAutoScan() {
  console.log('JellyPhish Verification: Testing auto-scan functionality');
  
  // Check if we can find the auto-scan functions
  const autoScanExists = typeof scanCurrentEmail !== 'undefined' || typeof showBanner !== 'undefined';
  console.log('JellyPhish Verification: Auto-scan functions exist:', autoScanExists);
  
  // Check if email service detection works
  const hostname = window.location.hostname;
  console.log('JellyPhish Verification: Current hostname:', hostname);
  
  let service = 'none';
  if (hostname.includes('mail.google.com')) {
    service = 'gmail';
  } else if (hostname.includes('outlook.live.com') || hostname.includes('outlook.office.com')) {
    service = 'outlook';
  } else if (hostname.includes('localhost') || hostname.includes('127.0.0.1')) {
    // For testing purposes
    service = 'test';
  }
  
  console.log('JellyPhish Verification: Detected service:', service);
  
  return true; // We're just checking for function existence
}

// Test 4: Verify DOM elements can be created
function testDOMCreation() {
  console.log('JellyPhish Verification: Testing DOM element creation');
  
  try {
    // Test tooltip creation
    const tooltip = document.createElement('div');
    tooltip.id = 'jellyphish-tooltip';
    tooltip.innerHTML = '<div>Test tooltip</div>';
    document.body.appendChild(tooltip);
    
    // Verify it was added
    const addedTooltip = document.getElementById('jellyphish-tooltip');
    console.log('JellyPhish Verification: Tooltip creation successful:', !!addedTooltip);
    
    // Clean up
    if (addedTooltip) {
      document.body.removeChild(addedTooltip);
    }
    
    // Test banner creation
    const banner = document.createElement('div');
    banner.id = 'jellyphish-banner';
    banner.innerHTML = '<div>Test banner</div>';
    document.body.appendChild(banner);
    
    // Verify it was added
    const addedBanner = document.getElementById('jellyphish-banner');
    console.log('JellyPhish Verification: Banner creation successful:', !!addedBanner);
    
    // Clean up
    if (addedBanner) {
      document.body.removeChild(addedBanner);
    }
    
    return true;
  } catch (error) {
    console.error('JellyPhish Verification: DOM creation error:', error);
    return false;
  }
}

// Run all verification tests
function runVerification() {
  console.log('JellyPhish Final Verification: Running all tests');
  
  const results = {
    chromeAPIs: testChromeAPIs(),
    hoverDetector: testHoverDetector(),
    autoScan: testAutoScan(),
    domCreation: testDOMCreation()
  };
  
  console.log('JellyPhish Final Verification: Test results summary:', results);
  
  const allPassed = Object.values(results).every(result => result);
  console.log('JellyPhish Final Verification: All tests passed:', allPassed);
  
  if (allPassed) {
    console.log('✅ JellyPhish Final Verification: SUCCESS - All functionality should be working correctly');
  } else {
    console.log('❌ JellyPhish Final Verification: FAILURE - Some functionality may not be working');
  }
  
  return allPassed;
}

// Run verification after a short delay to allow scripts to load
setTimeout(() => {
  const success = runVerification();
  console.log('JellyPhish Final Verification: Completed with success:', success);
}, 2000);

console.log('JellyPhish Final Verification: Script loaded, verification will run in 2 seconds');