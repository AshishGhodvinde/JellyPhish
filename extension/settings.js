/**
 * JellyPhish Settings Script
 * Handles user preferences and configuration
 */

// Default settings
const DEFAULT_SETTINGS = {
  sensitivity: 'standard',
  autoScanEnabled: true,
  linkInterceptEnabled: true,
  hoverDetectionEnabled: true,
  sendDataEnabled: false,
  overrideCount: 0,
  maxOverrides: 3
};

// DOM elements
const safeOption = document.getElementById('safe-option');
const standardOption = document.getElementById('standard-option');
const strictOption = document.getElementById('strict-option');
const autoScanToggle = document.getElementById('auto-scan-toggle');
const linkInterceptToggle = document.getElementById('link-intercept-toggle');
const hoverDetectionToggle = document.getElementById('hover-detection-toggle');
const sendDataToggle = document.getElementById('send-data-toggle');
const saveSettingsBtn = document.getElementById('save-settings');
const statusMessage = document.getElementById('status-message');

/**
 * Load settings from chrome.storage
 */
async function loadSettings() {
  try {
    const result = await chrome.storage.local.get(['jellyphishSettings']);
    const settings = result.jellyphishSettings || DEFAULT_SETTINGS;
    
    // Set sensitivity level
    document.querySelector(`input[name="sensitivity"][value="${settings.sensitivity}"]`).checked = true;
    updateSensitivitySelection(settings.sensitivity);
    
    // Set toggle states
    autoScanToggle.checked = settings.autoScanEnabled !== false; // Default to true
    linkInterceptToggle.checked = settings.linkInterceptEnabled !== false; // Default to true
    hoverDetectionToggle.checked = settings.hoverDetectionEnabled !== false; // Default to true
    sendDataToggle.checked = settings.sendDataEnabled === true; // Default to false
    
  } catch (error) {
    console.error('Failed to load settings:', error);
  }
}

/**
 * Save settings to chrome.storage
 */
async function saveSettings() {
  try {
    // Get current settings
    const settings = {
      sensitivity: document.querySelector('input[name="sensitivity"]:checked').value,
      autoScanEnabled: autoScanToggle.checked,
      linkInterceptEnabled: linkInterceptToggle.checked,
      hoverDetectionEnabled: hoverDetectionToggle.checked,
      sendDataEnabled: sendDataToggle.checked
    };
    
    // Save to storage
    await chrome.storage.local.set({ jellyphishSettings: settings });
    
    // Show success message
    statusMessage.style.display = 'block';
    setTimeout(() => {
      statusMessage.style.display = 'none';
    }, 3000);
    
    console.log('Settings saved:', settings);
  } catch (error) {
    console.error('Failed to save settings:', error);
  }
}

/**
 * Update sensitivity selection UI
 * @param {string} selectedValue - The selected sensitivity value
 */
function updateSensitivitySelection(selectedValue) {
  // Remove selected class from all options
  document.querySelectorAll('.radio-option').forEach(option => {
    option.classList.remove('selected');
  });
  
  // Add selected class to the chosen option
  const selectedOption = document.getElementById(`${selectedValue}-option`);
  if (selectedOption) {
    selectedOption.classList.add('selected');
  }
}

/**
 * Get sensitivity threshold based on setting
 * @param {string} sensitivity - The sensitivity level ('safe', 'standard', 'strict')
 * @returns {number} - The risk threshold (0-1)
 */
function getSensitivityThreshold(sensitivity) {
  switch (sensitivity) {
    case 'safe':
      return 0.8; // Only block high-risk sites
    case 'standard':
      return 0.5; // Block moderate to high-risk sites
    case 'strict':
      return 0.3; // Block low to high-risk sites
    default:
      return 0.5; // Default to standard
  }
}

/**
 * Send anonymized threat data to backend for model improvement
 * @param {Object} threatData - The threat data to send
 */
async function sendThreatData(threatData) {
  try {
    // Check if user has opted in to sending data
    const result = await chrome.storage.local.get(['jellyphishSettings']);
    const settings = result.jellyphishSettings || {};
    
    if (!settings.sendDataEnabled) {
      console.log('User has not opted in to sending threat data');
      return;
    }
    
    // Anonymize the data by removing personally identifiable information
    const anonymizedData = {
      url: threatData.url,
      risk_score: threatData.risk_score,
      verdict: threatData.verdict,
      features: threatData.features,
      timestamp: new Date().toISOString(),
      // Remove any PII fields
      user_id: null,
      email: null,
      ip_address: null
    };
    
    // Send to backend API
    const response = await fetch('http://localhost:8001/v1/threat-data', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(anonymizedData)
    });
    
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`);
    }
    
    console.log('Threat data sent successfully');
  } catch (error) {
    console.error('Failed to send threat data:', error);
  }
}

/**
 * Initialize the settings page
 */
function init() {
  // Load settings when page loads
  document.addEventListener('DOMContentLoaded', loadSettings);
  
  // Add event listeners
  document.querySelectorAll('input[name="sensitivity"]').forEach(radio => {
    radio.addEventListener('change', (event) => {
      updateSensitivitySelection(event.target.value);
    });
  });
  
  saveSettingsBtn.addEventListener('click', saveSettings);
}

// Initialize when script loads
init();