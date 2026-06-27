/**
 * Evidence Storage for JellyPhish
 * Stores phishing detection evidence for forensic reporting
 */

/**
 * Generate UUID v4
 * @returns {string} - UUID v4 string
 */
function generateUUID() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
    const r = Math.random() * 16 | 0;
    const v = c === 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

/**
 * Generate SHA256 hash of text
 * @param {string} text - Text to hash
 * @returns {string} - SHA256 hash
 */
function generateSHA256(text) {
  // Simple hash function for demo purposes
  // In production, use Web Crypto API
  let hash = 0;
  for (let i = 0; i < text.length; i++) {
    const char = text.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash; // Convert to 32bit integer
  }
  return Math.abs(hash).toString(16);
}

/**
 * Save evidence to chrome.storage
 * @param {Object} evidence - Evidence data to save
 * @returns {Promise} - Promise that resolves when evidence is saved
 */
async function saveEvidence(evidence) {
  try {
    // Generate ID if not provided
    if (!evidence.id) {
      evidence.id = generateUUID();
    }
    
    // Add timestamp if not provided
    if (!evidence.timestamp_utc) {
      evidence.timestamp_utc = new Date().toISOString();
    }
    
    // Hash email text if provided
    if (evidence.email_text) {
      evidence.email_text_hash = generateSHA256(evidence.email_text);
      // Truncate email text to save storage space
      evidence.email_text = evidence.email_text.substring(0, 1000);
    }
    
    // Truncate HTML snippet to first 10KB
    if (evidence.email_html_snippet) {
      evidence.email_html_snippet = evidence.email_html_snippet.substring(0, 10240);
    }
    
    // Save to chrome.storage
    const key = `jellyphish_evidence_${evidence.id}`;
    await chrome.storage.local.set({ [key]: evidence });
    
    console.log('JellyPhish: Evidence saved', key);
    return evidence.id;
  } catch (error) {
    console.error('JellyPhish: Failed to save evidence', error);
    throw error;
  }
}

/**
 * Get evidence by ID
 * @param {string} id - Evidence ID
 * @returns {Promise<Object>} - Evidence data
 */
async function getEvidence(id) {
  try {
    const key = `jellyphish_evidence_${id}`;
    const result = await chrome.storage.local.get(key);
    return result[key] || null;
  } catch (error) {
    console.error('JellyPhish: Failed to get evidence', error);
    return null;
  }
}

/**
 * Get all evidence
 * @returns {Promise<Array>} - Array of all evidence
 */
async function getAllEvidence() {
  try {
    const result = await chrome.storage.local.get(null);
    const evidenceList = [];
    
    for (const [key, value] of Object.entries(result)) {
      if (key.startsWith('jellyphish_evidence_')) {
        evidenceList.push(value);
      }
    }
    
    return evidenceList;
  } catch (error) {
    console.error('JellyPhish: Failed to get all evidence', error);
    return [];
  }
}

/**
 * Delete evidence by ID
 * @param {string} id - Evidence ID
 * @returns {Promise} - Promise that resolves when evidence is deleted
 */
async function deleteEvidence(id) {
  try {
    const key = `jellyphish_evidence_${id}`;
    await chrome.storage.local.remove(key);
    console.log('JellyPhish: Evidence deleted', key);
  } catch (error) {
    console.error('JellyPhish: Failed to delete evidence', error);
    throw error;
  }
}

/**
 * Clear all evidence
 * @returns {Promise} - Promise that resolves when all evidence is cleared
 */
async function clearAllEvidence() {
  try {
    const result = await chrome.storage.local.get(null);
    const keysToDelete = [];
    
    for (const key of Object.keys(result)) {
      if (key.startsWith('jellyphish_evidence_')) {
        keysToDelete.push(key);
      }
    }
    
    if (keysToDelete.length > 0) {
      await chrome.storage.local.remove(keysToDelete);
      console.log('JellyPhish: All evidence cleared');
    }
  } catch (error) {
    console.error('JellyPhish: Failed to clear all evidence', error);
    throw error;
  }
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    saveEvidence,
    getEvidence,
    getAllEvidence,
    deleteEvidence,
    clearAllEvidence,
    generateUUID,
    generateSHA256
  };
}