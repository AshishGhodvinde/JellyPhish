/**
 * URL Feature Extraction for JellyPhish
 * Extracts features from URLs for phishing detection
 */

/**
 * Extract domain (eTLD+1) from URL
 * @param {string} url - The URL to extract domain from
 * @returns {string|null} - The domain or null if invalid
 */
function extractDomain(url) {
  try {
    const urlObj = new URL(url);
    return urlObj.hostname;
  } catch (e) {
    return null;
  }
}

/**
 * Calculate entropy of a string
 * @param {string} str - The string to calculate entropy for
 * @returns {number} - The entropy value
 */
function calculateEntropy(str) {
  if (!str) return 0;
  
  const len = str.length;
  if (len === 0) return 0;
  
  const freq = {};
  for (let i = 0; i < len; i++) {
    const char = str[i];
    freq[char] = (freq[char] || 0) + 1;
  }
  
  let entropy = 0;
  for (const char in freq) {
    const p = freq[char] / len;
    entropy -= p * Math.log2(p);
  }
  
  return entropy;
}

/**
 * Count subdomains in a domain
 * @param {string} domain - The domain to count subdomains for
 * @returns {number} - Number of subdomains
 */
function countSubdomains(domain) {
  if (!domain) return 0;
  
  // Remove port if present
  const cleanDomain = domain.split(':')[0];
  
  // Split by dots and count parts
  const parts = cleanDomain.split('.');
  
  // eTLD+1 has at least 2 parts (example.com)
  // So subdomains = total parts - 2
  return Math.max(0, parts.length - 2);
}

/**
 * Count digits in a string
 * @param {string} str - The string to count digits in
 * @returns {number} - Number of digits
 */
function countDigits(str) {
  if (!str) return 0;
  return (str.match(/\d/g) || []).length;
}

/**
 * Count homoglyphs (characters that look similar to others)
 * @param {string} str - The string to check for homoglyphs
 * @returns {number} - Number of homoglyphs
 */
function countHomoglyphs(str) {
  if (!str) return 0;
  
  // Common homoglyphs that might be used in phishing
  const homoglyphs = /[0O1lI]/g;
  const matches = str.match(homoglyphs);
  return matches ? matches.length : 0;
}

/**
 * Count suspicious tokens in URL
 * @param {string} url - The URL to check
 * @returns {number} - Number of suspicious tokens
 */
function countSuspiciousTokens(url) {
  if (!url) return 0;
  
  const suspiciousTokens = [
    'login', 'log-in', 'signin', 'sign-in', 'account', 'secure', 
    'update', 'verify', 'confirm', 'authenticate', 'payment',
    'bank', 'paypal', 'amazon', 'ebay', 'microsoft', 'apple',
    'google', 'facebook', 'instagram', 'twitter', 'linkedin'
  ];
  
  let count = 0;
  const lowerUrl = url.toLowerCase();
  
  for (const token of suspiciousTokens) {
    if (lowerUrl.includes(token)) {
      count++;
    }
  }
  
  return count;
}

/**
 * Extract URL features
 * @param {string} url - The URL to extract features from
 * @returns {Object} - Extracted features
 */
function extractUrlFeatures(url) {
  // Initialize default values
  const features = {
    domain: null,
    domain_age_placeholder: null, // Will be filled by backend
    domain_entropy: 0,
    num_subdomains: 0,
    path_length: 0,
    query_length: 0,
    has_ip: 0,
    has_https: 0,
    num_digits_in_domain: 0,
    num_homoglyphs: 0,
    suspicious_token_count: 0,
    redirect_count_placeholder: 0 // Will be filled by backend
  };
  
  if (!url) {
    return features;
  }
  
  try {
    const urlObj = new URL(url);
    
    // Extract domain
    features.domain = urlObj.hostname;
    
    // Check if domain is an IP address
    features.has_ip = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(urlObj.hostname) ? 1 : 0;
    
    // Check if using HTTPS
    features.has_https = urlObj.protocol === 'https:' ? 1 : 0;
    
    // Calculate domain entropy
    features.domain_entropy = calculateEntropy(urlObj.hostname);
    
    // Count subdomains
    features.num_subdomains = countSubdomains(urlObj.hostname);
    
    // Calculate path length
    features.path_length = urlObj.pathname.length;
    
    // Calculate query length
    features.query_length = urlObj.search.length;
    
    // Count digits in domain
    features.num_digits_in_domain = countDigits(urlObj.hostname);
    
    // Count homoglyphs
    features.num_homoglyphs = countHomoglyphs(urlObj.hostname);
    
    // Count suspicious tokens
    features.suspicious_token_count = countSuspiciousTokens(url);
    
  } catch (e) {
    console.warn('JellyPhish: Failed to parse URL for feature extraction', e);
  }
  
  return features;
}

// Export functions for testing
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    extractUrlFeatures,
    extractDomain,
    calculateEntropy,
    countSubdomains,
    countDigits,
    countHomoglyphs,
    countSuspiciousTokens
  };
}