/**
 * Rule Engine for JellyPhish
 * Applies hard rules to adjust phishing probability
 */

// Import rule configurations
let RULE_CONFIG;
try {
  RULE_CONFIG = require('../config/rules_config.js');
} catch (e) {
  // Default configuration if config file not found
  RULE_CONFIG = {
    DOMAIN_AGE_THRESHOLD: 7,
    DOMAIN_AGE_BOOST: 0.15,
    SSL_INVALID_BOOST: 0.12,
    SUSPICIOUS_TOKEN_THRESHOLD: 2,
    SUSPICIOUS_TOKEN_BOOST: 0.08
  };
}

/**
 * Calculate rule boost based on extracted features
 * @param {Object} features - Merged feature vector
 * @param {Object} externalData - External data (WHOIS, SSL, etc.)
 * @returns {number} - Rule boost value to add to probability
 */
function calculateRuleBoost(features, externalData = {}) {
  let ruleBoost = 0;
  
  // Rule 1: Domain age check
  if (features.url_domain_age_placeholder !== null && 
      features.url_domain_age_placeholder < RULE_CONFIG.DOMAIN_AGE_THRESHOLD) {
    ruleBoost += RULE_CONFIG.DOMAIN_AGE_BOOST;
  }
  
  // Rule 2: SSL validity check (if available)
  if (externalData.ssl_valid === false) {
    ruleBoost += RULE_CONFIG.SSL_INVALID_BOOST;
  }
  
  // Rule 3: Suspicious token count
  if (features.url_suspicious_token_count > RULE_CONFIG.SUSPICIOUS_TOKEN_THRESHOLD) {
    ruleBoost += RULE_CONFIG.SUSPICIOUS_TOKEN_BOOST;
  }
  
  // Rule 4: Threat feed hit (immediate block)
  if (externalData.threat_feed_hit) {
    // This will be handled separately to immediately set p_combined = 1
    return ruleBoost;
  }
  
  return ruleBoost;
}

/**
 * Check if threat feed hit requires immediate blocking
 * @param {Object} externalData - External data (threat feeds, etc.)
 * @returns {boolean} - True if immediate blocking is required
 */
function requiresImmediateBlock(externalData = {}) {
  return !!externalData.threat_feed_hit;
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    calculateRuleBoost,
    requiresImmediateBlock
  };
}