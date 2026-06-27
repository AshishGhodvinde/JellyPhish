/**
 * Rules Configuration for JellyPhish
 * Configurable constants for rule-based phishing detection
 */

const RULES_CONFIG = {
  // Domain age rule
  DOMAIN_AGE_THRESHOLD: 7,        // Days
  DOMAIN_AGE_BOOST: 0.15,         // Probability boost for new domains
  
  // SSL validity rule
  SSL_INVALID_BOOST: 0.12,        // Probability boost for invalid SSL
  
  // Suspicious token rule
  SUSPICIOUS_TOKEN_THRESHOLD: 2,  // Minimum suspicious tokens to trigger rule
  SUSPICIOUS_TOKEN_BOOST: 0.08,   // Probability boost for suspicious tokens
  
  // Threat feed rule
  THREAT_FEED_IMMEDIATE_BLOCK: true, // Immediately block if threat feed hits
  
  // Score thresholds
  HIGH_RISK_THRESHOLD: 0.8,       // Show blocking banner
  MEDIUM_RISK_THRESHOLD: 0.5,     // Show warning but allow proceed
  LOW_RISK_THRESHOLD: 0.0         // Allow normal navigation
};

// Export configuration
if (typeof module !== 'undefined' && module.exports) {
  module.exports = RULES_CONFIG;
}