/**
 * Combined Inference for JellyPhish
 * Runs model inference on merged feature vector
 */

// Import required modules
let localInference;
try {
  localInference = require('../../models/local_inference.js');
} catch (e) {
  console.warn('JellyPhish: Local inference module not found, using fallback');
  localInference = null;
}

let ruleEngine;
try {
  ruleEngine = require('../rules/rule_engine.js');
} catch (e) {
  console.warn('JellyPhish: Rule engine module not found');
  ruleEngine = {
    calculateRuleBoost: () => 0,
    requiresImmediateBlock: () => false
  };
}

/**
 * Clamp value between min and max
 * @param {number} value - Value to clamp
 * @param {number} min - Minimum value
 * @param {number} max - Maximum value
 * @returns {number} - Clamped value
 */
function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

/**
 * Run combined inference on feature vector
 * @param {Object} features - Merged feature vector
 * @param {Object} externalData - External data (WHOIS, SSL, etc.)
 * @returns {Object} - Inference results
 */
async function inferCombinedScore(features, externalData = {}) {
  // Initialize results
  const results = {
    p_url_model: 0,
    p_email_model: 0,
    p_combined: 0,
    rule_boost: 0
  };
  
  // Check if immediate blocking is required
  if (ruleEngine.requiresImmediateBlock(externalData)) {
    results.p_combined = 1.0;
    return results;
  }
  
  try {
    // Try to run URL model inference
    if (localInference && typeof localInference.predictUrlScore === 'function') {
      try {
        results.p_url_model = await localInference.predictUrlScore(features);
      } catch (e) {
        console.warn('JellyPhish: URL model inference failed', e);
      }
    }
    
    // Try to run email model inference
    if (localInference && typeof localInference.predictEmailScore === 'function') {
      try {
        results.p_email_model = await localInference.predictEmailScore(features);
      } catch (e) {
        console.warn('JellyPhish: Email model inference failed', e);
      }
    }
    
    // Calculate rule boost
    results.rule_boost = ruleEngine.calculateRuleBoost(features, externalData);
    
    // Combine scores based on available models
    if (results.p_url_model > 0 && results.p_email_model > 0) {
      // Both models available - weighted combination
      results.p_combined = clamp(
        0.6 * results.p_url_model + 0.4 * results.p_email_model + results.rule_boost,
        0, 1
      );
    } else if (results.p_url_model > 0) {
      // Only URL model available
      results.p_combined = clamp(results.p_url_model + results.rule_boost, 0, 1);
    } else if (results.p_email_model > 0) {
      // Only email model available
      results.p_combined = clamp(results.p_email_model + results.rule_boost, 0, 1);
    } else {
      // No models available - fallback to rule-based scoring
      results.p_combined = clamp(results.rule_boost, 0, 1);
    }
    
  } catch (error) {
    console.error('JellyPhish: Combined inference failed', error);
    // Fallback to rule-based scoring only
    results.rule_boost = ruleEngine.calculateRuleBoost(features, externalData);
    results.p_combined = clamp(results.rule_boost, 0, 1);
  }
  
  return results;
}

/**
 * Fallback inference when models are not available
 * @param {Object} features - Merged feature vector
 * @param {Object} externalData - External data (WHOIS, SSL, etc.)
 * @returns {Object} - Fallback inference results
 */
function fallbackInference(features, externalData = {}) {
  const results = {
    p_url_model: 0,
    p_email_model: 0,
    p_combined: 0,
    rule_boost: 0
  };
  
  // Check if immediate blocking is required
  if (ruleEngine.requiresImmediateBlock(externalData)) {
    results.p_combined = 1.0;
    return results;
  }
  
  // Calculate rule boost
  results.rule_boost = ruleEngine.calculateRuleBoost(features, externalData);
  results.p_combined = clamp(results.rule_boost, 0, 1);
  
  return results;
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    inferCombinedScore,
    fallbackInference,
    clamp
  };
}