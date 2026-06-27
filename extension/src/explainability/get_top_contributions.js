/**
 * Explainability for JellyPhish
 * Provides feature contributions for phishing probability
 */

/**
 * Get top feature contributions (surrogate linear approximation)
 * @param {Object} features - Merged feature vector
 * @param {Object} modelWeights - Model feature weights (if available)
 * @returns {Array} - Array of top contributing features
 */
function getTopContributions(features, modelWeights = null) {
  const contributions = [];
  
  // If we have model weights, use them for more accurate contributions
  if (modelWeights) {
    // Calculate contributions using weights * feature values
    for (const [featureName, featureValue] of Object.entries(features)) {
      if (modelWeights[featureName] !== undefined) {
        const weight = modelWeights[featureName];
        const contribution = weight * (typeof featureValue === 'number' ? featureValue : 0);
        contributions.push({
          feature_name: featureName,
          value: featureValue,
          effect: contribution
        });
      }
    }
  } else {
    // Fallback to heuristic-based contributions
    contributions.push(...getHeuristicContributions(features));
  }
  
  // Sort by absolute contribution value (descending)
  contributions.sort((a, b) => Math.abs(b.effect) - Math.abs(a.effect));
  
  // Return top 5 contributions
  return contributions.slice(0, 5);
}

/**
 * Get heuristic-based feature contributions
 * @param {Object} features - Merged feature vector
 * @returns {Array} - Array of heuristic contributions
 */
function getHeuristicContributions(features) {
  const contributions = [];
  
  // URL-based contributions
  if (features.url_has_ip === 1) {
    contributions.push({
      feature_name: 'url_has_ip',
      value: features.url_has_ip,
      effect: 0.3 // High risk indicator
    });
  }
  
  if (features.url_num_subdomains > 3) {
    contributions.push({
      feature_name: 'url_num_subdomains',
      value: features.url_num_subdomains,
      effect: 0.1 * (features.url_num_subdomains - 3) // Slight risk increase
    });
  }
  
  if (features.url_suspicious_token_count > 0) {
    contributions.push({
      feature_name: 'url_suspicious_token_count',
      value: features.url_suspicious_token_count,
      effect: 0.05 * features.url_suspicious_token_count
    });
  }
  
  if (features.url_domain_entropy > 4.0) {
    contributions.push({
      feature_name: 'url_domain_entropy',
      value: features.url_domain_entropy,
      effect: 0.02 * (features.url_domain_entropy - 4.0)
    });
  }
  
  // Email-based contributions
  if (features.email_phishing_token_count > 2) {
    contributions.push({
      feature_name: 'email_phishing_token_count',
      value: features.email_phishing_token_count,
      effect: 0.03 * features.email_phishing_token_count
    });
  }
  
  if (features.email_exclamation_count > 3) {
    contributions.push({
      feature_name: 'email_exclamation_count',
      value: features.email_exclamation_count,
      effect: 0.01 * features.email_exclamation_count
    });
  }
  
  if (features.email_uppercase_word_ratio > 0.3) {
    contributions.push({
      feature_name: 'email_uppercase_word_ratio',
      value: features.email_uppercase_word_ratio,
      effect: 0.05 * features.email_uppercase_word_ratio
    });
  }
  
  if (features.email_presence_of_forms_or_inputs_in_body === 1) {
    contributions.push({
      feature_name: 'email_presence_of_forms_or_inputs_in_body',
      value: features.email_presence_of_forms_or_inputs_in_body,
      effect: 0.1 // Medium risk indicator
    });
  }
  
  return contributions;
}

/**
 * Format contributions for display
 * @param {Array} contributions - Array of contributions
 * @returns {Array} - Formatted contributions
 */
function formatContributions(contributions) {
  return contributions.map(contrib => ({
    feature_name: contrib.feature_name,
    value: contrib.value,
    effect: contrib.effect >= 0 ? `+${contrib.effect.toFixed(3)}` : contrib.effect.toFixed(3)
  }));
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    getTopContributions,
    getHeuristicContributions,
    formatContributions
  };
}