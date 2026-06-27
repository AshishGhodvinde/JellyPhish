/**
 * Feature Merging for JellyPhish
 * Combines URL and email features into a single feature vector
 */

/**
 * Merge URL and email features into a single feature vector
 * @param {Object} urlFeatures - Features extracted from URL
 * @param {Object} emailFeatures - Features extracted from email
 * @returns {Object} - Merged feature vector
 */
function mergeFeatures(urlFeatures, emailFeatures) {
  // Initialize merged features object
  const mergedFeatures = {};
  
  // Add all URL features with url_ prefix
  if (urlFeatures) {
    for (const [key, value] of Object.entries(urlFeatures)) {
      mergedFeatures[`url_${key}`] = value;
    }
  }
  
  // Add all email features with email_ prefix
  if (emailFeatures) {
    for (const [key, value] of Object.entries(emailFeatures)) {
      // Special handling for tfidf_vector_placeholder
      if (key === 'tfidf_vector_placeholder') {
        mergedFeatures[`email_${key}`] = value;
      } else {
        mergedFeatures[`email_${key}`] = value;
      }
    }
  }
  
  return mergedFeatures;
}

/**
 * Get feature names in the expected order for model inference
 * @returns {Array} - Array of feature names
 */
function getFeatureNames() {
  // URL features
  const urlFeatureNames = [
    'url_domain',
    'url_domain_age_placeholder',
    'url_domain_entropy',
    'url_num_subdomains',
    'url_path_length',
    'url_query_length',
    'url_has_ip',
    'url_has_https',
    'url_num_digits_in_domain',
    'url_num_homoglyphs',
    'url_suspicious_token_count',
    'url_redirect_count_placeholder'
  ];
  
  // Email features
  const emailFeatureNames = [
    'email_body_length',
    'email_subject_length',
    'email_count_urls_in_body',
    'email_phishing_token_count',
    'email_uppercase_word_ratio',
    'email_exclamation_count',
    'email_presence_of_forms_or_inputs_in_body',
    'email_tfidf_vector_placeholder'
  ];
  
  return [...urlFeatureNames, ...emailFeatureNames];
}

/**
 * Convert feature vector to array format for model inference
 * @param {Object} features - Merged feature vector
 * @returns {Array} - Feature array
 */
function featuresToArray(features) {
  const featureNames = getFeatureNames();
  const featureArray = [];
  
  for (const name of featureNames) {
    featureArray.push(features[name] !== undefined ? features[name] : 0);
  }
  
  return featureArray;
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    mergeFeatures,
    getFeatureNames,
    featuresToArray
  };
}