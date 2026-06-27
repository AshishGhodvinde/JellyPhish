/**
 * Email Feature Extraction for JellyPhish
 * Extracts features from email content for phishing detection
 */

/**
 * Calculate the ratio of uppercase words in text
 * @param {string} text - The text to analyze
 * @returns {number} - Ratio of uppercase words (0-1)
 */
function calculateUppercaseWordRatio(text) {
  if (!text) return 0;
  
  const words = text.match(/\b\w+\b/g);
  if (!words) return 0;
  
  const uppercaseWords = words.filter(word => 
    word.length > 1 && word === word.toUpperCase()
  );
  
  return uppercaseWords.length / words.length;
}

/**
 * Count exclamation marks in text
 * @param {string} text - The text to analyze
 * @returns {number} - Number of exclamation marks
 */
function countExclamations(text) {
  if (!text) return 0;
  return (text.match(/!/g) || []).length;
}

/**
 * Check for presence of forms or inputs in HTML
 * @param {string} html - The HTML to check
 * @returns {number} - 1 if forms/inputs found, 0 otherwise
 */
function hasFormsOrInputs(html) {
  if (!html) return 0;
  
  // Simple regex check for form/input elements
  const formRegex = /<form[^>]*>|<input[^>]*>|<textarea[^>]*>|<select[^>]*>/i;
  return formRegex.test(html) ? 1 : 0;
}

/**
 * Count URLs in email body text
 * @param {string} text - The text to analyze
 * @returns {number} - Number of URLs found
 */
function countUrlsInBody(text) {
  if (!text) return 0;
  
  // Regex pattern for URLs
  const urlPattern = /https?:\/\/(?:[-\w.])+(?:[:\d]+)?(?:\/(?:[\w\/_.])*(?:\?(?:[\w&=%.])*)?(?:#(?:[\w.])*)?)?/gi;
  const matches = text.match(urlPattern);
  return matches ? matches.length : 0;
}

/**
 * Count phishing-related tokens in text
 * @param {string} text - The text to analyze
 * @returns {number} - Number of phishing tokens found
 */
function countPhishingTokens(text) {
  if (!text) return 0;
  
  const phishingTokens = [
    'login', 'log-in', 'signin', 'sign-in', 'account', 'secure',
    'update', 'verify', 'confirm', 'authenticate', 'payment',
    'bank', 'password', 'click', 'here', 'urgent', 'immediate',
    'limited', 'time', 'act now', 'suspended', 'locked',
    'unauthorized', 'activity', 'suspicious', 'attention',
    'required', 'validation', 'revalidate', 'reactivate'
  ];
  
  let count = 0;
  const lowerText = text.toLowerCase();
  
  for (const token of phishingTokens) {
    // Count all occurrences of the token
    const regex = new RegExp('\\b' + token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b', 'gi');
    const matches = lowerText.match(regex);
    if (matches) {
      count += matches.length;
    }
  }
  
  return count;
}

/**
 * Extract email features
 * @param {string} emailText - The plain text email content
 * @param {string} emailHtml - The HTML email content
 * @param {Object} emailMeta - The email metadata
 * @returns {Object} - Extracted features
 */
function extractEmailFeatures(emailText, emailHtml, emailMeta) {
  // Initialize default values
  const features = {
    body_length: 0,
    subject_length: 0,
    count_urls_in_body: 0,
    phishing_token_count: 0,
    uppercase_word_ratio: 0,
    exclamation_count: 0,
    presence_of_forms_or_inputs_in_body: 0,
    tfidf_vector_placeholder: null // Will be filled by backend
  };
  
  // Calculate body length
  if (emailText) {
    features.body_length = emailText.length;
  }
  
  // Calculate subject length
  if (emailMeta && emailMeta.subject) {
    features.subject_length = emailMeta.subject.length;
  }
  
  // Count URLs in body
  features.count_urls_in_body = countUrlsInBody(emailText);
  
  // Count phishing tokens
  features.phishing_token_count = countPhishingTokens(emailText);
  
  // Calculate uppercase word ratio
  features.uppercase_word_ratio = calculateUppercaseWordRatio(emailText);
  
  // Count exclamation marks
  features.exclamation_count = countExclamations(emailText);
  
  // Check for forms or inputs
  features.presence_of_forms_or_inputs_in_body = hasFormsOrInputs(emailHtml);
  
  // Store raw text for TF-IDF processing in backend
  features.tfidf_vector_placeholder = emailText;
  
  return features;
}

// Export functions for testing
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    extractEmailFeatures,
    calculateUppercaseWordRatio,
    countExclamations,
    hasFormsOrInputs,
    countUrlsInBody,
    countPhishingTokens
  };
}