# Email Click Scoring Feature for JellyPhish

## Overview

This feature enhances JellyPhish's phishing detection capabilities by analyzing links clicked within email applications (Gmail and Outlook web). When a user clicks a link in an email, the system intercepts the navigation, extracts both the URL and email content, performs combined analysis, and takes appropriate action based on the phishing probability.

## How Interception Works

### Content Script (`content_scripts/email_click_listener.js`)

1. **Service Detection**: Automatically detects when users are viewing emails in Gmail or Outlook web interfaces
2. **DOM Monitoring**: Uses robust selectors to identify email content areas
3. **Click Interception**: Attaches delegated event listeners to intercept link clicks within emails
4. **Content Extraction**: Extracts email body (HTML and plain text) and metadata (sender, subject, date)
5. **Message Passing**: Sends extracted data to the background script for analysis

### Background Processing (`background.js`)

1. **Feature Extraction**: Processes URL and email content to extract relevant features
2. **Model Inference**: Runs local ML models to compute phishing probability
3. **Rule Application**: Applies hard rules to adjust scores
4. **Action Decision**: Determines appropriate action based on combined score
5. **Evidence Storage**: Saves analysis results for forensic reporting

## Schema of Merged Feature Vector

The feature extraction process creates a comprehensive feature vector combining both URL and email characteristics:

### URL Features (prefixed with `url_`)
- `domain`: The domain name
- `domain_age_placeholder`: Domain age (filled by backend)
- `domain_entropy`: Entropy of the domain name
- `num_subdomains`: Number of subdomains
- `path_length`: Length of URL path
- `query_length`: Length of URL query parameters
- `has_ip`: Whether URL uses IP address instead of domain
- `has_https`: Whether URL uses HTTPS
- `num_digits_in_domain`: Number of digits in domain
- `num_homoglyphs`: Number of homoglyph characters
- `suspicious_token_count`: Count of phishing-related keywords
- `redirect_count_placeholder`: Redirect chain length (filled by backend)

### Email Features (prefixed with `email_`)
- `body_length`: Length of email body text
- `subject_length`: Length of email subject
- `count_urls_in_body`: Number of URLs in email body
- `phishing_token_count`: Count of phishing-related keywords
- `uppercase_word_ratio`: Ratio of uppercase words
- `exclamation_count`: Number of exclamation marks
- `presence_of_forms_or_inputs_in_body`: Whether email contains forms
- `tfidf_vector_placeholder`: Raw text for TF-IDF processing

## Action Thresholds

The system takes different actions based on the combined phishing probability:

- **High Risk (≥ 0.8)**: Shows blocking banner, prevents navigation, saves detailed evidence
- **Medium Risk (0.5 - 0.79)**: Shows warning banner, allows navigation with confirmation
- **Low Risk (< 0.5)**: Allows normal navigation, logs event

## Evidence Storage and Forensic Reporting

### Storage Location
Evidence is stored in Chrome's local storage with keys prefixed `jellyphish_evidence_`.

### Evidence Structure
```json
{
  "id": "uuid-v4",
  "timestamp_utc": "ISO timestamp",
  "url_clicked": "https://example.com",
  "final_resolved_url": "https://example.com",
  "email_meta": {
    "from": "sender@example.com",
    "subject": "Email Subject",
    "date": "2025-10-11T10:00:00Z"
  },
  "email_text_hash": "sha256-hash",
  "email_html_snippet": "First 10KB of email HTML",
  "features": { /* Merged feature vector */ },
  "model_scores": {
    "p_url_model": 0.7,
    "p_email_model": 0.6,
    "p_combined": 0.68,
    "rule_boost": 0.08
  },
  "top_features_contributions": [
    {
      "feature_name": "url_suspicious_token_count",
      "value": 3,
      "effect": 0.15
    }
  ]
}
```

### Retrieving Evidence
Evidence can be retrieved through the extension's popup interface or exported for forensic analysis.

## Configuration

### Rule Weights (`src/config/rules_config.js`)
```javascript
const RULES_CONFIG = {
  DOMAIN_AGE_THRESHOLD: 7,        // Days
  DOMAIN_AGE_BOOST: 0.15,         // Probability boost for new domains
  SSL_INVALID_BOOST: 0.12,        // Probability boost for invalid SSL
  SUSPICIOUS_TOKEN_THRESHOLD: 2,  // Minimum suspicious tokens to trigger rule
  SUSPICIOUS_TOKEN_BOOST: 0.08    // Probability boost for suspicious tokens
};
```

### Score Thresholds
- High Risk Threshold: 0.8
- Medium Risk Threshold: 0.5

## Privacy and Security

### Data Handling
- **No External Transmission**: Raw email content is never sent to external servers
- **Local Processing**: All analysis is performed locally when possible
- **Data Minimization**: Only essential data is stored (hashed content, snippets)
- **User Consent**: Extended analysis requires explicit user consent

### Storage Security
- Evidence is stored in Chrome's secure local storage
- Sensitive content is hashed or truncated before storage
- Users can clear all evidence through extension settings

## Testing

### Unit Tests
- `tests/test_extract_features.js`: Tests feature extraction functions
- `tests/test_infer_combined_score.js`: Tests inference logic
- `tests/test_click_interception.js`: Tests click interception

### Manual Testing
- `tests/manual/run_click_flow.sh`: Integration test script

## Performance Considerations

### Latency Targets
- Feature extraction: < 10ms
- Model inference: < 50ms
- Total analysis: < 100ms (median)

### Resource Management
- Asynchronous external enrichment (WHOIS, SSL)
- Efficient DOM selectors and event handling
- Memory-conscious storage of evidence