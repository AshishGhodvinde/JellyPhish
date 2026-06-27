# JellyPhish - Complete Feature Documentation

## Overview
JellyPhish is a comprehensive AI/ML-powered phishing protection extension for Chrome that provides real-time detection and prevention of phishing attempts across multiple channels including email, web browsing, and messaging platforms.

## Core Features

### 1. Persistent Alert Banners
- **Automatic Detection**: Automatically scans email content for phishing indicators without user interaction
- **Persistent Display**: Alert banners remain visible until manually closed by the user
- **Risk Scoring**: Shows detailed risk scores and threat analysis
- **Actionable Buttons**: 
  - "View Details" button opens comprehensive threat report
  - "Close" button dismisses the banner
- **Email Service Support**: Works with Gmail and Outlook
- **Iframe Compatibility**: Functions properly within email iframes

### 2. Hover Tooltips
- **Link Analysis**: Shows risk information when hovering over links
- **Text Content Analysis**: Analyzes selected text content for suspicious patterns
- **Enhanced Security Messaging**: 
  - "✅ HTTPS Encrypted" for secure connections
  - "⚠️ Not Encrypted (HTTP)" for insecure connections
- **Detailed Information**: Displays risk scores, flagged keywords, and reasons for suspicion
- **Extended Visibility**: Tooltips stay visible for 15 seconds (30 seconds on WhatsApp Web)
- **Interactive Design**: Tooltips remain accessible when moving mouse to "View Details" link
- **Platform Optimization**: Special handling for WhatsApp Web's dynamic interface

### 3. Email Scanning
- **Automated Detection**: Fully automatic phishing detection in email services
- **Multi-Service Support**: Works with Gmail and Outlook
- **Iframe Context**: Functions properly within email iframes
- **No User Action Required**: Scans emails automatically as they are opened
- **Retry Logic**: Implements retry mechanisms for dynamically loaded content
- **Periodic Scanning**: Continuously scans for new email content

### 4. Click Interception
- **Pre-Navigation Analysis**: Links are analyzed before navigation occurs
- **Non-Blocking**: Does not interfere with hover functionality
- **Blocking Interface**: Shows clear options when threats are detected:
  - "Go Back" - Returns to previous page
  - "Report" - Submits the threat for analysis
  - "Proceed Anyway" - Bypasses protection (with warnings)

### 5. Popup Interface
- **Quick Analysis**: 
  - Analyze current URL with one click
  - Analyze selected text content
- **Manual URL Checking**: Paste any URL to check for threats
- **Detailed Reporting**: 
  - View comprehensive threat analysis
  - Download PDF forensic reports
  - Export JSON data for detailed analysis
- **Performance Monitoring**: 
  - View system performance statistics
  - Clear cache to optimize performance
- **Omni-Channel Protection**: 
  - Start/stop monitoring across all channels
  - Check monitoring status and detection counts

### 6. Omni-Channel Protection
- **Multi-Platform Monitoring**: Protects across email, web apps, and messaging platforms
- **Real-Time Detection**: Continuously monitors for threats
- **Notification System**: Shows alerts when threats are detected
- **Status Monitoring**: Track protection status and detection statistics

## Technical Features

### 1. Advanced AI/ML Detection
- **Multiple Models**: Uses various machine learning models for comprehensive threat detection
- **Feature Extraction**: Analyzes URL features, content patterns, and behavioral indicators
- **Risk Scoring**: Provides numerical risk scores from 0-100
- **Verdict Classification**: Classifies threats as safe, suspicious, or malicious

### 2. Performance Optimization
- **Caching System**: Implements intelligent caching to reduce redundant analyses
- **Debouncing**: Prevents excessive analysis requests
- **Batch Processing**: Processes multiple requests efficiently
- **Local Inference**: Supports privacy-preserving local analysis when available

### 3. Privacy & Security
- **Minimal Data Collection**: Only collects necessary data for threat detection
- **Local Processing**: Performs analysis locally when possible
- **Secure Communication**: Uses encrypted communication with backend services
- **No Tracking**: Does not track user browsing habits

### 4. Cross-Platform Compatibility
- **Email Services**: Gmail, Outlook
- **Messaging Platforms**: WhatsApp Web
- **Web Browsers**: Chrome/Chromium-based browsers
- **Responsive Design**: Works on desktop and mobile devices

## User Experience Features

### 1. Intuitive Interface
- **Clean Design**: Modern, uncluttered interface
- **Color Coding**: Uses color-coded risk levels (green=safe, yellow=warning, red=danger)
- **Clear Messaging**: Provides actionable information in plain language
- **Consistent UI**: Maintains consistent design across all components

### 2. Accessibility
- **Keyboard Navigation**: Full keyboard support for all features
- **Screen Reader Support**: Proper ARIA attributes for assistive technologies
- **High Contrast**: Sufficient contrast for readability
- **Responsive Design**: Adapts to different screen sizes

### 3. User Control
- **Customizable Settings**: Adjust sensitivity levels (safe, standard, strict)
- **Bypass Options**: Allow users to proceed to blocked sites with warnings
- **Clear Notifications**: Provides clear feedback for all actions
- **Easy Dismissal**: Simple ways to close alerts and notifications

## Implementation Details

### 1. Content Scripts
- **Email Services**: 
  - `email_click_listener.js` - Handles link clicks in emails
  - `auto_scan/email_auto_scan.js` - Automatically scans email content
  - `hover_detector.js` - Shows tooltips on hover
- **Web Browsing**: 
  - `link_interceptor.js` - Intercepts and analyzes link clicks
  - `hover_detector.js` - Shows tooltips on hover

### 2. Background Service
- **Service Worker**: `background.js` handles all core functionality
- **Message Passing**: Coordinates communication between content scripts and popup
- **Navigation Interception**: Blocks malicious navigation attempts
- **API Integration**: Communicates with backend analysis services

### 3. UI Components
- **Popup Interface**: `popup.html` with `popup.js` for user interaction
- **Blocked Page**: `blocked.html` with `blocked.js` for threat notifications
- **CSS Styling**: `jellyphish_ui.css` for consistent styling
- **Icons**: Custom icons for different risk levels and actions

### 4. Data Management
- **Storage**: Uses Chrome storage for settings and cached data
- **Performance Cache**: Caches analysis results to improve performance
- **URL Validation**: Validates URLs before analysis
- **Error Handling**: Comprehensive error handling and fallback mechanisms

## Security Features

### 1. Threat Detection
- **URL Analysis**: Examines URL structure and domain characteristics
- **Content Analysis**: Analyzes text content for phishing indicators
- **Behavioral Analysis**: Identifies suspicious behavioral patterns
- **Pattern Recognition**: Detects known phishing patterns and techniques

### 2. Risk Assessment
- **Numerical Scoring**: Provides 0-100 risk scores
- **Multi-Factor Analysis**: Considers multiple risk factors
- **Confidence Levels**: Indicates confidence in risk assessments
- **Detailed Reasoning**: Explains why threats were detected

### 3. Protection Mechanisms
- **Pre-Navigation Blocking**: Stops navigation to malicious sites
- **Real-Time Analysis**: Provides immediate threat detection
- **Continuous Monitoring**: Monitors for threats across all channels
- **User Warnings**: Clearly warns users of potential threats

## Performance Features

### 1. Optimization Techniques
- **Caching**: Stores recent analysis results to avoid redundant processing
- **Debouncing**: Prevents excessive analysis requests
- **Batch Processing**: Processes multiple requests efficiently
- **Lazy Loading**: Loads components only when needed

### 2. Resource Management
- **Memory Efficiency**: Minimizes memory usage
- **CPU Optimization**: Reduces CPU consumption
- **Network Efficiency**: Minimizes network requests
- **Battery Conservation**: Optimizes for mobile device battery life

## Integration Capabilities

### 1. Browser Integration
- **Chrome Extension API**: Uses modern Chrome extension APIs
- **Manifest V3**: Compliant with latest extension standards
- **Cross-Origin Permissions**: Handles cross-origin resource access
- **Web Navigation**: Monitors and intercepts navigation events

### 2. Backend Services
- **API Communication**: Communicates with backend analysis services
- **Data Synchronization**: Synchronizes data with cloud services
- **Update Mechanisms**: Receives updates for threat intelligence
- **Reporting**: Submits threat data for analysis

## Customization Options

### 1. User Preferences
- **Sensitivity Levels**: Adjust detection sensitivity (safe, standard, strict)
- **Notification Settings**: Control notification preferences
- **Bypass Options**: Configure when to allow bypassing protection
- **Display Preferences**: Customize UI appearance and behavior

### 2. Administrator Controls
- **Policy Management**: Configure enterprise policies
- **Deployment Options**: Support for mass deployment
- **Reporting**: Generate compliance and security reports
- **Integration**: Connect with existing security infrastructure

## Troubleshooting & Support

### 1. Common Issues
- **False Positives**: Mechanisms to report and reduce false positives
- **Performance Problems**: Tools to diagnose and resolve performance issues
- **Compatibility Issues**: Solutions for browser or service compatibility
- **Connection Problems**: Handling of network connectivity issues

### 2. Diagnostic Tools
- **Performance Stats**: View detailed performance metrics
- **Cache Management**: Clear cache to resolve issues
- **Log Access**: Access detailed logs for troubleshooting
- **Debug Mode**: Enable detailed debugging information

## Version Information
- **Current Version**: 1.0.0
- **Stable Release**: October 13, 2025
- **Manifest Version**: 3
- **Compatibility**: Chrome/Chromium-based browsers

## Permissions
- **activeTab**: Access to active tab for analysis
- **storage**: Store user preferences and cached data
- **scripting**: Inject scripts for content analysis
- **webNavigation**: Monitor and intercept navigation events
- **downloads**: Download forensic reports
- **notifications**: Show threat notifications
- **alarms**: Schedule periodic tasks
- **contextMenus**: Add context menu options
- **host_permissions**: Access to all URLs for comprehensive protection