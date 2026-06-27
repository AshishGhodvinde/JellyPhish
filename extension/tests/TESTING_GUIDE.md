# JellyPhish Testing Guide

This guide explains how to test the fixes for hover effects and alert banners.

## Prerequisites

1. Load the JellyPhish extension in Chrome in developer mode
2. Ensure all files have been updated with the latest fixes

## Testing Hover Effects

### Automated Testing

1. Open any webpage with links (e.g., https://www.google.com)
2. Open Chrome Developer Tools (F12)
3. Go to the Console tab
4. Run the following in the console:
   ```javascript
   // Load the verification script
   const script = document.createElement('script');
   script.src = chrome.runtime.getURL('tests/final_verification.js');
   document.head.appendChild(script);
   ```

5. Check the console for verification results

### Manual Testing

1. Navigate to any webpage with links
2. Hover over links and observe:
   - A tooltip should appear after a short delay
   - The tooltip should show "Analyzing link risk..." initially
   - After analysis, it should show the risk score and reasons
   - The tooltip should disappear when moving the mouse away

## Testing Alert Banners

### Automated Testing

1. Open Gmail or Outlook in Chrome
2. Open an email (especially one with suspicious content)
3. Open Chrome Developer Tools (F12)
4. Go to the Console tab
5. Check for log messages from JellyPhish indicating:
   - Email service detection
   - Email scanning
   - Banner display

### Manual Testing

1. Open Gmail or Outlook in Chrome
2. Open an email
3. Observe:
   - A yellow banner should appear at the top of suspicious emails
   - The banner should show a risk score
   - The banner should have "View Details" and "×" buttons
   - Clicking "View Details" should open a report
   - Clicking "×" should dismiss the banner
   - The banner should automatically disappear after 30 seconds

## Test Files

The following test files are included in the [tests](file:///a:/Programming/Projects/JellyPhish/extension/tests) directory:

- [email_test.html](file:///a:/Programming/Projects/JellyPhish/extension/tests/email_test.html) - Simulates an email environment for local testing
- [final_verification.js](file:///a:/Programming/Projects/JellyPhish/extension/tests/final_verification.js) - Comprehensive verification script
- [comprehensive_debug.js](file:///a:/Programming/Projects/JellyPhish/extension/tests/comprehensive_debug.js) - Detailed debugging script
- [debug_hover_and_scan.js](file:///a:/Programming/Projects/JellyPhish/extension/tests/debug_hover_and_scan.js) - Basic debugging script

## Troubleshooting

### If hover effects don't work:

1. Check the console for JavaScript errors
2. Verify that [hover_detector.js](file:///a:/Programming/Projects/JellyPhish/extension/content_scripts/hover_detector.js) is loaded (look for initialization messages)
3. Ensure links have `href` attributes
4. Check that Chrome APIs are available

### If alert banners don't appear:

1. Check the console for initialization messages from [email_auto_scan.js](file:///a:/Programming/Projects/JellyPhish/extension/content_scripts/auto_scan/email_auto_scan.js)
2. Verify that you're on a supported email service (Gmail or Outlook)
3. Check that the email body can be detected with the current selectors
4. Ensure that the risk score is above the threshold (0.5)

### Common Issues:

1. **Content scripts not loading**: Check [manifest.json](file:///a:/Programming/Projects/JellyPhish/extension/manifest.json) to ensure correct matches and paths
2. **Chrome APIs not available**: Make sure the extension is properly loaded
3. **DOM elements not found**: Update selectors in [email_auto_scan.js](file:///a:/Programming/Projects/JellyPhish/extension/content_scripts/auto_scan/email_auto_scan.js) if email service UI changes

## Expected Console Output

When everything is working correctly, you should see messages like:

```
JellyPhish: Initializing hover detector
JellyPhish: Found X existing links
JellyPhish: Events attached to link [URL]
JellyPhish: Initializing auto-scan for gmail
JellyPhish: Email scan completed for gmail with risk score: X
JellyPhish: Banner added to document
```

## Additional Testing

For thorough testing, try:

1. Different email services (Gmail, Outlook)
2. Different types of emails (plain text, HTML, with/without links)
3. Different web pages for hover testing
4. Various network conditions (online/offline)