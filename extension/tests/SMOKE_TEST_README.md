# JellyPhish Smoke Tests

This document explains how to run smoke tests for the JellyPhish extension to verify core functionality.

## Prerequisites

1. JellyPhish extension loaded in Chrome as an unpacked extension
2. Demo server running (`python demo_server.py`)
3. Chrome browser with developer mode enabled

## Running Smoke Tests

### Automated Tests

1. Start the demo server:
   ```bash
   python demo_server.py
   ```

2. Open Chrome and navigate to `chrome://extensions/`

3. Enable "Developer mode"

4. Load the JellyPhish extension from the `extension` directory

5. Open Chrome DevTools (F12) and go to the Console tab

6. Run the smoke test script:
   ```javascript
   // In Chrome DevTools console
   fetch(chrome.runtime.getURL('tests/smoke_test.js'))
     .then(response => response.text())
     .then(script => {
       eval(script);
       runSmokeTests();
     });
   ```

### Manual Tests

#### 1. Hover Tooltip Test

1. Navigate to `http://localhost:8000/demo_phish.html`
2. Hover over any link on the page
3. Verify that a tooltip appears with risk information
4. Move the mouse away from the link
5. Verify that the tooltip disappears

#### 2. Paste Analyzer Test

1. Navigate to any page (e.g., `http://localhost:8000/demo_benign.html`)
2. Find a text input field
3. Copy a URL to your clipboard (e.g., `http://localhost:8000/demo_phish.html`)
4. Paste the URL into the text input field
5. Verify that a paste analysis result appears near the input field

#### 3. Click Interception Test

1. Navigate to `http://localhost:8000/demo_phish.html`
2. Click on any link on the page
3. Verify that a blocking overlay appears
4. Click "Proceed Anyway" to continue navigation
5. Verify that navigation proceeds

## Test URLs

- **Phishing Demo**: `http://localhost:8000/demo_phish.html`
- **Benign Demo**: `http://localhost:8000/demo_benign.html`

## Expected Results

| Test | Expected Result |
|------|----------------|
| Hover Tooltip | Tooltip appears on hover, disappears on mouse leave |
| Paste Analyzer | Analysis result appears when pasting URLs |
| Click Interception | Blocking overlay appears for high-risk URLs |

## Troubleshooting

If tests fail:

1. Check that the demo server is running
2. Verify the extension is properly loaded
3. Check the console for error messages
4. Ensure all required permissions are granted to the extension

## Test Coverage

The smoke tests verify:

- ✅ Hover tooltip positioning and lifecycle
- ✅ Paste URL analysis functionality
- ✅ Click interception and blocking overlay
- ✅ Proper error handling and fallback behavior
- ✅ Accessibility features (ARIA attributes)
- ✅ Keyboard focus handling