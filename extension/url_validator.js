/**
 * URL Validator for JellyPhish Extension
 * Validates URLs according to RFC standards with custom rules for phishing detection
 */

// Make URLValidator available globally
if (typeof window !== 'undefined') {
    // Browser context
    window.URLValidator = class URLValidator {
        /**
         * Validates a URL string
         * @param {string} urlString - The URL string to validate
         * @returns {object} - Validation result with isValid flag and error message if invalid
         */
        static validate(urlString) {
            // Check if input is provided
            if (!urlString || typeof urlString !== 'string') {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Trim whitespace
            urlString = urlString.trim();

            // Check for obviously invalid inputs
            if (urlString.length === 0) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Check if it looks like a URL (contains dot and protocol-like structure)
            if (!urlString.includes('.') || 
                (!urlString.startsWith('http://') && !urlString.startsWith('https://'))) {
                // Try to prepend https:// and see if it becomes valid
                if (!urlString.startsWith('http://') && !urlString.startsWith('https://')) {
                    urlString = 'https://' + urlString;
                }
            }

            try {
                // Use the built-in URL constructor for validation
                const url = new URL(urlString);
                
                // Additional validation checks
                const validation = this.performAdditionalValidation(url);
                if (!validation.isValid) {
                    return validation;
                }
                
                return {
                    isValid: true,
                    url: url.href
                };
            } catch (e) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }
        }

        /**
         * Performs additional validation checks beyond basic URL parsing
         * @param {URL} url - The parsed URL object
         * @returns {object} - Validation result
         */
        static performAdditionalValidation(url) {
            // Check protocol
            if (!['http:', 'https:'].includes(url.protocol)) {
                return {
                    isValid: false,
                    error: 'Invalid URL protocol. Only HTTP and HTTPS are supported.'
                };
            }

            // Check hostname
            if (!this.isValidHostname(url.hostname)) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Check for suspicious patterns that might indicate phishing
            const suspiciousValidation = this.checkSuspiciousPatterns(url);
            if (!suspiciousValidation.isValid) {
                // We still allow suspicious URLs but with a warning
                // The phishing detection system will handle these
            }

            return {
                isValid: true
            };
        }

        /**
         * Validates hostname according to DNS standards
         * @param {string} hostname - The hostname to validate
         * @returns {boolean} - Whether the hostname is valid
         */
        static isValidHostname(hostname) {
            if (!hostname || hostname.length === 0) {
                return false;
            }

            // Hostname must not be longer than 253 characters
            if (hostname.length > 253) {
                return false;
            }

            // Hostname must not start or end with a hyphen or dot
            if (hostname.startsWith('-') || hostname.endsWith('-') || 
                hostname.startsWith('.') || hostname.endsWith('.')) {
                return false;
            }

            // Split into labels (parts separated by dots)
            const labels = hostname.split('.');

            // Must have at least one label
            if (labels.length < 2) {
                return false;
            }

            // Each label must:
            // - Be 1-63 characters long
            // - Contain only letters, digits, and hyphens
            // - Not start or end with a hyphen
            for (const label of labels) {
                if (label.length === 0 || label.length > 63) {
                    return false;
                }

                // Must contain at least one letter or digit
                if (!/[a-zA-Z0-9]/.test(label)) {
                    return false;
                }

                // Check for invalid characters
                if (!/^[a-zA-Z0-9-]+$/.test(label)) {
                    return false;
                }

                // Must not start or end with hyphen
                if (label.startsWith('-') || label.endsWith('-')) {
                    return false;
                }
            }

            // Last label (TLD) must contain at least one letter
            const tld = labels[labels.length - 1];
            if (!/[a-zA-Z]/.test(tld)) {
                return false;
            }

            return true;
        }

        /**
         * Checks for suspicious patterns that might indicate phishing
         * @param {URL} url - The parsed URL object
         * @returns {object} - Validation result
         */
        static checkSuspiciousPatterns(url) {
            const hostname = url.hostname.toLowerCase();
            
            // These are just warnings, not errors - the system should still process these URLs
            // as they might be legitimate phishing test URLs
            
            // Check for IDN homograph attacks (simplified)
            if (this.containsNonASCII(hostname)) {
                // This is a warning, not an error
                console.warn('URL contains non-ASCII characters which might indicate a homograph attack');
            }
            
            // Check for common phishing patterns (this is just for logging)
            const phishingIndicators = [
                'paypal', 'google', 'microsoft', 'amazon', 'facebook', 'apple',
                'bank', 'secure', 'login', 'account', 'verify', 'update'
            ];
            
            for (const indicator of phishingIndicators) {
                if (hostname.includes(indicator) && hostname !== indicator + '.com' && hostname !== 'www.' + indicator + '.com') {
                    // This is a warning, not an error
                    console.warn(`URL contains potential phishing indicator: ${indicator}`);
                    break;
                }
            }
            
            return {
                isValid: true
            };
        }

        /**
         * Checks if a string contains non-ASCII characters
         * @param {string} str - The string to check
         * @returns {boolean} - Whether the string contains non-ASCII characters
         */
        static containsNonASCII(str) {
            for (let i = 0; i < str.length; i++) {
                if (str.charCodeAt(i) > 127) {
                    return true;
                }
            }
            return false;
        }
    }

} else if (typeof self !== 'undefined') {
    // Service worker context
    self.URLValidator = class URLValidator {
        /**
         * Validates a URL string
         * @param {string} urlString - The URL string to validate
         * @returns {object} - Validation result with isValid flag and error message if invalid
         */
        static validate(urlString) {
            // Check if input is provided
            if (!urlString || typeof urlString !== 'string') {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Trim whitespace
            urlString = urlString.trim();

            // Check for obviously invalid inputs
            if (urlString.length === 0) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Check if it looks like a URL (contains dot and protocol-like structure)
            if (!urlString.includes('.') || 
                (!urlString.startsWith('http://') && !urlString.startsWith('https://'))) {
                // Try to prepend https:// and see if it becomes valid
                if (!urlString.startsWith('http://') && !urlString.startsWith('https://')) {
                    urlString = 'https://' + urlString;
                }
            }

            try {
                // Use the built-in URL constructor for validation
                const url = new URL(urlString);
                
                // Additional validation checks
                const validation = this.performAdditionalValidation(url);
                if (!validation.isValid) {
                    return validation;
                }
                
                return {
                    isValid: true,
                    url: url.href
                };
            } catch (e) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }
        }

        /**
         * Performs additional validation checks beyond basic URL parsing
         * @param {URL} url - The parsed URL object
         * @returns {object} - Validation result
         */
        static performAdditionalValidation(url) {
            // Check protocol
            if (!['http:', 'https:'].includes(url.protocol)) {
                return {
                    isValid: false,
                    error: 'Invalid URL protocol. Only HTTP and HTTPS are supported.'
                };
            }

            // Check hostname
            if (!this.isValidHostname(url.hostname)) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Check for suspicious patterns that might indicate phishing
            const suspiciousValidation = this.checkSuspiciousPatterns(url);
            if (!suspiciousValidation.isValid) {
                // We still allow suspicious URLs but with a warning
                // The phishing detection system will handle these
            }

            return {
                isValid: true
            };
        }

        /**
         * Validates hostname according to DNS standards
         * @param {string} hostname - The hostname to validate
         * @returns {boolean} - Whether the hostname is valid
         */
        static isValidHostname(hostname) {
            if (!hostname || hostname.length === 0) {
                return false;
            }

            // Hostname must not be longer than 253 characters
            if (hostname.length > 253) {
                return false;
            }

            // Hostname must not start or end with a hyphen or dot
            if (hostname.startsWith('-') || hostname.endsWith('-') || 
                hostname.startsWith('.') || hostname.endsWith('.')) {
                return false;
            }

            // Split into labels (parts separated by dots)
            const labels = hostname.split('.');

            // Must have at least one label
            if (labels.length < 2) {
                return false;
            }

            // Each label must:
            // - Be 1-63 characters long
            // - Contain only letters, digits, and hyphens
            // - Not start or end with a hyphen
            for (const label of labels) {
                if (label.length === 0 || label.length > 63) {
                    return false;
                }

                // Must contain at least one letter or digit
                if (!/[a-zA-Z0-9]/.test(label)) {
                    return false;
                }

                // Check for invalid characters
                if (!/^[a-zA-Z0-9-]+$/.test(label)) {
                    return false;
                }

                // Must not start or end with hyphen
                if (label.startsWith('-') || label.endsWith('-')) {
                    return false;
                }
            }

            // Last label (TLD) must contain at least one letter
            const tld = labels[labels.length - 1];
            if (!/[a-zA-Z]/.test(tld)) {
                return false;
            }

            return true;
        }

        /**
         * Checks for suspicious patterns that might indicate phishing
         * @param {URL} url - The parsed URL object
         * @returns {object} - Validation result
         */
        static checkSuspiciousPatterns(url) {
            const hostname = url.hostname.toLowerCase();
            
            // These are just warnings, not errors - the system should still process these URLs
            // as they might be legitimate phishing test URLs
            
            // Check for IDN homograph attacks (simplified)
            if (this.containsNonASCII(hostname)) {
                // This is a warning, not an error
                console.warn('URL contains non-ASCII characters which might indicate a homograph attack');
            }
            
            // Check for common phishing patterns (this is just for logging)
            const phishingIndicators = [
                'paypal', 'google', 'microsoft', 'amazon', 'facebook', 'apple',
                'bank', 'secure', 'login', 'account', 'verify', 'update'
            ];
            
            for (const indicator of phishingIndicators) {
                if (hostname.includes(indicator) && hostname !== indicator + '.com' && hostname !== 'www.' + indicator + '.com') {
                    // This is a warning, not an error
                    console.warn(`URL contains potential phishing indicator: ${indicator}`);
                    break;
                }
            }
            
            return {
                isValid: true
            };
        }

        /**
         * Checks if a string contains non-ASCII characters
         * @param {string} str - The string to check
         * @returns {boolean} - Whether the string contains non-ASCII characters
         */
        static containsNonASCII(str) {
            for (let i = 0; i < str.length; i++) {
                if (str.charCodeAt(i) > 127) {
                    return true;
                }
            }
            return false;
        }
    };

} else {
    // Fallback
    globalThis.URLValidator = class URLValidator {
        /**
         * Validates a URL string
         * @param {string} urlString - The URL string to validate
         * @returns {object} - Validation result with isValid flag and error message if invalid
         */
        static validate(urlString) {
            // Check if input is provided
            if (!urlString || typeof urlString !== 'string') {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Trim whitespace
            urlString = urlString.trim();

            // Check for obviously invalid inputs
            if (urlString.length === 0) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Check if it looks like a URL (contains dot and protocol-like structure)
            if (!urlString.includes('.') || 
                (!urlString.startsWith('http://') && !urlString.startsWith('https://'))) {
                // Try to prepend https:// and see if it becomes valid
                if (!urlString.startsWith('http://') && !urlString.startsWith('https://')) {
                    urlString = 'https://' + urlString;
                }
            }

            try {
                // Use the built-in URL constructor for validation
                const url = new URL(urlString);
                
                // Additional validation checks
                const validation = this.performAdditionalValidation(url);
                if (!validation.isValid) {
                    return validation;
                }
                
                return {
                    isValid: true,
                    url: url.href
                };
            } catch (e) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }
        }

        /**
         * Performs additional validation checks beyond basic URL parsing
         * @param {URL} url - The parsed URL object
         * @returns {object} - Validation result
         */
        static performAdditionalValidation(url) {
            // Check protocol
            if (!['http:', 'https:'].includes(url.protocol)) {
                return {
                    isValid: false,
                    error: 'Invalid URL protocol. Only HTTP and HTTPS are supported.'
                };
            }

            // Check hostname
            if (!this.isValidHostname(url.hostname)) {
                return {
                    isValid: false,
                    error: 'Invalid URL format. Please enter a full link like https://example.com/login'
                };
            }

            // Check for suspicious patterns that might indicate phishing
            const suspiciousValidation = this.checkSuspiciousPatterns(url);
            if (!suspiciousValidation.isValid) {
                // We still allow suspicious URLs but with a warning
                // The phishing detection system will handle these
            }

            return {
                isValid: true
            };
        }

        /**
         * Validates hostname according to DNS standards
         * @param {string} hostname - The hostname to validate
         * @returns {boolean} - Whether the hostname is valid
         */
        static isValidHostname(hostname) {
            if (!hostname || hostname.length === 0) {
                return false;
            }

            // Hostname must not be longer than 253 characters
            if (hostname.length > 253) {
                return false;
            }

            // Hostname must not start or end with a hyphen or dot
            if (hostname.startsWith('-') || hostname.endsWith('-') || 
                hostname.startsWith('.') || hostname.endsWith('.')) {
                return false;
            }

            // Split into labels (parts separated by dots)
            const labels = hostname.split('.');

            // Must have at least one label
            if (labels.length < 2) {
                return false;
            }

            // Each label must:
            // - Be 1-63 characters long
            // - Contain only letters, digits, and hyphens
            // - Not start or end with a hyphen
            for (const label of labels) {
                if (label.length === 0 || label.length > 63) {
                    return false;
                }

                // Must contain at least one letter or digit
                if (!/[a-zA-Z0-9]/.test(label)) {
                    return false;
                }

                // Check for invalid characters
                if (!/^[a-zA-Z0-9-]+$/.test(label)) {
                    return false;
                }

                // Must not start or end with hyphen
                if (label.startsWith('-') || label.endsWith('-')) {
                    return false;
                }
            }

            // Last label (TLD) must contain at least one letter
            const tld = labels[labels.length - 1];
            if (!/[a-zA-Z]/.test(tld)) {
                return false;
            }

            return true;
        }

        /**
         * Checks for suspicious patterns that might indicate phishing
         * @param {URL} url - The parsed URL object
         * @returns {object} - Validation result
         */
        static checkSuspiciousPatterns(url) {
            const hostname = url.hostname.toLowerCase();
            
            // These are just warnings, not errors - the system should still process these URLs
            // as they might be legitimate phishing test URLs
            
            // Check for IDN homograph attacks (simplified)
            if (this.containsNonASCII(hostname)) {
                // This is a warning, not an error
                console.warn('URL contains non-ASCII characters which might indicate a homograph attack');
            }
            
            // Check for common phishing patterns (this is just for logging)
            const phishingIndicators = [
                'paypal', 'google', 'microsoft', 'amazon', 'facebook', 'apple',
                'bank', 'secure', 'login', 'account', 'verify', 'update'
            ];
            
            for (const indicator of phishingIndicators) {
                if (hostname.includes(indicator) && hostname !== indicator + '.com' && hostname !== 'www.' + indicator + '.com') {
                    // This is a warning, not an error
                    console.warn(`URL contains potential phishing indicator: ${indicator}`);
                    break;
                }
            }
            
            return {
                isValid: true
            };
        }

        /**
         * Checks if a string contains non-ASCII characters
         * @param {string} str - The string to check
         * @returns {boolean} - Whether the string contains non-ASCII characters
         */
        static containsNonASCII(str) {
            for (let i = 0; i < str.length; i++) {
                if (str.charCodeAt(i) > 127) {
                    return true;
                }
            }
            return false;
        }
    };

}
