/**
 * Performance Cache for JellyPhish Extension
 * Implements caching and performance optimizations for real-time phishing detection
 */

class PerformanceCache {
    constructor() {
        // Cache configuration
        this.config = {
            maxCacheSize: 1000,
            cacheTTL: 60 * 60 * 1000, // 1 hour in milliseconds (updated from 5 minutes)
            cleanupInterval: 5 * 60 * 1000, // 5 minutes
            preFetchThreshold: 30 * 60 * 1000, // 30 minutes before TTL expiration
        };
        
        // In-memory cache
        this.cache = new Map();
        
        // Performance metrics
        this.metrics = {
            hits: 0,
            misses: 0,
            evictions: 0,
            avgResponseTime: 0,
            totalRequests: 0
        };
        
        // Start cleanup interval
        this.cleanupIntervalId = setInterval(() => {
            this._cleanupExpiredEntries();
        }, this.config.cleanupInterval);
        
        // URL patterns that should be cached more aggressively
        this.highPriorityPatterns = [
            /paypal\.com/i,
            /amazon\.com/i,
            /microsoft\.com/i,
            /google\.com/i,
            /apple\.com/i,
            /facebook\.com/i,
            /twitter\.com/i,
            /instagram\.com/i,
            /linkedin\.com/i,
            /netflix\.com/i,
            /spotify\.com/i
        ];
        
        // URL patterns that should bypass cache (always check)
        this.bypassCachePatterns = [
            /localhost/i,
            /127\.0\.0\.1/i,
            /local\.dev/i
        ];
    }
    
    /**
     * Check if URL should bypass cache
     */
    _shouldBypassCache(url) {
        return this.bypassCachePatterns.some(pattern => pattern.test(url));
    }
    
    /**
     * Check if URL is high priority for caching
     */
    _isHighPriority(url) {
        return this.highPriorityPatterns.some(pattern => pattern.test(url));
    }
    
    /**
     * Generate cache key for URL
     */
    _generateCacheKey(url) {
        try {
            const urlObj = new URL(url);
            // Normalize the URL for caching (remove query params, fragments)
            return `${urlObj.origin}${urlObj.pathname}`;
        } catch (e) {
            return url;
        }
    }
    
    /**
     * Get item from cache
     */
    get(url) {
        const cacheKey = this._generateCacheKey(url);
        
        if (this.cache.has(cacheKey)) {
            const entry = this.cache.get(cacheKey);
            
            // Check if entry is still valid
            if (Date.now() - entry.timestamp < entry.ttl) {
                this.metrics.hits++;
                return entry.data;
            } else {
                // Expired entry
                this.cache.delete(cacheKey);
                this.metrics.misses++;
                return null;
            }
        }
        
        this.metrics.misses++;
        return null;
    }
    
    /**
     * Set item in cache
     */
    set(url, data, customTTL = null) {
        // Check if cache is at max size
        if (this.cache.size >= this.config.maxCacheSize) {
            // Evict oldest entry
            const firstKey = this.cache.keys().next().value;
            if (firstKey) {
                this.cache.delete(firstKey);
                this.metrics.evictions++;
            }
        }
        
        const cacheKey = this._generateCacheKey(url);
        const ttl = customTTL || this._calculateTTL(url);
        
        this.cache.set(cacheKey, {
            data: data,
            timestamp: Date.now(),
            ttl: ttl
        });
    }
    
    /**
     * Calculate TTL based on URL characteristics
     */
    _calculateTTL(url) {
        if (this._isHighPriority(url)) {
            // High priority URLs get longer cache time
            return this.config.cacheTTL * 2;
        }
        
        // Default TTL (1 hour)
        return this.config.cacheTTL;
    }
    
    /**
     * Clean up expired cache entries
     */
    _cleanupExpiredEntries() {
        const now = Date.now();
        let cleanedCount = 0;
        
        for (const [key, entry] of this.cache.entries()) {
            if (now - entry.timestamp >= entry.ttl) {
                this.cache.delete(key);
                cleanedCount++;
            }
        }
        
        if (cleanedCount > 0) {
            console.log(`PerformanceCache: Cleaned up ${cleanedCount} expired entries`);
        }
    }
    
    /**
     * Pre-fetch analysis for high-priority URLs
     */
    async prefetch(url) {
        if (!this._isHighPriority(url) || this._shouldBypassCache(url)) {
            return;
        }
        
        const cacheKey = this._generateCacheKey(url);
        
        // If not in cache or close to expiration, fetch analysis
        if (!this.cache.has(cacheKey)) {
            // Fetch analysis in background
            this._fetchAndCache(url).catch(err => {
                console.warn('PerformanceCache: Prefetch failed for', url, err);
            });
        } else {
            const entry = this.cache.get(cacheKey);
            const timeUntilExpiration = (entry.timestamp + entry.ttl) - Date.now();
            
            // If close to expiration, refresh
            if (timeUntilExpiration < this.config.preFetchThreshold) {
                this._fetchAndCache(url).catch(err => {
                    console.warn('PerformanceCache: Prefetch refresh failed for', url, err);
                });
            }
        }
    }
    
    /**
     * Fetch analysis and cache it
     */
    async _fetchAndCache(url) {
        try {
            const startTime = Date.now();
            
            // Make API call to backend
            const response = await fetch(`${this.apiConfig.baseUrl}/v1/analyze/url`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ url: url }),
                timeout: this.apiConfig.timeout
            });
            
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }
            
            const result = await response.json();
            
            // Cache the result
            this.set(url, result);
            
            // Update performance metrics
            const endTime = Date.now();
            const responseTime = endTime - startTime;
            this.metrics.totalRequests++;
            this.metrics.avgResponseTime = (
                (this.metrics.avgResponseTime * (this.metrics.totalRequests - 1)) + responseTime
            ) / this.metrics.totalRequests;
            
            console.log(`PerformanceCache: Cached analysis for ${url}`);
            
        } catch (error) {
            console.error('PerformanceCache: Failed to fetch and cache analysis for', url, error);
        }
    }
    
    /**
     * Clear cache
     */
    clear() {
        this.cache.clear();
        this.metrics.hits = 0;
        this.metrics.misses = 0;
        this.metrics.evictions = 0;
        this.metrics.totalRequests = 0;
        this.metrics.avgResponseTime = 0;
        console.log('PerformanceCache: Cache cleared');
    }
    
    /**
     * Get cache statistics
     */
    getStats() {
        return {
            cacheSize: this.cache.size,
            metrics: { ...this.metrics },
            config: { ...this.config }
        };
    }
}

// Export for use in extension
const performanceCache = new PerformanceCache();
self.performanceCache = performanceCache;