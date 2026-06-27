/**
 * URL Analyzer for JellyPhish Extension
 * Implements debouncing and performance optimizations for URL analysis
 */

class URLAnalyzer {
    constructor() {
        // Debouncing configuration
        this.debounceConfig = {
            delay: 300, // 300ms debounce delay
            maxQueueSize: 10,
            batchProcessing: true,
            batchSize: 5
        };
        
        // Analysis queue
        this.analysisQueue = [];
        this.debounceTimer = null;
        
        // Active analysis promises
        this.activeAnalyses = new Map();
        
        // Performance tracking
        this.performanceStats = {
            totalAnalyses: 0,
            queuedAnalyses: 0,
            batchedAnalyses: 0,
            avgAnalysisTime: 0,
            errorCount: 0
        };
        
        // API configuration
        this.apiConfig = {
            baseUrl: 'http://localhost:8001',
            timeout: 10000, // 10 seconds
            retries: 2,
            retryDelay: 1000 // 1 second
        };
    }
    
    /**
     * Analyze URL with debouncing
     */
    async analyzeURL(url, options = {}) {
        console.log('URLAnalyzer: analyzeURL called with URL:', url);
        
        // Add input validation
        if (!url || typeof url !== 'string') {
            console.error('URLAnalyzer: Invalid URL provided:', url);
            throw new Error('Invalid URL provided for analysis');
        }
        
        return new Promise((resolve, reject) => {
            // Add to queue
            this.analysisQueue.push({
                url: url,
                options: options,
                resolve: resolve,
                reject: reject,
                timestamp: Date.now()
            });
            
            console.log('URLAnalyzer: Added URL to queue, queue size:', this.analysisQueue.length);
            
            // Limit queue size
            if (this.analysisQueue.length > this.debounceConfig.maxQueueSize) {
                const removed = this.analysisQueue.shift();
                removed.reject(new Error('Analysis queue overflow'));
            }
            
            this.performanceStats.queuedAnalyses++;
            
            // Clear existing timer
            if (this.debounceTimer) {
                clearTimeout(this.debounceTimer);
            }
            
            // Set new timer
            this.debounceTimer = setTimeout(() => {
                console.log('URLAnalyzer: Processing queue');
                this._processQueue().catch(error => {
                    console.error('URLAnalyzer: Error processing queue:', error);
                    // Reject any remaining items in the queue
                    while (this.analysisQueue.length > 0) {
                        const item = this.analysisQueue.shift();
                        item.reject(error);
                    }
                });
            }, this.debounceConfig.delay);
        });
    }
    
    /**
     * Process analysis queue
     */
    async _processQueue() {
        console.log('URLAnalyzer: _processQueue called, queue size:', this.analysisQueue.length);
        if (this.analysisQueue.length === 0) {
            console.log('URLAnalyzer: Queue is empty, nothing to process');
            return;
        }
        
        // If batch processing is enabled and we have multiple items
        if (this.debounceConfig.batchProcessing && this.analysisQueue.length > 1) {
            console.log('URLAnalyzer: Processing as batch');
            await this._processBatch();
        } else {
            console.log('URLAnalyzer: Processing individually');
            // Process one by one
            await this._processIndividual();
        }
    }
    
    /**
     * Process queue as batch
     */
    async _processBatch() {
        console.log('URLAnalyzer: _processBatch called');
        const batch = this.analysisQueue.splice(0, this.debounceConfig.batchSize);
        this.performanceStats.batchedAnalyses += batch.length;
        
        try {
            // For now, process individually (in a real implementation, 
            // we would send a batch request to a batch endpoint)
            const results = await Promise.allSettled(
                batch.map(item => this._analyzeSingleURL(item.url, item.options))
            );
            
            console.log('URLAnalyzer: Batch processing results:', results);
            
            // Resolve/reject promises
            results.forEach((result, index) => {
                const item = batch[index];
                if (result.status === 'fulfilled') {
                    item.resolve(result.value);
                } else {
                    item.reject(result.reason);
                }
            });
            
        } catch (error) {
            console.error('URLAnalyzer: Batch processing failed', error);
            // Reject all items in batch
            batch.forEach(item => {
                item.reject(error);
            });
        }
    }
    
    /**
     * Process queue individually
     */
    async _processIndividual() {
        console.log('URLAnalyzer: _processIndividual called');
        const item = this.analysisQueue.shift();
        
        try {
            console.log('URLAnalyzer: Analyzing single URL:', item.url);
            const result = await this._analyzeSingleURL(item.url, item.options);
            console.log('URLAnalyzer: Single URL analysis result:', result);
            item.resolve(result);
        } catch (error) {
            console.error('URLAnalyzer: Single URL analysis failed:', error);
            item.reject(error);
        }
    }
    
    /**
     * Analyze single URL
     */
    async _analyzeSingleURL(url, options = {}) {
        const startTime = Date.now();
        
        // Check cache first - handle both service worker and browser contexts
        let cache = null;
        if (typeof self !== 'undefined' && self.performanceCache) {
            cache = self.performanceCache;
        } else if (typeof window !== 'undefined' && window.performanceCache) {
            cache = window.performanceCache;
        }
        
        if (cache) {
            const cachedResult = cache.get(url);
            if (cachedResult) {
                console.log('URLAnalyzer: Returning cached result for', url);
                return cachedResult;
            }
        }
        
        // Check if analysis is already active
        if (this.activeAnalyses.has(url)) {
            console.log('URLAnalyzer: Returning active analysis for', url);
            return this.activeAnalyses.get(url);
        }
        
        // Create new analysis promise
        const analysisPromise = this._performAnalysis(url, options);
        this.activeAnalyses.set(url, analysisPromise);
        
        try {
            const result = await analysisPromise;
            
            // Cache the result
            if (cache) {
                cache.set(url, result);
            }
            
            // Update performance stats
            const analysisTime = Date.now() - startTime;
            this._updatePerformanceStats(analysisTime, false);
            
            console.log('URLAnalyzer: Analysis completed for', url, 'with result:', result);
            return result;
        } catch (error) {
            console.error('URLAnalyzer: Analysis failed for', url, error);
            this.performanceStats.errorCount++;
            throw error;
        } finally {
            // Remove from active analyses
            this.activeAnalyses.delete(url);
        }
    }
    
    /**
     * Perform actual analysis with enhanced error handling
     */
    async _performAnalysis(url, options = {}) {
        console.log('URLAnalyzer: Performing analysis for URL:', url);
        
        // Add input validation
        if (!url || typeof url !== 'string') {
            throw new Error('Invalid URL provided for analysis');
        }
        
        let lastError;
        
        // Retry mechanism
        for (let attempt = 0; attempt <= this.apiConfig.retries; attempt++) {
            try {
                console.log(`URLAnalyzer: Attempt ${attempt + 1} of ${this.apiConfig.retries + 1} for`, url);
                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), this.apiConfig.timeout);
                
                // Ensure URL is properly formatted
                let validUrl = url;
                if (!url.startsWith('http://') && !url.startsWith('https://')) {
                    validUrl = 'https://' + url;
                }
                
                const requestBody = { 
                    url: validUrl,
                    ...options 
                };
                
                console.log('URLAnalyzer: Sending request to backend with body:', JSON.stringify(requestBody));
                
                const response = await fetch(`${this.apiConfig.baseUrl}/v1/analyze/url`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify(requestBody),
                    signal: controller.signal
                });
                
                clearTimeout(timeoutId);
                console.log('URLAnalyzer: Response status for', url, ':', response.status);
                
                if (!response.ok) {
                    const errorText = await response.text();
                    console.error('URLAnalyzer: Response error text:', errorText);
                    throw new Error(`HTTP ${response.status}: ${response.statusText} - ${errorText}`);
                }
                
                const result = await response.json();
                console.log('URLAnalyzer: Raw analysis result for', url, ':', result);
                
                // Ensure result has required fields with proper validation
                if (!result) {
                    throw new Error('Empty response from analysis service');
                }
                
                // Validate and normalize risk_score
                if (typeof result.risk_score !== 'number' || isNaN(result.risk_score)) {
                    console.warn('URLAnalyzer: Invalid risk_score, using 0:', result.risk_score);
                    result.risk_score = 0;
                }
                
                // Ensure risk_score is between 0 and 100
                result.risk_score = Math.max(0, Math.min(100, result.risk_score));
                
                // Validate verdict
                if (!result.verdict || typeof result.verdict !== 'string') {
                    console.warn('URLAnalyzer: Invalid verdict, using "unknown":', result.verdict);
                    result.verdict = 'unknown';
                }
                
                // Set default summary if missing
                if (!result.summary_short) {
                    result.summary_short = 'Analysis completed';
                }
                
                // Ensure we have a scan_id
                if (!result.scan_id) {
                    result.scan_id = 'scan-' + Date.now();
                }
                
                this.performanceStats.totalAnalyses++;
                console.log('URLAnalyzer: Final validated result:', result);
                return result;
                
            } catch (error) {
                console.error('URLAnalyzer: Analysis attempt failed for', url, 'attempt:', attempt, error);
                lastError = error;
                
                // If this is the last attempt, throw the error
                if (attempt === this.apiConfig.retries) {
                    throw error;
                }
                
                // Wait before retry with exponential backoff
                await new Promise(resolve => setTimeout(resolve, this.apiConfig.retryDelay * Math.pow(2, attempt)));
            }
        }
        
        throw lastError;
    }
    
    /**
     * Update performance statistics
     */
    _updatePerformanceStats(analysisTime, isError) {
        this.performanceStats.totalAnalyses++;
        if (isError) {
            this.performanceStats.errorCount++;
        }
        
        // Update average analysis time
        if (this.performanceStats.totalAnalyses === 1) {
            this.performanceStats.avgAnalysisTime = analysisTime;
        } else {
            this.performanceStats.avgAnalysisTime = (
                (this.performanceStats.avgAnalysisTime * (this.performanceStats.totalAnalyses - 1)) + analysisTime
            ) / this.performanceStats.totalAnalyses;
        }
    }
    
    /**
     * Get performance statistics
     */
    getStats() {
        return {
            ...this.performanceStats,
            activeAnalyses: this.activeAnalyses.size,
            queueSize: this.analysisQueue.length,
            config: { ...this.debounceConfig, ...this.apiConfig }
        };
    }
    
    /**
     * Clear queue and active analyses
     */
    clear() {
        // Reject all queued items
        this.analysisQueue.forEach(item => {
            item.reject(new Error('Analysis cancelled'));
        });
        
        this.analysisQueue = [];
        
        // Cancel active analyses (if possible)
        this.activeAnalyses.clear();
        
        // Clear timers
        if (this.debounceTimer) {
            clearTimeout(this.debounceTimer);
            this.debounceTimer = null;
        }
    }
}

// Global instance
const urlAnalyzer = new URLAnalyzer();

// Export for use in other scripts
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { URLAnalyzer, urlAnalyzer };
} else {
    // For browser environment and service workers
    if (typeof window !== 'undefined') {
        // Browser context
        window.URLAnalyzer = URLAnalyzer;
        window.urlAnalyzer = urlAnalyzer;
    } else if (typeof self !== 'undefined') {
        // Service worker context
        self.URLAnalyzer = URLAnalyzer;
        self.urlAnalyzer = urlAnalyzer;
    } else {
        // Fallback - attach to global scope
        globalThis.URLAnalyzer = URLAnalyzer;
        globalThis.urlAnalyzer = urlAnalyzer;
    }
}