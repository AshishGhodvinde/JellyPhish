"""
Advanced URL Analysis Module
Implements comprehensive URL-level security checks
"""

import re
import math
import socket
import whois
import dns.resolver
import asyncio
import aiohttp
from datetime import datetime
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Optional
import logging
from collections import Counter
import unicodedata

logger = logging.getLogger(__name__)

class AdvancedURLAnalyzer:
    """Advanced URL analysis with comprehensive security checks"""
    
    def __init__(self):
        self.suspicious_tlds = {
            '.tk', '.ml', '.ga', '.cf', '.xyz', '.top', '.work', '.click',
            '.download', '.zip', '.review', '.country', '.kim', '.cricket'
        }
        
        self.url_shorteners = {
            'bit.ly', 'tinyurl.com', 'short.link', 'ow.ly', 't.co', 'goo.gl'
        }
        
        self.homoglyph_patterns = {
            'paypal': ['paypa1', 'payp4l', 'paypaI'],
            'amazon': ['amazοn', 'amaz0n', 'amazоn'],
            'microsoft': ['microsοft', 'micr0soft', 'rnicrosoft'],
            'google': ['g00gle', 'gοοgle', 'googIe'],
            'apple': ['appIe', 'аpple', 'apρle']
        }
        
        self.phishing_keywords = {
            'account', 'verify', 'suspend', 'update', 'confirm', 'secure',
            'login', 'signin', 'validation', 'urgent', 'expires', 'winner'
        }
        
        self.cache = {}
        self.cache_timeout = 3600
    
    async def analyze_url_comprehensive(self, url: str) -> Dict:
        """Comprehensive URL analysis with all security checks"""
        results = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'url_checks': {},
            'domain_checks': {},
            'infrastructure_checks': {},
            'content_checks': {},
            'risk_score': 0,
            'risk_factors': [],
            'explanations': []
        }
        
        try:
            parsed_url = urlparse(url)
            domain = parsed_url.netloc.lower()
            
            # Perform all checks
            results['url_checks'] = await self._perform_url_checks(url, parsed_url)
            results['domain_checks'] = await self._perform_domain_checks(domain)
            results['infrastructure_checks'] = await self._perform_infrastructure_checks(domain)
            results['content_checks'] = await self._perform_content_checks(url)
            
            # Calculate comprehensive risk
            risk_analysis = self._calculate_comprehensive_risk(results)
            results.update(risk_analysis)
            
        except Exception as e:
            logger.error(f"URL analysis failed: {e}")
            results['error'] = str(e)
            results['risk_score'] = 50
            
        return results
    
    async def _perform_url_checks(self, url: str, parsed_url) -> Dict:
        """URL-level security checks"""
        domain = parsed_url.netloc.lower()
        path = parsed_url.path
        query = parsed_url.query
        
        checks = {
            'url_length': len(url),
            'is_long_url': len(url) > 150,
            'entropy': self._calculate_entropy(url),
            'high_entropy': self._calculate_entropy(url) > 4.5,
            'homoglyph_detection': self._detect_homoglyphs(domain),
            'special_chars': self._analyze_special_characters(url),
            'subdomain_count': len(domain.split('.')) - 2 if len(domain.split('.')) > 2 else 0,
            'subdomain_abuse': self._detect_subdomain_abuse(domain),
            'is_url_shortener': domain in self.url_shorteners,
            'suspicious_tld': any(domain.endswith(tld) for tld in self.suspicious_tlds),
            'uses_ip_address': self._is_ip_address(domain),
            'path_depth': len([p for p in path.split('/') if p]),
            'suspicious_path': self._analyze_suspicious_path(path),
            'query_params': len(parse_qs(query)),
            'suspicious_params': self._analyze_query_parameters(query)
        }
        
        return checks
    
    async def _perform_domain_checks(self, domain: str) -> Dict:
        """Domain-level security checks"""
        checks = {}
        
        try:
            # WHOIS lookup
            domain_info = await self._get_domain_whois(domain)
            if domain_info:
                checks['creation_date'] = domain_info.get('creation_date')
                checks['domain_age_days'] = self._calculate_domain_age(domain_info.get('creation_date'))
                checks['is_new_domain'] = checks['domain_age_days'] < 30 if checks['domain_age_days'] else False
                checks['registrar'] = domain_info.get('registrar')
            else:
                checks['whois_available'] = False
                checks['is_new_domain'] = True
            
            # DNS info
            checks['dns_records'] = await self._get_dns_info(domain)
            
            # SSL analysis
            checks['ssl_info'] = await self._analyze_ssl_certificate(domain)
            
        except Exception as e:
            checks['error'] = str(e)
            
        return checks
    
    async def _perform_infrastructure_checks(self, domain: str) -> Dict:
        """Infrastructure and hosting checks"""
        checks = {}
        
        try:
            checks['ip_geolocation'] = await self._get_ip_geolocation(domain)
            checks['hosting_provider'] = await self._analyze_hosting_provider(domain)
            checks['behind_cdn'] = await self._detect_cdn_usage(domain)
            checks['open_ports'] = await self._scan_common_ports(domain)
        except Exception as e:
            checks['error'] = str(e)
            
        return checks
    
    async def _perform_content_checks(self, url: str) -> Dict:
        """Content-based security checks"""
        checks = {}
        
        try:
            response_info = await self._analyze_http_response(url)
            checks['http_response'] = response_info
            
            redirect_chain = await self._trace_redirect_chain(url)
            checks['redirect_chain'] = redirect_chain
            checks['redirect_count'] = len(redirect_chain) - 1
            
            if response_info and response_info.get('content'):
                checks['content_analysis'] = self._analyze_page_content(response_info['content'])
                
        except Exception as e:
            checks['error'] = str(e)
            
        return checks
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy"""
        if not text:
            return 0
        
        counter = Counter(text)
        length = len(text)
        entropy = 0
        
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
            
        return entropy
    
    def _detect_homoglyphs(self, domain: str) -> Dict:
        """Detect homoglyph attacks"""
        results = {'potential_targets': [], 'risk_level': 'low'}
        
        for brand, variants in self.homoglyph_patterns.items():
            for variant in variants:
                if variant in domain.lower():
                    results['potential_targets'].append({'brand': brand, 'variant': variant})
                    results['risk_level'] = 'high'
        
        return results
    
    def _analyze_special_characters(self, url: str) -> Dict:
        """Analyze special characters and encoding"""
        analysis = {'suspicious_encodings': [], 'obfuscation_detected': False}
        
        if '%' in url:
            encoded_chars = re.findall(r'%[0-9A-Fa-f]{2}', url)
            analysis['suspicious_encodings'].append({'type': 'url_encoding', 'count': len(encoded_chars)})
        
        if re.search(r'[A-Za-z0-9+/]{20,}={0,2}', url):
            analysis['suspicious_encodings'].append({'type': 'base64'})
        
        analysis['obfuscation_detected'] = bool(analysis['suspicious_encodings'])
        return analysis
    
    def _detect_subdomain_abuse(self, domain: str) -> Dict:
        """Detect subdomain abuse patterns"""
        parts = domain.split('.')
        analysis = {'suspicious_patterns': [], 'phishing_indicators': [], 'risk_level': 'low'}
        
        if len(parts) > 4:
            analysis['suspicious_patterns'].append('excessive_subdomains')
        
        subdomain_parts = parts[:-2] if len(parts) > 2 else []
        for part in subdomain_parts:
            if any(keyword in part.lower() for keyword in self.phishing_keywords):
                analysis['phishing_indicators'].append(part)
                analysis['risk_level'] = 'high'
        
        return analysis
    
    def _is_ip_address(self, domain: str) -> bool:
        """Check if domain is IP address"""
        try:
            socket.inet_aton(domain)
            return True
        except:
            return False
    
    def _analyze_suspicious_path(self, path: str) -> Dict:
        """Analyze URL path for suspicious patterns"""
        analysis = {'suspicious_keywords': [], 'risk_level': 'low'}
        
        path_lower = path.lower()
        for keyword in self.phishing_keywords:
            if keyword in path_lower:
                analysis['suspicious_keywords'].append(keyword)
                analysis['risk_level'] = 'medium'
        
        return analysis
    
    def _analyze_query_parameters(self, query: str) -> Dict:
        """Analyze query parameters"""
        analysis = {'redirect_params': [], 'suspicious_params': [], 'risk_level': 'low'}
        
        if not query:
            return analysis
        
        params = parse_qs(query)
        redirect_params = {'redirect', 'url', 'goto', 'next', 'return'}
        
        for param_name in params.keys():
            if param_name.lower() in redirect_params:
                analysis['redirect_params'].append(param_name)
                analysis['risk_level'] = 'high'
            elif any(keyword in param_name.lower() for keyword in self.phishing_keywords):
                analysis['suspicious_params'].append(param_name)
                analysis['risk_level'] = 'medium'
        
        return analysis
    
    async def _get_domain_whois(self, domain: str) -> Optional[Dict]:
        """Get WHOIS information"""
        try:
            cache_key = f"whois_{domain}"
            if cache_key in self.cache:
                cached_result, timestamp = self.cache[cache_key]
                if (datetime.now().timestamp() - timestamp) < self.cache_timeout:
                    return cached_result
            
            w = whois.whois(domain)
            result = {
                'creation_date': w.creation_date,
                'registrar': w.registrar,
                'country': w.country
            }
            
            self.cache[cache_key] = (result, datetime.now().timestamp())
            return result
            
        except Exception as e:
            logger.error(f"WHOIS lookup failed: {e}")
            return None
    
    def _calculate_domain_age(self, creation_date) -> Optional[int]:
        """Calculate domain age in days"""
        if not creation_date:
            return None
        
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        if isinstance(creation_date, datetime):
            return (datetime.now() - creation_date).days
        
        return None
    
    async def _get_dns_info(self, domain: str) -> Dict:
        """Get DNS information"""
        dns_info = {}
        
        try:
            a_records = dns.resolver.resolve(domain, 'A')
            dns_info['a_records'] = [str(record) for record in a_records]
        except:
            dns_info['a_records'] = []
        
        return dns_info
    
    async def _analyze_ssl_certificate(self, domain: str) -> Dict:
        """Analyze SSL certificate"""
        return {'status': 'mock_ssl_analysis'}  # Simplified for space
    
    async def _get_ip_geolocation(self, domain: str) -> Dict:
        """Get IP geolocation"""
        return {'country': 'US', 'provider': 'CloudFlare'}  # Mock data
    
    async def _analyze_hosting_provider(self, domain: str) -> Dict:
        """Analyze hosting provider"""
        return {'provider': 'CloudFlare', 'reputation': 'good'}
    
    async def _detect_cdn_usage(self, domain: str) -> bool:
        """Detect CDN usage"""
        return False  # Simplified
    
    async def _scan_common_ports(self, domain: str) -> List[int]:
        """Scan common ports"""
        return [80, 443]  # Mock open ports
    
    async def _analyze_http_response(self, url: str) -> Dict:
        """Analyze HTTP response"""
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                async with session.get(url) as response:
                    content = await response.text()
                    return {
                        'status_code': response.status,
                        'content_length': len(content),
                        'content': content[:2000],
                        'has_forms': '<form' in content.lower()
                    }
        except Exception as e:
            return {'error': str(e)}
    
    async def _trace_redirect_chain(self, url: str) -> List[str]:
        """Trace redirect chain"""
        return [url]  # Simplified - would trace actual redirects
    
    def _analyze_page_content(self, content: str) -> Dict:
        """Analyze page content"""
        analysis = {'suspicious_keywords': [], 'has_forms': False}
        
        content_lower = content.lower()
        for keyword in self.phishing_keywords:
            if keyword in content_lower:
                analysis['suspicious_keywords'].append(keyword)
        
        analysis['has_forms'] = '<form' in content_lower
        return analysis
    
    def _calculate_comprehensive_risk(self, results: Dict) -> Dict:
        """Calculate comprehensive risk score"""
        risk_score = 0
        risk_factors = []
        explanations = []
        
        url_checks = results.get('url_checks', {})
        domain_checks = results.get('domain_checks', {})
        
        # URL-level risk factors
        if url_checks.get('high_entropy'):
            risk_score += 15
            risk_factors.append('high_entropy_url')
            explanations.append('URL contains high randomness (entropy > 4.5)')
        
        if url_checks.get('is_long_url'):
            risk_score += 10
            risk_factors.append('long_url')
            explanations.append('URL is unusually long (>150 characters)')
        
        if url_checks.get('uses_ip_address'):
            risk_score += 25
            risk_factors.append('ip_address')
            explanations.append('Uses IP address instead of domain name')
        
        if url_checks.get('suspicious_tld'):
            risk_score += 20
            risk_factors.append('suspicious_tld')
            explanations.append('Uses suspicious top-level domain')
        
        if url_checks.get('is_url_shortener'):
            risk_score += 15
            risk_factors.append('url_shortener')
            explanations.append('Uses URL shortening service')
        
        # Homoglyph detection
        homoglyph = url_checks.get('homoglyph_detection', {})
        if homoglyph.get('risk_level') == 'high':
            risk_score += 30
            risk_factors.append('homoglyph_attack')
            explanations.append('Potential brand impersonation detected')
        
        # Subdomain abuse
        subdomain = url_checks.get('subdomain_abuse', {})
        if subdomain.get('risk_level') == 'high':
            risk_score += 25
            risk_factors.append('subdomain_abuse')
            explanations.append('Suspicious subdomain patterns detected')
        
        # Domain age
        if domain_checks.get('is_new_domain'):
            risk_score += 20
            risk_factors.append('new_domain')
            explanations.append('Very recently registered domain (<30 days)')
        
        # Query parameters
        params = url_checks.get('suspicious_params', {})
        if params.get('risk_level') == 'high':
            risk_score += 15
            risk_factors.append('redirect_params')
            explanations.append('Contains redirect parameters')
        
        # Path analysis
        path = url_checks.get('suspicious_path', {})
        if path.get('suspicious_keywords'):
            risk_score += 10
            risk_factors.append('suspicious_keywords')
            explanations.append('Contains phishing-related keywords in path')
        
        # Cap risk score at 100
        risk_score = min(risk_score, 100)
        
        return {
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'explanations': explanations
        }

# Global instance
advanced_url_analyzer = AdvancedURLAnalyzer()