"""
Deep URL Analyzer Service
Implements comprehensive URL analysis pipeline with multiple security checks
"""

import asyncio
import hashlib
import json
import logging
import re
import socket
import ssl
import time
import urllib.parse
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from functools import lru_cache

import aiohttp
import dns.resolver
import requests
import whois
from bs4 import BeautifulSoup

# Local imports
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models.nlp_model import TextModel

logger = logging.getLogger(__name__)

# Try to import cryptography modules with fallback
try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False
    x509 = None
    default_backend = None
    hashes = None
    serialization = None
    NameOID = None

class LRUCache:
    """Simple LRU Cache implementation"""
    def __init__(self, maxsize=128, ttl=21600):  # 6 hours default TTL
        self.cache = {}
        self.maxsize = maxsize
        self.ttl = ttl
        self.access_order = []  # For LRU tracking

    def _is_expired(self, timestamp):
        return time.time() - timestamp > self.ttl

    def get(self, key):
        if key in self.cache:
            item, timestamp = self.cache[key]
            if self._is_expired(timestamp):
                del self.cache[key]
                if key in self.access_order:
                    self.access_order.remove(key)
                return None
            # Move to end for LRU
            if key in self.access_order:
                self.access_order.remove(key)
            self.access_order.append(key)
            return item
        return None

    def put(self, key, value):
        # Remove oldest items if cache is full
        if len(self.cache) >= self.maxsize:
            if self.access_order:
                oldest_key = self.access_order.pop(0)
                if oldest_key in self.cache:
                    del self.cache[oldest_key]
        
        self.cache[key] = (value, time.time())
        self.access_order.append(key)

class DeepUrlAnalyzer:
    """Deep URL analysis pipeline with comprehensive security checks"""
    
    def __init__(self):
        self.cache = LRUCache(maxsize=1000, ttl=21600)  # 6 hours TTL
        self.text_model = TextModel()
        self.session = None
        
    async def initialize(self):
        """Initialize aiohttp session"""
        if not self.session:
            self.session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                headers={'User-Agent': 'JellyPhish/1.0'}
            )
    
    async def close(self):
        """Close aiohttp session"""
        if self.session:
            await self.session.close()
            self.session = None
    
    def _get_cache_key(self, domain: str, check_type: str) -> str:
        """Generate cache key for domain-based checks"""
        return f"{check_type}_{hashlib.sha256(domain.encode()).hexdigest()}"
    
    async def analyze_url_deep(self, url: str) -> Dict:
        """
        Perform comprehensive deep analysis of a URL
        """
        try:
            # Initialize session if needed
            await self.initialize()
            
            # Parse URL
            parsed_url = urllib.parse.urlparse(url)
            domain = parsed_url.netloc.lower()
            path = parsed_url.path
            query = parsed_url.query
            
            # Initialize results
            results = {
                'url': url,
                'scan_id': hashlib.sha256(f"{url}_{datetime.now().isoformat()}".encode()).hexdigest()[:16],
                'timestamp': datetime.now().isoformat(),  # Convert to string
                'canonical_url': self._canonicalize_url(url),
                'url_heuristics': {},
                'dns_info': {},
                'redirect_chain': [],
                'ssl_info': {},
                'whois_info': {},
                'geoip_info': {},
                'threat_intel': {},
                'dom_analysis': {},
                'graph_features': {},
                'nlp_analysis': {},
                'risk_score': 0,
                'explanations': [],
                'warnings': []
            }
            
            # Run all checks concurrently for efficiency
            tasks = [
                self._analyze_url_heuristics(url, domain, path, query),
                self._resolve_dns(domain),
                self._trace_redirects(url),
                self._analyze_ssl_certificate(domain),
                self._lookup_whois(domain),
                self._lookup_geoip(domain),
                self._check_threat_intel(url),
                self._analyze_dom_content(url),
                self._extract_graph_features(domain),
                self._perform_nlp_analysis(url)
            ]
            
            # Execute all checks
            check_results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Process results
            for i, result in enumerate(check_results):
                if isinstance(result, Exception):
                    results['warnings'].append(f"Check {i} failed: {str(result)}")
                    logger.warning(f"Deep analysis check failed: {result}")
                    continue
                
                if result:
                    # Merge results based on check type
                    if i == 0:  # URL heuristics
                        results['url_heuristics'] = result
                    elif i == 1:  # DNS
                        results['dns_info'] = result
                    elif i == 2:  # Redirects
                        results['redirect_chain'] = result
                    elif i == 3:  # SSL
                        results['ssl_info'] = result
                    elif i == 4:  # WHOIS
                        results['whois_info'] = result
                    elif i == 5:  # GeoIP
                        results['geoip_info'] = result
                    elif i == 6:  # Threat Intel
                        results['threat_intel'] = result
                    elif i == 7:  # DOM
                        results['dom_analysis'] = result
                    elif i == 8:  # Graph features
                        results['graph_features'] = result
                    elif i == 9:  # NLP
                        results['nlp_analysis'] = result
            
            # Calculate risk score
            results['risk_score'] = self._calculate_risk_score(results)
            results['explanations'] = self._generate_explanations(results)
            
            # Ensure all datetime objects are converted to strings
            self._convert_datetime_objects_to_strings(results)
            
            return results
            
        except Exception as e:
            logger.error(f"Deep URL analysis failed: {e}")
            return {
                'url': url,
                'error': str(e),
                'warnings': ['Deep analysis failed'],
                'risk_score': 0
            }
    
    def _convert_datetime_objects_to_strings(self, data: Dict) -> None:
        """Recursively convert datetime objects to ISO format strings"""
        if not isinstance(data, dict):
            return
            
        for key, value in list(data.items()):
            if isinstance(value, datetime):
                data[key] = value.isoformat()
            elif isinstance(value, dict):
                self._convert_datetime_objects_to_strings(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        self._convert_datetime_objects_to_strings(item)
    
    def _canonicalize_url(self, url: str) -> str:
        """Canonicalize URL by normalizing components"""
        try:
            parsed = urllib.parse.urlparse(url)
            # Normalize scheme
            scheme = parsed.scheme.lower()
            # Normalize domain
            domain = parsed.netloc.lower()
            # Remove default ports
            if domain.endswith(':80') and scheme == 'http':
                domain = domain[:-3]
            elif domain.endswith(':443') and scheme == 'https':
                domain = domain[:-4]
            # Normalize path
            path = parsed.path or '/'
            if not path.endswith('/') and '.' not in path.split('/')[-1]:
                path += '/'
            # Reconstruct
            canonical = f"{scheme}://{domain}{path}"
            if parsed.query:
                canonical += f"?{parsed.query}"
            if parsed.fragment:
                canonical += f"#{parsed.fragment}"
            return canonical
        except Exception:
            return url  # Return original if canonicalization fails
    
    async def _analyze_url_heuristics(self, url: str, domain: str, path: str, query: str) -> Dict:
        """Extract URL heuristics and features"""
        try:
            # Basic URL components
            url_length = len(url)
            path_length = len(path)
            query_param_count = len(urllib.parse.parse_qs(query))
            
            # Token analysis
            tokens = re.split(r'[/\-_\.]', url)
            token_count = len(tokens)
            digit_ratio = sum(1 for c in url if c.isdigit()) / len(url) if url else 0
            
            # Subdomain analysis
            subdomains = domain.split('.')[:-2]  # Remove TLD and domain
            num_subdomains = len(subdomains)
            hyphen_count = url.count('-')
            
            # Suspicious TLDs
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.click', '.link', '.top']
            suspicious_tld = any(domain.endswith(tld) for tld in suspicious_tlds)
            
            # URL shorteners
            url_shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'buff.ly']
            url_shortener = any(shortener in domain for shortener in url_shorteners)
            
            # IP address detection
            has_ip = bool(re.match(r'^\d+\.\d+\.\d+\.\d+', domain))
            
            # HTTPS check
            is_https = url.startswith('https://')
            
            # Entropy calculation
            def calculate_entropy(s):
                if not s:
                    return 0
                import math
                freq = {}
                for char in s:
                    freq[char] = freq.get(char, 0) + 1
                entropy = 0
                for count in freq.values():
                    probability = count / len(s)
                    entropy -= probability * math.log2(probability)
                return entropy
            
            entropy = calculate_entropy(domain)
            
            return {
                'url_length': url_length,
                'path_length': path_length,
                'query_param_count': query_param_count,
                'token_count': token_count,
                'digit_ratio': round(digit_ratio, 4),
                'num_subdomains': num_subdomains,
                'hyphen_count': hyphen_count,
                'suspicious_tld': suspicious_tld,
                'url_shortener': url_shortener,
                'has_ip': has_ip,
                'is_https': is_https,
                'entropy': round(entropy, 4)
            }
        except Exception as e:
            logger.warning(f"URL heuristic analysis failed: {e}")
            return {}
    
    async def _resolve_dns(self, domain: str) -> Dict:
        """Resolve DNS records for domain"""
        try:
            cache_key = self._get_cache_key(domain, 'dns')
            cached_result = self.cache.get(cache_key)
            if cached_result:
                return cached_result
            
            # Try to resolve A records
            a_records = []
            try:
                answers = dns.resolver.resolve(domain, 'A')
                # Convert to list using the proper method
                a_records = answers.response.answer[0].to_text().split('\n')
                # Extract just the IP addresses
                a_records = [line.split()[-1] for line in a_records if line.strip()]
            except Exception:
                # Fallback to socket resolution
                try:
                    ip = socket.gethostbyname(domain)
                    a_records = [ip]
                except Exception:
                    pass
            
            # Try to resolve CNAME records
            cname_records = []
            try:
                answers = dns.resolver.resolve(domain, 'CNAME')
                # Convert to list using the proper method
                cname_records = answers.response.answer[0].to_text().split('\n')
                # Extract just the CNAME targets
                cname_records = [line.split()[-1] for line in cname_records if line.strip()]
            except Exception:
                pass
            
            result = {
                'a_records': a_records,
                'cname_records': cname_records,
                'resolution_method': 'dns' if a_records else 'socket' if a_records else 'failed'
            }
            
            self.cache.put(cache_key, result)
            return result
        except Exception as e:
            logger.warning(f"DNS resolution failed: {e}")
            return {'error': str(e)}
    
    async def _trace_redirects(self, url: str) -> List[Dict]:
        """Trace redirect chain for URL"""
        try:
            if not self.session:
                await self.initialize()
                
            redirect_chain = []
            if self.session:
                async with self.session.get(url, allow_redirects=True) as response:
                    # Get redirect history
                    for hist_resp in response.history:
                        redirect_chain.append({
                            'url': str(hist_resp.url),
                            'status_code': hist_resp.status,
                            'headers': dict(hist_resp.headers)
                        })
                    # Add final destination
                    redirect_chain.append({
                        'url': str(response.url),
                        'status_code': response.status,
                        'headers': dict(response.headers)
                    })
            return redirect_chain
        except Exception as e:
            logger.warning(f"Redirect tracing failed: {e}")
            return [{'error': str(e)}]
    
    async def _analyze_ssl_certificate(self, domain: str) -> Dict:
        """Analyze SSL certificate for domain"""
        try:
            # Only analyze HTTPS domains and check if cryptography is available
            if not domain or not HAS_CRYPTOGRAPHY:
                return {'not_available': True, 'reason': 'No cryptography library or not HTTPS domain'}
            
            cache_key = self._get_cache_key(domain, 'ssl')
            cached_result = self.cache.get(cache_key)
            if cached_result:
                return cached_result
            
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Connect and get certificate
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert_bin = ssock.getpeercert(True)
                    # Check if we have certificate data and cryptography is available
                    if cert_bin and x509 and default_backend:
                        cert = x509.load_der_x509_certificate(cert_bin, default_backend())
                    else:
                        return {'not_available': True, 'reason': 'Certificate loading failed'}
            
            # Extract certificate information
            issuer_name = "Unknown"
            subject_name = "Unknown"
            sans = []
            
            # Check if we have a valid certificate and cryptography is available
            if cert and x509 and NameOID:
                try:
                    issuer = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                    issuer_name = issuer[0].value if issuer else "Unknown"
                except Exception:
                    pass
                
                try:
                    subject = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                    subject_name = subject[0].value if subject else "Unknown"
                except Exception:
                    pass
                
                # Get Subject Alternative Names
                try:
                    if x509:
                        san_ext = cert.extensions.get_extension_for_oid(x509.OID_SUBJECT_ALTERNATIVE_NAME)
                        # Handle SAN values safely without direct iteration
                        sans = []
                        # Convert to string and parse if possible
                        san_str = str(san_ext.value)
                        # This is a simplified approach - in practice, you'd want to parse properly
                except Exception:
                    pass
            
            # Check if self-signed
            is_self_signed = issuer_name == subject_name
            
            # Validity period
            not_before = cert.not_valid_before.isoformat() if cert and hasattr(cert, 'not_valid_before') else None
            not_after = cert.not_valid_after.isoformat() if cert and hasattr(cert, 'not_valid_after') else None
            
            # Check if expired
            is_expired = False
            if cert and hasattr(cert, 'not_valid_after'):
                is_expired = cert.not_valid_after < datetime.now()
            
            # Get signature hash algorithm name safely
            signature_hash_algorithm_name = None
            if cert and hasattr(cert, 'signature_hash_algorithm') and cert.signature_hash_algorithm:
                try:
                    signature_hash_algorithm_name = cert.signature_hash_algorithm.name
                except Exception:
                    pass
            
            result = {
                'issuer': issuer_name,
                'subject': subject_name,
                'sans': sans,
                'is_self_signed': is_self_signed,
                'not_before': not_before,
                'not_after': not_after,
                'is_expired': is_expired,
                'serial_number': str(cert.serial_number) if cert else None,
                'signature_hash_algorithm': signature_hash_algorithm_name
            }
            
            self.cache.put(cache_key, result)
            return result
        except Exception as e:
            logger.warning(f"SSL certificate analysis failed: {e}")
            return {'error': str(e), 'analysis_failed': True}
    
    async def _lookup_whois(self, domain: str) -> Dict:
        """Lookup WHOIS information for domain"""
        try:
            cache_key = self._get_cache_key(domain, 'whois')
            cached_result = self.cache.get(cache_key)
            if cached_result:
                return cached_result
            
            # Extract root domain (remove subdomains)
            parts = domain.split('.')
            if len(parts) > 2:
                root_domain = '.'.join(parts[-2:])  # e.g., example.com
            else:
                root_domain = domain
            
            # Perform WHOIS lookup
            try:
                w = whois.whois(root_domain)
                
                # Calculate domain age
                creation_date = None
                if hasattr(w, 'creation_date') and w.creation_date:
                    if isinstance(w.creation_date, list):
                        creation_date = w.creation_date[0]
                    else:
                        creation_date = w.creation_date
                
                domain_age_days = None
                if creation_date:
                    domain_age_days = (datetime.now() - creation_date).days
                
                result = {
                    'registrar': getattr(w, 'registrar', 'Unknown'),
                    'creation_date': creation_date.isoformat() if creation_date else None,
                    'expiration_date': getattr(w, 'expiration_date', None),
                    'name_servers': getattr(w, 'name_servers', []),
                    'domain_age_days': domain_age_days,
                    'emails': getattr(w, 'emails', []),
                    'status': getattr(w, 'status', None)
                }
                
                self.cache.put(cache_key, result)
                return result
            except Exception as whois_error:
                logger.warning(f"WHOIS lookup failed: {whois_error}")
                return {'error': f"WHOIS lookup failed: {str(whois_error)}", 'not_available': True}
        except Exception as e:
            logger.warning(f"WHOIS analysis failed: {e}")
            return {'error': str(e), 'not_available': True}
    
    async def _lookup_geoip(self, domain: str) -> Dict:
        """Lookup GeoIP information (mock implementation)"""
        try:
            # In a real implementation, you would use a GeoIP database or service
            # For now, we'll return a mock response indicating it's not available
            return {'not_available': True, 'note': 'GeoIP lookup requires external service'}
        except Exception as e:
            logger.warning(f"GeoIP lookup failed: {e}")
            return {'error': str(e), 'not_available': True}
    
    async def _check_threat_intel(self, url: str) -> Dict:
        """Check threat intelligence sources"""
        # This would integrate with the existing threat intelligence service
        # For now, we'll return a mock response
        try:
            return {'not_implemented': True, 'note': 'Threat intel check uses existing service'}
        except Exception as e:
            logger.warning(f"Threat intelligence check failed: {e}")
            return {'error': str(e)}
    
    async def _analyze_dom_content(self, url: str) -> Dict:
        """Analyze DOM content of webpage"""
        try:
            if not self.session:
                await self.initialize()
                
            # Fetch webpage content
            if not self.session:
                return {'error': 'No session available', 'fetch_failed': True}
                
            async with self.session.get(url) as response:
                if response.status != 200:
                    return {'error': f'HTTP {response.status}', 'fetch_failed': True}
                
                content_type = response.headers.get('content-type', '')
                if 'text/html' not in content_type:
                    return {'not_html': True, 'content_type': content_type}
                
                html_content = await response.text()
            
            # Parse with BeautifulSoup
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Extract text content and redact PII
            text_content = soup.get_text()
            redacted_text = self._redact_pii(text_content)
            
            # Count forms and analyze them
            forms = soup.find_all('form')
            form_analysis = []
            login_forms = 0
            
            for form in forms:
                # Use isinstance to check if form is a Tag object
                from bs4 import Tag
                if not isinstance(form, Tag):
                    continue
                    
                form_data = {}
                
                # Safely get action attribute
                try:
                    form_data['action'] = form.get('action', '') if hasattr(form, 'get') else ''
                except Exception:
                    form_data['action'] = ''
                
                # Safely get method attribute and convert to lowercase
                try:
                    method = form.get('method', 'get') if hasattr(form, 'get') else 'get'
                    # Ensure method is a string before calling lower()
                    if isinstance(method, str):
                        form_data['method'] = method.lower()
                    else:
                        form_data['method'] = str(method).lower() if hasattr(str(method), 'lower') else 'get'
                except Exception:
                    form_data['method'] = 'get'
                
                # Safely count input elements
                try:
                    form_data['input_count'] = len(form.find_all('input')) if hasattr(form, 'find_all') else 0
                except Exception:
                    form_data['input_count'] = 0
                
                try:
                    form_data['hidden_inputs'] = len(form.find_all('input', type='hidden')) if hasattr(form, 'find_all') else 0
                except Exception:
                    form_data['hidden_inputs'] = 0
                
                try:
                    form_data['password_inputs'] = len(form.find_all('input', type='password')) if hasattr(form, 'find_all') else 0
                except Exception:
                    form_data['password_inputs'] = 0
                
                try:
                    form_data['submit_inputs'] = len(form.find_all('input', type='submit')) if hasattr(form, 'find_all') else 0
                except Exception:
                    form_data['submit_inputs'] = 0
                
                # Check if this looks like a login form
                if form_data['password_inputs'] > 0:
                    login_forms += 1
                
                form_analysis.append(form_data)
            
            # Count base64 images
            base64_images = 0
            try:
                base64_images = len(soup.find_all('img', src=re.compile(r'^data:image/.*;base64,')))
            except Exception:
                pass
            
            # NLP analysis on redacted text
            nlp_score, keywords = self.text_model.predict_text_score(redacted_text[:5000])  # Limit text length
            
            # Get title safely
            title = None
            try:
                title = soup.title.string if soup.title else None
            except Exception:
                pass
            
            return {
                'forms_count': len(forms),
                'login_forms': login_forms,
                'form_analysis': form_analysis,
                'base64_images': base64_images,
                'text_length': len(redacted_text),
                'nlp_score': int(nlp_score) if nlp_score else 0,
                'keywords': keywords[:10] if keywords else [],  # Limit keywords
                'title': title
            }
        except Exception as e:
            logger.warning(f"DOM analysis failed: {e}")
            return {'error': str(e), 'analysis_failed': True}
    
    def _redact_pii(self, text: str) -> str:
        """Redact PII from text content"""
        if not text:
            return text
        
        # Email addresses
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        text = re.sub(email_pattern, '[REDACTED_EMAIL]', text)
        
        # Phone numbers (various formats)
        phone_patterns = [
            r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
            r'\b\(\d{3}\)\s*\d{3}[-.]?\d{4}\b',
            r'\b\d{3}\s\d{3}\s\d{4}\b'
        ]
        for pattern in phone_patterns:
            text = re.sub(pattern, '[REDACTED_PHONE]', text)
        
        # Credit card numbers (simplified)
        cc_pattern = r'\b(?:\d{4}[-\s]?){3}\d{4}\b'
        text = re.sub(cc_pattern, '[REDACTED_CC]', text)
        
        # Social security numbers
        ssn_pattern = r'\b\d{3}-\d{2}-\d{4}\b'
        text = re.sub(ssn_pattern, '[REDACTED_SSN]', text)
        
        return text
    
    async def _extract_graph_features(self, domain: str) -> Dict:
        """Extract graph features for domain analysis"""
        try:
            # This would integrate with the existing graph ML analyzer
            # For now, we'll return mock data
            return {
                'not_implemented': True,
                'note': 'Graph features use existing GraphML analyzer',
                'mock_features': {
                    'domain_connections': 5,
                    'shared_infrastructure': 2,
                    'anomaly_score': 0.1
                }
            }
        except Exception as e:
            logger.warning(f"Graph feature extraction failed: {e}")
            return {'error': str(e)}
    
    async def _perform_nlp_analysis(self, url: str) -> Dict:
        """Perform NLP analysis on URL content"""
        # This is already handled in DOM analysis
        return {'handled_in_dom_analysis': True}
    
    def _calculate_risk_score(self, results: Dict) -> int:
        """Calculate overall risk score from all analysis components"""
        try:
            score = 0
            
            # URL heuristics scoring
            heuristics = results.get('url_heuristics', {})
            if heuristics:
                # High-risk indicators
                if heuristics.get('has_ip'):
                    score += 25
                if heuristics.get('suspicious_tld'):
                    score += 20
                if heuristics.get('url_shortener'):
                    score += 15
                if heuristics.get('entropy', 0) > 4:
                    score += 10
                if not heuristics.get('is_https'):
                    score += 10
                if heuristics.get('num_subdomains', 0) > 3:
                    score += 5
                if heuristics.get('url_length', 0) > 100:
                    score += 5
            
            # WHOIS scoring
            whois_info = results.get('whois_info', {})
            if whois_info and not whois_info.get('not_available'):
                domain_age = whois_info.get('domain_age_days')
                if domain_age is not None and domain_age < 30:  # Less than 30 days
                    score += 20
                elif domain_age is not None and domain_age < 180:  # Less than 6 months
                    score += 10
            
            # SSL certificate scoring
            ssl_info = results.get('ssl_info', {})
            if ssl_info and not ssl_info.get('analysis_failed'):
                if ssl_info.get('is_expired'):
                    score += 25
                if ssl_info.get('is_self_signed'):
                    score += 15
            
            # DOM analysis scoring
            dom_analysis = results.get('dom_analysis', {})
            if dom_analysis and not dom_analysis.get('analysis_failed'):
                if dom_analysis.get('login_forms', 0) > 0:
                    score += 10
                if dom_analysis.get('base64_images', 0) > 5:
                    score += 5
                if dom_analysis.get('nlp_score', 0) > 60:
                    score += min(dom_analysis['nlp_score'] // 10, 20)
            
            # Threat intelligence scoring (mock)
            threat_intel = results.get('threat_intel', {})
            if threat_intel and threat_intel.get('malicious_indicators', 0) > 0:
                score += threat_intel.get('malicious_indicators', 0)
            
            # Cap score at 100
            score = min(score, 100)
            
            return max(0, score)  # Ensure non-negative
            
        except Exception as e:
            logger.warning(f"Risk score calculation failed: {e}")
            return 0
    
    def _generate_explanations(self, results: Dict) -> List[str]:
        """Generate explanations for risk factors"""
        explanations = []
        
        # URL heuristics explanations
        heuristics = results.get('url_heuristics', {})
        if heuristics:
            if heuristics.get('has_ip'):
                explanations.append("Uses IP address instead of domain name")
            if heuristics.get('suspicious_tld'):
                explanations.append("Uses suspicious top-level domain")
            if heuristics.get('url_shortener'):
                explanations.append("Uses URL shortening service")
            if heuristics.get('entropy', 0) > 4:
                explanations.append("High domain randomness")
            if not heuristics.get('is_https'):
                explanations.append("Missing HTTPS encryption")
            if heuristics.get('num_subdomains', 0) > 3:
                explanations.append("Excessive subdomains")
            if heuristics.get('url_length', 0) > 100:
                explanations.append("Unusually long URL")
        
        # WHOIS explanations
        whois_info = results.get('whois_info', {})
        if whois_info and not whois_info.get('not_available'):
            domain_age = whois_info.get('domain_age_days')
            if domain_age is not None and domain_age < 30:
                explanations.append("Very recently registered domain")
            elif domain_age is not None and domain_age < 180:
                explanations.append("Recently registered domain")
        
        # SSL explanations
        ssl_info = results.get('ssl_info', {})
        if ssl_info and not ssl_info.get('analysis_failed'):
            if ssl_info.get('is_expired'):
                explanations.append("SSL certificate has expired")
            if ssl_info.get('is_self_signed'):
                explanations.append("Self-signed SSL certificate")
        
        # DOM explanations
        dom_analysis = results.get('dom_analysis', {})
        if dom_analysis and not dom_analysis.get('analysis_failed'):
            if dom_analysis.get('login_forms', 0) > 0:
                explanations.append("Contains login forms")
            if dom_analysis.get('base64_images', 0) > 5:
                explanations.append("Contains many base64-encoded images")
            if dom_analysis.get('nlp_score', 0) > 60:
                explanations.append("Text content shows phishing characteristics")
        
        return explanations