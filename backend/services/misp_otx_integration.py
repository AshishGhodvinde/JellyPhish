"""
MISP and AlienVault OTX Integration for JellyPhish
Implements threat intelligence integration with MISP and AlienVault OTX platforms
"""

import asyncio
import json
import logging
import hashlib
from typing import Dict, List, Optional
from datetime import datetime
import os
import requests
from urllib.parse import urljoin, urlparse

# Try to import PyMISP (optional dependency)
try:
    from pymisp import PyMISP, MISPEvent, MISPObject
    HAS_PYMISP = True
except ImportError:
    HAS_PYMISP = False
    PyMISP = None
    MISPEvent = None
    MISPObject = None

logger = logging.getLogger(__name__)

class MISPOTXIntegration:
    """Integration with MISP and AlienVault OTX threat intelligence platforms"""
    
    def __init__(self):
        # MISP configuration
        self.misp_url = os.getenv('MISP_URL')
        self.misp_key = os.getenv('MISP_KEY')
        self.misp_verify_ssl = os.getenv('MISP_VERIFY_SSL', 'True').lower() == 'true'
        
        # OTX configuration
        self.otx_api_key = os.getenv('OTX_API_KEY')
        self.otx_api_url = "https://otx.alienvault.com/api/v1"
        
        # Cache configuration
        self.cache = {}
        self.cache_timeout = 3600  # 1 hour
        
        # Initialize MISP connection if credentials are available
        self.misp = None
        if HAS_PYMISP and self.misp_url and self.misp_key:
            try:
                if PyMISP is not None:
                    self.misp = PyMISP(self.misp_url, self.misp_key, ssl=self.misp_verify_ssl)
                    logger.info("MISP connection initialized successfully")
                else:
                    self.misp = None
            except Exception as e:
                logger.error(f"Failed to initialize MISP connection: {e}")
                self.misp = None
        else:
            logger.warning("MISP credentials not configured or PyMISP not available")
    
    async def check_url_against_threat_intel(self, url: str) -> Dict:
        """
        Check URL against multiple threat intelligence sources including MISP and OTX
        
        Args:
            url: URL to check
            
        Returns:
            Dict containing threat intelligence results
        """
        results = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'sources': {},
            'indicators_of_compromise': [],
            'threat_level': 'unknown',
            'confidence': 0.0,
            'explanations': []
        }
        
        try:
            # Parse URL components
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            ip_address = None  # Would need DNS resolution to get this
            
            # Run checks in parallel
            tasks = [
                self._check_misp_indicators(url, domain),
                self._check_otx_indicators(url, domain),
                self._check_additional_ti_sources(url, domain)
            ]
            
            misp_result, otx_result, additional_result = await asyncio.gather(
                *tasks, return_exceptions=True
            )
            
            # Process MISP results
            if not isinstance(misp_result, Exception) and isinstance(misp_result, dict):
                results['sources']['misp'] = misp_result
                if misp_result.get('found', False):
                    results['threat_level'] = self._determine_threat_level(misp_result.get('attributes', []))
                    results['confidence'] = max(results['confidence'], misp_result.get('confidence', 0.0))
                    results['explanations'].append("Indicator found in MISP")
                    results['indicators_of_compromise'].extend(misp_result.get('attributes', []))
            
            # Process OTX results
            if not isinstance(otx_result, Exception) and isinstance(otx_result, dict):
                results['sources']['otx'] = otx_result
                if otx_result.get('pulse_count', 0) > 0:
                    threat_level = 'high' if otx_result.get('pulse_count', 0) > 5 else 'medium'
                    results['threat_level'] = self._max_threat_level(results['threat_level'], threat_level)
                    results['confidence'] = max(results['confidence'], otx_result.get('confidence', 0.0))
                    results['explanations'].append(f"Found in {otx_result.get('pulse_count')} OTX pulses")
                    results['indicators_of_compromise'].extend(otx_result.get('pulses', []))
            
            # Process additional sources
            if not isinstance(additional_result, Exception) and isinstance(additional_result, dict):
                results['sources'].update(additional_result.get('sources', {}))
                results['indicators_of_compromise'].extend(additional_result.get('indicators', []))
                
                # Update threat level and confidence
                if additional_result.get('threat_level'):
                    results['threat_level'] = self._max_threat_level(
                        results['threat_level'], 
                        additional_result['threat_level']
                    )
                if additional_result.get('confidence'):
                    results['confidence'] = max(results['confidence'], additional_result['confidence'])
                
                results['explanations'].extend(additional_result.get('explanations', []))
            
            # Ensure threat level is set
            if results['threat_level'] == 'unknown' and results['confidence'] > 0:
                results['threat_level'] = self._confidence_to_threat_level(results['confidence'])
            
        except Exception as e:
            logger.error(f"Error in MISP/OTX threat intelligence check: {e}")
            results['error'] = str(e)
        
        return results
    
    async def _check_misp_indicators(self, url: str, domain: str) -> Optional[Dict]:
        """
        Check indicators against MISP
        
        Args:
            url: Full URL
            domain: Domain part of URL
            
        Returns:
            Dict containing MISP results
        """
        if not self.misp or not HAS_PYMISP:
            return {'found': False, 'confidence': 0.0}
        
        try:
            # Check cache first
            cache_key = f"misp_{hashlib.md5(url.encode()).hexdigest()}"
            if cache_key in self.cache:
                cached_result, timestamp = self.cache[cache_key]
                if (datetime.now().timestamp() - timestamp) < self.cache_timeout:
                    logger.info(f"Using cached MISP result for {url}")
                    return cached_result
            
            # Search for indicators in MISP
            # This is a simplified search - in practice, you might want to search more specifically
            if hasattr(self.misp, 'search'):
                search_results = self.misp.search(
                    controller='attributes',
                    value=url,
                    type_attribute=['url', 'domain', 'hostname', 'ip-dst']
                )
                
                if search_results and 'Attribute' in search_results:
                    attributes = search_results['Attribute']
                    if attributes:
                        result = {
                            'found': True,
                            'count': len(attributes),
                            'attributes': attributes,
                            'confidence': min(len(attributes) * 0.2, 1.0),  # Max confidence 1.0
                            'timestamp': datetime.now().isoformat()
                        }
                        
                        # Cache the result
                        self.cache[cache_key] = (result, datetime.now().timestamp())
                        return result
            
            # Also check domain
            if hasattr(self.misp, 'search'):
                domain_results = self.misp.search(
                    controller='attributes',
                    value=domain,
                    type_attribute=['domain', 'hostname']
                )
                
                if domain_results and 'Attribute' in domain_results:
                    attributes = domain_results['Attribute']
                    if attributes:
                        result = {
                            'found': True,
                            'count': len(attributes),
                            'attributes': attributes,
                            'confidence': min(len(attributes) * 0.15, 0.8),  # Slightly lower confidence for domain
                            'timestamp': datetime.now().isoformat()
                        }
                        
                        # Cache the result
                        self.cache[cache_key] = (result, datetime.now().timestamp())
                        return result
            
            # Not found
            result = {'found': False, 'confidence': 0.0}
            self.cache[cache_key] = (result, datetime.now().timestamp())
            return result
            
        except Exception as e:
            logger.error(f"MISP check failed for {url}: {e}")
            return {'found': False, 'error': str(e), 'confidence': 0.0}
    
    async def _check_otx_indicators(self, url: str, domain: str) -> Optional[Dict]:
        """
        Check indicators against AlienVault OTX
        
        Args:
            url: Full URL
            domain: Domain part of URL
            
        Returns:
            Dict containing OTX results
        """
        if not self.otx_api_key:
            return {'pulse_count': 0, 'confidence': 0.0}
        
        try:
            # Check cache first
            cache_key = f"otx_{hashlib.md5(url.encode()).hexdigest()}"
            if cache_key in self.cache:
                cached_result, timestamp = self.cache[cache_key]
                if (datetime.now().timestamp() - timestamp) < self.cache_timeout:
                    logger.info(f"Using cached OTX result for {url}")
                    return cached_result
            
            headers = {
                'X-OTX-API-KEY': self.otx_api_key,
                'User-Agent': 'JellyPhish/1.0'
            }
            
            # Check URL indicator
            url_endpoint = f"{self.otx_api_url}/indicators/url/{url}"
            try:
                response = requests.get(url_endpoint, headers=headers, timeout=10)
                if response.status_code == 200:
                    url_data = response.json()
                    pulse_count = url_data.get('pulse_info', {}).get('count', 0)
                    pulses = url_data.get('pulse_info', {}).get('pulses', [])
                    
                    if pulse_count > 0:
                        result = {
                            'pulse_count': pulse_count,
                            'pulses': pulses,
                            'confidence': min(pulse_count * 0.25, 1.0),
                            'timestamp': datetime.now().isoformat()
                        }
                        
                        # Cache the result
                        self.cache[cache_key] = (result, datetime.now().timestamp())
                        return result
            except Exception as e:
                logger.warning(f"OTX URL check failed for {url}: {e}")
            
            # Check domain indicator
            domain_endpoint = f"{self.otx_api_url}/indicators/domain/{domain}"
            try:
                response = requests.get(domain_endpoint, headers=headers, timeout=10)
                if response.status_code == 200:
                    domain_data = response.json()
                    pulse_count = domain_data.get('pulse_info', {}).get('count', 0)
                    pulses = domain_data.get('pulse_info', {}).get('pulses', [])
                    
                    if pulse_count > 0:
                        result = {
                            'pulse_count': pulse_count,
                            'pulses': pulses,
                            'confidence': min(pulse_count * 0.2, 0.9),  # Slightly lower for domain
                            'timestamp': datetime.now().isoformat()
                        }
                        
                        # Cache the result
                        self.cache[cache_key] = (result, datetime.now().timestamp())
                        return result
            except Exception as e:
                logger.warning(f"OTX domain check failed for {domain}: {e}")
            
            # Not found
            result = {'pulse_count': 0, 'confidence': 0.0}
            self.cache[cache_key] = (result, datetime.now().timestamp())
            return result
            
        except Exception as e:
            logger.error(f"OTX check failed for {url}: {e}")
            return {'pulse_count': 0, 'error': str(e), 'confidence': 0.0}
    
    async def _check_additional_ti_sources(self, url: str, domain: str) -> Dict:
        """
        Check additional threat intelligence sources
        
        Args:
            url: Full URL
            domain: Domain part of URL
            
        Returns:
            Dict containing additional TI results
        """
        results = {
            'sources': {},
            'indicators': [],
            'threat_level': 'unknown',
            'confidence': 0.0,
            'explanations': []
        }
        
        try:
            # This would integrate with other TI sources like:
            # - Emerging Threats
            # - Spamhaus
            # - Cisco Talos
            # - IBM X-Force
            # For now, we'll return mock data to demonstrate the structure
            
            # Mock integration with additional sources
            mock_indicators = []
            
            # Check if URL matches known phishing patterns
            phishing_patterns = [
                'login.', 'secure.', 'verify.', 'update.', 'account.',
                '.tk/', '.ml/', '.ga/', '.cf/', 
                'bit.ly/', 'tinyurl.com/'
            ]
            
            confidence = 0.0
            if any(pattern in url.lower() for pattern in phishing_patterns):
                mock_indicators.append({
                    'type': 'url_pattern',
                    'value': url,
                    'source': 'pattern_matching',
                    'confidence': 0.6
                })
                confidence = 0.6
                results['threat_level'] = 'medium'
                results['explanations'].append("URL matches known phishing patterns")
            
            results['sources']['pattern_matching'] = {
                'indicators_found': len(mock_indicators),
                'confidence': confidence
            }
            results['indicators'] = mock_indicators
            results['confidence'] = confidence
            
        except Exception as e:
            logger.error(f"Additional TI sources check failed: {e}")
            results['error'] = str(e)
        
        return results
    
    def _determine_threat_level(self, attributes: List[Dict]) -> str:
        """
        Determine threat level based on MISP attributes
        
        Args:
            attributes: List of MISP attributes
            
        Returns:
            Threat level string
        """
        if not attributes:
            return 'unknown'
        
        # Count high-confidence indicators
        high_confidence_count = 0
        for attr in attributes:
            if attr.get('to_ids', False) and attr.get('category') in ['Network activity', 'Payload delivery']:
                high_confidence_count += 1
        
        if high_confidence_count > 3:
            return 'high'
        elif high_confidence_count > 0:
            return 'medium'
        elif len(attributes) > 5:
            return 'low'
        else:
            return 'unknown'
    
    def _max_threat_level(self, current: str, new: str) -> str:
        """
        Return the higher threat level between two levels
        
        Args:
            current: Current threat level
            new: New threat level
            
        Returns:
            Higher threat level
        """
        levels = ['unknown', 'low', 'medium', 'high']
        current_idx = levels.index(current) if current in levels else 0
        new_idx = levels.index(new) if new in levels else 0
        return levels[max(current_idx, new_idx)]
    
    def _confidence_to_threat_level(self, confidence: float) -> str:
        """
        Convert confidence score to threat level
        
        Args:
            confidence: Confidence score (0.0 to 1.0)
            
        Returns:
            Threat level string
        """
        if confidence >= 0.8:
            return 'high'
        elif confidence >= 0.5:
            return 'medium'
        elif confidence >= 0.2:
            return 'low'
        else:
            return 'unknown'
    
    async def submit_ioc_to_misp(self, ioc_data: Dict) -> Optional[Dict]:
        """
        Submit an Indicator of Compromise to MISP
        
        Args:
            ioc_data: Dict containing IOC information
            
        Returns:
            Dict containing submission results
        """
        if not self.misp or not HAS_PYMISP:
            return {'success': False, 'error': 'MISP not configured'}
        
        try:
            # Create a new MISP event
            if MISPEvent is None:
                return {'success': False, 'error': 'MISPEvent not available'}
            
            event = MISPEvent()
            event.info = ioc_data.get('info', 'JellyPhish IOC Submission')
            event.distribution = 0  # Your organisation only
            event.threat_level_id = 2  # Medium
            event.analysis = 1  # Ongoing
            
            # Add tags
            tags = ioc_data.get('tags', ['jellyphish', 'phishing'])
            for tag in tags:
                if hasattr(event, 'add_tag'):
                    event.add_tag(tag)
            
            # Create the event
            if hasattr(self.misp, 'add_event'):
                event = self.misp.add_event(event)
                event_id = event.id
                
                # Add attributes
                attributes = ioc_data.get('attributes', [])
                for attr in attributes:
                    if hasattr(self.misp, 'add_named_attribute'):
                        self.misp.add_named_attribute(
                            event_id, 
                            attr['type'], 
                            attr['value'], 
                            category=attr.get('category', 'Network activity'),
                            to_ids=attr.get('to_ids', True),
                            comment=attr.get('comment', '')
                        )
                
                return {
                    'success': True,
                    'event_id': event_id,
                    'message': f'IOC submitted successfully as event {event_id}'
                }
            
            return {'success': False, 'error': 'MISP methods not available'}
            
        except Exception as e:
            logger.error(f"Failed to submit IOC to MISP: {e}")
            return {'success': False, 'error': str(e)}

# Global instance
misp_otx_integration = MISPOTXIntegration()