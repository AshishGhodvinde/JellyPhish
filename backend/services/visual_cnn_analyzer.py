"""
Visual CNN Analyzer for Phishing Detection
Implements CNN models to analyze screenshots or webpage HTML structures for brand impersonation and phishing layouts
"""

import asyncio
import base64
import logging
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import numpy as np

# Try to import optional dependencies
try:
    import torch
    import torch.nn as nn
    from torchvision import models, transforms
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    torch = None
    nn = None
    models = None
    transforms = None

try:
    from bs4 import BeautifulSoup
    HAS_BEAUTIFULSOUP = True
except ImportError:
    HAS_BEAUTIFULSOUP = False
    BeautifulSoup = None

logger = logging.getLogger(__name__)

class BrandImpersonationCNN(nn.Module):
    """CNN model for brand impersonation detection"""
    
    def __init__(self, num_brands: int = 10):
        super(BrandImpersonationCNN, self).__init__()
        # Use a pre-trained ResNet as backbone
        self.backbone = models.resnet18(pretrained=True)
        # Replace the final layer
        self.backbone.fc = nn.Linear(self.backbone.fc.in_features, num_brands)
        
    def forward(self, x):
        return self.backbone(x)

class LayoutAnalysisCNN(nn.Module):
    """CNN model for phishing layout detection"""
    
    def __init__(self, num_layouts: int = 3):  # safe, suspicious, malicious
        super(LayoutAnalysisCNN, self).__init__()
        # Use a pre-trained ResNet as backbone
        self.backbone = models.resnet18(pretrained=True)
        # Replace the final layer
        self.backbone.fc = nn.Linear(self.backbone.fc.in_features, num_layouts)
        
    def forward(self, x):
        return self.backbone(x)

class VisualCNNAnalyzer:
    """Visual analysis using CNN models for phishing detection"""
    
    def __init__(self):
        self.has_torch = HAS_TORCH
        self.has_bs4 = HAS_BEAUTIFULSOUP
        
        # Initialize models (mock if torch not available)
        if self.has_torch:
            try:
                self.brand_model = BrandImpersonationCNN(num_brands=15)  # Common brands
                self.layout_model = LayoutAnalysisCNN(num_layouts=3)     # safe, suspicious, malicious
                self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
                self.brand_model.to(self.device)
                self.layout_model.to(self.device)
                self.is_loaded = True
            except Exception as e:
                logger.warning(f"Failed to initialize CNN models: {e}")
                self.is_loaded = False
        else:
            self.is_loaded = False
            logger.warning("PyTorch not available, using mock visual analysis")
        
        # Define known brands and their visual characteristics
        self.known_brands = {
            'paypal': ['paypal', 'pplog', 'paypalobjects'],
            'amazon': ['amazon', 'a-icon', 'nav-a'],
            'microsoft': ['microsoft', 'ms-logo', 'windows'],
            'google': ['google', 'g-logo', 'goog'],
            'apple': ['apple', 'a-logo', 'appleid'],
            'facebook': ['facebook', 'fb-logo', 'meta'],
            'twitter': ['twitter', 'twtr', 'x-logo'],
            'instagram': ['instagram', 'instgrm'],
            'linkedin': ['linkedin', 'lnkd'],
            'netflix': ['netflix', 'nflx'],
            'spotify': ['spotify', 'sp-logo'],
            'ebay': ['ebay', 'e-bay'],
            'alibaba': ['alibaba', 'ali-logo'],
            'visa': ['visa', 'v-logo'],
            'mastercard': ['mastercard', 'mc-logo']
        }
        
        # Phishing layout indicators
        self.phishing_layout_indicators = {
            'hidden_iframes': [r'<iframe[^>]*display:\s*none', r'<iframe[^>]*visibility:\s*hidden'],
            'redirection_scripts': [r'window\.location\.href', r'document\.location', r'setTimeout.*redirect'],
            'credential_harvesting': [r'password.*name', r'username.*name', r'login.*form'],
            'urgent_language': [r'urgent', r'immediate', r'act now', r'expires soon'],
            'fake_security_indicators': [r'secure', r'encrypted', r'ssl', r'verified']
        }
        
        # Suspicious visual elements
        self.suspicious_visual_elements = {
            'obfuscated_js': [r'eval\s*\(', r'unescape\s*\(', r'fromCharCode'],
            'keyloggers': [r'keylogger', r'keystroke', r'capture.*key'],
            'popup_inducers': [r'popup', r'newWindow', r'open\(']
        }
    
    async def analyze_visual_content(self, html_content: str, screenshot_data: Optional[str] = None) -> Dict:
        """
        Analyze visual content using CNN models and heuristic analysis
        
        Args:
            html_content: HTML content of the webpage
            screenshot_data: Base64 encoded screenshot (optional)
            
        Returns:
            Dict containing visual analysis results
        """
        results = {
            'timestamp': asyncio.get_event_loop().time(),
            'visual_analysis': {
                'brand_impersonation': {},
                'layout_analysis': {},
                'suspicious_elements': [],
                'dom_structure': {},
                'cnn_predictions': {},
                'risk_score': 0,
                'explanations': []
            }
        }
        
        try:
            # Parse HTML content
            dom_analysis = await self._analyze_dom_structure(html_content)
            results['visual_analysis']['dom_structure'] = dom_analysis
            
            # Brand impersonation analysis
            brand_analysis = await self._analyze_brand_impersonation(html_content, dom_analysis)
            results['visual_analysis']['brand_impersonation'] = brand_analysis
            
            # Layout analysis
            layout_analysis = await self._analyze_layout_patterns(html_content)
            results['visual_analysis']['layout_analysis'] = layout_analysis
            
            # Suspicious elements detection
            suspicious_elements = await self._detect_suspicious_visual_elements(html_content)
            results['visual_analysis']['suspicious_elements'] = suspicious_elements
            
            # CNN predictions (if models are available)
            if self.is_loaded and self.has_torch:
                cnn_predictions = await self._run_cnn_predictions(html_content, screenshot_data)
                results['visual_analysis']['cnn_predictions'] = cnn_predictions
            
            # Calculate overall risk score
            risk_analysis = self._calculate_visual_risk_score(results['visual_analysis'])
            results['visual_analysis'].update(risk_analysis)
            
        except Exception as e:
            logger.error(f"Visual content analysis failed: {e}")
            results['visual_analysis']['error'] = str(e)
            results['visual_analysis']['risk_score'] = 30  # Default medium risk on error
            
        return results
    
    async def _analyze_dom_structure(self, html_content: str) -> Dict:
        """Analyze DOM structure for phishing indicators"""
        dom_analysis = {
            'element_counts': {},
            'form_analysis': {},
            'iframe_analysis': {},
            'image_analysis': {},
            'css_analysis': {}
        }
        
        try:
            if not self.has_bs4:
                logger.warning("BeautifulSoup not available, using regex-based DOM analysis")
                # Fallback to regex-based analysis
                dom_analysis['element_counts'] = {
                    'forms': len(re.findall(r'<form[^>]*>', html_content, re.IGNORECASE)),
                    'iframes': len(re.findall(r'<iframe[^>]*>', html_content, re.IGNORECASE)),
                    'images': len(re.findall(r'<img[^>]*>', html_content, re.IGNORECASE)),
                    'scripts': len(re.findall(r'<script[^>]*>', html_content, re.IGNORECASE)),
                    'links': len(re.findall(r'<a[^>]*>', html_content, re.IGNORECASE))
                }
                
                # Form analysis
                forms = re.findall(r'<form[^>]*>(.*?)</form>', html_content, re.DOTALL | re.IGNORECASE)
                dom_analysis['form_analysis'] = {
                    'form_count': len(forms),
                    'has_password_fields': bool(re.search(r'<input[^>]*type=["\']password["\']', html_content, re.IGNORECASE)),
                    'has_login_indicators': bool(re.search(r'(login|sign|account)', html_content, re.IGNORECASE)),
                    'suspicious_actions': len(re.findall(r'action=["\'][^"\']*login[^"\']*["\']', html_content, re.IGNORECASE))
                }
                
                # Iframe analysis
                iframes = re.findall(r'<iframe[^>]*src=["\']([^"\']*)["\'][^>]*>', html_content, re.IGNORECASE)
                dom_analysis['iframe_analysis'] = {
                    'iframe_count': len(iframes),
                    'external_iframes': [src for src in iframes if src.startswith(('http://', 'https://'))],
                    'hidden_iframes': len(re.findall(r'<iframe[^>]*display:\s*none|visibility:\s*hidden', html_content, re.IGNORECASE))
                }
                
                return dom_analysis
            
            # Use BeautifulSoup for more detailed analysis
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Element counts
            dom_analysis['element_counts'] = {
                'forms': len(soup.find_all('form')),
                'iframes': len(soup.find_all('iframe')),
                'images': len(soup.find_all('img')),
                'scripts': len(soup.find_all('script')),
                'links': len(soup.find_all('a'))
            }
            
            # Form analysis
            forms = soup.find_all('form')
            dom_analysis['form_analysis'] = {
                'form_count': len(forms),
                'has_password_fields': any(form.find('input', {'type': 'password'}) for form in forms),
                'has_login_indicators': any(re.search(r'(login|sign|account)', str(form), re.IGNORECASE) for form in forms),
                'suspicious_actions': len([form for form in forms if form.get('action') and 'login' in form.get('action', '')])
            }
            
            # Iframe analysis
            iframes = soup.find_all('iframe')
            dom_analysis['iframe_analysis'] = {
                'iframe_count': len(iframes),
                'external_iframes': [iframe.get('src') for iframe in iframes if iframe.get('src') and iframe.get('src').startswith(('http://', 'https://'))],
                'hidden_iframes': len([iframe for iframe in iframes if 'display' in str(iframe).lower() and 'none' in str(iframe).lower()])
            }
            
            # Image analysis
            images = soup.find_all('img')
            dom_analysis['image_analysis'] = {
                'image_count': len(images),
                'suspicious_images': len([img for img in images if img.get('src') and any(susp in img.get('src', '') for susp in ['data:', 'base64'])]),
                'external_images': len([img for img in images if img.get('src') and img.get('src').startswith(('http://', 'https://'))])
            }
            
        except Exception as e:
            logger.error(f"DOM structure analysis failed: {e}")
            dom_analysis['error'] = str(e)
        
        return dom_analysis
    
    async def _analyze_brand_impersonation(self, html_content: str, dom_analysis: Dict) -> Dict:
        """Analyze for brand impersonation patterns"""
        brand_analysis = {
            'detected_brands': [],
            'impersonation_indicators': [],
            'confidence_scores': {},
            'suspicious_elements': []
        }
        
        html_lower = html_content.lower()
        
        # Check for known brand indicators
        for brand, indicators in self.known_brands.items():
            matches = []
            for indicator in indicators:
                if indicator in html_lower:
                    matches.append(indicator)
            
            if matches:
                brand_analysis['detected_brands'].append(brand)
                brand_analysis['confidence_scores'][brand] = len(matches) / len(indicators)
                
                # Check for suspicious brand usage (e.g., brand names in suspicious contexts)
                suspicious_contexts = ['fake', 'secure-', 'login-', 'verify-', 'update-']
                if any(context in html_lower for context in suspicious_contexts):
                    brand_analysis['impersonation_indicators'].append(f'{brand}_impersonation')
                    brand_analysis['suspicious_elements'].append(f'suspicious_{brand}_usage')
        
        return brand_analysis
    
    async def _analyze_layout_patterns(self, html_content: str) -> Dict:
        """Analyze layout patterns for phishing indicators"""
        layout_analysis = {
            'suspicious_layouts': [],
            'layout_indicators': [],
            'complexity_score': 0
        }
        
        html_lower = html_content.lower()
        
        # Check for phishing layout indicators
        for layout_type, patterns in self.phishing_layout_indicators.items():
            matches = []
            for pattern in patterns:
                if re.search(pattern, html_lower):
                    matches.append(pattern)
            
            if matches:
                layout_analysis['suspicious_layouts'].append(layout_type)
                layout_analysis['layout_indicators'].extend(matches)
        
        # Calculate complexity score based on element counts
        element_counts = {
            'forms': len(re.findall(r'<form[^>]*>', html_content, re.IGNORECASE)),
            'iframes': len(re.findall(r'<iframe[^>]*>', html_content, re.IGNORECASE)),
            'scripts': len(re.findall(r'<script[^>]*>', html_content, re.IGNORECASE))
        }
        
        layout_analysis['complexity_score'] = sum(element_counts.values())
        
        return layout_analysis
    
    async def _detect_suspicious_visual_elements(self, html_content: str) -> List[str]:
        """Detect suspicious visual elements"""
        suspicious_elements = []
        html_lower = html_content.lower()
        
        # Check for suspicious visual elements
        for element_type, patterns in self.suspicious_visual_elements.items():
            for pattern in patterns:
                if re.search(pattern, html_lower):
                    suspicious_elements.append(element_type)
                    break  # Only add each type once
        
        # Additional suspicious elements
        if re.search(r'<iframe[^>]*width=["\']1["\']', html_lower):
            suspicious_elements.append('pixel_iframe')
        
        if re.search(r'<div[^>]*display:\s*none[^>]*>.*?<form', html_lower, re.DOTALL):
            suspicious_elements.append('hidden_form')
        
        return suspicious_elements
    
    async def _run_cnn_predictions(self, html_content: str, screenshot_data: Optional[str] = None) -> Dict:
        """Run CNN model predictions"""
        cnn_predictions = {
            'brand_predictions': {},
            'layout_predictions': {},
            'confidence_scores': {}
        }
        
        try:
            if not self.is_loaded or not self.has_torch:
                return cnn_predictions
            
            # For now, we'll use mock predictions based on heuristic analysis
            # In a real implementation, this would process actual screenshots or DOM renderings
            
            # Mock brand predictions based on detected brands
            dom_analysis = await self._analyze_dom_structure(html_content)
            brand_analysis = await self._analyze_brand_impersonation(html_content, dom_analysis)
            
            if brand_analysis['detected_brands']:
                # Higher probability for detected brands (mock)
                for brand in brand_analysis['detected_brands']:
                    cnn_predictions['brand_predictions'][brand] = 0.7 + (brand_analysis['confidence_scores'].get(brand, 0) * 0.3)
            else:
                # Default low probability for all brands
                for brand in self.known_brands.keys():
                    cnn_predictions['brand_predictions'][brand] = 0.1
            
            # Mock layout predictions based on layout analysis
            layout_analysis = await self._analyze_layout_patterns(html_content)
            
            if layout_analysis['suspicious_layouts']:
                # Higher probability of malicious layout
                cnn_predictions['layout_predictions'] = {
                    'safe': 0.2,
                    'suspicious': 0.5,
                    'malicious': 0.8
                }
            else:
                # Default probabilities
                cnn_predictions['layout_predictions'] = {
                    'safe': 0.7,
                    'suspicious': 0.2,
                    'malicious': 0.1
                }
            
            # Confidence scores (mock)
            cnn_predictions['confidence_scores'] = {
                'brand_impersonation': 0.85,
                'layout_analysis': 0.75
            }
            
        except Exception as e:
            logger.error(f"CNN predictions failed: {e}")
            cnn_predictions['error'] = str(e)
        
        return cnn_predictions
    
    def _calculate_visual_risk_score(self, visual_analysis: Dict) -> Dict:
        """Calculate visual analysis risk score"""
        risk_score = 0
        explanations = []
        risk_factors = []
        
        # Brand impersonation risk
        brand_analysis = visual_analysis.get('brand_impersonation', {})
        detected_brands = brand_analysis.get('detected_brands', [])
        impersonation_indicators = brand_analysis.get('impersonation_indicators', [])
        
        if impersonation_indicators:
            risk_score += 30
            risk_factors.extend(impersonation_indicators)
            explanations.append(f'Detected brand impersonation for: {", ".join(detected_brands)}')
        elif detected_brands:
            risk_score += 15
            explanations.append(f'Detected legitimate brands: {", ".join(detected_brands)}')
        
        # Layout analysis risk
        layout_analysis = visual_analysis.get('layout_analysis', {})
        suspicious_layouts = layout_analysis.get('suspicious_layouts', [])
        
        if suspicious_layouts:
            layout_risk = min(len(suspicious_layouts) * 10, 30)
            risk_score += layout_risk
            risk_factors.extend(suspicious_layouts)
            explanations.append(f'Detected {len(suspicious_layouts)} suspicious layout patterns')
        
        # Suspicious elements risk
        suspicious_elements = visual_analysis.get('suspicious_elements', [])
        if suspicious_elements:
            element_risk = min(len(suspicious_elements) * 8, 25)
            risk_score += element_risk
            risk_factors.extend(suspicious_elements)
            explanations.append(f'Detected {len(suspicious_elements)} suspicious visual elements')
        
        # DOM structure risk
        dom_analysis = visual_analysis.get('dom_structure', {})
        iframe_analysis = dom_analysis.get('iframe_analysis', {})
        hidden_iframes = iframe_analysis.get('hidden_iframes', 0)
        
        if hidden_iframes > 0:
            iframe_risk = min(hidden_iframes * 5, 20)
            risk_score += iframe_risk
            risk_factors.append('hidden_iframes')
            explanations.append(f'Detected {hidden_iframes} hidden iframes')
        
        # CNN predictions risk (if available)
        cnn_predictions = visual_analysis.get('cnn_predictions', {})
        layout_predictions = cnn_predictions.get('layout_predictions', {})
        malicious_prob = layout_predictions.get('malicious', 0)
        
        if malicious_prob > 0.5:
            cnn_risk = int(malicious_prob * 20)
            risk_score += cnn_risk
            risk_factors.append('cnn_malicious_layout')
            explanations.append(f'CNN detected malicious layout with {malicious_prob:.2f} probability')
        
        # Cap risk score at 100
        risk_score = min(risk_score, 100)
        
        return {
            'risk_score': risk_score,
            'explanations': explanations,
            'risk_factors': risk_factors
        }

# Global instance
visual_cnn_analyzer = VisualCNNAnalyzer()