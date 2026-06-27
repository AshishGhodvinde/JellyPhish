"""
Advanced Content Analysis Module - Fixed Version
Implements comprehensive content/text analysis for phishing detection
"""

import re
import asyncio
import aiohttp
from typing import Dict, List, Optional, Tuple
from datetime import datetime
import logging
from email.header import decode_header
from email.utils import parseaddr
import base64
import json
import unicodedata
import asyncio

# Optional imports with fallbacks
try:
    from transformers import pipeline
    HAS_TRANSFORMERS = True
except ImportError:
    HAS_TRANSFORMERS = False
    print("Warning: transformers not available, using fallback analysis")

# Import enhanced NLP model
try:
    from ..models.enhanced_nlp_model import enhanced_nlp_model
    HAS_ENHANCED_NLP = True
except ImportError:
    enhanced_nlp_model = None
    HAS_ENHANCED_NLP = False
    print("Warning: Enhanced NLP model not available")

# Import visual CNN analyzer
try:
    from .visual_cnn_analyzer import visual_cnn_analyzer
    HAS_VISUAL_CNN = True
except ImportError:
    visual_cnn_analyzer = None
    HAS_VISUAL_CNN = False
    print("Warning: visual_cnn_analyzer not available")

# Import AI content detector
try:
    from ..models.ai_content_detector import ai_content_detector
    HAS_AI_DETECTOR = True
except ImportError:
    ai_content_detector = None
    HAS_AI_DETECTOR = False
    print("Warning: AI content detector not available")

logger = logging.getLogger(__name__)

class AdvancedContentAnalyzer:
    """Advanced content analysis with NLP and visual checks"""
    
    def __init__(self):
        # Initialize NLP models with fallback
        self.sentiment_analyzer = None
        self.emotion_analyzer = None
        self.enhanced_nlp_model = enhanced_nlp_model if HAS_ENHANCED_NLP else None
        
        # Skip transformers for now to avoid import issues
        # In production, install: pip install transformers torch
        if HAS_TRANSFORMERS:
            try:
                # Simplified sentiment analysis without specific models
                pass  # Will use fallback methods
            except Exception as e:
                logger.warning(f"Could not load NLP models: {e}")
        
        # Urgency and threat language patterns (fixed regex)
        self.urgency_patterns = {
            'high_urgency': [
                r'immediate(?:ly)?.*(?:action|response|attention)',
                r'urgent(?:ly)?.*(?:required|needed|action)',
                r'expires?.*(?:today|soon|24.*hours?)',
                r'account.*(?:suspend|block|close).*(?:today|soon)',
                r'limited.*time.*offer',
                r'act.*(?:now|immediately|fast)',
                r"don't.*(?:delay|wait)",
                r'time.*(?:sensitive|running.*out)',
                r'final.*(?:notice|warning|reminder)'
            ],
            'medium_urgency': [
                r'please.*(?:update|verify|confirm).*(?:soon|asap)',
                r'requires?.*(?:your|immediate).*attention',
                r'important.*(?:security|account).*(?:update|notice)',
                r'verification.*(?:needed|required)',
                r'action.*required.*(?:within|by)',
                r'respond.*(?:within|by).*\d+.*(?:days?|hours?)'
            ]
        }
        
        # Scam and phishing keywords
        self.scam_keywords = {
            'financial_scam': [
                'lottery', 'winner', 'prize', 'congratulations', 'jackpot',
                'inheritance', 'beneficiary', 'tax refund', 'irs refund',
                'unclaimed funds', 'million dollars', 'cash prize'
            ],
            'account_phishing': [
                'verify account', 'confirm identity', 'update payment',
                'suspend account', 'unusual activity', 'security alert',
                'login verification', 'account locked', 'access denied'
            ],
            'tech_support_scam': [
                'virus detected', 'malware found', 'computer infected',
                'microsoft support', 'apple support', 'tech support',
                'security warning', 'system compromised'
            ],
            'romance_scam': [
                'lonely', 'soulmate', 'true love', 'destiny',
                'overseas', 'military', 'deployment', 'emergency funds'
            ]
        }
        
        # Suspicious sender patterns
        self.suspicious_sender_patterns = [
            r'no-?reply@(?!.*(?:paypal|amazon|google|microsoft|apple)\.com)',
            r'(?:admin|support|service)@[^@]*\.(?:tk|ml|ga|cf|xyz)',
            r'[a-z0-9]{10,}@(?:gmail|yahoo|hotmail)\.com',
            r'.*@.*\.(?:tk|ml|ga|cf|xyz|top|click)$'
        ]
        
        # Brand names for impersonation detection
        self.legitimate_brands = {
            'paypal', 'amazon', 'microsoft', 'google', 'apple', 'facebook',
            'twitter', 'instagram', 'linkedin', 'netflix', 'spotify',
            'ebay', 'alibaba', 'visa', 'mastercard', 'american express'
        }
        
        # Known phishing kit indicators
        self.phishing_kit_indicators = [
            'phishingpage.html', 'panel.php', 'login.php?id=',
            'verification.php', 'secure-update.html', 'account-verify.php'
        ]
    
    async def analyze_content_comprehensive(self, content: str, content_type: str = 'text', 
                                          sender: Optional[str] = None, subject: Optional[str] = None) -> Dict:
        """
        Comprehensive content analysis including NLP, sentiment, and pattern detection
        """
        results = {
            'content_type': content_type,
            'timestamp': datetime.now().isoformat(),
            'text_analysis': {},
            'sentiment_analysis': {},
            'urgency_analysis': {},
            'scam_detection': {},
            'sender_analysis': {},
            'obfuscation_analysis': {},
            'visual_analysis': {},
            'risk_score': 0,
            'risk_factors': [],
            'explanations': []
        }
        
        try:
            # Text-based analysis
            if content and content_type in ['text', 'email', 'webpage']:
                results['text_analysis'] = await self._analyze_text_content(content)
                results['sentiment_analysis'] = await self._analyze_sentiment(content)
                results['urgency_analysis'] = self._analyze_urgency_language(content)
                results['scam_detection'] = self._detect_scam_patterns(content)
                results['obfuscation_analysis'] = self._detect_text_obfuscation(content)
                
                # AI-generated content detection
                if HAS_AI_DETECTOR and ai_content_detector:
                    ai_analysis = ai_content_detector.detect_ai_generated_content(content)
                    results['ai_content_analysis'] = ai_analysis
                
                # Enhanced intent-aware analysis
                if HAS_ENHANCED_NLP and self.enhanced_nlp_model:
                    try:
                        intent_score, intent_features, intent_keywords = self.enhanced_nlp_model.predict_phishing_intent_score(content)
                        results['intent_analysis'] = {
                            'phishing_intent_score': intent_score,
                            'intent_features': intent_features,
                            'intent_keywords': intent_keywords,
                            'explanations': self.enhanced_nlp_model.get_model_explanation(content, intent_score, intent_features)
                        }
                    except Exception as e:
                        logger.warning(f"Enhanced intent analysis failed: {e}")
            
            # Sender analysis for emails
            if sender and content_type == 'email':
                results['sender_analysis'] = self._analyze_sender(sender, subject, content)
            
            # Visual analysis for webpages
            if content_type == 'webpage':
                results['visual_analysis'] = await self._analyze_visual_elements(content)
            
            # Calculate overall content risk
            risk_analysis = self._calculate_content_risk(results)
            results.update(risk_analysis)
            
        except Exception as e:
            logger.error(f"Content analysis failed: {e}")
            results['error'] = str(e)
            results['risk_score'] = 30  # Default medium-low risk on error
            
        return results
    
    async def _analyze_text_content(self, content: str) -> Dict:
        """Analyze text content for linguistic patterns"""
        analysis = {
            'word_count': len(content.split()),
            'character_count': len(content),
            'sentence_count': len(re.findall(r'[.!?]+', content)),
            'avg_word_length': 0,
            'readability_score': 0,
            'language_indicators': {},
            'suspicious_patterns': []
        }
        
        words = content.split()
        if words:
            analysis['avg_word_length'] = sum(len(word) for word in words) / len(words)
        
        # Check for non-English content (potential translation artifacts)
        non_ascii_ratio = sum(1 for char in content if ord(char) > 127) / len(content) if content else 0
        if non_ascii_ratio > 0.1:
            analysis['language_indicators']['high_non_ascii'] = non_ascii_ratio
            analysis['suspicious_patterns'].append('potential_translation_artifacts')
        
        # Check for excessive punctuation (often used in scams)
        punct_ratio = sum(1 for char in content if char in '!?.,;:') / len(content) if content else 0
        if punct_ratio > 0.05:
            analysis['suspicious_patterns'].append('excessive_punctuation')
        
        # Check for ALL CAPS text (common in scams)
        caps_words = [w for w in words if w.isupper() and len(w) > 2]
        if len(caps_words) > 3:
            analysis['suspicious_patterns'].append('excessive_caps')
        
        return analysis
    
    async def _analyze_sentiment(self, content: str) -> Dict:
        """Analyze sentiment and emotional tone"""
        sentiment_result = {
            'sentiment': 'neutral',
            'confidence': 0.0,
            'emotion': 'neutral',
            'emotion_confidence': 0.0,
            'suspicious_emotional_patterns': []
        }
        
        if not self.sentiment_analyzer or not content:
            return sentiment_result
        
        try:
            # Sentiment analysis
            sentiment = self.sentiment_analyzer(content[:512])  # Limit to 512 chars
            if sentiment:
                sentiment_result['sentiment'] = sentiment[0]['label'].lower()
                sentiment_result['confidence'] = sentiment[0]['score']
            
            # Detect suspicious emotional manipulation
            if sentiment_result['sentiment'] == 'negative' and sentiment_result['confidence'] > 0.8:
                sentiment_result['suspicious_emotional_patterns'].append('highly_negative_tone')
            
        except Exception as e:
            logger.error(f"Sentiment analysis failed: {e}")
        
        return sentiment_result
    
    def _analyze_urgency_language(self, content: str) -> Dict:
        """Analyze urgency and pressure tactics"""
        analysis = {
            'urgency_level': 'low',
            'urgency_indicators': [],
            'pressure_tactics': [],
            'time_pressure_detected': False
        }
        
        content_lower = content.lower()
        
        # Check for high urgency patterns
        high_urgency_count = 0
        for pattern in self.urgency_patterns['high_urgency']:
            matches = re.findall(pattern, content_lower, re.IGNORECASE)
            if matches:
                high_urgency_count += len(matches)
                analysis['urgency_indicators'].extend(matches)
        
        # Check for medium urgency patterns
        medium_urgency_count = 0
        for pattern in self.urgency_patterns['medium_urgency']:
            matches = re.findall(pattern, content_lower, re.IGNORECASE)
            if matches:
                medium_urgency_count += len(matches)
                analysis['urgency_indicators'].extend(matches)
        
        # Determine urgency level
        if high_urgency_count >= 2:
            analysis['urgency_level'] = 'high'
        elif high_urgency_count >= 1 or medium_urgency_count >= 2:
            analysis['urgency_level'] = 'medium'
        
        # Check for time pressure tactics
        time_patterns = [
            r'\d+.*(?:hours?|minutes?|days?).*(?:left|remaining)',
            r'expires?.*(?:today|tonight|soon)',
            r'limited.*time',
            r'hurry.*(?:up|now)',
            r"don't.*(?:miss|wait|delay)"
        ]
        
        for pattern in time_patterns:
            if re.search(pattern, content_lower):
                analysis['time_pressure_detected'] = True
                analysis['pressure_tactics'].append('time_pressure')
                break
        
        return analysis
    
    def _detect_scam_patterns(self, content: str) -> Dict:
        """Detect various scam patterns in content"""
        detection = {
            'scam_types_detected': [],
            'scam_indicators': [],
            'confidence_scores': {},
            'suspicious_phrases': []
        }
        
        content_lower = content.lower()
        
        # Check each scam category
        for scam_type, keywords in self.scam_keywords.items():
            matches = []
            for keyword in keywords:
                if keyword in content_lower:
                    matches.append(keyword)
            
            if matches:
                detection['scam_types_detected'].append(scam_type)
                detection['scam_indicators'].extend(matches)
                detection['confidence_scores'][scam_type] = len(matches) / len(keywords)
        
        # Check for monetary amounts (common in financial scams)
        money_patterns = [
            r'\$\d{1,3}(?:,\d{3})*(?:\.\d{2})?',
            r'\d{1,3}(?:,\d{3})*\s*(?:dollars?|usd|pounds?|euros?)',
            r'(?:million|billion|thousand).*(?:dollars?|usd|pounds?|euros?)'
        ]
        
        for pattern in money_patterns:
            matches = re.findall(pattern, content_lower)
            if matches:
                detection['suspicious_phrases'].extend(matches)
                if 'financial_scam' not in detection['scam_types_detected']:
                    detection['scam_types_detected'].append('financial_scam')
        
        return detection
    
    def _analyze_sender(self, sender: str, subject: Optional[str] = None, content: Optional[str] = None) -> Dict:
        """Analyze sender information for spoofing and mismatch"""
        analysis = {
            'sender_email': sender,
            'display_name': '',
            'domain_mismatch': False,
            'suspicious_patterns': [],
            'spoofing_indicators': [],
            'reputation_flags': []
        }
        
        try:
            # Parse sender email and display name
            display_name, email = parseaddr(sender)
            analysis['display_name'] = display_name
            analysis['sender_email'] = email
            
            # Check for suspicious sender patterns
            for pattern in self.suspicious_sender_patterns:
                if re.match(pattern, email.lower()):
                    analysis['suspicious_patterns'].append(pattern)
            
            # Check for domain/brand mismatch
            if display_name and content:
                display_lower = display_name.lower()
                email_lower = email.lower()
                
                for brand in self.legitimate_brands:
                    if brand in display_lower and brand not in email_lower:
                        analysis['domain_mismatch'] = True
                        analysis['spoofing_indicators'].append(f'claims_to_be_{brand}_but_different_domain')
            
            # Check for suspicious domain patterns
            domain = email.split('@')[1] if '@' in email else ''
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top']
            if any(domain.endswith(tld) for tld in suspicious_tlds):
                analysis['reputation_flags'].append('suspicious_tld')
            
        except Exception as e:
            logger.error(f"Sender analysis failed: {e}")
            analysis['error'] = str(e)
        
        return analysis
    
    def _detect_text_obfuscation(self, content: str) -> Dict:
        """Detect text obfuscation techniques"""
        obfuscation = {
            'obfuscation_detected': False,
            'techniques_used': [],
            'suspicious_characters': [],
            'encoding_issues': []
        }
        
        # Check for zero-width characters
        zero_width_chars = ['\u200b', '\u200c', '\u200d', '\ufeff']
        for char in zero_width_chars:
            if char in content:
                obfuscation['obfuscation_detected'] = True
                obfuscation['techniques_used'].append('zero_width_characters')
                break
        
        # Check for homoglyph characters
        suspicious_chars = []
        for char in content:
            if unicodedata.category(char) in ['Mn', 'Me'] or ord(char) > 127:
                if char not in [' ', '\n', '\t'] and not char.isalnum():
                    suspicious_chars.append(char)
        
        if len(suspicious_chars) > 5:
            obfuscation['obfuscation_detected'] = True
            obfuscation['techniques_used'].append('suspicious_unicode')
            obfuscation['suspicious_characters'] = suspicious_chars[:10]
        
        # Check for excessive spaces (space padding obfuscation)
        if re.search(r' {5,}', content):
            obfuscation['obfuscation_detected'] = True
            obfuscation['techniques_used'].append('space_padding')
        
        return obfuscation
    
    async def _analyze_visual_elements(self, html_content: str) -> Dict:
        """Analyze visual elements for brand impersonation"""
        visual_analysis = {
            'logo_similarity': {},
            'layout_analysis': {},
            'color_scheme': {},
            'form_analysis': {},
            'suspicious_elements': []
        }
        
        try:
            # Use advanced CNN-based visual analysis if available
            if HAS_VISUAL_CNN and visual_cnn_analyzer:
                # Run advanced visual analysis
                visual_results = await visual_cnn_analyzer.analyze_visual_content(html_content)
                visual_analysis = visual_results.get('visual_analysis', visual_analysis)
            else:
                # Fallback to existing heuristic-based analysis
                # Extract forms
                forms = re.findall(r'<form[^>]*>(.*?)</form>', html_content, re.DOTALL | re.IGNORECASE)
                if forms:
                    visual_analysis['form_analysis'] = {
                        'form_count': len(forms),
                        'has_login_form': any('password' in form.lower() for form in forms),
                        'has_credit_card_form': any('card' in form.lower() or 'cvv' in form.lower() for form in forms),
                        'suspicious_action_urls': []
                    }
                    
                    # Check for suspicious form actions
                    action_patterns = re.findall(r'action=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
                    for action in action_patterns:
                        if any(indicator in action.lower() for indicator in self.phishing_kit_indicators):
                            visual_analysis['form_analysis']['suspicious_action_urls'].append(action)
                
                # Check for brand impersonation indicators
                brand_indicators = []
                for brand in self.legitimate_brands:
                    if brand in html_content.lower():
                        brand_indicators.append(brand)
                
                if brand_indicators:
                    visual_analysis['logo_similarity']['potential_brands'] = brand_indicators
                
                # Check for suspicious JavaScript
                scripts = re.findall(r'<script[^>]*>(.*?)</script>', html_content, re.DOTALL | re.IGNORECASE)
                if scripts:
                    for script in scripts:
                        if any(suspicious in script.lower() for suspicious in ['eval(', 'unescape(', 'fromcharcode']):
                            visual_analysis['suspicious_elements'].append('obfuscated_javascript')
                        if 'keylogger' in script.lower() or 'capture' in script.lower():
                            visual_analysis['suspicious_elements'].append('potential_keylogger')
            
        except Exception as e:
            logger.error(f"Visual analysis failed: {e}")
            visual_analysis['error'] = str(e)
        
        return visual_analysis
    
    def _calculate_content_risk(self, results: Dict) -> Dict:
        """Calculate comprehensive content risk score"""
        risk_score = 0
        risk_factors = []
        explanations = []
        
        # Text analysis factors
        text_analysis = results.get('text_analysis', {})
        if 'excessive_caps' in text_analysis.get('suspicious_patterns', []):
            risk_score += 10
            risk_factors.append('excessive_caps')
            explanations.append('Contains excessive capital letters (common in scams)')
        
        # Sentiment analysis factors
        sentiment = results.get('sentiment_analysis', {})
        if 'fear_inducing_content' in sentiment.get('suspicious_emotional_patterns', []):
            risk_score += 20
            risk_factors.append('fear_tactics')
            explanations.append('Uses fear-inducing language to manipulate emotions')
        
        # Urgency analysis factors
        urgency = results.get('urgency_analysis', {})
        if urgency.get('urgency_level') == 'high':
            risk_score += 25
            risk_factors.append('high_urgency')
            explanations.append('Contains high-urgency language and pressure tactics')
        elif urgency.get('urgency_level') == 'medium':
            risk_score += 15
            risk_factors.append('medium_urgency')
            explanations.append('Contains moderate urgency language')
        
        # Scam detection factors
        scam_detection = results.get('scam_detection', {})
        scam_types = scam_detection.get('scam_types_detected', [])
        if scam_types:
            risk_score += min(len(scam_types) * 15, 40)
            risk_factors.extend(scam_types)
            explanations.append(f'Contains patterns from {len(scam_types)} scam categories')
        
        # Sender analysis factors
        sender = results.get('sender_analysis', {})
        if sender.get('domain_mismatch'):
            risk_score += 30
            risk_factors.append('sender_spoofing')
            explanations.append('Sender domain does not match claimed brand')
        
        if sender.get('suspicious_patterns'):
            risk_score += 15
            risk_factors.append('suspicious_sender')
            explanations.append('Sender email matches suspicious patterns')
        
        # Obfuscation detection factors
        obfuscation = results.get('obfuscation_analysis', {})
        if obfuscation.get('obfuscation_detected'):
            risk_score += 20
            risk_factors.append('text_obfuscation')
            explanations.append('Text obfuscation techniques detected')
        
        # Visual analysis factors
        visual = results.get('visual_analysis', {})
        if visual.get('suspicious_elements'):
            risk_score += min(len(visual['suspicious_elements']) * 10, 25)
            risk_factors.extend(visual['suspicious_elements'])
            explanations.append('Suspicious visual elements detected')
        
        # AI-generated content factors
        ai_analysis = results.get('ai_content_analysis', {})
        ai_probability = ai_analysis.get('ai_generated_probability', 0.0)
        phishing_risk = ai_analysis.get('phishing_risk_score', 0.0)
        
        if ai_probability > 0.7:
            ai_risk = int(ai_probability * 25)  # Up to 25 points for high AI probability
            risk_score += ai_risk
            risk_factors.append('ai_generated_content')
            explanations.append(f'Content is {ai_probability:.1%} likely to be AI-generated, commonly used in sophisticated phishing')
        
        if phishing_risk > 50:
            phishing_risk_points = min(int(phishing_risk / 4), 20)  # Up to 20 points
            risk_score += phishing_risk_points
            risk_factors.append('ai_detected_phishing')
            explanations.append(f'AI analysis indicates high phishing risk ({phishing_risk}/100)')
        
        # Enhanced intent analysis factors
        intent_analysis = results.get('intent_analysis', {})
        intent_score = intent_analysis.get('phishing_intent_score', 0.0)
        
        if intent_score > 0.7:
            intent_risk = int(intent_score * 30)  # Up to 30 points for high intent score
            risk_score += intent_risk
            risk_factors.append('high_phishing_intent')
            explanations.append(f'High phishing intent detected ({intent_score:.2f} score)')
        elif intent_score > 0.5:
            intent_risk = int(intent_score * 20)  # Up to 20 points
            risk_score += intent_risk
            risk_factors.append('moderate_phishing_intent')
            explanations.append(f'Moderate phishing intent detected ({intent_score:.2f} score)')
        
        # Cap at 100
        risk_score = min(risk_score, 100)
        
        return {
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'explanations': explanations
        }

# Global instance
advanced_content_analyzer = AdvancedContentAnalyzer()