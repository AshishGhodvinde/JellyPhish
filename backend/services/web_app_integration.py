"""
Web App Integration Service for Omni-Channel Phishing Protection
Supports Slack, WhatsApp Web, LinkedIn, and other web applications
"""

import asyncio
import re
import logging
from typing import Dict, List, Optional, Tuple
from datetime import datetime
import json

# Import existing models and services
try:
    from models.enhanced_nlp_model import enhanced_nlp_model
    from services.advanced_content_analyzer import advanced_content_analyzer
    from services.xai_explainer import xai_explainer
except ImportError:
    # Fallback for when running as module
    from ..models.enhanced_nlp_model import enhanced_nlp_model
    from ..services.advanced_content_analyzer import advanced_content_analyzer
    from ..services.xai_explainer import xai_explainer

logger = logging.getLogger(__name__)

class WebAppIntegration:
    """Service for integrating with web applications to detect phishing in messages"""
    
    def __init__(self):
        # Web app configurations
        self.app_configs = {
            'slack': {
                'name': 'Slack',
                'message_selectors': [
                    '.c-message__body',  # Slack message body
                    '.p-rich_text_section',  # Rich text sections
                    '.c-message_kit__text'  # Message kit text
                ],
                'url_selectors': [
                    '.c-message__body a[href]',  # Links in messages
                    '.p-rich_text_section a[href]'
                ]
            },
            'whatsapp': {
                'name': 'WhatsApp Web',
                'message_selectors': [
                    '.copyable-text',  # WhatsApp message text
                    '.message-in .selectable-text',  # Incoming messages
                    '.message-out .selectable-text'  # Outgoing messages
                ],
                'url_selectors': [
                    '.copyable-text a[href]',  # Links in messages
                    '.selectable-text a[href]'
                ]
            },
            'linkedin': {
                'name': 'LinkedIn',
                'message_selectors': [
                    '.msg-s-event-listitem__body',  # LinkedIn message body
                    '.feed-shared-update-v2__description',  # Post descriptions
                    '.comment-body'  # Comment text
                ],
                'url_selectors': [
                    '.msg-s-event-listitem__body a[href]',  # Links in messages
                    '.feed-shared-update-v2__description a[href]',  # Links in posts
                    '.comment-body a[href]'  # Links in comments
                ]
            }
        }
        
        # Suspicious message patterns for web apps
        self.suspicious_patterns = {
            'urgent_language': [
                r'\b(urgent|immediate(ly)?|asap|act now|limited time)\b',
                r'\b(expiring|expires|last chance|final (notice|warning))\b'
            ],
            'verification_requests': [
                r'\b(verify|confirm|validate|authenticate)\b.*\b(account|identity|login)\b',
                r'\b(security|password|credential)s?\b.*\b(update|change|reset)\b'
            ],
            'financial_scams': [
                r'\b(winner|prize|lottery|inheritance|refund|tax)\b',
                r'\b(million|thousand).*\b(dollar|euro|pound)\b'
            ]
        }
    
    async def intercept_web_app_content(self, app_name: str, content: str) -> List[Dict]:
        """
        Intercept and analyze content from web applications
        
        Args:
            app_name: Name of the web application (slack, whatsapp, linkedin)
            content: HTML content from the web application
            
        Returns:
            List of potential phishing messages/links with analysis
        """
        try:
            config = self.app_configs.get(app_name.lower())
            if not config:
                raise ValueError(f"Unsupported web application: {app_name}")
            
            suspicious_items = []
            
            # Extract and analyze messages
            messages = self._extract_messages(config, content)
            for message in messages:
                analysis = await self.analyze_web_message(message, app_name)
                if analysis and analysis.get('risk_score', 0) > 50:
                    suspicious_items.append(analysis)
            
            # Extract and analyze URLs
            urls = self._extract_urls(config, content)
            for url in urls:
                # This would typically be done via the existing URL analysis service
                # For now, we'll just mark them for analysis
                suspicious_items.append({
                    'type': 'url',
                    'url': url,
                    'app': app_name,
                    'timestamp': datetime.now().isoformat(),
                    'needs_analysis': True
                })
            
            return suspicious_items
            
        except Exception as e:
            logger.error(f"Failed to intercept content from {app_name}: {e}")
            return []
    
    def _extract_messages(self, config: Dict, content: str) -> List[str]:
        """Extract messages from web app content using CSS selectors"""
        messages = []
        
        try:
            # In a real implementation, we would use a proper HTML parser like BeautifulSoup
            # For this demo, we'll use regex to simulate message extraction
            for selector in config.get('message_selectors', []):
                # Simplified regex-based extraction (in real implementation, use proper HTML parsing)
                pattern = rf'<[^>]*class="[^"]*{re.escape(selector.split(".")[-1])}[^"]*"[^>]*>(.*?)</[^>]*>'
                matches = re.findall(pattern, content, re.DOTALL | re.IGNORECASE)
                messages.extend(matches)
            
            # Clean up extracted messages
            cleaned_messages = []
            for message in messages:
                # Remove HTML tags
                clean_message = re.sub(r'<[^>]+>', '', message)
                # Decode HTML entities
                clean_message = re.sub(r'&amp;', '&', clean_message)
                clean_message = re.sub(r'&lt;', '<', clean_message)
                clean_message = re.sub(r'&gt;', '>', clean_message)
                clean_message = clean_message.strip()
                
                if clean_message:
                    cleaned_messages.append(clean_message)
            
            return cleaned_messages
            
        except Exception as e:
            logger.error(f"Failed to extract messages: {e}")
            return []
    
    def _extract_urls(self, config: Dict, content: str) -> List[str]:
        """Extract URLs from web app content using CSS selectors"""
        urls = []
        
        try:
            # In a real implementation, we would use a proper HTML parser
            # For this demo, we'll use regex to simulate URL extraction
            for selector in config.get('url_selectors', []):
                # Simplified regex-based extraction
                pattern = rf'<a[^>]*href="([^"]*)"[^>]*class="[^"]*{re.escape(selector.split(" ")[-1].split("[")[0].split(".")[-1])}[^"]*"[^>]*>'
                matches = re.findall(pattern, content, re.IGNORECASE)
                urls.extend(matches)
            
            # Also extract all URLs as fallback
            url_pattern = r'https?://[^\s"\'<>]+'
            all_urls = re.findall(url_pattern, content)
            urls.extend(all_urls)
            
            # Remove duplicates while preserving order
            seen = set()
            unique_urls = []
            for url in urls:
                if url not in seen:
                    seen.add(url)
                    unique_urls.append(url)
            
            return unique_urls[:50]  # Limit to 50 URLs
            
        except Exception as e:
            logger.error(f"Failed to extract URLs: {e}")
            return []
    
    async def analyze_web_message(self, message: str, app_name: str) -> Optional[Dict]:
        """
        Analyze a web app message for phishing indicators
        
        Args:
            message: Message text to analyze
            app_name: Name of the web application
            
        Returns:
            Dictionary with analysis results or None if failed
        """
        try:
            # Use enhanced NLP model for intent analysis
            intent_score, intent_features, keywords = enhanced_nlp_model.predict_phishing_intent_score(message)
            
            # Use advanced content analyzer
            content_analysis = await advanced_content_analyzer.analyze_content_comprehensive(
                message, 
                content_type='text'
            )
            
            # Calculate overall risk score
            risk_score = self._calculate_message_risk_score(intent_score, content_analysis)
            
            # Generate XAI explanation
            xai_explanation = None
            if xai_explainer:
                try:
                    xai_explanation = xai_explainer.explain_text_prediction(message)
                except Exception as e:
                    logger.warning(f"XAI explanation failed: {e}")
            
            return {
                'type': 'message',
                'app': app_name,
                'message': message[:200] + '...' if len(message) > 200 else message,
                'risk_score': risk_score,
                'intent_score': intent_score,
                'content_analysis': content_analysis,
                'xai_explanation': xai_explanation,
                'keywords': keywords,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to analyze message from {app_name}: {e}")
            return None
    
    def _calculate_message_risk_score(self, intent_score: float, content_analysis: Dict) -> int:
        """Calculate overall risk score for web app message"""
        # Start with NLP intent score (0-1, convert to 0-100)
        risk_score = intent_score * 100
        
        # Add content analysis risk factors
        if content_analysis.get('urgency_level', 0) > 0.7:
            risk_score += 20
            
        if content_analysis.get('scam_indicators', {}).get('financial_scam', False):
            risk_score += 25
            
        if content_analysis.get('scam_indicators', {}).get('account_phishing', False):
            risk_score += 30
            
        # Check for suspicious patterns in message
        suspicious_count = 0
        for pattern_category, patterns in self.suspicious_patterns.items():
            for pattern in patterns:
                if re.search(pattern, content_analysis.get('content', ''), re.IGNORECASE):
                    suspicious_count += 1
        
        risk_score += min(suspicious_count * 5, 25)
        
        # Cap at 100
        return min(100, int(risk_score))

# Global instance
web_app_integration = WebAppIntegration()