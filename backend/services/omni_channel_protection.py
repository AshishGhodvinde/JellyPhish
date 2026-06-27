"""
Omni-Channel Protection Service
Centralized detection for email clients and web applications
"""

import asyncio
import logging
from typing import Dict, List, Optional
from datetime import datetime
import json

# Import existing services
from .email_client_integration import email_client_integration
from .web_app_integration import web_app_integration

# Import URL analysis function
# We'll import this function when needed to avoid circular imports

logger = logging.getLogger(__name__)

class OmniChannelProtection:
    """Centralized service for omni-channel phishing protection"""
    
    def __init__(self):
        self.email_integration = email_client_integration
        self.web_integration = web_app_integration
        self.detections = []
        self.is_monitoring = False
    
    async def start_monitoring(self):
        """Start monitoring all channels for phishing attempts"""
        self.is_monitoring = True
        logger.info("Starting omni-channel phishing protection monitoring")
        
        # In a real implementation, this would start background tasks
        # to continuously monitor email clients and web apps
        # For now, we'll just set up the monitoring state
        
    async def stop_monitoring(self):
        """Stop monitoring all channels"""
        self.is_monitoring = False
        logger.info("Stopping omni-channel phishing protection monitoring")
    
    async def analyze_email_channel(self, provider: str, email_address: str, password: str) -> List[Dict]:
        """
        Analyze emails from a specific email client
        
        Args:
            provider: Email provider (gmail, outlook, yahoo)
            email_address: User's email address
            password: User's password or app password
            
        Returns:
            List of phishing detections
        """
        try:
            if not self.is_monitoring:
                logger.warning("Omni-channel protection is not currently monitoring")
                return []
            
            # Connect to email client
            mail = await self.email_integration.connect_to_email_client(provider, email_address, password)
            if not mail:
                logger.error(f"Failed to connect to {provider} for {email_address}")
                return []
            
            # Scan inbox for phishing
            phishing_emails = await self.email_integration.scan_inbox_for_phishing(mail)
            
            # Add to detections
            for email_analysis in phishing_emails:
                detection = {
                    'channel': 'email',
                    'provider': provider,
                    'email_address': email_address,
                    'type': 'email',
                    'analysis': email_analysis,
                    'timestamp': datetime.now().isoformat(),
                    'detection_id': f"email_{datetime.now().timestamp()}_{len(self.detections)}"
                }
                self.detections.append(detection)
            
            return phishing_emails
            
        except Exception as e:
            logger.error(f"Failed to analyze email channel {provider}: {e}")
            return []
    
    async def analyze_web_app_channel(self, app_name: str, content: str) -> List[Dict]:
        """
        Analyze content from a web application
        
        Args:
            app_name: Web application name (slack, whatsapp, linkedin)
            content: HTML content from the web application
            
        Returns:
            List of phishing detections
        """
        try:
            if not self.is_monitoring:
                logger.warning("Omni-channel protection is not currently monitoring")
                return []
            
            # Intercept and analyze content
            suspicious_items = await self.web_integration.intercept_web_app_content(app_name, content)
            
            # Analyze URLs that need analysis
            analyzed_items = []
            for item in suspicious_items:
                if item.get('needs_analysis'):
                    # Import URL analysis function locally to avoid circular imports
                    try:
                        from .api_v1 import get_real_url_analysis
                    except ImportError:
                        from ..api_v1 import get_real_url_analysis
                    
                    # Analyze URL using existing URL analysis service
                    url_analysis = get_real_url_analysis(item['url'])
                    item['url_analysis'] = url_analysis
                    item['risk_score'] = url_analysis.get('risk_score', 0)
                analyzed_items.append(item)
            
            # Add to detections
            for item in analyzed_items:
                detection = {
                    'channel': 'web_app',
                    'app_name': app_name,
                    'type': item.get('type', 'unknown'),
                    'analysis': item,
                    'timestamp': datetime.now().isoformat(),
                    'detection_id': f"web_{app_name}_{datetime.now().timestamp()}_{len(self.detections)}"
                }
                self.detections.append(detection)
            
            return analyzed_items
            
        except Exception as e:
            logger.error(f"Failed to analyze web app channel {app_name}: {e}")
            return []
    
    def get_all_detections(self, limit: int = 100) -> List[Dict]:
        """
        Get all phishing detections across all channels
        
        Args:
            limit: Maximum number of detections to return
            
        Returns:
            List of phishing detections
        """
        # Return most recent detections
        return self.detections[-limit:] if self.detections else []
    
    def get_detections_by_channel(self, channel: str) -> List[Dict]:
        """
        Get phishing detections for a specific channel
        
        Args:
            channel: Channel name (email, web_app)
            
        Returns:
            List of phishing detections for the channel
        """
        return [d for d in self.detections if d.get('channel') == channel]
    
    def get_detections_by_risk_level(self, min_risk_score: int = 70) -> List[Dict]:
        """
        Get phishing detections above a minimum risk score
        
        Args:
            min_risk_score: Minimum risk score threshold
            
        Returns:
            List of high-risk phishing detections
        """
        high_risk_detections = []
        for detection in self.detections:
            analysis = detection.get('analysis', {})
            risk_score = analysis.get('risk_score', 0)
            if risk_score >= min_risk_score:
                high_risk_detections.append(detection)
        return high_risk_detections
    
    def clear_detections(self):
        """Clear all stored detections"""
        self.detections.clear()
        logger.info("Cleared all phishing detections")

# Global instance
omni_channel_protection = OmniChannelProtection()