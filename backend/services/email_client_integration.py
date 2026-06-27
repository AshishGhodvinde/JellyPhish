"""
Email Client Integration Service for Omni-Channel Phishing Protection
Supports Gmail, Outlook, and other email clients via IMAP/SMTP protocols
"""

import asyncio
import imaplib
import email
import re
import logging
from typing import Dict, List, Optional, Tuple
from datetime import datetime
import base64
from email.header import decode_header

# Optional import for HTML to text conversion
try:
    import html2text
    HAS_HTML2TEXT = True
except ImportError:
    html2text = None
    HAS_HTML2TEXT = False
    print("Warning: html2text not available, HTML emails will not be converted to text")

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

class EmailClientIntegration:
    """Service for integrating with email clients to detect phishing in emails"""
    
    def __init__(self):
        # Supported email providers and their IMAP settings
        self.imap_configs = {
            'gmail': {
                'host': 'imap.gmail.com',
                'port': 993,
                'ssl': True
            },
            'outlook': {
                'host': 'outlook.office365.com',
                'port': 993,
                'ssl': True
            },
            'yahoo': {
                'host': 'imap.mail.yahoo.com',
                'port': 993,
                'ssl': True
            }
        }
        
        # Suspicious email patterns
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
    
    async def connect_to_email_client(self, provider: str, email_address: str, password: str) -> Optional[imaplib.IMAP4_SSL]:
        """
        Connect to an email client using IMAP
        
        Args:
            provider: Email provider (gmail, outlook, yahoo)
            email_address: User's email address
            password: User's password or app password
            
        Returns:
            IMAP4_SSL connection object or None if failed
        """
        try:
            config = self.imap_configs.get(provider.lower())
            if not config:
                raise ValueError(f"Unsupported email provider: {provider}")
            
            # Create IMAP connection
            if config['ssl']:
                mail = imaplib.IMAP4_SSL(config['host'], config['port'])
            else:
                mail = imaplib.IMAP4(config['host'], config['port'])
            
            # Login
            mail.login(email_address, password)
            logger.info(f"Successfully connected to {provider} for {email_address}")
            return mail  # type: ignore
            
        except Exception as e:
            logger.error(f"Failed to connect to {provider} for {email_address}: {e}")
            return None
    
    async def scan_inbox_for_phishing(self, mail: imaplib.IMAP4_SSL, 
                                    folder: str = 'INBOX', 
                                    max_emails: int = 50) -> List[Dict]:
        """
        Scan email inbox for potential phishing emails
        
        Args:
            mail: IMAP connection object
            folder: Email folder to scan (default: INBOX)
            max_emails: Maximum number of emails to scan
            
        Returns:
            List of potential phishing emails with analysis
        """
        try:
            # Select folder
            mail.select(folder)
            
            # Search for recent emails (last 7 days)
            status, messages = mail.search(None, 'UNSEEN')
            if status != 'OK':
                raise Exception("Failed to search emails")
            
            # Get email IDs
            email_ids = messages[0].split()
            email_ids = email_ids[-max_emails:] if len(email_ids) > max_emails else email_ids
            
            phishing_emails = []
            
            # Process each email
            for email_id in email_ids:
                try:
                    # Fetch email
                    status, msg_data = mail.fetch(email_id, '(RFC822)')
                    if status != 'OK' or not msg_data or not msg_data[0] or len(msg_data[0]) < 2:
                        continue
                    
                    # Parse email
                    email_body = msg_data[0][1]
                    if isinstance(email_body, bytes):
                        email_message = email.message_from_bytes(email_body)
                    else:
                        email_message = email.message_from_string(str(email_body))
                    
                    # Analyze email for phishing
                    analysis = await self.analyze_email(email_message)
                    if analysis and analysis.get('risk_score', 0) > 50:
                        phishing_emails.append(analysis)
                        
                except Exception as e:
                    logger.warning(f"Failed to process email {email_id}: {e}")
                    continue
            
            return phishing_emails
            
        except Exception as e:
            logger.error(f"Failed to scan inbox: {e}")
            return []
    
    async def analyze_email(self, email_message) -> Optional[Dict]:
        """
        Analyze an email for phishing indicators
        
        Args:
            email_message: Parsed email message object
            
        Returns:
            Dictionary with analysis results or None if failed
        """
        try:
            # Extract email components
            subject = self._decode_header(email_message.get('Subject', ''))
            sender = email_message.get('From', '')
            date = email_message.get('Date', '')
            
            # Extract body content
            body_text, body_html = self._extract_email_body(email_message)
            
            # Combine text for analysis
            full_content = f"{subject}\n{body_text}"
            
            # Use enhanced NLP model for intent analysis
            intent_score, intent_features, keywords = enhanced_nlp_model.predict_phishing_intent_score(full_content)
            
            # Use advanced content analyzer
            content_analysis = await advanced_content_analyzer.analyze_content_comprehensive(
                full_content, 
                content_type='email',
                sender=sender
            )
            
            # Calculate overall risk score
            risk_score = self._calculate_email_risk_score(intent_score, content_analysis)
            
            # Generate XAI explanation
            xai_explanation = None
            if xai_explainer:
                try:
                    xai_explanation = xai_explainer.explain_text_prediction(full_content)
                except Exception as e:
                    logger.warning(f"XAI explanation failed: {e}")
            
            return {
                'email_id': email_message.get('Message-ID', ''),
                'subject': subject,
                'sender': sender,
                'date': date,
                'risk_score': risk_score,
                'intent_score': intent_score,
                'content_analysis': content_analysis,
                'xai_explanation': xai_explanation,
                'keywords': keywords,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to analyze email: {e}")
            return None
    
    def _decode_header(self, header: str) -> str:
        """Decode email header that may contain encoded characters"""
        try:
            decoded_parts = decode_header(header)
            decoded_string = ''
            for part, encoding in decoded_parts:
                if isinstance(part, bytes):
                    if encoding:
                        decoded_string += part.decode(encoding)
                    else:
                        decoded_string += part.decode('utf-8', errors='ignore')
                else:
                    decoded_string += part
            return decoded_string
        except Exception as e:
            logger.warning(f"Failed to decode header: {e}")
            return header
    
    def _extract_email_body(self, email_message) -> Tuple[str, str]:
        """Extract text and HTML body from email message"""
        text_body = ''
        html_body = ''
        
        try:
            if email_message.is_multipart():
                for part in email_message.walk():
                    content_type = part.get_content_type()
                    content_disposition = str(part.get("Content-Disposition"))
                    
                    # Skip attachments
                    if "attachment" in content_disposition:
                        continue
                    
                    try:
                        body = part.get_payload(decode=True)
                        if body:
                            body = body.decode('utf-8', errors='ignore')
                            
                            if content_type == "text/plain":
                                text_body += body
                            elif content_type == "text/html":
                                html_body += body
                    except Exception as e:
                        logger.warning(f"Failed to decode email part: {e}")
                        continue
            else:
                # Single part email
                content_type = email_message.get_content_type()
                body = email_message.get_payload(decode=True)
                if body:
                    body = body.decode('utf-8', errors='ignore')
                    if content_type == "text/plain":
                        text_body = body
                    elif content_type == "text/html":
                        html_body = body
            
            # Convert HTML to text if needed
            if html_body and not text_body and HAS_HTML2TEXT:
                try:
                    h = html2text.HTML2Text()
                    h.ignore_links = True
                    text_body = h.handle(html_body)
                except Exception as e:
                    logger.warning(f"Failed to convert HTML to text: {e}")
            
            return text_body.strip(), html_body.strip()
            
        except Exception as e:
            logger.error(f"Failed to extract email body: {e}")
            return '', ''
    
    def _calculate_email_risk_score(self, intent_score: float, content_analysis: Dict) -> int:
        """Calculate overall risk score for email"""
        # Start with NLP intent score (0-1, convert to 0-100)
        risk_score = intent_score * 100
        
        # Add content analysis risk factors
        if content_analysis.get('urgency_level', 0) > 0.7:
            risk_score += 20
            
        if content_analysis.get('scam_indicators', {}).get('financial_scam', False):
            risk_score += 25
            
        if content_analysis.get('scam_indicators', {}).get('account_phishing', False):
            risk_score += 30
            
        if content_analysis.get('sender_suspicious', False):
            risk_score += 20
            
        # Check for suspicious patterns in subject/body
        suspicious_count = 0
        for pattern_category, patterns in self.suspicious_patterns.items():
            for pattern in patterns:
                if re.search(pattern, content_analysis.get('content', ''), re.IGNORECASE):
                    suspicious_count += 1
        
        risk_score += min(suspicious_count * 5, 25)
        
        # Cap at 100
        return min(100, int(risk_score))

# Global instance
email_client_integration = EmailClientIntegration()