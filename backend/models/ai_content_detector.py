"""
AI-Generated Content Detector for Phishing Detection
Implements a classifier to detect AI-generated phishing content using embeddings from LLMs
"""

import logging
import pickle
import os
import re
from typing import Dict, List, Tuple, Optional
import numpy as np

# Try to import optional dependencies
try:
    from sentence_transformers import SentenceTransformer
    HAS_SENTENCE_TRANSFORMERS = True
except ImportError:
    HAS_SENTENCE_TRANSFORMERS = False
    SentenceTransformer = None

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics import classification_report
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    RandomForestClassifier = None
    TfidfVectorizer = None

try:
    import torch
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    torch = None

logger = logging.getLogger(__name__)

class AIContentDetector:
    """
    AI-generated content detector for identifying AI-created phishing content
    """
    
    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize AI content detector
        
        Args:
            model_path: Path to saved model files
        """
        base_path = model_path or os.path.join(
            os.path.dirname(__file__), '..', '..', 'ml_models', 'ai_content_detector.pkl'
        )
        
        self.classifier_path = base_path.replace('.pkl', '_classifier.pkl')
        self.embedder_path = base_path.replace('.pkl', '_embedder')
        if not HAS_SENTENCE_TRANSFORMERS:
            self.embedder_path += '.pkl'
        
        self.classifier = None
        self.embedder = None
        self.is_loaded = False
        self.feature_extractor = None
        
        # Features that are indicative of AI-generated content
        self.ai_indicators = {
            'overly_formal': [
                'as a matter of fact', 'it is important to note', 'in conclusion',
                'furthermore', 'additionally', 'moreover', 'nevertheless'
            ],
            'generic_phrasing': [
                'in today\'s world', 'in the current landscape', 'at this time',
                'moving forward', 'going forward', 'in this day and age'
            ],
            'redundancy': [
                'very unique', 'past history', 'future plans', 'completely finished'
            ],
            'template_patterns': [
                'click here', 'learn more', 'read more', 'get started',
                'sign up now', 'limited time', 'act now'
            ]
        }
        
        # Try to load model on initialization
        if os.path.exists(self.classifier_path):
            self.load_model()
        else:
            logger.warning(f"AI content detector model files not found. Using fallback analysis.")
    
    def load_model(self):
        """
        Load trained AI content classifier and embedder
        """
        try:
            # Load classifier
            with open(self.classifier_path, 'rb') as f:
                self.classifier = pickle.load(f)
            
            # Load embedder
            if HAS_SENTENCE_TRANSFORMERS and SentenceTransformer is not None and os.path.exists(self.embedder_path):
                self.embedder = SentenceTransformer(self.embedder_path)
            elif HAS_SKLEARN and os.path.exists(self.embedder_path):
                with open(self.embedder_path, 'rb') as f:
                    self.embedder = pickle.load(f)
            else:
                logger.warning("No suitable embedder found for AI content detector")
                return
            
            self.is_loaded = True
            logger.info(f"Successfully loaded AI content detector from {self.classifier_path}")
            
        except Exception as e:
            logger.error(f"Failed to load AI content detector: {e}")
            self.is_loaded = False
    
    def detect_ai_generated_content(self, text: str) -> Dict:
        """
        Detect if content is AI-generated and assess phishing risk
        
        Args:
            text: Input text to analyze
            
        Returns:
            Dict containing AI detection results and phishing risk assessment
        """
        results = {
            'text_length': len(text),
            'ai_generated_probability': 0.0,
            'phishing_risk_score': 0.0,
            'ai_indicators_found': [],
            'phishing_indicators': [],
            'confidence': 0.0,
            'explanations': []
        }
        
        try:
            if self.is_loaded and self.classifier is not None and self.embedder is not None:
                # Use trained model for prediction
                ai_prob, phishing_score, indicators = self._model_prediction(text)
                results['ai_generated_probability'] = ai_prob
                results['phishing_risk_score'] = phishing_score
                results['ai_indicators_found'] = indicators
                results['confidence'] = 0.85  # Model-based confidence
            else:
                # Use heuristic-based analysis
                ai_analysis = self._heuristic_analysis(text)
                results.update(ai_analysis)
                results['confidence'] = 0.65  # Heuristic-based confidence
            
            # Generate explanations
            results['explanations'] = self._generate_explanations(results)
            
        except Exception as e:
            logger.error(f"Error in AI content detection: {e}")
            results['error'] = str(e)
            results['confidence'] = 0.0
        
        return results
    
    def _model_prediction(self, text: str) -> Tuple[float, float, List[str]]:
        """
        Use trained model for AI content and phishing detection
        
        Args:
            text: Input text
            
        Returns:
            Tuple of (ai_probability, phishing_score, indicators)
        """
        # Extract features
        features = None
        if HAS_SENTENCE_TRANSFORMERS and self.embedder is not None and hasattr(self.embedder, 'encode'):
            features = self.embedder.encode([text])
        elif HAS_SKLEARN and self.embedder is not None and hasattr(self.embedder, 'transform'):
            features = self.embedder.transform([text]).toarray()
        else:
            raise Exception("No suitable embedder available")
        
        # Get AI generation probability
        if self.classifier is not None and hasattr(self.classifier, 'predict_proba'):
            ai_prob = self.classifier.predict_proba(features)[0]
            # Return probability of AI-generated class (class 1)
            ai_probability = ai_prob[1] if len(ai_prob) > 1 else ai_prob[0]
        elif self.classifier is not None:
            # Binary prediction fallback
            pred = self.classifier.predict(features)[0]
            ai_probability = 0.85 if pred else 0.15
        else:
            raise Exception("No suitable classifier available")
        
        # Extract AI indicators using heuristic method for interpretability
        _, indicators = self._extract_ai_indicators(text)
        
        # Calculate phishing risk based on AI detection and content analysis
        phishing_score = self._calculate_phishing_risk(text, ai_probability)
        
        return float(ai_probability), float(phishing_score), indicators
    
    def _heuristic_analysis(self, text: str) -> Dict:
        """
        Heuristic-based AI content and phishing detection
        
        Args:
            text: Input text to analyze
            
        Returns:
            Dict containing analysis results
        """
        # Extract AI indicators
        ai_score, ai_indicators = self._extract_ai_indicators(text)
        
        # Calculate phishing risk
        phishing_score = self._calculate_phishing_risk(text, ai_score)
        
        return {
            'ai_generated_probability': float(ai_score),
            'phishing_risk_score': float(phishing_score),
            'ai_indicators_found': ai_indicators
        }
    
    def _extract_ai_indicators(self, text: str) -> Tuple[float, List[str]]:
        """
        Extract indicators of AI-generated content
        
        Args:
            text: Input text
            
        Returns:
            Tuple of (ai_score, found_indicators)
        """
        text_lower = text.lower()
        found_indicators = []
        indicator_count = 0
        
        # Check for AI indicators
        for category, indicators in self.ai_indicators.items():
            for indicator in indicators:
                if indicator in text_lower:
                    found_indicators.append(f"{category}: {indicator}")
                    indicator_count += 1
        
        # Check for other AI characteristics
        # 1. Unusual sentence length consistency
        sentences = re.split(r'[.!?]+', text)
        sentence_lengths = [len(s.strip()) for s in sentences if s.strip()]
        if len(sentence_lengths) > 3:
            avg_length = np.mean(sentence_lengths)
            std_length = np.std(sentence_lengths)
            # Low standard deviation might indicate AI-generated content
            if std_length < avg_length * 0.3:
                found_indicators.append("consistent_sentence_length")
                indicator_count += 1
        
        # 2. Overuse of certain transition words
        transition_words = ['however', 'therefore', 'furthermore', 'additionally', 'moreover']
        transition_count = sum(1 for word in transition_words if word in text_lower)
        if transition_count > 3:
            found_indicators.append("excessive_transitions")
            indicator_count += 1
        
        # 3. Lack of personal pronouns (AI often avoids "I", "we", "you")
        personal_pronouns = ['i', 'we', 'you', 'our', 'us']
        pronoun_count = sum(1 for pronoun in personal_pronouns if pronoun in text_lower)
        if pronoun_count < 2 and len(text.split()) > 50:
            found_indicators.append("lack_of_pronouns")
            indicator_count += 1
        
        # Calculate AI score (0.0 to 1.0)
        # Base score on number of indicators found, normalized
        max_indicators = 20  # Adjust based on expected maximum
        ai_score = min(indicator_count / max_indicators, 1.0)
        
        # Boost score if multiple categories of indicators are found
        unique_categories = len(set(indicator.split(':')[0] for indicator in found_indicators))
        if unique_categories >= 3:
            ai_score = min(ai_score * 1.5, 1.0)
        
        return ai_score, found_indicators
    
    def _calculate_phishing_risk(self, text: str, ai_probability: float) -> float:
        """
        Calculate phishing risk score based on text content and AI probability
        
        Args:
            text: Input text
            ai_probability: Probability that content is AI-generated
            
        Returns:
            Phishing risk score (0.0 to 100.0)
        """
        text_lower = text.lower()
        risk_score = 0.0
        
        # Base risk from AI probability (AI-generated content is more likely to be malicious)
        risk_score += ai_probability * 30
        
        # Phishing-specific indicators
        phishing_keywords = {
            'urgency': ['urgent', 'immediately', 'act now', 'expires today', 'limited time'],
            'security': ['verify', 'confirm', 'validate', 'authenticate', 'security alert'],
            'account': ['suspended', 'blocked', 'frozen', 'restricted', 'locked'],
            'action': ['click here', 'update now', 'login here', 'download', 'install'],
            'incentive': ['winner', 'congratulations', 'prize', 'reward', 'free money'],
            'threat': ['consequences', 'legal action', 'penalty', 'fine', 'lawsuit'],
            'financial': ['refund', 'payment', 'tax', 'invoice', 'billing', 'bank'],
            'personal': ['ssn', 'social security', 'credit card', 'password', 'pin']
        }
        
        total_matches = 0
        for category, keywords in phishing_keywords.items():
            for keyword in keywords:
                if keyword in text_lower:
                    total_matches += 1
        
        # Add risk based on phishing keywords
        risk_score += min(total_matches * 8, 40)
        
        # Text characteristics that increase risk
        # Excessive punctuation
        exclamation_count = text.count('!')
        if exclamation_count > 3:
            risk_score += min(exclamation_count * 3, 15)
        
        # ALL CAPS words (shouting)
        caps_words = len(re.findall(r'\b[A-Z]{3,}\b', text))
        if caps_words > 2:
            risk_score += min(caps_words * 3, 15)
        
        # URLs in text with suspicious keywords
        url_pattern = r'https?://\S+'
        urls_found = re.findall(url_pattern, text)
        if urls_found and total_matches > 0:
            risk_score += 20
        
        # Email addresses requesting action
        if re.search(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', text) and total_matches > 0:
            risk_score += 15
        
        # Cap at 100
        risk_score = min(risk_score, 100.0)
        
        return risk_score
    
    def _generate_explanations(self, results: Dict) -> List[str]:
        """
        Generate human-readable explanations for the analysis results
        
        Args:
            results: Analysis results
            
        Returns:
            List of explanation strings
        """
        explanations = []
        
        ai_prob = results.get('ai_generated_probability', 0.0)
        if ai_prob > 0.7:
            explanations.append(f"Content has a {ai_prob:.1%} probability of being AI-generated, which is commonly used in sophisticated phishing attempts")
        elif ai_prob > 0.5:
            explanations.append(f"Content shows characteristics of AI-generated text ({ai_prob:.1%} probability), which may indicate automated phishing")
        
        phishing_score = results.get('phishing_risk_score', 0.0)
        if phishing_score > 75:
            explanations.append(f"High phishing risk detected ({phishing_score}/100) based on content analysis")
        elif phishing_score > 50:
            explanations.append(f"Moderate phishing risk detected ({phishing_score}/100)")
        elif phishing_score > 25:
            explanations.append(f"Low phishing risk detected ({phishing_score}/100)")
        
        indicators = results.get('ai_indicators_found', [])
        if indicators:
            explanations.append(f"Found {len(indicators)} indicators of AI-generated content: {', '.join(indicators[:3])}")
        
        return explanations

# Global instance
ai_content_detector = AIContentDetector()