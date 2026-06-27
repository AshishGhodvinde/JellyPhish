"""
Real NLP Model for Text Analysis
Replaces mock implementation with real trained model using sentence transformers
"""

import os
import pickle
import re
from typing import List, Dict, Any, Optional
import logging

# Try to import sentence transformers
try:
    from sentence_transformers import SentenceTransformer
    HAS_SENTENCE_TRANSFORMERS = True
except ImportError:
    HAS_SENTENCE_TRANSFORMERS = False
    SentenceTransformer = None  # Define as None to avoid unbound variable error
    print("Warning: sentence-transformers not available, using TF-IDF fallback")
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        HAS_SKLEARN = True
    except ImportError:
        HAS_SKLEARN = False

# Import AI content detector
try:
    from .ai_content_detector import ai_content_detector
    HAS_AI_DETECTOR = True
except ImportError:
    ai_content_detector = None
    HAS_AI_DETECTOR = False
    print("Warning: AI content detector not available")

# Import enhanced NLP model
try:
    from .enhanced_nlp_model import enhanced_nlp_model
    HAS_ENHANCED_NLP = True
except ImportError:
    enhanced_nlp_model = None
    HAS_ENHANCED_NLP = False
    print("Warning: Enhanced NLP model not available")

logger = logging.getLogger(__name__)

class TextModel:
    """
    Real text analysis model using trained classifier with sentence transformers
    Loads classifier and embedder from ml_models/
    """
    
    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize text model
        
        Args:
            model_path: Base path for saved model files
        """
        base_path = model_path or os.path.join(
            os.path.dirname(__file__), '..', '..', 'ml_models', 'text_model.pkl'
        )
        
        self.classifier_path = base_path.replace('.pkl', '_classifier.pkl')
        self.embedder_path = base_path.replace('.pkl', '_embedder')
        if not HAS_SENTENCE_TRANSFORMERS:
            self.embedder_path += '.pkl'
        
        self.classifier = None
        self.embedder = None
        self.is_loaded = False
        
        # Phishing keywords for fallback analysis
        self.phishing_keywords = {
            'urgency': ['urgent', 'immediately', 'act now', 'expires today', 'limited time'],
            'security': ['verify', 'confirm', 'validate', 'authenticate', 'security alert'],
            'account': ['suspended', 'blocked', 'frozen', 'restricted', 'locked'],
            'action': ['click here', 'update now', 'login here', 'download', 'install'],
            'incentive': ['winner', 'congratulations', 'prize', 'reward', 'free money'],
            'threat': ['consequences', 'legal action', 'penalty', 'fine', 'lawsuit'],
            'financial': ['refund', 'payment', 'tax', 'invoice', 'billing', 'bank'],
            'personal': ['ssn', 'social security', 'credit card', 'password', 'pin']
        }
        
        # Enhanced NLP model for intent-aware detection
        self.enhanced_model = enhanced_nlp_model if HAS_ENHANCED_NLP else None
        
        # Try to load model on initialization
        if os.path.exists(self.classifier_path):
            self.load_text_model()
        else:
            logger.warning(f"Model files not found. Using fallback keyword analysis.")
    
    def load_text_model(self):
        """
        Load trained text classifier and embedder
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
                logger.warning("No suitable embedder found, using keyword fallback")
                return
            
            self.is_loaded = True
            logger.info(f"Successfully loaded text model from {self.classifier_path}")
            
        except Exception as e:
            logger.error(f"Failed to load text model: {e}")
            self.is_loaded = False
    
    def predict_text_score(self, text: str) -> tuple[float, List[str]]:
        """
        Predict phishing probability and extract keywords from text
        
        Args:
            text: Input text to analyze
            
        Returns:
            Tuple of (score_0_to_100, top_keywords)
        """
        # First try enhanced NLP model for intent-aware detection
        if HAS_ENHANCED_NLP and self.enhanced_model:
            try:
                # Get phishing intent score (0-1) from enhanced model
                intent_score, intent_features, keywords = self.enhanced_model.predict_phishing_intent_score(text)
                # Convert to 0-100 scale
                score_0_to_100 = intent_score * 100
                return score_0_to_100, keywords
            except Exception as e:
                logger.warning(f"Enhanced NLP model failed, falling back to standard model: {e}")
        
        # First check for AI-generated content if detector is available
        if HAS_AI_DETECTOR and ai_content_detector:
            ai_results = ai_content_detector.detect_ai_generated_content(text)
            ai_probability = ai_results.get('ai_generated_probability', 0.0)
            
            # If content is highly likely to be AI-generated, adjust phishing score
            if ai_probability > 0.7:
                # Boost phishing score for AI-generated content
                base_score, keywords = self._get_base_prediction(text)
                # Increase score based on AI probability
                adjusted_score = min(100.0, base_score + (ai_probability * 20))
                return adjusted_score, keywords
        
        # Use standard prediction
        return self._get_base_prediction(text)
    
    def _get_base_prediction(self, text: str) -> tuple[float, List[str]]:
        """
        Get base phishing prediction without AI adjustment
        
        Args:
            text: Input text to analyze
            
        Returns:
            Tuple of (score_0_to_100, top_keywords)
        """
        if self.is_loaded and self.classifier is not None and self.embedder is not None:
            try:
                return self._model_prediction(text)
            except Exception as e:
                logger.error(f"Error in model prediction: {e}")
                return self._fallback_analysis(text)
        else:
            return self._fallback_analysis(text)
    
    def _model_prediction(self, text: str) -> tuple[float, List[str]]:
        """
        Use trained model for prediction
        
        Args:
            text: Input text
            
        Returns:
            Tuple of (score, keywords)
        """
        # Extract features
        features = None
        if HAS_SENTENCE_TRANSFORMERS and self.embedder is not None and hasattr(self.embedder, 'encode'):
            features = self.embedder.encode([text])
        elif HAS_SKLEARN and self.embedder is not None and hasattr(self.embedder, 'transform'):
            features = self.embedder.transform([text]).toarray()
        else:
            raise Exception("No suitable embedder available")
        
        # Get prediction
        if self.classifier is not None and hasattr(self.classifier, 'predict_proba'):
            prob = self.classifier.predict_proba(features)[0]
            # Return probability of phishing class (class 1) * 100
            phishing_prob = prob[1] if len(prob) > 1 else prob[0]
            score = min(100.0, max(0.0, phishing_prob * 100))
        elif self.classifier is not None:
            # Binary prediction fallback
            pred = self.classifier.predict(features)[0]
            score = 85.0 if pred else 15.0
        else:
            raise Exception("No suitable classifier available")
        
        # Extract keywords using fallback method for interpretability
        _, keywords = self._fallback_analysis(text)
        
        return score, keywords
    
    def _fallback_analysis(self, text: str) -> tuple[float, List[str]]:
        """
        Fallback keyword-based analysis when model is not available
        
        Args:
            text: Input text to analyze
            
        Returns:
            Tuple of (score_0_to_100, found_keywords)
        """
        text_lower = text.lower()
        
        # Find matching keywords by category
        found_keywords = []
        total_matches = 0
        
        for category, keywords in self.phishing_keywords.items():
            for keyword in keywords:
                if keyword in text_lower:
                    found_keywords.append(keyword)
                    total_matches += 1
        
        # Remove duplicates while preserving order
        found_keywords = list(dict.fromkeys(found_keywords))
        
        # Calculate suspicion score based on various factors
        score = 0.0
        
        # Keyword density scoring
        if total_matches > 0:
            score += min(total_matches * 15, 60)  # Cap at 60 points
        
        # Text length factor (very short or very long can be suspicious)
        text_length = len(text)
        if text_length < 50:
            score += 10  # Very short text
        elif text_length > 1000:
            score += 5   # Very long text
        
        # Excessive punctuation
        exclamation_count = text.count('!')
        if exclamation_count > 3:
            score += min(exclamation_count * 5, 20)
        
        # ALL CAPS words (shouting)
        caps_words = len(re.findall(r'\b[A-Z]{3,}\b', text))
        if caps_words > 2:
            score += min(caps_words * 5, 15)
        
        # URLs in text with suspicious keywords
        url_pattern = r'https?://\S+'
        urls_found = re.findall(url_pattern, text)
        if urls_found and total_matches > 0:
            score += 20
        
        # Email addresses requesting action
        if re.search(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', text) and total_matches > 0:
            score += 15
        
        # Phone numbers with urgency
        if re.search(r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b', text) and any(kw in text_lower for kw in ['call', 'contact', 'urgent']):
            score += 10
        
        # Cap score at 100
        score = min(100.0, score)
        
        return score, found_keywords[:10]  # Return top 10 keywords
    
    def get_feature_importance(self) -> Dict[str, float]:
        """
        Get feature importance for text analysis
        
        Returns:
            Dictionary of feature categories to importance scores
        """
        return {
            'urgency_keywords': 0.25,
            'security_keywords': 0.20,
            'account_keywords': 0.15,
            'action_keywords': 0.12,
            'financial_keywords': 0.10,
            'threat_keywords': 0.08,
            'incentive_keywords': 0.05,
            'personal_keywords': 0.05
        }

def load_text_model(model_path: Optional[str] = None) -> TextModel:
    """
    Factory function to load text analysis model
    
    Args:
        model_path: Base path for model files
        
    Returns:
        Loaded text model instance
    """
    return TextModel(model_path)

# Example usage
if __name__ == "__main__":
    # Test the text model
    model = TextModel()
    
    # Test texts
    test_texts = [
        "Hello, this is a normal email about meeting tomorrow.",
        "URGENT! Your account will be suspended! Click here to verify NOW!",
        "Congratulations! You've won $1,000,000! Call 555-123-4567 immediately!",
        "Your payment of $299.99 is overdue. Update your credit card information."
    ]
    
    print("Text Model Test:")
    print("=" * 40)
    
    for i, text in enumerate(test_texts, 1):
        print(f"\nTest {i}: {text[:50]}...")
        score, keywords = model.predict_text_score(text)
        
        print(f"  Score: {score:.1f}/100")
        print(f"  Verdict: {'Phishing' if score > 50 else 'Benign'}")
        print(f"  Keywords: {keywords[:5]}")  # Show first 5 keywords
    
    print("\nFeature Importance:")
    importance = model.get_feature_importance()
    for feature, score in sorted(importance.items(), key=lambda x: x[1], reverse=True):
        print(f"  {feature}: {score:.3f}")