"""
Enhanced NLP Model for Intent-Aware Zero-Day Phishing Detection
Implements transformer-based models (BERT/RoBERTa) for semantic intent analysis
"""

import os
import pickle
import re
import logging
from typing import List, Dict, Tuple, Optional
import numpy as np

# Try to import transformer libraries
try:
    from transformers import AutoTokenizer, AutoModelForSequenceClassification, pipeline
    from sentence_transformers import SentenceTransformer
    HAS_TRANSFORMERS = True
except ImportError:
    HAS_TRANSFORMERS = False
    AutoTokenizer = None
    AutoModelForSequenceClassification = None
    pipeline = None
    SentenceTransformer = None
    print("Warning: transformers not available, using fallback models")

# Try to import PyTorch
try:
    import torch
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    torch = None

# Import existing models for fallback
try:
    from .nlp_model import TextModel
    HAS_TEXT_MODEL = True
except ImportError:
    HAS_TEXT_MODEL = False
    TextModel = None

# Import AI content detector
try:
    from .ai_content_detector import ai_content_detector
    HAS_AI_DETECTOR = True
except ImportError:
    ai_content_detector = None
    HAS_AI_DETECTOR = False
    print("Warning: AI content detector not available")

logger = logging.getLogger(__name__)

class EnhancedNLPModel:
    """
    Enhanced NLP model using transformer-based architectures for intent-aware phishing detection
    Implements PhishingIntentScore (0-1) based on semantic intent analysis
    """
    
    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize enhanced NLP model
        
        Args:
            model_path: Base path for saved model files
        """
        base_path = model_path or os.path.join(
            os.path.dirname(__file__), '..', '..', 'ml_models', 'enhanced_nlp_model'
        )
        
        self.model_path = base_path
        self.tokenizer_path = os.path.join(base_path, 'tokenizer')
        self.classifier_path = os.path.join(base_path, 'classifier.pkl')
        self.embedder_path = os.path.join(base_path, 'embedder')
        
        # Transformer models
        self.tokenizer = None
        self.transformer_model = None
        self.intent_classifier = None
        self.sentence_embedder = None
        
        # Fallback models
        self.fallback_model = None
        self.is_loaded = False
        
        # Intent analysis categories
        self.intent_categories = {
            'urgency_pressure': ['urgent', 'immediately', 'act now', 'expires today', 'limited time', 'hurry', 'last chance'],
            'verification_requests': ['verify', 'confirm', 'validate', 'authenticate', 'security check', 'account verification'],
            'impersonation_indicators': ['official', 'authorized', 'verified', 'secure', 'bank', 'paypal', 'amazon', 'microsoft'],
            'action_prompts': ['click here', 'update now', 'login here', 'download', 'install', 'submit', 'proceed'],
            'incentive_offers': ['winner', 'congratulations', 'prize', 'reward', 'free', 'bonus', 'discount'],
            'threat_warnings': ['consequences', 'penalty', 'fine', 'lawsuit', 'suspended', 'locked', 'blocked'],
            'financial_mentions': ['refund', 'payment', 'tax', 'invoice', 'billing', 'bank', 'credit card', 'ssn']
        }
        
        # Try to load enhanced model
        self.load_enhanced_model()
        
        # Initialize fallback model if enhanced model fails
        if not self.is_loaded and HAS_TEXT_MODEL:
            logger.info("Using fallback text model")
            self.fallback_model = TextModel()
    
    def load_enhanced_model(self):
        """
        Load enhanced transformer-based model
        """
        try:
            if not HAS_TRANSFORMERS or not HAS_TORCH:
                logger.warning("Transformers or PyTorch not available")
                return
            
            # Load pre-trained transformer model for sequence classification
            # Using a lightweight model for efficiency
            model_name = "distilbert-base-uncased"
            
            # Check if we have a fine-tuned model saved
            if os.path.exists(self.model_path) and os.path.exists(self.tokenizer_path):
                try:
                    self.tokenizer = AutoTokenizer.from_pretrained(self.tokenizer_path)
                    self.transformer_model = AutoModelForSequenceClassification.from_pretrained(self.model_path)
                    logger.info("Loaded fine-tuned transformer model")
                except Exception as e:
                    logger.warning(f"Failed to load fine-tuned model: {e}")
                    # Fall back to base model
                    self.tokenizer = AutoTokenizer.from_pretrained(model_name)
                    # For phishing detection, we'll use it with a custom classifier
                    self.transformer_model = None
            else:
                # Load base model
                self.tokenizer = AutoTokenizer.from_pretrained(model_name)
                self.transformer_model = None
                logger.info("Loaded base transformer model")
            
            # Load sentence embedder for semantic analysis
            if SentenceTransformer is not None:
                try:
                    self.sentence_embedder = SentenceTransformer('all-MiniLM-L6-v2')
                    logger.info("Loaded sentence transformer embedder")
                except Exception as e:
                    logger.warning(f"Failed to load sentence transformer: {e}")
                    self.sentence_embedder = None
            
            # Load custom intent classifier if it exists
            if os.path.exists(self.classifier_path):
                try:
                    with open(self.classifier_path, 'rb') as f:
                        self.intent_classifier = pickle.load(f)
                    logger.info("Loaded intent classifier")
                except Exception as e:
                    logger.warning(f"Failed to load intent classifier: {e}")
                    self.intent_classifier = None
            
            self.is_loaded = True
            logger.info("Enhanced NLP model loaded successfully")
            
        except Exception as e:
            logger.error(f"Failed to load enhanced NLP model: {e}")
            self.is_loaded = False
    
    def predict_phishing_intent_score(self, text: str) -> Tuple[float, Dict[str, float], List[str]]:
        """
        Predict PhishingIntentScore (0-1) based on semantic intent analysis
        
        Args:
            text: Input text to analyze
            
        Returns:
            Tuple of (phishing_intent_score_0_to_1, intent_scores, top_keywords)
        """
        try:
            # First check for AI-generated content if detector is available
            ai_boost = 0.0
            if HAS_AI_DETECTOR and ai_content_detector:
                ai_results = ai_content_detector.detect_ai_generated_content(text)
                ai_probability = ai_results.get('ai_generated_probability', 0.0)
                # Boost phishing intent score for AI-generated content
                if ai_probability > 0.7:
                    ai_boost = ai_probability * 0.3  # Up to 0.3 boost
            
            # Use enhanced model prediction
            if self.is_loaded:
                intent_score, intent_scores, keywords = self._enhanced_prediction(text)
            elif self.fallback_model:
                # Use fallback model
                score, keywords = self.fallback_model.predict_text_score(text)
                intent_score = score / 100.0  # Convert to 0-1 scale
                intent_scores = {'fallback_score': intent_score}
            else:
                # Use basic heuristic analysis
                intent_score, intent_scores, keywords = self._heuristic_prediction(text)
            
            # Apply AI boost
            final_score = min(1.0, intent_score + ai_boost)
            
            return final_score, intent_scores, keywords
            
        except Exception as e:
            logger.error(f"Error in phishing intent prediction: {e}")
            # Fallback to basic analysis
            return self._heuristic_prediction(text)
    
    def _enhanced_prediction(self, text: str) -> Tuple[float, Dict[str, float], List[str]]:
        """
        Use enhanced transformer model for prediction
        
        Args:
            text: Input text
            
        Returns:
            Tuple of (intent_score, intent_scores, keywords)
        """
        try:
            # Extract intent features
            intent_features = self._extract_intent_features(text)
            
            # Use transformer-based analysis if available
            if self.transformer_model and self.tokenizer and HAS_TORCH:
                # Tokenize input
                inputs = self.tokenizer(text, return_tensors="pt", truncation=True, padding=True, max_length=512)
                
                # Get model prediction
                with torch.no_grad():
                    outputs = self.transformer_model(**inputs)
                    logits = outputs.logits
                    probabilities = torch.softmax(logits, dim=-1)
                    
                    # Assuming binary classification (0: benign, 1: phishing)
                    phishing_prob = probabilities[0][1].item() if probabilities.shape[1] > 1 else probabilities[0][0].item()
            else:
                # Use feature-based classification
                phishing_prob = self._classify_from_features(intent_features)
            
            # Extract keywords using heuristic method for interpretability
            _, keywords = self._extract_keywords(text)
            
            return phishing_prob, intent_features, keywords
            
        except Exception as e:
            logger.error(f"Error in enhanced prediction: {e}")
            return self._heuristic_prediction(text)
    
    def _extract_intent_features(self, text: str) -> Dict[str, float]:
        """
        Extract intent-based features from text
        
        Args:
            text: Input text
            
        Returns:
            Dictionary of intent features
        """
        text_lower = text.lower()
        features = {}
        
        # Extract features for each intent category
        for category, keywords in self.intent_categories.items():
            matches = sum(1 for keyword in keywords if keyword in text_lower)
            # Normalize by number of keywords in category
            features[category] = min(1.0, matches / len(keywords) * 2)  # Boost by 2x for emphasis
        
        # Additional semantic features
        features['exclamation_density'] = min(1.0, text.count('!') / len(text) * 10)  # Per 100 chars
        features['caps_ratio'] = len(re.findall(r'\b[A-Z]{3,}\b', text)) / max(1, len(text.split()))
        features['url_count'] = len(re.findall(r'https?://\S+', text))
        features['email_count'] = len(re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', text))
        features['phone_count'] = len(re.findall(r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b', text))
        features['length_score'] = min(1.0, len(text) / 500)  # Normalize by 500 chars
        
        # Semantic similarity features (if embedder is available)
        if self.sentence_embedder:
            try:
                # Check similarity to known phishing patterns
                phishing_patterns = [
                    "your account will be suspended",
                    "click here to verify your account",
                    "urgent security update required",
                    "congratulations you have won",
                    "your password has been compromised"
                ]
                
                text_embedding = self.sentence_embedder.encode([text])
                pattern_embeddings = self.sentence_embedder.encode(phishing_patterns)
                
                # Calculate max similarity to phishing patterns
                similarities = np.dot(pattern_embeddings, text_embedding.T).flatten()
                features['semantic_phishing_similarity'] = float(np.max(similarities)) if len(similarities) > 0 else 0.0
            except Exception as e:
                logger.warning(f"Semantic similarity calculation failed: {e}")
                features['semantic_phishing_similarity'] = 0.0
        else:
            features['semantic_phishing_similarity'] = 0.0
        
        return features
    
    def _classify_from_features(self, features: Dict[str, float]) -> float:
        """
        Classify text based on extracted features
        
        Args:
            features: Dictionary of intent features
            
        Returns:
            Phishing probability (0-1)
        """
        # Weighted scoring based on feature importance
        weights = {
            'urgency_pressure': 0.2,
            'verification_requests': 0.15,
            'impersonation_indicators': 0.15,
            'action_prompts': 0.1,
            'incentive_offers': 0.1,
            'threat_warnings': 0.1,
            'financial_mentions': 0.05,
            'exclamation_density': 0.05,
            'caps_ratio': 0.03,
            'semantic_phishing_similarity': 0.07
        }
        
        score = 0.0
        for feature, weight in weights.items():
            score += features.get(feature, 0.0) * weight
        
        # Normalize and ensure bounds
        return min(1.0, max(0.0, score))
    
    def _extract_keywords(self, text: str) -> Tuple[float, List[str]]:
        """
        Extract keywords and calculate base score
        
        Args:
            text: Input text
            
        Returns:
            Tuple of (score, keywords)
        """
        text_lower = text.lower()
        found_keywords = []
        total_matches = 0
        
        # Find matching keywords by category
        for category, keywords in self.intent_categories.items():
            for keyword in keywords:
                if keyword in text_lower:
                    found_keywords.append(keyword)
                    total_matches += 1
        
        # Remove duplicates while preserving order
        found_keywords = list(dict.fromkeys(found_keywords))
        
        # Calculate base score
        score = min(1.0, total_matches / 20)  # Normalize by 20 matches
        
        return score, found_keywords[:15]  # Return top 15 keywords
    
    def _heuristic_prediction(self, text: str) -> Tuple[float, Dict[str, float], List[str]]:
        """
        Heuristic-based prediction when models are not available
        
        Args:
            text: Input text
            
        Returns:
            Tuple of (intent_score, intent_scores, keywords)
        """
        # Extract features
        intent_features = self._extract_intent_features(text)
        
        # Calculate score using weighted approach
        intent_score = self._classify_from_features(intent_features)
        
        # Extract keywords
        _, keywords = self._extract_keywords(text)
        
        return intent_score, intent_features, keywords
    
    def get_model_explanation(self, text: str, intent_score: float, intent_features: Dict[str, float]) -> List[str]:
        """
        Generate explanations for the model's decision
        
        Args:
            text: Input text
            intent_score: Calculated intent score
            intent_features: Extracted intent features
            
        Returns:
            List of explanation strings
        """
        explanations = []
        
        if intent_score > 0.7:
            explanations.append(f"High phishing intent detected ({intent_score:.2f}) based on semantic analysis")
        elif intent_score > 0.5:
            explanations.append(f"Moderate phishing intent detected ({intent_score:.2f})")
        elif intent_score > 0.3:
            explanations.append(f"Low phishing intent detected ({intent_score:.2f})")
        else:
            explanations.append(f"Minimal phishing intent detected ({intent_score:.2f})")
        
        # Add feature-specific explanations
        high_features = [(k, v) for k, v in intent_features.items() if v > 0.5]
        if high_features:
            top_features = sorted(high_features, key=lambda x: x[1], reverse=True)[:3]
            explanations.append(f"Key indicators: {', '.join([f'{k} ({v:.2f})' for k, v in top_features])}")
        
        return explanations

# Global instance
enhanced_nlp_model = EnhancedNLPModel()