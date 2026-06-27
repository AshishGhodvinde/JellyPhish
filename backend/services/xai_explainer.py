"""
Explainable AI (XAI) Explainer for Phishing Detection
Implements SHAP and LIME explanations for ML model predictions
"""

import logging
import numpy as np
from typing import Dict, List, Any, Tuple, Optional
import json

# Try to import SHAP
try:
    import shap
    HAS_SHAP = True
except ImportError:
    HAS_SHAP = False
    shap = None
    print("Warning: SHAP not available, using fallback explanations")

# Try to import LIME
try:
    from lime import lime_tabular
    HAS_LIME = True
except ImportError:
    HAS_LIME = False
    lime_tabular = None
    print("Warning: LIME not available, using fallback explanations")

# Import existing models
try:
    # Try relative imports first (for when running as module)
    try:
        from ..models.xgb_model import URLModel
        from ..models.nlp_model import TextModel
        from ..features.url_features import extract_url_features, get_feature_vector
        HAS_MODELS = True
    except (ImportError, ValueError):
        # Try absolute imports (for when running directly)
        try:
            import sys
            import os
            # Add parent directory to path
            sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            from models.xgb_model import URLModel
            from models.nlp_model import TextModel
            from features.url_features import extract_url_features, get_feature_vector
            HAS_MODELS = True
        except ImportError:
            HAS_MODELS = False
            URLModel = None
            TextModel = None
            extract_url_features = None
            get_feature_vector = None
except Exception as e:
    HAS_MODELS = False
    URLModel = None
    TextModel = None
    extract_url_features = None
    get_feature_vector = None
    print(f"Warning: Models not available due to error: {e}")

logger = logging.getLogger(__name__)

class XAIExplainer:
    """Explainable AI explainer for phishing detection models"""
    
    def __init__(self):
        self.has_shap = HAS_SHAP
        self.has_lime = HAS_LIME
        self.has_models = HAS_MODELS
        
        # Initialize models
        self.url_model = URLModel() if HAS_MODELS and URLModel is not None else None
        self.text_model = TextModel() if HAS_MODELS and TextModel is not None else None
        
        # URL feature names (must match the order in get_feature_vector)
        self.url_feature_names = [
            'url_length', 'hostname_length', 'tld_length', 'path_length',
            'entropy', 'token_count', 'digit_ratio', 'hyphen_count',
            'has_ip', 'is_https', 'num_subdomains', 'query_param_count',
            'dots_count', 'suspicious_tld', 'has_suspicious_keywords',
            'url_shortener', 'has_redirect_params', 'domain_age_days',
            'is_new_domain', 'has_port', 'path_depth', 'has_suspicious_path'
        ]
        
        # Initialize explainers
        self.url_shap_explainer = None
        self.url_lime_explainer = None
        
        # Initialize SHAP explainer if SHAP is available and we have a loaded model
        if self.has_shap and self.url_model and hasattr(self.url_model, 'is_loaded') and self.url_model.is_loaded:
            try:
                # Create a background dataset for SHAP (using some mock data)
                background_data = self._create_background_data()
                if (shap is not None and hasattr(self.url_model, 'model') and 
                    self.url_model.model is not None and hasattr(self.url_model.model, 'predict_proba')):
                    self.url_shap_explainer = shap.Explainer(
                        self.url_model.model.predict_proba, 
                        background_data,
                        feature_names=self.url_feature_names
                    )
                logger.info("SHAP explainer initialized successfully")
            except Exception as e:
                logger.warning(f"Failed to initialize SHAP explainer: {e}")
        
        # Initialize LIME explainer if LIME is available and we have a loaded model
        if self.has_lime and self.url_model and hasattr(self.url_model, 'is_loaded') and self.url_model.is_loaded:
            try:
                # Create training data for LIME (using some mock data)
                training_data = self._create_training_data()
                if lime_tabular is not None:
                    self.url_lime_explainer = lime_tabular.LimeTabularExplainer(
                        training_data=training_data,
                        feature_names=self.url_feature_names,
                        class_names=['safe', 'phishing'],
                        mode='classification'
                    )
                logger.info("LIME explainer initialized successfully")
            except Exception as e:
                logger.warning(f"Failed to initialize LIME explainer: {e}")
    
    def _create_background_data(self) -> np.ndarray:
        """Create background data for SHAP explainer"""
        # Create some mock data representing typical URL features
        background_data = np.array([
            # Safe URL features
            [50, 15, 3, 10, 2.5, 8, 0.04, 1, 0, 1, 1, 0, 2, 0, 0, 0, 0, 365, 0, 0, 1, 0],
            [75, 20, 3, 15, 3.0, 12, 0.02, 2, 0, 1, 2, 1, 3, 0, 0, 0, 0, 730, 0, 0, 2, 0],
            [45, 12, 2, 8, 1.8, 6, 0.0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1825, 0, 0, 1, 0],
            # Suspicious URL features
            [120, 25, 2, 30, 4.2, 18, 0.15, 4, 0, 0, 5, 3, 6, 1, 1, 1, 1, 5, 1, 1, 4, 1],
            [150, 30, 2, 40, 4.8, 25, 0.25, 6, 1, 0, 8, 5, 9, 1, 1, 1, 1, 2, 1, 1, 6, 1],
            [200, 35, 2, 50, 5.0, 30, 0.30, 8, 1, 0, 10, 7, 12, 1, 1, 1, 1, 1, 1, 1, 8, 1]
        ])
        return background_data
    
    def _create_training_data(self) -> np.ndarray:
        """Create training data for LIME explainer"""
        # Same as background data for LIME
        return self._create_background_data()
    
    def explain_url_prediction(self, url: str) -> Dict[str, Any]:
        """
        Explain URL phishing prediction using SHAP and/or LIME
        
        Args:
            url: URL to analyze
            
        Returns:
            Dict containing explanation results
        """
        explanation = {
            'url': url,
            'feature_importance': {},
            'explanations': [],
            'top_features': [],
            'confidence': 0.0,
            'methods_used': []
        }
        
        try:
            if not self.has_models or not self.url_model:
                explanation['error'] = 'Models not available'
                return explanation
            
            # Extract features
            features = extract_url_features(url) if extract_url_features else {}
            feature_vector = get_feature_vector(url) if get_feature_vector else []
            
            if not feature_vector:
                explanation['error'] = 'Failed to extract features'
                return explanation
            
            # Get model prediction
            prediction_score = self.url_model.predict_url_score(feature_vector)
            prediction_class = 'phishing' if prediction_score > 50 else 'safe'
            probability = prediction_score / 100.0
            
            explanation['prediction'] = {
                'class': prediction_class,
                'score': prediction_score,
                'probability': probability
            }
            
            # Try SHAP explanation
            if self.has_shap and self.url_shap_explainer:
                try:
                    shap_values = self.url_shap_explainer(np.array([feature_vector]))
                    feature_importance = self._extract_shap_importance(shap_values, feature_vector)
                    explanation['feature_importance']['shap'] = feature_importance
                    explanation['top_features'].extend(feature_importance[:5])
                    explanation['methods_used'].append('shap')
                    explanation['confidence'] = max(explanation['confidence'], 0.9)
                except Exception as e:
                    logger.warning(f"SHAP explanation failed: {e}")
            
            # Try LIME explanation
            if self.has_lime and self.url_lime_explainer:
                try:
                    # Safely get predict_proba method
                    predict_proba_method = None
                    if (hasattr(self.url_model, 'model') and self.url_model.model is not None and 
                        hasattr(self.url_model.model, 'predict_proba')):
                        predict_proba_method = self.url_model.model.predict_proba
                    
                    lime_explanation = self.url_lime_explainer.explain_instance(
                        np.array(feature_vector),
                        predict_proba_method,
                        num_features=10
                    )
                    feature_importance = self._extract_lime_importance(lime_explanation)
                    explanation['feature_importance']['lime'] = feature_importance
                    if not explanation['top_features']:  # Only add if SHAP didn't work
                        explanation['top_features'].extend(feature_importance[:5])
                    explanation['methods_used'].append('lime')
                    explanation['confidence'] = max(explanation['confidence'], 0.8)
                except Exception as e:
                    logger.warning(f"LIME explanation failed: {e}")
            
            # Fallback to heuristic explanation if no XAI methods worked
            if not explanation['methods_used']:
                heuristic_explanation = self._generate_heuristic_explanation(features, prediction_score)
                explanation['feature_importance']['heuristic'] = heuristic_explanation
                explanation['top_features'].extend(heuristic_explanation[:5])
                explanation['methods_used'].append('heuristic')
                explanation['confidence'] = 0.6
            
            # Generate human-readable explanations
            explanation['explanations'] = self._generate_human_explanations(
                explanation['top_features'], 
                prediction_class, 
                probability
            )
            
        except Exception as e:
            logger.error(f"URL explanation failed: {e}")
            explanation['error'] = str(e)
        
        return explanation
    
    def _extract_shap_importance(self, shap_values, feature_vector: List[float]) -> List[Dict[str, Any]]:
        """Extract feature importance from SHAP values"""
        try:
            # Get SHAP values for the phishing class (class 1)
            values = []
            if hasattr(shap_values, 'values'):
                # Handle different SHAP value structures
                if isinstance(shap_values.values, np.ndarray):
                    if len(shap_values.values.shape) == 2:
                        values = shap_values.values[0]  # First row
                    elif len(shap_values.values.shape) == 3:
                        values = shap_values.values[0, 0]  # First row, first class
                    else:
                        values = shap_values.values
                else:
                    values = shap_values.values[0] if len(shap_values.values) > 0 else []
            else:
                values = shap_values[0] if len(shap_values) > 0 else []
            
            # Convert to list if it's not already
            if isinstance(values, np.ndarray):
                values = values.tolist()
            
            # Make sure we have the right number of feature names
            num_features = min(len(values), len(self.url_feature_names), len(feature_vector))
            feature_names = self.url_feature_names[:num_features]
            feature_values = feature_vector[:num_features]
            shap_values_list = values[:num_features] if len(values) >= num_features else values
            
            # Pair features with their SHAP values
            feature_importance = []
            for i, (feature_name, feature_value, shap_value) in enumerate(
                zip(feature_names, feature_values, shap_values_list)
            ):
                feature_importance.append({
                    'feature': feature_name,
                    'value': float(feature_value),
                    'importance': float(shap_value),
                    'abs_importance': abs(float(shap_value))
                })
            
            # Sort by absolute importance
            feature_importance.sort(key=lambda x: x['abs_importance'], reverse=True)
            return feature_importance
        except Exception as e:
            logger.error(f"Failed to extract SHAP importance: {e}")
            return []
    
    def _extract_lime_importance(self, lime_explanation) -> List[Dict[str, Any]]:
        """Extract feature importance from LIME explanation"""
        try:
            # LIME returns a list of tuples (feature_index, importance)
            lime_list = lime_explanation.as_list()
            feature_importance = []
            
            for item in lime_list:
                # Handle different LIME return formats
                if isinstance(item, tuple) and len(item) >= 2:
                    feature_idx, importance = item[0], item[1]
                elif isinstance(item, list) and len(item) >= 2:
                    feature_idx, importance = item[0], item[1]
                else:
                    # Skip invalid items
                    continue
                    
                if isinstance(feature_idx, int) and 0 <= feature_idx < len(self.url_feature_names):
                    feature_importance.append({
                        'feature': self.url_feature_names[feature_idx],
                        'value': 0.0,  # LIME doesn't provide feature values directly
                        'importance': float(importance),
                        'abs_importance': abs(float(importance))
                    })
            
            # Sort by absolute importance
            feature_importance.sort(key=lambda x: x['abs_importance'], reverse=True)
            return feature_importance
        except Exception as e:
            logger.error(f"Failed to extract LIME importance: {e}")
            return []
    
    def _generate_heuristic_explanation(self, features: Dict[str, Any], prediction_score: float) -> List[Dict[str, Any]]:
        """Generate heuristic feature importance when XAI methods are not available"""
        feature_importance = []
        
        # Map features to importance based on heuristic rules
        heuristic_mapping = {
            'has_ip': (features.get('has_ip', 0), 0.25 if features.get('has_ip', 0) > 0.5 else 0),
            'suspicious_tld': (features.get('suspicious_tld', 0), 0.20 if features.get('suspicious_tld', 0) > 0.5 else 0),
            'has_suspicious_keywords': (features.get('has_suspicious_keywords', 0), 0.15 if features.get('has_suspicious_keywords', 0) > 0.5 else 0),
            'entropy': (features.get('entropy', 0), min(features.get('entropy', 0) / 5.0, 0.15)),
            'url_shortener': (features.get('url_shortener', 0), 0.12 if features.get('url_shortener', 0) > 0.5 else 0),
            'has_redirect_params': (features.get('has_redirect_params', 0), 0.10 if features.get('has_redirect_params', 0) > 0.5 else 0),
            'num_subdomains': (features.get('num_subdomains', 0), min(features.get('num_subdomains', 0) / 10.0, 0.10)),
            'url_length': (features.get('url_length', 0), min(features.get('url_length', 0) / 200.0, 0.08)),
            'is_https': (features.get('is_https', 0), 0.05 if features.get('is_https', 0) < 0.5 else 0),
            'digit_ratio': (features.get('digit_ratio', 0), min(features.get('digit_ratio', 0) * 2.0, 0.05)),
            'hyphen_count': (features.get('hyphen_count', 0), min(features.get('hyphen_count', 0) / 5.0, 0.05)),
        }
        
        for feature_name, (value, importance) in heuristic_mapping.items():
            if importance > 0:
                feature_importance.append({
                    'feature': feature_name,
                    'value': float(value),
                    'importance': float(importance),
                    'abs_importance': float(importance)
                })
        
        # Sort by importance
        feature_importance.sort(key=lambda x: x['abs_importance'], reverse=True)
        return feature_importance
    
    def _generate_human_explanations(self, top_features: List[Dict[str, Any]], 
                                   prediction_class: str, probability: float) -> List[str]:
        """Generate human-readable explanations from feature importance"""
        explanations = []
        
        # Overall prediction explanation
        if probability > 0.8:
            explanations.append(f"This URL is highly likely to be {prediction_class} (confidence: {probability:.1%})")
        elif probability > 0.6:
            explanations.append(f"This URL appears to be {prediction_class} (confidence: {probability:.1%})")
        else:
            explanations.append(f"This URL is likely {prediction_class} (confidence: {probability:.1%})")
        
        # Feature-based explanations
        high_importance_features = [f for f in top_features if f['abs_importance'] > 0.1]
        
        if high_importance_features:
            explanations.append("Key factors contributing to this decision:")
            for feature in high_importance_features[:3]:  # Top 3 features
                feature_name = feature['feature']
                feature_value = feature['value']
                importance = feature['importance']
                
                # Human-readable feature descriptions
                descriptions = {
                    'has_ip': f"Uses IP address instead of domain name ({'present' if feature_value > 0.5 else 'absent'})",
                    'suspicious_tld': f"Uses suspicious top-level domain ({'present' if feature_value > 0.5 else 'absent'})",
                    'has_suspicious_keywords': f"Contains suspicious keywords ({'present' if feature_value > 0.5 else 'absent'})",
                    'entropy': f"High randomness in domain name (entropy: {feature_value:.2f})",
                    'url_shortener': f"Uses URL shortening service ({'present' if feature_value > 0.5 else 'absent'})",
                    'has_redirect_params': f"Contains redirect parameters ({'present' if feature_value > 0.5 else 'absent'})",
                    'num_subdomains': f"Has many subdomains ({int(feature_value)} subdomains)",
                    'url_length': f"Very long URL ({int(feature_value)} characters)",
                    'is_https': f"Lacks HTTPS encryption ({'present' if feature_value > 0.5 else 'absent'})",
                    'digit_ratio': f"High digit ratio in domain ({feature_value:.2f})",
                    'hyphen_count': f"Many hyphens in domain ({int(feature_value)} hyphens)"
                }
                
                description = descriptions.get(feature_name, f"{feature_name}: {feature_value:.2f}")
                explanations.append(f"  • {description}")
        
        return explanations
    
    def explain_text_prediction(self, text: str) -> Dict[str, Any]:
        """
        Explain text phishing prediction using heuristic methods
        
        Args:
            text: Text to analyze
            
        Returns:
            Dict containing explanation results
        """
        explanation = {
            'text_preview': text[:100] + '...' if len(text) > 100 else text,
            'feature_importance': {},
            'explanations': [],
            'top_features': [],
            'confidence': 0.0,
            'methods_used': []
        }
        
        try:
            if not self.has_models or not self.text_model:
                explanation['error'] = 'Text models not available'
                return explanation
            
            # Get model prediction
            score, keywords = self.text_model.predict_text_score(text)
            prediction_class = 'phishing' if score > 50 else 'safe'
            probability = score / 100.0
            
            explanation['prediction'] = {
                'class': prediction_class,
                'score': score,
                'probability': probability,
                'keywords': keywords
            }
            
            # Generate heuristic explanation for text
            heuristic_explanation = self._generate_text_heuristic_explanation(text, score, keywords)
            explanation['feature_importance']['text_heuristic'] = heuristic_explanation
            explanation['top_features'].extend(heuristic_explanation[:5])
            explanation['methods_used'].append('text_heuristic')
            explanation['confidence'] = 0.7
            
            # Generate human-readable explanations
            explanation['explanations'] = self._generate_text_human_explanations(
                explanation['top_features'], 
                prediction_class, 
                probability,
                keywords
            )
            
        except Exception as e:
            logger.error(f"Text explanation failed: {e}")
            explanation['error'] = str(e)
        
        return explanation
    
    def _generate_text_heuristic_explanation(self, text: str, score: float, keywords: List[str]) -> List[Dict[str, Any]]:
        """Generate heuristic feature importance for text analysis"""
        feature_importance = []
        
        # Text length
        text_length = len(text)
        length_importance = min(text_length / 1000.0, 0.1) if text_length > 100 else 0
        if length_importance > 0:
            feature_importance.append({
                'feature': 'text_length',
                'value': float(text_length),
                'importance': float(length_importance),
                'abs_importance': float(length_importance)
            })
        
        # Keyword count
        keyword_count = len(keywords)
        keyword_importance = min(keyword_count / 10.0, 0.2)
        if keyword_importance > 0:
            feature_importance.append({
                'feature': 'suspicious_keywords',
                'value': float(keyword_count),
                'importance': float(keyword_importance),
                'abs_importance': float(keyword_importance)
            })
        
        # Exclamation marks
        exclamation_count = text.count('!')
        exclamation_importance = min(exclamation_count / 5.0, 0.1)
        if exclamation_importance > 0:
            feature_importance.append({
                'feature': 'exclamation_marks',
                'value': float(exclamation_count),
                'importance': float(exclamation_importance),
                'abs_importance': float(exclamation_importance)
            })
        
        # ALL CAPS words
        import re
        caps_words = len(re.findall(r'\b[A-Z]{3,}\b', text))
        caps_importance = min(caps_words / 5.0, 0.1)
        if caps_importance > 0:
            feature_importance.append({
                'feature': 'all_caps_words',
                'value': float(caps_words),
                'importance': float(caps_importance),
                'abs_importance': float(caps_importance)
            })
        
        # URLs in text
        url_count = len(re.findall(r'https?://\S+', text))
        url_importance = min(url_count / 2.0, 0.1)
        if url_importance > 0:
            feature_importance.append({
                'feature': 'urls_in_text',
                'value': float(url_count),
                'importance': float(url_importance),
                'abs_importance': float(url_importance)
            })
        
        # Sort by absolute importance
        feature_importance.sort(key=lambda x: x['abs_importance'], reverse=True)
        return feature_importance
    
    def _generate_text_human_explanations(self, top_features: List[Dict[str, Any]], 
                                        prediction_class: str, probability: float,
                                        keywords: List[str]) -> List[str]:
        """Generate human-readable explanations for text analysis"""
        explanations = []
        
        # Overall prediction explanation
        if probability > 0.8:
            explanations.append(f"This text is highly likely to be {prediction_class} (confidence: {probability:.1%})")
        elif probability > 0.6:
            explanations.append(f"This text appears to be {prediction_class} (confidence: {probability:.1%})")
        else:
            explanations.append(f"This text is likely {prediction_class} (confidence: {probability:.1%})")
        
        # Keyword-based explanation
        if keywords:
            explanations.append(f"Suspicious keywords detected: {', '.join(keywords[:5])}")
        
        # Feature-based explanations
        if top_features:
            explanations.append("Key factors contributing to this decision:")
            for feature in top_features[:3]:  # Top 3 features
                feature_name = feature['feature']
                feature_value = feature['value']
                importance = feature['importance']
                
                # Human-readable feature descriptions
                descriptions = {
                    'suspicious_keywords': f"Contains {int(feature_value)} suspicious keywords",
                    'exclamation_marks': f"Uses {int(feature_value)} exclamation marks",
                    'all_caps_words': f"Contains {int(feature_value)} ALL CAPS words",
                    'urls_in_text': f"Contains {int(feature_value)} URLs",
                    'text_length': f"Text is {int(feature_value)} characters long"
                }
                
                description = descriptions.get(feature_name, f"{feature_name}: {feature_value:.2f}")
                explanations.append(f"  • {description}")
        
        return explanations

# Global instance
xai_explainer = XAIExplainer()