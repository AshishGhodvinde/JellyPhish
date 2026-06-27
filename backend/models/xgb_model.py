# """
# Mock XGBoost Model Loader
# This is a stub implementation for demonstration purposes.
# TODO: Replace with actual XGBoost model loading from pickle file.
# """

# from typing import List, Dict, Any, Optional
# import logging

# try:
#     import numpy as np
# except ImportError:
#     # For demo purposes, create a simple numpy substitute
#     class MockNumpy:
#         def array(self, data):
#             return data
#         def argmax(self, data, axis=None):
#             if axis == 1:
#                 return [max(range(len(row)), key=row.__getitem__) for row in data]
#             return max(range(len(data)), key=data.__getitem__)
#     np = MockNumpy()

# logger = logging.getLogger(__name__)

# class URLModel:
#     """
#     Real URL analysis model using trained ML classifier
#     Loads from ml_models/url_model.pkl and provides prediction interface
#     """
    
#     def __init__(self, model_path: Optional[str] = None):
#         """
#         Initialize URL model
        
#         Args:
#             model_path: Path to saved model file
#         """
#         self.model_path = model_path or os.path.join(
#             os.path.dirname(__file__), '..', '..', 'ml_models', 'url_model.pkl'
#         )
#         self.model = None
#         self.is_loaded = False
        
#         # Try to load model on initialization
#         if os.path.exists(self.model_path):
#             self.load_model()
#         else:
#             logger.warning(f"Model file not found: {self.model_path}. Using fallback scoring.")
    
#     def load_model(self, model_path: Optional[str] = None):
#         """
#         Load trained model from pickle file
        
#         Args:
#             model_path: Path to model file (optional)
#         """
#         if model_path:
#             self.model_path = model_path
        
#         try:
#             with open(self.model_path, 'rb') as f:
#                 self.model = pickle.load(f)
#             self.is_loaded = True
#             logger.info(f"Successfully loaded URL model from {self.model_path}")
#         except Exception as e:
#             logger.error(f"Failed to load model from {self.model_path}: {e}")
#             self.is_loaded = False
#             raise
    
#     def predict_url_score(self, url_features: List[float]) -> float:
#         """
#         Predict phishing probability score for URL features
        
#         Args:
#             url_features: List of extracted URL features
            
#         Returns:
#             Probability score from 0-100 (0=safe, 100=malicious)
#         """
#         if not HAS_URL_FEATURES:
#             return self._fallback_scoring(url_features)
        
#         if self.is_loaded and self.model is not None:
#             try:
#                 # Reshape for single prediction
#                 features = [url_features] if isinstance(url_features[0], (int, float)) else url_features
                
#                 # Get probability prediction
#                 if hasattr(self.model, 'predict_proba'):
#                     prob = self.model.predict_proba(features)[0]
#                     # Return probability of malicious class (class 1) * 100
#                     malicious_prob = prob[1] if len(prob) > 1 else prob[0]
#                     return min(100.0, max(0.0, malicious_prob * 100))
#                 else:
#                     # Binary prediction fallback
#                     pred = self.model.predict(features)[0]
#                     return 90.0 if pred else 10.0
                    
#             except Exception as e:
#                 logger.error(f"Error in model prediction: {e}")
#                 return self._fallback_scoring(url_features)
#         else:
#             return self._fallback_scoring(url_features)
    
#     def _fallback_scoring(self, url_features: List[float]) -> float:
#         """
#         Fallback scoring when model is not available
#         Uses simple heuristics on extracted features
        
#         Args:
#             url_features: List of extracted URL features
            
#         Returns:
#             Heuristic score from 0-100
#         """
#         if len(url_features) < 17:
#             return 50.0  # Unknown if insufficient features
        
#         score = 0.0
        
#         # Feature indices based on get_feature_vector order
#         # ['url_length', 'hostname_length', 'tld_length', 'path_length',
#         #  'entropy', 'token_count', 'digit_ratio', 'hyphen_count',
#         #  'has_ip', 'is_https', 'num_subdomains', 'query_param_count',
#         #  'dots_count', 'suspicious_tld', 'has_suspicious_keywords',
#         #  'url_shortener', 'has_redirect_params']
        
#         # URL length factor (index 0)
#         if url_features[0] > 100:
#             score += 15
        
#         # High entropy (index 4)
#         if url_features[4] > 3.5:
#             score += 20
        
#         # IP address (index 8)
#         if url_features[8] > 0.5:
#             score += 25
        
#         # No HTTPS (index 9)
#         if url_features[9] < 0.5:
#             score += 10
        
#         # Many subdomains (index 10)
#         if url_features[10] > 3:
#             score += 15
        
#         # Suspicious TLD (index 13)
#         if url_features[13] > 0.5:
#             score += 20
        
#         # Suspicious keywords (index 14)
#         if url_features[14] > 0.5:
#             score += 25
        
#         # URL shortener (index 15)
#         if url_features[15] > 0.5:
#             score += 15
        
#         # Redirect parameters (index 16)
#         if url_features[16] > 0.5:
#             score += 20
        
#         return min(100.0, score)
    
#     def get_feature_importance(self) -> Dict[str, float]:
#         """
#         Get feature importance from trained model
        
#         Returns:
#             Dictionary of feature names to importance scores
#         """
#         feature_names = [
#             'url_length', 'hostname_length', 'tld_length', 'path_length',
#             'entropy', 'token_count', 'digit_ratio', 'hyphen_count',
#             'has_ip', 'is_https', 'num_subdomains', 'query_param_count',
#             'dots_count', 'suspicious_tld', 'has_suspicious_keywords',
#             'url_shortener', 'has_redirect_params'
#         ]
        
#         if self.is_loaded and hasattr(self.model, 'feature_importances_'):
#             importance = dict(zip(feature_names, self.model.feature_importances_))
#         else:
#             # Fallback importance based on heuristics
#             importance = {
#                 'has_ip': 0.20,
#                 'suspicious_tld': 0.15,
#                 'has_suspicious_keywords': 0.15,
#                 'entropy': 0.10,
#                 'url_shortener': 0.08,
#                 'has_redirect_params': 0.08,
#                 'num_subdomains': 0.06,
#                 'url_length': 0.05,
#                 'is_https': 0.05,
#                 'digit_ratio': 0.04,
#                 'hyphen_count': 0.04
#             }
            
#             # Fill remaining features
#             for name in feature_names:
#                 if name not in importance:
#                     importance[name] = 0.01
        
#         return importance

# def load_url_model(model_path: Optional[str] = None) -> URLModel:
#     """
#     Factory function to load URL analysis model
    
#     Args:
#         model_path: Path to the saved model file
        
#     Returns:
#         Loaded URL model instance
#     """
#     return URLModel(model_path)

# # Example usage
# if __name__ == "__main__":
#     # Test the URL model
#     model = URLModel()
    
#     # Sample feature vectors (normally from url_features.get_feature_vector)
#     test_features = [
#         [50, 15, 3, 10, 2.5, 8, 0.04, 1, 0, 1, 1, 0, 2, 0, 0, 0, 0],  # Safe URL
#         [150, 25, 2, 20, 4.2, 15, 0.15, 3, 1, 0, 4, 2, 5, 1, 1, 1, 1]   # Malicious URL
#     ]
    
#     print("URL Model Test:")
#     print("=" * 30)
#     for i, features in enumerate(test_features):
#         score = model.predict_url_score(features)
#         print(f"Sample {i+1}: Risk Score = {score:.1f}/100 ({'Malicious' if score > 50 else 'Safe'})")
    
#     print("\nFeature Importance (Top 5):")
#     importance = model.get_feature_importance()
#     for feature, score in sorted(importance.items(), key=lambda x: x[1], reverse=True)[:5]:
#         print(f"  {feature}: {score:.3f}")






# backend/models/xgb_model.py
import os
import pickle
import logging
from typing import Dict, Any, Optional

import numpy as np

logger = logging.getLogger(__name__)

class DummyModel:
    """A tiny fallback classifier that returns low-risk for safety."""
    def predict_proba(self, X):
        n = X.shape[0] if hasattr(X, "shape") else 1
        return np.vstack([np.ones(n) * 0.9, np.ones(n) * 0.1]).T

class URLModel:
    def __init__(self, model_path: Optional[str] = None):
        self.model_path = model_path or os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "..", "ml_models", "url_model.pkl"
        )
        self.model_path = os.path.abspath(os.path.expanduser(self.model_path))
        self.model = None
        self.is_loaded = False
        self._load_model()

    def _load_model(self):
        if os.path.exists(self.model_path):
            try:
                with open(self.model_path, "rb") as f:
                    self.model = pickle.load(f)
                self.is_loaded = True
            except Exception as e:
                self.model = DummyModel()
                self.is_loaded = False
        else:
            self.model = DummyModel()
            self.is_loaded = False


    def predict_url_score(self, url_features) -> float:
        """
        Predict phishing probability score for URL features
        Accepts either list of features or dict, returns score 0-100 (higher means more suspicious)
        """
        try:
            # Handle both list and dict inputs
            if isinstance(url_features, dict):
                # Convert dict to feature vector
                feature_order = [
                    'url_length', 'hostname_length', 'tld_length', 'path_length',
                    'entropy', 'token_count', 'digit_ratio', 'hyphen_count',
                    'has_ip', 'is_https', 'num_subdomains', 'query_param_count',
                    'dots_count', 'suspicious_tld', 'has_suspicious_keywords',
                    'url_shortener', 'has_redirect_params', 'domain_age_days',
                    'is_new_domain', 'has_port', 'path_depth', 'has_suspicious_path'
                ]
                x = []
                for k in feature_order:
                    v = url_features.get(k, 0)
                    if isinstance(v, bool):
                        v = int(v)
                    try:
                        x.append(float(v))
                    except Exception:
                        x.append(0.0)
                X = np.array(x).reshape(1, -1)
            elif isinstance(url_features, list):
                # Already a feature vector
                X = np.array(url_features).reshape(1, -1)
            else:
                return 5.0
            
            # Use enhanced heuristic scoring for better detection
            if not self.is_loaded:
                return self._enhanced_heuristic_scoring(X[0])
            
            # Use trained model if available
            if self.model is not None and hasattr(self.model, 'predict_proba'):
                proba = self.model.predict_proba(X)[0]
                malicious_prob = float(proba[-1]) if len(proba) > 1 else float(proba[0])
                score = round(malicious_prob * 100, 2)
                return max(0.0, min(100.0, score))
            else:
                return self._enhanced_heuristic_scoring(X[0])
            
        except Exception as e:
            logger.exception(f"Error scoring features: {e}")
            # Fallback to basic heuristics
            if isinstance(url_features, list) and len(url_features) >= 17:
                return self._enhanced_heuristic_scoring(url_features)
            return 15.0
    
    def _enhanced_heuristic_scoring(self, features) -> float:
        """
        Enhanced heuristic scoring with realistic threat detection
        Based on the 17-feature vector from url_features.py
        """
        try:
            score = 0.0
            
            # Handle both 17 and 22 feature vectors
            url_length = features[0] if len(features) > 0 else 0
            hostname_length = features[1] if len(features) > 1 else 0
            entropy = features[4] if len(features) > 4 else 0
            has_ip = features[8] if len(features) > 8 else 0
            is_https = features[9] if len(features) > 9 else 0
            num_subdomains = features[10] if len(features) > 10 else 0
            suspicious_tld = features[13] if len(features) > 13 else 0
            has_suspicious_keywords = features[14] if len(features) > 14 else 0
            url_shortener = features[15] if len(features) > 15 else 0
            has_redirect_params = features[16] if len(features) > 16 else 0
            
            # New features (if available)
            domain_age_days = features[17] if len(features) > 17 else -1
            is_new_domain = features[18] if len(features) > 18 else 0
            has_port = features[19] if len(features) > 19 else 0
            path_depth = features[20] if len(features) > 20 else 0
            has_suspicious_path = features[21] if len(features) > 21 else 0
            
            # Critical risk indicators (immediate red flags)
            if has_ip > 0.5:  # IP address instead of domain
                score += 40
            
            if suspicious_tld > 0.5:  # Suspicious TLD (.tk, .ml, etc.)
                score += 35
            
            if has_suspicious_keywords > 0.5:  # Phishing keywords
                score += 30
            
            if is_new_domain > 0.5 and domain_age_days >= 0 and domain_age_days < 7:  # Very new domain
                score += 25
            
            # High-risk indicators
            if url_shortener > 0.5:  # URL shorteners
                score += 20
            
            if has_redirect_params > 0.5:  # Redirect parameters
                score += 20
            
            if has_suspicious_path > 0.5:  # Suspicious paths
                score += 18
            
            # Medium-risk indicators
            if entropy > 4.0:  # High randomness in domain
                score += 15
            
            if num_subdomains > 3:  # Too many subdomains
                score += 12
            
            if url_length > 150:  # Very long URLs
                score += 10
            
            if is_https < 0.5:  # No HTTPS
                score += 8
            
            if hostname_length > 50:  # Very long hostnames
                score += 8
            
            if has_port > 0.5:  # Non-standard ports
                score += 6
            
            if path_depth > 5:  # Deep path structure
                score += 5
            
            # Bonus for multiple indicators
            critical_indicators = sum([
                has_ip > 0.5,
                suspicious_tld > 0.5, 
                has_suspicious_keywords > 0.5,
                is_new_domain > 0.5,
            ])
            
            high_risk_indicators = sum([
                entropy > 4.0,
                num_subdomains > 3,
                url_shortener > 0.5,
                has_redirect_params > 0.5,
                has_suspicious_path > 0.5
            ])
            
            if critical_indicators >= 2:
                score += 20  # Multiple critical red flags
            elif critical_indicators >= 1 and high_risk_indicators >= 2:
                score += 15  # Mix of critical and high-risk
            elif high_risk_indicators >= 3:
                score += 10  # Multiple high-risk indicators
            
            return min(100.0, max(0.0, score))
            
        except Exception as e:
            logger.error(f"Error in heuristic scoring: {e}")
            return 25.0

    # helper to keep compatibility with earlier app expectations:
    @property
    def loaded(self) -> bool:
        return self.is_loaded
