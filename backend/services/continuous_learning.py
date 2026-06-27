"""
Continuous Learning Pipeline for Phishing Detection Models
Implements incremental learning and model updating from live threat feeds
"""

import asyncio
import json
import logging
import os
import pickle
import random
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from pathlib import Path

import numpy as np

# Try to import optional dependencies
try:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    torch = None
    nn = None
    DataLoader = None
    TensorDataset = None

try:
    from sklearn.linear_model import SGDClassifier
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    SGDClassifier = None
    TfidfVectorizer = None

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
    requests = None

logger = logging.getLogger(__name__)

class ContinuousLearningPipeline:
    """Continuous learning pipeline for updating phishing detection models"""
    
    def __init__(self, model_dir: str = "ml_models"):
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(exist_ok=True)
        
        # Model update configuration
        self.update_config = {
            'update_frequency_hours': 24,
            'min_samples_for_update': 100,
            'batch_size': 32,
            'learning_rate': 0.01,
            'max_samples_per_update': 10000
        }
        
        # Threat feed sources
        self.threat_feeds = {
            'phishtank': {
                'url': 'https://data.phishtank.com/data/online-valid.json',
                'type': 'phishing',
                'update_frequency': 24  # hours
            },
            'openphish': {
                'url': 'https://openphish.com/feed.txt',
                'type': 'phishing',
                'update_frequency': 1  # hour
            }
        }
        
        # Model performance tracking
        self.performance_history = {
            'url_model': [],
            'text_model': [],
            'last_update': None
        }
        
        # Sample storage for incremental learning
        self.sample_buffer = {
            'url_samples': [],  # (features, labels)
            'text_samples': []  # (texts, labels)
        }
        
        # Last update timestamps
        self.last_feed_update = {}
        self.last_model_update = None
    
    async def collect_new_samples(self) -> Dict[str, List]:
        """
        Collect new samples from threat feeds and user feedback
        
        Returns:
            Dict containing new samples for each model type
        """
        new_samples = {
            'url_samples': [],
            'text_samples': []
        }
        
        try:
            # Collect from threat feeds
            feed_samples = await self._collect_threat_feed_samples()
            new_samples['url_samples'].extend(feed_samples['url_samples'])
            new_samples['text_samples'].extend(feed_samples['text_samples'])
            
            # Collect from user feedback (would integrate with existing logging)
            # This would typically pull from a database of user overrides and confirmed phishing/benign cases
            feedback_samples = await self._collect_user_feedback_samples()
            new_samples['url_samples'].extend(feedback_samples['url_samples'])
            new_samples['text_samples'].extend(feedback_samples['text_samples'])
            
            logger.info(f"Collected {len(new_samples['url_samples'])} new URL samples and "
                       f"{len(new_samples['text_samples'])} new text samples")
            
        except Exception as e:
            logger.error(f"Error collecting new samples: {e}")
        
        return new_samples
    
    async def _collect_threat_feed_samples(self) -> Dict[str, List]:
        """
        Collect samples from threat intelligence feeds
        
        Returns:
            Dict containing samples from threat feeds
        """
        samples = {
            'url_samples': [],
            'text_samples': []
        }
        
        if not HAS_REQUESTS:
            logger.warning("Requests library not available, skipping threat feed collection")
            return samples
        
        current_time = datetime.now()
        
        for feed_name, feed_info in self.threat_feeds.items():
            # Check if it's time to update this feed
            last_update = self.last_feed_update.get(feed_name)
            if last_update and (current_time - last_update).total_seconds() < (feed_info['update_frequency'] * 3600):
                continue
            
            try:
                logger.info(f"Fetching data from {feed_name} threat feed")
                response = requests.get(feed_info['url'], timeout=30)
                
                if response.status_code == 200:
                    if feed_name == 'phishtank':
                        # PhishTank provides JSON data
                        data = response.json()
                        for entry in data[:1000]:  # Limit to prevent overwhelming
                            url = entry.get('url')
                            if url:
                                # In a real implementation, we would extract features here
                                # For now, we'll create mock features
                                features = self._extract_mock_url_features(url)
                                samples['url_samples'].append((features, 1))  # 1 = phishing
                                
                                # Add some benign samples for balance
                                if random.random() < 0.1:  # 10% chance
                                    benign_url = self._generate_benign_url()
                                    benign_features = self._extract_mock_url_features(benign_url)
                                    samples['url_samples'].append((benign_features, 0))  # 0 = benign
                    
                    elif feed_name == 'openphish':
                        # OpenPhish provides plain text list of URLs
                        urls = response.text.strip().split('\n')
                        for url in urls[:1000]:  # Limit to prevent overwhelming
                            if url.startswith('http'):
                                features = self._extract_mock_url_features(url)
                                samples['url_samples'].append((features, 1))  # 1 = phishing
                
                self.last_feed_update[feed_name] = current_time
                
            except Exception as e:
                logger.error(f"Error fetching {feed_name} feed: {e}")
        
        return samples
    
    async def _collect_user_feedback_samples(self) -> Dict[str, List]:
        """
        Collect samples from user feedback and confirmed cases
        
        Returns:
            Dict containing samples from user feedback
        """
        # In a real implementation, this would connect to a database
        # For now, we'll return mock data
        samples = {
            'url_samples': [],
            'text_samples': []
        }
        
        # Mock user feedback - in practice, this would come from:
        # 1. User overrides (users marking sites as safe/malicious)
        # 2. Confirmed phishing cases from security teams
        # 3. False positive/negative reports
        
        # Add some mock samples for demonstration
        for _ in range(10):
            # Mock URL samples
            if random.random() < 0.7:  # 70% chance of phishing
                url = f"http://suspicious-site-{random.randint(1000, 9999)}.tk/login"
                features = self._extract_mock_url_features(url)
                samples['url_samples'].append((features, 1))
            else:
                url = f"https://legitimate-site-{random.randint(100, 999)}.com/page"
                features = self._extract_mock_url_features(url)
                samples['url_samples'].append((features, 0))
            
            # Mock text samples
            if random.random() < 0.6:  # 60% chance of phishing text
                text = f"URGENT: Your account will be suspended! Click here to verify immediately! {random.randint(1000, 9999)}"
                samples['text_samples'].append((text, 1))
            else:
                text = f"Thank you for your purchase. Your order #{random.randint(10000, 99999)} has been confirmed."
                samples['text_samples'].append((text, 0))
        
        return samples
    
    def _extract_mock_url_features(self, url: str) -> List[float]:
        """
        Extract mock URL features for demonstration
        In a real implementation, this would use the actual feature extraction logic
        
        Args:
            url: URL to extract features from
            
        Returns:
            List of numerical features
        """
        # This is a simplified mock version - in practice, use the real feature extraction
        features = []
        
        # URL length
        features.append(float(len(url)))
        
        # Number of dots
        features.append(float(url.count('.')))
        
        # Number of hyphens
        features.append(float(url.count('-')))
        
        # Number of digits
        features.append(float(sum(1 for c in url if c.isdigit())))
        
        # Has IP address (mock)
        features.append(1.0 if any(part.isdigit() for part in url.split('.')) else 0.0)
        
        # Is HTTPS
        features.append(1.0 if url.startswith('https') else 0.0)
        
        # Suspicious TLD (mock)
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf']
        features.append(1.0 if any(url.endswith(tld) for tld in suspicious_tlds) else 0.0)
        
        # Has suspicious keywords
        suspicious_keywords = ['login', 'secure', 'verify', 'update', 'account']
        features.append(1.0 if any(keyword in url.lower() for keyword in suspicious_keywords) else 0.0)
        
        # Has URL shortener
        shorteners = ['bit.ly', 'tinyurl', 't.co']
        features.append(1.0 if any(shortener in url for shortener in shorteners) else 0.0)
        
        # Pad to 16 features to match expected dimension
        while len(features) < 16:
            features.append(0.0)
        
        return features[:16]  # Ensure exactly 16 features
    
    def _generate_benign_url(self) -> str:
        """
        Generate a mock benign URL for training balance
        
        Returns:
            Mock benign URL
        """
        domains = ['google.com', 'amazon.com', 'microsoft.com', 'github.com', 'stackoverflow.com']
        paths = ['/home', '/search', '/profile', '/settings', '/docs']
        
        domain = random.choice(domains)
        path = random.choice(paths)
        return f"https://{domain}{path}"
    
    def add_sample_to_buffer(self, sample_type: str, features: List, label: int, text: Optional[str] = None):
        """
        Add a new sample to the buffer for incremental learning
        
        Args:
            sample_type: Type of sample ('url' or 'text')
            features: Feature vector for URL samples
            label: Label (0=benign, 1=phishing)
            text: Text content for text samples
        """
        if sample_type == 'url':
            self.sample_buffer['url_samples'].append((features, label))
        elif sample_type == 'text' and text:
            self.sample_buffer['text_samples'].append((text, label))
        
        # Trim buffer if it gets too large
        max_buffer_size = self.update_config['max_samples_per_update'] * 2
        if len(self.sample_buffer['url_samples']) > max_buffer_size:
            self.sample_buffer['url_samples'] = self.sample_buffer['url_samples'][-max_buffer_size:]
        if len(self.sample_buffer['text_samples']) > max_buffer_size:
            self.sample_buffer['text_samples'] = self.sample_buffer['text_samples'][-max_buffer_size:]
    
    async def update_models(self) -> Dict[str, Dict]:
        """
        Update models with new samples using incremental learning
        
        Returns:
            Dict containing update results for each model
        """
        results = {
            'url_model': {'updated': False, 'samples_used': 0, 'metrics': {}},
            'text_model': {'updated': False, 'samples_used': 0, 'metrics': {}}
        }
        
        try:
            # Check if we have enough samples to update
            url_samples = self.sample_buffer['url_samples']
            text_samples = self.sample_buffer['text_samples']
            
            if len(url_samples) >= self.update_config['min_samples_for_update']:
                logger.info(f"Updating URL model with {len(url_samples)} samples")
                url_results = await self._update_url_model(url_samples)
                results['url_model'].update(url_results)
                
                # Clear used samples
                self.sample_buffer['url_samples'] = []
            
            if len(text_samples) >= self.update_config['min_samples_for_update']:
                logger.info(f"Updating text model with {len(text_samples)} samples")
                text_results = await self._update_text_model(text_samples)
                results['text_model'].update(text_results)
                
                # Clear used samples
                self.sample_buffer['text_samples'] = []
            
            self.last_model_update = datetime.now()
            self._log_performance(results)
            
        except Exception as e:
            logger.error(f"Error updating models: {e}")
            results['error'] = str(e)
        
        return results
    
    async def _update_url_model(self, samples: List[Tuple[List[float], int]]) -> Dict:
        """
        Update URL model with new samples
        
        Args:
            samples: List of (features, label) tuples
            
        Returns:
            Dict containing update results
        """
        results = {'updated': False, 'samples_used': len(samples), 'metrics': {}}
        
        try:
            # Separate features and labels
            features = [sample[0] for sample in samples]
            labels = [sample[1] for sample in samples]
            
            # Convert to numpy arrays
            X = np.array(features)
            y = np.array(labels)
            
            # Load existing model
            model_path = self.model_dir / "url_model.pkl"
            if model_path.exists() and HAS_SKLEARN:
                try:
                    with open(model_path, 'rb') as f:
                        model = pickle.load(f)
                    
                    # Use partial fit for incremental learning if supported
                    if hasattr(model, 'partial_fit'):
                        model.partial_fit(X, y)
                    else:
                        # For models that don't support partial fit, we would need to retrain
                        # This is a simplified approach - in practice, you might want to:
                        # 1. Combine new samples with a subset of old samples
                        # 2. Retrain the model on the combined dataset
                        logger.warning("Model doesn't support incremental learning, skipping update")
                        return results
                    
                    # Save updated model
                    with open(model_path, 'wb') as f:
                        pickle.dump(model, f)
                    
                    results['updated'] = True
                    results['metrics'] = {
                        'accuracy': float(np.mean(model.predict(X) == y)) if hasattr(model, 'predict') else 0.0
                    }
                    
                    logger.info("URL model updated successfully")
                    
                except Exception as e:
                    logger.error(f"Error updating URL model: {e}")
            else:
                logger.warning("URL model not found or sklearn not available")
                
        except Exception as e:
            logger.error(f"Error in URL model update: {e}")
        
        return results
    
    async def _update_text_model(self, samples: List[Tuple[str, int]]) -> Dict:
        """
        Update text model with new samples
        
        Args:
            samples: List of (text, label) tuples
            
        Returns:
            Dict containing update results
        """
        results = {'updated': False, 'samples_used': len(samples), 'metrics': {}}
        
        try:
            # Separate texts and labels
            texts = [sample[0] for sample in samples]
            labels = [sample[1] for sample in samples]
            
            # Load existing model components
            classifier_path = self.model_dir / "text_model_classifier.pkl"
            embedder_path = self.model_dir / "text_model_embedder.pkl"
            
            if classifier_path.exists() and embedder_path.exists() and HAS_SKLEARN:
                try:
                    # Load embedder
                    with open(embedder_path, 'rb') as f:
                        embedder = pickle.load(f)
                    
                    # Load classifier
                    with open(classifier_path, 'rb') as f:
                        classifier = pickle.load(f)
                    
                    # Transform texts using existing embedder
                    if hasattr(embedder, 'transform'):
                        X = embedder.transform(texts).toarray()
                    else:
                        # Fallback for sentence transformers or other embedders
                        logger.warning("Embedder doesn't support transform, skipping text model update")
                        return results
                    
                    y = np.array(labels)
                    
                    # Update classifier with new samples
                    if hasattr(classifier, 'partial_fit'):
                        classifier.partial_fit(X, y)
                    else:
                        logger.warning("Text classifier doesn't support incremental learning, skipping update")
                        return results
                    
                    # Save updated models
                    with open(classifier_path, 'wb') as f:
                        pickle.dump(classifier, f)
                    
                    results['updated'] = True
                    results['metrics'] = {
                        'accuracy': float(np.mean(classifier.predict(X) == y)) if hasattr(classifier, 'predict') else 0.0
                    }
                    
                    logger.info("Text model updated successfully")
                    
                except Exception as e:
                    logger.error(f"Error updating text model: {e}")
            else:
                logger.warning("Text model components not found or sklearn not available")
                
        except Exception as e:
            logger.error(f"Error in text model update: {e}")
        
        return results
    
    def _log_performance(self, results: Dict):
        """
        Log model performance metrics
        
        Args:
            results: Update results containing performance metrics
        """
        timestamp = datetime.now().isoformat()
        
        for model_name, model_results in results.items():
            if model_results.get('updated') and 'metrics' in model_results:
                performance_entry = {
                    'timestamp': timestamp,
                    'samples_used': model_results['samples_used'],
                    'metrics': model_results['metrics']
                }
                self.performance_history[model_name].append(performance_entry)
        
        # Keep only last 100 entries
        for model_name in self.performance_history:
            if model_name != 'last_update' and len(self.performance_history[model_name]) > 100:
                self.performance_history[model_name] = self.performance_history[model_name][-100:]
        
        self.performance_history['last_update'] = timestamp
    
    async def run_continuous_learning_cycle(self):
        """
        Run a complete continuous learning cycle:
        1. Collect new samples
        2. Update models if enough samples are available
        """
        try:
            logger.info("Starting continuous learning cycle")
            
            # Collect new samples
            new_samples = await self.collect_new_samples()
            
            # Add samples to buffer
            for sample in new_samples['url_samples']:
                self.add_sample_to_buffer('url', sample[0], sample[1])
            
            for sample in new_samples['text_samples']:
                self.add_sample_to_buffer('text', None, sample[1], sample[0])
            
            # Update models if we have enough samples
            if (len(self.sample_buffer['url_samples']) >= self.update_config['min_samples_for_update'] or
                len(self.sample_buffer['text_samples']) >= self.update_config['min_samples_for_update']):
                update_results = await self.update_models()
                logger.info(f"Model updates completed: {update_results}")
            
            logger.info("Continuous learning cycle completed")
            
        except Exception as e:
            logger.error(f"Error in continuous learning cycle: {e}")
    
    def get_performance_report(self) -> Dict:
        """
        Get a performance report of the continuous learning system
        
        Returns:
            Dict containing performance information
        """
        return {
            'performance_history': self.performance_history,
            'buffer_status': {
                'url_samples': len(self.sample_buffer['url_samples']),
                'text_samples': len(self.sample_buffer['text_samples'])
            },
            'last_updates': {
                'model_update': self.last_model_update.isoformat() if self.last_model_update else None,
                'feed_updates': {k: v.isoformat() if v else None for k, v in self.last_feed_update.items()}
            },
            'configuration': self.update_config
        }

# Global instance
continuous_learning_pipeline = ContinuousLearningPipeline()