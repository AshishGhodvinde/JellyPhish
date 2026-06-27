"""
Graph Neural Network (GNN) Phishing Detector
Implements a Graph Neural Network for phishing URL and domain analysis using PyTorch Geometric
"""

import asyncio
import logging
import random
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Set
import numpy as np

# Try to import PyTorch Geometric (optional dependency)
try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    from torch_geometric.nn import GCNConv, GATConv, SAGEConv
    from torch_geometric.data import Data
    HAS_TORCH_GEOMETRIC = True
except ImportError:
    HAS_TORCH_GEOMETRIC = False
    torch = None
    nn = None
    F = None
    GCNConv = None
    GATConv = None
    SAGEConv = None
    Data = None

# Try to import NetworkX for graph operations
try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False
    nx = None

logger = logging.getLogger(__name__)

# Conditional class definition to avoid AttributeError when dependencies are missing
class GNNPhishingDetector:
    """Graph Neural Network for phishing detection"""
    
    def __init__(self, input_dim: int = 16, hidden_dim: int = 64, output_dim: int = 2, 
                 model_type: str = 'gcn'):
        """
        Initialize GNN phishing detector
        
        Args:
            input_dim: Dimension of node features
            hidden_dim: Dimension of hidden layers
            output_dim: Dimension of output (2 for binary classification)
            model_type: Type of GNN layer ('gcn', 'gat', 'sage')
        """
        # Check if we have the required dependencies
        if not HAS_TORCH_GEOMETRIC or nn is None:
            self.initialized = False
            logger.warning("PyTorch Geometric not available, GNNPhishingDetector will not function")
            return
            
        try:
            # Only proceed if we have all required components
            if GCNConv is None or GATConv is None or SAGEConv is None or Data is None:
                self.initialized = False
                logger.warning("Required PyTorch Geometric components not available")
                return
                
            self.model_type = model_type
            self.input_dim = input_dim
            self.hidden_dim = hidden_dim
            self.output_dim = output_dim
            self.initialized = True
            
            # Define GNN layers based on model type
            if model_type == 'gcn':
                self.conv1 = GCNConv(input_dim, hidden_dim)
                self.conv2 = GCNConv(hidden_dim, hidden_dim)
            elif model_type == 'gat':
                self.conv1 = GATConv(input_dim, hidden_dim, heads=4, dropout=0.1)
                self.conv2 = GATConv(hidden_dim * 4, hidden_dim, heads=1, dropout=0.1)
            elif model_type == 'sage':
                self.conv1 = SAGEConv(input_dim, hidden_dim)
                self.conv2 = SAGEConv(hidden_dim, hidden_dim)
            else:
                raise ValueError(f"Unsupported model type: {model_type}")
            
            # Classification layers
            self.dropout = nn.Dropout(0.5)
            self.classifier = nn.Linear(hidden_dim, output_dim)
            
        except Exception as e:
            self.initialized = False
            logger.warning(f"Failed to initialize GNNPhishingDetector: {e}")
    
    def forward(self, data):
        """
        Forward pass through the GNN
        
        Args:
            data: PyTorch Geometric Data object containing graph data
            
        Returns:
            Output logits for each node
        """
        # Return None if not properly initialized
        if not self.initialized or not HAS_TORCH_GEOMETRIC:
            return None
            
        try:
            # Only proceed if we have all required components
            if F is None or Data is None:
                return None
                
            x, edge_index = data.x, data.edge_index
            
            # First GNN layer
            x = self.conv1(x, edge_index)
            x = F.relu(x)
            x = self.dropout(x)
            
            # Second GNN layer
            x = self.conv2(x, edge_index)
            x = F.relu(x)
            
            # Classification
            x = self.classifier(x)
            
            return x
        except Exception as e:
            logger.warning(f"GNN forward pass failed: {e}")
            return None

class DomainFeatureExtractor:
    """Extract features from domains for GNN analysis"""
    
    def __init__(self):
        # Suspicious TLDs commonly used in phishing
        self.suspicious_tlds = {
            'tk', 'ml', 'ga', 'cf', 'xyz', 'top', 'work', 'click', 'download', 
            'zip', 'review', 'country', 'kim', 'cricket', 'science', 'stream'
        }
        
        # Common phishing keywords in domains
        self.phishing_keywords = {
            'paypal', 'amazon', 'microsoft', 'google', 'apple', 'facebook',
            'secure', 'login', 'verify', 'update', 'account', 'bank',
            'payment', 'signin', 'wallet', 'support', 'help'
        }
    
    def extract_domain_features(self, domain: str) -> List[float]:
        """
        Extract numerical features from a domain name
        
        Args:
            domain: Domain name to analyze
            
        Returns:
            List of numerical features
        """
        if not domain:
            return [0.0] * 16
            
        # Split domain into parts
        parts = domain.split('.')
        if len(parts) < 2:
            parts = [domain, '']
            
        subdomain = '.'.join(parts[:-2]) if len(parts) > 2 else ''
        main_domain = parts[-2] if len(parts) >= 2 else parts[0]
        tld = parts[-1] if parts else ''
        
        # Feature extraction
        features = []
        
        # Basic length features
        features.append(float(len(domain)))  # Total domain length
        features.append(float(len(main_domain)))  # Main domain length
        features.append(float(len(tld)))  # TLD length
        features.append(float(len(subdomain)))  # Subdomain length
        
        # Character analysis
        digit_count = sum(1 for c in domain if c.isdigit())
        features.append(float(digit_count))  # Number of digits
        features.append(float(digit_count / len(domain)) if domain else 0.0)  # Digit ratio
        
        hyphen_count = domain.count('-')
        features.append(float(hyphen_count))  # Number of hyphens
        features.append(float(hyphen_count / len(domain)) if domain else 0.0)  # Hyphen ratio
        
        # Entropy (randomness measure)
        features.append(self._calculate_entropy(domain))
        
        # Suspicious indicators
        features.append(1.0 if tld.lower() in self.suspicious_tlds else 0.0)  # Suspicious TLD
        features.append(float(len([k for k in self.phishing_keywords if k in domain.lower()])))  # Phishing keywords
        
        # Subdomain analysis
        subdomain_parts = subdomain.split('.') if subdomain else []
        features.append(float(len(subdomain_parts)))  # Number of subdomain levels
        features.append(float(sum(1 for part in subdomain_parts if part in self.phishing_keywords)))  # Suspicious subdomains
        
        # Age-related features (mock values since we don't have real WHOIS data here)
        features.append(random.uniform(0, 365))  # Mock domain age in days
        features.append(1.0 if random.random() < 0.1 else 0.0)  # Mock "is_new_domain" flag
        
        return features
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string"""
        if not text:
            return 0.0
            
        # Count character frequencies
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        length = len(text)
        entropy = 0.0
        
        for count in char_counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * np.log2(probability)
        
        return entropy

class GNNPhishingAnalyzer:
    """Main GNN-based phishing analyzer"""
    
    def __init__(self):
        self.has_torch_geometric = HAS_TORCH_GEOMETRIC
        self.has_networkx = HAS_NETWORKX
        self.feature_extractor = DomainFeatureExtractor()
        
        # Initialize model (mock if torch geometric not available)
        if self.has_torch_geometric and torch is not None:
            try:
                self.model = GNNPhishingDetector(input_dim=16, hidden_dim=64, output_dim=2)
                # Check if the model was properly initialized
                self.is_loaded = hasattr(self.model, 'initialized') and self.model.initialized
                if self.is_loaded:
                    logger.info("GNN phishing detector initialized successfully")
                else:
                    self.is_loaded = False
                    logger.warning("GNN phishing detector failed to initialize properly")
            except Exception as e:
                logger.warning(f"Failed to initialize GNN model: {e}")
                self.is_loaded = False
        else:
            self.is_loaded = False
            logger.warning("PyTorch Geometric not available, using mock GNN analysis")
    
    async def analyze_domain_network(self, target_domain: str, 
                                   related_domains: List[str]) -> Dict:
        """
        Analyze a network of related domains using GNN for phishing detection
        
        Args:
            target_domain: The domain to analyze
            related_domains: List of related domains
            
        Returns:
            Dict containing GNN analysis results
        """
        results = {
            'target_domain': target_domain,
            'timestamp': datetime.now().isoformat(),
            'network_analysis': {},
            'gnn_predictions': {},
            'risk_assessment': {},
            'explanations': []
        }
        
        try:
            # Build domain network graph
            graph_data = await self._build_domain_network(target_domain, related_domains)
            results['network_analysis'] = graph_data
            
            # Run GNN analysis if model is available
            if self.is_loaded and self.has_torch_geometric:
                gnn_results = await self._run_gnn_analysis(graph_data)
                results['gnn_predictions'] = gnn_results
            else:
                # Mock GNN analysis based on heuristic features
                mock_results = await self._mock_gnn_analysis(graph_data)
                results['gnn_predictions'] = mock_results
            
            # Calculate risk assessment
            risk_assessment = self._calculate_gnn_risk_score(results)
            results['risk_assessment'] = risk_assessment
            
        except Exception as e:
            logger.error(f"GNN analysis failed for {target_domain}: {e}")
            results['error'] = str(e)
            results['risk_assessment'] = {
                'risk_score': 30,  # Default medium-low risk on error
                'explanations': [f'GNN analysis failed: {str(e)}']
            }
        
        return results
    
    async def _build_domain_network(self, target_domain: str, 
                                  related_domains: List[str]) -> Dict:
        """
        Build a network graph of domains and their relationships
        
        Args:
            target_domain: The main domain to analyze
            related_domains: Related domains to include in the network
            
        Returns:
            Dict containing graph structure and node features
        """
        # Check if we have NetworkX available
        if not self.has_networkx or nx is None:
            # Fallback to simple adjacency list representation
            return self._build_simple_network(target_domain, related_domains)
        
        try:
            # Create NetworkX graph
            graph = nx.Graph()
            
            # Add target domain
            target_features = self.feature_extractor.extract_domain_features(target_domain)
            graph.add_node(target_domain, features=target_features, is_target=True)
            
            # Add related domains
            for domain in related_domains[:50]:  # Limit to prevent huge graphs
                if domain != target_domain:
                    features = self.feature_extractor.extract_domain_features(domain)
                    graph.add_node(domain, features=features, is_target=False)
            
            # Add edges based on similarities
            nodes = list(graph.nodes())
            for i, node1 in enumerate(nodes):
                features1 = graph.nodes[node1]['features']
                for j, node2 in enumerate(nodes):
                    if i < j:  # Avoid duplicate edges
                        features2 = graph.nodes[node2]['features']
                        # Calculate similarity (simplified)
                        similarity = self._calculate_domain_similarity(features1, features2)
                        if similarity > 0.3:  # Only add edges above threshold
                            graph.add_edge(node1, node2, weight=similarity)
            
            # Convert to format suitable for PyTorch Geometric
            node_features = []
            node_names = []
            for node in graph.nodes():
                node_features.append(graph.nodes[node]['features'])
                node_names.append(node)
            
            # Create edge index
            edge_index = []
            edge_weights = []
            for edge in graph.edges(data=True):
                source_idx = node_names.index(edge[0])
                target_idx = node_names.index(edge[1])
                edge_index.append([source_idx, target_idx])
                edge_weights.append(edge[2].get('weight', 1.0))
            
            return {
                'node_names': node_names,
                'node_features': node_features,
                'edge_index': edge_index,
                'edge_weights': edge_weights,
                'graph_stats': {
                    'node_count': len(node_names),
                    'edge_count': len(edge_index),
                    'density': len(edge_index) / (len(node_names) * (len(node_names) - 1) / 2) if len(node_names) > 1 else 0
                }
            }
        except Exception as e:
            logger.error(f"Failed to build domain network: {e}")
            # Fallback to simple network
            return self._build_simple_network(target_domain, related_domains)
    
    def _build_simple_network(self, target_domain: str, 
                            related_domains: List[str]) -> Dict:
        """Build simple network without NetworkX"""
        # Extract features for all domains
        node_names = [target_domain] + [d for d in related_domains[:50] if d != target_domain]
        node_features = [self.feature_extractor.extract_domain_features(name) for name in node_names]
        
        # Create simple adjacency based on feature similarity
        edge_index = []
        edge_weights = []
        
        for i, features1 in enumerate(node_features):
            for j, features2 in enumerate(node_features):
                if i < j:
                    similarity = self._calculate_domain_similarity(features1, features2)
                    if similarity > 0.3:
                        edge_index.append([i, j])
                        edge_weights.append(similarity)
        
        return {
            'node_names': node_names,
            'node_features': node_features,
            'edge_index': edge_index,
            'edge_weights': edge_weights,
            'graph_stats': {
                'node_count': len(node_names),
                'edge_count': len(edge_index),
                'density': len(edge_index) / (len(node_names) * (len(node_names) - 1) / 2) if len(node_names) > 1 else 0
            }
        }
    
    def _calculate_domain_similarity(self, features1: List[float], 
                                   features2: List[float]) -> float:
        """Calculate similarity between two domains based on features"""
        if len(features1) != len(features2):
            return 0.0
        
        # Cosine similarity
        dot_product = sum(a * b for a, b in zip(features1, features2))
        magnitude1 = sum(a * a for a in features1) ** 0.5
        magnitude2 = sum(b * b for b in features2) ** 0.5
        
        if magnitude1 == 0 or magnitude2 == 0:
            return 0.0
        
        return dot_product / (magnitude1 * magnitude2)
    
    async def _run_gnn_analysis(self, graph_data: Dict) -> Dict:
        """
        Run actual GNN analysis on domain network
        
        Args:
            graph_data: Graph structure and features
            
        Returns:
            Dict containing GNN predictions
        """
        # Check if we have the required dependencies
        if (not self.is_loaded or not self.has_torch_geometric or 
            torch is None or Data is None or F is None):
            return {}
        
        try:
            # Convert data to PyTorch Geometric format
            node_features = torch.tensor(graph_data['node_features'], dtype=torch.float)
            edge_index = torch.tensor(graph_data['edge_index'], dtype=torch.long).t().contiguous()
            
            # Create PyTorch Geometric Data object
            data = Data(x=node_features, edge_index=edge_index)
            
            # Run model (check if model has eval method)
            if hasattr(self.model, 'eval') and callable(getattr(self.model, 'eval', None)):
                self.model.eval()
            with torch.no_grad():
                logits = self.model.forward(data)
                if logits is not None:
                    probabilities = F.softmax(logits, dim=1)
                else:
                    # Fallback if forward pass failed
                    return {}
            
            # Extract predictions for each node
            predictions = {}
            node_names = graph_data['node_names']
            
            for i, node_name in enumerate(node_names):
                if i < len(probabilities):
                    prob_safe = probabilities[i][0].item()
                    prob_phishing = probabilities[i][1].item()
                    
                    predictions[node_name] = {
                        'probability_safe': prob_safe,
                        'probability_phishing': prob_phishing,
                        'prediction': 'phishing' if prob_phishing > prob_safe else 'safe',
                        'confidence': max(prob_safe, prob_phishing)
                    }
            
            return {
                'predictions': predictions,
                'model_type': 'GNN',
                'confidence_scores': {
                    'overall': float(probabilities.max().item()) if len(probabilities) > 0 else 0.0,
                    'mean': float(probabilities.max(dim=1).values.mean().item()) if len(probabilities) > 0 else 0.0
                }
            }
            
        except Exception as e:
            logger.error(f"GNN analysis failed: {e}")
            return {'error': str(e)}
    
    async def _mock_gnn_analysis(self, graph_data: Dict) -> Dict:
        """
        Mock GNN analysis based on heuristic features
        
        Args:
            graph_data: Graph structure and features
            
        Returns:
            Dict containing mock GNN predictions
        """
        predictions = {}
        node_names = graph_data['node_names']
        node_features = graph_data['node_features']
        
        for i, (node_name, features) in enumerate(zip(node_names, node_features)):
            # Use heuristic-based phishing probability
            phishing_score = self._heuristic_phishing_score(features)
            
            predictions[node_name] = {
                'probability_safe': 1.0 - phishing_score,
                'probability_phishing': phishing_score,
                'prediction': 'phishing' if phishing_score > 0.5 else 'safe',
                'confidence': abs(phishing_score - 0.5) * 2 + 0.5  # Confidence based on distance from 0.5
            }
        
        return {
            'predictions': predictions,
            'model_type': 'Heuristic_Mock',
            'confidence_scores': {
                'overall': 0.75,  # Mock confidence
                'mean': 0.70
            }
        }
    
    def _heuristic_phishing_score(self, features: List[float]) -> float:
        """
        Calculate phishing probability using heuristic features
        
        Args:
            features: Domain features
            
        Returns:
            Phishing probability (0.0 to 1.0)
        """
        if len(features) < 16:
            return 0.5  # Default neutral score
        
        score = 0.0
        
        # Suspicious TLD (feature 9)
        if features[9] > 0.5:
            score += 0.3
        
        # Phishing keywords count (feature 10)
        score += min(features[10] * 0.1, 0.2)
        
        # High entropy (feature 8)
        if features[8] > 3.0:
            score += 0.15
        
        # Many digits (feature 5)
        if features[5] > 0.3:
            score += 0.1
        
        # Many hyphens (feature 7)
        if features[7] > 0.2:
            score += 0.1
        
        # Very short or very long domain (feature 0)
        if features[0] < 5 or features[0] > 50:
            score += 0.05
        
        # Suspicious subdomains (feature 13)
        score += min(features[13] * 0.1, 0.15)
        
        # New domain indicator (feature 15)
        if features[15] > 0.5:
            score += 0.1
        
        return min(score, 1.0)
    
    def _calculate_gnn_risk_score(self, analysis_results: Dict) -> Dict:
        """
        Calculate overall risk score from GNN analysis
        
        Args:
            analysis_results: Results from GNN analysis
            
        Returns:
            Dict containing risk assessment
        """
        risk_score = 0
        explanations = []
        risk_factors = []
        
        gnn_predictions = analysis_results.get('gnn_predictions', {})
        predictions = gnn_predictions.get('predictions', {})
        target_domain = analysis_results.get('target_domain', '')
        
        if predictions and target_domain in predictions:
            target_prediction = predictions[target_domain]
            
            # Risk based on phishing probability
            phishing_prob = target_prediction.get('probability_phishing', 0.0)
            risk_score = int(phishing_prob * 100)
            
            if phishing_prob > 0.7:
                risk_level = 'high'
                explanations.append(f'GNN model indicates high phishing probability ({phishing_prob:.2f})')
                risk_factors.append('gnn_high_phishing_probability')
            elif phishing_prob > 0.5:
                risk_level = 'medium'
                explanations.append(f'GNN model indicates moderate phishing probability ({phishing_prob:.2f})')
                risk_factors.append('gnn_moderate_phishing_probability')
            else:
                risk_level = 'low'
                explanations.append(f'GNN model indicates low phishing probability ({phishing_prob:.2f})')
            
            # Add confidence information
            confidence = target_prediction.get('confidence', 0.0)
            explanations.append(f'GNN prediction confidence: {confidence:.2f}')
        else:
            # Default risk for missing predictions
            risk_score = 30
            explanations.append('GNN analysis incomplete or unavailable')
            risk_factors.append('gnn_analysis_incomplete')
        
        # Network structure risk factors
        network_analysis = analysis_results.get('network_analysis', {})
        graph_stats = network_analysis.get('graph_stats', {})
        
        # High density might indicate coordinated phishing campaign
        density = graph_stats.get('density', 0)
        if density > 0.5:
            risk_score += 15
            explanations.append(f'High network density ({density:.2f}) suggests coordinated infrastructure')
            risk_factors.append('high_network_density')
        
        # Many connected domains might indicate botnet or phishing kit
        node_count = graph_stats.get('node_count', 0)
        if node_count > 10:
            risk_score += 10
            explanations.append(f'Connected to {node_count} related domains')
            risk_factors.append('many_related_domains')
        
        # Cap risk score at 100
        risk_score = min(risk_score, 100)
        
        return {
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'explanations': explanations,
            'confidence': gnn_predictions.get('confidence_scores', {}).get('mean', 0.0)
        }

# Global instance
gnn_phishing_analyzer = GNNPhishingAnalyzer()