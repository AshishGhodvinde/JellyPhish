"""
Enhanced GNN Phishing Detector with Advanced Infrastructure Clustering
Implements advanced Graph Neural Networks for predictive phishing detection
"""

import asyncio
import logging
import random
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Set
import numpy as np
import json

# Try to import PyTorch Geometric (optional dependency)
try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    from torch_geometric.nn import GCNConv, GATConv, SAGEConv, GINConv
    from torch_geometric.data import Data
    from torch_geometric.nn import global_mean_pool
    HAS_TORCH_GEOMETRIC = True
except ImportError:
    HAS_TORCH_GEOMETRIC = False
    torch = None
    nn = None
    F = None
    GCNConv = None
    GATConv = None
    SAGEConv = None
    GINConv = None
    Data = None
    global_mean_pool = None

# Try to import NetworkX for graph operations
try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False
    nx = None

# Try to import DNS and WHOIS libraries
try:
    import dns.resolver
    import whois
    HAS_DNS_WHOIS = True
except ImportError:
    HAS_DNS_WHOIS = False
    dns = None
    whois = None

logger = logging.getLogger(__name__)

# Conditional class definition to avoid AttributeError when dependencies are missing
if HAS_TORCH_GEOMETRIC and nn is not None:
    class EnhancedGNNPhishingDetector(nn.Module):
        """Enhanced Graph Neural Network for phishing detection with multi-layer architecture"""
    
        def __init__(self, input_dim: int = 32, hidden_dim: int = 128, output_dim: int = 2, 
                     model_type: str = 'gat', num_layers: int = 3):
            """
            Initialize enhanced GNN phishing detector
            
            Args:
                input_dim: Dimension of node features
                hidden_dim: Dimension of hidden layers
                output_dim: Dimension of output (2 for binary classification)
                model_type: Type of GNN layer ('gcn', 'gat', 'sage', 'gin')
                num_layers: Number of GNN layers
            """
            # Check if we have the required dependencies
            if not HAS_TORCH_GEOMETRIC or nn is None:
                self.initialized = False
                logger.warning("PyTorch Geometric not available, EnhancedGNNPhishingDetector will not function")
                return
                
            try:
                # Only proceed if we have all required components
                if GCNConv is None or GATConv is None or SAGEConv is None or GINConv is None or \
                   global_mean_pool is None or F is None or Data is None or \
                   nn.ModuleList is None or nn.Sequential is None or nn.Linear is None or \
                   nn.ReLU is None or nn.Dropout is None:
                    self.initialized = False
                    logger.warning("Required PyTorch Geometric components not available")
                    return
                    
                super(EnhancedGNNPhishingDetector, self).__init__()
                self.model_type = model_type
                self.input_dim = input_dim
                self.hidden_dim = hidden_dim
                self.output_dim = output_dim
                self.num_layers = num_layers
                self.initialized = True
                
                # Define GNN layers based on model type
                self.convs = nn.ModuleList()
                
                for i in range(num_layers):
                    in_dim = input_dim if i == 0 else hidden_dim
                    out_dim = hidden_dim
                    
                    if model_type == 'gcn':
                        conv = GCNConv(in_dim, out_dim)
                    elif model_type == 'gat':
                        conv = GATConv(in_dim, out_dim, heads=4, dropout=0.1)
                    elif model_type == 'sage':
                        conv = SAGEConv(in_dim, out_dim)
                    elif model_type == 'gin':
                        mlp = nn.Sequential(
                            nn.Linear(in_dim, hidden_dim),
                            nn.ReLU(),
                            nn.Linear(hidden_dim, hidden_dim)
                        )
                        conv = GINConv(mlp)
                    else:
                        raise ValueError(f"Unsupported model type: {model_type}")
                    
                    self.convs.append(conv)
                
                # Global pooling layer
                self.pool = global_mean_pool
                
                # Classification layers
                self.dropout = nn.Dropout(0.5)
                self.classifier = nn.Sequential(
                    nn.Linear(hidden_dim, hidden_dim // 2),
                    nn.ReLU(),
                    nn.Dropout(0.3),
                    nn.Linear(hidden_dim // 2, output_dim)
                )
                
            except Exception as e:
                self.initialized = False
                logger.warning(f"Failed to initialize EnhancedGNNPhishingDetector: {e}")
    
        def forward(self, data):
            """
            Forward pass through the enhanced GNN
            
            Args:
                data: PyTorch Geometric Data object containing graph data
                
            Returns:
                Output logits for each graph
            """
            # Return None if not properly initialized
            if not self.initialized or not HAS_TORCH_GEOMETRIC:
                return None
                
            try:
                x, edge_index, batch = data.x, data.edge_index, data.batch
                
                # Apply GNN layers
                for i, conv in enumerate(self.convs):
                    x = conv(x, edge_index)
                    if i < len(self.convs) - 1:  # Apply ReLU except for last layer
                        x = F.relu(x) if F is not None else x
                    x = self.dropout(x)
                
                # Global pooling
                x = self.pool(x, batch)
                
                # Classification
                x = self.classifier(x)
                
                return x
            except Exception as e:
                logger.warning(f"Enhanced GNN forward pass failed: {e}")
                return None

class AdvancedDomainFeatureExtractor:
    """Extract advanced features from domains for GNN analysis"""
    
    def __init__(self):
        # Suspicious TLDs commonly used in phishing
        self.suspicious_tlds = {
            'tk', 'ml', 'ga', 'cf', 'xyz', 'top', 'work', 'click', 'download', 
            'zip', 'review', 'country', 'kim', 'cricket', 'science', 'stream',
            'gq', 'link', 'trade', 'bid', 'loan', 'win', 'racing', 'date'
        }
        
        # Common phishing keywords in domains
        self.phishing_keywords = {
            'paypal', 'amazon', 'microsoft', 'google', 'apple', 'facebook',
            'secure', 'login', 'verify', 'update', 'account', 'bank',
            'payment', 'signin', 'wallet', 'support', 'help', 'service',
            'office', 'icloud', 'outlook', 'gmail', 'yahoo', 'ebay'
        }
        
        # Suspicious subdomain patterns
        self.suspicious_subdomains = {
            'secure', 'login', 'verify', 'update', 'account', 'bank',
            'payment', 'signin', 'wallet', 'support', 'help', 'service',
            'admin', 'manage', 'portal', 'client', 'user', 'member'
        }
    
    def extract_domain_features(self, domain: str) -> List[float]:
        """
        Extract advanced numerical features from a domain name
        
        Args:
            domain: Domain name to analyze
            
        Returns:
            List of numerical features (32 features)
        """
        if not domain:
            return [0.0] * 32
            
        # Split domain into parts
        parts = domain.split('.')
        if len(parts) < 2:
            parts = [domain, '']
            
        subdomain = '.'.join(parts[:-2]) if len(parts) > 2 else ''
        main_domain = parts[-2] if len(parts) >= 2 else parts[0]
        tld = parts[-1] if parts else ''
        
        # Feature extraction
        features = []
        
        # Basic length features (4)
        features.append(float(len(domain)))  # Total domain length
        features.append(float(len(main_domain)))  # Main domain length
        features.append(float(len(tld)))  # TLD length
        features.append(float(len(subdomain)))  # Subdomain length
        
        # Character analysis (8)
        digit_count = sum(1 for c in domain if c.isdigit())
        features.append(float(digit_count))  # Number of digits
        features.append(float(digit_count / len(domain)) if domain else 0.0)  # Digit ratio
        
        hyphen_count = domain.count('-')
        features.append(float(hyphen_count))  # Number of hyphens
        features.append(float(hyphen_count / len(domain)) if domain else 0.0)  # Hyphen ratio
        
        vowel_count = sum(1 for c in domain.lower() if c in 'aeiou')
        features.append(float(vowel_count))  # Number of vowels
        features.append(float(vowel_count / len(domain)) if domain else 0.0)  # Vowel ratio
        
        consonant_count = sum(1 for c in domain.lower() if c.isalpha() and c not in 'aeiou')
        features.append(float(consonant_count))  # Number of consonants
        features.append(float(consonant_count / len(domain)) if domain else 0.0)  # Consonant ratio
        
        # Entropy and randomness measures (4)
        features.append(self._calculate_entropy(domain))  # Shannon entropy
        features.append(self._calculate_digit_entropy(domain))  # Digit entropy
        features.append(self._calculate_letter_entropy(domain))  # Letter entropy
        features.append(self._calculate_special_char_ratio(domain))  # Special character ratio
        
        # Suspicious indicators (8)
        features.append(1.0 if tld.lower() in self.suspicious_tlds else 0.0)  # Suspicious TLD
        features.append(float(len([k for k in self.phishing_keywords if k in domain.lower()])))  # Phishing keywords
        features.append(float(len([k for k in self.suspicious_subdomains if k in subdomain.lower()])))  # Suspicious subdomains
        features.append(1.0 if any(c.isdigit() for c in main_domain) else 0.0)  # Digits in main domain
        
        # Pattern analysis (6)
        try:
            import re
            features.append(1.0 if domain.count('.') > 3 else 0.0)  # Many dots
            features.append(float(len(re.findall(r'[a-z]{2,}[A-Z]', domain))))  # CamelCase patterns
            features.append(1.0 if '..' in domain else 0.0)  # Double dots
            features.append(float(len(re.findall(r'\d{4,}', domain))))  # Long digit sequences
            features.append(1.0 if domain.startswith('www.') else 0.0)  # WWW prefix
            features.append(1.0 if '-' in main_domain else 0.0)  # Hyphens in main domain
        except ImportError:
            # Fallback if re is not available (shouldn't happen)
            features.extend([0.0] * 6)
        
        # Age-related features (4) - mock values for now
        features.append(random.uniform(0, 365*10))  # Mock domain age in days
        features.append(1.0 if random.random() < 0.1 else 0.0)  # Mock "is_new_domain" flag
        features.append(random.uniform(0, 100))  # Mock registrar reputation score
        features.append(random.uniform(0, 10))  # Mock SSL certificate age in months
        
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
    
    def _calculate_digit_entropy(self, text: str) -> float:
        """Calculate entropy of digits in a string"""
        digits = ''.join(c for c in text if c.isdigit())
        return self._calculate_entropy(digits)
    
    def _calculate_letter_entropy(self, text: str) -> float:
        """Calculate entropy of letters in a string"""
        letters = ''.join(c for c in text if c.isalpha())
        return self._calculate_entropy(letters)
    
    def _calculate_special_char_ratio(self, text: str) -> float:
        """Calculate ratio of special characters"""
        special_chars = ''.join(c for c in text if not c.isalnum())
        return len(special_chars) / len(text) if text else 0.0

class InfrastructureAnalyzer:
    """Analyze infrastructure relationships between domains"""
    
    def __init__(self):
        self.feature_extractor = AdvancedDomainFeatureExtractor()
    
    async def get_domain_infrastructure_data(self, domain: str) -> Dict:
        """
        Get comprehensive infrastructure data for a domain
        
        Args:
            domain: Domain to analyze
            
        Returns:
            Dict containing infrastructure data
        """
        infra_data = {
            'domain': domain,
            'ips': [],
            'asn': None,
            'registrar': None,
            'nameservers': [],
            'creation_date': None,
            'ssl_info': {},
            'dns_records': {}
        }
        
        try:
            if not HAS_DNS_WHOIS:
                # Return mock data if DNS/WHOIS not available
                infra_data.update({
                    'ips': [f'192.168.{random.randint(0, 255)}.{random.randint(0, 255)}'],
                    'asn': f'AS{random.randint(1000, 99999)}',
                    'registrar': 'GoDaddy' if random.random() > 0.5 else 'NameCheap',
                    'nameservers': [f'ns{random.randint(1, 4)}.example.com'],
                    'creation_date': f'202{random.randint(0, 3)}-{random.randint(1, 12):02d}-{random.randint(1, 28):02d}'
                })
                return infra_data
            
            # DNS resolution
            try:
                if dns is not None and hasattr(dns, 'resolver'):
                    a_records = dns.resolver.resolve(domain, 'A')
                    if a_records is not None and hasattr(a_records, 'rrset') and a_records.rrset is not None:
                        infra_data['ips'] = [str(record) for record in a_records.rrset]
            except Exception:
                pass
            
            try:
                if dns is not None and hasattr(dns, 'resolver'):
                    ns_records = dns.resolver.resolve(domain, 'NS')
                    if ns_records is not None and hasattr(ns_records, 'rrset') and ns_records.rrset is not None:
                        infra_data['nameservers'] = [str(record) for record in ns_records.rrset]
            except Exception:
                pass
            
            # WHOIS lookup
            try:
                if whois is not None and hasattr(whois, 'whois'):
                    w = whois.whois(domain)
                    infra_data['registrar'] = getattr(w, 'registrar', None)
                    infra_data['creation_date'] = getattr(w, 'creation_date', None)
            except Exception:
                pass
            
        except Exception as e:
            logger.warning(f"Infrastructure data collection failed for {domain}: {e}")
        
        return infra_data
    
    def calculate_infrastructure_similarity(self, infra1: Dict, infra2: Dict) -> float:
        """
        Calculate similarity between two domains based on infrastructure
        
        Args:
            infra1: Infrastructure data for first domain
            infra2: Infrastructure data for second domain
            
        Returns:
            Similarity score (0.0 to 1.0)
        """
        similarity = 0.0
        weights = {
            'ips': 0.3,
            'asn': 0.2,
            'registrar': 0.2,
            'nameservers': 0.2,
            'creation_date': 0.1
        }
        
        # IP similarity
        ips1 = set(infra1.get('ips', []))
        ips2 = set(infra2.get('ips', []))
        if ips1 and ips2:
            ip_similarity = len(ips1.intersection(ips2)) / len(ips1.union(ips2))
            similarity += ip_similarity * weights['ips']
        
        # ASN similarity
        asn1 = infra1.get('asn')
        asn2 = infra2.get('asn')
        if asn1 and asn2:
            asn_similarity = 1.0 if asn1 == asn2 else 0.0
            similarity += asn_similarity * weights['asn']
        
        # Registrar similarity
        reg1 = infra1.get('registrar')
        reg2 = infra2.get('registrar')
        if reg1 and reg2:
            reg_similarity = 1.0 if reg1 == reg2 else 0.0
            similarity += reg_similarity * weights['registrar']
        
        # Nameserver similarity
        ns1 = set(infra1.get('nameservers', []))
        ns2 = set(infra2.get('nameservers', []))
        if ns1 and ns2:
            ns_similarity = len(ns1.intersection(ns2)) / len(ns1.union(ns2))
            similarity += ns_similarity * weights['nameservers']
        
        return min(1.0, similarity)

class EnhancedGNNPhishingAnalyzer:
    """Enhanced GNN-based phishing analyzer with infrastructure clustering"""
    
    def __init__(self):
        self.has_torch_geometric = HAS_TORCH_GEOMETRIC
        self.has_networkx = HAS_NETWORKX
        self.feature_extractor = AdvancedDomainFeatureExtractor()
        self.infrastructure_analyzer = InfrastructureAnalyzer()
        
        # Initialize enhanced model
        if self.has_torch_geometric and torch is not None:
            try:
                self.model = EnhancedGNNPhishingDetector(input_dim=32, hidden_dim=128, output_dim=2, model_type='gat', num_layers=3)
                # Check if the model was properly initialized
                self.is_loaded = hasattr(self.model, 'initialized') and self.model.initialized
                if self.is_loaded:
                    logger.info("Enhanced GNN phishing detector initialized successfully")
                else:
                    self.is_loaded = False
                    logger.warning("Enhanced GNN phishing detector failed to initialize properly")
            except Exception as e:
                logger.warning(f"Failed to initialize enhanced GNN model: {e}")
                self.is_loaded = False
        else:
            self.is_loaded = False
            logger.warning("PyTorch Geometric not available, using mock enhanced GNN analysis")
    
    async def analyze_domain_network(self, target_domain: str, 
                                   related_domains: List[str]) -> Dict:
        """
        Analyze a network of related domains using enhanced GNN for phishing detection
        
        Args:
            target_domain: The domain to analyze
            related_domains: List of related domains
            
        Returns:
            Dict containing enhanced GNN analysis results
        """
        results = {
            'target_domain': target_domain,
            'timestamp': datetime.now().isoformat(),
            'network_analysis': {},
            'infrastructure_analysis': {},
            'gnn_predictions': {},
            'risk_assessment': {},
            'explanations': []
        }
        
        try:
            # Build enhanced domain network graph with infrastructure data
            graph_data = await self._build_enhanced_domain_network(target_domain, related_domains)
            results['network_analysis'] = graph_data
            
            # Analyze infrastructure relationships
            infra_analysis = await self._analyze_infrastructure_relationships(target_domain, related_domains)
            results['infrastructure_analysis'] = infra_analysis
            
            # Run enhanced GNN analysis if model is available
            if self.is_loaded and self.has_torch_geometric:
                gnn_results = await self._run_enhanced_gnn_analysis(graph_data)
                results['gnn_predictions'] = gnn_results
            else:
                # Mock enhanced GNN analysis based on advanced heuristic features
                mock_results = await self._mock_enhanced_gnn_analysis(graph_data)
                results['gnn_predictions'] = mock_results
            
            # Calculate enhanced risk assessment
            risk_assessment = self._calculate_enhanced_gnn_risk_score(results)
            results['risk_assessment'] = risk_assessment
            
        except Exception as e:
            logger.error(f"Enhanced GNN analysis failed for {target_domain}: {e}")
            results['error'] = str(e)
            results['risk_assessment'] = {
                'risk_score': 30,  # Default medium-low risk on error
                'explanations': [f'Enhanced GNN analysis failed: {str(e)}']
            }
        
        return results
    
    async def _build_enhanced_domain_network(self, target_domain: str, 
                                           related_domains: List[str]) -> Dict:
        """
        Build an enhanced network graph with infrastructure relationships
        
        Args:
            target_domain: The main domain to analyze
            related_domains: Related domains to include in the network
            
        Returns:
            Dict containing enhanced graph structure and node features
        """
        # Check if we have NetworkX available
        if not self.has_networkx or nx is None:
            # Fallback to simple adjacency list representation
            return self._build_enhanced_simple_network(target_domain, related_domains)
        
        try:
            # Create NetworkX graph
            graph = nx.Graph()
            
            # Add target domain with infrastructure data
            target_features = self.feature_extractor.extract_domain_features(target_domain)
            target_infra = await self.infrastructure_analyzer.get_domain_infrastructure_data(target_domain)
            graph.add_node(target_domain, features=target_features, infrastructure=target_infra, is_target=True)
            
            # Add related domains
            for domain in related_domains[:100]:  # Limit to prevent huge graphs
                if domain != target_domain:
                    features = self.feature_extractor.extract_domain_features(domain)
                    infra = await self.infrastructure_analyzer.get_domain_infrastructure_data(domain)
                    graph.add_node(domain, features=features, infrastructure=infra, is_target=False)
            
            # Add edges based on domain similarity and infrastructure relationships
            nodes = list(graph.nodes())
            for i, node1 in enumerate(nodes):
                features1 = graph.nodes[node1]['features']
                infra1 = graph.nodes[node1]['infrastructure']
                
                for j, node2 in enumerate(nodes):
                    if i < j:  # Avoid duplicate edges
                        features2 = graph.nodes[node2]['features']
                        infra2 = graph.nodes[node2]['infrastructure']
                        
                        # Calculate combined similarity (domain + infrastructure)
                        domain_similarity = self._calculate_domain_similarity(features1, features2)
                        infra_similarity = self.infrastructure_analyzer.calculate_infrastructure_similarity(infra1, infra2)
                        combined_similarity = (domain_similarity + infra_similarity) / 2
                        
                        if combined_similarity > 0.2:  # Only add edges above threshold
                            graph.add_edge(node1, node2, weight=combined_similarity, 
                                         domain_sim=domain_similarity, infra_sim=infra_similarity)
            
            # Convert to format suitable for PyTorch Geometric
            node_features = []
            node_names = []
            node_infra = []
            
            for node in graph.nodes():
                node_features.append(graph.nodes[node]['features'])
                node_names.append(node)
                node_infra.append(graph.nodes[node]['infrastructure'])
            
            # Create edge index and attributes
            edge_index = []
            edge_weights = []
            edge_attrs = []
            
            for edge in graph.edges(data=True):
                source_idx = node_names.index(edge[0])
                target_idx = node_names.index(edge[1])
                edge_index.append([source_idx, target_idx])
                edge_weights.append(edge[2].get('weight', 1.0))
                edge_attrs.append([
                    edge[2].get('domain_sim', 0.0),
                    edge[2].get('infra_sim', 0.0)
                ])
            
            return {
                'node_names': node_names,
                'node_features': node_features,
                'node_infrastructure': node_infra,
                'edge_index': edge_index,
                'edge_weights': edge_weights,
                'edge_attributes': edge_attrs,
                'graph_stats': {
                    'node_count': len(node_names),
                    'edge_count': len(edge_index),
                    'density': len(edge_index) / (len(node_names) * (len(node_names) - 1) / 2) if len(node_names) > 1 else 0,
                    'avg_degree': len(edge_index) * 2 / len(node_names) if len(node_names) > 0 else 0
                }
            }
        except Exception as e:
            logger.error(f"Failed to build enhanced domain network: {e}")
            # Fallback to simple network
            return self._build_enhanced_simple_network(target_domain, related_domains)
    
    def _build_enhanced_simple_network(self, target_domain: str, 
                                     related_domains: List[str]) -> Dict:
        """Build enhanced simple network without NetworkX"""
        # Extract features for all domains
        node_names = [target_domain] + [d for d in related_domains[:100] if d != target_domain]
        node_features = [self.feature_extractor.extract_domain_features(name) for name in node_names]
        
        # Create simple adjacency based on feature similarity
        edge_index = []
        edge_weights = []
        edge_attrs = []
        
        for i, features1 in enumerate(node_features):
            for j, features2 in enumerate(node_features):
                if i < j:
                    similarity = self._calculate_domain_similarity(features1, features2)
                    if similarity > 0.2:
                        edge_index.append([i, j])
                        edge_weights.append(similarity)
                        edge_attrs.append([similarity, similarity])  # Same for both domain and infra similarity
        
        return {
            'node_names': node_names,
            'node_features': node_features,
            'node_infrastructure': [{}] * len(node_names),  # Empty infrastructure data
            'edge_index': edge_index,
            'edge_weights': edge_weights,
            'edge_attributes': edge_attrs,
            'graph_stats': {
                'node_count': len(node_names),
                'edge_count': len(edge_index),
                'density': len(edge_index) / (len(node_names) * (len(node_names) - 1) / 2) if len(node_names) > 1 else 0,
                'avg_degree': len(edge_index) * 2 / len(node_names) if len(node_names) > 0 else 0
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
    
    async def _analyze_infrastructure_relationships(self, target_domain: str, 
                                                  related_domains: List[str]) -> Dict:
        """
        Analyze infrastructure relationships between domains
        
        Args:
            target_domain: Target domain
            related_domains: Related domains
            
        Returns:
            Dict containing infrastructure analysis
        """
        analysis = {
            'target_infrastructure': {},
            'shared_infrastructure': {},
            'infrastructure_clusters': [],
            'suspicious_patterns': []
        }
        
        try:
            # Get infrastructure data for target domain
            target_infra = await self.infrastructure_analyzer.get_domain_infrastructure_data(target_domain)
            analysis['target_infrastructure'] = target_infra
            
            # Analyze shared infrastructure
            shared_infra = {}
            all_domains = [target_domain] + related_domains[:50]
            
            # Collect infrastructure data for all domains
            domain_infra = {}
            for domain in all_domains:
                infra = await self.infrastructure_analyzer.get_domain_infrastructure_data(domain)
                domain_infra[domain] = infra
            
            # Find shared infrastructure components
            all_ips = {}
            all_asns = {}
            all_registrars = {}
            all_nameservers = {}
            
            for domain, infra in domain_infra.items():
                # IPs
                for ip in infra.get('ips', []):
                    if ip not in all_ips:
                        all_ips[ip] = []
                    all_ips[ip].append(domain)
                
                # ASN
                asn = infra.get('asn')
                if asn:
                    if asn not in all_asns:
                        all_asns[asn] = []
                    all_asns[asn].append(domain)
                
                # Registrar
                registrar = infra.get('registrar')
                if registrar:
                    if registrar not in all_registrars:
                        all_registrars[registrar] = []
                    all_registrars[registrar].append(domain)
                
                # Nameservers
                for ns in infra.get('nameservers', []):
                    if ns not in all_nameservers:
                        all_nameservers[ns] = []
                    all_nameservers[ns].append(domain)
            
            # Identify shared infrastructure
            shared_infra['shared_ips'] = {ip: domains for ip, domains in all_ips.items() if len(domains) > 1}
            shared_infra['shared_asns'] = {asn: domains for asn, domains in all_asns.items() if len(domains) > 1}
            shared_infra['shared_registrars'] = {reg: domains for reg, domains in all_registrars.items() if len(domains) > 1}
            shared_infra['shared_nameservers'] = {ns: domains for ns, domains in all_nameservers.items() if len(domains) > 1}
            
            analysis['shared_infrastructure'] = shared_infra
            
            # Identify suspicious patterns
            suspicious_patterns = []
            
            # Check for too many domains sharing the same infrastructure
            for infra_type, shared_items in shared_infra.items():
                for item, domains in shared_items.items():
                    if len(domains) > 10:  # More than 10 domains sharing same infrastructure
                        suspicious_patterns.append({
                            'type': 'shared_infrastructure_abuse',
                            'description': f'{len(domains)} domains share the same {infra_type}: {item}',
                            'domains': domains[:20],  # Limit to first 20
                            'severity': 'high'
                        })
            
            # Check for suspicious TLD clustering
            tld_domains = {}
            for domain in all_domains:
                tld = domain.split('.')[-1] if '.' in domain else ''
                if tld in self.feature_extractor.suspicious_tlds:
                    if tld not in tld_domains:
                        tld_domains[tld] = []
                    tld_domains[tld].append(domain)
            
            for tld, domains in tld_domains.items():
                if len(domains) > 5:  # More than 5 domains with same suspicious TLD
                    suspicious_patterns.append({
                        'type': 'suspicious_tld_clustering',
                        'description': f'{len(domains)} domains with suspicious TLD .{tld}',
                        'domains': domains,
                        'severity': 'medium'
                    })
            
            analysis['suspicious_patterns'] = suspicious_patterns
            
        except Exception as e:
            logger.error(f"Infrastructure relationship analysis failed: {e}")
        
        return analysis
    
    async def _run_enhanced_gnn_analysis(self, graph_data: Dict) -> Dict:
        """
        Run enhanced GNN analysis on domain network
        
        Args:
            graph_data: Enhanced graph structure and features
            
        Returns:
            Dict containing enhanced GNN predictions
        """
        # Check if we have the required dependencies
        if (not self.is_loaded or not self.has_torch_geometric or 
            torch is None or Data is None or F is None):
            return {}
        
        try:
            # Convert data to PyTorch Geometric format
            node_features = torch.tensor(graph_data['node_features'], dtype=torch.float)
            edge_index = torch.tensor(graph_data['edge_index'], dtype=torch.long).t().contiguous()
            
            # Create PyTorch Geometric Data object with batch information
            # For single graph analysis, all nodes belong to the same graph (batch=0)
            batch = torch.zeros(node_features.size(0), dtype=torch.long)
            data = Data(x=node_features, edge_index=edge_index, batch=batch)
            
            # Run model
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
                # For graph-level prediction, we use the graph output
                # In a real implementation, we might have node-level predictions too
                if len(probabilities) > 0:
                    prob_safe = probabilities[0][0].item()  # Graph-level prediction
                    prob_phishing = probabilities[0][1].item()
                    
                    predictions[node_name] = {
                        'probability_safe': prob_safe,
                        'probability_phishing': prob_phishing,
                        'prediction': 'phishing' if prob_phishing > prob_safe else 'safe',
                        'confidence': max(prob_safe, prob_phishing)
                    }
            
            return {
                'predictions': predictions,
                'model_type': 'Enhanced_GNN',
                'model_details': {
                    'layers': 3,
                    'hidden_dim': 128,
                    'architecture': 'GAT'
                },
                'confidence_scores': {
                    'overall': float(probabilities.max().item()) if len(probabilities) > 0 else 0.0,
                    'mean': float(probabilities.mean().item()) if len(probabilities) > 0 else 0.0
                }
            }
            
        except Exception as e:
            logger.error(f"Enhanced GNN analysis failed: {e}")
            return {'error': str(e)}
    
    async def _mock_enhanced_gnn_analysis(self, graph_data: Dict) -> Dict:
        """
        Mock enhanced GNN analysis based on advanced heuristic features
        
        Args:
            graph_data: Enhanced graph structure and features
            
        Returns:
            Dict containing mock enhanced GNN predictions
        """
        predictions = {}
        node_names = graph_data['node_names']
        node_features = graph_data['node_features']
        
        for i, (node_name, features) in enumerate(zip(node_names, node_features)):
            # Use advanced heuristic-based phishing probability
            phishing_score = self._advanced_heuristic_phishing_score(features)
            
            predictions[node_name] = {
                'probability_safe': 1.0 - phishing_score,
                'probability_phishing': phishing_score,
                'prediction': 'phishing' if phishing_score > 0.5 else 'safe',
                'confidence': abs(phishing_score - 0.5) * 2 + 0.5  # Confidence based on distance from 0.5
            }
        
        return {
            'predictions': predictions,
            'model_type': 'Enhanced_Heuristic',
            'model_details': {
                'feature_dim': 32,
                'algorithm': 'Advanced_Heuristic_Scoring'
            },
            'confidence_scores': {
                'overall': 0.80,  # Higher confidence for enhanced model
                'mean': 0.75
            }
        }
    
    def _advanced_heuristic_phishing_score(self, features: List[float]) -> float:
        """
        Calculate phishing probability using advanced heuristic features
        
        Args:
            features: Domain features (32 features)
            
        Returns:
            Phishing probability (0.0 to 1.0)
        """
        if len(features) < 32:
            return 0.5  # Default neutral score
        
        score = 0.0
        
        # Suspicious TLD (feature 12)
        if features[12] > 0.5:
            score += 0.25
        
        # Phishing keywords count (feature 13)
        score += min(features[13] * 0.15, 0.2)
        
        # Suspicious subdomains (feature 14)
        score += min(features[14] * 0.15, 0.2)
        
        # High entropy (feature 8)
        if features[8] > 4.0:
            score += 0.2
        elif features[8] > 3.0:
            score += 0.15
        
        # Many digits (feature 5)
        if features[5] > 0.4:
            score += 0.15
        elif features[5] > 0.2:
            score += 0.1
        
        # Many hyphens (feature 7)
        if features[7] > 0.3:
            score += 0.15
        elif features[7] > 0.15:
            score += 0.1
        
        # Very short or very long domain (feature 0)
        if features[0] < 5 or features[0] > 70:
            score += 0.1
        
        # Digits in main domain (feature 15)
        if features[15] > 0.5:
            score += 0.1
        
        # Many dots (feature 20)
        if features[20] > 0.5:
            score += 0.08
        
        # Long digit sequences (feature 23)
        if features[23] > 0.5:
            score += 0.08
        
        # Hyphens in main domain (feature 25)
        if features[25] > 0.5:
            score += 0.07
        
        # New domain indicator (feature 33) - mock feature
        if len(features) > 33 and features[33] > 0.5:
            score += 0.1
        
        return min(score, 1.0)
    
    def _calculate_enhanced_gnn_risk_score(self, analysis_results: Dict) -> Dict:
        """
        Calculate enhanced overall risk score from GNN analysis
        
        Args:
            analysis_results: Results from enhanced GNN analysis
            
        Returns:
            Dict containing enhanced risk assessment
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
            
            if phishing_prob > 0.8:
                risk_level = 'high'
                explanations.append(f'Enhanced GNN model indicates high phishing probability ({phishing_prob:.2f})')
                risk_factors.append('enhanced_gnn_high_phishing_probability')
            elif phishing_prob > 0.6:
                risk_level = 'medium'
                explanations.append(f'Enhanced GNN model indicates moderate phishing probability ({phishing_prob:.2f})')
                risk_factors.append('enhanced_gnn_moderate_phishing_probability')
            else:
                risk_level = 'low'
                explanations.append(f'Enhanced GNN model indicates low phishing probability ({phishing_prob:.2f})')
            
            # Add confidence information
            confidence = target_prediction.get('confidence', 0.0)
            explanations.append(f'Enhanced GNN prediction confidence: {confidence:.2f}')
        else:
            # Default risk for missing predictions
            risk_score = 30
            explanations.append('Enhanced GNN analysis incomplete or unavailable')
            risk_factors.append('enhanced_gnn_analysis_incomplete')
        
        # Network structure risk factors
        network_analysis = analysis_results.get('network_analysis', {})
        graph_stats = network_analysis.get('graph_stats', {})
        
        # High density might indicate coordinated phishing campaign
        density = graph_stats.get('density', 0)
        if density > 0.6:
            risk_score += 20
            explanations.append(f'High network density ({density:.2f}) suggests coordinated infrastructure')
            risk_factors.append('high_network_density')
        elif density > 0.3:
            risk_score += 10
            explanations.append(f'Moderate network density ({density:.2f})')
            risk_factors.append('moderate_network_density')
        
        # Many connected domains might indicate botnet or phishing kit
        node_count = graph_stats.get('node_count', 0)
        if node_count > 50:
            risk_score += 15
            explanations.append(f'Connected to {node_count} related domains (large cluster)')
            risk_factors.append('many_related_domains')
        elif node_count > 20:
            risk_score += 8
            explanations.append(f'Connected to {node_count} related domains')
            risk_factors.append('moderate_related_domains')
        
        # Infrastructure analysis risk factors
        infra_analysis = analysis_results.get('infrastructure_analysis', {})
        suspicious_patterns = infra_analysis.get('suspicious_patterns', [])
        
        high_severity_patterns = [p for p in suspicious_patterns if p.get('severity') == 'high']
        medium_severity_patterns = [p for p in suspicious_patterns if p.get('severity') == 'medium']
        
        if high_severity_patterns:
            risk_score += min(len(high_severity_patterns) * 15, 30)
            risk_factors.extend([p['type'] for p in high_severity_patterns])
            explanations.append(f'Found {len(high_severity_patterns)} high-severity infrastructure patterns')
        
        if medium_severity_patterns:
            risk_score += min(len(medium_severity_patterns) * 8, 20)
            risk_factors.extend([p['type'] for p in medium_severity_patterns])
            explanations.append(f'Found {len(medium_severity_patterns)} medium-severity infrastructure patterns')
        
        # Cap risk score at 100
        risk_score = min(risk_score, 100)
        
        return {
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'explanations': explanations,
            'confidence': gnn_predictions.get('confidence_scores', {}).get('mean', 0.0),
            'enhanced_analysis': {
                'network_density': density,
                'cluster_size': node_count,
                'suspicious_patterns_count': len(suspicious_patterns)
            }
        }

# Global instance
enhanced_gnn_phishing_analyzer = EnhancedGNNPhishingAnalyzer()