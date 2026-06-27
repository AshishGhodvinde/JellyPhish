"""
Graph ML Analyzer for Domain/IP Infrastructure Clustering
Implements Graph Neural Network (GNN) analysis for detecting malicious infrastructure clusters
"""

import networkx as nx
import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple, Set
from datetime import datetime, timedelta
import logging
import json
import hashlib
from collections import defaultdict, Counter
import asyncio
import socket
import dns.resolver

# Import GNN phishing detector
try:
    from .gnn_phishing_detector import gnn_phishing_analyzer
    HAS_GNN = True
except ImportError:
    gnn_phishing_analyzer = None
    HAS_GNN = False
    print("Warning: GNN phishing detector not available")

# Import enhanced GNN phishing detector
try:
    from .enhanced_gnn_phishing_detector import enhanced_gnn_phishing_analyzer
    HAS_ENHANCED_GNN = True
except ImportError:
    enhanced_gnn_phishing_analyzer = None
    HAS_ENHANCED_GNN = False
    print("Warning: Enhanced GNN phishing detector not available")

logger = logging.getLogger(__name__)

class GraphMLAnalyzer:
    """Graph ML analyzer for infrastructure clustering and threat detection"""
    
    def __init__(self):
        # Initialize infrastructure graph
        self.infrastructure_graph = nx.Graph()
        
        # Node types
        self.node_types = {
            'domain': 0,
            'ip': 1,
            'asn': 2,
            'registrar': 3,
            'nameserver': 4
        }
        
        # Known malicious infrastructure (would be populated from threat feeds)
        self.known_malicious = {
            'domains': set(),
            'ips': set(),
            'asns': set(),
            'registrars': set()
        }
        
        # Clustering thresholds
        self.clustering_config = {
            'min_cluster_size': 3,
            'suspicious_cluster_threshold': 0.7,
            'malicious_cluster_threshold': 0.8,
            'max_graph_nodes': 10000
        }
        
        # Cache for infrastructure data
        self.infrastructure_cache = {}
        self.cache_timeout = 3600  # 1 hour
        
        # Edge weights for different relationship types
        self.edge_weights = {
            'same_ip': 1.0,
            'same_asn': 0.8,
            'same_registrar': 0.6,
            'same_nameserver': 0.7,
            'similar_domain': 0.5,
            'temporal_proximity': 0.4
        }
    
    async def analyze_infrastructure_cluster(self, domain: str) -> Dict:
        """
        Analyze domain's infrastructure cluster for suspicious patterns
        """
        results = {
            'domain': domain,
            'timestamp': datetime.now().isoformat(),
            'cluster_analysis': {},
            'graph_features': {},
            'suspicious_patterns': [],
            'related_infrastructure': {},
            'risk_assessment': {},
            'gnn_analysis': {},
            'explanations': []
        }
        
        try:
            # Build infrastructure graph for the domain
            await self._build_infrastructure_graph(domain)
            
            # Extract graph features
            results['graph_features'] = self._extract_graph_features(domain)
            
            # Perform cluster analysis
            results['cluster_analysis'] = self._analyze_clusters(domain)
            
            # Detect suspicious patterns
            results['suspicious_patterns'] = self._detect_suspicious_patterns(domain)
            
            # Get related infrastructure
            results['related_infrastructure'] = self._get_related_infrastructure(domain)
            
            # Run enhanced GNN-based phishing analysis if available
            if HAS_ENHANCED_GNN and enhanced_gnn_phishing_analyzer:
                related_domains = results['related_infrastructure'].get('cluster_members', [])
                gnn_results = await enhanced_gnn_phishing_analyzer.analyze_domain_network(domain, related_domains)
                results['gnn_analysis'] = gnn_results
            elif HAS_GNN and gnn_phishing_analyzer:
                # Fallback to standard GNN analysis
                related_domains = results['related_infrastructure'].get('cluster_members', [])
                gnn_results = await gnn_phishing_analyzer.analyze_domain_network(domain, related_domains)
                results['gnn_analysis'] = gnn_results
            
            # Calculate risk assessment
            results['risk_assessment'] = self._calculate_infrastructure_risk(results)
            
        except Exception as e:
            logger.error(f"Infrastructure cluster analysis failed for {domain}: {e}")
            results['error'] = str(e)
            
        return results
    
    async def _build_infrastructure_graph(self, target_domain: str):
        """Build infrastructure graph around target domain"""
        try:
            # Get infrastructure data for target domain
            infra_data = await self._get_infrastructure_data(target_domain)
            
            # Add target domain node
            self._add_domain_node(target_domain, infra_data)
            
            # Expand graph with related infrastructure
            await self._expand_graph_bfs(target_domain, max_depth=2)
            
            # Clean up old nodes if graph is too large
            if self.infrastructure_graph.number_of_nodes() > self.clustering_config['max_graph_nodes']:
                self._prune_graph()
                
        except Exception as e:
            logger.error(f"Failed to build infrastructure graph: {e}")
    
    async def _get_infrastructure_data(self, domain: str) -> Dict:
        """Get comprehensive infrastructure data for domain"""
        # Check cache first
        cache_key = f"infra_{domain}"
        if cache_key in self.infrastructure_cache:
            cached_data, timestamp = self.infrastructure_cache[cache_key]
            if (datetime.now().timestamp() - timestamp) < self.cache_timeout:
                return cached_data
        
        infra_data = {
            'domain': domain,
            'ips': [],
            'asn': None,
            'registrar': None,
            'nameservers': [],
            'creation_date': None,
            'whois_data': {},
            'dns_records': {}
        }
        
        try:
            # DNS resolution
            try:
                a_records = dns.resolver.resolve(domain, 'A')
                if a_records.rrset:
                    infra_data['ips'] = [str(record) for record in a_records.rrset]
            except:
                pass
            
            try:
                ns_records = dns.resolver.resolve(domain, 'NS')
                if ns_records.rrset:
                    infra_data['nameservers'] = [str(record) for record in ns_records.rrset]
            except:
                pass
            
            # Mock WHOIS data (in production, use actual WHOIS lookup)
            infra_data['registrar'] = 'GoDaddy'  # Mock data
            infra_data['creation_date'] = '2023-01-01'
            infra_data['asn'] = 'AS15169'  # Mock ASN
            
            # Cache the result
            self.infrastructure_cache[cache_key] = (infra_data, datetime.now().timestamp())
            
        except Exception as e:
            logger.error(f"Failed to get infrastructure data for {domain}: {e}")
        
        return infra_data
    
    def _add_domain_node(self, domain: str, infra_data: Dict):
        """Add domain node to graph with infrastructure connections"""
        # Add domain node
        self.infrastructure_graph.add_node(
            domain,
            node_type='domain',
            data=infra_data,
            first_seen=datetime.now().isoformat()
        )
        
        # Add IP nodes and connections
        for ip in infra_data.get('ips', []):
            self.infrastructure_graph.add_node(ip, node_type='ip')
            self.infrastructure_graph.add_edge(
                domain, ip, 
                relationship='resolves_to',
                weight=self.edge_weights['same_ip']
            )
        
        # Add ASN node and connection
        if infra_data.get('asn'):
            asn = infra_data['asn']
            self.infrastructure_graph.add_node(asn, node_type='asn')
            self.infrastructure_graph.add_edge(
                domain, asn,
                relationship='hosted_in',
                weight=self.edge_weights['same_asn']
            )
        
        # Add registrar node and connection
        if infra_data.get('registrar'):
            registrar = infra_data['registrar']
            self.infrastructure_graph.add_node(registrar, node_type='registrar')
            self.infrastructure_graph.add_edge(
                domain, registrar,
                relationship='registered_with',
                weight=self.edge_weights['same_registrar']
            )
        
        # Add nameserver nodes and connections
        for ns in infra_data.get('nameservers', []):
            self.infrastructure_graph.add_node(ns, node_type='nameserver')
            self.infrastructure_graph.add_edge(
                domain, ns,
                relationship='uses_nameserver',
                weight=self.edge_weights['same_nameserver']
            )
    
    async def _expand_graph_bfs(self, start_domain: str, max_depth: int = 2):
        """Expand graph using BFS to find related infrastructure"""
        visited = set()
        queue = [(start_domain, 0)]
        
        while queue and self.infrastructure_graph.number_of_nodes() < self.clustering_config['max_graph_nodes']:
            current_node, depth = queue.pop(0)
            
            if current_node in visited or depth >= max_depth:
                continue
                
            visited.add(current_node)
            
            # Find related domains through shared infrastructure
            related_domains = await self._find_related_domains(current_node)
            
            for related_domain in related_domains[:5]:  # Limit to 5 per node
                if related_domain not in self.infrastructure_graph.nodes():
                    infra_data = await self._get_infrastructure_data(related_domain)
                    self._add_domain_node(related_domain, infra_data)
                    
                    # Add similarity edge
                    similarity = self._calculate_domain_similarity(current_node, related_domain)
                    if similarity > 0.3:
                        self.infrastructure_graph.add_edge(
                            current_node, related_domain,
                            relationship='similar_infrastructure',
                            weight=similarity
                        )
                
                queue.append((related_domain, depth + 1))
    
    async def _find_related_domains(self, domain: str) -> List[str]:
        """Find domains with similar infrastructure"""
        related = []
        
        if domain not in self.infrastructure_graph.nodes():
            return related
        
        domain_data = self.infrastructure_graph.nodes[domain].get('data', {})
        
        # In a real implementation, this would query:
        # 1. Reverse DNS lookups for shared IPs
        # 2. Certificate transparency logs
        # 3. Passive DNS databases
        # 4. WHOIS databases for shared registrar info
        
        # Mock related domains for demonstration
        if 'suspicious' in domain or 'phish' in domain:
            related = [
                f"fake-{domain}",
                f"{domain}-login",
                f"secure-{domain}",
                f"{domain}-verify"
            ]
        
        return related[:10]  # Limit results
    
    def _calculate_domain_similarity(self, domain1: str, domain2: str) -> float:
        """Calculate similarity between two domains based on infrastructure"""
        if domain1 not in self.infrastructure_graph.nodes() or domain2 not in self.infrastructure_graph.nodes():
            return 0.0
        
        data1 = self.infrastructure_graph.nodes[domain1].get('data', {})
        data2 = self.infrastructure_graph.nodes[domain2].get('data', {})
        
        similarity_score = 0.0
        comparisons = 0
        
        # IP overlap
        ips1 = set(data1.get('ips', []))
        ips2 = set(data2.get('ips', []))
        if ips1 and ips2:
            ip_similarity = len(ips1.intersection(ips2)) / len(ips1.union(ips2))
            similarity_score += ip_similarity * 0.4
            comparisons += 1
        
        # ASN similarity
        if data1.get('asn') and data2.get('asn'):
            asn_similarity = 1.0 if data1['asn'] == data2['asn'] else 0.0
            similarity_score += asn_similarity * 0.3
            comparisons += 1
        
        # Registrar similarity
        if data1.get('registrar') and data2.get('registrar'):
            registrar_similarity = 1.0 if data1['registrar'] == data2['registrar'] else 0.0
            similarity_score += registrar_similarity * 0.2
            comparisons += 1
        
        # Nameserver overlap
        ns1 = set(data1.get('nameservers', []))
        ns2 = set(data2.get('nameservers', []))
        if ns1 and ns2:
            ns_similarity = len(ns1.intersection(ns2)) / len(ns1.union(ns2))
            similarity_score += ns_similarity * 0.1
            comparisons += 1
        
        return similarity_score / comparisons if comparisons > 0 else 0.0
    
    def _extract_graph_features(self, domain: str) -> Dict:
        """Extract graph-based features for the domain"""
        features = {
            'node_count': self.infrastructure_graph.number_of_nodes(),
            'edge_count': len(self.infrastructure_graph.edges()),
            'clustering_coefficient': 0.0,
            'betweenness_centrality': 0.0,
            'degree_centrality': 0.0,
            'connected_components': 0,
            'average_path_length': 0.0
        }
        
        if domain not in self.infrastructure_graph.nodes():
            return features
        
        try:
            # Clustering coefficient
            features['clustering_coefficient'] = nx.clustering(self.infrastructure_graph, domain)
            
            # Centrality measures
            betweenness = nx.betweenness_centrality(self.infrastructure_graph)
            features['betweenness_centrality'] = betweenness.get(domain, 0.0)
            
            degree = nx.degree_centrality(self.infrastructure_graph)
            features['degree_centrality'] = degree.get(domain, 0.0)
            
            # Connected components
            features['connected_components'] = nx.number_connected_components(self.infrastructure_graph)
            
            # Average path length (for connected component containing the domain)
            domain_component = nx.node_connected_component(self.infrastructure_graph, domain)
            if len(domain_component) > 1:
                subgraph = self.infrastructure_graph.subgraph(domain_component)
                features['average_path_length'] = nx.average_shortest_path_length(subgraph)
            
        except Exception as e:
            logger.error(f"Failed to extract graph features: {e}")
        
        return features
    
    def _analyze_clusters(self, domain: str) -> Dict:
        """Analyze clusters in the infrastructure graph"""
        cluster_analysis = {
            'clusters_found': [],
            'domain_cluster_size': 0,
            'cluster_maliciousness_score': 0.0,
            'cluster_diversity': 0.0
        }
        
        try:
            # Find connected components (clusters)
            components = list(nx.connected_components(self.infrastructure_graph))
            
            for i, component in enumerate(components):
                if len(component) >= self.clustering_config['min_cluster_size']:
                    cluster_info = {
                        'cluster_id': i,
                        'size': len(component),
                        'nodes': list(component),
                        'maliciousness_score': self._calculate_cluster_maliciousness(component),
                        'node_types': self._analyze_cluster_node_types(component)
                    }
                    
                    cluster_analysis['clusters_found'].append(cluster_info)
                    
                    # If target domain is in this cluster
                    if domain in component:
                        cluster_analysis['domain_cluster_size'] = len(component)
                        cluster_analysis['cluster_maliciousness_score'] = cluster_info['maliciousness_score']
                        cluster_analysis['cluster_diversity'] = self._calculate_cluster_diversity(component)
            
        except Exception as e:
            logger.error(f"Cluster analysis failed: {e}")
        
        return cluster_analysis
    
    def _calculate_cluster_maliciousness(self, cluster_nodes: Set[str]) -> float:
        """Calculate maliciousness score for a cluster"""
        malicious_count = 0
        total_count = len(cluster_nodes)
        
        for node in cluster_nodes:
            node_data = self.infrastructure_graph.nodes.get(node, {})
            node_type = node_data.get('node_type', 'unknown')
            
            # Check against known malicious infrastructure
            if node_type == 'domain' and node in self.known_malicious['domains']:
                malicious_count += 1
            elif node_type == 'ip' and node in self.known_malicious['ips']:
                malicious_count += 1
            elif node_type == 'asn' and node in self.known_malicious['asns']:
                malicious_count += 1
            elif node_type == 'registrar' and node in self.known_malicious['registrars']:
                malicious_count += 1
            
            # Heuristic checks for suspicious patterns
            if node_type == 'domain':
                if any(suspicious in node.lower() for suspicious in ['phish', 'scam', 'fake', 'secure-']):
                    malicious_count += 0.5
        
        return malicious_count / total_count if total_count > 0 else 0.0
    
    def _analyze_cluster_node_types(self, cluster_nodes: Set[str]) -> Dict:
        """Analyze node type distribution in cluster"""
        node_type_counts = Counter()
        
        for node in cluster_nodes:
            node_data = self.infrastructure_graph.nodes.get(node, {})
            node_type = node_data.get('node_type', 'unknown')
            node_type_counts[node_type] += 1
        
        return dict(node_type_counts)
    
    def _calculate_cluster_diversity(self, cluster_nodes: Set[str]) -> float:
        """Calculate diversity of infrastructure in cluster"""
        node_types = self._analyze_cluster_node_types(cluster_nodes)
        total_nodes = len(cluster_nodes)
        
        # Calculate entropy as diversity measure
        diversity = 0.0
        for count in node_types.values():
            if count > 0:
                probability = count / total_nodes
                diversity -= probability * np.log2(probability)
        
        return diversity
    
    def _detect_suspicious_patterns(self, domain: str) -> List[Dict]:
        """Detect suspicious patterns in infrastructure graph"""
        patterns = []
        
        try:
            # Pattern 1: Domains sharing too many infrastructure components
            domain_neighbors = list(self.infrastructure_graph.neighbors(domain))
            shared_infra_domains = []
            
            for neighbor in domain_neighbors:
                if self.infrastructure_graph.nodes[neighbor].get('node_type') == 'domain':
                    continue
                
                # Find other domains connected to this infrastructure
                infra_neighbors = list(self.infrastructure_graph.neighbors(neighbor))
                other_domains = [n for n in infra_neighbors 
                               if self.infrastructure_graph.nodes[n].get('node_type') == 'domain' 
                               and n != domain]
                
                if len(other_domains) > 5:  # Suspicious if too many domains share infrastructure
                    patterns.append({
                        'pattern_type': 'shared_infrastructure_abuse',
                        'description': f'Infrastructure component {neighbor} is shared by {len(other_domains)} domains',
                        'severity': 'high' if len(other_domains) > 10 else 'medium',
                        'related_domains': other_domains[:10]  # Limit to first 10
                    })
            
            # Pattern 2: Fast flux detection (multiple IPs for same domain)
            domain_data = self.infrastructure_graph.nodes.get(domain, {}).get('data', {})
            domain_ips = domain_data.get('ips', [])
            
            if len(domain_ips) > 3:  # Suspicious if domain has many IPs
                patterns.append({
                    'pattern_type': 'fast_flux',
                    'description': f'Domain has {len(domain_ips)} IP addresses (potential fast flux)',
                    'severity': 'high' if len(domain_ips) > 10 else 'medium',
                    'ip_addresses': domain_ips
                })
            
            # Pattern 3: New domain in established malicious cluster
            if domain in self.infrastructure_graph.nodes():
                domain_component = nx.node_connected_component(self.infrastructure_graph, domain)
                cluster_maliciousness = self._calculate_cluster_maliciousness(domain_component)
                
                if (cluster_maliciousness > self.clustering_config['suspicious_cluster_threshold'] and
                    len(domain_component) >= self.clustering_config['min_cluster_size']):
                    patterns.append({
                        'pattern_type': 'malicious_cluster_membership',
                        'description': f'Domain belongs to cluster with {cluster_maliciousness:.2f} maliciousness score',
                        'severity': 'high' if cluster_maliciousness > self.clustering_config['malicious_cluster_threshold'] else 'medium',
                        'cluster_size': len(domain_component),
                        'maliciousness_score': cluster_maliciousness
                    })
            
        except Exception as e:
            logger.error(f"Pattern detection failed: {e}")
        
        return patterns
    
    def _get_related_infrastructure(self, domain: str) -> Dict:
        """Get related infrastructure information"""
        related = {
            'directly_connected': {},
            'cluster_members': [],
            'shared_infrastructure': {}
        }
        
        if domain not in self.infrastructure_graph.nodes():
            return related
        
        try:
            # Get directly connected nodes
            neighbors = list(self.infrastructure_graph.neighbors(domain))
            for neighbor in neighbors:
                node_data = self.infrastructure_graph.nodes[neighbor]
                node_type = node_data.get('node_type', 'unknown')
                
                if node_type not in related['directly_connected']:
                    related['directly_connected'][node_type] = []
                related['directly_connected'][node_type].append(neighbor)
            
            # Get cluster members
            domain_component = nx.node_connected_component(self.infrastructure_graph, domain)
            related['cluster_members'] = [node for node in domain_component 
                                        if node != domain and 
                                        self.infrastructure_graph.nodes[node].get('node_type') == 'domain']
            
            # Get shared infrastructure analysis
            for infra_type in ['ip', 'asn', 'registrar', 'nameserver']:
                shared_nodes = [node for node in neighbors 
                              if self.infrastructure_graph.nodes[node].get('node_type') == infra_type]
                
                for shared_node in shared_nodes:
                    other_domains = [n for n in self.infrastructure_graph.neighbors(shared_node)
                                   if n != domain and 
                                   self.infrastructure_graph.nodes[n].get('node_type') == 'domain']
                    
                    if other_domains:
                        related['shared_infrastructure'][shared_node] = {
                            'type': infra_type,
                            'shared_with_domains': other_domains[:5]  # Limit to 5
                        }
            
        except Exception as e:
            logger.error(f"Failed to get related infrastructure: {e}")
        
        return related
    
    def _calculate_infrastructure_risk(self, analysis_results: Dict) -> Dict:
        """Calculate infrastructure-based risk assessment"""
        risk_assessment = {
            'risk_score': 0,
            'risk_factors': [],
            'explanations': [],
            'confidence': 0.0
        }
        
        try:
            # Graph features risk factors
            graph_features = analysis_results.get('graph_features', {})
            
            # High centrality can indicate infrastructure hub (suspicious)
            if graph_features.get('betweenness_centrality', 0) > 0.1:
                risk_assessment['risk_score'] += 15
                risk_assessment['risk_factors'].append('high_betweenness_centrality')
                risk_assessment['explanations'].append('Domain acts as infrastructure hub')
            
            # Cluster analysis risk factors
            cluster_analysis = analysis_results.get('cluster_analysis', {})
            maliciousness_score = cluster_analysis.get('cluster_maliciousness_score', 0)
            
            if maliciousness_score > self.clustering_config['malicious_cluster_threshold']:
                risk_assessment['risk_score'] += 40
                risk_assessment['risk_factors'].append('malicious_cluster')
                risk_assessment['explanations'].append(f'Belongs to cluster with {maliciousness_score:.2f} maliciousness score')
            elif maliciousness_score > self.clustering_config['suspicious_cluster_threshold']:
                risk_assessment['risk_score'] += 25
                risk_assessment['risk_factors'].append('suspicious_cluster')
                risk_assessment['explanations'].append(f'Belongs to suspicious cluster')
            
            # Suspicious patterns risk factors
            suspicious_patterns = analysis_results.get('suspicious_patterns', [])
            for pattern in suspicious_patterns:
                if pattern['severity'] == 'high':
                    risk_assessment['risk_score'] += 20
                    risk_assessment['risk_factors'].append(pattern['pattern_type'])
                    risk_assessment['explanations'].append(pattern['description'])
                elif pattern['severity'] == 'medium':
                    risk_assessment['risk_score'] += 10
                    risk_assessment['risk_factors'].append(pattern['pattern_type'])
                    risk_assessment['explanations'].append(pattern['description'])
            
            # Large cluster membership (potential botnet/malware campaign)
            cluster_size = cluster_analysis.get('domain_cluster_size', 0)
            if cluster_size > 20:
                risk_assessment['risk_score'] += 15
                risk_assessment['risk_factors'].append('large_cluster')
                risk_assessment['explanations'].append(f'Belongs to large infrastructure cluster ({cluster_size} nodes)')
            
            # GNN analysis risk factors
            gnn_analysis = analysis_results.get('gnn_analysis', {})
            gnn_risk = gnn_analysis.get('risk_assessment', {})
            gnn_risk_score = gnn_risk.get('risk_score', 0)
            
            if gnn_risk_score > 70:
                risk_assessment['risk_score'] += 25
                risk_assessment['risk_factors'].append('gnn_high_risk')
                risk_assessment['explanations'].append(f'GNN analysis indicates high phishing risk ({gnn_risk_score}/100)')
            elif gnn_risk_score > 50:
                risk_assessment['risk_score'] += 15
                risk_assessment['risk_factors'].append('gnn_moderate_risk')
                risk_assessment['explanations'].append(f'GNN analysis indicates moderate phishing risk ({gnn_risk_score}/100)')
            
            # Calculate confidence based on available data
            risk_assessment['confidence'] = min(
                (len(graph_features) / 7.0) * 0.3 +  # Graph features available
                (len(suspicious_patterns) / 3.0) * 0.2 +  # Patterns detected
                (1.0 if cluster_size > 0 else 0.0) * 0.2 +  # Cluster analysis available
                (gnn_risk_score / 100.0) * 0.3,  # GNN analysis weight
                1.0
            )
            
            # Cap risk score at 100
            risk_assessment['risk_score'] = min(risk_assessment['risk_score'], 100)
            
        except Exception as e:
            logger.error(f"Risk assessment calculation failed: {e}")
        
        return risk_assessment
    
    def _prune_graph(self):
        """Prune graph to keep it manageable"""
        try:
            # Remove nodes with lowest degree first
            node_degrees = dict(self.infrastructure_graph.degree)
            sorted_nodes = sorted(node_degrees.items(), key=lambda x: x[1])
            
            nodes_to_remove = [node for node, degree in sorted_nodes[:1000]]  # Remove 1000 lowest degree nodes
            self.infrastructure_graph.remove_nodes_from(nodes_to_remove)
            
            logger.info(f"Pruned graph: removed {len(nodes_to_remove)} nodes")
            
        except Exception as e:
            logger.error(f"Graph pruning failed: {e}")

# Global instance
graph_ml_analyzer = GraphMLAnalyzer()