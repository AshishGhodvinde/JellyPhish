"""
URL Feature Extraction Module
Extracts various features from URLs for phishing detection
"""

import re
import math
from urllib.parse import urlparse
from typing import Dict, Any
import ipaddress
from datetime import datetime

try:
    import tldextract
    HAS_TLDEXTRACT = True
except ImportError:
    HAS_TLDEXTRACT = False
    print("Warning: tldextract not available, using fallback TLD extraction")

try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False
    print("Warning: python-whois not available, WHOIS checks disabled")

def compute_entropy(s: str) -> float:
    """
    Compute Shannon entropy of a string
    Higher entropy indicates more randomness
    """
    if not s:
        return 0.0
    
    # Count character frequencies
    char_counts = {}
    for char in s:
        char_counts[char] = char_counts.get(char, 0) + 1
    
    # Calculate entropy
    length = len(s)
    entropy = 0.0
    
    for count in char_counts.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    return entropy

def is_ip_address(host: str) -> bool:
    """
    Check if host is an IP address instead of domain name
    """
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def get_whois_age(domain: str) -> int:
    """
    Get domain age in days from WHOIS data
    Returns -1 if unable to determine
    """
    if not HAS_WHOIS or not domain:
        return -1
    
    try:
        import whois
        w = whois.whois(domain)
        if w and w.creation_date:
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                age = (datetime.now() - creation_date).days
                return max(0, age)
    except Exception:
        pass
    return -1

def check_domain_reputation(domain: str) -> Dict[str, Any]:
    """
    Check domain reputation indicators
    """
    reputation = {
        'age_days': get_whois_age(domain),
        'is_new_domain': False,
        'is_expired': False,
        'has_privacy_protection': False
    }
    
    # Domain is considered new if less than 30 days old
    if reputation['age_days'] >= 0:
        reputation['is_new_domain'] = reputation['age_days'] < 30
    
    return reputation

def fallback_tld_extract(url: str) -> Dict[str, str]:
    """
    Fallback TLD extraction when tldextract is not available
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.netloc.split(':')[0]  # Remove port
        parts = hostname.split('.')
        
        if len(parts) < 2:
            return {'domain': hostname, 'subdomain': '', 'suffix': ''}
        
        # Simple heuristic: assume last part is TLD, second-to-last is domain
        suffix = parts[-1]
        domain = parts[-2] if len(parts) > 1 else ''
        subdomain = '.'.join(parts[:-2]) if len(parts) > 2 else ''
        
        return {'domain': domain, 'subdomain': subdomain, 'suffix': suffix}
    except:
        return {'domain': '', 'subdomain': '', 'suffix': ''}

def extract_url_features(url: str) -> Dict[str, Any]:
    """
    Extract comprehensive features from a URL for ML model input
    Core features: length, hostname, tld, entropy, token_count, has_ip, 
    num_subdomains, digit_ratio, hyphen_count, path_length, query_param_count, is_https
    
    Args:
        url (str): The URL to analyze
        
    Returns:
        Dict containing extracted features
    """
    if not url:
        return {
            'url_length': 0, 'hostname_length': 0, 'tld_length': 0, 'entropy': 0,
            'token_count': 0, 'has_ip': 0, 'num_subdomains': 0, 'digit_ratio': 0,
            'hyphen_count': 0, 'path_length': 0, 'query_param_count': 0, 'is_https': 0
        }
    
    # Ensure URL has protocol
    original_url = url
    if not url.startswith(('http://', 'https://', 'ftp://')):
        url = 'http://' + url
    
    try:
        # Parse URL components
        parsed = urlparse(url)
        
        # Extract domain components
        if HAS_TLDEXTRACT:
            import tldextract  # Import here to avoid global unbound variable
            extracted = tldextract.extract(url)
            domain = extracted.domain
            subdomain = extracted.subdomain
            suffix = extracted.suffix
        else:
            extracted_fallback = fallback_tld_extract(url)
            domain = extracted_fallback['domain']
            subdomain = extracted_fallback['subdomain']
            suffix = extracted_fallback['suffix']
        
        hostname = parsed.netloc.split(':')[0]  # Remove port
        
        # Get domain reputation data
        domain_rep = check_domain_reputation(domain if domain else hostname)
        
        # Core features for ML model
        features = {
            # Basic length features
            'url_length': len(original_url),
            'hostname_length': len(hostname),
            'tld_length': len(suffix) if suffix else 0,
            'path_length': len(parsed.path),
            
            # Entropy (randomness indicator)
            'entropy': compute_entropy(hostname),
            
            # Token and character analysis
            'token_count': len(re.findall(r'\w+', url)),
            'digit_ratio': len(re.findall(r'\d', hostname)) / len(hostname) if hostname else 0,
            'hyphen_count': hostname.count('-'),
            
            # Security indicators
            'has_ip': int(is_ip_address(hostname)),
            'is_https': int(parsed.scheme == 'https'),
            
            # Domain structure
            'num_subdomains': len(subdomain.split('.')) if subdomain else 0,
            
            # Query parameters
            'query_param_count': len(parsed.query.split('&')) if parsed.query else 0,
            
            # Domain reputation
            'domain_age_days': domain_rep['age_days'],
            'is_new_domain': int(domain_rep['is_new_domain']),
        }
        
        # Additional derived features
        features.update({
            'dots_count': hostname.count('.'),
            'suspicious_tld': int(suffix.lower() in ['tk', 'ml', 'ga', 'cf', 'click', 'download', 'zip', 'review'] if suffix else False),
            'has_suspicious_keywords': int(any(kw in url.lower() for kw in ['login', 'secure', 'verify', 'update', 'bank', 'paypal', 'account', 'suspend', 'urgent', 'confirm'])),
            'url_shortener': int(any(short in hostname.lower() for short in ['bit.ly', 'tinyurl', 't.co', 'goo.gl', 'short', 'ow.ly', 'tr.im'])),
            'has_redirect_params': int(any(param in url.lower() for param in ['redirect', 'url=', 'goto=', 'link=', 'next=', 'return='])),
            'has_port': int(':' in parsed.netloc and parsed.netloc.split(':')[1].isdigit()),
            'path_depth': len([p for p in parsed.path.split('/') if p]),
            'has_suspicious_path': int(any(path in parsed.path.lower() for path in ['/admin', '/login', '/secure', '/verify', '/update'])),
        })
        
        return features
        
    except Exception as e:
        # Return zero features if parsing fails completely
        return {
            'url_length': len(original_url), 'hostname_length': 0, 'tld_length': 0, 'entropy': 0,
            'token_count': 0, 'has_ip': 0, 'num_subdomains': 0, 'digit_ratio': 0,
            'hyphen_count': 0, 'path_length': 0, 'query_param_count': 0, 'is_https': 0,
            'dots_count': 0, 'suspicious_tld': 0, 'has_suspicious_keywords': 0,
            'url_shortener': 0, 'has_redirect_params': 0, 'domain_age_days': -1,
            'is_new_domain': 0, 'has_port': 0, 'path_depth': 0, 'has_suspicious_path': 0,
            'error': str(e)
        }

def get_feature_vector(url: str) -> list:
    """
    Get numerical feature vector for ML model input
    
    Args:
        url (str): URL to analyze
        
    Returns:
        List of numerical features for ML model (17 features)
    """
    features = extract_url_features(url)
    
    # Define the feature order for consistent ML input (21 enhanced features)
    feature_order = [
        'url_length', 'hostname_length', 'tld_length', 'path_length',
        'entropy', 'token_count', 'digit_ratio', 'hyphen_count',
        'has_ip', 'is_https', 'num_subdomains', 'query_param_count',
        'dots_count', 'suspicious_tld', 'has_suspicious_keywords',
        'url_shortener', 'has_redirect_params', 'domain_age_days',
        'is_new_domain', 'has_port', 'path_depth', 'has_suspicious_path'
    ]
    
    # Extract values in consistent order
    vector = []
    for feature_name in feature_order:
        value = features.get(feature_name, 0)
        # Ensure numeric type
        if isinstance(value, bool):
            value = int(value)
        elif value is None:
            value = 0
        vector.append(float(value))
    
    return vector

# Example usage and testing
if __name__ == "__main__":
    # Test URLs
    test_urls = [
        "https://www.google.com",
        "http://phishing-example.tk/login?redirect=malicious",
        "https://192.168.1.1/admin",
        "http://secure-bank-verify-account-urgent.com/update",
        "https://bit.ly/suspicious"
    ]
    
    print("URL Feature Extraction Test:")
    print("=" * 50)
    
    for url in test_urls:
        print(f"\nURL: {url}")
        features = extract_url_features(url)
        
        # Print key features
        key_features = ['url_length', 'entropy', 'has_ip', 'num_subdomains', 'is_https']
        for feature in key_features:
            print(f"  {feature}: {features.get(feature, 'N/A')}")
        
        vector = get_feature_vector(url)
        print(f"  Feature vector length: {len(vector)}")