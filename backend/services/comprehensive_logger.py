"""
Comprehensive Logging System
Advanced logging with detailed explanations, threat categorization, and audit trails
"""

import json
import os
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from pathlib import Path
import hashlib
import sqlite3
from dataclasses import dataclass, asdict
from enum import Enum

class ThreatLevel(Enum):
    MINIMAL = "minimal"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class AnalysisResult(Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    ERROR = "error"

@dataclass
class LogEntry:
    """Structured log entry for comprehensive analysis"""
    entry_id: str
    timestamp: str
    url: str
    analysis_type: str
    threat_level: str
    result: str
    risk_score: int
    confidence: float
    explanations: List[str]
    technical_details: Dict[str, Any]
    user_action: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    session_id: Optional[str] = None

class ComprehensiveLogger:
    """Advanced logging system with detailed analysis tracking"""
    
    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Initialize file paths
        self.json_log_file = self.log_dir / "comprehensive_analysis.json"
        self.db_file = self.log_dir / "jellyphish_logs.db"
        self.audit_file = self.log_dir / "security_audit.log"
        self.blocked_urls_file = self.log_dir / "blocked_urls.json"
        
        # Initialize database
        self._init_database()
        
        # Configure file logger
        self._setup_file_logging()
        
        # Statistics cache
        self.stats_cache = {}
        self.cache_timeout = 300  # 5 minutes
        
        # Known threat indicators (would be populated from threat intelligence)
        self.threat_indicators = {
            'high_risk_tlds': ['.tk', '.ml', '.ga', '.cf', '.xyz'],
            'phishing_keywords': ['verify', 'suspend', 'urgent', 'expires'],
            'suspicious_patterns': ['homoglyph', 'typosquatting', 'url_shortener']
        }
    
    def _init_database(self):
        """Initialize SQLite database for structured logging"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # Create main analysis table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS analysis_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id TEXT UNIQUE,
                    timestamp TEXT,
                    url TEXT,
                    url_hash TEXT,
                    analysis_type TEXT,
                    threat_level TEXT,
                    result TEXT,
                    risk_score INTEGER,
                    confidence REAL,
                    explanations TEXT,
                    technical_details TEXT,
                    user_action TEXT,
                    ip_address TEXT,
                    user_agent TEXT,
                    session_id TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create threat intelligence tracking table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threat_intel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url_hash TEXT,
                    source TEXT,
                    threat_type TEXT,
                    severity TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    confidence REAL,
                    details TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create user actions table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS user_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT,
                    url TEXT,
                    action TEXT,
                    threat_level TEXT,
                    timestamp TEXT,
                    ip_address TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indices for performance
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_url_hash ON analysis_logs(url_hash)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON analysis_logs(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat_level ON analysis_logs(threat_level)')
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logging.error(f"Database initialization failed: {e}")
    
    def _setup_file_logging(self):
        """Setup file-based logging for audit trail"""
        # Create audit logger
        self.audit_logger = logging.getLogger('jellyphish_audit')
        self.audit_logger.setLevel(logging.INFO)
        
        # File handler for audit log
        file_handler = logging.FileHandler(self.audit_file)
        formatter = logging.Formatter(
            '%(asctime)s | %(levelname)s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        file_handler.setFormatter(formatter)
        self.audit_logger.addHandler(file_handler)
    
    async def log_comprehensive_analysis(self, 
                                       url: str,
                                       analysis_results: Dict[str, Any],
                                       user_context: Optional[Dict[str, str]] = None) -> str:
        """
        Log comprehensive analysis with detailed explanations
        """
        try:
            # Generate entry ID
            entry_id = self._generate_entry_id(url)
            
            # Extract key information from analysis results
            risk_assessment = analysis_results.get('unified_risk_assessment', {})
            
            # Create structured log entry
            log_entry = LogEntry(
                entry_id=entry_id,
                timestamp=datetime.now().isoformat(),
                url=url,
                analysis_type='comprehensive',
                threat_level=risk_assessment.get('threat_level', 'unknown').lower(),
                result=risk_assessment.get('verdict', 'unknown'),
                risk_score=int(risk_assessment.get('unified_risk_score', 0)),
                confidence=float(risk_assessment.get('confidence', 0.0)),
                explanations=analysis_results.get('explanations', []),
                technical_details=self._extract_technical_details(analysis_results),
                user_action=user_context.get('action') if user_context else None,
                ip_address=user_context.get('ip_address') if user_context else None,
                user_agent=user_context.get('user_agent') if user_context else None,
                session_id=user_context.get('session_id') if user_context else None
            )
            
            # Log to database
            await self._log_to_database(log_entry)
            
            # Log to JSON file
            await self._log_to_json_file(log_entry)
            
            # Log to audit trail
            self._log_to_audit_trail(log_entry)
            
            # Handle blocked URLs
            if log_entry.threat_level in ['high', 'critical']:
                await self._log_blocked_url(url, log_entry.explanations)
            
            # Update threat intelligence if needed
            await self._update_threat_intelligence(url, analysis_results)
            
            return entry_id
            
        except Exception as e:
            logging.error(f"Comprehensive logging failed: {e}")
            return ""
    
    def _generate_entry_id(self, url: str) -> str:
        """Generate unique entry ID"""
        timestamp = datetime.now().isoformat()
        combined = f"{url}_{timestamp}"
        return hashlib.sha256(combined.encode()).hexdigest()[:16]
    
    def _extract_technical_details(self, analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        """Extract technical details for logging"""
        technical_details = {}
        
        comprehensive_analysis = analysis_results.get('comprehensive_analysis', {})
        
        # URL Analysis Details
        url_analysis = comprehensive_analysis.get('advanced_url_analysis', {})
        if url_analysis:
            technical_details['url_features'] = {
                'entropy': url_analysis.get('url_checks', {}).get('entropy'),
                'length': url_analysis.get('url_checks', {}).get('url_length'),
                'suspicious_tld': url_analysis.get('url_checks', {}).get('suspicious_tld'),
                'homoglyph_risk': url_analysis.get('url_checks', {}).get('homoglyph_detection', {}).get('risk_level'),
                'subdomain_count': url_analysis.get('url_checks', {}).get('subdomain_count')
            }
        
        # Threat Intelligence Details
        threat_intel = comprehensive_analysis.get('threat_intelligence', {})
        if threat_intel:
            technical_details['threat_intelligence'] = {
                'threat_score': threat_intel.get('threat_score'),
                'sources_detected': len(threat_intel.get('sources', {})),
                'overall_threat_level': threat_intel.get('overall_threat_level')
            }
        
        # Content Analysis Details
        content_analysis = comprehensive_analysis.get('content_analysis', {})
        if content_analysis:
            technical_details['content_analysis'] = {
                'sentiment': content_analysis.get('sentiment_analysis', {}).get('sentiment'),
                'urgency_level': content_analysis.get('urgency_analysis', {}).get('urgency_level'),
                'scam_types': content_analysis.get('scam_detection', {}).get('scam_types_detected')
            }
        
        # Infrastructure Analysis Details
        infra_analysis = comprehensive_analysis.get('infrastructure_cluster', {})
        if infra_analysis:
            technical_details['infrastructure'] = {
                'cluster_size': infra_analysis.get('cluster_analysis', {}).get('domain_cluster_size'),
                'maliciousness_score': infra_analysis.get('cluster_analysis', {}).get('cluster_maliciousness_score'),
                'suspicious_patterns': len(infra_analysis.get('suspicious_patterns', []))
            }
        
        return technical_details
    
    async def _log_to_database(self, log_entry: LogEntry):
        """Log entry to SQLite database"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            url_hash = hashlib.sha256(log_entry.url.encode()).hexdigest()
            
            cursor.execute('''
                INSERT OR REPLACE INTO analysis_logs 
                (entry_id, timestamp, url, url_hash, analysis_type, threat_level, 
                 result, risk_score, confidence, explanations, technical_details,
                 user_action, ip_address, user_agent, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                log_entry.entry_id,
                log_entry.timestamp,
                log_entry.url,
                url_hash,
                log_entry.analysis_type,
                log_entry.threat_level,
                log_entry.result,
                log_entry.risk_score,
                log_entry.confidence,
                json.dumps(log_entry.explanations),
                json.dumps(log_entry.technical_details),
                log_entry.user_action,
                log_entry.ip_address,
                log_entry.user_agent,
                log_entry.session_id
            ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logging.error(f"Database logging failed: {e}")
    
    async def _log_to_json_file(self, log_entry: LogEntry):
        """Append log entry to JSON file"""
        try:
            # Read existing logs
            existing_logs = []
            if self.json_log_file.exists():
                with open(self.json_log_file, 'r') as f:
                    try:
                        existing_logs = json.load(f)
                    except json.JSONDecodeError:
                        existing_logs = []
            
            # Add new entry
            existing_logs.append(asdict(log_entry))
            
            # Keep only last 10000 entries to prevent file from growing too large
            if len(existing_logs) > 10000:
                existing_logs = existing_logs[-10000:]
            
            # Write back to file
            with open(self.json_log_file, 'w') as f:
                json.dump(existing_logs, f, indent=2)
                
        except Exception as e:
            logging.error(f"JSON file logging failed: {e}")
    
    def _log_to_audit_trail(self, log_entry: LogEntry):
        """Log to audit trail for security monitoring"""
        try:
            audit_message = (
                f"ANALYSIS | URL: {log_entry.url} | "
                f"THREAT: {log_entry.threat_level.upper()} | "
                f"RESULT: {log_entry.result.upper()} | "
                f"SCORE: {log_entry.risk_score} | "
                f"CONFIDENCE: {log_entry.confidence:.2f} | "
                f"SESSION: {log_entry.session_id or 'N/A'} | "
                f"IP: {log_entry.ip_address or 'N/A'}"
            )
            
            if log_entry.threat_level in ['high', 'critical']:
                self.audit_logger.warning(audit_message)
            elif log_entry.threat_level in ['medium']:
                self.audit_logger.info(audit_message)
            else:
                self.audit_logger.debug(audit_message)
                
        except Exception as e:
            logging.error(f"Audit trail logging failed: {e}")
    
    async def _log_blocked_url(self, url: str, explanations: List[str]):
        """Log blocked URLs for threat intelligence"""
        try:
            blocked_entry = {
                'url': url,
                'timestamp': datetime.now().isoformat(),
                'explanations': explanations,
                'url_hash': hashlib.sha256(url.encode()).hexdigest()
            }
            
            # Read existing blocked URLs
            blocked_urls = []
            if self.blocked_urls_file.exists():
                with open(self.blocked_urls_file, 'r') as f:
                    try:
                        blocked_urls = json.load(f)
                    except json.JSONDecodeError:
                        blocked_urls = []
            
            # Add new blocked URL
            blocked_urls.append(blocked_entry)
            
            # Keep only last 5000 entries
            if len(blocked_urls) > 5000:
                blocked_urls = blocked_urls[-5000:]
            
            # Write back
            with open(self.blocked_urls_file, 'w') as f:
                json.dump(blocked_urls, f, indent=2)
                
        except Exception as e:
            logging.error(f"Blocked URL logging failed: {e}")
    
    async def _update_threat_intelligence(self, url: str, analysis_results: Dict[str, Any]):
        """Update threat intelligence database"""
        try:
            threat_intel = analysis_results.get('comprehensive_analysis', {}).get('threat_intelligence', {})
            
            if not threat_intel.get('sources'):
                return
            
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            url_hash = hashlib.sha256(url.encode()).hexdigest()
            
            for source_name, source_data in threat_intel.get('sources', {}).items():
                if isinstance(source_data, dict) and source_data.get('positives', 0) > 0:
                    cursor.execute('''
                        INSERT OR REPLACE INTO threat_intel
                        (url_hash, source, threat_type, severity, first_seen, last_seen, confidence, details)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        url_hash,
                        source_name,
                        'phishing',  # Default type
                        'high' if source_data.get('positives', 0) > 5 else 'medium',
                        datetime.now().isoformat(),
                        datetime.now().isoformat(),
                        0.8,
                        json.dumps(source_data)
                    ))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logging.error(f"Threat intelligence update failed: {e}")
    
    async def log_user_action(self, session_id: str, url: str, action: str, 
                            threat_level: str, ip_address: Optional[str] = None):
        """Log user actions for behavioral analysis"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO user_actions 
                (session_id, url, action, threat_level, timestamp, ip_address)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                session_id,
                url,
                action,
                threat_level,
                datetime.now().isoformat(),
                ip_address
            ))
            
            conn.commit()
            conn.close()
            
            # Also log to audit trail
            self.audit_logger.info(
                f"USER_ACTION | SESSION: {session_id} | URL: {url} | "
                f"ACTION: {action.upper()} | THREAT: {threat_level.upper()} | IP: {ip_address or 'N/A'}"
            )
            
        except Exception as e:
            logging.error(f"User action logging failed: {e}")
    
    async def get_comprehensive_stats(self) -> Dict[str, Any]:
        """Get comprehensive statistics from logs"""
        try:
            # Check cache first
            cache_key = "comprehensive_stats"
            if cache_key in self.stats_cache:
                cached_stats, timestamp = self.stats_cache[cache_key]
                if (datetime.now().timestamp() - timestamp) < self.cache_timeout:
                    return cached_stats
            
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            stats = {}
            
            # Overall statistics
            cursor.execute('SELECT COUNT(*) FROM analysis_logs')
            stats['total_analyses'] = cursor.fetchone()[0]
            
            # Threat level distribution
            cursor.execute('''
                SELECT threat_level, COUNT(*) 
                FROM analysis_logs 
                GROUP BY threat_level
            ''')
            stats['threat_distribution'] = dict(cursor.fetchall())
            
            # Recent high-risk detections (last 24 hours)
            yesterday = (datetime.now() - timedelta(days=1)).isoformat()
            cursor.execute('''
                SELECT COUNT(*) FROM analysis_logs 
                WHERE threat_level IN ('high', 'critical') AND timestamp > ?
            ''', (yesterday,))
            stats['high_risk_last_24h'] = cursor.fetchone()[0]
            
            # Top threat types
            cursor.execute('''
                SELECT result, COUNT(*) 
                FROM analysis_logs 
                WHERE result != 'safe'
                GROUP BY result 
                ORDER BY COUNT(*) DESC 
                LIMIT 5
            ''')
            stats['top_threat_types'] = dict(cursor.fetchall())
            
            # User action statistics
            cursor.execute('''
                SELECT action, COUNT(*) 
                FROM user_actions 
                GROUP BY action
            ''')
            stats['user_actions'] = dict(cursor.fetchall())
            
            # Average risk scores by threat level
            cursor.execute('''
                SELECT threat_level, AVG(risk_score), AVG(confidence)
                FROM analysis_logs 
                GROUP BY threat_level
            ''')
            risk_data = cursor.fetchall()
            stats['risk_analysis'] = {
                level: {'avg_score': round(score, 2), 'avg_confidence': round(conf, 3)}
                for level, score, conf in risk_data
            }
            
            conn.close()
            
            # Cache the results
            self.stats_cache[cache_key] = (stats, datetime.now().timestamp())
            
            return stats
            
        except Exception as e:
            logging.error(f"Stats generation failed: {e}")
            return {}
    
    async def get_detailed_analysis_log(self, entry_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed analysis log by entry ID"""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM analysis_logs WHERE entry_id = ?
            ''', (entry_id,))
            
            row = cursor.fetchone()
            conn.close()
            
            if row:
                columns = [desc[0] for desc in cursor.description]
                log_data = dict(zip(columns, row))
                
                # Parse JSON fields
                log_data['explanations'] = json.loads(log_data['explanations'])
                log_data['technical_details'] = json.loads(log_data['technical_details'])
                
                return log_data
            
            return None
            
        except Exception as e:
            logging.error(f"Log retrieval failed: {e}")
            return None

# Global instance
comprehensive_logger = ComprehensiveLogger()