#!/usr/bin/env python3
"""
Anomaly Detection and Analysis module for NetWatcher
Detects port scans, DDoS attacks, unusual protocols, and other network anomalies.
"""

import time
import logging
import threading
from collections import defaultdict, deque
from typing import Dict, List
from datetime import datetime

class NetworkAnalyzer:
    def __init__(self, config: Dict, database_manager, threat_intel):
        self.config = config
        self.db = database_manager
        self.threat_intel = threat_intel
        self.logger = logging.getLogger(__name__)
        
        # Detection configuration
        self.port_scan_config = config.get('port_scan', {
            'threshold_ports': 10,
            'time_window': 60,
            'enabled': True
        })
        
        self.ddos_config = config.get('ddos', {
            'pps_threshold': 1000,
            'time_window': 10,
            'enabled': True
        })
        
        self.rare_protocols_config = config.get('rare_protocols', {
            'enabled': True,
            'whitelist': ['HTTP', 'HTTPS', 'DNS', 'SSH', 'FTP']
        })
        
        # Tracking data structures
        self.port_scan_tracker = defaultdict(lambda: {
            'ports': {},  # port -> last time seen, pruned to the time window
            'timestamps': deque(),
            'last_alert': 0
        })
        
        self.ddos_tracker = defaultdict(lambda: {
            'packet_times': deque(),
            'last_alert': 0
        })
        
        self.exfil_config = config.get('exfiltration', {
            'time_window': 300,
            'bytes_per_second': 1024 * 1024
        })
        self.exfiltration_tracker = defaultdict(lambda: {
            'samples': deque(),  # (time, bytes) inside the window
            'bytes': 0
        })

        self.protocol_stats = defaultdict(int)
        self.connection_tracker = defaultdict(lambda: {
            'connections': 0,
            'conn_times': deque(),
            'last_seen': time.time(),
            'suspicious_behavior': []
        })
        
        # Behavioral analysis
        self.baseline_traffic = {
            'avg_pps': 0,
            'common_protocols': set(),
            'common_ports': set(),
            'last_update': time.time()
        }
        
        # Alert suppression
        self.alert_cooldown = 300  # 5 minutes
        self.recent_alerts = defaultdict(float)
        
        # Callback for alerts
        self.alert_callbacks = []
        
        # Start background cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_old_data, daemon=True)
        self.cleanup_thread.start()
    
    def add_alert_callback(self, callback):
        """Add callback function for alerts"""
        self.alert_callbacks.append(callback)
    
    def analyze_packet(self, packet_info: Dict):
        """Analyze a single packet for anomalies"""
        try:
            current_time = time.time()
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            protocol = packet_info.get('protocol')
            dst_port = packet_info.get('dst_port')
            
            if not src_ip or not dst_ip:
                return
            
            # Port scan detection
            if self.port_scan_config.get('enabled', True) and dst_port:
                self._detect_port_scan(src_ip, dst_ip, dst_port, current_time)
            
            # DDoS detection
            if self.ddos_config.get('enabled', True):
                self._detect_ddos(src_ip, current_time)
            
            # Rare protocol detection
            if self.rare_protocols_config.get('enabled', True):
                self._detect_rare_protocols(src_ip, dst_ip, protocol, dst_port, current_time)
            
            # Behavioral analysis
            self._analyze_behavior(packet_info, current_time)
            
            # Update statistics
            self._update_statistics(packet_info, current_time)
            
        except Exception as e:
            self.logger.error(f"Error analyzing packet: {e}")
    
    def _detect_port_scan(self, src_ip: str, dst_ip: str, dst_port: int, current_time: float):
        """Detect port scanning behavior"""
        try:
            scan_key = f"{src_ip}->{dst_ip}"
            tracker = self.port_scan_tracker[scan_key]
            
            # Add port to tracked ports
            tracker['ports'][dst_port] = current_time
            tracker['timestamps'].append(current_time)
            
            # Clean old timestamps
            time_window = self.port_scan_config.get('time_window', 60)
            cutoff_time = current_time - time_window
            
            while tracker['timestamps'] and tracker['timestamps'][0] < cutoff_time:
                tracker['timestamps'].popleft()
            for port in [p for p, t in tracker['ports'].items() if t < cutoff_time]:
                del tracker['ports'][port]
            
            # Check if threshold is exceeded
            threshold = self.port_scan_config.get('threshold_ports', 10)
            unique_ports = len(tracker['ports'])
            
            if unique_ports >= threshold:
                # Check alert cooldown
                if current_time - tracker['last_alert'] > self.alert_cooldown:
                    self._generate_alert({
                        'type': 'port_scan',
                        'source_ip': src_ip,
                        'target_ip': dst_ip,
                        'details': {
                            'unique_ports': unique_ports,
                            'time_window': time_window,
                            'ports_scanned': list(tracker['ports'])[:20],  # Limit for storage
                            'scan_rate': len(tracker['timestamps']) / time_window
                        },
                        'risk_score': min(50 + (unique_ports - threshold) * 2, 100),
                        'confidence': 0.8
                    })
                    tracker['last_alert'] = current_time
                
                # Reset tracking after alert
                if unique_ports > threshold * 2:
                    tracker['ports'].clear()
                    tracker['timestamps'].clear()
                    
        except Exception as e:
            self.logger.error(f"Port scan detection error: {e}")
    
    def _detect_ddos(self, src_ip: str, current_time: float):
        """Detect DDoS attacks based on packet rate"""
        try:
            tracker = self.ddos_tracker[src_ip]
            tracker['packet_times'].append(current_time)
            
            # Clean old timestamps
            time_window = self.ddos_config.get('time_window', 10)
            cutoff_time = current_time - time_window
            
            while tracker['packet_times'] and tracker['packet_times'][0] < cutoff_time:
                tracker['packet_times'].popleft()
            
            # Calculate packets per second
            packet_count = len(tracker['packet_times'])
            pps = packet_count / time_window
            
            # Check threshold
            threshold = self.ddos_config.get('pps_threshold', 1000)
            
            if pps >= threshold:
                # Check alert cooldown
                if current_time - tracker['last_alert'] > self.alert_cooldown:
                    self._generate_alert({
                        'type': 'ddos',
                        'source_ip': src_ip,
                        'target_ip': None,
                        'details': {
                            'packets_per_second': pps,
                            'packet_count': packet_count,
                            'time_window': time_window,
                            'threshold_exceeded': pps / threshold
                        },
                        'risk_score': min(60 + int((pps - threshold) / 100), 100),
                        'confidence': 0.9
                    })
                    tracker['last_alert'] = current_time
                    
        except Exception as e:
            self.logger.error(f"DDoS detection error: {e}")
    
    def _detect_rare_protocols(self, src_ip: str, dst_ip: str, protocol: str, dst_port: int, current_time: float):
        """Detect unusual protocol usage"""
        try:
            whitelist = self.rare_protocols_config.get('whitelist', [])
            
            # Check if protocol is in whitelist
            if protocol in whitelist:
                return
            
            is_unusual = False
            unusual_reason = None
            
            # Check for completely rare protocols
            if protocol not in ['TCP', 'UDP', 'ICMP'] + whitelist:
                is_unusual = True
                unusual_reason = f"Rare protocol: {protocol}"
            
            # Check for protocols on non-standard ports
            elif dst_port:
                standard_ports = {
                    'HTTP': [80, 8080, 8000],
                    'HTTPS': [443, 8443],
                    'FTP': [21, 20],
                    'SSH': [22],
                    'TELNET': [23],
                    'SMTP': [25, 587],
                    'DNS': [53],
                    'DHCP': [67, 68],
                    'POP3': [110, 995],
                    'IMAP': [143, 993],
                    'SNMP': [161, 162]
                }
                
                if protocol in standard_ports and dst_port not in standard_ports[protocol]:
                    # Only alert for very unusual ports
                    if dst_port > 10000 or dst_port in [1337, 31337, 4444, 6666]:
                        is_unusual = True
                        unusual_reason = f"{protocol} on unusual port {dst_port}"
            
            if is_unusual:
                alert_key = f"rare_protocol_{src_ip}_{protocol}_{dst_port}"
                if current_time - self.recent_alerts.get(alert_key, 0) > self.alert_cooldown:
                    self._generate_alert({
                        'type': 'rare_protocol',
                        'source_ip': src_ip,
                        'target_ip': dst_ip,
                        'details': {
                            'protocol': protocol,
                            'port': dst_port,
                            'reason': unusual_reason
                        },
                        'risk_score': 30,
                        'confidence': 0.6
                    })
                    self.recent_alerts[alert_key] = current_time
                    
        except Exception as e:
            self.logger.error(f"Rare protocol detection error: {e}")
    
    def _analyze_behavior(self, packet_info: Dict, current_time: float):
        """Analyze behavioral patterns"""
        try:
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            
            # Track connection patterns
            conn_key = f"{src_ip}->{dst_ip}"
            tracker = self.connection_tracker[conn_key]
            tracker['connections'] += 1
            tracker['last_seen'] = current_time
            times = tracker['conn_times']
            times.append(current_time)
            while times and times[0] < current_time - 60:
                times.popleft()
            
            # Detect rapid connection attempts: more than 100 within the last 60 s
            if len(times) > 100:
                if 'rapid_connections' not in tracker['suspicious_behavior']:
                    tracker['suspicious_behavior'].append('rapid_connections')
                    
                    self._generate_alert({
                        'type': 'suspicious_behavior',
                        'source_ip': src_ip,
                        'target_ip': dst_ip,
                        'details': {
                            'behavior': 'rapid_connections',
                            'connection_count': len(times),
                            'time_window': 60
                        },
                        'risk_score': 40,
                        'confidence': 0.7
                    })
            
            # Detect beaconing behavior (regular intervals)
            self._detect_beaconing(src_ip, dst_ip, current_time)
            
            # Detect data exfiltration patterns
            self._detect_data_exfiltration(packet_info, current_time)
            
        except Exception as e:
            self.logger.error(f"Behavioral analysis error: {e}")
    
    def _detect_beaconing(self, src_ip: str, dst_ip: str, current_time: float):
        """Detect beaconing behavior (C2 communication)"""
        try:
            beacon_key = f"beacon_{src_ip}_{dst_ip}"
            
            if not hasattr(self, 'beacon_tracker'):
                self.beacon_tracker = defaultdict(list)
            
            # Track connection times
            self.beacon_tracker[beacon_key].append(current_time)
            
            # Keep only recent connections (last hour)
            cutoff_time = current_time - 3600
            self.beacon_tracker[beacon_key] = [
                t for t in self.beacon_tracker[beacon_key] 
                if t > cutoff_time
            ]
            
            # Check for regular intervals
            times = self.beacon_tracker[beacon_key]
            if len(times) >= 5:  # Need at least 5 connections
                intervals = [times[i] - times[i-1] for i in range(1, len(times))]
                
                # Check if intervals are suspiciously regular
                if len(intervals) >= 4:
                    avg_interval = sum(intervals) / len(intervals)
                    variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)
                    
                    # Low variance indicates regular beaconing
                    if variance < (avg_interval * 0.1) ** 2 and 60 < avg_interval < 3600:
                        alert_key = f"beaconing_{src_ip}_{dst_ip}"
                        if current_time - self.recent_alerts.get(alert_key, 0) > self.alert_cooldown * 2:
                            self._generate_alert({
                                'type': 'beaconing',
                                'source_ip': src_ip,
                                'target_ip': dst_ip,
                                'details': {
                                    'avg_interval': avg_interval,
                                    'variance': variance,
                                    'connection_count': len(times),
                                    'regularity_score': 1 - (variance / (avg_interval ** 2))
                                },
                                'risk_score': 70,
                                'confidence': 0.8
                            })
                            self.recent_alerts[alert_key] = current_time
                            
        except Exception as e:
            self.logger.error(f"Beaconing detection error: {e}")
    
    def _detect_data_exfiltration(self, packet_info: Dict, current_time: float):
        """Detect potential data exfiltration: sustained high byte rate src->dst
        measured over a sliding window (default 300 s at > 1 MiB/s)."""
        try:
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            length = packet_info.get('length', 0) or 0

            window = self.exfil_config.get('time_window', 300)
            threshold = self.exfil_config.get('bytes_per_second', 1024 * 1024)

            tracker = self.exfiltration_tracker[f"exfil_{src_ip}_{dst_ip}"]
            tracker['samples'].append((current_time, length))
            tracker['bytes'] += length

            cutoff_time = current_time - window
            while tracker['samples'] and tracker['samples'][0][0] <= cutoff_time:
                tracker['bytes'] -= tracker['samples'].popleft()[1]

            # ponytail: rate over the full window, so short bursts are diluted by design
            bytes_per_second = tracker['bytes'] / window
            if bytes_per_second > threshold:
                alert_key = f"data_exfiltration_{src_ip}_{dst_ip}"
                if current_time - self.recent_alerts.get(alert_key, 0) > self.alert_cooldown * 3:
                    self._generate_alert({
                        'type': 'data_exfiltration',
                        'source_ip': src_ip,
                        'target_ip': dst_ip,
                        'details': {
                            'total_bytes': tracker['bytes'],
                            'duration': window,
                            'bytes_per_second': bytes_per_second,
                            'packet_count': len(tracker['samples'])
                        },
                        'risk_score': 60,
                        'confidence': 0.7
                    })
                    self.recent_alerts[alert_key] = current_time

        except Exception as e:
            self.logger.error(f"Data exfiltration detection error: {e}")

    def _update_statistics(self, packet_info: Dict, current_time: float):
        """Update traffic statistics for baseline analysis"""
        try:
            protocol = packet_info.get('protocol')
            if protocol:
                self.protocol_stats[protocol] += 1
            
            # Update baseline every 5 minutes
            if current_time - self.baseline_traffic['last_update'] > 300:
                self._update_baseline(current_time)
                
        except Exception as e:
            self.logger.error(f"Statistics update error: {e}")
    
    def _update_baseline(self, current_time: float):
        """Update traffic baseline for anomaly detection"""
        try:
            # Get recent statistics from database
            stats = self.db.get_statistics()
            
            # Update common protocols
            protocols = stats.get('protocols', {})
            if protocols:
                total_packets = sum(protocols.values())
                common_protocols = {
                    proto for proto, count in protocols.items()
                    if count / total_packets > 0.01  # >1% of traffic
                }
                self.baseline_traffic['common_protocols'] = common_protocols
            
            self.baseline_traffic['last_update'] = current_time
            self.logger.debug("Updated traffic baseline")
            
        except Exception as e:
            self.logger.error(f"Baseline update error: {e}")
    
    def _generate_alert(self, alert_data: Dict):
        """Generate and store threat alert"""
        try:
            # Add timestamp
            alert_data['timestamp'] = datetime.now()
            
            # Store in database
            self.db.insert_threat(alert_data)
            
            # Enhance alert with threat intelligence if applicable
            if alert_data.get('target_ip'):
                # Analyze target IP for additional context
                vt_info = self.threat_intel.virustotal_ip_lookup(alert_data['target_ip'])
                if vt_info.get('malicious_count', 0) > 0:
                    alert_data['details']['target_reputation'] = vt_info
                    alert_data['risk_score'] += 20
            
            # Log alert
            self.logger.warning(f"ALERT: {alert_data['type']} from {alert_data['source_ip']} "
                              f"(Risk: {alert_data['risk_score']}, Confidence: {alert_data['confidence']})")
            
            # Call alert callbacks
            for callback in self.alert_callbacks:
                try:
                    callback(alert_data)
                except Exception as e:
                    self.logger.error(f"Alert callback error: {e}")
                    
        except Exception as e:
            self.logger.error(f"Alert generation error: {e}")
    
    def _cleanup_old_data(self):
        """Clean up old tracking data periodically"""
        while True:
            try:
                current_time = time.time()
                cutoff_time = current_time - 3600  # 1 hour ago
                
                # Clean port scan tracker
                expired_scans = []
                for key, tracker in self.port_scan_tracker.items():
                    if not tracker['timestamps'] or tracker['timestamps'][-1] < cutoff_time:
                        expired_scans.append(key)
                
                for key in expired_scans:
                    del self.port_scan_tracker[key]
                
                # Clean DDoS tracker
                expired_ddos = []
                for key, tracker in self.ddos_tracker.items():
                    if not tracker['packet_times'] or tracker['packet_times'][-1] < cutoff_time:
                        expired_ddos.append(key)
                
                for key in expired_ddos:
                    del self.ddos_tracker[key]
                
                # Clean connection tracker
                expired_connections = []
                for key, tracker in self.connection_tracker.items():
                    if tracker['last_seen'] < cutoff_time:
                        expired_connections.append(key)
                
                for key in expired_connections:
                    del self.connection_tracker[key]
                
                # Clean exfiltration tracker (idle pairs)
                for key, tracker in list(self.exfiltration_tracker.items()):
                    if not tracker['samples'] or tracker['samples'][-1][0] < cutoff_time:
                        del self.exfiltration_tracker[key]

                # Clean recent alerts
                expired_alerts = []
                for key, timestamp in self.recent_alerts.items():
                    if timestamp < cutoff_time:
                        expired_alerts.append(key)
                
                for key in expired_alerts:
                    del self.recent_alerts[key]
                
                self.logger.debug(f"Cleaned up tracking data: {len(expired_scans)} scans, "
                                f"{len(expired_ddos)} ddos, {len(expired_connections)} connections")
                
                time.sleep(300)  # Clean up every 5 minutes
                
            except Exception as e:
                self.logger.error(f"Cleanup error: {e}")
                time.sleep(300)
    
    def get_current_threats(self) -> List[Dict]:
        """Get currently active threats"""
        return self.db.get_threats(limit=100, active_only=True)
    
    def get_threat_statistics(self) -> Dict:
        """Get threat detection statistics"""
        try:
            stats = {
                'active_port_scans': len(self.port_scan_tracker),
                'active_ddos_sources': len(self.ddos_tracker),
                'tracked_connections': len(self.connection_tracker),
                'recent_alerts': len(self.recent_alerts),
                'threat_types': defaultdict(int)
            }
            
            # Get threat type distribution from database
            threats = self.db.get_threats(limit=1000, active_only=True)
            for threat in threats:
                stats['threat_types'][threat.get('threat_type', 'unknown')] += 1
            
            stats['threat_types'] = dict(stats['threat_types'])
            return stats
            
        except Exception as e:
            self.logger.error(f"Error getting threat statistics: {e}")
            return {}
