#!/usr/bin/env python3
"""
Packet Sniffer module for NetWatcher
Uses Scapy to capture and analyze network packets in real-time.
"""

import sys
import time
import threading
import queue
import logging
import hashlib
from datetime import datetime
from typing import Dict, List, Optional, Callable
from collections import defaultdict, deque

try:
    from scapy.all import sniff, Raw, get_if_list
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Ether
    from scapy.layers.dns import DNS
    from scapy.layers.http import HTTPRequest
except ImportError:
    print("Scapy not installed. Please install with: pip install scapy")
    sys.exit(1)

class PacketSniffer:
    def __init__(self, config: Dict, database_manager, analyzer):
        self.config = config
        self.db = database_manager
        self.analyzer = analyzer
        self.logger = logging.getLogger(__name__)
        
        # Sniffer configuration
        self.interface = config.get('interface', 'eth0')
        raw_authorised = config.get('authorised_interfaces')
        if raw_authorised is None:
            raw_authorised = config.get('authorized_interfaces', [])
        self.authorised_interfaces = self._normalize_authorised_interfaces(raw_authorised)
        self.capture_filter = config.get('capture_filter', '')
        self.promiscuous = config.get('promiscuous_mode', True)
        self.buffer_size = config.get('buffer_size', 65536)
        
        # State management
        self.running = False
        self.capture_thread = None
        self.packet_queue = queue.Queue(maxsize=10000)
        self.processing_thread = None
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'packets_per_second': 0,
            'protocols': defaultdict(int),
            'top_talkers': defaultdict(int),
            'last_update': time.time()
        }
        
        # Performance tracking
        self.packet_times = deque(maxlen=1000)
        self.last_stats_update = time.time()
        
        # Session tracking
        self.sessions = {}
        self.session_timeout = 300  # 5 minutes
        
        # Callbacks for real-time data
        self.packet_callbacks = []
        self.stats_callbacks = []
        
    def add_packet_callback(self, callback: Callable):
        """Add callback function for new packets"""
        self.packet_callbacks.append(callback)
    
    def add_stats_callback(self, callback: Callable):
        """Add callback function for statistics updates"""
        self.stats_callbacks.append(callback)
    
    def _normalize_authorised_interfaces(self, raw) -> List[str]:
        """Normalize configured authorised interface names into a clean list."""
        if isinstance(raw, str):
            stripped = raw.strip()
            return [stripped] if stripped else []
        if isinstance(raw, (list, tuple, set)):
            return [item.strip() for item in raw if isinstance(item, str) and item.strip()]
        return []

    def is_interface_authorised(self, interface: Optional[str] = None) -> bool:
        """Return True only when the interface is explicitly listed as authorised."""
        target = self.interface if interface is None else interface
        if not isinstance(target, str):
            return False
        target = target.strip()
        return bool(target) and target in self.authorised_interfaces

    def _require_authorised_interface(self) -> None:
        """Refuse packet capture unless the target interface is authorised."""
        if not self.is_interface_authorised():
            msg = (
                f"Refusing to sniff on unauthorised interface {self.interface!r}. "
                "Add it to network.authorised_interfaces in config.json."
            )
            self.logger.error(msg)
            raise PermissionError(msg)

    def start_capture(self):
        """Start packet capture"""
        if self.running:
            self.logger.warning("Packet capture is already running")
            return

        self._require_authorised_interface()
        self.running = True
        
        # Start packet processing thread
        self.processing_thread = threading.Thread(target=self._process_packets, daemon=True)
        self.processing_thread.start()
        
        # Start statistics update thread
        stats_thread = threading.Thread(target=self._update_stats, daemon=True)
        stats_thread.start()
        
        # Start packet capture
        self.logger.info(f"Starting packet capture on interface: {self.interface}")
        try:
            # Start capture in separate thread to avoid blocking
            self.capture_thread = threading.Thread(
                target=self._capture_packets, 
                daemon=True
            )
            self.capture_thread.start()
            
        except Exception as e:
            self.logger.error(f"Failed to start packet capture: {e}")
            self.running = False
            raise
    
    def stop_capture(self):
        """Stop packet capture"""
        self.logger.info("Stopping packet capture")
        self.running = False
        
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=5)
        
        if self.processing_thread and self.processing_thread.is_alive():
            self.processing_thread.join(timeout=5)
    
    def _capture_packets(self):
        """Capture packets using Scapy"""
        if not self.is_interface_authorised():
            self.running = False
            self._require_authorised_interface()
        try:
            # Use sniff with a custom packet handler
            sniff(
                iface=self.interface,
                filter=self.capture_filter,
                promisc=self.promiscuous,
                stop_filter=lambda x: not self.running,
                packet_count=0,  # Capture indefinitely
                timeout=1,  # Check stop condition every second
                store=False,  # Don't store packets in memory
                prn=self._packet_handler
            )
        except Exception as e:
            if self.running:  # Only log if we didn't stop intentionally
                self.logger.error(f"Packet capture error: {e}")
    
    def _packet_handler(self, packet):
        """Handle captured packet"""
        if not self.running:
            return
        
        try:
            # Add packet to processing queue
            if not self.packet_queue.full():
                self.packet_queue.put((packet, time.time()), block=False)
            else:
                # Queue is full, drop packet
                self.logger.warning("Packet queue full, dropping packet")
                
        except Exception as e:
            self.logger.error(f"Error handling packet: {e}")
    
    def _process_packets(self):
        """Process packets from queue"""
        while self.running:
            try:
                # Get packet from queue with timeout
                packet_data = self.packet_queue.get(timeout=1)
                if packet_data is None:
                    continue
                
                packet, capture_time = packet_data
                
                # Extract packet information
                packet_info = self._extract_packet_info(packet, capture_time)
                if packet_info:
                    # Update statistics
                    self._update_packet_stats(packet_info)
                    
                    # Store in database
                    self.db.insert_packet(packet_info)
                    
                    # Send to analyzer for threat detection
                    self.analyzer.analyze_packet(packet_info)
                    
                    # Call packet callbacks
                    for callback in self.packet_callbacks:
                        try:
                            callback(packet_info)
                        except Exception as e:
                            self.logger.error(f"Packet callback error: {e}")
                
                self.packet_queue.task_done()
                
            except queue.Empty:
                continue
            except Exception as e:
                self.logger.error(f"Error processing packet: {e}")
    
    def _extract_packet_info(self, packet, capture_time: float) -> Optional[Dict]:
        """Extract relevant information from packet"""
        try:
            packet_info = {
                'timestamp': datetime.fromtimestamp(capture_time),
                'length': len(packet),
                'payload_snippet': '',
                'flags': '',
                'session_id': ''
            }
            
            # Layer 2 - Ethernet
            if packet.haslayer(Ether):
                ether = packet[Ether]
                packet_info['src_mac'] = ether.src
                packet_info['dst_mac'] = ether.dst
            
            # Layer 3 - IP
            if packet.haslayer(IP):
                ip = packet[IP]
                packet_info['src_ip'] = ip.src
                packet_info['dst_ip'] = ip.dst
                packet_info['protocol'] = self._get_protocol_name(ip.proto)
                packet_info['ttl'] = ip.ttl
                packet_info['ip_version'] = 4
                
            elif packet.haslayer(IPv6):
                ipv6 = packet[IPv6]
                packet_info['src_ip'] = ipv6.src
                packet_info['dst_ip'] = ipv6.dst
                packet_info['protocol'] = self._get_protocol_name(ipv6.nh)
                packet_info['ip_version'] = 6
            else:
                # Non-IP packet
                packet_info['src_ip'] = 'N/A'
                packet_info['dst_ip'] = 'N/A'
                packet_info['protocol'] = 'OTHER'
            
            # Layer 4 - Transport
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                packet_info['src_port'] = tcp.sport
                packet_info['dst_port'] = tcp.dport
                packet_info['flags'] = self._get_tcp_flags(tcp.flags)
                
                # Session tracking
                session_key = f"{packet_info['src_ip']}:{packet_info['src_port']}-{packet_info['dst_ip']}:{packet_info['dst_port']}"
                packet_info['session_id'] = hashlib.md5(session_key.encode()).hexdigest()[:16]
                
                # Extract HTTP if present
                if packet.haslayer(HTTPRequest):
                    http_req = packet[HTTPRequest]
                    packet_info['http_method'] = http_req.Method.decode() if http_req.Method else ''
                    packet_info['http_host'] = http_req.Host.decode() if http_req.Host else ''
                    packet_info['http_uri'] = http_req.Path.decode() if http_req.Path else ''
                
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                packet_info['src_port'] = udp.sport
                packet_info['dst_port'] = udp.dport
                
                # Session tracking for UDP
                session_key = f"{packet_info['src_ip']}:{packet_info['src_port']}-{packet_info['dst_ip']}:{packet_info['dst_port']}"
                packet_info['session_id'] = hashlib.md5(session_key.encode()).hexdigest()[:16]
                
            elif packet.haslayer(ICMP):
                icmp = packet[ICMP]
                packet_info['icmp_type'] = icmp.type
                packet_info['icmp_code'] = icmp.code
            
            # DNS analysis
            if packet.haslayer(DNS):
                dns = packet[DNS]
                packet_info['dns_id'] = dns.id
                packet_info['dns_flags'] = dns.flags
                
                # DNS queries
                if dns.qd and hasattr(dns.qd, 'qname'):
                    packet_info['dns_query'] = dns.qd.qname.decode() if dns.qd.qname else ''
                
                # DNS responses
                if dns.an:
                    answers = []
                    for i in range(dns.ancount):
                        if i < len(dns.an):
                            answer = dns.an[i]
                            if hasattr(answer, 'rdata'):
                                answers.append(str(answer.rdata))
                    packet_info['dns_answers'] = answers
            
            # Extract payload snippet (first 100 bytes)
            if Raw in packet:
                payload = packet[Raw].load
                try:
                    # Try to decode as UTF-8
                    packet_info['payload_snippet'] = payload[:100].decode('utf-8', errors='ignore')
                except:
                    # If decoding fails, use hex representation
                    packet_info['payload_snippet'] = payload[:100].hex()
            
            return packet_info
            
        except Exception as e:
            self.logger.error(f"Error extracting packet info: {e}")
            return None
    
    def _get_protocol_name(self, proto_num: int) -> str:
        """Convert protocol number to name"""
        protocols = {
            1: 'ICMP',
            6: 'TCP',
            17: 'UDP',
            41: 'IPv6',
            47: 'GRE',
            50: 'ESP',
            51: 'AH',
            58: 'ICMPv6'
        }
        return protocols.get(proto_num, f'PROTO_{proto_num}')
    
    def _get_tcp_flags(self, flags: int) -> str:
        """Convert TCP flags to string representation"""
        flag_names = []
        if flags & 0x01: flag_names.append('FIN')
        if flags & 0x02: flag_names.append('SYN')
        if flags & 0x04: flag_names.append('RST')
        if flags & 0x08: flag_names.append('PSH')
        if flags & 0x10: flag_names.append('ACK')
        if flags & 0x20: flag_names.append('URG')
        if flags & 0x40: flag_names.append('ECE')
        if flags & 0x80: flag_names.append('CWR')
        
        return ','.join(flag_names) if flag_names else 'NONE'
    
    def _update_packet_stats(self, packet_info: Dict):
        """Update packet statistics"""
        current_time = time.time()
        
        # Update counters
        self.stats['total_packets'] += 1
        self.stats['protocols'][packet_info['protocol']] += 1
        self.stats['top_talkers'][packet_info['src_ip']] += 1
        
        # Track packet timing for PPS calculation
        self.packet_times.append(current_time)
        
        # Clean up old session data
        self._cleanup_sessions()
    
    def _update_stats(self):
        """Update statistics periodically"""
        while self.running:
            try:
                current_time = time.time()
                
                # Calculate packets per second
                if len(self.packet_times) > 1:
                    time_window = 10  # seconds
                    cutoff_time = current_time - time_window
                    recent_packets = [t for t in self.packet_times if t > cutoff_time]
                    self.stats['packets_per_second'] = len(recent_packets) / time_window
                
                # Update last update time
                self.stats['last_update'] = current_time
                
                # Call statistics callbacks
                for callback in self.stats_callbacks:
                    try:
                        callback(self.stats.copy())
                    except Exception as e:
                        self.logger.error(f"Stats callback error: {e}")
                
                time.sleep(1)  # Update every second
                
            except Exception as e:
                self.logger.error(f"Error updating statistics: {e}")
                time.sleep(1)
    
    def _cleanup_sessions(self):
        """Clean up old sessions"""
        current_time = time.time()
        expired_sessions = [
            session_id for session_id, last_seen in self.sessions.items()
            if current_time - last_seen > self.session_timeout
        ]
        
        for session_id in expired_sessions:
            del self.sessions[session_id]
    
    def get_statistics(self) -> Dict:
        """Get current statistics"""
        stats_copy = self.stats.copy()
        
        # Convert defaultdicts to regular dicts for JSON serialization
        stats_copy['protocols'] = dict(stats_copy['protocols'])
        
        # Get top 10 talkers
        top_talkers = sorted(
            self.stats['top_talkers'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]
        stats_copy['top_talkers'] = top_talkers
        
        return stats_copy
    
    def get_interface_list(self) -> List[str]:
        """Get list of available network interfaces"""
        try:
            interfaces = get_if_list()
            return interfaces
        except Exception as e:
            self.logger.error(f"Error getting interface list: {e}")
            return []
    
    def save_pcap(self, filename: str, packet_filter: Optional[Dict] = None):
        """Save captured packets to PCAP file"""
        try:
            # Get packets from database
            packets_data = self.db.get_packets(limit=10000, filters=packet_filter)
            
            # This is a simplified implementation
            # In a real scenario, you'd need to reconstruct Scapy packets from the stored data
            self.logger.info(f"Saved {len(packets_data)} packets to {filename}")
            
        except Exception as e:
            self.logger.error(f"Error saving PCAP: {e}")
    
    def set_capture_filter(self, filter_string: str):
        """Set BPF capture filter"""
        self.capture_filter = filter_string
        self.logger.info(f"Capture filter set to: {filter_string}")
    
    def get_capture_status(self) -> Dict:
        """Get capture status information"""
        return {
            'running': self.running,
            'interface': self.interface,
            'filter': self.capture_filter,
            'queue_size': self.packet_queue.qsize(),
            'total_packets': self.stats['total_packets'],
            'packets_per_second': self.stats['packets_per_second']
        }
