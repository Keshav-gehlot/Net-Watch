#!/usr/bin/env python3
"""
Command Line Interface for NetWatcher
Provides a curses-based terminal UI for real-time monitoring.
"""

import curses
import time
import threading
import json
import logging
import os
import sys
from datetime import datetime
from typing import Dict, List, Optional
from collections import deque
import signal

# Suppress scapy warnings in CLI mode
import warnings
warnings.filterwarnings("ignore")

# Import NetWatcher components
from backend.database import DatabaseManager
from backend.sniffer import PacketSniffer
from backend.analyzer import NetworkAnalyzer
from backend.threat_intel import ThreatIntelligence

class NetWatcherCLI:
    def __init__(self, config: Dict, env_config: Dict, no_capture: bool = False):
        self.config = config
        self.env_config = env_config
        self.no_capture = bool(no_capture)
        
        # Initialize components
        self.db = DatabaseManager(config.get('database', {}))
        self.threat_intel = ThreatIntelligence({
            'virustotal_api_key': env_config.get('VIRUSTOTAL_API_KEY', ''),
            'dnsdumpster_api_key': env_config.get('DNSDUMPSTER_API_KEY', ''),
            **config.get('phishing', {})
        })
        self.analyzer = NetworkAnalyzer(config.get('detection', {}), self.db, self.threat_intel)
        self.sniffer = PacketSniffer(config.get('network', {}), self.db, self.analyzer)
        
        # CLI state
        self.running = False
        self.current_view = 'overview'
        self.selected_row = 0
        self.scroll_offset = 0
        
        # Data for display
        self.stats = {}
        self.recent_packets = deque(maxlen=1000)
        self.recent_threats = deque(maxlen=100)
        self.packet_history = deque(maxlen=100)  # For PPS calculation
        
        # Setup callbacks
        self.sniffer.add_packet_callback(self._on_packet)
        self.sniffer.add_stats_callback(self._on_stats)
        self.analyzer.add_alert_callback(self._on_alert)
        
        # Colors
        self.colors = {}
        
    def start(self):
        """Start the CLI interface"""
        try:
            # Setup signal handlers
            signal.signal(signal.SIGINT, self._signal_handler)
            signal.signal(signal.SIGTERM, self._signal_handler)
            
            # Start curses
            curses.wrapper(self._main_loop)
            
        except KeyboardInterrupt:
            pass
        finally:
            self._cleanup()
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        self.running = False
    
    def _setup_colors(self):
        """Setup color pairs for the interface"""
        curses.start_color()
        curses.use_default_colors()
        
        # Define color pairs
        curses.init_pair(1, curses.COLOR_GREEN, -1)    # Normal text
        curses.init_pair(2, curses.COLOR_YELLOW, -1)   # Warning
        curses.init_pair(3, curses.COLOR_RED, -1)      # Critical/Error
        curses.init_pair(4, curses.COLOR_CYAN, -1)     # Info/Headers
        curses.init_pair(5, curses.COLOR_MAGENTA, -1)  # Highlight
        curses.init_pair(6, curses.COLOR_BLUE, -1)     # Secondary info
        curses.init_pair(7, curses.COLOR_WHITE, curses.COLOR_BLUE)  # Selected
        
        self.colors = {
            'normal': curses.color_pair(1),
            'warning': curses.color_pair(2),
            'critical': curses.color_pair(3),
            'info': curses.color_pair(4),
            'highlight': curses.color_pair(5),
            'secondary': curses.color_pair(6),
            'selected': curses.color_pair(7)
        }
    
    def _main_loop(self, stdscr):
        """Main curses loop"""
        self.stdscr = stdscr
        self.running = True
        
        # Setup curses
        curses.curs_set(0)  # Hide cursor
        self.stdscr.nodelay(1)  # Non-blocking input
        self.stdscr.timeout(100)  # 100ms timeout
        self._setup_colors()
        
        # Start packet capture (skipped with --no-capture, e.g. for UI testing)
        error = self._begin_capture()
        if error:
            self._show_error(f"Failed to start packet capture: {error}")
            return
        
        # Main loop
        while self.running:
            try:
                # Handle input
                key = self.stdscr.getch()
                self._handle_input(key)
                
                # Update display
                self._update_display()
                
                # Sleep briefly
                time.sleep(0.1)
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                self._show_error(f"Display error: {e}")
                time.sleep(1)
    
    def _handle_input(self, key):
        """Handle keyboard input"""
        if key == ord('q') or key == 27:  # q or ESC
            self.running = False
        elif key == ord('1'):
            self.current_view = 'overview'
            self.selected_row = 0
            self.scroll_offset = 0
        elif key == ord('2'):
            self.current_view = 'packets'
            self.selected_row = 0
            self.scroll_offset = 0
        elif key == ord('3'):
            self.current_view = 'threats'
            self.selected_row = 0
            self.scroll_offset = 0
        elif key == ord('4'):
            self.current_view = 'analysis'
            self.selected_row = 0
            self.scroll_offset = 0
        elif key == curses.KEY_UP:
            self.selected_row = max(0, self.selected_row - 1)
        elif key == curses.KEY_DOWN:
            self.selected_row += 1
        elif key == curses.KEY_PPAGE:  # Page Up
            self.selected_row = max(0, self.selected_row - 10)
        elif key == curses.KEY_NPAGE:  # Page Down
            self.selected_row += 10
        elif key == ord('r'):  # Refresh
            self._refresh_data()
        elif key == ord('c'):  # Clear alerts
            self._clear_threats()
        elif key == ord('s'):  # Start/stop capture
            self._toggle_capture()
        elif key == ord('h') or key == ord('?'):  # Help
            self._show_help()
    
    def _update_display(self):
        """Update the display"""
        try:
            self.stdscr.clear()
            height, width = self.stdscr.getmaxyx()
            
            # Draw header
            self._draw_header(width)
            
            # Draw main content based on current view
            if self.current_view == 'overview':
                self._draw_overview(height, width)
            elif self.current_view == 'packets':
                self._draw_packets(height, width)
            elif self.current_view == 'threats':
                self._draw_threats(height, width)
            elif self.current_view == 'analysis':
                self._draw_analysis(height, width)
            
            # Draw footer
            self._draw_footer(height, width)
            
            self.stdscr.refresh()
            
        except Exception as e:
            pass  # Ignore display errors to prevent crashes
    
    def _draw_header(self, width):
        """Draw the header bar"""
        title = "NetWatcher - Network Security Monitor"
        status = "RUNNING" if self.sniffer.running else "STOPPED"
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Title
        self.stdscr.addstr(0, 0, title.center(width), self.colors['info'] | curses.A_BOLD)
        
        # Status and timestamp
        status_text = f"Status: {status} | {timestamp}"
        self.stdscr.addstr(1, 0, status_text.center(width), 
                          self.colors['normal'] if self.sniffer.running else self.colors['warning'])
        
        # Navigation
        nav_text = "[1]Overview [2]Packets [3]Threats [4]Analysis [Q]Quit [H]Help"
        self.stdscr.addstr(2, 0, nav_text.center(width), self.colors['secondary'])
        
        # Separator
        self.stdscr.addstr(3, 0, "=" * width, self.colors['info'])
    
    def _draw_footer(self, height, width):
        """Draw the footer bar"""
        footer_text = "[↑↓] Navigate | [R] Refresh | [S] Start/Stop | [C] Clear Alerts"
        self.stdscr.addstr(height - 1, 0, footer_text.center(width), self.colors['secondary'])
    
    def _draw_overview(self, height, width):
        """Draw overview screen"""
        start_row = 4
        current_row = start_row
        
        # Statistics
        self.stdscr.addstr(current_row, 2, "STATISTICS", self.colors['info'] | curses.A_BOLD)
        current_row += 1
        
        if self.stats:
            pps = self.stats.get('packets_per_second', 0)
            total = self.stats.get('total_packets', 0)
            
            self.stdscr.addstr(current_row, 4, f"Packets per second: {pps:.1f}", 
                              self.colors['normal'])
            current_row += 1
            self.stdscr.addstr(current_row, 4, f"Total packets: {total:,}", 
                              self.colors['normal'])
            current_row += 2
        
        # Protocol distribution
        self.stdscr.addstr(current_row, 2, "PROTOCOL DISTRIBUTION", self.colors['info'] | curses.A_BOLD)
        current_row += 1
        
        if self.stats.get('protocols'):
            for protocol, count in list(self.stats['protocols'].items())[:8]:
                percentage = (count / self.stats.get('total_packets', 1)) * 100
                bar_length = int((percentage / 100) * 30)
                bar = "█" * bar_length + "░" * (30 - bar_length)
                
                self.stdscr.addstr(current_row, 4, f"{protocol:>8}: {bar} {percentage:5.1f}%", 
                                  self.colors['normal'])
                current_row += 1
        
        current_row += 1
        
        # Top talkers
        self.stdscr.addstr(current_row, 2, "TOP TALKERS", self.colors['info'] | curses.A_BOLD)
        current_row += 1
        
        if self.stats.get('top_talkers'):
            for ip, count in self.stats['top_talkers'][:8]:
                self.stdscr.addstr(current_row, 4, f"{ip:>15}: {count:,} packets", 
                                  self.colors['normal'])
                current_row += 1
        
        # Recent threats summary
        current_row += 1
        self.stdscr.addstr(current_row, 2, "RECENT THREATS", self.colors['info'] | curses.A_BOLD)
        current_row += 1
        
        if self.recent_threats:
            threat_counts = {}
            for threat in self.recent_threats:
                t_type = threat.get('type', 'unknown')
                threat_counts[t_type] = threat_counts.get(t_type, 0) + 1
            
            for threat_type, count in threat_counts.items():
                color = self.colors['critical'] if count > 5 else self.colors['warning']
                self.stdscr.addstr(current_row, 4, f"{threat_type:>15}: {count} alerts", color)
                current_row += 1
        else:
            self.stdscr.addstr(current_row, 4, "No threats detected", self.colors['normal'])
    
    def _draw_packets(self, height, width):
        """Draw packets view"""
        start_row = 4
        current_row = start_row
        
        # Header
        header = f"{'Timestamp':<20} {'Source IP':<15} {'Dest IP':<15} {'Proto':<8} {'Port':<6} {'Length':<8}"
        self.stdscr.addstr(current_row, 2, header, self.colors['info'] | curses.A_BOLD)
        current_row += 1
        
        # Separator
        self.stdscr.addstr(current_row, 2, "-" * len(header), self.colors['info'])
        current_row += 1
        
        # Packet list
        packets = list(self.recent_packets)[-50:]  # Last 50 packets
        display_packets = packets[self.scroll_offset:]
        
        max_rows = height - current_row - 2
        for i, packet in enumerate(display_packets[:max_rows]):
            if current_row >= height - 2:
                break
            
            timestamp = packet.get('timestamp', '').replace('T', ' ')[:19] if packet.get('timestamp') else 'N/A'
            src_ip = packet.get('src_ip', 'N/A')[:14]
            dst_ip = packet.get('dst_ip', 'N/A')[:14]
            protocol = packet.get('protocol', 'N/A')[:7]
            dst_port = str(packet.get('dst_port', ''))[:5] if packet.get('dst_port') else 'N/A'
            length = str(packet.get('length', 0))
            
            row_text = f"{timestamp:<20} {src_ip:<15} {dst_ip:<15} {protocol:<8} {dst_port:<6} {length:<8}"
            
            # Highlight selected row
            color = self.colors['selected'] if i == self.selected_row else self.colors['normal']
            
            self.stdscr.addstr(current_row, 2, row_text, color)
            current_row += 1
        
        # Scroll indicator
        if len(packets) > max_rows:
            scroll_info = f"Showing {self.scroll_offset + 1}-{min(self.scroll_offset + max_rows, len(packets))} of {len(packets)}"
            self.stdscr.addstr(height - 3, 2, scroll_info, self.colors['secondary'])
    
    def _draw_threats(self, height, width):
        """Draw threats view"""
        start_row = 4
        current_row = start_row
        
        # Header
        header = f"{'Time':<12} {'Type':<15} {'Source IP':<15} {'Risk':<6} {'Details':<30}"
        self.stdscr.addstr(current_row, 2, header, self.colors['info'] | curses.A_BOLD)
        current_row += 1
        
        # Separator
        self.stdscr.addstr(current_row, 2, "-" * min(len(header), width - 4), self.colors['info'])
        current_row += 1
        
        # Threats list
        threats = list(self.recent_threats)
        if not threats:
            self.stdscr.addstr(current_row, 2, "No threats detected", self.colors['normal'])
            return
        
        display_threats = threats[self.scroll_offset:]
        max_rows = height - current_row - 2
        
        for i, threat in enumerate(display_threats[:max_rows]):
            if current_row >= height - 2:
                break
            
            timestamp = threat.get('timestamp', '')[:12] if threat.get('timestamp') else 'N/A'
            threat_type = threat.get('type', 'unknown')[:14]
            source_ip = threat.get('source_ip', 'N/A')[:14]
            risk_score = threat.get('risk_score', 0)
            
            # Create details summary
            details = threat.get('details', {})
            if isinstance(details, dict):
                detail_text = ', '.join([f"{k}:{v}" for k, v in list(details.items())[:2]])[:29]
            else:
                detail_text = str(details)[:29]
            
            row_text = f"{timestamp:<12} {threat_type:<15} {source_ip:<15} {risk_score:<6} {detail_text:<30}"
            
            # Color based on risk score
            if risk_score >= 70:
                color = self.colors['critical']
            elif risk_score >= 40:
                color = self.colors['warning']
            else:
                color = self.colors['normal']
            
            # Highlight selected row
            if i == self.selected_row:
                color = self.colors['selected']
            
            self.stdscr.addstr(current_row, 2, row_text[:width-4], color)
            current_row += 1
        
        # Show details of selected threat
        if 0 <= self.selected_row < len(display_threats):
            selected_threat = display_threats[self.selected_row]
            current_row += 1
            self.stdscr.addstr(current_row, 2, "Selected Threat Details:", self.colors['info'] | curses.A_BOLD)
            current_row += 1
            
            details = selected_threat.get('details', {})
            if isinstance(details, dict):
                for key, value in details.items():
                    if current_row >= height - 2:
                        break
                    detail_line = f"{key}: {value}"[:width-6]
                    self.stdscr.addstr(current_row, 4, detail_line, self.colors['secondary'])
                    current_row += 1
    
    def _draw_analysis(self, height, width):
        """Draw analysis view"""
        start_row = 4
        current_row = start_row
        
        # Get analyzer statistics
        threat_stats = self.analyzer.get_threat_statistics()
        
        self.stdscr.addstr(current_row, 2, "THREAT ANALYSIS", self.colors['info'] | curses.A_BOLD)
        current_row += 2
        
        # Active detections
        self.stdscr.addstr(current_row, 2, "Active Detections:", self.colors['info'])
        current_row += 1
        
        self.stdscr.addstr(current_row, 4, f"Port scans: {threat_stats.get('active_port_scans', 0)}", 
                          self.colors['normal'])
        current_row += 1
        self.stdscr.addstr(current_row, 4, f"DDoS sources: {threat_stats.get('active_ddos_sources', 0)}", 
                          self.colors['normal'])
        current_row += 1
        self.stdscr.addstr(current_row, 4, f"Tracked connections: {threat_stats.get('tracked_connections', 0)}", 
                          self.colors['normal'])
        current_row += 2
        
        # Threat type distribution
        self.stdscr.addstr(current_row, 2, "Threat Types:", self.colors['info'])
        current_row += 1
        
        threat_types = threat_stats.get('threat_types', {})
        for threat_type, count in threat_types.items():
            self.stdscr.addstr(current_row, 4, f"{threat_type}: {count}", self.colors['normal'])
            current_row += 1
            if current_row >= height - 2:
                break
    
    def _on_packet(self, packet_data):
        """Handle new packet from sniffer"""
        self.recent_packets.append(packet_data)
        
        # Track for PPS calculation
        current_time = time.time()
        self.packet_history.append(current_time)
        
        # Clean old entries
        cutoff_time = current_time - 60  # Last minute
        while self.packet_history and self.packet_history[0] < cutoff_time:
            self.packet_history.popleft()
    
    def _on_stats(self, stats):
        """Handle statistics update from sniffer"""
        self.stats = stats
    
    def _on_alert(self, alert_data):
        """Handle new threat alert from analyzer"""
        self.recent_threats.append(alert_data)
    
    def _refresh_data(self):
        """Refresh data from database"""
        try:
            # Get recent threats
            threats = self.db.get_threats(limit=50, active_only=True)
            self.recent_threats.clear()
            for threat in threats:
                self.recent_threats.append(threat)
        except Exception as e:
            self._show_error(f"Failed to refresh data: {e}")
    
    def _clear_threats(self):
        """Clear recent threats display"""
        self.recent_threats.clear()
    
    def _toggle_capture(self):
        """Toggle packet capture on/off"""
        try:
            if self.sniffer.running:
                self.sniffer.stop_capture()
            else:
                self.sniffer.start_capture()
        except Exception as e:
            self._show_error(f"Failed to toggle capture: {e}")
    
    def _show_help(self):
        """Show help screen"""
        help_text = [
            "NetWatcher CLI Help",
            "",
            "Navigation:",
            "  1-4: Switch between views",
            "  ↑↓: Navigate lists",
            "  PgUp/PgDn: Page navigation",
            "",
            "Commands:",
            "  R: Refresh data",
            "  S: Start/Stop capture",
            "  C: Clear alerts",
            "  Q/ESC: Quit",
            "",
            "Views:",
            "  1: Overview - Summary statistics",
            "  2: Packets - Recent packet list",
            "  3: Threats - Active threats",
            "  4: Analysis - Threat analysis",
            "",
            "Press any key to continue..."
        ]
        
        # Display help in center of screen
        height, width = self.stdscr.getmaxyx()
        start_row = (height - len(help_text)) // 2
        
        # Clear screen
        self.stdscr.clear()
        
        for i, line in enumerate(help_text):
            row = start_row + i
            if row >= 0 and row < height:
                self.stdscr.addstr(row, (width - len(line)) // 2, line, self.colors['info'])
        
        self.stdscr.refresh()
        
        # Wait for key press
        self.stdscr.getch()
    
    def _show_error(self, message):
        """Show error message"""
        height, width = self.stdscr.getmaxyx()
        error_row = height - 3
        
        # Clear error line
        self.stdscr.addstr(error_row, 0, " " * width, self.colors['critical'])
        
        # Show error
        error_text = f"ERROR: {message}"
        self.stdscr.addstr(error_row, 2, error_text[:width-4], self.colors['critical'])
        self.stdscr.refresh()
    
    def _begin_capture(self):
        """Start packet capture unless --no-capture was requested.

        Returns an error message when capture could not start, otherwise None.
        """
        if self.no_capture:
            return None
        try:
            self.sniffer.start_capture()
            return None
        except Exception as e:
            return str(e)

    def _cleanup(self):
        """Cleanup resources"""
        if hasattr(self, 'sniffer') and self.sniffer.running:
            self.sniffer.stop_capture()
        if hasattr(self, 'db'):
            self.db.close()


def main():
    """Main entry point for CLI"""
    import argparse
    from dotenv import load_dotenv
    
    # Load configuration
    load_dotenv()
    
    parser = argparse.ArgumentParser(description='NetWatcher CLI Interface')
    parser.add_argument('--config', default='config.json', help='Configuration file path')
    parser.add_argument('--interface', help='Network interface to capture on')
    parser.add_argument('--debug', action='store_true', help='Enable debug logging')
    
    args = parser.parse_args()
    
    # Setup logging
    log_level = logging.DEBUG if args.debug else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler('logs/netwatcher_cli.log'),
            logging.StreamHandler()
        ]
    )
    
    # Load configuration
    try:
        with open(args.config, 'r') as f:
            config = json.load(f)
    except Exception as e:
        print(f"Error loading configuration: {e}")
        sys.exit(1)
    
    # Override interface if specified
    if args.interface:
        config['network']['interface'] = args.interface
    
    # Load environment variables
    env_config = {
        'VIRUSTOTAL_API_KEY': os.getenv('VIRUSTOTAL_API_KEY', ''),
        'DNSDUMPSTER_API_KEY': os.getenv('DNSDUMPSTER_API_KEY', ''),
        'DB_HOST': os.getenv('DB_HOST', 'localhost'),
        'DB_PORT': int(os.getenv('DB_PORT', 3306)),
        'DB_USER': os.getenv('DB_USER', 'netwatcher'),
        'DB_PASSWORD': os.getenv('DB_PASSWORD', ''),
        'DB_NAME': os.getenv('DB_NAME', 'netwatcher'),
    }
    
    # Start CLI
    try:
        cli = NetWatcherCLI(config, env_config)
        cli.start()
    except Exception as e:
        print(f"Error starting CLI: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
