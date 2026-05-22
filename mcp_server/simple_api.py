#!/usr/bin/env python3
"""
NetWatcher Simple MCP Server
A basic MCP server implementation for NetWatcher cybersecurity APIs
"""

import asyncio
import json
import logging
import sys
import os
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# NetWatcher imports
from backend.database import DatabaseManager
from backend.threat_intel import ThreatIntelligence

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class SimpleNetWatcherMCP:
    """Simple MCP server for NetWatcher"""
    
    def __init__(self, config_path: str = None):
        self.config_path = config_path or os.path.join(
            os.path.dirname(__file__), '..', 'config.json'
        )
        self.config = self._load_config()
        
        # Initialize NetWatcher components
        self.db = None
        self.threat_intel = None
        self._initialize_components()
    
    def _load_config(self) -> Dict:
        """Load configuration from file"""
        try:
            with open(self.config_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            return {}
    
    def _initialize_components(self):
        """Initialize NetWatcher components"""
        try:
            self.db = DatabaseManager(self.config.get('database', {}))
            self.threat_intel = ThreatIntelligence(self.config.get('phishing', {}))
            logger.info("NetWatcher components initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize components: {e}")
    
    def get_server_info(self) -> Dict:
        """Get server information"""
        return {
            "name": "NetWatcher MCP Server",
            "version": "1.0.0",
            "description": "Cybersecurity API server for network monitoring and threat analysis",
            "capabilities": {
                "resources": [
                    "netwatcher://packets/recent",
                    "netwatcher://threats/active", 
                    "netwatcher://statistics/network"
                ],
                "tools": [
                    "analyze_domain",
                    "search_packets", 
                    "get_threat_summary",
                    "export_data",
                    "generate_security_report"
                ]
            }
        }
    
    def get_recent_packets(self, limit: int = 100) -> Dict:
        """Get recent network packets"""
        try:
            if not self.db:
                return {"error": "Database not initialized"}
            
            packets = self.db.get_packets(limit=limit)
            return {
                "success": True,
                "count": len(packets),
                "packets": packets
            }
        except Exception as e:
            return {"error": str(e)}
    
    def get_active_threats(self) -> Dict:
        """Get active security threats"""
        try:
            if not self.db:
                return {"error": "Database not initialized"}
            
            threats = self.db.get_threats()
            active_threats = [t for t in threats if t.get('status') == 'active']
            
            return {
                "success": True,
                "total_threats": len(threats),
                "active_threats": len(active_threats),
                "threats": active_threats
            }
        except Exception as e:
            return {"error": str(e)}
    
    def get_network_statistics(self) -> Dict:
        """Get network traffic statistics"""
        try:
            if not self.db:
                return {"error": "Database not initialized"}
            
            stats = self.db.get_statistics()
            return {
                "success": True,
                "statistics": stats,
                "generated_at": datetime.now().isoformat()
            }
        except Exception as e:
            return {"error": str(e)}
    
    def analyze_domain(self, domain: str, check_reputation: bool = True) -> Dict:
        """Analyze a domain for phishing and security threats"""
        try:
            if not self.threat_intel:
                return {"error": "Threat intelligence not initialized"}
            
            result = self.threat_intel.analyze_domain(domain)
            result.update({
                "success": True,
                "analyzed_at": datetime.now().isoformat(),
                "domain": domain,
                "reputation_checked": check_reputation
            })
            
            return result
        except Exception as e:
            return {"error": str(e)}
    
    def search_packets(self, **criteria) -> Dict:
        """Search network packets by various criteria"""
        try:
            if not self.db:
                return {"error": "Database not initialized"}
            
            # Extract search parameters
            src_ip = criteria.get('src_ip')
            dst_ip = criteria.get('dst_ip')
            protocol = criteria.get('protocol')
            port = criteria.get('port')
            time_range = criteria.get('time_range', 60)  # minutes
            limit = criteria.get('limit', 100)
            
            # Get packets and filter
            packets = self.db.get_packets(limit=limit * 2)
            filtered_packets = []
            
            end_time = datetime.now()
            start_time = end_time - timedelta(minutes=time_range)
            
            for packet in packets:
                # Apply filters
                if src_ip and packet.get('src_ip') != src_ip:
                    continue
                if dst_ip and packet.get('dst_ip') != dst_ip:
                    continue
                if protocol and packet.get('protocol', '').upper() != protocol.upper():
                    continue
                if port and packet.get('src_port') != port and packet.get('dst_port') != port:
                    continue
                
                filtered_packets.append(packet)
                if len(filtered_packets) >= limit:
                    break
            
            return {
                "success": True,
                "total_found": len(filtered_packets),
                "filters_applied": {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip, 
                    "protocol": protocol,
                    "port": port,
                    "time_range_minutes": time_range
                },
                "packets": filtered_packets
            }
        except Exception as e:
            return {"error": str(e)}
    
    def get_threat_summary(self, time_period: int = 24) -> Dict:
        """Get threat analysis summary"""
        try:
            if not self.db:
                return {"error": "Database not initialized"}
            
            threats = self.db.get_threats()
            
            # Filter by time period
            end_time = datetime.now()
            start_time = end_time - timedelta(hours=time_period)
            recent_threats = []
            
            for threat in threats:
                threat_time = threat.get('timestamp')
                if isinstance(threat_time, str):
                    try:
                        threat_time = datetime.fromisoformat(threat_time.replace('Z', '+00:00'))
                        if threat_time >= start_time:
                            recent_threats.append(threat)
                    except:
                        continue
            
            # Create summary
            summary = {
                "success": True,
                "analysis_period_hours": time_period,
                "total_threats": len(recent_threats),
                "threat_types": {},
                "risk_levels": {"high": 0, "medium": 0, "low": 0},
                "top_sources": {},
                "recent_threats": recent_threats[:10]
            }
            
            for threat in recent_threats:
                # Count threat types
                threat_type = threat.get('threat_type', 'unknown')
                summary["threat_types"][threat_type] = summary["threat_types"].get(threat_type, 0) + 1
                
                # Risk levels
                risk_score = threat.get('risk_score', 0)
                if risk_score >= 80:
                    summary["risk_levels"]["high"] += 1
                elif risk_score >= 50:
                    summary["risk_levels"]["medium"] += 1
                else:
                    summary["risk_levels"]["low"] += 1
                
                # Source IPs
                source_ip = threat.get('source_ip')
                if source_ip:
                    summary["top_sources"][source_ip] = summary["top_sources"].get(source_ip, 0) + 1
            
            return summary
        except Exception as e:
            return {"error": str(e)}
    
    def export_data(self, data_type: str, format_type: str = "json", **options) -> Dict:
        """Export NetWatcher data"""
        try:
            if not self.db:
                return {"error": "Database not initialized"}
            
            limit = options.get('limit', 1000)
            
            if data_type == "packets":
                data = self.db.get_packets(limit=limit)
            elif data_type == "threats":
                data = self.db.get_threats()[:limit]
            elif data_type == "statistics":
                data = self.db.get_statistics()
            else:
                return {"error": f"Unknown data type: {data_type}"}
            
            result = {
                "success": True,
                "data_type": data_type,
                "format": format_type,
                "record_count": len(data) if isinstance(data, list) else 1,
                "exported_at": datetime.now().isoformat(),
                "data": data
            }
            
            if format_type == "csv":
                # Convert to CSV string
                if isinstance(data, list) and data:
                    import csv
                    import io
                    output = io.StringIO()
                    if isinstance(data[0], dict):
                        fieldnames = data[0].keys()
                        writer = csv.DictWriter(output, fieldnames=fieldnames)
                        writer.writeheader()
                        for row in data:
                            writer.writerow(row)
                    result["csv_data"] = output.getvalue()
            
            return result
        except Exception as e:
            return {"error": str(e)}
    
    def generate_security_report(self, report_type: str = "summary", time_period: int = 24) -> Dict:
        """Generate comprehensive security report"""
        try:
            if not self.db:
                return {"error": "Database not initialized"}
            
            end_time = datetime.now()
            start_time = end_time - timedelta(hours=time_period)
            
            # Get data
            packets = self.db.get_packets(limit=1000)
            threats = self.db.get_threats()
            stats = self.db.get_statistics()
            
            # Filter recent threats
            recent_threats = []
            for threat in threats:
                threat_time = threat.get('timestamp')
                if isinstance(threat_time, str):
                    try:
                        threat_time = datetime.fromisoformat(threat_time.replace('Z', '+00:00'))
                        if threat_time >= start_time:
                            recent_threats.append(threat)
                    except:
                        continue
            
            # Build report
            report = {
                "success": True,
                "report_type": report_type,
                "generated_at": end_time.isoformat(),
                "analysis_period_hours": time_period,
                "executive_summary": {
                    "total_packets_analyzed": len(packets),
                    "threats_detected": len(recent_threats),
                    "high_risk_threats": len([t for t in recent_threats if t.get('risk_score', 0) >= 80]),
                    "network_protocols": len(stats.get('protocols', {})),
                    "unique_sources": len(stats.get('top_talkers', []))
                },
                "threat_analysis": {
                    "total_threats": len(recent_threats),
                    "threat_breakdown": {},
                    "risk_distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0}
                },
                "network_analysis": {
                    "protocol_distribution": stats.get('protocols', {}),
                    "top_communicators": stats.get('top_talkers', [])[:10],
                    "total_bytes_processed": sum(p.get('length', 0) for p in packets)
                }
            }
            
            # Analyze threats
            for threat in recent_threats:
                threat_type = threat.get('threat_type', 'unknown')
                report["threat_analysis"]["threat_breakdown"][threat_type] = \
                    report["threat_analysis"]["threat_breakdown"].get(threat_type, 0) + 1
                
                risk_score = threat.get('risk_score', 0)
                if risk_score >= 90:
                    report["threat_analysis"]["risk_distribution"]["critical"] += 1
                elif risk_score >= 80:
                    report["threat_analysis"]["risk_distribution"]["high"] += 1
                elif risk_score >= 50:
                    report["threat_analysis"]["risk_distribution"]["medium"] += 1
                else:
                    report["threat_analysis"]["risk_distribution"]["low"] += 1
            
            if report_type == "detailed":
                report["detailed_threats"] = recent_threats[:20]
                report["sample_packets"] = packets[:50]
            
            return report
        except Exception as e:
            return {"error": str(e)}

class NetWatcherMCPAPI:
    """HTTP-like API wrapper for NetWatcher MCP"""
    
    def __init__(self):
        self.mcp = SimpleNetWatcherMCP()
    
    def handle_request(self, method: str, endpoint: str, params: Dict = None) -> Dict:
        """Handle API requests"""
        params = params or {}
        
        try:
            if method == "GET":
                if endpoint == "/info":
                    return self.mcp.get_server_info()
                elif endpoint == "/packets":
                    limit = params.get('limit', 100)
                    return self.mcp.get_recent_packets(limit=limit)
                elif endpoint == "/threats":
                    return self.mcp.get_active_threats()
                elif endpoint == "/statistics":
                    return self.mcp.get_network_statistics()
                elif endpoint == "/search":
                    return self.mcp.search_packets(**params)
                elif endpoint == "/threat-summary":
                    time_period = params.get('time_period', 24)
                    return self.mcp.get_threat_summary(time_period=time_period)
                elif endpoint == "/export":
                    data_type = params.get('data_type', 'packets')
                    format_type = params.get('format', 'json')
                    return self.mcp.export_data(data_type, format_type, **params)
                elif endpoint == "/report":
                    report_type = params.get('report_type', 'summary')
                    time_period = params.get('time_period', 24)
                    return self.mcp.generate_security_report(report_type, time_period)
                else:
                    return {"error": f"Unknown endpoint: {endpoint}"}
            
            elif method == "POST":
                if endpoint == "/analyze-domain":
                    domain = params.get('domain')
                    check_reputation = params.get('check_reputation', True)
                    if not domain:
                        return {"error": "Domain parameter required"}
                    return self.mcp.analyze_domain(domain, check_reputation)
                else:
                    return {"error": f"Unknown POST endpoint: {endpoint}"}
            
            else:
                return {"error": f"Unsupported method: {method}"}
                
        except Exception as e:
            return {"error": f"Request handling error: {str(e)}"}

def main():
    """Main entry point - interactive test mode"""
    print("🛡️ NetWatcher Simple MCP Server")
    print("=" * 40)
    
    api = NetWatcherMCPAPI()
    
    print("✅ Server initialized")
    print("📡 Available endpoints:")
    print("  GET  /info            - Server information")
    print("  GET  /packets         - Recent packets")
    print("  GET  /threats         - Active threats") 
    print("  GET  /statistics      - Network statistics")
    print("  GET  /search          - Search packets")
    print("  GET  /threat-summary  - Threat summary")
    print("  GET  /export          - Export data")
    print("  GET  /report          - Security report")
    print("  POST /analyze-domain  - Analyze domain")
    print()
    
    # Interactive mode
    while True:
        try:
            command = input("🔧 Enter command (method:endpoint or 'help' or 'quit'): ").strip()
            
            if command.lower() in ['quit', 'exit', 'q']:
                break
            elif command.lower() == 'help':
                print("Examples:")
                print("  GET:/info")
                print("  GET:/packets")
                print("  GET:/threats")
                print("  POST:/analyze-domain?domain=example.com")
                continue
            
            if ':' not in command:
                print("❌ Invalid format. Use method:endpoint")
                continue
            
            method, endpoint_with_params = command.split(':', 1)
            method = method.upper()
            
            # Parse parameters
            params = {}
            if '?' in endpoint_with_params:
                endpoint, param_string = endpoint_with_params.split('?', 1)
                for param in param_string.split('&'):
                    if '=' in param:
                        key, value = param.split('=', 1)
                        params[key] = value
            else:
                endpoint = endpoint_with_params
            
            # Handle request
            result = api.handle_request(method, endpoint, params)
            print(json.dumps(result, indent=2, default=str))
            print()
            
        except KeyboardInterrupt:
            print("\n👋 Goodbye!")
            break
        except Exception as e:
            print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()
