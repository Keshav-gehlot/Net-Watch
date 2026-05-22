#!/usr/bin/env python3
"""
NetWatcher MCP Server - Simplified Version
Exposes NetWatcher cybersecurity APIs via Model Context Protocol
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

try:
    # MCP imports
    from mcp.server.fastmcp import FastMCP
    from mcp.server.context import RequestContext
    from mcp.types import TextContent
except ImportError:
    print("MCP package not found. Installing...")
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "mcp"])
    from mcp.server.fastmcp import FastMCP
    from mcp.server.context import RequestContext
    from mcp.types import TextContent

# NetWatcher imports
from backend.database import DatabaseManager
from backend.threat_intel import ThreatIntelligence

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastMCP server
mcp = FastMCP("NetWatcher MCP Server")

# Global variables for NetWatcher components
db = None
threat_intel = None
config = {}

def initialize_netwatcher():
    """Initialize NetWatcher components"""
    global db, threat_intel, config
    
    try:
        # Load configuration
        config_path = os.path.join(os.path.dirname(__file__), '..', 'config.json')
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        # Initialize components
        db = DatabaseManager(config.get('database', {}))
        threat_intel = ThreatIntelligence(config.get('phishing', {}))
        
        logger.info("NetWatcher components initialized successfully")
        return True
        
    except Exception as e:
        logger.error(f"Failed to initialize NetWatcher: {e}")
        return False

@mcp.resource("netwatcher://packets/recent")
async def get_recent_packets(uri: str) -> str:
    """Get recent network packets"""
    try:
        if not db:
            return json.dumps({"error": "Database not initialized"})
        
        packets = db.get_packets(limit=100)
        return json.dumps(packets, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.resource("netwatcher://threats/active")
async def get_active_threats(uri: str) -> str:
    """Get active security threats"""
    try:
        if not db:
            return json.dumps({"error": "Database not initialized"})
        
        threats = db.get_threats()
        active_threats = [t for t in threats if t.get('status') == 'active']
        return json.dumps(active_threats, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.resource("netwatcher://statistics/network")
async def get_network_statistics(uri: str) -> str:
    """Get network traffic statistics"""
    try:
        if not db:
            return json.dumps({"error": "Database not initialized"})
        
        stats = db.get_statistics()
        return json.dumps(stats, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
async def analyze_domain(domain: str, check_reputation: bool = True) -> List[TextContent]:
    """
    Analyze a domain for phishing and security threats
    
    Args:
        domain: Domain name to analyze
        check_reputation: Whether to check reputation via threat intelligence
    """
    try:
        if not threat_intel:
            return [TextContent(type="text", text=json.dumps({"error": "Threat intelligence not initialized"}))]
        
        result = threat_intel.analyze_domain(domain)
        
        # Add basic metadata
        result['analyzed_at'] = datetime.now().isoformat()
        result['domain'] = domain
        
        return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]
    except Exception as e:
        return [TextContent(type="text", text=json.dumps({"error": str(e)}))]

@mcp.tool()
async def search_packets(
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None, 
    protocol: Optional[str] = None,
    port: Optional[int] = None,
    time_range: int = 60,
    limit: int = 100
) -> List[TextContent]:
    """
    Search network packets by various criteria
    
    Args:
        src_ip: Source IP address filter
        dst_ip: Destination IP address filter
        protocol: Protocol filter (TCP, UDP, HTTP, etc.)
        port: Port number filter
        time_range: Time range in minutes (from now backwards)
        limit: Maximum number of results
    """
    try:
        if not db:
            return [TextContent(type="text", text=json.dumps({"error": "Database not initialized"}))]
        
        # Get all packets first
        packets = db.get_packets(limit=limit * 2)  # Get more to filter
        
        # Apply filters
        filtered_packets = []
        end_time = datetime.now()
        start_time = end_time - timedelta(minutes=time_range)
        
        for packet in packets:
            # Time filter
            packet_time = packet.get('timestamp')
            if isinstance(packet_time, str):
                packet_time = datetime.fromisoformat(packet_time.replace('Z', '+00:00'))
            
            if packet_time < start_time:
                continue
            
            # IP filters
            if src_ip and packet.get('src_ip') != src_ip:
                continue
            if dst_ip and packet.get('dst_ip') != dst_ip:
                continue
            
            # Protocol filter
            if protocol and packet.get('protocol', '').upper() != protocol.upper():
                continue
            
            # Port filter
            if port and packet.get('src_port') != port and packet.get('dst_port') != port:
                continue
            
            filtered_packets.append(packet)
            
            if len(filtered_packets) >= limit:
                break
        
        result = {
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
        
        return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]
    except Exception as e:
        return [TextContent(type="text", text=json.dumps({"error": str(e)}))]

@mcp.tool()
async def get_threat_summary(time_period: int = 24) -> List[TextContent]:
    """
    Get a summary of threats detected in the specified time period
    
    Args:
        time_period: Time period in hours for analysis
    """
    try:
        if not db:
            return [TextContent(type="text", text=json.dumps({"error": "Database not initialized"}))]
        
        # Get all threats
        threats = db.get_threats()
        
        # Filter by time period
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=time_period)
        
        recent_threats = []
        for threat in threats:
            threat_time = threat.get('timestamp')
            if isinstance(threat_time, str):
                threat_time = datetime.fromisoformat(threat_time.replace('Z', '+00:00'))
            
            if threat_time >= start_time:
                recent_threats.append(threat)
        
        # Create summary
        summary = {
            "analysis_period": f"{time_period} hours",
            "total_threats": len(recent_threats),
            "threat_types": {},
            "risk_levels": {"high": 0, "medium": 0, "low": 0},
            "top_sources": {},
            "recent_threats": recent_threats[:10]  # Last 10 threats
        }
        
        for threat in recent_threats:
            # Count threat types
            threat_type = threat.get('threat_type', 'unknown')
            summary["threat_types"][threat_type] = summary["threat_types"].get(threat_type, 0) + 1
            
            # Categorize risk levels
            risk_score = threat.get('risk_score', 0)
            if risk_score >= 80:
                summary["risk_levels"]["high"] += 1
            elif risk_score >= 50:
                summary["risk_levels"]["medium"] += 1
            else:
                summary["risk_levels"]["low"] += 1
            
            # Count source IPs
            source_ip = threat.get('source_ip')
            if source_ip:
                summary["top_sources"][source_ip] = summary["top_sources"].get(source_ip, 0) + 1
        
        return [TextContent(type="text", text=json.dumps(summary, indent=2, default=str))]
    except Exception as e:
        return [TextContent(type="text", text=json.dumps({"error": str(e)}))]

@mcp.tool()
async def export_data(
    data_type: str,
    format_type: str = "json",
    time_range: int = 24,
    limit: int = 1000
) -> List[TextContent]:
    """
    Export NetWatcher data in various formats
    
    Args:
        data_type: Type of data to export (packets, threats, statistics)
        format_type: Export format (json, csv)
        time_range: Time range in hours
        limit: Maximum number of records
    """
    try:
        if not db:
            return [TextContent(type="text", text=json.dumps({"error": "Database not initialized"}))]
        
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=time_range)
        
        if data_type == "packets":
            data = db.get_packets(limit=limit)
        elif data_type == "threats":
            data = db.get_threats()[:limit]
        elif data_type == "statistics":
            data = db.get_statistics()
        else:
            return [TextContent(type="text", text=json.dumps({"error": f"Unknown data type: {data_type}"}))]
        
        if format_type == "csv":
            # Simple CSV conversion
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
                result_text = output.getvalue()
            else:
                result_text = "No data available"
        else:
            result_text = json.dumps(data, indent=2, default=str)
        
        return [TextContent(type="text", text=result_text)]
    except Exception as e:
        return [TextContent(type="text", text=json.dumps({"error": str(e)}))]

@mcp.tool()
async def generate_security_report(report_type: str = "summary", time_period: int = 24) -> List[TextContent]:
    """
    Generate a comprehensive security analysis report
    
    Args:
        report_type: Type of report (summary, detailed, threats)
        time_period: Time period in hours for report data
    """
    try:
        if not db:
            return [TextContent(type="text", text=json.dumps({"error": "Database not initialized"}))]
        
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=time_period)
        
        # Get data
        packets = db.get_packets(limit=1000)
        threats = db.get_threats()
        stats = db.get_statistics()
        
        # Filter recent data
        recent_threats = []
        for threat in threats:
            threat_time = threat.get('timestamp')
            if isinstance(threat_time, str):
                threat_time = datetime.fromisoformat(threat_time.replace('Z', '+00:00'))
            if threat_time >= start_time:
                recent_threats.append(threat)
        
        # Generate report
        report = {
            "report_type": report_type,
            "generated_at": end_time.isoformat(),
            "analysis_period": f"{time_period} hours",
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
        
        return [TextContent(type="text", text=json.dumps(report, indent=2, default=str))]
    except Exception as e:
        return [TextContent(type="text", text=json.dumps({"error": str(e)}))]

def main():
    """Main entry point"""
    print("🛡️ NetWatcher MCP Server")
    print("=" * 50)
    
    # Initialize NetWatcher
    if not initialize_netwatcher():
        print("❌ Failed to initialize NetWatcher components")
        sys.exit(1)
    
    print("✅ NetWatcher components initialized")
    print("🚀 Starting MCP server...")
    
    # Run the MCP server
    mcp.run()

if __name__ == "__main__":
    main()
