#!/usr/bin/env python3
"""
NetWatcher MCP Server
Exposes NetWatcher cybersecurity APIs via Model Context Protocol
"""

import asyncio
import json
import logging
import sys
import os
from typing import Any, Dict, List, Optional, Union
from datetime import datetime, timedelta

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# MCP imports
from mcp.server import Server
from mcp.server.models import InitializationOptions
from mcp.server.stdio import stdio_server
from mcp.types import (
    Resource, Tool, TextContent, ImageContent, EmbeddedResource,
    CallToolResult, ListResourcesResult, ListToolsResult, ReadResourceResult
)

# NetWatcher imports
from backend.database import DatabaseManager
from backend.analyzer import NetworkAnalyzer
from backend.threat_intel import ThreatIntelligence
from backend.sniffer import PacketSniffer

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class NetWatcherMCPServer:
    """MCP Server for NetWatcher cybersecurity APIs"""
    
    def __init__(self, config_path: str = "config.json"):
        self.config_path = config_path
        self.config = self._load_config()
        
        # Initialize NetWatcher components
        self.db = DatabaseManager(self.config.get('database', {}))
        self.threat_intel = ThreatIntelligence(self.config.get('phishing', {}))
        self.analyzer = NetworkAnalyzer(self.config.get('analyzer', {}), self.db, self.threat_intel)
        self.sniffer = None  # Initialize on demand
        
        # MCP Server
        self.app = Server("netwatcher-mcp")
        self._setup_handlers()
    
    def _load_config(self) -> Dict:
        """Load configuration from file"""
        try:
            with open(self.config_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            return {}
    
    def _setup_handlers(self):
        """Setup MCP handlers"""
        
        @self.app.list_resources()
        async def list_resources() -> ListResourcesResult:
            """List available NetWatcher resources"""
            return ListResourcesResult(
                resources=[
                    Resource(
                        uri="netwatcher://packets/recent",
                        name="Recent Network Packets",
                        description="Recently captured network packets",
                        mimeType="application/json"
                    ),
                    Resource(
                        uri="netwatcher://threats/active",
                        name="Active Threats",
                        description="Currently active security threats",
                        mimeType="application/json"
                    ),
                    Resource(
                        uri="netwatcher://statistics/network",
                        name="Network Statistics", 
                        description="Network traffic statistics and metrics",
                        mimeType="application/json"
                    ),
                    Resource(
                        uri="netwatcher://dns/cache",
                        name="DNS Cache",
                        description="Cached DNS resolutions and reputation data",
                        mimeType="application/json"
                    ),
                    Resource(
                        uri="netwatcher://sessions/active",
                        name="Active Sessions",
                        description="Current network sessions",
                        mimeType="application/json"
                    )
                ]
            )
        
        @self.app.read_resource()
        async def read_resource(uri: str) -> ReadResourceResult:
            """Read NetWatcher resource data"""
            try:
                if uri == "netwatcher://packets/recent":
                    packets = self.db.get_packets(limit=100)
                    return ReadResourceResult(
                        contents=[
                            TextContent(
                                type="text",
                                text=json.dumps(packets, indent=2, default=str)
                            )
                        ]
                    )
                
                elif uri == "netwatcher://threats/active":
                    threats = self.db.get_threats()
                    active_threats = [t for t in threats if t.get('status') == 'active']
                    return ReadResourceResult(
                        contents=[
                            TextContent(
                                type="text", 
                                text=json.dumps(active_threats, indent=2, default=str)
                            )
                        ]
                    )
                
                elif uri == "netwatcher://statistics/network":
                    stats = self.db.get_network_statistics()
                    return ReadResourceResult(
                        contents=[
                            TextContent(
                                type="text",
                                text=json.dumps(stats, indent=2, default=str)
                            )
                        ]
                    )
                
                elif uri == "netwatcher://dns/cache":
                    dns_records = self.db.get_dns_records()
                    return ReadResourceResult(
                        contents=[
                            TextContent(
                                type="text",
                                text=json.dumps(dns_records, indent=2, default=str)
                            )
                        ]
                    )
                
                elif uri == "netwatcher://sessions/active":
                    sessions = self.db.get_active_sessions()
                    return ReadResourceResult(
                        contents=[
                            TextContent(
                                type="text",
                                text=json.dumps(sessions, indent=2, default=str)
                            )
                        ]
                    )
                
                else:
                    raise ValueError(f"Unknown resource URI: {uri}")
                    
            except Exception as e:
                logger.error(f"Error reading resource {uri}: {e}")
                return ReadResourceResult(
                    contents=[
                        TextContent(
                            type="text",
                            text=f"Error reading resource: {str(e)}"
                        )
                    ]
                )
        
        @self.app.list_tools()
        async def list_tools() -> ListToolsResult:
            """List available NetWatcher tools"""
            return ListToolsResult(
                tools=[
                    Tool(
                        name="analyze_domain",
                        description="Analyze a domain for phishing and security threats",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "domain": {
                                    "type": "string",
                                    "description": "Domain name to analyze"
                                },
                                "check_reputation": {
                                    "type": "boolean", 
                                    "description": "Check reputation via VirusTotal API",
                                    "default": True
                                }
                            },
                            "required": ["domain"]
                        }
                    ),
                    Tool(
                        name="search_packets",
                        description="Search network packets by various criteria",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "src_ip": {
                                    "type": "string",
                                    "description": "Source IP address filter"
                                },
                                "dst_ip": {
                                    "type": "string", 
                                    "description": "Destination IP address filter"
                                },
                                "protocol": {
                                    "type": "string",
                                    "description": "Protocol filter (TCP, UDP, HTTP, etc.)"
                                },
                                "port": {
                                    "type": "integer",
                                    "description": "Port number filter"
                                },
                                "time_range": {
                                    "type": "integer",
                                    "description": "Time range in minutes (from now backwards)",
                                    "default": 60
                                },
                                "limit": {
                                    "type": "integer",
                                    "description": "Maximum number of results",
                                    "default": 100
                                }
                            }
                        }
                    ),
                    Tool(
                        name="detect_anomalies",
                        description="Run anomaly detection on network traffic",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "target_ip": {
                                    "type": "string",
                                    "description": "Target IP to analyze (optional)"
                                },
                                "time_window": {
                                    "type": "integer",
                                    "description": "Time window in minutes for analysis",
                                    "default": 30
                                },
                                "detection_types": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "Types of anomalies to detect",
                                    "default": ["port_scan", "ddos", "beaconing", "data_exfiltration"]
                                }
                            }
                        }
                    ),
                    Tool(
                        name="get_threat_intelligence",
                        description="Get threat intelligence for IP addresses or domains",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "indicator": {
                                    "type": "string",
                                    "description": "IP address or domain to check"
                                },
                                "indicator_type": {
                                    "type": "string",
                                    "description": "Type of indicator (ip, domain, url)",
                                    "enum": ["ip", "domain", "url"]
                                }
                            },
                            "required": ["indicator", "indicator_type"]
                        }
                    ),
                    Tool(
                        name="export_data",
                        description="Export NetWatcher data in various formats",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "data_type": {
                                    "type": "string",
                                    "description": "Type of data to export",
                                    "enum": ["packets", "threats", "dns", "sessions", "statistics"]
                                },
                                "format": {
                                    "type": "string",
                                    "description": "Export format",
                                    "enum": ["json", "csv"],
                                    "default": "json"
                                },
                                "time_range": {
                                    "type": "integer",
                                    "description": "Time range in hours (from now backwards)",
                                    "default": 24
                                },
                                "limit": {
                                    "type": "integer",
                                    "description": "Maximum number of records",
                                    "default": 1000
                                }
                            },
                            "required": ["data_type"]
                        }
                    ),
                    Tool(
                        name="generate_report",
                        description="Generate a security analysis report",
                        inputSchema={
                            "type": "object",
                            "properties": {
                                "report_type": {
                                    "type": "string",
                                    "description": "Type of report to generate",
                                    "enum": ["summary", "threats", "network_analysis", "compliance"],
                                    "default": "summary"
                                },
                                "time_period": {
                                    "type": "integer",
                                    "description": "Time period in hours for report data",
                                    "default": 24
                                },
                                "include_charts": {
                                    "type": "boolean",
                                    "description": "Include chart data in report",
                                    "default": True
                                }
                            }
                        }
                    )
                ]
            )
        
        @self.app.call_tool()
        async def call_tool(name: str, arguments: Dict[str, Any]) -> CallToolResult:
            """Handle tool calls"""
            try:
                if name == "analyze_domain":
                    domain = arguments["domain"]
                    check_reputation = arguments.get("check_reputation", True)
                    
                    result = self.threat_intel.analyze_domain(domain)
                    if check_reputation:
                        # Add VirusTotal check if API key available
                        vt_result = self.threat_intel.virustotal_domain_lookup(domain)
                        if vt_result:
                            result["virustotal"] = vt_result
                    
                    return CallToolResult(
                        content=[
                            TextContent(
                                type="text",
                                text=json.dumps(result, indent=2, default=str)
                            )
                        ]
                    )
                
                elif name == "search_packets":
                    # Build search criteria
                    criteria = {}
                    for key in ["src_ip", "dst_ip", "protocol", "port"]:
                        if key in arguments:
                            criteria[key] = arguments[key]
                    
                    time_range = arguments.get("time_range", 60)
                    limit = arguments.get("limit", 100)
                    
                    # Calculate time window
                    end_time = datetime.now()
                    start_time = end_time - timedelta(minutes=time_range)
                    
                    packets = self.db.search_packets(
                        query=str(criteria) if criteria else "",
                        field='all'
                    )
                    
                    return CallToolResult(
                        content=[
                            TextContent(
                                type="text",
                                text=json.dumps(packets, indent=2, default=str)
                            )
                        ]
                    )
                
                elif name == "detect_anomalies":
                    target_ip = arguments.get("target_ip")
                    time_window = arguments.get("time_window", 30)
                    detection_types = arguments.get("detection_types", 
                                                  ["port_scan", "ddos", "beaconing", "data_exfiltration"])
                    
                    # Get recent packets for analysis
                    end_time = datetime.now()
                    start_time = end_time - timedelta(minutes=time_window)
                    
                    # Use existing get_packets with filters instead
                    filters = {}
                    if start_time:
                        filters['start_time'] = start_time
                    if end_time:
                        filters['end_time'] = end_time
                    packets = self.db.get_packets(limit=100, filters=filters)
                    
                    # Run anomaly detection
                    anomalies = []
                    for packet in packets:
                        if target_ip and packet.get('dst_ip') != target_ip:
                            continue
                            
                        # Simulate packet analysis
                        anomaly_result = self.analyzer.analyze_packet(packet)
                        if anomaly_result and anomaly_result.get('anomaly_detected'):
                            anomalies.append(anomaly_result)
                    
                    return CallToolResult(
                        content=[
                            TextContent(
                                type="text",
                                text=json.dumps(anomalies, indent=2, default=str)
                            )
                        ]
                    )
                
                elif name == "get_threat_intelligence":
                    indicator = arguments["indicator"]
                    indicator_type = arguments["indicator_type"]
                    
                    if indicator_type == "domain":
                        result = self.threat_intel.analyze_domain(indicator)
                    elif indicator_type == "ip":
                        result = self.threat_intel.virustotal_ip_lookup(indicator)
                    else:
                        result = {"error": f"Unsupported indicator type: {indicator_type}"}
                    
                    return CallToolResult(
                        content=[
                            TextContent(
                                type="text",
                                text=json.dumps(result, indent=2, default=str)
                            )
                        ]
                    )
                
                elif name == "export_data":
                    data_type = arguments["data_type"]
                    format_type = arguments.get("format", "json")
                    time_range = arguments.get("time_range", 24)
                    limit = arguments.get("limit", 1000)
                    
                    # Calculate time window
                    end_time = datetime.now()
                    start_time = end_time - timedelta(hours=time_range)
                    
                    # Convert to timestamps for database
                    start_timestamp = start_time.timestamp()
                    end_timestamp = end_time.timestamp()
                    
                    # Export data
                    if data_type == "packets":
                        data = self.db.get_packets_by_time(start_timestamp, end_timestamp, limit=limit)
                    elif data_type == "threats":
                        data = self.db.get_threats_by_time(start_timestamp, end_timestamp, limit=limit)
                    elif data_type == "dns":
                        data = self.db.get_dns_records(limit=limit)
                    elif data_type == "sessions":
                        data = self.db.get_sessions_by_time(start_timestamp, end_timestamp, limit=limit)
                    elif data_type == "statistics":
                        data = self.db.get_statistics()
                    else:
                        data = {"error": f"Unknown data type: {data_type}"}
                    
                    if format_type == "csv":
                        # Convert to CSV format
                        csv_data = self._convert_to_csv(data)
                        return CallToolResult(
                            content=[
                                TextContent(type="text", text=csv_data)
                            ]
                        )
                    else:
                        return CallToolResult(
                            content=[
                                TextContent(
                                    type="text",
                                    text=json.dumps(data, indent=2, default=str)
                                )
                            ]
                        )
                
                elif name == "generate_report":
                    report_type = arguments.get("report_type", "summary")
                    time_period = arguments.get("time_period", 24)
                    include_charts = arguments.get("include_charts", True)
                    
                    report = self._generate_security_report(report_type, time_period, include_charts)
                    
                    return CallToolResult(
                        content=[
                            TextContent(
                                type="text",
                                text=json.dumps(report, indent=2, default=str)
                            )
                        ]
                    )
                
                else:
                    return CallToolResult(
                        content=[
                            TextContent(
                                type="text",
                                text=f"Unknown tool: {name}"
                            )
                        ],
                        isError=True
                    )
                    
            except Exception as e:
                logger.error(f"Error in tool {name}: {e}")
                return CallToolResult(
                    content=[
                        TextContent(
                            type="text",
                            text=f"Error executing tool {name}: {str(e)}"
                        )
                    ],
                    isError=True
                )
    
    def _convert_to_csv(self, data) -> str:
        """Convert data to CSV format"""
        if not data:
            return ""
        
        import csv
        import io
        
        output = io.StringIO()
        if isinstance(data, list) and len(data) > 0:
            fieldnames = data[0].keys() if isinstance(data[0], dict) else ["value"]
            writer = csv.DictWriter(output, fieldnames=fieldnames)
            writer.writeheader()
            for row in data:
                if isinstance(row, dict):
                    writer.writerow(row)
                else:
                    writer.writerow({"value": str(row)})
        
        return output.getvalue()
    
    def _generate_security_report(self, report_type: str, time_period: int, include_charts: bool) -> Dict:
        """Generate a security analysis report"""
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=time_period)
        
        report = {
            "report_type": report_type,
            "generated_at": end_time.isoformat(),
            "time_period": f"{time_period} hours",
            "time_range": {
                "start": start_time.isoformat(),
                "end": end_time.isoformat()
            }
        }
        
        if report_type == "summary":
            # General summary
            stats = self.db.get_statistics()
            threats = self.db.get_threats_by_time(start_time.timestamp(), end_time.timestamp())
            
            report.update({
                "total_packets": stats.get("total_packets", 0),
                "total_threats": len(threats),
                "protocol_distribution": stats.get("protocols", {}),
                "top_talkers": stats.get("top_talkers", [])[:10],
                "threat_summary": {
                    "high_risk": len([t for t in threats if t.get("risk_score", 0) >= 80]),
                    "medium_risk": len([t for t in threats if 50 <= t.get("risk_score", 0) < 80]),
                    "low_risk": len([t for t in threats if t.get("risk_score", 0) < 50])
                }
            })
        
        elif report_type == "threats":
            # Detailed threat analysis
            threats = self.db.get_threats_by_time(start_time.timestamp(), end_time.timestamp())
            report.update({
                "total_threats": len(threats),
                "threats": threats,
                "threat_types": {},
                "risk_distribution": {"high": 0, "medium": 0, "low": 0}
            })
            
            for threat in threats:
                threat_type = threat.get("threat_type", "unknown")
                report["threat_types"][threat_type] = report["threat_types"].get(threat_type, 0) + 1
                
                risk_score = threat.get("risk_score", 0)
                if risk_score >= 80:
                    report["risk_distribution"]["high"] += 1
                elif risk_score >= 50:
                    report["risk_distribution"]["medium"] += 1
                else:
                    report["risk_distribution"]["low"] += 1
        
        elif report_type == "network_analysis":
            # Network traffic analysis
            packets = self.db.get_packets_by_time(start_time.timestamp(), end_time.timestamp(), limit=10000)
            stats = self.db.get_statistics()
            
            report.update({
                "packet_analysis": {
                    "total_packets": len(packets),
                    "protocols": stats.get("protocols", {}),
                    "top_sources": stats.get("top_talkers", [])[:20],
                    "unusual_traffic": []
                },
                "bandwidth_analysis": {
                    "total_bytes": sum(p.get("length", 0) for p in packets),
                    "average_packet_size": sum(p.get("length", 0) for p in packets) / len(packets) if packets else 0
                }
            })
        
        return report
    
    async def run(self):
        """Run the MCP server"""
        async with stdio_server() as (read_stream, write_stream):
            await self.app.run(
                read_stream,
                write_stream,
                InitializationOptions(
                    server_name="netwatcher-mcp",
                    server_version="1.0.0",
                    capabilities=self.app.get_capabilities(
                        notification_options={},
                        experimental_capabilities={}
                    )
                )
            )

async def main():
    """Main entry point"""
    server = NetWatcherMCPServer()
    await server.run()

if __name__ == "__main__":
    asyncio.run(main())
