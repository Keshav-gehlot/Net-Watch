# NetWatcher MCP Server

This is a Model Context Protocol (MCP) server that exposes the NetWatcher cybersecurity tool APIs to AI agents and other applications.

## Features

### Resources
- `netwatcher://packets/recent` - Recent network packets
- `netwatcher://threats/active` - Active security threats  
- `netwatcher://statistics/network` - Network traffic statistics

### Tools
- `analyze_domain` - Analyze domains for phishing and security threats
- `search_packets` - Search network packets by various criteria
- `get_threat_summary` - Get threat analysis summary
- `export_data` - Export data in JSON/CSV formats
- `generate_security_report` - Generate comprehensive security reports

## Installation

1. Install dependencies:
```bash
pip install mcp
```

2. Run the MCP server:
```bash
python fast_server.py
```

## Usage with Claude Desktop

Add to your Claude Desktop configuration:

```json
{
  "mcpServers": {
    "netwatcher": {
      "command": "python",
      "args": ["E:\\NETWATCHER\\mcp_server\\fast_server.py"],
      "env": {}
    }
  }
}
```

## API Examples

### Analyze Domain
```python
await analyze_domain("suspicious-site.com", check_reputation=True)
```

### Search Packets  
```python
await search_packets(src_ip="192.168.1.100", protocol="TCP", time_range=60)
```

### Generate Report
```python
await generate_security_report(report_type="summary", time_period=24)
```

## Requirements

- Python 3.8+
- NetWatcher cybersecurity tool
- MCP Python package

## Configuration

The server uses the same configuration as the main NetWatcher application (`config.json`).
