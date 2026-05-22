# NetWatcher MCP Server Integration Guide

## 🛡️ Overview

The NetWatcher MCP (Model Context Protocol) server exposes all NetWatcher cybersecurity APIs through a standardized interface, allowing AI agents and other applications to interact with your network security monitoring system.

## 🚀 Quick Start

### 1. Start the MCP Server
```bash
cd E:\NETWATCHER\mcp_server
python simple_api.py
```

### 2. Test the APIs
```bash
python test_api.py
```

### 3. Interactive Testing
```bash
python test_api.py interactive
```

## 📡 Available Endpoints

### GET Endpoints

| Endpoint | Description | Parameters |
|----------|-------------|------------|
| `/info` | Server information and capabilities | None |
| `/packets` | Recent network packets | `limit` (default: 100) |
| `/threats` | Active security threats | None |
| `/statistics` | Network traffic statistics | None |
| `/search` | Search packets by criteria | `src_ip`, `dst_ip`, `protocol`, `port`, `time_range`, `limit` |
| `/threat-summary` | Threat analysis summary | `time_period` (hours, default: 24) |
| `/export` | Export data in JSON/CSV | `data_type`, `format`, `limit` |
| `/report` | Generate security reports | `report_type`, `time_period` |

### POST Endpoints

| Endpoint | Description | Parameters |
|----------|-------------|------------|
| `/analyze-domain` | Analyze domain for threats | `domain` (required), `check_reputation` |

## 🔧 Usage Examples

### Basic Commands
```
GET:/info
GET:/packets?limit=50
GET:/threats
GET:/statistics
POST:/analyze-domain?domain=suspicious-site.com
```

### Advanced Queries
```
GET:/search?protocol=TCP&src_ip=192.168.1.100&limit=20
GET:/threat-summary?time_period=48
GET:/report?report_type=detailed&time_period=72
GET:/export?data_type=threats&format=json&limit=100
```

## 🏗️ Integration with Claude Desktop

Add to your Claude Desktop configuration (`~/AppData/Roaming/Claude/claude_desktop_config.json` on Windows):

```json
{
  "mcpServers": {
    "netwatcher": {
      "command": "python",
      "args": ["E:\\NETWATCHER\\mcp_server\\simple_api.py"],
      "env": {}
    }
  }
}
```

## 🐍 Programmatic Usage

```python
from mcp_server.simple_api import NetWatcherMCPAPI

# Initialize API
api = NetWatcherMCPAPI()

# Get recent threats
threats = api.handle_request("GET", "/threats")

# Analyze domain
domain_analysis = api.handle_request("POST", "/analyze-domain", {
    "domain": "example.com",
    "check_reputation": True
})

# Generate security report
report = api.handle_request("GET", "/report", {
    "report_type": "summary",
    "time_period": 24
})
```

## 📊 Response Format

All responses follow this structure:

```json
{
  "success": true,
  "data": { ... },
  "timestamp": "2025-09-13T00:52:28.306843",
  "error": "Error message if failed"
}
```

### Successful Response
```json
{
  "success": true,
  "total_threats": 21,
  "active_threats": 15,
  "threats": [...]
}
```

### Error Response
```json
{
  "error": "Database not initialized"
}
```

## 🔍 Key Features

### 1. **Real-time Monitoring**
- Live packet capture data
- Active threat detection
- Network statistics

### 2. **Threat Intelligence**
- Domain reputation analysis
- Phishing detection
- Risk scoring

### 3. **Data Export**
- JSON and CSV formats
- Filtered exports
- Time-based queries

### 4. **Security Reporting**
- Executive summaries
- Detailed threat analysis
- Compliance reports

## 🛠️ Advanced Configuration

### Custom API Server
```python
from mcp_server.simple_api import NetWatcherMCPAPI
import json

api = NetWatcherMCPAPI()

# Custom request handler
def handle_custom_request(data):
    method = data.get('method', 'GET')
    endpoint = data.get('endpoint', '/info')
    params = data.get('params', {})
    
    return api.handle_request(method, endpoint, params)
```

### Batch Processing
```python
requests = [
    {"method": "GET", "endpoint": "/packets", "params": {"limit": 10}},
    {"method": "GET", "endpoint": "/threats"},
    {"method": "POST", "endpoint": "/analyze-domain", "params": {"domain": "test.com"}}
]

results = []
for request in requests:
    result = api.handle_request(**request)
    results.append(result)
```

## 🔐 Security Considerations

1. **Network Access**: The MCP server accesses network interfaces and may require administrator privileges for packet capture.

2. **Data Sensitivity**: Network traffic data may contain sensitive information. Ensure proper access controls.

3. **API Rate Limiting**: Consider implementing rate limiting for production deployments.

4. **Authentication**: Add authentication mechanisms for production use.

## 🐛 Troubleshooting

### Common Issues

1. **Database Not Initialized**
   - Ensure `config.json` exists in the NetWatcher root directory
   - Run NetWatcher main application first to create database

2. **Permission Errors**
   - Run with administrator privileges for packet capture
   - Check file permissions on database and config files

3. **Import Errors**
   - Ensure all NetWatcher dependencies are installed
   - Check Python path includes NetWatcher modules

### Debug Mode
```bash
python simple_api.py --debug
```

## 📈 Performance Tips

1. **Limit Query Results**: Use `limit` parameters to avoid large data transfers
2. **Time Windows**: Use appropriate time ranges for historical data queries
3. **Caching**: Consider caching frequently accessed data
4. **Indexing**: Database queries are optimized for common access patterns

## 🎯 Use Cases

### 1. **AI-Powered Security Analysis**
```python
# Get threat data for AI analysis
threats = api.handle_request("GET", "/threats")
report = api.handle_request("GET", "/report", {"report_type": "detailed"})

# Analyze with AI model
ai_analysis = analyze_threats_with_ai(threats, report)
```

### 2. **Automated Incident Response**
```python
# Check for high-risk threats
threats = api.handle_request("GET", "/threat-summary", {"time_period": 1})

# Trigger alerts for critical threats
for threat in threats.get('threats', []):
    if threat.get('risk_score', 0) >= 90:
        send_alert(threat)
```

### 3. **Compliance Reporting**
```python
# Generate compliance reports
monthly_report = api.handle_request("GET", "/report", {
    "report_type": "compliance",
    "time_period": 720  # 30 days
})

# Export for audit
export_data = api.handle_request("GET", "/export", {
    "data_type": "threats",
    "format": "csv",
    "time_range": 720
})
```

## 🚀 Next Steps

1. **Extend APIs**: Add custom endpoints for specific use cases
2. **WebSocket Support**: Add real-time streaming capabilities
3. **Authentication**: Implement API key or OAuth authentication
4. **Scaling**: Add load balancing and caching for high-traffic scenarios
5. **Monitoring**: Add API usage metrics and health checks

## 📞 Support

For issues and questions:
- Check the main NetWatcher documentation
- Review API test results for examples
- Use interactive mode for testing: `python test_api.py interactive`
