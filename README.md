# NetWatcher - Network Security Monitor

🛡️ **NetWatcher** is a comprehensive cybersecurity tool that combines advanced packet sniffing with intelligent phishing analysis and threat detection. It provides both a modern web dashboard and a powerful CLI interface for real-time network monitoring and security analysis.

## ✨ Features

### 🔍 Packet Capture & Analysis
- **Real-time packet sniffing** using Scapy
- **Protocol analysis** with support for TCP, UDP, ICMP, HTTP, HTTPS, DNS, and more
- **Deep packet inspection** with payload analysis
- **Session tracking** and connection monitoring
- **Live statistics** including PPS, protocol distribution, and top talkers

### 🚨 Advanced Threat Detection
- **Port scan detection** - Identify reconnaissance attempts
- **DDoS attack detection** - Monitor for traffic flooding
- **Rare protocol analysis** - Detect unusual network behavior
- **Behavioral anomaly detection** - Identify suspicious patterns
- **Beaconing detection** - Spot C2 communication patterns
- **Data exfiltration monitoring** - Track large data transfers

### 🎣 Phishing Analysis Engine
- **Domain reputation analysis** via VirusTotal API
- **DNS reconnaissance** (A, MX, TXT, PTR records)
- **Typosquatting detection** using similarity algorithms
- **Suspicious keyword identification**
- **URL analysis** with heuristic scoring
- **Homograph attack detection** for IDN spoofing

### 📊 Dual Interface Options
- **Web Dashboard** - Modern, responsive interface with real-time charts
- **CLI Interface** - Curses-based terminal UI for server environments
- **WebSocket integration** for real-time data streaming
- **Export capabilities** (PCAP, CSV, JSON formats)

### 💾 Flexible Data Storage
- **SQLite** support for lightweight deployments
- **MySQL** support for enterprise environments
- **Automated data cleanup** and archival
- **Threat intelligence caching**

## 🚀 Quick Start

### Prerequisites

- **Python 3.8+**
- **Administrator/Root privileges** (for packet capture)
- **Network interface** access

### Installation

1. **Clone the repository:**
   ```bash
   git clone <repository-url>
   cd NETWATCHER
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment variables:**
   ```bash
   cp .env.example .env
   # Edit .env file with your API keys and database settings
   ```

4. **Run NetWatcher:**

   **Web Dashboard:**
   ```bash
   python main.py --mode web
   ```
   
   **CLI Interface:**
   ```bash
   python main.py --mode cli
   ```

## 📖 Usage Guide

### Web Dashboard

1. **Start the web interface:**
   ```bash
   python main.py --mode web --host 0.0.0.0 --port 5000
   ```

2. **Open your browser to:** `http://localhost:5000`

3. **Navigate through tabs:**
   - **Overview** - Real-time statistics and charts
   - **Packets** - Live packet analysis table
   - **Threats** - Active threat alerts and details
   - **Analysis** - Domain/URL analysis tools
   - **Control** - Capture settings and configuration

### CLI Interface

1. **Start the CLI:**
   ```bash
   python main.py --mode cli --interface eth0
   ```

2. **Use keyboard shortcuts:**
   - `1-4` - Switch between views
   - `↑↓` - Navigate lists
   - `R` - Refresh data
   - `S` - Start/stop capture
   - `C` - Clear alerts
   - `Q` - Quit

### Command Line Options

```bash
python main.py [OPTIONS]

Options:
  --mode {web,cli}           Interface mode (default: web)
  --config FILE             Configuration file (default: config.json)
  --interface INTERFACE     Network interface to capture on
  --host HOST               Web server host (default: 0.0.0.0)
  --port PORT               Web server port (default: 5000)
  --debug                   Enable debug logging
  --no-capture              Start without packet capture
  --version                 Show version information
```

## ⚙️ Configuration

### Main Configuration (`config.json`)

> **Authorised Interface Guardrail:** `PacketSniffer` refuses to start packet capture (`PermissionError` / HTTP `403` from `/api/start_capture`) unless the target interface is explicitly listed in `network.authorised_interfaces` (`config.json` ships with `[]` by default). Add your lab interface (e.g. `"authorised_interfaces": ["eth0"]`) before capturing packets.

```json
{
  "network": {
    "interface": "eth0",
    "authorised_interfaces": ["eth0"],
    "capture_filter": "",
    "promiscuous_mode": true,
    "buffer_size": 65536
  },
  "detection": {
    "port_scan": {
      "threshold_ports": 10,
      "time_window": 60,
      "enabled": true
    },
    "ddos": {
      "pps_threshold": 1000,
      "time_window": 10,
      "enabled": true
    },
    "rare_protocols": {
      "enabled": true,
      "whitelist": ["HTTP", "HTTPS", "DNS", "SSH", "FTP"]
    }
  },
  "phishing": {
    "suspicious_keywords": [
      "secure", "verify", "urgent", "suspended",
      "click", "update", "confirm", "account"
    ],
    "typosquatting_threshold": 0.8,
    "enabled": true
  },
  "database": {
    "type": "sqlite",
    "path": "data/netwatcher.db"
  },
  "api": {
    "host": "0.0.0.0",
    "port": 5000,
    "debug": false
  }
}
```

### Environment Variables (`.env`)

```bash
# VirusTotal API Key (get from https://www.virustotal.com/gui/my-apikey)
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here

# DNSDumpster API Key (optional)
DNSDUMPSTER_API_KEY=your_dnsdumpster_api_key_here

# Database credentials (if using MySQL)
DB_HOST=localhost
DB_PORT=3306
DB_USER=netwatcher
DB_PASSWORD=your_db_password_here
DB_NAME=netwatcher

# Flask secret key
FLASK_SECRET_KEY=your_secret_key_here
```

## 🔧 Advanced Configuration

### Database Setup

**SQLite (Default):**
No additional setup required. Database file will be created automatically.

**MySQL:**
1. Create database and user:
   ```sql
   CREATE DATABASE netwatcher;
   CREATE USER 'netwatcher'@'localhost' IDENTIFIED BY 'password';
   GRANT ALL PRIVILEGES ON netwatcher.* TO 'netwatcher'@'localhost';
   ```

2. Update `config.json`:
   ```json
   {
     "database": {
       "type": "mysql",
       "mysql": {
         "host": "localhost",
         "port": 3306,
         "user": "netwatcher",
         "password": "password",
         "database": "netwatcher"
       }
     }
   }
   ```

### VirusTotal API Setup

1. Create account at [VirusTotal](https://www.virustotal.com)
2. Get API key from [API Keys page](https://www.virustotal.com/gui/my-apikey)
3. Add to `.env` file:
   ```bash
   VIRUSTOTAL_API_KEY=your_api_key_here
   ```

### Capture Filters

Use Berkeley Packet Filter (BPF) syntax for capture filtering:

```bash
# Capture only HTTP traffic
python main.py --mode web --capture-filter "port 80"

# Capture traffic from specific subnet
python main.py --mode web --capture-filter "net 192.168.1.0/24"

# Capture DNS queries
python main.py --mode web --capture-filter "port 53"
```

## 📊 Dashboard Features

### Real-time Charts
- **Packets Per Second** - Live traffic monitoring
- **Protocol Distribution** - Traffic breakdown by protocol
- **Top Talkers** - Most active IP addresses
- **Threat Timeline** - Security events over time

### Threat Analysis
- **Risk Scoring** - Automated threat severity assessment
- **Confidence Levels** - Analysis accuracy indicators
- **Detailed Reports** - Comprehensive threat information
- **Export Capabilities** - Save analysis results

### Data Export
- **PCAP files** - Standard packet capture format
- **CSV reports** - Spreadsheet-compatible data
- **JSON exports** - Programmatic data access

## 🛡️ Security Features

### Anomaly Detection
- **Port Scanning** - Detect reconnaissance activities
- **DDoS Attacks** - Identify traffic flooding
- **Beaconing** - Spot command & control communication
- **Data Exfiltration** - Monitor large data transfers
- **Rare Protocols** - Unusual network behavior

### Threat Intelligence
- **VirusTotal Integration** - Domain/IP reputation checking
- **DNS Analysis** - Comprehensive DNS record examination
- **Phishing Detection** - Advanced heuristic analysis
- **Typosquatting** - Domain similarity detection

## 🚨 Alert Management

### Alert Types
- **High Risk** (Score 70+) - Critical threats requiring immediate attention
- **Medium Risk** (Score 40-69) - Moderate threats for investigation
- **Low Risk** (Score 20-39) - Minor anomalies for monitoring

### Alert Actions
- **View Details** - Comprehensive threat information
- **Export Reports** - Save alert data
- **Mark Resolved** - Update alert status
- **Bulk Operations** - Manage multiple alerts

## 📈 Performance Optimization

### System Requirements
- **Minimum:** 2GB RAM, 2 CPU cores
- **Recommended:** 8GB RAM, 4 CPU cores
- **Storage:** 10GB+ for packet storage

### Optimization Tips
1. **Adjust capture filters** to reduce packet volume
2. **Configure data retention** policies
3. **Use MySQL** for better performance with large datasets
4. **Monitor system resources** regularly
5. **Clean up old data** periodically

## 🔍 Troubleshooting

### Common Issues

**Permission Denied:**
```bash
# Linux/macOS
sudo python main.py --mode web

# Windows (Run as Administrator)
python main.py --mode web
```

**No Network Interfaces:**
```bash
# List available interfaces
python -c "from scapy.all import get_if_list; print(get_if_list())"
```

**Database Connection Error:**
- Check database credentials in `.env`
- Verify database server is running
- Test connection manually

**VirusTotal API Errors:**
- Verify API key is correct
- Check rate limits (4 requests/minute for free tier)
- Ensure internet connectivity

### Debug Mode
Enable detailed logging:
```bash
python main.py --mode web --debug
```

Check log files:
```bash
tail -f logs/netwatcher.log
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- **Scapy** - Python packet manipulation library
- **Flask** - Web framework
- **Chart.js** - Interactive charts
- **VirusTotal** - Threat intelligence API
- **Socket.IO** - Real-time communication

## 📞 Support

- **Issues:** Open a GitHub issue
- **Documentation:** Check the wiki
- **Security:** Email security@example.com

---

**⚠️ Legal Notice:** This tool is intended for legitimate network security monitoring and analysis. Users are responsible for complying with applicable laws and regulations. Only use on networks you own or have explicit permission to monitor.

**🔒 Privacy:** NetWatcher processes network traffic data. Ensure compliance with privacy laws and organizational policies when deploying in production environments.
