#!/usr/bin/env python3
"""
WSGI entrypoint for Gunicorn or other production WSGI servers.
Exposes Flask app and Flask-SocketIO instance.
"""

import os
import sys
import json
from pathlib import Path
from dotenv import load_dotenv

# Add backend directory to Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

# Load environment variables
load_dotenv()

from backend.app import NetWatcherAPI

# Load configuration (with fallback defaults)
config_path = os.getenv('NETWATCHER_CONFIG', 'config.json')
config = {}
if os.path.exists(config_path):
    try:
        with open(config_path, 'r') as f:
            config = json.load(f)
    except Exception:
        pass

if not config:
    config = {
        'database': {
            'path': './data/netwatcher.db'
        },
        'network': {
            'interface': 'any',
            'filter': 'tcp or udp',
            'capture_limit': 10000
        },
        'detection': {
            'suspicious_ports': [22, 23, 21, 135, 139, 445, 3389, 5900],
            'ddos_threshold': 100,
            'scan_threshold': 50
        }
    }

env_config = {
    'VIRUSTOTAL_API_KEY': os.getenv('VIRUSTOTAL_API_KEY', ''),
    'DNSDUMPSTER_API_KEY': os.getenv('DNSDUMPSTER_API_KEY', ''),
    'FLASK_SECRET_KEY': os.getenv('FLASK_SECRET_KEY'),
    'DB_HOST': os.getenv('DB_HOST', 'localhost'),
    'DB_PORT': int(os.getenv('DB_PORT', 3306)),
    'DB_USER': os.getenv('DB_USER', 'netwatcher'),
    'DB_PASSWORD': os.getenv('DB_PASSWORD', ''),
    'DB_NAME': os.getenv('DB_NAME', 'netwatcher'),
    'NETWATCHER_ASYNC_MODE': os.getenv('NETWATCHER_ASYNC_MODE', 'threading'),
}

# Generate a secure secret key if not provided
if not env_config['FLASK_SECRET_KEY']:
    import secrets
    env_config['FLASK_SECRET_KEY'] = secrets.token_hex(32)

# Instantiate the API server
server = NetWatcherAPI(config, env_config)
app = server.get_app()
socketio = server.get_socketio()

if __name__ == '__main__':
    # Start the server if executed directly
    server.start_server(host='127.0.0.1', port=5000, debug=False)
