#!/usr/bin/env python3
"""
NetWatcher MCP Server Launcher
Simple launcher script for the NetWatcher MCP server
"""

import os
import sys
import subprocess
import json

def check_requirements():
    """Check if required packages are installed"""
    required_packages = ['mcp']
    missing = []
    
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing.append(package)
    
    return missing

def install_packages(packages):
    """Install missing packages"""
    print(f"Installing missing packages: {', '.join(packages)}")
    for package in packages:
        subprocess.check_call([sys.executable, "-m", "pip", "install", package])

def main():
    print("🛡️ NetWatcher MCP Server Launcher")
    print("=" * 40)
    
    # Check requirements
    missing = check_requirements()
    if missing:
        print(f"⚠️  Missing packages: {', '.join(missing)}")
        try:
            install_packages(missing)
            print("✅ Packages installed successfully")
        except Exception as e:
            print(f"❌ Failed to install packages: {e}")
            sys.exit(1)
    
    # Check if NetWatcher config exists
    config_path = os.path.join(os.path.dirname(__file__), '..', 'config.json')
    if not os.path.exists(config_path):
        print("❌ NetWatcher config.json not found!")
        print("Please run NetWatcher at least once to generate the configuration.")
        sys.exit(1)
    
    print("✅ Configuration found")
    print("🚀 Starting NetWatcher MCP Server...")
    
    # Start the MCP server
    server_path = os.path.join(os.path.dirname(__file__), 'fast_server.py')
    try:
        subprocess.run([sys.executable, server_path], check=True)
    except KeyboardInterrupt:
        print("\n👋 MCP Server stopped by user")
    except Exception as e:
        print(f"❌ MCP Server error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
