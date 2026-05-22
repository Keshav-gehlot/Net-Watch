#!/usr/bin/env python3
"""
NetWatcher Quick Start Script
Easy setup and launch for first-time users.
"""

import os
import sys
import json
import subprocess
import shutil
from pathlib import Path

def print_banner():
    """Print NetWatcher banner"""
    banner = """
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║    🛡️  NetWatcher - Network Security Monitor  🛡️            ║
    ║                                                              ║
    ║    Real-time packet capture and threat analysis             ║
    ║    Web Dashboard + CLI Interface                            ║
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
    """
    print(banner)

def check_requirements():
    """Check if required packages are installed"""
    print("📦 Checking requirements...")
    
    required_packages = [
        'scapy', 'flask', 'flask-socketio', 'requests', 
        'python-dotenv', 'pymysql', 'dnspython', 'colorama'
    ]
    
    missing_packages = []
    
    for package in required_packages:
        try:
            __import__(package.replace('-', '_'))
            print(f"  ✅ {package}")
        except ImportError:
            print(f"  ❌ {package} (missing)")
            missing_packages.append(package)
    
    if missing_packages:
        print(f"\n🚨 Missing packages: {', '.join(missing_packages)}")
        print("Run: pip install -r requirements.txt")
        return False
    
    print("✅ All requirements satisfied!")
    return True

def setup_environment():
    """Setup environment file"""
    print("\n🔧 Setting up environment...")
    
    if not os.path.exists('.env'):
        print("Creating .env file from template...")
        shutil.copy('.env.example', '.env')
        print("  ✅ .env file created")
        print("  📝 Edit .env file to add your API keys")
    else:
        print("  ✅ .env file already exists")

def setup_directories():
    """Create necessary directories"""
    print("\n📁 Creating directories...")
    
    directories = ['data', 'logs', 'exports']
    
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
        print(f"  ✅ {directory}/")

def check_permissions():
    """Check for admin privileges"""
    print("\n🔐 Checking permissions...")
    
    if os.name == 'nt':  # Windows
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
        except:
            is_admin = False
    else:  # Unix-like
        is_admin = os.geteuid() == 0
    
    if is_admin:
        print("  ✅ Running with admin privileges")
        return True
    else:
        print("  ⚠️  Not running with admin privileges")
        print("     Packet capture may not work properly")
        print("     Consider running as administrator/root")
        return False

def get_interfaces():
    """Get available network interfaces"""
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        return interfaces
    except:
        return []

def interactive_setup():
    """Interactive setup wizard"""
    print("\n🎯 Quick Setup Wizard")
    print("=" * 50)
    
    # Get interface
    interfaces = get_interfaces()
    if interfaces:
        print(f"\n📡 Available network interfaces:")
        for i, iface in enumerate(interfaces, 1):
            print(f"  {i}. {iface}")
        
        try:
            choice = input(f"\nSelect interface (1-{len(interfaces)}) [1]: ").strip()
            if not choice:
                choice = "1"
            selected_interface = interfaces[int(choice) - 1]
        except (ValueError, IndexError):
            selected_interface = interfaces[0]
    else:
        selected_interface = "eth0"
        print(f"⚠️  Could not detect interfaces, using default: {selected_interface}")
    
    # Get mode
    print(f"\n🎨 Interface mode:")
    print("  1. Web Dashboard (recommended)")
    print("  2. CLI Interface")
    
    mode_choice = input("Select mode (1-2) [1]: ").strip()
    mode = "web" if mode_choice != "2" else "cli"
    
    # Get port (for web mode)
    port = 5000
    if mode == "web":
        port_input = input(f"Web server port [5000]: ").strip()
        if port_input:
            try:
                port = int(port_input)
            except ValueError:
                port = 5000
    
    return selected_interface, mode, port

def launch_netwatcher(interface, mode, port=5000):
    """Launch NetWatcher with specified settings"""
    print(f"\n🚀 Launching NetWatcher...")
    print(f"   Mode: {mode}")
    print(f"   Interface: {interface}")
    if mode == "web":
        print(f"   Port: {port}")
        print(f"   URL: http://localhost:{port}")
    
    cmd = [
        sys.executable, "main.py",
        "--mode", mode,
        "--interface", interface
    ]
    
    if mode == "web":
        cmd.extend(["--port", str(port)])
    
    print(f"\nCommand: {' '.join(cmd)}")
    print("\n" + "=" * 60)
    print("Press Ctrl+C to stop NetWatcher")
    print("=" * 60)
    
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print("\n👋 NetWatcher stopped by user")

def main():
    """Main function"""
    print_banner()
    
    # Check requirements
    if not check_requirements():
        sys.exit(1)
    
    # Setup environment
    setup_environment()
    setup_directories()
    check_permissions()
    
    # Interactive setup
    interface, mode, port = interactive_setup()
    
    # Launch
    launch_netwatcher(interface, mode, port)

if __name__ == "__main__":
    main()
