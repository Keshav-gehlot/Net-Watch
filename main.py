#!/usr/bin/env python3
"""
NetWatcher - Network Security Monitor
Main entry point for starting the application.
"""

import os
import sys
import json
import logging
import argparse
import signal
import threading
from pathlib import Path
from dotenv import load_dotenv

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from backend.app import NetWatcherAPI


def setup_logging(log_level=logging.INFO, log_file=None):
    """Setup logging configuration"""
    handlers = []
    
    # Add console handler
    console_handler = logging.StreamHandler()
    handlers.append(console_handler)
    
    # Add file handler if specified
    if log_file:
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        file_handler = logging.FileHandler(log_file)
        handlers.append(file_handler)
    
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=handlers
    )


def load_configuration(config_path='config.json'):
    """Load configuration from JSON file"""
    try:
        with open(config_path, 'r') as f:
            config = json.load(f)
        return config
    except FileNotFoundError:
        print(f"Configuration file {config_path} not found!")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error parsing configuration file: {e}")
        sys.exit(1)


def load_environment():
    """Load environment variables"""
    load_dotenv()
    
    return {
        'VIRUSTOTAL_API_KEY': os.getenv('VIRUSTOTAL_API_KEY', ''),
        'DNSDUMPSTER_API_KEY': os.getenv('DNSDUMPSTER_API_KEY', ''),
        'FLASK_SECRET_KEY': os.getenv('FLASK_SECRET_KEY', 'dev-key-change-in-production'),
        'DB_HOST': os.getenv('DB_HOST', 'localhost'),
        'DB_PORT': int(os.getenv('DB_PORT', 3306)),
        'DB_USER': os.getenv('DB_USER', 'netwatcher'),
        'DB_PASSWORD': os.getenv('DB_PASSWORD', ''),
        'DB_NAME': os.getenv('DB_NAME', 'netwatcher'),
        'NETWATCHER_ASYNC_MODE': os.getenv('NETWATCHER_ASYNC_MODE', 'threading'),
    }


def create_directories():
    """Create necessary directories"""
    directories = ['data', 'logs', 'exports']
    
    for directory in directories:
        os.makedirs(directory, exist_ok=True)


def check_permissions():
    """Check if running with necessary permissions"""
    if os.name == 'nt':  # Windows
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin()
        except:
            return False
    else:  # Unix-like
        return os.geteuid() == 0


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='NetWatcher - Network Security Monitor',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --mode web                    # Start web dashboard
  %(prog)s --mode cli                    # Start CLI interface
  %(prog)s --interface eth0              # Specify network interface
  %(prog)s --config custom_config.json  # Use custom configuration
  %(prog)s --debug                       # Enable debug logging
        """
    )
    
    parser.add_argument(
        '--mode', 
        choices=['web', 'cli'], 
        default='web',
        help='Interface mode: web dashboard or CLI (default: web)'
    )
    
    parser.add_argument(
        '--config', 
        default='config.json',
        help='Configuration file path (default: config.json)'
    )
    
    parser.add_argument(
        '--interface',
        help='Network interface to capture on (overrides config)'
    )
    
    parser.add_argument(
        '--host',
        default=None,
        help='Host to bind web server to (overrides config)'
    )
    
    parser.add_argument(
        '--port',
        type=int,
        default=None,
        help='Port to bind web server to (overrides config)'
    )
    
    parser.add_argument(
        '--debug',
        action='store_true',
        help='Enable debug logging'
    )
    
    parser.add_argument(
        '--no-capture',
        action='store_true',
        help='Start without packet capture (useful for testing)'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version='NetWatcher 1.0.0'
    )
    
    args = parser.parse_args()
    
    # Check permissions
    if not args.no_capture and not check_permissions():
        print("WARNING: NetWatcher requires administrator/root privileges for packet capture.")
        print("Some features may not work properly without elevated permissions.")
        print("Consider running with 'sudo' on Linux/macOS or 'Run as Administrator' on Windows.")
        print()
    
    # Create directories
    create_directories()
    
    # Load configuration
    config = load_configuration(args.config)
    env_config = load_environment()
    
    # Merge environment variables into config
    config['phishing']['virustotal_api_key'] = env_config['VIRUSTOTAL_API_KEY']
    config['phishing']['dnsdumpster_api_key'] = env_config['DNSDUMPSTER_API_KEY']
    config['api']['secret_key'] = env_config['FLASK_SECRET_KEY']
    
    # Override configuration with command line arguments
    if args.interface:
        config['network']['interface'] = args.interface
    
    if args.host:
        config['api']['host'] = args.host
    
    if args.port:
        config['api']['port'] = args.port
    
    # Setup logging
    log_level = logging.DEBUG if args.debug else logging.INFO
    log_file = config.get('logging', {}).get('file', 'logs/netwatcher.log')
    setup_logging(log_level, log_file)
    
    logger = logging.getLogger(__name__)
    logger.info("Starting NetWatcher Network Security Monitor")
    logger.info(f"Mode: {args.mode}")
    logger.info(f"Configuration: {args.config}")
    
    try:
        if args.mode == 'web':
            # Start web dashboard
            api_config = config.get('api', {})
            host = api_config.get('host', '0.0.0.0')
            port = api_config.get('port', 5000)
            debug = api_config.get('debug', False) or args.debug
            
            logger.info(f"Starting web dashboard on http://{host}:{port}")
            
            # Initialize NetWatcher API
            app = NetWatcherAPI(config, env_config)
            
            # Setup signal handlers for graceful shutdown
            def signal_handler(signum, frame):
                logger.info("Shutting down NetWatcher...")
                app.stop_server()
                sys.exit(0)
            
            signal.signal(signal.SIGINT, signal_handler)
            signal.signal(signal.SIGTERM, signal_handler)
            
            # Start server
            app.start_server(host=host, port=port, debug=debug)
            
        elif args.mode == 'cli':
            # Start CLI interface
            from cli_ui import NetWatcherCLI
            
            logger.info("Starting CLI interface")
            
            cli = NetWatcherCLI(config, env_config, no_capture=args.no_capture)
            cli.start()
        
    except KeyboardInterrupt:
        logger.info("Received interrupt signal, shutting down...")
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)
    finally:
        logger.info("NetWatcher stopped")


if __name__ == '__main__':
    main()
