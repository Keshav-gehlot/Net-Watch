#!/usr/bin/env python3
"""
Flask API and WebSocket server for NetWatcher
Provides REST API endpoints and real-time data streaming via WebSocket.
"""

import os
import logging
import time
from datetime import datetime
from typing import Dict
from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_socketio import SocketIO, emit
from flask_cors import CORS

# Load environment variables from .env file if available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    print("python-dotenv not installed. Using system environment variables only.")

# Import NetWatcher components
from database import DatabaseManager
from sniffer import PacketSniffer
from analyzer import NetworkAnalyzer
from threat_intel import ThreatIntelligence
from security import SecurityMiddleware, create_security_config

class NetWatcherAPI:
    def __init__(self, config: Dict, env_config: Dict):
        self.config = config
        self.env_config = env_config
        self.logger = logging.getLogger(__name__)
        
        # Initialize Flask app
        self.app = Flask(__name__, 
                        template_folder='../frontend-react/build',
                        static_folder='../frontend-react/build/static',
                        static_url_path='/static')
        self.app.config['SECRET_KEY'] = env_config.get('FLASK_SECRET_KEY', 'dev-key-change-in-production')
        
        # Enable CORS for all routes
        CORS(self.app, origins=["http://localhost:3000", "http://127.0.0.1:3000"])
        
        # Initialize SocketIO
        async_mode = env_config.get('NETWATCHER_ASYNC_MODE', 'threading')
        if async_mode and async_mode.lower() == 'auto':
            async_mode = None
        self.socketio = SocketIO(self.app, cors_allowed_origins="*", async_mode=async_mode)
        
        # Initialize components
        self.db = DatabaseManager(config.get('database', {}))
        self.threat_intel = ThreatIntelligence({
            'virustotal_api_key': env_config.get('VIRUSTOTAL_API_KEY', ''),
            'dnsdumpster_api_key': env_config.get('DNSDUMPSTER_API_KEY', ''),
            **config.get('phishing', {})
        })
        self.analyzer = NetworkAnalyzer(config.get('detection', {}), self.db, self.threat_intel)
        self.sniffer = PacketSniffer(config.get('network', {}), self.db, self.analyzer)
        
        # Setup callbacks
        self.sniffer.add_packet_callback(self._on_new_packet)
        self.sniffer.add_stats_callback(self._on_stats_update)
        self.analyzer.add_alert_callback(self._on_new_alert)
        
        # Real-time data for WebSocket
        self.connected_clients = set()
        self.latest_stats = {}
        self.latest_threats = []
        
        # Initialize security middleware
        security_config = create_security_config()
        self.security = SecurityMiddleware(self.app, security_config)
        
        # Setup routes
        self._setup_routes()
        self._setup_websocket_events()
        
    def _setup_routes(self):
        """Setup Flask routes"""
        
        # Authentication endpoints
        @self.app.route('/api/auth/login', methods=['POST'])
        def login():
            """User login endpoint"""
            try:
                data = request.get_json()
                username = data.get('username')
                password = data.get('password')
                
                if not username or not password:
                    return jsonify({'error': 'Username and password required'}), 400
                
                # Authenticate user
                auth_result = self.security.auth_manager.authenticate(username, password)
                if auth_result:
                    # Get the session-bound CSRF token
                    csrf_token = auth_result['csrf_token']
                    
                    return jsonify({
                        'success': True,
                        'session_id': auth_result['session_id'],
                        'user_id': auth_result['user_id'],
                        'role': auth_result['role'],
                        'permissions': auth_result['permissions'],
                        'csrf_token': csrf_token
                    })
                else:
                    return jsonify({'error': 'Invalid credentials'}), 401
                    
            except Exception as e:
                self.logger.error(f"Login error: {e}")
                return jsonify({'error': 'Login failed'}), 500
        
        @self.app.route('/api/auth/logout', methods=['POST'])
        @self.security.require_auth()
        def logout():
            """User logout endpoint"""
            try:
                # Get session from authorization header
                auth_header = request.headers.get('Authorization')
                if auth_header and auth_header.startswith('Bearer '):
                    session_id = auth_header[7:]
                    self.security.auth_manager.logout(session_id)
                
                return jsonify({'success': True, 'message': 'Logged out successfully'})
            except Exception as e:
                self.logger.error(f"Logout error: {e}")
                return jsonify({'error': 'Logout failed'}), 500
        
        @self.app.route('/api/auth/me')
        @self.security.require_auth()
        def get_current_user():
            """Get current user information"""
            from flask import g
            return jsonify({
                'user_id': g.current_user['user_id'],
                'role': g.current_user['role'],
                'permissions': g.current_user['permissions']
            })
        
        # Public routes (no authentication required)
        @self.app.route('/')
        def index():
            """Serve main dashboard"""
            return render_template('index.html')
        
        @self.app.route('/<path:path>')
        def serve_static_from_build(path):
            """Serve static files from React build directory or index.html for client-side routing"""
            if os.path.exists(os.path.join(self.app.template_folder, path)):
                return send_from_directory(self.app.template_folder, path)
            return render_template('index.html')
        
        @self.app.route('/api/health')
        def health_check():
            """Health check endpoint (public)"""
            return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()})
        
        # Protected routes (require authentication)
        @self.app.route('/api/status')
        @self.security.require_auth('read')
        def api_status():
            """Get system status"""
            return jsonify({
                'status': 'running',
                'capture_status': self.sniffer.get_capture_status(),
                'database_connected': bool(self.db.connection),
                'threat_intel_configured': bool(self.threat_intel.virustotal_api_key),
                'uptime': time.time() - getattr(self, 'start_time', time.time())
            })
        
        @self.app.route('/api/start_capture', methods=['POST'])
        @self.security.require_auth('admin')
        @self.security.require_csrf
        def start_capture():
            """Start packet capture"""
            try:
                data = request.get_json() or {}
                interface = data.get('interface')
                capture_filter = data.get('filter', '')
                
                if interface and not self.sniffer.is_interface_authorised(interface):
                    return jsonify({
                        'status': 'forbidden',
                        'message': (
                            f"Refusing to sniff on unauthorised interface {interface!r}. "
                            "Add it to network.authorised_interfaces in config.json."
                        )
                    }), 403
                if interface:
                    self.sniffer.interface = interface
                if capture_filter:
                    self.sniffer.set_capture_filter(capture_filter)
                
                if not self.sniffer.running:
                    self.sniffer.start_capture()
                    return jsonify({'status': 'started', 'message': 'Packet capture started successfully'})
                else:
                    return jsonify({'status': 'already_running', 'message': 'Packet capture is already running'})
                    
            except PermissionError as e:
                return jsonify({'status': 'forbidden', 'message': str(e)}), 403
            except Exception as e:
                return jsonify({'status': 'error', 'message': str(e)}), 500
        
        @self.app.route('/api/stop_capture', methods=['POST'])
        @self.security.require_auth('admin')
        @self.security.require_csrf
        def stop_capture():
            """Stop packet capture"""
            try:
                if self.sniffer.running:
                    self.sniffer.stop_capture()
                    return jsonify({'status': 'stopped', 'message': 'Packet capture stopped successfully'})
                else:
                    return jsonify({'status': 'not_running', 'message': 'Packet capture is not running'})
                    
            except Exception as e:
                return jsonify({'status': 'error', 'message': str(e)}), 500
        
        @self.app.route('/api/interfaces')
        def get_interfaces():
            """Get available network interfaces"""
            try:
                interfaces = self.sniffer.get_interface_list()
                return jsonify({'interfaces': interfaces})
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/packets')
        def get_packets():
            """Get packet data with filtering"""
            try:
                limit = int(request.args.get('limit', 100))
                offset = int(request.args.get('offset', 0))
                
                filters = {}
                if request.args.get('src_ip'):
                    filters['src_ip'] = request.args.get('src_ip')
                if request.args.get('dst_ip'):
                    filters['dst_ip'] = request.args.get('dst_ip')
                if request.args.get('protocol'):
                    filters['protocol'] = request.args.get('protocol')
                if request.args.get('start_time'):
                    filters['start_time'] = request.args.get('start_time')
                if request.args.get('end_time'):
                    filters['end_time'] = request.args.get('end_time')
                
                packets = self.db.get_packets(limit=limit, offset=offset, filters=filters)
                
                # Convert datetime objects to strings for JSON serialization
                for packet in packets:
                    if packet.get('timestamp'):
                        packet['timestamp'] = packet['timestamp'].isoformat()
                
                return jsonify({
                    'packets': packets,
                    'total': len(packets),
                    'limit': limit,
                    'offset': offset
                })
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/threats')
        def get_threats():
            """Get threat data"""
            try:
                limit = int(request.args.get('limit', 100))
                active_only = request.args.get('active_only', 'true').lower() == 'true'
                
                threats = self.db.get_threats(limit=limit, active_only=active_only)
                
                # Convert datetime objects to strings
                for threat in threats:
                    if threat.get('timestamp'):
                        threat['timestamp'] = threat['timestamp'].isoformat()
                    if threat.get('resolved_at'):
                        threat['resolved_at'] = threat['resolved_at'].isoformat()
                
                return jsonify({
                    'threats': threats,
                    'total': len(threats)
                })
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/statistics')
        def get_statistics():
            """Get network and threat statistics"""
            try:
                # Get database statistics
                db_stats = self.db.get_statistics()
                
                # Get sniffer statistics
                sniffer_stats = self.sniffer.get_statistics()
                
                # Get analyzer statistics
                threat_stats = self.analyzer.get_threat_statistics()
                
                return jsonify({
                    'database': db_stats,
                    'sniffer': sniffer_stats,
                    'threats': threat_stats,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/analyze-domain', methods=['POST'])
        def analyze_domain_enhanced():
            """Enhanced domain analysis with comprehensive DNS records"""
            try:
                data = request.get_json()
                if not data or 'domain' not in data:
                    return jsonify({'error': 'Domain parameter required'}), 400
                
                domain = data['domain']
                
                # Get basic threat analysis
                analysis = self.threat_intel.analyze_domain(domain)
                
                # Enhance with comprehensive DNS records
                enhanced_analysis = self.threat_intel.get_comprehensive_dns_analysis(domain)
                
                # Merge the results
                if enhanced_analysis:
                    analysis['details'] = enhanced_analysis
                
                # Convert timestamp to ISO format
                if 'timestamp' in analysis:
                    analysis['timestamp'] = datetime.fromtimestamp(analysis['timestamp']).isoformat()
                
                return jsonify(analysis)
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500

        @self.app.route('/api/analyze_domain', methods=['POST'])
        def analyze_domain():
            """Analyze a domain for threats (legacy endpoint)"""
            try:
                data = request.get_json()
                if not data or 'domain' not in data:
                    return jsonify({'error': 'Domain parameter required'}), 400
                
                domain = data['domain']
                analysis = self.threat_intel.analyze_domain(domain)
                
                # Convert timestamp to ISO format
                if 'timestamp' in analysis:
                    analysis['timestamp'] = datetime.fromtimestamp(analysis['timestamp']).isoformat()
                
                return jsonify(analysis)
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/analyze_url', methods=['POST'])
        def analyze_url():
            """Analyze a URL for threats"""
            try:
                data = request.get_json()
                if not data or 'url' not in data:
                    return jsonify({'error': 'URL parameter required'}), 400
                
                url = data['url']
                analysis = self.threat_intel.analyze_url(url)
                
                return jsonify(analysis)
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/analyze-ip', methods=['POST'])
        def analyze_ip():
            """Analyze an IP address for threats"""
            try:
                data = request.get_json()
                if not data or 'ip' not in data:
                    return jsonify({'error': 'IP parameter required'}), 400
                
                ip = data['ip']
                analysis = self.threat_intel.analyze_ip(ip)
                
                return jsonify(analysis)
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/analyze-file', methods=['POST'])
        def analyze_file():
            """Analyze a file hash for threats"""
            try:
                data = request.get_json()
                if not data or 'hash' not in data:
                    return jsonify({'error': 'Hash parameter required'}), 400
                
                hash_value = data['hash']
                analysis = self.threat_intel.analyze_file_hash(hash_value)
                
                return jsonify(analysis)
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/upload-file', methods=['POST'])
        def upload_file():
            """Upload and analyze a file for threats"""
            try:
                if 'file' not in request.files:
                    return jsonify({'error': 'No file provided'}), 400
                
                file = request.files['file']
                if file.filename == '':
                    return jsonify({'error': 'No file selected'}), 400
                
                # Read file content and calculate hash
                import hashlib
                file_content = file.read()
                file_hash = hashlib.sha256(file_content).hexdigest()
                
                # Reset file pointer
                file.seek(0)
                
                # Analyze the file hash
                analysis = self.threat_intel.analyze_file_hash(file_hash)
                
                # Add file info to results
                analysis['file_info'] = {
                    'filename': file.filename,
                    'size': len(file_content),
                    'hash': file_hash,
                    'type': file.content_type or 'unknown'
                }
                
                return jsonify(analysis)
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/export')
        def export_data():
            """Export data in various formats"""
            try:
                format_type = request.args.get('format', 'json')
                
                filters = {}
                if request.args.get('src_ip'):
                    filters['src_ip'] = request.args.get('src_ip')
                if request.args.get('dst_ip'):
                    filters['dst_ip'] = request.args.get('dst_ip')
                if request.args.get('protocol'):
                    filters['protocol'] = request.args.get('protocol')
                
                export_data = self.db.export_data(format_type, filters)
                
                if format_type == 'csv':
                    return export_data, 200, {
                        'Content-Type': 'text/csv',
                        'Content-Disposition': f'attachment; filename=netwatcher_export_{int(time.time())}.csv'
                    }
                elif format_type == 'json':
                    return export_data, 200, {
                        'Content-Type': 'application/json',
                        'Content-Disposition': f'attachment; filename=netwatcher_export_{int(time.time())}.json'
                    }
                else:
                    return jsonify({'error': 'Unsupported format'}), 400
                    
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/resolve_threat', methods=['POST'])
        def resolve_threat():
            """Mark a threat as resolved"""
            try:
                data = request.get_json()
                if not data or 'threat_id' not in data:
                    return jsonify({'error': 'Threat ID required'}), 400
                
                threat_id = data['threat_id']
                
                # Update threat status in database
                cursor = self.db.connection.cursor()
                sql = "UPDATE threats SET status = 'resolved', resolved_at = ? WHERE id = ?"
                
                if self.db.db_type == 'mysql':
                    sql = sql.replace('?', '%s')
                
                cursor.execute(sql, (datetime.now(), threat_id))
                self.db.connection.commit()
                cursor.close()
                
                return jsonify({'status': 'resolved', 'threat_id': threat_id})
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/config')
        def get_config():
            """Get current configuration"""
            try:
                # Return configuration without sensitive data
                safe_config = self.config.copy()
                if 'database' in safe_config:
                    db_config = safe_config['database'].copy()
                    if 'mysql' in db_config:
                        db_config['mysql'] = {k: v if k != 'password' else '***' 
                                             for k, v in db_config['mysql'].items()}
                    safe_config['database'] = db_config
                
                return jsonify(safe_config)
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/config', methods=['POST'])
        def update_config():
            """Update configuration"""
            try:
                data = request.get_json()
                if not data:
                    return jsonify({'error': 'Configuration data required'}), 400
                
                # Update specific configuration sections
                if 'detection' in data:
                    self.config['detection'].update(data['detection'])
                    # Update analyzer configuration
                    self.analyzer.port_scan_config.update(data['detection'].get('port_scan', {}))
                    self.analyzer.ddos_config.update(data['detection'].get('ddos', {}))
                    self.analyzer.rare_protocols_config.update(data['detection'].get('rare_protocols', {}))
                
                if 'network' in data:
                    self.config['network'].update(data['network'])
                
                return jsonify({'status': 'updated', 'message': 'Configuration updated successfully'})
                
            except Exception as e:
                return jsonify({'error': str(e)}), 500
    
    def _setup_websocket_events(self):
        """Setup WebSocket event handlers"""
        
        @self.socketio.on('connect')
        def handle_connect():
            """Handle client connection"""
            self.connected_clients.add(request.sid)
            self.logger.info(f"Client connected: {request.sid}")
            
            # Send initial data
            emit('stats_update', self.latest_stats)
            emit('threats_update', self.latest_threats[-10:])  # Last 10 threats
        
        @self.socketio.on('disconnect')
        def handle_disconnect():
            """Handle client disconnection"""
            self.connected_clients.discard(request.sid)
            self.logger.info(f"Client disconnected: {request.sid}")
        
        @self.socketio.on('request_update')
        def handle_request_update():
            """Handle manual update request"""
            emit('stats_update', self.latest_stats)
            emit('threats_update', self.latest_threats[-10:])
    
    def _on_new_packet(self, packet_data: Dict):
        """Handle new packet from sniffer"""
        # Convert datetime to string for JSON serialization
        if packet_data.get('timestamp'):
            packet_data = packet_data.copy()
            packet_data['timestamp'] = packet_data['timestamp'].isoformat()
        
        # Emit to connected clients
        self.socketio.emit('new_packet', packet_data)
    
    def _on_stats_update(self, stats: Dict):
        """Handle statistics update from sniffer"""
        self.latest_stats = stats
        
        # Emit to connected clients
        self.socketio.emit('stats_update', stats)
    
    def _on_new_alert(self, alert_data: Dict):
        """Handle new threat alert from analyzer"""
        # Convert datetime to string
        if alert_data.get('timestamp'):
            alert_data = alert_data.copy()
            alert_data['timestamp'] = alert_data['timestamp'].isoformat()
        
        # Add to latest threats list
        self.latest_threats.append(alert_data)
        
        # Keep only last 100 threats in memory
        if len(self.latest_threats) > 100:
            self.latest_threats = self.latest_threats[-100:]
        
        # Emit to connected clients
        self.socketio.emit('new_threat', alert_data)
        self.socketio.emit('threats_update', self.latest_threats[-10:])
    
    def start_server(self, host='0.0.0.0', port=5000, debug=False):
        """Start the Flask-SocketIO server"""
        self.start_time = time.time()
        self.logger.info(f"Starting NetWatcher API server on {host}:{port}")
        
        # Check if we are running under the Werkzeug server in production mode
        async_mode = getattr(self.socketio, 'async_mode', None)
        allow_unsafe = debug
        if not debug and async_mode == 'threading':
            self.logger.warning(
                "WARNING: Running Werkzeug web server in production mode! "
                "For high-volume production, configure NETWATCHER_ASYNC_MODE to eventlet or gevent."
            )
            allow_unsafe = True
            
        try:
            self.socketio.run(
                self.app, 
                host=host, 
                port=port, 
                debug=debug,
                allow_unsafe_werkzeug=allow_unsafe
            )
        except Exception as e:
            self.logger.error(f"Server startup error: {e}")
            raise
    
    def stop_server(self):
        """Stop the server and cleanup"""
        self.logger.info("Stopping NetWatcher API server")
        
        # Stop packet capture
        if self.sniffer.running:
            self.sniffer.stop_capture()
        
        # Close database connection
        self.db.close()
    
    def get_app(self):
        """Get Flask app instance for external WSGI servers"""
        return self.app
    
    def get_socketio(self):
        """Get SocketIO instance"""
        return self.socketio


if __name__ == '__main__':
    # Default configuration
    config = {
        'database': {
            'path': './netwatcher.db'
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
        'FLASK_SECRET_KEY': os.getenv('FLASK_SECRET_KEY'),
        'VIRUSTOTAL_API_KEY': os.getenv('VIRUSTOTAL_API_KEY', ''),
        'DNSDUMPSTER_API_KEY': os.getenv('DNSDUMPSTER_API_KEY', '')
    }
    
    # Generate a secure secret key if not provided
    if not env_config['FLASK_SECRET_KEY']:
        import secrets
        env_config['FLASK_SECRET_KEY'] = secrets.token_hex(32)
        print("WARNING: Using generated secret key. Set FLASK_SECRET_KEY environment variable for production!")
    
    # Initialize and run the NetWatcher API server
    server = NetWatcherAPI(config, env_config)
    try:
        print("Starting NetWatcher API Server...")
        print("Server will be available at: http://localhost:5000")
        print("Press Ctrl+C to stop the server")
        server.start_server(host='127.0.0.1', port=5000, debug=True)
    except KeyboardInterrupt:
        print("\nShutting down NetWatcher API server...")
        server.stop_server()
