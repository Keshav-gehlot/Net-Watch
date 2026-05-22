"""
Security middleware and utilities for NetWatcher API
Provides authentication, rate limiting, and CSRF protection.
"""

import os
import time
import hashlib
import secrets
from functools import wraps
from collections import defaultdict, deque
from typing import Dict, Optional, Callable, Any

from flask import request, jsonify, g, session
from werkzeug.security import check_password_hash, generate_password_hash


class RateLimiter:
    """Simple in-memory rate limiter using sliding window"""
    
    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: Dict[str, deque] = defaultdict(deque)
    
    def is_allowed(self, identifier: str) -> bool:
        """Check if request is allowed for the given identifier"""
        now = time.time()
        window_start = now - self.window_seconds
        
        # Remove old requests outside the window
        user_requests = self.requests[identifier]
        while user_requests and user_requests[0] <= window_start:
            user_requests.popleft()
        
        # Check if under limit
        if len(user_requests) >= self.max_requests:
            return False
        
        # Add current request
        user_requests.append(now)
        return True
    
    def get_remaining_requests(self, identifier: str) -> int:
        """Get remaining requests for identifier"""
        now = time.time()
        window_start = now - self.window_seconds
        
        user_requests = self.requests[identifier]
        # Count requests in current window
        valid_requests = sum(1 for req_time in user_requests if req_time > window_start)
        return max(0, self.max_requests - valid_requests)


class CSRFProtection:
    """Simple CSRF protection using tokens"""
    
    def __init__(self, secret_key: str):
        self.secret_key = secret_key
    
    def generate_token(self) -> str:
        """Generate a new CSRF token"""
        return secrets.token_urlsafe(32)
    
    def validate_token(self, token: str, expected_token: str) -> bool:
        """Validate CSRF token using secure string comparison"""
        if not token or not expected_token:
            return False
        return secrets.compare_digest(token, expected_token)


class AuthManager:
    """Simple authentication manager"""
    
    def __init__(self):
        # Load user passwords from environment variables with secure defaults
        admin_password = os.getenv('NETWATCHER_ADMIN_PASSWORD', 'admin123')
        analyst_password = os.getenv('NETWATCHER_ANALYST_PASSWORD', 'analyst123')
        viewer_password = os.getenv('NETWATCHER_VIEWER_PASSWORD', 'viewer123')
        
        import logging
        logger = logging.getLogger(__name__)
        if admin_password == 'admin123':
            logger.warning("WARNING: Using default password for admin! Change using NETWATCHER_ADMIN_PASSWORD environment variable.")
        if analyst_password == 'analyst123':
            logger.warning("WARNING: Using default password for analyst! Change using NETWATCHER_ANALYST_PASSWORD environment variable.")
        if viewer_password == 'viewer123':
            logger.warning("WARNING: Using default password for viewer! Change using NETWATCHER_VIEWER_PASSWORD environment variable.")
            
        self.users = {
            'admin': {
                'password_hash': generate_password_hash(admin_password),
                'role': 'admin',
                'permissions': ['read', 'write', 'admin']
            },
            'analyst': {
                'password_hash': generate_password_hash(analyst_password),
                'role': 'analyst', 
                'permissions': ['read', 'write']
            },
            'viewer': {
                'password_hash': generate_password_hash(viewer_password),
                'role': 'viewer',
                'permissions': ['read']
            }
        }
        self.sessions = {}  # Active sessions
    
    def authenticate(self, username: str, password: str) -> Optional[Dict]:
        """Authenticate user credentials"""
        user = self.users.get(username)
        if user and check_password_hash(user['password_hash'], password):
            session_id = secrets.token_hex(16)
            csrf_token = secrets.token_urlsafe(32)
            session_data = {
                'user_id': username,
                'role': user['role'],
                'permissions': user['permissions'],
                'created_at': time.time(),
                'csrf_token': csrf_token
            }
            self.sessions[session_id] = session_data
            return {'session_id': session_id, **session_data}
        return None
    
    def validate_session(self, session_id: str) -> Optional[Dict]:
        """Validate session and return user info"""
        session_data = self.sessions.get(session_id)
        if session_data:
            # Check if session is expired (24 hours)
            if time.time() - session_data['created_at'] > 86400:
                del self.sessions[session_id]
                return None
            return {'session_id': session_id, **session_data}
        return None
    
    def logout(self, session_id: str) -> bool:
        """Logout user by removing session"""
        if session_id in self.sessions:
            del self.sessions[session_id]
            return True
        return False


class SecurityMiddleware:
    """Main security middleware class"""
    
    def __init__(self, app, config: Dict[str, Any]):
        self.app = app
        self.config = config
        
        # Initialize components
        self.rate_limiter = RateLimiter(
            max_requests=config.get('max_requests_per_minute', 60),
            window_seconds=60
        )
        self.csrf_protection = CSRFProtection(app.config['SECRET_KEY'])
        self.auth_manager = AuthManager()
        
        # Apply middleware
        self._setup_middleware()
    
    def _setup_middleware(self):
        """Setup Flask middleware"""
        
        @self.app.before_request
        def security_checks():
            """Perform security checks before each request"""
            
            # Skip security for static files and health checks
            if request.endpoint in ['static', 'health']:
                return
            
            # Rate limiting
            if self.config.get('enable_rate_limiting', True):
                client_ip = self._get_client_ip()
                if not self.rate_limiter.is_allowed(client_ip):
                    return jsonify({
                        'error': 'Rate limit exceeded',
                        'message': 'Too many requests. Please try again later.'
                    }), 429
            
            # Add security headers
            g.security_headers = {
                'X-Content-Type-Options': 'nosniff',
                'X-Frame-Options': 'DENY',
                'X-XSS-Protection': '1; mode=block',
                'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'
            }
        
        @self.app.after_request
        def add_security_headers(response):
            """Add security headers to response"""
            if hasattr(g, 'security_headers'):
                for header, value in g.security_headers.items():
                    response.headers[header] = value
            return response
    
    def _get_client_ip(self) -> str:
        """Get real client IP address"""
        # Check for forwarded IP first (for reverse proxies)
        if request.headers.get('X-Forwarded-For'):
            return request.headers['X-Forwarded-For'].split(',')[0].strip()
        elif request.headers.get('X-Real-IP'):
            return request.headers['X-Real-IP']
        else:
            return request.remote_addr or '127.0.0.1'
    
    def require_auth(self, required_permission: str = 'read'):
        """Decorator to require authentication for endpoints"""
        def decorator(f: Callable) -> Callable:
            @wraps(f)
            def decorated_function(*args, **kwargs):
                # Check for session token
                session_id = request.headers.get('Authorization')
                if session_id and session_id.startswith('Bearer '):
                    session_id = session_id[7:]  # Remove 'Bearer ' prefix
                
                if not session_id:
                    return jsonify({'error': 'Authentication required'}), 401
                
                # Validate session
                user_info = self.auth_manager.validate_session(session_id)
                if not user_info:
                    return jsonify({'error': 'Invalid or expired session'}), 401
                
                # Check permissions
                if required_permission not in user_info['permissions']:
                    return jsonify({'error': 'Insufficient permissions'}), 403
                
                # Add user info to request context
                g.current_user = user_info
                return f(*args, **kwargs)
            
            return decorated_function
        return decorator
    
    def require_csrf(self, f: Callable) -> Callable:
        """Decorator to require CSRF token for state-changing operations"""
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
                # Skip if CSRF protection is disabled in config
                if not self.config.get('enable_csrf_protection', True):
                    return f(*args, **kwargs)
                    
                csrf_token = request.headers.get('X-CSRF-Token')
                if not csrf_token:
                    return jsonify({'error': 'CSRF token required'}), 400
                
                # Try to extract session ID from Authorization header
                session_id = request.headers.get('Authorization')
                if session_id and session_id.startswith('Bearer '):
                    session_id = session_id[7:]
                
                # Fallback to flask request context 'current_user' if set by require_auth decorator
                if not session_id:
                    session_id = getattr(g, 'current_user', {}).get('session_id', '')
                
                if not session_id:
                    return jsonify({'error': 'Authentication required for CSRF validation'}), 401
                
                user_info = self.auth_manager.validate_session(session_id)
                if not user_info:
                    return jsonify({'error': 'Invalid session for CSRF validation'}), 401
                
                expected_token = user_info.get('csrf_token', '')
                if not self.csrf_protection.validate_token(csrf_token, expected_token):
                    return jsonify({'error': 'Invalid CSRF token'}), 400
            
            return f(*args, **kwargs)
        return decorated_function


def create_security_config() -> Dict[str, Any]:
    """Create security configuration from environment variables"""
    return {
        'enable_rate_limiting': os.getenv('ENABLE_RATE_LIMITING', 'true').lower() == 'true',
        'max_requests_per_minute': int(os.getenv('MAX_REQUESTS_PER_MINUTE', '60')),
        'enable_csrf_protection': os.getenv('ENABLE_CSRF_PROTECTION', 'true').lower() == 'true',
        'session_timeout': int(os.getenv('SESSION_TIMEOUT', '86400')),  # 24 hours
        'secure_cookies': os.getenv('SECURE_COOKIES', 'false').lower() == 'true',
    }