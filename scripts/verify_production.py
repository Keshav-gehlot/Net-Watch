#!/usr/bin/env python3
"""
Automated verification script for NetWatcher production refactoring.
Tests thread-safe DB WAL mode, custom auth configurations, CSRF token validation,
and VirusTotal v3 IP response parsing.
"""

import os
import sys
import time
import shutil
import threading
import unittest
from unittest.mock import patch, MagicMock

# Add backend directory to Python path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), 'backend'))

from database import DatabaseManager
from security import AuthManager, CSRFProtection
from threat_intel import ThreatIntelligence

class TestProductionCode(unittest.TestCase):
    def setUp(self):
        # Create temp folder for DB
        self.db_dir = "./temp_test_data"
        os.makedirs(self.db_dir, exist_ok=True)
        self.db_path = os.path.join(self.db_dir, "test_netwatcher.db")
        self.config = {
            'type': 'sqlite',
            'path': self.db_path
        }
        
    def tearDown(self):
        # Cleanup DB files
        time.sleep(0.5)  # Let connections close fully
        if os.path.exists(self.db_dir):
            shutil.rmtree(self.db_dir, ignore_errors=True)

    def test_database_wal_concurrency(self):
        """Verify multi-threaded writes/reads do not lock the SQLite database"""
        db = DatabaseManager(self.config)
        
        # Verify journal mode is WAL
        conn = db._ensure_connection()
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode")
        journal_mode = cursor.fetchone()[0]
        cursor.close()
        self.assertEqual(journal_mode.lower(), "wal")
        
        errors = []
        def worker_write(thread_id):
            try:
                # Use thread-specific database helper
                for i in range(20):
                    packet_data = {
                        'timestamp': time.time(),
                        'src_ip': f'192.168.1.{thread_id}',
                        'dst_ip': f'10.0.0.{i}',
                        'protocol': 'TCP',
                        'src_port': 1234 + i,
                        'dst_port': 80,
                        'length': 64,
                        'payload_snippet': 'test payload',
                        'flags': 'S',
                        'session_id': f'session_{thread_id}'
                    }
                    db.insert_packet(packet_data)
                    # Mix in some reads
                    db.get_packets(limit=5)
            except Exception as e:
                errors.append(e)

        # Launch 5 concurrent threads
        threads = []
        for i in range(5):
            t = threading.Thread(target=worker_write, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        # Close all connections
        db.close()

        # Check for concurrency errors
        self.assertEqual(len(errors), 0, f"Concurrency errors occurred: {errors}")
        print("[OK] Database WAL concurrency test passed.")

    def test_custom_user_passwords(self):
        """Verify user credentials can be loaded from the environment"""
        with patch.dict(os.environ, {
            'NETWATCHER_ADMIN_PASSWORD': 'supersecretadmin',
            'NETWATCHER_ANALYST_PASSWORD': 'supersecretanalyst',
            'NETWATCHER_VIEWER_PASSWORD': 'supersecretviewer'
        }):
            auth = AuthManager()
            
            # Test custom admin password
            admin_auth = auth.authenticate('admin', 'supersecretadmin')
            self.assertIsNotNone(admin_auth)
            self.assertEqual(admin_auth['role'], 'admin')
            
            # Test default gets rejected when custom is set
            self.assertIsNone(auth.authenticate('admin', 'admin123'))
            
            # Test custom viewer password
            viewer_auth = auth.authenticate('viewer', 'supersecretviewer')
            self.assertIsNotNone(viewer_auth)
            self.assertEqual(viewer_auth['role'], 'viewer')
            
        print("[OK] Custom environment-configurable passwords test passed.")

    def test_csrf_token_session_validation(self):
        """Verify CSRF token is properly bound to session and validated securely"""
        # Set up environment passwords to avoid warning prints if we want, or test it directly
        auth = AuthManager()
        
        # Authenticate to get session and CSRF token
        auth_result = auth.authenticate('admin', os.getenv('NETWATCHER_ADMIN_PASSWORD', 'admin123'))
        self.assertIsNotNone(auth_result)
        self.assertIn('csrf_token', auth_result)
        
        csrf_token = auth_result['csrf_token']
        session_id = auth_result['session_id']
        
        # Validate using CSRFProtection class
        csrf_protection = CSRFProtection("dummy_secret")
        
        # Valid token should pass
        self.assertTrue(csrf_protection.validate_token(csrf_token, csrf_token))
        
        # Invalid token or timing attack attempt should fail
        self.assertFalse(csrf_protection.validate_token("invalid_token_of_same_length_43_chars_long", csrf_token))
        self.assertFalse(csrf_protection.validate_token("", csrf_token))
        
        # Validate that validate_session returns the csrf_token
        validated = auth.validate_session(session_id)
        self.assertEqual(validated['csrf_token'], csrf_token)
        self.assertEqual(validated['session_id'], session_id)
        
        print("[OK] CSRF session-bound token and secure validation test passed.")

    def test_virustotal_v3_ip_parsing(self):
        """Verify correct querying and parsing of VirusTotal v3 IP address API response"""
        threat_intel = ThreatIntelligence({
            'virustotal_api_key': 'dummy_api_key'
        })
        
        # Mock responses
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'data': {
                'attributes': {
                    'country': 'US',
                    'asn': 15169,
                    'as_owner': 'Google LLC',
                    'last_analysis_stats': {
                        'harmless': 70,
                        'malicious': 2,
                        'suspicious': 1,
                        'undetected': 5
                    }
                }
            }
        }
        
        with patch.object(threat_intel, '_make_vt_request', return_value=mock_response) as mock_req:
            res = threat_intel.virustotal_ip_lookup('8.8.8.8')
            
            # Check mock call
            mock_req.assert_called_once_with(
                'https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8',
                {
                    'x-apikey': 'dummy_api_key',
                    'accept': 'application/json'
                }
            )
            
            # Check parsed response fields
            self.assertTrue(res['scanned'])
            self.assertEqual(res['country'], 'US')
            self.assertEqual(res['asn'], 15169)
            self.assertEqual(res['as_owner'], 'Google LLC')
            self.assertEqual(res['malicious_count'], 2)
            self.assertEqual(res['suspicious_count'], 1)
            self.assertEqual(res['clean_count'], 75)  # harmless + undetected
            self.assertEqual(res['total_engines'], 78)  # sum of all stats
            
        print("[OK] VirusTotal v3 IP lookup and response parsing test passed.")

if __name__ == '__main__':
    unittest.main()
