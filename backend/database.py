#!/usr/bin/env python3
"""
Database module for NetWatcher
Handles SQLite and MySQL database operations for storing packet data and threat intelligence.
"""

import sqlite3
import pymysql
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Union
import os
import threading

class DatabaseManager:
    def __init__(self, config: Dict):
        self.config = config
        self.db_type = config.get('type', 'sqlite')
        self.local_storage = threading.local()
        self.all_connections = []
        self.conn_lock = threading.Lock()
        self.logger = logging.getLogger(__name__)
        self._setup_database()
    
    @property
    def connection(self):
        """Property to return thread-local connection for backward compatibility"""
        return self._ensure_connection()

    @connection.setter
    def connection(self, value):
        self.local_storage.connection = value
    
    def _setup_database(self):
        """Initialize database connection and create tables"""
        try:
            self._ensure_connection()
            self._create_tables()
            self.logger.info(f"Database initialized successfully ({self.db_type})")
        except Exception as e:
            self.logger.error(f"Failed to setup database: {e}")
            raise
    
    def _ensure_connection(self):
        """Ensure database connection is valid for current thread"""
        if not hasattr(self.local_storage, 'connection') or self.local_storage.connection is None:
            connection = self._create_new_connection()
            self.local_storage.connection = connection
            with self.conn_lock:
                self.all_connections.append(connection)
        return self.local_storage.connection
    
    def _create_new_connection(self) -> Union[sqlite3.Connection, pymysql.Connection]:
        """Create a new database connection for the current thread"""
        if self.db_type == 'sqlite':
            db_path = self.config.get('path', 'data/netwatcher.db')
            dir_path = os.path.dirname(db_path)
            if dir_path:
                os.makedirs(dir_path, exist_ok=True, mode=0o755)
            
            # Connect to database with a higher timeout to prevent locking under high load
            connection = sqlite3.connect(db_path, check_same_thread=False, timeout=30.0)
            connection.row_factory = sqlite3.Row
            
            # Set secure file permissions on the database file
            try:
                import stat
                if os.path.exists(db_path):
                    if os.name != 'nt':  # Unix-like systems
                        os.chmod(db_path, stat.S_IRUSR | stat.S_IWUSR)
            except Exception as e:
                self.logger.warning(f"Could not set secure permissions on database file: {e}")

            # Enable WAL mode and normal synchronization
            try:
                cursor = connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.close()
            except Exception as e:
                self.logger.warning(f"Could not set PRAGMA journal_mode/synchronous: {e}")

            return connection
        elif self.db_type == 'mysql':
            mysql_config = self.config.get('mysql', {})
            return pymysql.connect(
                host=mysql_config.get('host', 'localhost'),
                port=mysql_config.get('port', 3306),
                user=mysql_config.get('user', 'netwatcher'),
                password=mysql_config.get('password', ''),
                database=mysql_config.get('database', 'netwatcher'),
                charset='utf8mb4',
                cursorclass=pymysql.cursors.DictCursor
            )
        else:
            raise ValueError(f"Unsupported database type: {self.db_type}")
    
    def _create_tables(self):
        """Create database tables"""
        tables = {}
        
        # Packets table for captured network traffic
        tables['packets'] = '''
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                length INTEGER NOT NULL,
                payload_snippet TEXT,
                flags TEXT,
                session_id TEXT
            )
        '''
        
        # Threats table for security detections
        tables['threats'] = '''
            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                threat_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                target_ip TEXT,
                description TEXT NOT NULL,
                details TEXT,
                resolved BOOLEAN DEFAULT 0
            )
        '''
        
        # DNS cache for domain resolution tracking
        tables['dns_cache'] = '''
            CREATE TABLE IF NOT EXISTS dns_cache (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT UNIQUE NOT NULL,
                ip_address TEXT NOT NULL,
                timestamp REAL NOT NULL,
                ttl INTEGER DEFAULT 300,
                record_type TEXT DEFAULT 'A'
            )
        '''
        
        # Sessions table for connection tracking
        tables['sessions'] = '''
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                start_time REAL NOT NULL,
                end_time REAL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT NOT NULL,
                bytes_sent INTEGER DEFAULT 0,
                bytes_received INTEGER DEFAULT 0,
                status TEXT DEFAULT 'active'
            )
        '''
        
        # Threat intelligence for storing external API data
        tables['threat_intel'] = '''
            CREATE TABLE IF NOT EXISTS threat_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT UNIQUE NOT NULL,
                indicator_type TEXT NOT NULL,
                threat_type TEXT,
                confidence INTEGER DEFAULT 0,
                source TEXT NOT NULL,
                timestamp REAL NOT NULL,
                details TEXT,
                expires_at REAL
            )
        '''
        
        # Convert SQLite syntax to MySQL if needed
        if self.db_type == 'mysql':
            for table_name, sql in tables.items():
                # Replace AUTOINCREMENT with AUTO_INCREMENT
                sql = sql.replace('AUTOINCREMENT', 'AUTO_INCREMENT')
                # Replace INTEGER PRIMARY KEY with INT AUTO_INCREMENT PRIMARY KEY
                sql = sql.replace('INTEGER PRIMARY KEY AUTO_INCREMENT', 'INT AUTO_INCREMENT PRIMARY KEY')
                # Replace REAL with DECIMAL for precise timestamps
                sql = sql.replace('REAL', 'DECIMAL(15,3)')
                # Replace TEXT with VARCHAR for MySQL compatibility
                sql = sql.replace('TEXT', 'VARCHAR(255)')
                # Replace BOOLEAN with TINYINT
                sql = sql.replace('BOOLEAN', 'TINYINT(1)')
                # Remove IF NOT EXISTS (MySQL needs different syntax)
                sql = sql.replace('CREATE TABLE IF NOT EXISTS', 'CREATE TABLE')
                # Filter out any MySQL-incompatible INDEX statements
                filtered_lines = []
                for line in sql.split('\n'):
                    if not line.strip().startswith('INDEX'):
                        filtered_lines.append(line)
                sql = '\n'.join(filtered_lines)
                # Remove trailing comma before closing parenthesis
                sql = sql.replace(',\n                )', '\n                )')
                tables[table_name] = sql
        
        conn = self._ensure_connection()
        cursor = conn.cursor()
        try:
            for table_name, sql in tables.items():
                cursor.execute(sql)
                self.logger.debug(f"Created table: {table_name}")
            
            conn.commit()
        except Exception as e:
            self.logger.error(f"Error creating tables: {e}")
            conn.rollback()
            raise
        finally:
            cursor.close()
    
    def insert_packet(self, packet_data: Dict) -> Optional[int]:
        """Insert packet data into database"""
        conn = None
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = '''
                INSERT INTO packets (timestamp, src_ip, dst_ip, protocol, src_port, 
                                   dst_port, length, payload_snippet, flags, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            '''
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, (
                packet_data.get('timestamp'),
                packet_data.get('src_ip'),
                packet_data.get('dst_ip'),
                packet_data.get('protocol'),
                packet_data.get('src_port'),
                packet_data.get('dst_port'),
                packet_data.get('length'),
                packet_data.get('payload_snippet'),
                packet_data.get('flags'),
                packet_data.get('session_id')
            ))
            
            packet_id = cursor.lastrowid
            conn.commit()
            cursor.close()
            return packet_id
            
        except Exception as e:
            self.logger.error(f"Error inserting packet: {e}")
            if conn:
                conn.rollback()
            return None
    
    def insert_threat(self, threat_data: Dict) -> Optional[int]:
        """Insert threat detection into database"""
        conn = None
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = '''
                INSERT INTO threats (timestamp, threat_type, severity, source_ip, 
                                   target_ip, description, details)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            '''
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, (
                threat_data.get('timestamp'),
                threat_data.get('threat_type'),
                threat_data.get('severity'),
                threat_data.get('source_ip'),
                threat_data.get('target_ip'),
                threat_data.get('description'),
                json.dumps(threat_data.get('details', {})) if isinstance(threat_data.get('details'), dict) else threat_data.get('details')
            ))
            
            threat_id = cursor.lastrowid
            conn.commit()
            cursor.close()
            return threat_id
            
        except Exception as e:
            self.logger.error(f"Error inserting threat: {e}")
            if conn:
                conn.rollback()
            return None
    
    def insert_dns_record(self, domain: str, ip_address: str, record_type: str = 'A', ttl: int = 300) -> Optional[int]:
        """Insert or update DNS cache record"""
        conn = None
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            
            # Check if record exists
            check_sql = "SELECT id FROM dns_cache WHERE domain = ?"
            if self.db_type == 'mysql':
                check_sql = check_sql.replace('?', '%s')
            
            cursor.execute(check_sql, (domain,))
            existing = cursor.fetchone()
            
            if existing:
                # Update existing record
                sql = '''
                    UPDATE dns_cache 
                    SET ip_address = ?, timestamp = ?, ttl = ?, record_type = ?
                    WHERE domain = ?
                '''
                if self.db_type == 'mysql':
                    sql = sql.replace('?', '%s')
                
                cursor.execute(sql, (ip_address, datetime.now().timestamp(), ttl, record_type, domain))
                record_id = existing['id'] if self.db_type == 'mysql' else existing[0]
            else:
                # Insert new record
                sql = '''
                    INSERT INTO dns_cache (domain, ip_address, timestamp, ttl, record_type)
                    VALUES (?, ?, ?, ?, ?)
                '''
                if self.db_type == 'mysql':
                    sql = sql.replace('?', '%s')
                
                cursor.execute(sql, (domain, ip_address, datetime.now().timestamp(), ttl, record_type))
                record_id = cursor.lastrowid
            
            conn.commit()
            cursor.close()
            return record_id
            
        except Exception as e:
            self.logger.error(f"Error inserting DNS record: {e}")
            if conn:
                conn.rollback()
            return None
    
    def get_packets(self, limit: int = 100, offset: int = 0, filters: Optional[Dict] = None) -> List[Dict]:
        """Get packet data with optional filtering"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = "SELECT * FROM packets"
            params = []
            
            # Add filters if provided
            if filters:
                conditions = []
                if 'src_ip' in filters:
                    conditions.append("src_ip = ?")
                    params.append(filters['src_ip'])
                if 'dst_ip' in filters:
                    conditions.append("dst_ip = ?")
                    params.append(filters['dst_ip'])
                if 'protocol' in filters:
                    conditions.append("protocol = ?")
                    params.append(filters['protocol'])
                if 'start_time' in filters:
                    conditions.append("timestamp >= ?")
                    params.append(filters['start_time'])
                if 'end_time' in filters:
                    conditions.append("timestamp <= ?")
                    params.append(filters['end_time'])
                
                if conditions:
                    sql += " WHERE " + " AND ".join(conditions)
            
            sql += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, params)
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts for consistency
            if self.db_type == 'sqlite':
                return [dict(row) for row in rows]
            else:
                return rows
                
        except Exception as e:
            self.logger.error(f"Error retrieving packets: {e}")
            return []
    
    def get_threats(self, limit: int = 100, resolved: bool = False) -> List[Dict]:
        """Get threat detections"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = "SELECT * FROM threats"
            params = []
            
            if not resolved:
                sql += " WHERE resolved = ?"
                params.append(0)
            
            sql += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, params)
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts for consistency
            if self.db_type == 'sqlite':
                return [dict(row) for row in rows]
            else:
                return rows
                
        except Exception as e:
            self.logger.error(f"Error retrieving threats: {e}")
            return []
    
    def get_network_statistics(self) -> Dict:
        """Get network statistics"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            stats = {}
            
            # Packet count by protocol
            sql = "SELECT protocol, COUNT(*) as count FROM packets GROUP BY protocol"
            cursor.execute(sql)
            stats['protocol_distribution'] = dict(cursor.fetchall())
            
            # Top source IPs
            sql = "SELECT src_ip, COUNT(*) as count FROM packets GROUP BY src_ip ORDER BY count DESC LIMIT 10"
            cursor.execute(sql)
            stats['top_sources'] = dict(cursor.fetchall())
            
            # Top destination IPs
            sql = "SELECT dst_ip, COUNT(*) as count FROM packets GROUP BY dst_ip ORDER BY count DESC LIMIT 10"
            cursor.execute(sql)
            stats['top_destinations'] = dict(cursor.fetchall())
            
            # Threat count by type
            sql = "SELECT threat_type, COUNT(*) as count FROM threats GROUP BY threat_type"
            cursor.execute(sql)
            stats['threat_types'] = dict(cursor.fetchall())
            
            # Total counts
            sql = "SELECT COUNT(*) FROM packets"
            cursor.execute(sql)
            stats['total_packets'] = cursor.fetchone()[0] if self.db_type == 'sqlite' else list(cursor.fetchone().values())[0]
            
            sql = "SELECT COUNT(*) FROM threats WHERE resolved = 0"
            cursor.execute(sql)
            stats['active_threats'] = cursor.fetchone()[0] if self.db_type == 'sqlite' else list(cursor.fetchone().values())[0]
            
            cursor.close()
            return stats
            
        except Exception as e:
            self.logger.error(f"Error retrieving statistics: {e}")
            return {}
    
    def get_dns_records(self, limit: int = 1000) -> List[Dict]:
        """Get DNS cache records"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = "SELECT * FROM dns_cache ORDER BY timestamp DESC LIMIT ?"
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, (limit,))
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts for consistency
            if self.db_type == 'sqlite':
                return [dict(row) for row in rows]
            else:
                return rows
                
        except Exception as e:
            self.logger.error(f"Error retrieving DNS records: {e}")
            return []
    
    def get_active_sessions(self) -> List[Dict]:
        """Get active network sessions"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = "SELECT * FROM sessions WHERE status = 'active' ORDER BY start_time DESC"
            cursor.execute(sql)
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts for consistency
            if self.db_type == 'sqlite':
                return [dict(row) for row in rows]
            else:
                return rows
                
        except Exception as e:
            self.logger.error(f"Error retrieving active sessions: {e}")
            return []
    
    def get_statistics(self) -> Dict:
        """Alias for get_network_statistics for backward compatibility"""
        return self.get_network_statistics()
    
    def get_packets_by_time(self, start_time: float, end_time: float, limit: int = 1000) -> List[Dict]:
        """Get packets within a time range"""
        filters = {
            'start_time': start_time,
            'end_time': end_time
        }
        return self.get_packets(limit=limit, filters=filters)
    
    def get_threats_by_time(self, start_time: float, end_time: float, limit: int = 1000) -> List[Dict]:
        """Get threats within a time range"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = "SELECT * FROM threats WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp DESC LIMIT ?"
            params = [start_time, end_time, limit]
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, params)
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts for consistency
            if self.db_type == 'sqlite':
                return [dict(row) for row in rows]
            else:
                return rows
                
        except Exception as e:
            self.logger.error(f"Error retrieving threats by time: {e}")
            return []
    
    def get_sessions_by_time(self, start_time: float, end_time: float, limit: int = 1000) -> List[Dict]:
        """Get sessions within a time range"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            sql = "SELECT * FROM sessions WHERE start_time >= ? AND start_time <= ? ORDER BY start_time DESC LIMIT ?"
            params = [start_time, end_time, limit]
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, params)
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts for consistency
            if self.db_type == 'sqlite':
                return [dict(row) for row in rows]
            else:
                return rows
                
        except Exception as e:
            self.logger.error(f"Error retrieving sessions by time: {e}")
            return []
    
    def search_packets(self, query: str, field: str = 'all') -> List[Dict]:
        """Search packets by various criteria"""
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            
            if field == 'all':
                sql = '''
                    SELECT * FROM packets 
                    WHERE src_ip LIKE ? OR dst_ip LIKE ? OR protocol LIKE ? OR payload_snippet LIKE ?
                    ORDER BY timestamp DESC LIMIT 1000
                '''
                search_term = f"%{query}%"
                params = [search_term, search_term, search_term, search_term]
            else:
                sql = f"SELECT * FROM packets WHERE {field} LIKE ? ORDER BY timestamp DESC LIMIT 1000"
                params = [f"%{query}%"]
            
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            
            cursor.execute(sql, params)
            rows = cursor.fetchall()
            cursor.close()
            
            # Convert to list of dicts for consistency
            if self.db_type == 'sqlite':
                return [dict(row) for row in rows]
            else:
                return rows
                
        except Exception as e:
            self.logger.error(f"Error searching packets: {e}")
            return []
    
    def cleanup_old_data(self, days: int = 30):
        """Clean up old data older than specified days"""
        conn = None
        try:
            conn = self._ensure_connection()
            cursor = conn.cursor()
            cutoff_date = datetime.now().timestamp() - (days * 24 * 3600)
            
            # Clean old packets
            sql = "DELETE FROM packets WHERE timestamp < ?"
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            cursor.execute(sql, (cutoff_date,))
            
            # Clean resolved threats older than cutoff
            sql = "DELETE FROM threats WHERE timestamp < ? AND resolved = 1"
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            cursor.execute(sql, (cutoff_date,))
            
            # Clean expired DNS cache
            sql = "DELETE FROM dns_cache WHERE timestamp < ?"
            if self.db_type == 'mysql':
                sql = sql.replace('?', '%s')
            cursor.execute(sql, (cutoff_date,))
            
            conn.commit()
            cursor.close()
            self.logger.info(f"Cleaned up data older than {days} days")
            
        except Exception as e:
            self.logger.error(f"Error cleaning up old data: {e}")
            if conn:
                conn.rollback()
    
    def close(self):
        """Close all database connections"""
        with self.conn_lock:
            for conn in self.all_connections:
                try:
                    conn.close()
                except Exception as e:
                    self.logger.debug(f"Error closing database connection: {e}")
            self.all_connections.clear()
        if hasattr(self.local_storage, 'connection'):
            self.local_storage.connection = None
        self.logger.info("All database connections closed")
