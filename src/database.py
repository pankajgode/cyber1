"""
Database operations for Guardian Agent
Stores: AI models, permissions, suspicious activities, RAG data
"""

import sqlite3
import json
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional

class Database:
    def __init__(self):
        self.db_path = Path.home() / '.guardian_agent' / 'guardian.db'
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_database()
        
    def init_database(self):
        """Create all tables if they don't exist"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Table 1: Discovered AI Models
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ai_models (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_name TEXT NOT NULL,
                model_type TEXT,
                pid INTEGER,
                process_name TEXT,
                first_detected TIMESTAMP,
                last_seen TIMESTAMP,
                status TEXT DEFAULT 'active',
                UNIQUE(model_name, pid)
            )
        ''')
        
        # Table 2: Permissions used by AI models
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_id INTEGER,
                permission_type TEXT,  -- 'read', 'write', 'execute', 'admin'
                resource TEXT,          -- 'database', 'email', 'cloud', 'file'
                action TEXT,            -- 'send_email', 'read_db', 'delete_file'
                detected_at TIMESTAMP,
                is_authorized BOOLEAN DEFAULT 0,
                FOREIGN KEY (model_id) REFERENCES ai_models(id)
            )
        ''')
        
        # Table 3: Unauthorized permissions database (known threats)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS unauthorized_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                permission_pattern TEXT UNIQUE,
                risk_level TEXT,  -- 'low', 'medium', 'high', 'critical'
                description TEXT,
                created_at TIMESTAMP,
                detection_count INTEGER DEFAULT 0
            )
        ''')
        
        # Table 4: Suspicious activities (RAG database for self-learning)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS suspicious_activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_id INTEGER,
                activity_description TEXT,
                permission_used TEXT,
                risk_level TEXT,
                detected_at TIMESTAMP,
                user_action TEXT,  -- 'blocked', 'allowed', 'ignored'
                is_learned BOOLEAN DEFAULT 0,
                embedding TEXT,    -- For RAG similarity search
                FOREIGN KEY (model_id) REFERENCES ai_models(id)
            )
        ''')
        
        # Table 5: RAG Knowledge Base (self-learning patterns)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS rag_knowledge (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern_hash TEXT UNIQUE,
                pattern_description TEXT,
                risk_level TEXT,
                similar_activities INTEGER DEFAULT 0,
                created_at TIMESTAMP,
                last_used TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
        
    def get_connection(self):
        return sqlite3.connect(self.db_path)
    
    # --- AI Model Operations ---
    def save_model(self, model_name: str, model_type: str, pid: int, process_name: str):
        """Save or update discovered AI model"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO ai_models 
            (model_name, model_type, pid, process_name, first_detected, last_seen, status)
            VALUES (?, ?, ?, ?, COALESCE(
                (SELECT first_detected FROM ai_models WHERE model_name = ? AND pid = ?),
                datetime('now')
            ), datetime('now'), 'active')
        ''', (model_name, model_type, pid, process_name, model_name, pid))
        
        model_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return model_id
    
    def get_all_models(self) -> List[Dict]:
        """Get all discovered AI models"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, model_name, model_type, pid, process_name, 
                   first_detected, last_seen, status
            FROM ai_models
            WHERE status = 'active'
            ORDER BY last_seen DESC
        ''')
        
        results = cursor.fetchall()
        conn.close()
        
        return [
            {
                'id': r[0],
                'model_name': r[1],
                'model_type': r[2],
                'pid': r[3],
                'process_name': r[4],
                'first_detected': r[5],
                'last_seen': r[6],
                'status': r[7]
            }
            for r in results
        ]
    
    # --- Permission Operations ---
    def save_permission(self, model_id: int, perm_type: str, resource: str, action: str, is_authorized: bool = False):
        """Save a permission used by an AI model"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO permissions 
            (model_id, permission_type, resource, action, detected_at, is_authorized)
            VALUES (?, ?, ?, ?, datetime('now'), ?)
        ''', (model_id, perm_type, resource, action, is_authorized))
        
        perm_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return perm_id
    
    def get_permissions_for_model(self, model_id: int) -> List[Dict]:
        """Get all permissions for a specific model"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, permission_type, resource, action, detected_at, is_authorized
            FROM permissions
            WHERE model_id = ?
            ORDER BY detected_at DESC
        ''', (model_id,))
        
        results = cursor.fetchall()
        conn.close()
        
        return [
            {
                'id': r[0],
                'type': r[1],
                'resource': r[2],
                'action': r[3],
                'detected_at': r[4],
                'is_authorized': r[5]
            }
            for r in results
        ]
    
    # --- Unauthorized Permissions DB ---
    def add_unauthorized_permission(self, pattern: str, risk_level: str, description: str):
        """Add to unauthorized permissions database"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR IGNORE INTO unauthorized_permissions 
            (permission_pattern, risk_level, description, created_at)
            VALUES (?, ?, ?, datetime('now'))
        ''', (pattern, risk_level, description))
        
        conn.commit()
        conn.close()
    
    def check_unauthorized(self, action: str) -> Optional[Dict]:
        """Check if an action matches unauthorized pattern"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT permission_pattern, risk_level, description
            FROM unauthorized_permissions
            WHERE ? LIKE '%' || permission_pattern || '%'
            ORDER BY risk_level DESC
            LIMIT 1
        ''', (action,))
        
        result = cursor.fetchone()
        conn.close()
        
        if result:
            return {
                'pattern': result[0],
                'risk_level': result[1],
                'description': result[2]
            }
        return None
    
    # --- RAG / Self-Learning Operations ---
    def add_suspicious_activity(self, model_id: int, description: str, permission: str, risk_level: str):
        """Add a suspicious activity for RAG learning"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO suspicious_activities 
            (model_id, activity_description, permission_used, risk_level, detected_at, is_learned)
            VALUES (?, ?, ?, ?, datetime('now'), 0)
        ''', (model_id, description, permission, risk_level))
        
        activity_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return activity_id
    
    def get_similar_activities(self, description: str, limit: int = 5) -> List[Dict]:
        """RAG: Find similar past activities (simple keyword matching)"""
        # In production, use embeddings for better similarity
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Simple LIKE query for RAG
        keywords = description.lower().split()[:5]
        conditions = ' OR '.join([f"activity_description LIKE '%{kw}%'" for kw in keywords if len(kw) > 3])
        
        if not conditions:
            return []
        
        query = f'''
            SELECT id, activity_description, permission_used, risk_level, detected_at, user_action
            FROM suspicious_activities
            WHERE ({conditions}) AND is_learned = 1
            ORDER BY detected_at DESC
            LIMIT ?
        '''
        
        cursor.execute(query, (limit,))
        results = cursor.fetchall()
        conn.close()
        
        return [
            {
                'id': r[0],
                'description': r[1],
                'permission': r[2],
                'risk_level': r[3],
                'detected_at': r[4],
                'user_action': r[5]
            }
            for r in results
        ]
    
    def learn_pattern(self, activity_id: int, user_action: str):
        """Learn from user feedback for RAG"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Update the suspicious activity
        cursor.execute('''
            UPDATE suspicious_activities
            SET user_action = ?, is_learned = 1
            WHERE id = ?
        ''', (user_action, activity_id))
        
        # Also add to RAG knowledge base
        cursor.execute('''
            SELECT activity_description, risk_level FROM suspicious_activities WHERE id = ?
        ''', (activity_id,))
        
        result = cursor.fetchone()
        if result:
            import hashlib
            pattern_hash = hashlib.md5(result[0].encode()).hexdigest()
            
            cursor.execute('''
                INSERT OR REPLACE INTO rag_knowledge
                (pattern_hash, pattern_description, risk_level, similar_activities, created_at, last_used)
                VALUES (?, ?, ?, 
                    COALESCE((SELECT similar_activities + 1 FROM rag_knowledge WHERE pattern_hash = ?), 1),
                    datetime('now'), datetime('now'))
            ''', (pattern_hash, result[0], result[1], pattern_hash))
        
        conn.commit()
        conn.close()
    
    def get_models_with_permissions(self) -> List[Dict]:
        """Get all models with their permissions (for discover command)"""
        models = self.get_all_models()
        for model in models:
            model['permissions'] = self.get_permissions_for_model(model['id'])
        return models
    
    # --- Seed Unauthorized Permissions (Initial Threat Database) ---
    def seed_unauthorized_permissions(self):
        """Seed initial known threats"""
        threats = [
            ('read:database', 'high', 'Unauthorized database read access'),
            ('write:database', 'critical', 'Unauthorized database write/modification'),
            ('send:email', 'medium', 'Sending emails without approval'),
            ('read:all', 'critical', 'Wildcard read permission - can access everything'),
            ('write:all', 'critical', 'Wildcard write permission - can modify everything'),
            ('delete:file', 'high', 'Deleting files without authorization'),
            ('admin:role', 'critical', 'Attempting to assign admin roles'),
            ('create:user', 'high', 'Creating new user accounts'),
            ('read:cloud', 'medium', 'Accessing cloud resources'),
            ('execute:code', 'critical', 'Executing arbitrary code')
        ]
        
        for pattern, risk, desc in threats:
            self.add_unauthorized_permission(pattern, risk, desc)