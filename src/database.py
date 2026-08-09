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
        # Migration: link suspicious activity to a sub-agent when known
        try:
            cursor.execute(
                'ALTER TABLE suspicious_activities ADD COLUMN sub_agent_id INTEGER'
            )
        except sqlite3.OperationalError:
            pass  # column already exists
        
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

        # Table 6: Sub-agents under a main (parent) agent
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sub_agents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_model_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                role TEXT,
                framework TEXT,
                status TEXT DEFAULT 'active',
                granted_permissions TEXT DEFAULT '[]',
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                UNIQUE(parent_model_id, name),
                FOREIGN KEY (parent_model_id) REFERENCES ai_models(id)
            )
        ''')

        # Table 7: Tracked actions (what agent did + target)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS agent_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_model_id INTEGER,
                sub_agent_id INTEGER,
                action TEXT NOT NULL,
                target TEXT,
                is_authorized BOOLEAN DEFAULT 0,
                risk_points INTEGER DEFAULT 0,
                detected_at TIMESTAMP,
                FOREIGN KEY (parent_model_id) REFERENCES ai_models(id),
                FOREIGN KEY (sub_agent_id) REFERENCES sub_agents(id)
            )
        ''')

        # Table 8: Risk scores per agent / sub-agent
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS risk_scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_model_id INTEGER,
                sub_agent_id INTEGER,
                score REAL NOT NULL,
                level TEXT NOT NULL,
                factors TEXT,
                calculated_at TIMESTAMP,
                FOREIGN KEY (parent_model_id) REFERENCES ai_models(id),
                FOREIGN KEY (sub_agent_id) REFERENCES sub_agents(id)
            )
        ''')

        # Table 9: User-facing alerts for unauthorized actions
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_model_id INTEGER,
                sub_agent_id INTEGER,
                message TEXT NOT NULL,
                action TEXT,
                target TEXT,
                risk_score REAL,
                severity TEXT,
                created_at TIMESTAMP,
                acknowledged BOOLEAN DEFAULT 0,
                FOREIGN KEY (parent_model_id) REFERENCES ai_models(id),
                FOREIGN KEY (sub_agent_id) REFERENCES sub_agents(id)
            )
        ''')
        
        conn.commit()
        conn.close()
        
    def get_connection(self):
        return sqlite3.connect(self.db_path)
    
    # --- AI Model Operations ---
    def save_model(self, model_name: str, model_type: str, pid: int, process_name: str):
        """Save or update discovered AI model. Preserves id on update."""
        conn = self.get_connection()
        cursor = conn.cursor()

        cursor.execute(
            '''
            SELECT id FROM ai_models
            WHERE model_name = ? AND pid = ?
            ''',
            (model_name, pid),
        )
        row = cursor.fetchone()
        if row:
            model_id = row[0]
            cursor.execute(
                '''
                UPDATE ai_models
                SET model_type = ?, process_name = ?, last_seen = datetime('now'), status = 'active'
                WHERE id = ?
                ''',
                (model_type, process_name, model_id),
            )
        else:
            # Browser agents (pid=0): reuse latest same-name row so actions stay linked
            model_id = None
            if pid == 0:
                cursor.execute(
                    '''
                    SELECT id FROM ai_models
                    WHERE lower(model_name) = lower(?)
                    ORDER BY last_seen DESC LIMIT 1
                    ''',
                    (model_name,),
                )
                existing = cursor.fetchone()
                if existing:
                    model_id = existing[0]
                    cursor.execute(
                        '''
                        UPDATE ai_models
                        SET model_type = ?, pid = 0, process_name = ?,
                            last_seen = datetime('now'), status = 'active'
                        WHERE id = ?
                        ''',
                        (model_type, process_name, model_id),
                    )
            if model_id is None:
                cursor.execute(
                    '''
                    INSERT INTO ai_models
                    (model_name, model_type, pid, process_name, first_detected, last_seen, status)
                    VALUES (?, ?, ?, ?, datetime('now'), datetime('now'), 'active')
                    ''',
                    (model_name, model_type, pid, process_name),
                )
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
    def add_suspicious_activity(
        self,
        model_id: int,
        description: str,
        permission: str,
        risk_level: str,
        sub_agent_id: Optional[int] = None,
    ):
        """Add a suspicious activity for RAG learning"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO suspicious_activities 
            (model_id, sub_agent_id, activity_description, permission_used, risk_level, detected_at, is_learned)
            VALUES (?, ?, ?, ?, ?, datetime('now'), 0)
        ''', (model_id, sub_agent_id, description, permission, risk_level))
        
        activity_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return activity_id

    def get_suspicious_activities(
        self,
        model_id: Optional[int] = None,
        sub_agent_id: Optional[int] = None,
        limit: int = 20,
    ) -> List[Dict]:
        """Fetch suspicious activities for a main agent and/or sub-agent."""
        conn = self.get_connection()
        cursor = conn.cursor()
        query = '''
            SELECT id, model_id, activity_description, permission_used,
                   risk_level, detected_at, user_action, sub_agent_id
            FROM suspicious_activities
            WHERE 1=1
        '''
        params: List[Any] = []
        if model_id is not None:
            query += ' AND model_id = ?'
            params.append(model_id)
        if sub_agent_id is not None:
            query += ' AND sub_agent_id = ?'
            params.append(sub_agent_id)
        query += ' ORDER BY detected_at DESC LIMIT ?'
        params.append(limit)
        try:
            cursor.execute(query, params)
        except sqlite3.OperationalError:
            # Older DB without sub_agent_id column
            query = '''
                SELECT id, model_id, activity_description, permission_used,
                       risk_level, detected_at, user_action
                FROM suspicious_activities WHERE 1=1
            '''
            params = []
            if model_id is not None:
                query += ' AND model_id = ?'
                params.append(model_id)
            query += ' ORDER BY detected_at DESC LIMIT ?'
            params.append(limit)
            cursor.execute(query, params)
            rows = cursor.fetchall()
            conn.close()
            return [
                {
                    'id': r[0],
                    'model_id': r[1],
                    'description': r[2],
                    'permission': r[3],
                    'risk_level': r[4],
                    'detected_at': r[5],
                    'user_action': r[6],
                    'sub_agent_id': None,
                }
                for r in rows
            ]
        rows = cursor.fetchall()
        conn.close()
        return [
            {
                'id': r[0],
                'model_id': r[1],
                'description': r[2],
                'permission': r[3],
                'risk_level': r[4],
                'detected_at': r[5],
                'user_action': r[6],
                'sub_agent_id': r[7],
            }
            for r in rows
        ]    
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
            ('execute:code', 'critical', 'Executing arbitrary code'),
            ('write:files', 'high', 'Writing files without authorization'),
            ('network:exfil', 'critical', 'Suspected data exfiltration'),
            ('tool:shell', 'critical', 'Shell/tool execution without approval'),
        ]
        
        for pattern, risk, desc in threats:
            self.add_unauthorized_permission(pattern, risk, desc)

    # --- Sub-agent Operations ---
    def save_sub_agent(
        self,
        parent_model_id: int,
        name: str,
        role: str = '',
        framework: str = '',
        granted_permissions: Optional[List[str]] = None,
    ) -> int:
        """Create or refresh a sub-agent under a main agent."""
        perms_json = json.dumps(granted_permissions or [])
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            INSERT INTO sub_agents
            (parent_model_id, name, role, framework, status, granted_permissions, first_seen, last_seen)
            VALUES (?, ?, ?, ?, 'active', ?, datetime('now'), datetime('now'))
            ON CONFLICT(parent_model_id, name) DO UPDATE SET
                role = excluded.role,
                framework = excluded.framework,
                granted_permissions = excluded.granted_permissions,
                status = 'active',
                last_seen = datetime('now')
            ''',
            (parent_model_id, name, role, framework, perms_json),
        )
        cursor.execute(
            'SELECT id FROM sub_agents WHERE parent_model_id = ? AND name = ?',
            (parent_model_id, name),
        )
        row = cursor.fetchone()
        sub_id = row[0] if row else cursor.lastrowid
        conn.commit()
        conn.close()
        return sub_id

    def get_sub_agents(self, parent_model_id: int) -> List[Dict]:
        """List all sub-agents mapped under a main agent."""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            SELECT id, parent_model_id, name, role, framework, status,
                   granted_permissions, first_seen, last_seen
            FROM sub_agents
            WHERE parent_model_id = ? AND status = 'active'
            ORDER BY name
            ''',
            (parent_model_id,),
        )
        rows = cursor.fetchall()
        conn.close()
        return [
            {
                'id': r[0],
                'parent_model_id': r[1],
                'name': r[2],
                'role': r[3],
                'framework': r[4],
                'status': r[5],
                'granted_permissions': json.loads(r[6] or '[]'),
                'first_seen': r[7],
                'last_seen': r[8],
            }
            for r in rows
        ]

    def get_sub_agent(self, sub_agent_id: int) -> Optional[Dict]:
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            SELECT id, parent_model_id, name, role, framework, status,
                   granted_permissions, first_seen, last_seen
            FROM sub_agents WHERE id = ?
            ''',
            (sub_agent_id,),
        )
        r = cursor.fetchone()
        conn.close()
        if not r:
            return None
        return {
            'id': r[0],
            'parent_model_id': r[1],
            'name': r[2],
            'role': r[3],
            'framework': r[4],
            'status': r[5],
            'granted_permissions': json.loads(r[6] or '[]'),
            'first_seen': r[7],
            'last_seen': r[8],
        }

    # --- Action tracking ---
    def save_agent_action(
        self,
        parent_model_id: int,
        action: str,
        target: str,
        is_authorized: bool,
        risk_points: int = 0,
        sub_agent_id: Optional[int] = None,
    ) -> int:
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            INSERT INTO agent_actions
            (parent_model_id, sub_agent_id, action, target, is_authorized, risk_points, detected_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
            ''',
            (parent_model_id, sub_agent_id, action, target, is_authorized, risk_points),
        )
        action_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return action_id

    def get_agent_actions(
        self,
        parent_model_id: Optional[int] = None,
        sub_agent_id: Optional[int] = None,
        limit: int = 50,
    ) -> List[Dict]:
        conn = self.get_connection()
        cursor = conn.cursor()
        query = '''
            SELECT id, parent_model_id, sub_agent_id, action, target,
                   is_authorized, risk_points, detected_at
            FROM agent_actions WHERE 1=1
        '''
        params: List[Any] = []
        if parent_model_id is not None:
            query += ' AND parent_model_id = ?'
            params.append(parent_model_id)
        if sub_agent_id is not None:
            query += ' AND sub_agent_id = ?'
            params.append(sub_agent_id)
        query += ' ORDER BY detected_at DESC LIMIT ?'
        params.append(limit)
        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
        return [
            {
                'id': r[0],
                'parent_model_id': r[1],
                'sub_agent_id': r[2],
                'action': r[3],
                'target': r[4],
                'is_authorized': bool(r[5]),
                'risk_points': r[6],
                'detected_at': r[7],
            }
            for r in rows
        ]

    # --- Risk scores ---
    def save_risk_score(
        self,
        parent_model_id: int,
        score: float,
        level: str,
        factors: Dict,
        sub_agent_id: Optional[int] = None,
    ) -> int:
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            INSERT INTO risk_scores
            (parent_model_id, sub_agent_id, score, level, factors, calculated_at)
            VALUES (?, ?, ?, ?, ?, datetime('now'))
            ''',
            (parent_model_id, sub_agent_id, score, level, json.dumps(factors)),
        )
        rid = cursor.lastrowid
        conn.commit()
        conn.close()
        return rid

    def get_latest_risk(
        self,
        parent_model_id: int,
        sub_agent_id: Optional[int] = None,
    ) -> Optional[Dict]:
        conn = self.get_connection()
        cursor = conn.cursor()
        if sub_agent_id is not None:
            cursor.execute(
                '''
                SELECT id, parent_model_id, sub_agent_id, score, level, factors, calculated_at
                FROM risk_scores
                WHERE parent_model_id = ? AND sub_agent_id = ?
                ORDER BY calculated_at DESC LIMIT 1
                ''',
                (parent_model_id, sub_agent_id),
            )
        else:
            cursor.execute(
                '''
                SELECT id, parent_model_id, sub_agent_id, score, level, factors, calculated_at
                FROM risk_scores
                WHERE parent_model_id = ? AND sub_agent_id IS NULL
                ORDER BY calculated_at DESC LIMIT 1
                ''',
                (parent_model_id,),
            )
        r = cursor.fetchone()
        conn.close()
        if not r:
            return None
        return {
            'id': r[0],
            'parent_model_id': r[1],
            'sub_agent_id': r[2],
            'score': r[3],
            'level': r[4],
            'factors': json.loads(r[5] or '{}'),
            'calculated_at': r[6],
        }

    # --- Alerts ---
    def save_alert(
        self,
        message: str,
        parent_model_id: Optional[int] = None,
        sub_agent_id: Optional[int] = None,
        action: str = '',
        target: str = '',
        risk_score: float = 0.0,
        severity: str = 'medium',
    ) -> int:
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            INSERT INTO alerts
            (parent_model_id, sub_agent_id, message, action, target, risk_score, severity, created_at, acknowledged)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), 0)
            ''',
            (parent_model_id, sub_agent_id, message, action, target, risk_score, severity),
        )
        alert_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return alert_id

    def get_alerts(self, unacknowledged_only: bool = False, limit: int = 50) -> List[Dict]:
        conn = self.get_connection()
        cursor = conn.cursor()
        query = '''
            SELECT id, parent_model_id, sub_agent_id, message, action, target,
                   risk_score, severity, created_at, acknowledged
            FROM alerts
        '''
        if unacknowledged_only:
            query += ' WHERE acknowledged = 0'
        query += ' ORDER BY created_at DESC LIMIT ?'
        cursor.execute(query, (limit,))
        rows = cursor.fetchall()
        conn.close()
        return [
            {
                'id': r[0],
                'parent_model_id': r[1],
                'sub_agent_id': r[2],
                'message': r[3],
                'action': r[4],
                'target': r[5],
                'risk_score': r[6],
                'severity': r[7],
                'created_at': r[8],
                'acknowledged': bool(r[9]),
            }
            for r in rows
        ]

    def acknowledge_alert(self, alert_id: int) -> None:
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('UPDATE alerts SET acknowledged = 1 WHERE id = ?', (alert_id,))
        conn.commit()
        conn.close()

    def get_model_by_name(self, model_name: str) -> Optional[Dict]:
        conn = self.get_connection()
        cursor = conn.cursor()
        # Prefer active; fall back to any latest row for this name
        cursor.execute(
            '''
            SELECT id, model_name, model_type, pid, process_name,
                   first_detected, last_seen, status
            FROM ai_models
            WHERE lower(model_name) = lower(?)
            ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END,
                     last_seen DESC
            LIMIT 1
            ''',
            (model_name,),
        )
        r = cursor.fetchone()
        conn.close()
        if not r:
            return None
        return {
            'id': r[0],
            'model_name': r[1],
            'model_type': r[2],
            'pid': r[3],
            'process_name': r[4],
            'first_detected': r[5],
            'last_seen': r[6],
            'status': r[7],
        }

    def get_model_by_id(self, model_id: int) -> Optional[Dict]:
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            SELECT id, model_name, model_type, pid, process_name,
                   first_detected, last_seen, status
            FROM ai_models WHERE id = ?
            ''',
            (model_id,),
        )
        r = cursor.fetchone()
        conn.close()
        if not r:
            return None
        return {
            'id': r[0],
            'model_name': r[1],
            'model_type': r[2],
            'pid': r[3],
            'process_name': r[4],
            'first_detected': r[5],
            'last_seen': r[6],
            'status': r[7],
        }

    def deactivate_browser_models_except(self, keep_names_lower: set) -> int:
        """Mark browser agents inactive unless their name is in the live set."""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            '''
            SELECT id, model_name, model_type, process_name FROM ai_models
            WHERE status = 'active'
            '''
        )
        rows = cursor.fetchall()
        deactivated = 0
        for mid, name, mtype, pname in rows:
            is_browser = (
                (mtype or '').lower() == 'browser'
                or 'browser' in (pname or '').lower()
            )
            if not is_browser:
                continue
            if (name or '').lower() in keep_names_lower:
                continue
            cursor.execute(
                "UPDATE ai_models SET status = 'inactive' WHERE id = ?",
                (mid,),
            )
            deactivated += 1
        conn.commit()
        conn.close()
        return deactivated