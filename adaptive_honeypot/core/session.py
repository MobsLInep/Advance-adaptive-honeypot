import uuid
import time
from typing import List, Dict, Any
from .logger import get_session_logger
from .config import config

class Session:
    """Tracks the state of a single attacker interaction."""

    def __init__(self, source_ip: str, service_type: str):
        self.session_id: str = f"S{uuid.uuid4().hex[:8].upper()}"
        self.source_ip: str = source_ip
        self.service_type: str = service_type
        self.start_time: float = time.time()
        self.last_activity: float = self.start_time
        
        self.command_history: List[str] = []
        self.interaction_level: int = 0  # 0: Recon, 1: Limited, 2: Full, 3: Vulnerable
        self.detected_tools: List[str] = []
        self.triggered_vulnerabilities: List[str] = []
        self.auth_attempts: int = 0
        
        # Meta dictionary for service-specific state (e.g., current directory for FTP/SSH)
        self.state: Dict[str, Any] = {}

        self.logger = get_session_logger(self.session_id, self.source_ip)
        self.logger.info(f"New session started for {service_type}", service=service_type)

    def update_activity(self):
        self.last_activity = time.time()

    def add_command(self, command: str):
        self.command_history.append(command)
        self.update_activity()
        self.logger.info(f"Command executed: {command}", command=command)

    def set_interaction_level(self, level: int):
        old_level = self.interaction_level
        if level > old_level:
            self.interaction_level = level
            self.logger.info(f"Interaction level escalated to {level}")

    def add_detected_tool(self, tool_name: str):
        if tool_name not in self.detected_tools:
            self.detected_tools.append(tool_name)
            self.logger.info(f"Detected tool: {tool_name}", tool=tool_name)

    def trigger_vulnerability(self, vuln_name: str):
        if vuln_name not in self.triggered_vulnerabilities:
            self.triggered_vulnerabilities.append(vuln_name)
            self.logger.info(f"Triggered vulnerability: {vuln_name}", vulnerability=vuln_name)

    def log_auth_attempt(self, username: str, password: str, success: bool):
        self.auth_attempts += 1
        self.update_activity()
        status = "Success" if success else "Failed"
        self.logger.info(f"Auth attempt: {username}:{password} [{status}]", auth=True, username=username, success=success)

    def close(self):
        duration = time.time() - self.start_time
        self.logger.info(f"Session closed. Duration: {duration:.2f}s", duration=duration, interaction_level=self.interaction_level)

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "source_ip": self.source_ip,
            "service": self.service_type,
            "start_time": self.start_time,
            "duration": time.time() - self.start_time,
            "interaction_level": self.interaction_level,
            "auth_attempts": self.auth_attempts,
            "commands": self.command_history,
            "detected_tools": self.detected_tools,
            "triggered_vulnerabilities": self.triggered_vulnerabilities
        }

class SessionManager:
    """Manages active honeypot sessions globally."""
    def __init__(self):
        self.active_sessions: Dict[str, Session] = {}

    def create_session(self, source_ip: str, service_type: str) -> Session:
        session = Session(source_ip, service_type)
        self.active_sessions[session.session_id] = session
        return session

    def get_session(self, session_id: str) -> Session:
        return self.active_sessions.get(session_id)

    def remove_session(self, session_id: str):
        if session_id in self.active_sessions:
            self.active_sessions[session_id].close()
            del self.active_sessions[session_id]

# Global session manager instance
session_manager = SessionManager()
