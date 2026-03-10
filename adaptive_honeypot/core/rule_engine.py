import re
import time
from typing import List, Dict, Callable
from .session import Session
from .logger import logger
from .alerting import alert_dispatcher

class Rule:
    def __init__(self, name: str, condition: Callable[[Session], bool], action: Callable[[Session], None], description: str = ""):
        self.name = name
        self.condition = condition
        self.action = action
        self.description = description

class RuleEngine:
    """Evaluates behavioral rules against active sessions."""
    
    def __init__(self):
        self.rules: List[Rule] = []
        self._register_default_rules()

    def add_rule(self, rule: Rule):
        self.rules.append(rule)

    def evaluate(self, session: Session):
        """Evaluate all rules against the current session state."""
        for rule in self.rules:
            try:
                if rule.condition(session):
                    logger.debug(f"Rule '{rule.name}' triggered for session {session.session_id}")
                    rule.action(session)
            except Exception as e:
                logger.error(f"Error evaluating rule '{rule.name}': {e}")

    def _register_default_rules(self):
        # Rule 1: Scanner Detection (Low interaction time, no commands auth attempts)
        def scanner_condition(session: Session) -> bool:
            return (time.time() - session.start_time < 3.0) and len(session.command_history) == 0 and session.auth_attempts == 0

        def scanner_action(session: Session):
            if session.interaction_level == 0 and "scanner" not in session.detected_tools:
                session.add_detected_tool("scanner")
                # Wait before escalating to tarpit or similar mechanism

        self.add_rule(Rule("detect_scanner", scanner_condition, scanner_action))

        # Rule 2: Brute Force Detection
        def brute_force_condition(session: Session) -> bool:
            return session.auth_attempts > 4

        def brute_force_action(session: Session):
            if session.interaction_level < 1:
                session.set_interaction_level(1)
                session.add_detected_tool("brute_forcer")

        self.add_rule(Rule("detect_brute_force", brute_force_condition, brute_force_action))

        # Rule 3: Exploitation Behavior Detection Let's look for wget/curl
        def exploit_condition(session: Session) -> bool:
            suspicious_cmds = ["wget", "curl", "python -c", "nc -e", "bash -i"]
            for cmd in session.command_history:
                for s_cmd in suspicious_cmds:
                    if s_cmd in cmd:
                        return True
            return False

        def exploit_action(session: Session):
            if session.interaction_level < 3:
                session.set_interaction_level(3)
                session.add_detected_tool("exploit_script")
                alert_dispatcher.send_alert(
                    title="⚠️ High-Interaction Event Triggered",
                    description=f"Session `{session.session_id}` from **{session.source_ip}** reached level 3 (Exploitation).\n\n**Tool**: `exploit_script`\n**Service**: `{session.service_type}`"
                )

        self.add_rule(Rule("detect_exploitation", exploit_condition, exploit_action))

        # Rule 4: Aggressive HTTP Scanning Detection
        def http_scanner_condition(session: Session) -> bool:
            return session.service_type == "HTTP" and len(session.command_history) >= 15

        def http_scanner_action(session: Session):
            session.state["tarpit_active"] = True
            if "aggressive_scanner" not in session.detected_tools:
                session.add_detected_tool("aggressive_scanner")
                session.set_interaction_level(1)
                session.logger.warning("Detected aggressive HTTP scanning. Enabling Tarpit.")

        self.add_rule(Rule("detect_http_scanner", http_scanner_condition, http_scanner_action))

# Global rule engine instance
rule_engine = RuleEngine()
