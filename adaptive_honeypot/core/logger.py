import sys
import os
from loguru import logger

# Remove default handler
logger.remove()

# Add console handler for generic output
logger.add(
    sys.stdout,
    format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
    level="INFO"
)

# Add JSON handlers for structured logging
os.makedirs("logs/sessions", exist_ok=True)
os.makedirs("logs/events", exist_ok=True)
os.makedirs("logs/commands", exist_ok=True)
os.makedirs("logs/vulnerabilities", exist_ok=True)

logger.add(
    "logs/events/system.log",
    rotation="10 MB",
    retention="10 days",
    level="INFO",
    serialize=True,
    filter=lambda record: "session_id" not in record["extra"]
)

# Specialized loggers that filter by context
def session_filter(record):
    return "session_id" in record["extra"] and "command" not in record["extra"] and "vulnerability" not in record["extra"]

def command_filter(record):
    return "command" in record["extra"]

def vulnerability_filter(record):
    return "vulnerability" in record["extra"]

logger.add("logs/sessions/sessions.json", serialize=True, filter=session_filter)
logger.add("logs/commands/commands.json", serialize=True, filter=command_filter)
logger.add("logs/vulnerabilities/vulns.json", serialize=True, filter=vulnerability_filter)

def get_session_logger(session_id: str, source_ip: str):
    """Returns a logger bound to a specific session."""
    return logger.bind(session_id=session_id, source_ip=source_ip)
