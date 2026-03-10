import requests
from .logger import logger
from .config import config

class AlertDispatcher:
    def __init__(self):
        self.webhook_url = config.get("threat_intel", {}).get("webhook_url", "")
        self.enabled = bool(self.webhook_url)

    def send_alert(self, title: str, description: str, color: int = 16711680):
        if not self.enabled:
            return

        try:
            # Format assuming simple Discord webhook structure for MVP
            payload = {
                "embeds": [{
                    "title": title,
                    "description": description,
                    "color": color
                }]
            }
            response = requests.post(self.webhook_url, json=payload)
            if response.status_code not in (200, 204):
                logger.error(f"Failed to push alert: {response.status_code} - {response.text}")
            else:
                logger.info(f"Alert pushed: {title}")
        except Exception as e:
            logger.error(f"Webhook exception: {e}")

alert_dispatcher = AlertDispatcher()
