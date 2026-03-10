import requests
import hashlib
import os
from .logger import logger
from .config import config

class ThreatIntelAPI:
    def __init__(self):
        self.api_key = config.get("threat_intel", {}).get("virustotal_api_key", "")
        self.enabled = bool(self.api_key)

    def analyze_file(self, filepath: str, session_id: str):
        if not self.enabled:
            return

        if not os.path.exists(filepath):
            logger.error(f"Cannot analyze missing file: {filepath}")
            return
            
        try:
            with open(filepath, "rb") as f:
                content = f.read()
            
            file_hash = hashlib.sha256(content).hexdigest()
            logger.info(f"Analyzing {filepath} (SHA256: {file_hash}) for session {session_id}")
            
            headers = {"x-apikey": self.api_key}
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            
            response = requests.get(url, headers=headers)
            
            if response.status_code == 200:
                data = response.json()
                stats = data["data"]["attributes"]["last_analysis_stats"]
                malicious = stats.get("malicious", 0)
                
                if malicious > 0:
                    threat_label = data["data"]["attributes"].get("popular_threat_classification", {}).get("suggested_threat_label", "Unknown Malware")
                    logger.warning(
                        f"Malware Detected! Hash: {file_hash} | Threat: {threat_label} | Flagged by {malicious} vendors",
                        session_id=session_id,
                        file_hash=file_hash,
                        vt_malicious_count=malicious,
                        vt_threat_label=threat_label
                    )
                else:
                    logger.info(f"File {file_hash} is clean according to VT.", session_id=session_id, file_hash=file_hash)
            elif response.status_code == 404:
                logger.info(f"File {file_hash} not found on VT. Upload analysis not implemented in MVP.", session_id=session_id, file_hash=file_hash)
            else:
                logger.error(f"VT API Error: {response.status_code} - {response.text}")
                
        except Exception as e:
            logger.error(f"Error analyzing malware: {e}")

threat_analyzer = ThreatIntelAPI()
