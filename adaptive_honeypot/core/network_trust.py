import socket
import ipaddress
from .logger import logger
from .config import config

class NetworkTrustEngine:
    def __init__(self):
        self.enabled = config.get("trusted_bypass", {}).get("enabled", False)
        self.public_ip = None
        
        # Resolve our own public IP so we can unconditionally trust devices 
        # (like phones on our hotspot) that go out to the internet and come back through Ngrok
        try:
            import urllib.request
            with urllib.request.urlopen('https://api.ipify.org', timeout=2) as response:
                self.public_ip = response.read().decode('utf-8').strip()
                logger.info(f"Trust Engine initialized. Host Public IP: {self.public_ip}")
        except Exception as e:
            logger.warning(f"Trust Engine could not resolve host public IP. Network bypass for Ngrok might not work. Error: {e}")

    def is_trusted(self, client_ip: str) -> bool:
        """Checks if a given IP address belongs to the trusted local network."""
        if not self.enabled:
            return False
            
        # Intrinsically trust any connection sharing our exact public IP (Hotspot/Bluetooth sharing via Ngrok)
        if self.public_ip and client_ip == self.public_ip:
            logger.debug(f"IP {client_ip} perfectly matches host public IP. Trusting.")
            return True
            
        try:
            ip_obj = ipaddress.ip_address(client_ip)
            
            # Check explicitly defined trusted IPs in config
            configured_trusted = config.get("trusted_bypass", {}).get("trusted_ips", [])
            for trusted_cidr in configured_trusted:
                if ip_obj in ipaddress.ip_network(trusted_cidr, strict=False):
                    return True
                    
            # Automatically trust loopback and all private RFC1918 subnets (Hotspot, Wi-Fi, LAN locally)
            if ip_obj.is_loopback or ip_obj.is_private:
                return True
                
            return False
        except ValueError:
            logger.error(f"Invalid IP address format evaluated for trust: {client_ip}")
            return False

# Global trust engine instance
trust_engine = NetworkTrustEngine()
