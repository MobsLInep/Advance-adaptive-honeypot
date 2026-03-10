import os
import threading
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
from ..core.session import session_manager
from ..core.rule_engine import rule_engine
from ..core.logger import logger
from ..deception.filesystem import fake_fs
from ..core.network_trust import trust_engine
from ..core.config import config
import socket

class HoneypotFTPHandler(FTPHandler):
    def on_connect(self):
        source_ip = self.remote_ip
        
        # Phase 6: Trusted Network Bypass
        if trust_engine.is_trusted(source_ip):
            logger.info(f"Trust Engine: Bypassing FTP honeypot for authorized IP {source_ip}")
            self._proxy_to_real_server()
            return
            
        self.session = session_manager.create_session(source_ip, "FTP")
        # Initialize a real temp directory for pyftpdlib to serve
        # since pyftpdlib expects a real filesystem
        self.real_fs_path = f"/tmp/ftp_honeypot_{self.session.session_id}"
        os.makedirs(self.real_fs_path, exist_ok=True)
        os.makedirs(f"{self.real_fs_path}/uploads", exist_ok=True)
        os.makedirs(f"{self.real_fs_path}/backups", exist_ok=True)
        os.makedirs(f"{self.real_fs_path}/config", exist_ok=True)
        logger.info(f"FTP connection from {source_ip}")

    def on_disconnect(self):
        # We don't delete the tmp files to keep the captures
        if hasattr(self, 'session'):
            session_manager.remove_session(self.session.session_id)
            logger.info(f"FTP connection closed for {self.remote_ip}")

    def on_login(self, username):
        self.session.log_auth_attempt(username, "login_attempt", success=True)
        rule_engine.evaluate(self.session)
        logger.info(f"FTP login successful: {username}")

    def on_login_failed(self, username, password):
        self.session.log_auth_attempt(username, password, success=False)
        rule_engine.evaluate(self.session)
        logger.info(f"FTP login failed: {username}")

    def on_file_received(self, file):
        # Trigger malware upload rule
        logger.info(f"FTP file received: {file}")
        self.session.add_command(f"STOR {file}")
        self.session.trigger_vulnerability("file_upload")
        rule_engine.evaluate(self.session)

        # Move to captures directory
        filename = os.path.basename(file)
        dest = f"captures/malware/ftp_{self.session.session_id}_{filename}"
        try:
            os.rename(file, dest)
            logger.info(f"Moved captured file to {dest}")
            
            # Phase 5: Threat Intel Integration
            from ..core.threat_intel import threat_analyzer
            from ..core.alerting import alert_dispatcher
            
            alert_dispatcher.send_alert(
                title="🚨 Malware Captured (FTP)",
                description=f"Session `{self.session.session_id}` from **{self.session.source_ip}** uploaded a file.\n\n**File**: `{filename}`"
            )
            
            # Start background VT Analysis
            threading.Thread(target=threat_analyzer.analyze_file, args=(dest, self.session.session_id), daemon=True).start()
            
        except Exception as e:
            logger.error(f"Failed to move captured file: {e}")

    def on_incomplete_file_received(self, file):
        import traceback
        logger.error(f"Incomplete file received: {file}")

    def on_file_sent(self, file):
        self.session.add_command(f"RETR {file}")
        rule_engine.evaluate(self.session)
        logger.info(f"FTP file sent: {file}")

    def _proxy_to_real_server(self):
        """Bridges the incoming control socket to the real local FTP server."""
        real_port = config.get("trusted_bypass.real_ports.ftp", 21)
        client = self.socket
        try:
            real_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            real_server.connect(("127.0.0.1", real_port))
            
            def forward(src, dst):
                try:
                    while True:
                        data = src.recv(4096)
                        if not data:
                            break
                        dst.sendall(data)
                except Exception:
                    pass
                finally:
                    try: src.shutdown(socket.SHUT_RDWR)
                    except Exception: pass
                    try: dst.shutdown(socket.SHUT_RDWR)
                    except Exception: pass
                    src.close()
                    dst.close()

            # Prevent pyftpdlib from handling this socket further
            self.close() 

            # Spawn bi-directional forwarding threads for the control channel
            threading.Thread(target=forward, args=(client, real_server), daemon=True).start()
            threading.Thread(target=forward, args=(real_server, client), daemon=True).start()
            
        except Exception as e:
            logger.error(f"Failed to proxy trusted FTP connection to port {real_port}: {e}")
            client.close()

class FTPService:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.server = None
        self.thread = None

    def start(self):
        # We need a shared authorizer mapped to local dummy dirs
        authorizer = DummyAuthorizer()
        
        # We will create a base temp directory for the server binding initially
        base_dir = "/tmp/ftp_honeypot_base"
        os.makedirs(base_dir, exist_ok=True)
        
        # Allow logins with any password for these users
        authorizer.add_user("admin", "admin", base_dir, perm="elradfmwMT")
        authorizer.add_user("ftp", "ftp", base_dir, perm="elradfmwMT")
        authorizer.add_anonymous(base_dir)

        # Bind the handler
        handler = HoneypotFTPHandler
        handler.authorizer = authorizer
        handler.banner = "vsFTPd 3.0.3"

        self.server = FTPServer((self.host, self.port), handler)
        
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"blocking": True}, daemon=True)
        self.thread.start()
        logger.info(f"Started FTP emulator on {self.host}:{self.port}")

    def stop(self):
        if self.server:
            self.server.close_all()
