import asyncio
import paramiko
from paramiko.transport import Transport
from paramiko.auth_handler import AuthHandler
from paramiko.server import ServerInterface
import socket
import threading
from typing import Optional, Tuple
from ..core.session import session_manager
from ..core.rule_engine import rule_engine
from ..core.logger import logger
from ..deception.filesystem import fake_fs
from ..core.docker_manager import docker_manager
from ..core.network_trust import trust_engine
from ..core.config import config

# Setting up a host key for Paramiko
HOST_KEY = paramiko.RSAKey.generate(2048)

class FakeSSHServer(ServerInterface):
    def __init__(self, source_ip: str):
        super().__init__()
        self.source_ip = source_ip
        self.session = session_manager.create_session(source_ip, "SSH")
        self.event = threading.Event()
        self._sandbox_lock = threading.Lock()

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        # We simulate authentication based on the auth attempt rule.
        # Accept authentication if rule engine escalates interaction.
        self.session.log_auth_attempt(username, password, success=False)
        rule_engine.evaluate(self.session)
        
        # In this High Interaction Phase 4, we accept any login after 1 failure, or explicitly root/admin
        if self.session.interaction_level >= 1 or (username == 'root' and password == 'admin'):
            self.session.log_auth_attempt(username, password, success=True)
            self.session.set_interaction_level(3) # Force high-interaction tracking explicitly
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED
        
    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True
        
    def check_channel_exec_request(self, channel, command):
        command_str = command.decode('utf-8')
        self.session.add_command(command_str)
        rule_engine.evaluate(self.session)
        
        # Execute in a separate thread so Paramiko can send the MSG_CHANNEL_SUCCESS first
        threading.Thread(target=self._run_exec, args=(channel, command_str)).start()
        return True

    def _run_exec(self, channel, command_str):
        self.handle_command(channel, command_str)
        channel.send_exit_status(0)
        channel.close()

    def get_allowed_auths(self, username):
        return 'password'

    def _handle_mock_command(self, channel, command_str: str):
        parts = command_str.strip().split()
        if not parts:
            return
            
        cmd = parts[0]
        args = parts[1:]
        
        cwd = self.session.state.get("cwd", "/home/admin")
        
        if cmd == "pwd":
            channel.send(f"{cwd}\r\n")
        elif cmd == "whoami":
            channel.send("root\r\n")
        elif cmd == "uname":
            channel.send("Linux server 5.15.0-generic #1 SMP x86_64 GNU/Linux\r\n")
        elif cmd == "ls":
            target_dir = cwd if not args else args[0]
            # Simple handling for absolute/relative args omitted for brevity
            files = fake_fs.list_dir(target_dir)
            if files:
                channel.send("  ".join(files) + "\r\n")
        elif cmd == "cat":
            if args:
                target_file = args[0]
                # very basic path resolution logic:
                target_path = target_file if target_file.startswith("/") else f"{cwd}/{target_file}"
                
                content = fake_fs.read_file(target_path)
                if content:
                    channel.send(content.replace("\n", "\r\n"))
                    if "secrets.txt" in target_path:
                        self.session.trigger_vulnerability("credential_leak")
                else:
                    channel.send(f"cat: {target_file}: No such file or directory\r\n")
        elif cmd == "cd":
            if args:
                new_dir = args[0]
                new_path = new_dir if new_dir.startswith("/") else f"{cwd}/{new_dir}"
                if fake_fs.is_dir(new_path):
                    self.session.state["cwd"] = new_path
                else:
                    channel.send(f"cd: {new_dir}: No such file or directory\r\n")
        else:
            channel.send(f"bash: {cmd}: command not found\r\n")

    def handle_command(self, channel, command_str: str):
        # Direct Docker OS Handoff (Phase 4 High Interaction)
        if docker_manager.available:
            with self._sandbox_lock:
                container_id = self.session.state.get("container_id")
                if not container_id:
                    # Spawn container first time
                    container_id = docker_manager.create_sandbox(self.session.session_id)
                    if container_id:
                        self.session.state["container_id"] = container_id
                    else:
                        channel.send("System Error: Virtual Environment Unavailable.\r\n")
                        return
                    
            container_id = self.session.state.get("container_id")
            if container_id:
                try:
                    exit_code, output = docker_manager.execute_command(container_id, command_str)
                    channel.send(output.decode('utf-8', errors='ignore').replace('\n', '\r\n'))
                except Exception as e:
                    logger.error(f"Error executing in container: {e}")
                return


class SSHService:
    """Emulates SSH over a given port."""
    
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.server_socket: Optional[socket.socket] = None
        self.running = False
        self.thread: Optional[threading.Thread] = None

    def start(self):
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(100)
        self.running = True
        logger.info(f"Started SSH emulator on {self.host}:{self.port}")
        
        self.thread = threading.Thread(target=self._accept_connections, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.server_socket:
            self.server_socket.close()

    def _accept_connections(self):
        while self.running:
            try:
                client, addr = self.server_socket.accept()
                threading.Thread(target=self._handle_client, args=(client, addr), daemon=True).start()
            except Exception as e:
                if self.running:
                    logger.error(f"SSH Accept error: {e}")

    def _handle_client(self, client: socket.socket, addr: Tuple[str, int]):
        source_ip = addr[0]
        
        # Check for PROXY protocol v1 header (used by Ngrok TCP tunnels) to get real IP
        # Format: PROXY TCP4 198.51.100.22 203.0.113.7 35646 80\r\n
        try:
            client.settimeout(0.5)
            # Peek first 5 bytes to see if it starts with "PROXY"
            peek_data = client.recv(5, socket.MSG_PEEK)
            if peek_data == b"PROXY":
                # Read until \n
                header_data = b""
                while not header_data.endswith(b"\n") and len(header_data) < 107:
                    char = client.recv(1)
                    if not char: break
                    header_data += char
                
                header_str = header_data.decode('utf-8').strip()
                if header_str.startswith("PROXY TCP4") or header_str.startswith("PROXY TCP6"):
                    parts = header_str.split(" ")
                    if len(parts) >= 3:
                        source_ip = parts[2]
                        logger.debug(f"PROXY Protocol resolved real TCP IP: {source_ip}")
            client.settimeout(None)
        except Exception as e:
            client.settimeout(None)
            pass

        # Phase 6: Trusted Network Bypass
        if trust_engine.is_trusted(source_ip):
            logger.info(f"Trust Engine: Bypassing SSH honeypot for authorized IP {source_ip}")
            self._proxy_to_real_server(client, source_ip)
            return
            
        try:
            transport = Transport(client)
            transport.add_server_key(HOST_KEY)
            server = FakeSSHServer(source_ip)
            
            try:
                transport.start_server(server=server)
            except paramiko.SSHException:
                transport.close()
                return

            channel = transport.accept(20)
            if channel is None:
                transport.close()
                return

            server.event.wait(10)
            if not server.event.is_set():
                transport.close()
                return
                
            # High-Interaction Phase 4 Pre-flight Container Spawning
            if docker_manager.available:
                container_id = docker_manager.create_sandbox(server.session.session_id)
                if container_id:
                    server.session.state["container_id"] = container_id
                    
            server.session.state["cwd"] = "/root"
            channel.send("Welcome to Ubuntu 22.04.1 LTS (GNU/Linux 5.15.0-generic x86_64)\r\n\r\n")
            
            # Interactive shell loop
            command_count = 0
            while self.running:
                channel.send(f"root@server:{server.session.state['cwd']}# ")
                cmd_buffer: str = ""
                char: str = ""
                
                while True:
                    char_bytes = channel.recv(1)
                    if not char_bytes:
                        break
                    
                    char = char_bytes.decode('utf-8', errors='ignore')
                    
                    if char == '\r':
                        channel.send('\r\n')
                        break
                    elif char == '\x03': # Ctrl+C
                        channel.send('^C\r\n')
                        cmd_buffer = ""
                        break
                    elif char == '\x04': # Ctrl+D
                        break
                    else:
                        cmd_buffer += char
                        channel.send(char)
                        
                if not char or char == '\x04':
                    break
                    
                if cmd_buffer.strip():
                    server.session.add_command(cmd_buffer)
                    rule_engine.evaluate(server.session)
                    
                    if "wget" in cmd_buffer or "curl" in cmd_buffer:
                        pass
                        
                    server.handle_command(channel, cmd_buffer)
                    
                    command_count += 1
                    if command_count >= 50:
                        channel.send("\r\nConnection to peer closed remotely.\r\n")
                        logger.warning(f"Session {server.session.session_id} exceeded 50 commands. Terminating.")
                        break

        except EOFError:
            pass
        except Exception as e:
            logger.debug(f"SSH client error from {source_ip}: {e}")
        finally:
            client.close()
            # Session closure is handled by the manager later or here
            container_id = server.session.state.get("container_id")
            if container_id:
                docker_manager.destroy_sandbox(container_id)
            session_manager.remove_session(server.session.session_id)

    def _proxy_to_real_server(self, client: socket.socket, source_ip: str):
        """Bridges the incoming socket to the real local SSH server."""
        real_port = config.get("trusted_bypass.real_ports.ssh", 22)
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

            # Spawn bi-directional forwarding threads
            threading.Thread(target=forward, args=(client, real_server), daemon=True).start()
            threading.Thread(target=forward, args=(real_server, client), daemon=True).start()
            
        except Exception as e:
            logger.error(f"Failed to proxy trusted SSH connection to port {real_port}: {e}")
            client.close()
