import docker
import time
from typing import Optional, Tuple
from .logger import logger
from .config import config

class DockerManager:
    def __init__(self):
        try:
            self.client = docker.from_env()
            self.available = True
            logger.info("Docker SDK initialized successfully.")
            self._ensure_image("ubuntu:20.04") # Pull a base image that has standard utilities
        except Exception as e:
            self.available = False
            logger.error(f"Failed to initialize Docker SDK: {e}. Container handoff will be disabled.")
            
    def _ensure_image(self, image_name: str):
        if not self.available: return
        try:
            self.client.images.get(image_name)
        except docker.errors.ImageNotFound:
            logger.info(f"Pulling Docker image {image_name}...")
            self.client.images.pull(image_name)
            logger.info(f"Image {image_name} downloaded.")

    def create_sandbox(self, session_id: str) -> Optional[str]:
        """Creates a detached, interactive container for the session."""
        if not self.available: return None
        
        container_name = f"honeypot_sandbox_{session_id}"
        logger.info(f"Creating Docker sandbox: {container_name}")
        
        try:
            container = self.client.containers.run(
                "ubuntu:20.04",
                name=container_name,
                # Run an infinite loop to keep the container alive until we are done
                command="tail -f /dev/null", 
                detach=True,
                network_mode="none", # Disconnect from the internet to prevent malicious lateral movement
                mem_limit="128m",    # Restrict resources
                cpu_period=100000,
                cpu_quota=20000,     # Max 20% CPU
                auto_remove=True     # Clean up when stopped
            )
            
            # Seed the container with juicy fake files
            self._seed_container(container)
            
            return container.id
        except Exception as e:
            logger.error(f"Failed to create Docker sandbox {container_name}: {e}")
            return None

    def _seed_container(self, container):
        """Injects fake files and directories into the container to entice the attacker."""
        try:
            # Create a fake shadow file backup
            container.exec_run(cmd=["/bin/bash", "-c", "echo 'root:$6$rounds=100000$saltsalt$fakehash:19248:0:99999:7:::' > /etc/shadow.bak"])
            
            # Create a fake bash history
            container.exec_run(cmd=["/bin/bash", "-c", "echo 'mysql -u root -p password123' > /root/.bash_history"])
            container.exec_run(cmd=["/bin/bash", "-c", "echo 'ssh user@10.0.0.52' >> /root/.bash_history"])
            
            # Fake AWS credentials
            container.exec_run(cmd=["/bin/bash", "-c", "mkdir -p /root/.aws"])
            aws_creds = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            container.exec_run(cmd=["/bin/bash", "-c", f"echo '{aws_creds}' > /root/.aws/credentials"])
            
            # Fake web config
            container.exec_run(cmd=["/bin/bash", "-c", "mkdir -p /var/www/html"])
            config_php = "<?php\n$db_host = 'localhost';\n$db_user = 'admin';\n$db_pass = 'SuperSecretDBPass';\n?>"
            container.exec_run(cmd=["/bin/bash", "-c", f"echo \"{config_php}\" > /var/www/html/config.php"])
            
            logger.debug(f"Container {container.name} seeded with fake files.")
        except Exception as e:
            logger.error(f"Failed to seed container {container.name}: {e}")

    def execute_command(self, container_id: str, command: str) -> Tuple[int, bytes]:
        """Executes a single command inside the container and returns exit code and output."""
        if not self.available: return -1, b""
        
        try:
            container = self.client.containers.get(container_id)
            # Use docker exec to run the command. 
            # In a real high-interaction honeypot, we might bind a full TTY bash session, 
            # but executing line-by-line is simpler for this prototype and maintains the connection.
            exit_code, output = container.exec_run(
                cmd=["/bin/bash", "-c", command],
                user="root",
                workdir="/root"
            )
            return exit_code, output
        except Exception as e:
            logger.error(f"Failed to execute command in container {container_id}: {e}")
            return -1, str(e).encode('utf-8')

    def destroy_sandbox(self, container_id: str):
        """Forces container stoppage and cleanup."""
        if not self.available: return
        
        try:
            container = self.client.containers.get(container_id)
            container.stop(timeout=1)
            logger.info(f"Destroyed sandbox {container_id}")
        except docker.errors.NotFound:
            pass # Already gone
        except Exception as e:
            logger.error(f"Error destroying sandbox {container_id}: {e}")

# Global instance
docker_manager = DockerManager()
