from typing import Dict, Any, Tuple

class FakeFileSystem:
    def __init__(self):
        # A simple nested dictionary tree representing a Linux filesystem
        self.root = {
            "home": {
                "admin": {
                    "secrets.txt": "db_password=root123\ninternal_api=10.10.4.12\n",
                    ".bash_history": "ls\ncd /var/www/html\nnano config.php\n"
                },
                "dev": {
                    "TODO.txt": "1. Fix the backup script\n2. Update SSH keys\n"
                }
            },
            "etc": {
                "passwd": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:admin,,,:/home/admin:/bin/bash\n",
                "shadow": "root:$6$vRx/y7$JdG...Oq/:18755:0:99999:7:::\n" # Snippet
            },
            "var": {
                "log": {
                    "auth.log": "Sep 14 10:22:11 server sshd[1234]: Accepted password for admin\n",
                    "syslog": ""
                },
                "www": {
                    "html": {
                        "index.html": "<html><body>Default Page</body></html>\n"
                    }
                }
            },
            "scripts": {
                "backup.sh": "#!/bin/bash\ntar -czvf /backups/site.tar.gz /var/www/html/\n"
            },
            "backups": {}
        }
        
    def _get_node(self, path: str) -> Tuple[Any, str]:
        """Navigate to a specific path and return the node and its name."""
        if path == "/":
            return self.root, ""
            
        parts = [p for p in path.split("/") if p]
        current = self.root
        
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None, part
        return current, parts[-1] if parts else ""

    def list_dir(self, path: str) -> list:
        node, _ = self._get_node(path)
        if isinstance(node, dict):
            return list(node.keys())
        return []

    def read_file(self, path: str) -> str:
        node, _ = self._get_node(path)
        if isinstance(node, str):
            return node
        return ""

    def is_dir(self, path: str) -> bool:
        node, _ = self._get_node(path)
        return isinstance(node, dict)
        
    def is_file(self, path: str) -> bool:
        node, _ = self._get_node(path)
        return isinstance(node, str)

fake_fs = FakeFileSystem()
