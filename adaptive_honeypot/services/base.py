import asyncio
from typing import Optional

class BaseService:
    """Base interface for all honeypot service emulators."""
    
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.server: Optional[asyncio.AbstractServer] = None
        
    async def start(self):
        """Start the service asynchronously."""
        raise NotImplementedError("Service must implement start()")
        
    async def stop(self):
        """Stop the service asynchronously."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()
