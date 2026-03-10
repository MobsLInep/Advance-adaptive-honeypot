import os
import aiohttp
from aiohttp import web
from ..core.session import session_manager
from ..core.rule_engine import rule_engine
from ..core.logger import logger
from ..deception.filesystem import fake_fs
from ..core.network_trust import trust_engine
from ..core.config import config
import aiofiles

class HTTPService:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.app = web.Application()
        self.runner = None
        self.site = None
        self._setup_routes()

    def _setup_routes(self):
        self.app.router.add_get('/', self.handle_index)
        self.app.router.add_get('/login', self.handle_login)
        self.app.router.add_post('/login', self.handle_login_post)
        self.app.router.add_get('/admin', self.handle_admin)
        self.app.router.add_get('/dashboard', self.handle_dashboard)
        self.app.router.add_post('/upload', self.handle_upload)

        # Middleware for Tarpit handling
        self.app.middlewares.append(self.tarpit_middleware)
        
        # Phase 6: Trusted Network Bypass Middleware
        self.app.middlewares.append(self.proxy_middleware)

        # Catch-all for scanning
        self.app.router.add_route('*', '/{tail:.*}', self.handle_catchall)

    @web.middleware
    async def proxy_middleware(self, request, handler):
        # Extract real IP if behind Ngrok or another proxy
        forwarded = request.headers.get("X-Forwarded-For")
        source_ip = forwarded.split(',')[0].strip() if forwarded else request.remote
        
        # Special case for Ngrok demonstration:
        # If the user accesses the Ngrok URL but includes a special header "X-Bypass-Network: True",
        # or if the source IP is exactly 127.0.0.1 (local curl), we treat it as trusted.
        is_ngrok_bypass = request.headers.get("X-Bypass-Network") == "True"
        
        if trust_engine.is_trusted(source_ip) or is_ngrok_bypass:
            logger.info(f"Trust Engine: Proxied HTTP request from {source_ip} to real server")
            real_port = config.get("trusted_bypass.real_ports.http", 80)
            target_url = f"http://127.0.0.1:{real_port}{request.path_qs}"
            
            try:
                async with aiohttp.ClientSession() as session:
                    # Forward request headers
                    headers = dict(request.headers)
                    headers.pop('Host', None) # Allow client session to set Host automatically
                    
                    data = await request.read()
                    
                    async with session.request(request.method, target_url, headers=headers, data=data, allow_redirects=False) as resp:
                        # Forward response headers
                        resp_headers = dict(resp.headers)
                        # Remove aiohttp chunked encoding headers so web.Response can set them correctly
                        resp_headers.pop('Transfer-Encoding', None)
                        resp_headers.pop('Content-Encoding', None) 
                        
                        body = await resp.read()
                        return web.Response(body=body, status=resp.status, headers=resp_headers)
            except Exception as e:
                logger.error(f"Failed to reverse proxy HTTP to {real_port}: {e}")
                return web.Response(status=502, text="Bad Gateway (Honeypot Proxy Error)")
                
        # If not trusted, continue to honeypot handlers
        return await handler(request)
        
    @web.middleware
    async def tarpit_middleware(self, request, handler):
        session = await self._track_request(request)
        request["session"] = session
        
        if session.state.get("tarpit_active", False):
            # Tarpit defense: send headers and body extremely slowly
            import asyncio
            response = web.StreamResponse(status=200, reason='OK')
            response.headers['Content-Type'] = 'text/html'
            response.headers['Server'] = 'Apache/2.4.41 (Ubuntu)'
            
            # Start streaming response
            await response.prepare(request)
            
            try:
                # Send fake data very slowly (1 byte every 2 seconds)
                payload = b"<html><body><h1>Service Unavailable</h1><p>Please wait...</p></body></html>"
                for byte in payload:
                    await response.write(bytes([byte]))
                    await asyncio.sleep(2)
                return response
            except Exception as e:
                # Client probably disconnected, which is what we want
                return response

        # Normal execution
        return await handler(request)

    async def _track_request(self, request: web.Request):
        forwarded = request.headers.get("X-Forwarded-For")
        source_ip = forwarded.split(',')[0].strip() if forwarded else request.remote
        # The session ID logic for HTTP is tricky because it's stateless.
        # We will map by IP (simple approach for MVP).
        # Find existing active session for this IP and Service
        active_session = None
        for s in session_manager.active_sessions.values():
            if s.source_ip == source_ip and s.service_type == "HTTP":
                active_session = s
                break
                
        if not active_session:
            active_session = session_manager.create_session(source_ip, "HTTP")
            
        cmd = f"{request.method} {request.path}"
        active_session.add_command(cmd)
        
        user_agent = request.headers.get("User-Agent", "")
        if any(tool in user_agent.lower() for tool in ["nmap", "masscan", "zgrab", "nikto", "sqlmap"]):
            active_session.add_detected_tool("http_scanner")
            
        rule_engine.evaluate(active_session)
        return active_session

    async def handle_index(self, request: web.Request):
        session = request.get("session")
        html = fake_fs.read_file("/var/www/html/index.html")
        return web.Response(text=html or "<html><body>It works!</body></html>", content_type='text/html')

    async def handle_login(self, request: web.Request):
        session = request.get("session")
        html = """
        <html><body>
        <h2>Admin Login</h2>
        <form method="POST" action="/login">
            Username: <input type="text" name="username"><br>
            Password: <input type="password" name="password"><br>
            <input type="submit" value="Login">
        </form>
        </body></html>
        """
        return web.Response(text=html, content_type='text/html')

    async def handle_login_post(self, request: web.Request):
        session = request.get("session")
        data = await request.post()
        username = data.get('username')
        password = data.get('password')
        
        success = (username == 'admin' and password == 'admin')
        session.log_auth_attempt(username, password, success)
        
        if success or session.interaction_level >= 1:
            return web.Response(text="<html><body>Welcome Admin! <a href='/dashboard'>Dashboard</a></body></html>", content_type='text/html')
        else:
            return web.Response(text="<html><body>Invalid credentials. <a href='/login'>Try again</a></body></html>", status=401, content_type='text/html')

    async def handle_admin(self, request: web.Request):
        session = request.get("session")
        if session.interaction_level >= 2:
            return web.Response(text="<html><body>Admin Panel. <a href='/upload'>Upload File</a></body></html>", content_type='text/html')
        return web.Response(text="403 Forbidden", status=403)

    async def handle_dashboard(self, request: web.Request):
        session = request.get("session")
        return web.Response(text="<html><body>Dashboard Metrics...</body></html>", content_type='text/html')

    async def handle_upload(self, request: web.Request):
        session = request.get("session")
        session.trigger_vulnerability("web_upload")
        
        try:
            reader = await request.multipart()
            field = await reader.next()
            if field and field.filename:
                filename = field.filename
                dest = f"captures/malware/http_{session.session_id}_{filename}"
                
                size = 0
                async with aiofiles.open(dest, 'wb') as f:
                    while True:
                        chunk = await field.read_chunk()
                        if not chunk:
                            break
                        size += len(chunk)
                        await f.write(chunk)
                        
                session.add_command(f"Upload: {filename} ({size} bytes)")
                
                # Phase 5: Threat Intel Integration
                from ..core.threat_intel import threat_analyzer
                from ..core.alerting import alert_dispatcher
                import threading
                
                alert_dispatcher.send_alert(
                    title="🚨 Malware Captured (HTTP)",
                    description=f"Session `{session.session_id}` from **{session.source_ip}** uploaded a file via web shell.\n\n**File**: `{filename}` ({size} bytes)"
                )
                
                # Start background VT Analysis
                threading.Thread(target=threat_analyzer.analyze_file, args=(dest, session.session_id), daemon=True).start()
                
                logger.info(f"HTTP File uploaded: {filename} ({size} bytes)")
                return web.Response(text=f"File {filename} uploaded successfully.", content_type='text/html')
        except Exception as e:
            logger.error(f"Error handling upload: {e}")
            return web.Response(text="Upload failed.", status=500, content_type='text/html')

        return web.Response(text="Upload failed or not multipart.", status=400)

    async def handle_catchall(self, request: web.Request):
        session = request.get("session")
        if "/phpmyadmin" in request.path:
            session.trigger_vulnerability("fake_database_access")
            return web.Response(text="<html><body>phpMyAdmin Login</body></html>", content_type='text/html')
            
        return web.Response(text="404 Not Found", status=404)

    async def start(self):
        self.runner = web.AppRunner(self.app, access_log=None) # We use custom logging
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, self.host, self.port)
        await self.site.start()
        logger.info(f"Started HTTP emulator on {self.host}:{self.port}")

    async def stop(self):
        if self.runner:
            await self.runner.cleanup()
