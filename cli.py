#!/usr/bin/env python3
import argparse
import asyncio
import signal
import sys
import os
from adaptive_honeypot.core.config import config
from adaptive_honeypot.core.logger import logger
from adaptive_honeypot.services.ssh_service import SSHService
from adaptive_honeypot.services.ftp_service import FTPService
from adaptive_honeypot.services.http_service import HTTPService

services_running = []

async def start_services():
    host = "0.0.0.0"
    
    if config.get("services.ssh", True):
        port = config.get("ports.ssh", 2222)
        ssh_svc = SSHService(host, port)
        ssh_svc.start()
        services_running.append(ssh_svc)
        
    if config.get("services.ftp", True):
        port = config.get("ports.ftp", 2121)
        ftp_svc = FTPService(host, port)
        ftp_svc.start()
        services_running.append(ftp_svc)
        
    if config.get("services.http", True):
        port = config.get("ports.http", 8080)
        http_svc = HTTPService(host, port)
        await http_svc.start()
        services_running.append(http_svc)

async def stop_services():
    logger.info("Stopping all services...")
    for svc in services_running:
        if isinstance(svc, HTTPService):
            await svc.stop()
        else:
            svc.stop()
    logger.info("All services stopped.")

def handle_sigint(sig, frame):
    # Setup asyncio event to stop main loop
    asyncio.create_task(shutdown())

async def shutdown():
    await stop_services()
    asyncio.get_event_loop().stop()

def get_pid():
    pid_file = "/tmp/adaptive_honeypot.pid"
    if os.path.exists(pid_file):
        with open(pid_file, 'r') as f:
            return int(f.read().strip())
    return None

def write_pid(pid):
    with open("/tmp/adaptive_honeypot.pid", 'w') as f:
        f.write(str(pid))

def remove_pid():
    if os.path.exists("/tmp/adaptive_honeypot.pid"):
        os.remove("/tmp/adaptive_honeypot.pid")

def honeypot_start():
    if get_pid():
        print("Honeypot is already running.")
        sys.exit(1)
        
    # We will run this in foreground for testing, but in a real scenario we could daemonize.
    print("Starting Adaptive Honeypot Framework...")
    write_pid(os.getpid())
    
    loop = asyncio.get_event_loop()
    signal.signal(signal.SIGINT, handle_sigint)
    signal.signal(signal.SIGTERM, handle_sigint)
    
    try:
        loop.run_until_complete(start_services())
        # Keep running
        loop.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        remove_pid()

def honeypot_stop():
    pid = get_pid()
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
            print("Stop signal sent to Honeypot.")
        except ProcessLookupError:
            print("Failed to stop: Process not found.")
            remove_pid()
    else:
        print("Honeypot is not running.")

def honeypot_status():
    pid = get_pid()
    if pid:
        try:
            os.kill(pid, 0)
            print(f"Honeypot is running (PID: {pid})")
        except ProcessLookupError:
            print("Honeypot is not running (stale PID file).")
            remove_pid()
    else:
        print("Honeypot is not running.")

def main():
    parser = argparse.ArgumentParser(description="Adaptive Honeypot Framework CLI")
    subparsers = parser.add_subparsers(dest="command")
    
    subparsers.add_parser("start", help="Start the honeypot daemon")
    subparsers.add_parser("stop", help="Stop the honeypot daemon")
    subparsers.add_parser("status", help="Check honeypot status")
    
    args = parser.parse_args()
    
    if args.command == "start":
        honeypot_start()
    elif args.command == "stop":
        honeypot_stop()
    elif args.command == "status":
        honeypot_status()
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
