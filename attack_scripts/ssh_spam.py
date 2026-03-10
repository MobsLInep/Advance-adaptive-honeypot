import paramiko
import time
import argparse
import sys

def main():
    parser = argparse.ArgumentParser(description="Honeypot SSH Spam Simulator")
    parser.add_argument("--host", default="127.0.0.1", help="Target IP")
    parser.add_argument("--port", type=int, default=2222, help="Target Port")
    parser.add_argument("--user", default="root", help="Username")
    parser.add_argument("--password", default="admin", help="Password")
    args = parser.parse_args()

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    
    print(f"[*] Connecting to {args.host}:{args.port} as {args.user}:{args.password}")
    try:
        client.connect(args.host, port=args.port, username=args.user, password=args.password, timeout=10)
    except Exception as e:
        print(f"[-] Connection failed: {e}")
        return

    print("[+] Connected! Opening interactive shell...")
    channel = client.invoke_shell()
    
    # Wait for banner
    time.sleep(1)
    if channel.recv_ready():
        print(channel.recv(1024).decode())

    print("[*] Sending 60 commands to trigger safety limit...")
    for i in range(1, 61):
        cmd = f"echo 'Spamming command {i}'\r"
        channel.send(cmd)
        time.sleep(0.05)
        
    time.sleep(1)
    # Read command echo and output
    output = ""
    while channel.recv_ready():
        output += channel.recv(4096).decode('utf-8', errors='ignore')
        
    if "Connection to peer closed remotely." in output or "exceeded 50 commands" in output:
        print(f"[+] SUCCESS: Honeypot safely terminated connection after command limit")
    else:
        # It's possible the paramiko raised an EOF error when closed remotely
        try:
            channel.send("echo 'testing'\n")
            print("[-] FAILURE: Honeypot did not terminate connection")
        except:
             print("[+] SUCCESS: Channel is closed, honeypot terminated the connection!")
             
    client.close()

if __name__ == "__main__":
    main()
