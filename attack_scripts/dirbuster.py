import requests
import time
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON_PATHS = [
    "/admin", "/login", "/wp-admin", "/uploads", "/backup", "/.git", "/config.php",
    "/phpinfo.php", "/test", "/dev", "/staging", "/api", "/v1", "/v2", "/graphql",
    "/server-status", "/info", "/README.md", "/robots.txt", "/sitemap.xml", "/user",
    "/dashboard", "/portal", "/webmail", "/mysql", "/db", "/app", "/assets",
    "/images", "/js", "/css", "/static", "/vendor", "/node_modules", "/.env"
]

def scan_path(url, path):
    full_url = f"{url}{path}"
    print(f"[*] Scanning: {full_url}")
    start = time.time()
    try:
        # Don't use session so we can see the timeouts per request
        r = requests.get(full_url, timeout=10)
        elapsed = time.time() - start
        
        # If it took more than 3 seconds, we probably hit the Tarpit
        tarpit_warning = " [TARPIT DETECTED!]" if elapsed > 3.0 else ""
        print(f"[+] {r.status_code} - {path} - {elapsed:.2f}s{tarpit_warning}")
        
    except requests.exceptions.ReadTimeout:
        print(f"[-] TIMEOUT - {path} - Hit the Tarpit (connection held open too long)")
    except Exception as e:
        print(f"[!] Error on {path}: {e}")

def main():
    parser = argparse.ArgumentParser(description="Honeypot Dirbuster Simulator")
    parser.add_argument("--url", default="http://127.0.0.1:8080", help="Target URL")
    parser.add_argument("--threads", type=int, default=1, help="Number of concurrent threads")
    args = parser.parse_args()

    print(f"Starting Dirbuster against {args.url}")
    print("This should quickly trigger the new Web Tarpit defense in the Honeypot.\n")

    if args.threads > 1:
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            for path in COMMON_PATHS:
                executor.submit(scan_path, args.url, path)
                time.sleep(0.1) # Small delay to ensure they arrive in order
    else:
        for path in COMMON_PATHS:
            scan_path(args.url, path)

if __name__ == "__main__":
    main()
