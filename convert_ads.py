import urllib.request
import json
import os
import sys
import zipfile
import shutil
import subprocess

# ... (URL_GROUPS constant remains the same) ...
URL_GROUPS = [
    [
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt",
        "https://gitlab.com/hagezi/dns-blocklists/-/raw/main/domains/pro.txt"
    ],
    [
        "https://raw.githubusercontent.com/sjhgvr/oisd/main/domainswild",
        "https://big.oisd.nl/",
        "https://dl.oisd.nl/big"
    ]
]

SINGBOX_VERSION = "1.10.1"

def get_singbox_info():
    platform = sys.platform
    arch = "amd64" # Assuming amd64 for GitHub Actions and most users
    
    if platform == "win32":
        os_name = "windows"
        ext = ".zip"
        exe = "sing-box.exe"
    elif platform == "linux":
        os_name = "linux"
        ext = ".tar.gz"
        exe = "sing-box"
    elif platform == "darwin":
        os_name = "darwin"
        ext = ".tar.gz"
        exe = "sing-box"
    else:
        return None, None, None

    url = f"https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VERSION}/sing-box-{SINGBOX_VERSION}-{os_name}-{arch}{ext}"
    return url, exe, ext

def download_file(url, target_path):
    print(f"Downloading {url}...")
    try:
        req = urllib.request.Request(
            url, 
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
        )
        with urllib.request.urlopen(req, timeout=120) as response, open(target_path, 'wb') as out_file:
            shutil.copyfileobj(response, out_file)
        print(f"Downloaded to {target_path}")
        return True
    except Exception as e:
        print(f"Error downloading {url}: {e}")
        return False

def install_singbox():
    url, exe_name, ext = get_singbox_info()
    if not url:
        print(f"Unsupported platform: {sys.platform}")
        return False

    if os.path.exists(exe_name):
        print(f"{exe_name} already exists.")
        return True
        
    archive_name = f"sing-box{ext}"
    if download_file(url, archive_name):
        try:
            print("Extracting sing-box...")
            if ext == ".zip":
                import zipfile
                with zipfile.ZipFile(archive_name, 'r') as zip_ref:
                    # Find the exe in the zip
                    found_exe = None
                    for file in zip_ref.namelist():
                        if file.endswith(exe_name):
                            found_exe = file
                            break
                    
                    if found_exe:
                        source = zip_ref.open(found_exe)
                        target = open(exe_name, "wb")
                        with source, target:
                            shutil.copyfileobj(source, target)
                        print(f"{exe_name} extracted successfully.")
            elif ext == ".tar.gz":
                import tarfile
                with tarfile.open(archive_name, "r:gz") as tar:
                    found_exe = None
                    for member in tar.getmembers():
                        if member.name.endswith(exe_name):
                            found_exe = member
                            break
                    
                    if found_exe:
                        f = tar.extractfile(found_exe)
                        with open(exe_name, "wb") as out:
                            shutil.copyfileobj(f, out)
                        print(f"{exe_name} extracted successfully.")
            
            if os.path.exists(exe_name):
                # Make executable on Linux/Mac
                if sys.platform != "win32":
                    st = os.stat(exe_name)
                    os.chmod(exe_name, st.st_mode | 0o111)
                return True
            else:
                print(f"{exe_name} not found in archive.")

        except Exception as e:
            print(f"Error extracting sing-box: {e}")
        finally:
            if os.path.exists(archive_name):
                os.remove(archive_name)
    return False

def download_rules(url):
    print(f"Downloading from {url}...")
    try:
        # User-Agent is sometimes required
        req = urllib.request.Request(
            url, 
            data=None, 
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
        )
        # Add timeout (60s)
        with urllib.request.urlopen(req, timeout=60) as response:
            data = response.read().decode('utf-8')
        print(f"Downloaded {len(data)} bytes from {url}")
        return data.splitlines()
    except Exception as e:
        print(f"Error downloading {url}: {e}")
        return None

def parse_rules(lines):
    domains = set()
    if lines is None:
        return domains
        
    for line in lines:
        line = line.strip()
        # Skip empty lines and comments
        if not line or line.startswith('#') or line.startswith('!'):
            continue
        
        # Skip whitelists (exception rules)
        if line.startswith('@@'):
            continue

        # Handle AdBlock syntax ||domain^
        # This syntax implies domain suffix match (domain and subdomains)
        if line.startswith('||') and line.endswith('^'):
            line = line[2:-1]
        
        # Handle wildcard syntax *.domain
        if line.startswith('*.'):
            line = line[2:]

        # Handle just ^ at the end (sometimes used)
        if line.endswith('^'):
            line = line[:-1]
            
        # Remove inline comments if any
        if '#' in line:
            line = line.split('#')[0].strip()
            
        # Basic validation: domain should not contain spaces
        if ' ' in line:
            continue
            
        if line:
            domains.add(line)
    return domains

def main():
    all_domains = set()
    
    for urls in URL_GROUPS:
        success = False
        for url in urls:
            lines = download_rules(url)
            if lines is not None:
                domains = parse_rules(lines)
                print(f"Found {len(domains)} unique domains from {url}")
                all_domains.update(domains)
                success = True
                break
        
        if not success:
            print(f"Failed to download rules from group starting with {urls[0]}")
    
    print(f"Total unique domains after merging: {len(all_domains)}")
    
    if not all_domains:
        print("No domains found. Generating an empty or sample file.")
        # Generate a sample file so the user sees the structure
        all_domains.add("example.com")

    # Sort for deterministic output
    sorted_domains = sorted(list(all_domains))
    
    # Construct sing-box rule-set json
    # We use 'domain_suffix' to block the domain and all its subdomains
    rule_set = {
        "version": 1,
        "rules": [
            {
                "domain_suffix": sorted_domains
            }
        ]
    }
    
    output_file = "ads.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(rule_set, f, indent=2)
    
    print(f"Successfully generated {output_file}")
    
    # Install and compile sing-box
    if install_singbox():
        print("\nCompiling to SRS...")
        try:
            _, exe_name, _ = get_singbox_info()
            # Use ./ prefix for linux/mac if current directory
            cmd = [os.path.abspath(exe_name), "rule-set", "compile", "ads.json", "-o", "ads.srs"]
            subprocess.run(cmd, check=True)
            print("Successfully compiled to ads.srs")
        except subprocess.CalledProcessError as e:
            print(f"Error compiling SRS: {e}")
        except Exception as e:
            print(f"Error running sing-box: {e}")
    else:
        print("\nCould not install sing-box. Please download it manually to compile.")

if __name__ == "__main__":
    main()
