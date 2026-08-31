"""
Subdomain Discovery - Find subdomains via Certificate Transparency & Probing
"""

import re
import json
import requests
from typing import List, Set, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

class SubdomainDiscoverer:
    """Discover subdomains using multiple techniques"""
    
    def __init__(self, timeout: int = 10, threads: int = 10):
        self.timeout = timeout
        self.threads = threads
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconForge/0.2.0'
        })
        
        # High-value common subdomains
        self.common_subdomains = [
            'www', 'api', 'dev', 'test', 'stage', 'staging', 'admin', 'portal',
            'app', 'apps', 'blog', 'docs', 'mail', 'ftp', 'sftp', 'ssh',
            'vpn', 'dns', 'ns1', 'ns2', 'mx', 'smtp', 'pop3', 'imap',
            'cloud', 'cdn', 'static', 'assets', 'media', 'images',
            'backup', 'db', 'database', 'redis', 'mongodb', 'mysql',
            'elastic', 'kibana', 'grafana', 'jenkins', 'git', 'gitlab',
            'jira', 'confluence', 'wiki', 'status', 'health', 'metrics',
            'auth', 'oauth', 'sso', 'login', 'signup', 'register',
            'support', 'help', 'community', 'forum', 'chat',
            'payment', 'checkout', 'cart', 'shop', 'store', 'marketplace',
            'internal', 'corp', 'gateway', 'secure', 'v1', 'v2', 'beta'
        ]
    
    def discover(self, domain: str) -> List[str]:
        """Discover subdomains for given domain"""
        subdomains = set()
        clean_domain = domain.lower().strip()
        
        # 1. External sources (Passive Certificate Transparency + OTX)
        crt_subs = self._check_crtsh(clean_domain)
        subdomains.update(crt_subs)
        
        otx_subs = self._check_alienvault(clean_domain)
        subdomains.update(otx_subs)
        
        # 2. Bruteforce common subdomains
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self._check_subdomain, f"{sub}.{clean_domain}"): sub
                for sub in self.common_subdomains
            }
            for future in as_completed(futures):
                try:
                    result = future.result()
                    if result:
                        subdomains.add(result)
                except Exception:
                    pass
        
        return sorted(list(subdomains))
    
    def _check_subdomain(self, fqdn: str) -> Optional[str]:
        """Check if subdomain resolves over HTTP/HTTPS"""
        for proto in ['https', 'http']:
            try:
                response = self.session.get(
                    f"{proto}://{fqdn}",
                    timeout=min(self.timeout, 5),
                    verify=False,
                    allow_redirects=False
                )
                if response.status_code in [200, 204, 301, 302, 307, 308, 401, 403]:
                    return fqdn
            except Exception:
                continue
        return None
    
    def _check_crtsh(self, domain: str) -> Set[str]:
        """Check Certificate Transparency logs via crt.sh"""
        subdomains = set()
        try:
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            response = self.session.get(url, timeout=self.timeout)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name = entry.get('name_value', '')
                    if name:
                        for item in name.split('\n'):
                            item = item.strip().lower()
                            if item.startswith('*.'):
                                item = item[2:]
                            if item.endswith(domain) and item != domain:
                                subdomains.add(item)
        except Exception:
            pass
        return subdomains
    
    def _check_alienvault(self, domain: str) -> Set[str]:
        """Check AlienVault OTX Passive DNS"""
        subdomains = set()
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
            response = self.session.get(url, timeout=self.timeout)
            if response.status_code == 200:
                data = response.json()
                for entry in data.get('passive_dns', []):
                    hostname = entry.get('hostname', '').strip().lower()
                    if hostname and hostname.endswith(domain) and hostname != domain:
                        subdomains.add(hostname)
        except Exception:
            pass
        return subdomains
