"""
Scope Management - Domain and Subdomain Boundary Verification
"""

import re
from typing import List, Set, Optional
from urllib.parse import urlparse

KNOWN_TWO_PART_TLDS = {
    'co.uk', 'gov.uk', 'ac.uk', 'org.uk',
    'com.pk', 'gov.pk', 'edu.pk', 'org.pk',
    'com.au', 'net.au', 'org.au',
    'co.in', 'gen.in', 'net.in',
    'com.br', 'co.jp', 'com.sg'
}

class ScopeManager:
    """Validate target domain scope and handle inclusion/exclusion boundaries"""
    
    def __init__(self, target_input: str):
        self.target_domain = self.extract_base_domain(target_input)
        self.allowed_domains: Set[str] = {self.target_domain}
        self.disallowed_domains: Set[str] = set()
        self.allowed_patterns: List[str] = []
        self.disallowed_patterns: List[str] = []
        
    @staticmethod
    def extract_base_domain(url_or_domain: str) -> str:
        """Extract the registered base domain (e.g., example.co.uk or domain.com)"""
        clean = url_or_domain.strip()
        if '://' in clean:
            parsed = urlparse(clean)
            host = parsed.netloc.split(':')[0].lower()
        else:
            host = clean.split('/')[0].split(':')[0].lower()
        
        parts = [p for p in host.split('.') if p]
        if len(parts) <= 2:
            return host
        
        # Check two-part TLDs (e.g. co.uk, com.pk)
        two_part = f"{parts[-2]}.{parts[-1]}"
        if two_part in KNOWN_TWO_PART_TLDS and len(parts) >= 3:
            return f"{parts[-3]}.{two_part}"
        
        return f"{parts[-2]}.{parts[-1]}"
    
    def add_allowed_subdomain(self, domain_or_subdomain: str):
        """Add allowed domain or subdomain to scope without redundant concatenation"""
        clean = domain_or_subdomain.strip().lower()
        if not clean:
            return
        
        # If it's already an FQDN ending with target domain
        if clean == self.target_domain or clean.endswith('.' + self.target_domain):
            self.allowed_domains.add(clean)
        else:
            # If it was just the subdomain label (e.g., 'api')
            self.allowed_domains.add(f"{clean}.{self.target_domain}")
    
    def add_disallowed_domain(self, domain: str):
        """Add domain or pattern to exclusion list"""
        if domain:
            self.disallowed_domains.add(domain.strip().lower())
    
    def add_allowed_pattern(self, pattern: str):
        """Add regex pattern for allowed URLs"""
        try:
            re.compile(pattern)
            self.allowed_patterns.append(pattern)
        except Exception:
            pass
    
    def add_disallowed_pattern(self, pattern: str):
        """Add regex pattern for disallowed URLs"""
        try:
            re.compile(pattern)
            self.disallowed_patterns.append(pattern)
        except Exception:
            pass
    
    def is_in_scope(self, url: str) -> bool:
        """Verify if a URL is strictly within the permitted target boundaries"""
        if not url:
            return False
        
        parsed = urlparse(url if '://' in url else f"https://{url}")
        host = parsed.netloc.split(':')[0].lower()
        if not host:
            return False
        
        # 1. Disallow exact or subdomain matches of blacklisted hosts
        for disallowed in self.disallowed_domains:
            if host == disallowed or host.endswith('.' + disallowed):
                return False
        
        # 2. Check disallowed regex patterns in full URL
        for pattern in self.disallowed_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                return False
        
        # 3. Check allowed regex override patterns
        for pattern in self.allowed_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                return True
        
        # 4. Strict domain suffix matching (prevents host.domain.com.attacker.com bypasses)
        for allowed in self.allowed_domains:
            if host == allowed or host.endswith('.' + allowed):
                return True
        
        return False
    
    def filter_urls(self, urls: List[str]) -> List[str]:
        """Filter a collection of URLs against scope rules"""
        return [u for u in urls if self.is_in_scope(u)]
    
    def get_summary(self) -> dict:
        """Return structured summary of active scope configuration"""
        return {
            'target_domain': self.target_domain,
            'allowed_domains': sorted(list(self.allowed_domains)),
            'disallowed_domains': sorted(list(self.disallowed_domains)),
            'allowed_patterns': self.allowed_patterns,
            'disallowed_patterns': self.disallowed_patterns
        }
