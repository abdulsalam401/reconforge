"""
Endpoint and Resource Extraction Engine
"""

import re
import json
from typing import List, Dict, Set, Optional
from urllib.parse import urlparse, urljoin
import requests
from bs4 import BeautifulSoup

try:
    import jsbeautifier
    HAS_JSBEAUTIFIER = True
except ImportError:
    HAS_JSBEAUTIFIER = False

from ..config import Config

class Extractor:
    """Extract endpoints, APIs, and resources from web content"""
    
    def __init__(self, config: Config):
        self.config = config
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconForge/0.2.0'
        })
        
        # API detection patterns
        self.api_patterns = [
            r'["\'](/api/[^\s"\'`]+)["\']',
            r'["\'](/v\d+/[^\s"\'`]+)["\']',
            r'["\'](/graphql[^\s"\'`]*)["\']',
            r'["\'](/rest/[^\s"\'`]+)["\']',
            r'["\'](/soap/[^\s"\'`]+)["\']',
            r'["\'](/rpc/[^\s"\'`]+)["\']',
            r'["\'](/service/[^\s"\'`]+)["\']',
            r'["\'](/endpoint/[^\s"\'`]+)["\']',
            r'["\'](/webhooks?/[^\s"\'`]+)["\']',
            r'["\'](/callback/[^\s"\'`]+)["\']',
            r'["\'](/auth/[^\s"\'`]+)["\']',
            r'["\'](/oauth/[^\s"\'`]+)["\']',
        ]
        
        # JavaScript endpoint indicators
        self.js_patterns = [
            r'fetch\s*\(\s*["\'`]([^"\'`]+)["\'`]',
            r'axios\.[a-zA-Z0-9_$]+\s*\(\s*["\'`]([^"\'`]+)["\'`]',
            r'\$\.(get|post|put|delete|ajax)\s*\(\s*["\'`]([^"\'`]+)["\'`]',
            r'XMLHttpRequest.*\.open\s*\(\s*["\'][^"\']+["\']\s*,\s*["\'`]([^"\'`]+)["\'`]',
            r'new\s+WebSocket\s*\(\s*["\'`]([^"\'`]+)["\'`]',
            r'EventSource\s*\(\s*["\'`]([^"\'`]+)["\'`]',
        ]
        
        # Parameter extraction patterns
        self.param_patterns = [
            r'["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']\s*:\s*["\'][^"\']*["\']',
            r'\?([^=&\s]+)=([^&\s]*)',
            r'&([^=&\s]+)=([^&\s]*)',
        ]
    
    def extract_all(self, urls: List[str]) -> Dict[str, List[str]]:
        """Extract everything from a list of URLs"""
        results = {
            'endpoints': set(),
            'javascript': set(),
            'api_routes': set(),
            'parameters': set()
        }
        
        for url in urls:
            if not self.config.quiet:
                print(f"    ├── Extracting from: {url}")
            
            try:
                response = self.session.get(url, timeout=self.config.timeout, verify=False)
                if response.status_code != 200:
                    continue
                
                content = response.text
                content_type = response.headers.get('content-type', '').lower()
                
                # Extract based on content type
                if 'javascript' in content_type:
                    self._extract_from_js(content, url, results)
                elif 'html' in content_type:
                    self._extract_from_html(content, url, results)
                else:
                    self._extract_from_text(content, url, results)
                    
            except Exception:
                continue
        
        return {
            'endpoints': sorted(results['endpoints']),
            'javascript': sorted(results['javascript']),
            'api_routes': sorted(results['api_routes']),
            'parameters': sorted(results['parameters'])
        }
    
    def _extract_from_html(self, html: str, base_url: str, results: Dict):
        """Extract from HTML content"""
        try:
            soup = BeautifulSoup(html, 'html.parser')
            
            # Extract JavaScript files
            for script in soup.find_all('script', src=True):
                src = script.get('src')
                if src:
                    full_url = urljoin(base_url, src)
                    if full_url.startswith(('http://', 'https://')):
                        results['javascript'].add(full_url)
            
            # Extract inline JavaScript
            for script in soup.find_all('script'):
                if script.string:
                    js_content = script.string
                    if HAS_JSBEAUTIFIER:
                        try:
                            js_content = jsbeautifier.beautify(js_content)
                        except Exception:
                            pass
                    self._extract_from_js(js_content, base_url, results)
            
            # Extract API endpoints from raw HTML text
            self._extract_from_text(html, base_url, results)
            
        except Exception:
            pass
    
    def _extract_from_js(self, js_content: str, base_url: str, results: Dict):
        """Extract from JavaScript content"""
        # Check API patterns
        for pattern in self.api_patterns:
            matches = re.findall(pattern, js_content, re.IGNORECASE)
            for match in matches:
                full_url = self._normalize_url(match, base_url)
                if full_url:
                    if any(api in full_url.lower() for api in ['/api/', '/v1/', '/v2/', '/v3/', '/graphql', '/rest/']):
                        results['api_routes'].add(full_url)
                    results['endpoints'].add(full_url)
        
        # Check JS patterns
        for pattern in self.js_patterns:
            matches = re.findall(pattern, js_content, re.IGNORECASE)
            for match in matches:
                target = match[-1] if isinstance(match, tuple) else match
                full_url = self._normalize_url(target, base_url)
                if full_url:
                    results['endpoints'].add(full_url)
        
        # Extract parameters
        for pattern in self.param_patterns:
            matches = re.findall(pattern, js_content, re.IGNORECASE)
            for match in matches:
                param = match[0] if isinstance(match, tuple) else match
                if param and len(param) < 50:
                    results['parameters'].add(param)
    
    def _extract_from_text(self, text: str, base_url: str, results: Dict):
        """Generic text extraction"""
        for pattern in self.api_patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            for match in matches:
                full_url = self._normalize_url(match, base_url)
                if full_url:
                    results['endpoints'].add(full_url)
    
    def _normalize_url(self, url: str, base_url: str) -> Optional[str]:
        """Normalize URL to absolute path"""
        if not url:
            return None
        
        url = url.strip()
        if url.startswith('//'):
            url = 'https:' + url
        elif url.startswith('/'):
            url = urljoin(base_url, url)
        elif not url.startswith(('http://', 'https://')):
            url = urljoin(base_url, url)
        
        if not url.startswith(('http://', 'https://')):
            return None
        
        return url
