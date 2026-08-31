"""
Endpoint and Resource Extraction Engine
"""

import re
import json
from typing import List, Dict, Set, Optional
from urllib.parse import urlparse, urljoin, parse_qs
import requests
from bs4 import BeautifulSoup

try:
    import jsbeautifier
    HAS_JSBEAUTIFIER = True
except ImportError:
    HAS_JSBEAUTIFIER = False

from ..config import Config

VALID_PARAM_PATTERN = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_\-\.]{0,39}$')

class Extractor:
    """Extract endpoints, API paths, and query parameters from web content"""
    
    def __init__(self, config: Config):
        self.config = config
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconForge/0.2.0'
        })
        
        # API and Route detection patterns
        self.api_patterns = [
            r'["\'](/api/[^\s"\'`]+)["\']',
            r'["\'](/v\d+/[^\s"\'`]+)["\']',
            r'["\'](/graphql[^\s"\'`]*)["\']',
            r'["\'](/rest/[^\s"\'`]+)["\']',
            r'["\'](/service/[^\s"\'`]+)["\']',
            r'["\'](/auth/[^\s"\'`]+)["\']',
            r'["\'](/oauth/[^\s"\'`]+)["\']',
        ]
        
        # JavaScript network indicators
        self.js_patterns = [
            r'fetch\s*\(\s*["\'`]([^"\'`\s]+)["\'`]',
            r'axios\.[a-zA-Z0-9_$]+\s*\(\s*["\'`]([^"\'`\s]+)["\'`]',
            r'\$\.(?:get|post|ajax)\s*\(\s*["\'`]([^"\'`\s]+)["\'`]',
            r'XMLHttpRequest.*\.open\s*\(\s*["\'][^"\']+["\']\s*,\s*["\'`]([^"\'`\s]+)["\'`]',
        ]
    
    def extract_all(self, urls: List[str]) -> Dict[str, List[str]]:
        """Extract endpoints and parameters from given URLs"""
        results = {
            'endpoints': set(),
            'javascript': set(),
            'api_routes': set(),
            'parameters': set()
        }
        
        for url in urls:
            try:
                # Extract query parameters from URL itself
                self._extract_params_from_url(url, results)
                
                response = self.session.get(url, timeout=self.config.timeout, verify=False)
                if response.status_code != 200:
                    continue
                
                content = response.text
                content_type = response.headers.get('content-type', '').lower()
                
                if 'javascript' in content_type:
                    self._extract_from_js(content, url, results)
                elif 'html' in content_type:
                    self._extract_from_html(content, url, results)
                else:
                    self._extract_from_text(content, url, results)
                    
            except Exception:
                continue
        
        return {
            'endpoints': sorted(list(results['endpoints'])),
            'javascript': sorted(list(results['javascript'])),
            'api_routes': sorted(list(results['api_routes'])),
            'parameters': sorted(list(results['parameters']))
        }
    
    def _extract_params_from_url(self, url: str, results: Dict):
        """Extract query parameters directly from structured URLs"""
        try:
            parsed = urlparse(url)
            query_dict = parse_qs(parsed.query)
            for param_key in query_dict.keys():
                clean_key = param_key.strip()
                if self._is_valid_param(clean_key):
                    results['parameters'].add(clean_key)
        except Exception:
            pass
    
    def _extract_from_html(self, html: str, base_url: str, results: Dict):
        """Extract script sources, inline JS, forms, and paths from HTML"""
        try:
            soup = BeautifulSoup(html, 'html.parser')
            
            # 1. External JavaScript references
            for script in soup.find_all('script', src=True):
                src = script.get('src')
                if src:
                    full_url = urljoin(base_url, src)
                    if full_url.startswith(('http://', 'https://')):
                        results['javascript'].add(full_url)
            
            # 2. Form input field names as query parameters
            for form in soup.find_all('form'):
                action = form.get('action')
                if action:
                    endpoint_url = self._normalize_url(action, base_url)
                    if endpoint_url:
                        results['endpoints'].add(endpoint_url)
                
                for input_elem in form.find_all(['input', 'textarea', 'select']):
                    name = input_elem.get('name')
                    if name and self._is_valid_param(name):
                        results['parameters'].add(name.strip())
            
            # 3. Inline scripts
            for script in soup.find_all('script'):
                if script.string:
                    js_content = script.string
                    if HAS_JSBEAUTIFIER:
                        try:
                            js_content = jsbeautifier.beautify(js_content)
                        except Exception:
                            pass
                    self._extract_from_js(js_content, base_url, results)
            
            # 4. Text matches for API routes
            self._extract_from_text(html, base_url, results)
            
        except Exception:
            pass
    
    def _extract_from_js(self, js_content: str, base_url: str, results: Dict):
        """Extract API paths and parameters from JavaScript code"""
        # API route matches
        for pattern in self.api_patterns:
            for match in re.finditer(pattern, js_content, re.IGNORECASE):
                val = match.group(1)
                full_url = self._normalize_url(val, base_url)
                if full_url:
                    if any(r in full_url.lower() for r in ['/api/', '/v1/', '/v2/', '/graphql']):
                        results['api_routes'].add(full_url)
                    results['endpoints'].add(full_url)
        
        # JS network call matches
        for pattern in self.js_patterns:
            for match in re.finditer(pattern, js_content, re.IGNORECASE):
                val = match.group(1)
                full_url = self._normalize_url(val, base_url)
                if full_url:
                    results['endpoints'].add(full_url)
        
        # High confidence query parameters extracted from URL literals or payload objects
        url_param_matches = re.findall(r'[?&]([a-zA-Z_][a-zA-Z0-9_\-\.]{0,35})=', js_content)
        for p in url_param_matches:
            if self._is_valid_param(p):
                results['parameters'].add(p)
    
    def _extract_from_text(self, text: str, base_url: str, results: Dict):
        """Generic endpoint pattern matching"""
        for pattern in self.api_patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                val = match.group(1)
                full_url = self._normalize_url(val, base_url)
                if full_url:
                    results['endpoints'].add(full_url)
    
    def _is_valid_param(self, param: str) -> bool:
        """Validate clean identifier names and reject JS syntax noise"""
        if not param:
            return False
        # Reject operators, numbers-only, and punctuation artifacts
        if not VALID_PARAM_PATTERN.match(param):
            return False
        # Skip common JS reserved words / minified noise
        noise_words = {'return', 'function', 'var', 'let', 'const', 'true', 'false', 'null', 'undefined', 'typeof'}
        return param.lower() not in noise_words
    
    def _normalize_url(self, url: str, base_url: str) -> Optional[str]:
        """Normalize URL candidate to absolute HTTP/HTTPS format"""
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
