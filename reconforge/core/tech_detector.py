"""
Technology Fingerprinting - High-Confidence Detection Engine
"""

import re
from typing import Dict, List, Optional
from urllib.parse import urlparse

class TechDetector:
    """Detect web technologies, frameworks, servers, and security headers"""
    
    def __init__(self):
        self.signatures = self._load_signatures()
    
    def _load_signatures(self) -> Dict:
        """High-confidence signature catalog"""
        return {
            'JavaScript Frameworks': {
                'React': [
                    r'react\.production\.min\.js',
                    r'react-dom(?:\.production|\.development)?\.js',
                    r'__REACT_DEVTOOLS_GLOBAL_HOOK__',
                    r'data-reactroot',
                    r'data-reactid',
                ],
                'Vue.js': [
                    r'vue(?:\.runtime)?(?:\.min)?\.js',
                    r'__VUE__',
                    r'data-v-[a-f0-9]{6,8}',
                ],
                'Angular': [
                    r'angular(?:\.min)?\.js',
                    r'ng-version=',
                    r'_ngcontent-',
                    r'_nghost-',
                ],
                'Next.js': [
                    r'__NEXT_DATA__',
                    r'/_next/static/',
                ],
                'Nuxt.js': [
                    r'__NUXT__',
                    r'/_nuxt/',
                ],
                'Svelte': [
                    r'svelte-[a-z0-9]{5,8}',
                    r'__svelte',
                ],
                'jQuery': [
                    r'jquery(?:\.min)?\.js',
                    r'jQuery v[0-9\.]+',
                ],
            },
            'CSS Frameworks': {
                'Bootstrap': [
                    r'bootstrap(?:\.min)?\.css',
                    r'class="[^"]*btn-(?:primary|secondary|success|danger)[^"]*"',
                ],
                'Tailwind CSS': [
                    r'tailwind(?:\.min)?\.css',
                ],
                'Bulma': [
                    r'bulma(?:\.min)?\.css',
                ],
            },
            'Backend & Web Servers': {
                'Express / Node.js': [
                    r'x-powered-by:\s*express',
                ],
                'PHP': [
                    r'x-powered-by:\s*php',
                    r'PHPSESSID',
                ],
                'ASP.NET': [
                    r'x-powered-by:\s*asp\.net',
                    r'__VIEWSTATE',
                ],
                'WordPress': [
                    r'/wp-content/',
                    r'/wp-includes/',
                    r'/wp-json/',
                ],
                'Nginx': [
                    r'server:\s*nginx',
                ],
                'Apache': [
                    r'server:\s*apache',
                ],
                'Cloudflare': [
                    r'server:\s*cloudflare',
                    r'cf-ray',
                ],
                'Vercel': [
                    r'x-vercel-id',
                    r'server:\s*vercel',
                ],
            },
            'Security Headers': {
                'HSTS': [
                    r'strict-transport-security',
                ],
                'CSP (Content Security Policy)': [
                    r'content-security-policy',
                ],
                'X-Frame-Options': [
                    r'x-frame-options',
                ],
                'X-Content-Type-Options': [
                    r'x-content-type-options',
                ],
            }
        }
    
    def detect(self, url: str, headers: Dict, html: str = '') -> Dict:
        """Detect technologies from URL, response headers, and HTML content"""
        detected = {
            'url': url,
            'technologies': [],
            'headers': headers,
        }
        
        for category, tech_dict in self.signatures.items():
            for name, signatures in tech_dict.items():
                for signature in signatures:
                    # 1. Match HTTP response headers
                    if isinstance(headers, dict):
                        for header_key, header_val in headers.items():
                            header_line = f"{header_key}: {header_val}"
                            if re.search(signature, header_line, re.IGNORECASE):
                                self._add_tech(detected, category, name, 'High')
                                break
                    
                    # 2. Match HTML body
                    if html and re.search(signature, html, re.IGNORECASE):
                        self._add_tech(detected, category, name, 'Medium')
                        break
        
        return detected
    
    def _add_tech(self, detected: Dict, category: str, name: str, confidence: str):
        """Add detected technology without duplicates"""
        if not any(t['name'] == name and t['category'] == category for t in detected['technologies']):
            detected['technologies'].append({
                'name': name,
                'category': category,
                'confidence': confidence
            })
