"""
Platform Detection Module
Deteksi platform website dengan multiple methods
"""

import asyncio
import re
from typing import Dict, List, Optional
import aiohttp

class PlatformDetector:
    """Detect website platform dengan akurasi tinggi"""
    
    def __init__(self, domain: str):
        self.domain = domain
        self.base_url = f"https://{domain}"
        self.session = None
        
    async def detect(self) -> Dict:
        """Main detection method"""
        
        platform_data = {
            "domain": self.domain,
            "platform": "unknown",
            "confidence": 0,
            "detection_methods": [],
            "version_hints": [],
            "technologies": [],
            "raw_data": {}
        }
        
        try:
            # Fetch homepage untuk analysis
            html, headers = await self._fetch_homepage()
            
            platform_data["raw_data"]["headers"] = dict(headers)
            platform_data["raw_data"]["html_sample"] = html[:5000] if html else ""
            
            # Multiple detection methods
            detections = []
            
            # Method 1: Header-based detection
            header_platform = self._detect_from_headers(headers)
            if header_platform:
                detections.append(("headers", header_platform))
            
            # Method 2: HTML-based detection
            html_platform = self._detect_from_html(html)
            if html_platform:
                detections.append(("html", html_platform))
            
            # Method 3: URL pattern detection
            url_platform = await self._detect_from_urls()
            if url_platform:
                detections.append(("urls", url_platform))
            
            # Method 4: Cookie-based detection
            cookie_platform = self._detect_from_cookies(headers)
            if cookie_platform:
                detections.append(("cookies", cookie_platform))
            
            # Consensus voting
            if detections:
                # Group by platform
                platform_votes = {}
                for method, platform in detections:
                    if platform not in platform_votes:
                        platform_votes[platform] = []
                    platform_votes[platform].append(method)
                
                # Pilih platform dengan votes terbanyak
                best_platform = max(platform_votes.items(), key=lambda x: len(x[1]))
                platform_data["platform"] = best_platform[0]
                platform_data["confidence"] = min(100, len(best_platform[1]) * 25)  # 25% per method
                platform_data["detection_methods"] = best_platform[1]
            
            # Detect additional technologies
            platform_data["technologies"] = self._detect_technologies(html, headers)
            
            # Version hints
            platform_data["version_hints"] = self._extract_version_hints(html, headers)
            
        except Exception as e:
            platform_data["error"] = str(e)
        
        return platform_data
    
    async def _fetch_homepage(self):
        """Fetch homepage dengan headers"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(self.base_url, timeout=10, ssl=False) as response:
                    html = await response.text()
                    return html, response.headers
        except:
            return None, {}
    
    def _detect_from_headers(self, headers) -> Optional[str]:
        """Detect platform dari HTTP headers"""
        header_str = str(headers).lower()
        
        # Server header
        server = headers.get('Server', '').lower()
        if server:
            if 'apache' in server:
                return 'apache'
            elif 'nginx' in server:
                return 'nginx'
            elif 'iis' in server:
                return 'iis'
        
        # X-Powered-By
        powered_by = headers.get('X-Powered-By', '').lower()
        if powered_by:
            if 'php' in powered_by:
                return 'php'
            elif 'asp.net' in powered_by:
                return 'asp.net'
            elif 'express' in powered_by:
                return 'nodejs'
        
        # Vercel-specific
        if 'x-vercel-id' in header_str:
            return 'vercel'
        
        # Cloudflare
        if 'cf-ray' in header_str:
            return 'cloudflare'
        
        return None
    
    def _detect_from_html(self, html: str) -> Optional[str]:
        """Detect platform dari HTML content"""
        if not html:
            return None
        
        html_lower = html.lower()
        
        # Magento detection
        magento_patterns = ['magento', 'mage/', 'magento_', 'data-mage-init']
        for pattern in magento_patterns:
            if pattern in html_lower:
                return 'magento'
        
        # WordPress detection
        wp_patterns = ['wp-content', 'wp-includes', 'wordpress']
        for pattern in wp_patterns:
            if pattern in html_lower:
                return 'wordpress'
        
        # Shopify
        if 'shopify' in html_lower:
            return 'shopify'
        
        # React/Vue/Angular
        if 'react' in html_lower or 'react-dom' in html_lower:
            return 'react'
        elif 'vue' in html_lower or 'vue.js' in html_lower:
            return 'vue'
        elif 'angular' in html_lower:
            return 'angular'
        
        # Meta generator tag
        generator_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
        if generator_match:
            generator = generator_match.group(1).lower()
            if 'wordpress' in generator:
                return 'wordpress'
            elif 'magento' in generator:
                return 'magento'
            elif 'joomla' in generator:
                return 'joomla'
        
        return None
    
    async def _detect_from_urls(self) -> Optional[str]:
        """Detect platform dari specific URLs/endpoints"""
        test_urls = [
            ('/admin', 'magento'),
            ('/wp-admin', 'wordpress'),
            ('/wp-login.php', 'wordpress'),
            ('/graphql', 'magento'),
            ('/api/graphql', 'shopify'),
            ('/_next/static', 'nextjs'),
            ('/static/js', 'react'),
        ]
        
        for path, platform in test_urls:
            if await self._check_path_exists(path):
                return platform
        
        return None
    
    def _detect_from_cookies(self, headers) -> Optional[str]:
        """Detect platform dari cookies"""
        cookies = headers.get('Set-Cookie', '')
        
        if not cookies:
            return None
        
        cookie_lower = cookies.lower()
        
        # Magento cookies
        if 'frontend' in cookie_lower or 'mage' in cookie_lower:
            return 'magento'
        
        # WordPress cookies
        if 'wordpress' in cookie_lower or 'wp_' in cookie_lower:
            return 'wordpress'
        
        # Shopify cookies
        if '_shopify' in cookie_lower:
            return 'shopify'
        
        return None
    
    def _detect_technologies(self, html: str, headers) -> List[str]:
        """Detect additional technologies"""
        technologies = []
        
        if not html:
            return technologies
        
        html_lower = html.lower()
        header_str = str(headers).lower()
        
        # JavaScript frameworks
        if 'jquery' in html_lower:
            technologies.append('jquery')
        if 'bootstrap' in html_lower:
            technologies.append('bootstrap')
        if 'font-awesome' in html_lower or 'fa-' in html_lower:
            technologies.append('fontawesome')
        
        # Analytics
        if 'google-analytics' in html_lower or 'gtag' in html_lower:
            technologies.append('google_analytics')
        if 'facebook' in html_lower and 'pixel' in html_lower:
            technologies.append('facebook_pixel')
        
        # CDN/WAF
        if 'cloudflare' in header_str:
            technologies.append('cloudflare')
        if 'vercel' in header_str:
            technologies.append('vercel')
        
        return technologies
    
    def _extract_version_hints(self, html: str, headers) -> List[str]:
        """Extract version hints"""
        hints = []
        
        # From X-Powered-By
        powered_by = headers.get('X-Powered-By', '')
        if powered_by:
            hints.append(f"X-Powered-By: {powered_by}")
        
        # From Server header
        server = headers.get('Server', '')
        if server:
            hints.append(f"Server: {server}")
        
        # From HTML meta tags
        if html:
            version_patterns = [
                r'<meta[^>]+content=["\']([^"\']*magento[^"\']*)["\']',
                r'<meta[^>]+content=["\']([^"\']*wordpress[^"\']*)["\']',
                r'generator["\'][^>]+content=["\']([^"\']+?)["\']',
            ]
            
            for pattern in version_patterns:
                matches = re.findall(pattern, html, re.IGNORECASE)
                for match in matches:
                    if len(match) < 100:  # Avoid huge matches
                        hints.append(f"Meta: {match[:50]}")
        
        return hints[:5]  # Limit to 5 hints
    
    async def _check_path_exists(self, path: str) -> bool:
        """Check jika path exists (simple HEAD request)"""
        try:
            url = f"{self.base_url}{path}"
            async with aiohttp.ClientSession() as session:
                async with session.head(url, timeout=5, ssl=False) as response:
                    return response.status < 400
        except:
            return False
