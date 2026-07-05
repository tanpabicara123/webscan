"""
Aggressive Scanner - Find Real Vulnerabilities
Designed untuk exploit modern web apps dengan catch-all routing
Version: 2.0 - Fixed False Positives
"""

import asyncio
import hashlib
from typing import Dict, List, Tuple
import aiohttp
import json
import re
from datetime import datetime


class AggressiveScanner:
    def __init__(self, domain: str):
        self.domain = domain
        self.base_url = f"https://{domain}"
        self.homepage_hash = None
        self.homepage_content = None
        self.findings = []
    
    async def scan(self) -> Dict:
        """Run aggressive scan untuk find real vulnerabilities"""
        
        print(f"\n[AGGRESSIVE SCAN] Target: {self.domain}")
        print("[*] Scanning untuk real vulnerabilities (bukan false positives)...\n")
        
        # Get homepage baseline untuk false positive detection
        await self._get_homepage_baseline()
        
        # Run semua scan secara paralel
        await asyncio.gather(
            self._scan_api_endpoints(),
            self._scan_common_files(),
            self._scan_cors_vulnerability(),
            self._scan_http_methods(),
            self._scan_js_secrets(),
            self._scan_version_disclosure(),
        )
        
        return {
            "domain": self.domain,
            "findings": self.findings,
            "total_findings": len(self.findings),
            "critical": len([f for f in self.findings if f.get("severity") == "CRITICAL"]),
            "high": len([f for f in self.findings if f.get("severity") == "HIGH"]),
            "medium": len([f for f in self.findings if f.get("severity") == "MEDIUM"]),
        }
    
    async def _get_homepage_baseline(self):
        """Get homepage untuk compare dan detect catch-all routing"""
        try:
            html, _ = await self._fetch(self.base_url)
            if html:
                self.homepage_content = html
                self.homepage_hash = hashlib.md5(html.encode()).hexdigest()
                print(f"[Baseline] Homepage hash: {self.homepage_hash}")
                print(f"[Baseline] Homepage length: {len(html)} bytes")
        except Exception as e:
            print(f"[Baseline] Error: {e}")
    
    # ═══════════════════════════════════════════════════════════
    # HELPER: FALSE POSITIVE DETECTION
    # ═══════════════════════════════════════════════════════════
    
    def _is_catch_all(self, content: str) -> bool:
        """
        Check jika content adalah catch-all (homepage redirect)
        Return True jika ini FALSE POSITIVE
        """
        if not content:
            return False
        
        # Method 1: Compare hash dengan homepage
        if self.homepage_hash:
            content_hash = hashlib.md5(content.encode()).hexdigest()
            if content_hash == self.homepage_hash:
                return True  # Exact match = catch-all
        
        # Method 2: Check jika content adalah HTML dengan struktur homepage
        if self._is_html(content):
            # Check untuk indicators bahwa ini homepage
            homepage_indicators = [
                '<!doctype html',
                '<html',
                '<div id="root"',
                '<body>',
            ]
            
            # Jika content memiliki semua homepage indicators
            content_lower = content.lower()
            matches = sum(1 for ind in homepage_indicators if ind in content_lower)
            
            # Jika 3+ indicators = kemungkinan besar homepage
            if matches >= 3:
                # Double check: compare content length
                if self.homepage_content:
                    # Jika panjang mirip (dalam 10% tolerance)
                    homepage_len = len(self.homepage_content)
                    content_len = len(content)
                    if abs(homepage_len - content_len) < (homepage_len * 0.1):
                        return True
        
        return False
    
    def _is_html(self, content: str) -> bool:
        """Check jika content adalah HTML"""
        if not content:
            return False
        content_lower = content.lower().strip()
        return content_lower.startswith('<!doctype') or content_lower.startswith('<html')
    
    def _is_json(self, content: str) -> bool:
        """Check jika content adalah valid JSON"""
        if not content:
            return False
        try:
            json.loads(content)
            return True
        except:
            return False
    
    def _is_real_file(self, content: str, path: str) -> Tuple[bool, str]:
        """
        Check jika file adalah real file (bukan catch-all)
        Returns: (is_real, reason)
        """
        if not content:
            return False, "Empty content"
        
        # Check 1: Catch-all detection
        if self._is_catch_all(content):
            return False, "Catch-all routing (returns homepage)"
        
        # Check 2: HTML check untuk non-HTML files
        if self._is_html(content):
            # Jika path seharusnya bukan HTML
            if not any(ext in path.lower() for ext in ['.html', '.htm', '.xml']):
                return False, "HTML content for non-HTML path"
        
        # Check 3: Content length suspicious
        if len(content) < 10:
            return False, "Content too short"
        
        return True, "Valid file content"
    
    # ═══════════════════════════════════════════════════════════
    # SCAN 1: API ENDPOINTS
    # ═══════════════════════════════════════════════════════════
    
    async def _scan_api_endpoints(self):
        """Scan API endpoints yang tidak affected oleh catch-all"""
        print("\n[SCAN 1] Testing API Endpoints...")
        
        api_paths = [
            # GraphQL
            ("/graphql", "GraphQL API"),
            ("/api/graphql", "GraphQL API"),
            ("/query", "GraphQL Query"),
            
            # REST API
            ("/api/v1", "REST API v1"),
            ("/api/v2", "REST API v2"),
            ("/api", "REST API"),
            
            # Magento
            ("/rest/V1", "Magento REST API"),
            ("/rest/V1/products", "Magento Products"),
            ("/rest/V1/customers", "Magento Customers"),
            
            # JSON endpoints
            ("/api/users.json", "Users JSON"),
            ("/api/config.json", "Config JSON"),
            
            # Meta
            ("/.well-known/security.txt", "Security.txt"),
        ]
        
        for path, desc in api_paths:
            html, headers, status = await self._fetch_full(path)
            
            if not html:
                continue
            
            # FALSE POSITIVE CHECK
            if self._is_catch_all(html):
                continue
            
            # Check jika JSON
            if self._is_json(html):
                print(f"  ✓ Found: {path} (JSON API - {status})")
                self._add_finding(
                    name="API Endpoint Found",
                    severity="MEDIUM",
                    path=path,
                    description=f"Accessible {desc} endpoint returning JSON",
                    details={"status": status, "type": "JSON"}
                )
                
                # Check untuk sensitive data
                await self._introspect_api(path, html)
            
            # GraphQL introspection
            if "graphql" in path.lower():
                if await self._test_graphql_introspection(path):
                    print(f"  ✓ VULNERABLE: {path} - GraphQL Introspection ENABLED")
                    self._add_finding(
                        name="GraphQL Introspection Enabled",
                        severity="HIGH",
                        path=path,
                        description="GraphQL schema exposed - information disclosure",
                        details={"exploitable": True}
                    )
    
    async def _introspect_api(self, path: str, content: str):
        """Check API untuk sensitive data"""
        try:
            data = json.loads(content)
            
            if isinstance(data, dict):
                keys = list(data.keys())
                sensitive_keys = ["user", "customer", "secret", "key", "token", "password", "email"]
                
                if any(sk in str(keys).lower() for sk in sensitive_keys):
                    self._add_finding(
                        name="Sensitive Data in API",
                        severity="CRITICAL",
                        path=path,
                        description="API returns potentially sensitive data",
                        details={"keys": keys[:10]}
                    )
        except:
            pass
    
    async def _test_graphql_introspection(self, path: str) -> bool:
        """Test GraphQL introspection"""
        try:
            query = {"query": "query { __schema { types { name } } }"}
            url = self.base_url + path
            
            async with aiohttp.ClientSession() as session:
                async with session.post(url, json=query, timeout=5, ssl=False) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return "__schema" in str(data)
        except:
            pass
        return False
    
    # ═══════════════════════════════════════════════════════════
    # SCAN 2: COMMON FILES & SECRETS
    # ═══════════════════════════════════════════════════════════
    
    async def _scan_common_files(self):
        """Scan exposed files dengan strict false positive checking"""
        print("\n[SCAN 2] Scanning for Exposed Files & Secrets...")
        
        files = [
            # Environment
            ("/.env", "Environment Variables", "env"),
            ("/.env.local", "Local Environment", "env"),
            ("/.env.production", "Production Environment", "env"),
            
            # Config
            ("/config.json", "Config JSON", "config"),
            ("/config.js", "Config JavaScript", "config"),
            
            # Build files
            ("/package.json", "NPM Package", "build"),
            
            # Git
            ("/.git/HEAD", "Git HEAD", "git"),
            ("/.git/config", "Git Config", "git"),
            
            # Database
            ("/backup.sql", "Database Backup", "db"),
            ("/dump.sql", "SQL Dump", "db"),
            
            # Logs
            ("/error.log", "Error Log", "log"),
            ("/access.log", "Access Log", "log"),
            
            # Source maps
            ("/main.js.map", "Source Map", "sourcemap"),
            
            # Next.js
            ("/.next/build-manifest.json", "Next.js Build Manifest", "nextjs"),
        ]
        
        for path, desc, category in files:
            html, headers, status = await self._fetch_full(path)
            
            if not html:
                continue
            
            # STRICT FALSE POSITIVE CHECK
            is_real, reason = self._is_real_file(html, path)
            
            if not is_real:
                # Skip, ini false positive
                continue
            
            # REAL FINDING
            print(f"  ✓ REAL FINDING: {path} ({reason})")
            
            # Determine severity
            severity = "CRITICAL" if category in ["env", "git", "db"] else "HIGH"
            
            self._add_finding(
                name=f"{desc} Exposed",
                severity=severity,
                path=path,
                description=f"Accessible {desc} file - potential security risk",
                details={
                    "category": category,
                    "size": len(html),
                    "status": status
                }
            )
            
            # Special handling untuk .env files
            if category == "env":
                vars_found = re.findall(r'(\w+)=([^\n]+)', html)
                if vars_found:
                    # Mask sensitive values
                    masked_vars = [(v[0], '***' if len(v[1]) > 3 else v[1]) for v in vars_found[:5]]
                    
                    self._add_finding(
                        name="Environment Variables Leaked",
                        severity="CRITICAL",
                        path=path,
                        description="Environment file contains sensitive credentials",
                        details={
                            "variables_count": len(vars_found),
                            "samples": [v[0] for v in vars_found[:5]]
                        }
                    )
    
    # ═══════════════════════════════════════════════════════════
    # SCAN 3: CORS VULNERABILITY
    # ═══════════════════════════════════════════════════════════
    
    async def _scan_cors_vulnerability(self):
        """Scan CORS misconfiguration"""
        print("\n[SCAN 3] Analyzing CORS Configuration...")
        
        try:
            # Test dengan attacker origin
            headers = {"Origin": "https://evil-attacker.com"}
            html, resp_headers, status = await self._fetch_full("/", headers=headers)
            
            cors_header = resp_headers.get("Access-Control-Allow-Origin", "")
            cors_credentials = resp_headers.get("Access-Control-Allow-Credentials", "")
            
            if cors_header == "*":
                print(f"  ✓ VULNERABLE: CORS wildcard (*)")
                self._add_finding(
                    name="CORS Wildcard Misconfiguration",
                    severity="HIGH",
                    path="/",
                    description="CORS Allow-Origin: * enables cross-origin data theft",
                    details={
                        "header": "Access-Control-Allow-Origin: *",
                        "credentials": cors_credentials
                    }
                )
            elif "evil-attacker.com" in cors_header:
                print(f"  ✓ CRITICAL: CORS reflects attacker origin")
                self._add_finding(
                    name="CORS Origin Reflection",
                    severity="CRITICAL",
                    path="/",
                    description="CORS reflects arbitrary origins - XSS/CSRF possible",
                    details={"reflected_origin": cors_header}
                )
        except Exception as e:
            print(f"  [Error] CORS scan: {e}")
    
    # ═══════════════════════════════════════════════════════════
    # SCAN 4: HTTP METHOD ABUSE
    # ═══════════════════════════════════════════════════════════
    
    async def _scan_http_methods(self):
        """Test HTTP methods"""
        print("\n[SCAN 4] Testing HTTP Methods...")
        
        dangerous_methods = ["PUT", "DELETE", "PATCH"]
        safe_methods = ["HEAD", "OPTIONS"]
        
        for method in dangerous_methods:
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.request(method, self.base_url, timeout=5, ssl=False) as resp:
                        if resp.status < 400:
                            print(f"  ⚠ {method} allowed (status {resp.status})")
                            self._add_finding(
                                name=f"HTTP {method} Method Enabled",
                                severity="MEDIUM",
                                path="/",
                                description=f"Server accepts {method} requests",
                                details={"method": method, "status": resp.status}
                            )
            except:
                pass
    
    # ═══════════════════════════════════════════════════════════
    # SCAN 5: JAVASCRIPT SECRETS
    # ═══════════════════════════════════════════════════════════
    
    async def _scan_js_secrets(self):
        """Scan JavaScript untuk secrets"""
        print("\n[SCAN 5] Scanning JavaScript for Secrets...")
        
        if not self.homepage_content:
            return
        
        # Patterns untuk detect secrets
        secret_patterns = [
            ("API_KEY", r'api[_-]?key["\']?\s*[:=]\s*["\']([a-zA-Z0-9_\-]{20,})["\']'),
            ("AWS_KEY", r'(AKIA[0-9A-Z]{16})'),
            ("JWT", r'(eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*)'),
            ("DATABASE_URL", r'(mongodb|mysql|postgres|redis)://[^\s"\'<>]+'),
            ("PRIVATE_KEY", r'-----BEGIN (?:RSA )?PRIVATE KEY-----'),
        ]
        
        for name, pattern in secret_patterns:
            matches = re.findall(pattern, self.homepage_content)
            if matches:
                # Mask value
                masked = matches[0][:10] + "..." if len(matches[0]) > 10 else matches[0]
                print(f"  ✓ Found {name}: {masked}")
                
                self._add_finding(
                    name=f"Secret in JavaScript: {name}",
                    severity="CRITICAL",
                    path="<inline-js>",
                    description=f"Sensitive {name} found in frontend code",
                    details={"pattern": name, "sample": masked}
                )
    
    # ═══════════════════════════════════════════════════════════
    # SCAN 6: VERSION DISCLOSURE
    # ═══════════════════════════════════════════════════════════
    
    async def _scan_version_disclosure(self):
        """Scan version disclosure"""
        print("\n[SCAN 6] Checking Version Disclosure...")
        
        html, headers, _ = await self._fetch_full("/")
        
        # Check headers
        version_headers = ["server", "x-powered-by", "x-aspnet-version", "x-runtime"]
        
        for header, value in headers.items():
            header_lower = header.lower()
            if any(vh in header_lower for vh in version_headers):
                if value and len(value) > 0:
                    print(f"  ✓ Version in header: {header} = {value}")
                    self._add_finding(
                        name="Version Disclosure in Headers",
                        severity="LOW",
                        path="<headers>",
                        description=f"Server reveals version via {header}",
                        details={header: value}
                    )
    
    # ═══════════════════════════════════════════════════════════
    # HELPER METHODS
    # ═══════════════════════════════════════════════════════════
    
    async def _fetch(self, url: str) -> Tuple[str, dict]:
        """Fetch URL simple"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=5, ssl=False) as resp:
                    return await resp.text(), resp.headers
        except:
            return None, {}
    
    async def _fetch_full(self, path: str, headers: dict = None) -> Tuple[str, dict, int]:
        """Fetch URL dengan full response info"""
        try:
            url = self.base_url + path
            req_headers = headers or {}
            
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=req_headers, timeout=5, ssl=False) as resp:
                    content = await resp.text()
                    return content, resp.headers, resp.status
        except:
            return None, {}, 0
    
    def _add_finding(self, name: str, severity: str, path: str, description: str, details: dict = None):
        """Add vulnerability finding"""
        self.findings.append({
            "name": name,
            "severity": severity,
            "path": path,
            "description": description,
            "details": details or {},
            "timestamp": datetime.now().isoformat()
        })
