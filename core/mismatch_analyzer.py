"""
Mismatch Analyzer Module - SMART VERSION
Deteksi catch-all routing dengan content comparison
"""

import asyncio
from typing import Dict, List, Tuple
import aiohttp
import hashlib

class MismatchAnalyzer:
    def __init__(self, domain: str, platform_data: dict):
        self.domain = domain
        self.platform_data = platform_data
        self.base_url = f"https://{domain}"
        self.detected_paths = []
        self.homepage_content_hash = None  # Hash of homepage
    
    async def analyze(self) -> dict:
        """Analyze platform mismatch score"""
        
        platform = self.platform_data.get("platform", "unknown")
        
        # First, get homepage content hash untuk catch-all detection
        await self._get_homepage_hash()
        
        # Detect actual functionality
        functionality = await self._detect_functionality()
        
        # Calculate mismatch score
        mismatch_score = self._calculate_mismatch(platform, functionality)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(platform, mismatch_score, functionality)
        
        print(f"\n[DEBUG] Platform: {platform}")
        print(f"[DEBUG] Detected paths: {self.detected_paths}")
        print(f"[DEBUG] Functionality: {functionality}")
        print(f"[DEBUG] Mismatch score: {mismatch_score}%")
        
        return {
            "platform": platform,
            "detected_functionality": functionality,
            "detected_paths": self.detected_paths,
            "mismatch_score": mismatch_score,
            "risk_level": self._get_risk_level(mismatch_score),
            "recommendations": recommendations,
            "attack_vectors": self._get_attack_vectors(platform, functionality),
            "routing_type": "catch-all" if self.homepage_content_hash else "normal"
        }
    
    async def _get_homepage_hash(self):
        """
        Get homepage content hash
        Gunakan untuk detect catch-all routing
        """
        try:
            html, _ = await self._fetch_page("/")
            if html:
                self.homepage_content_hash = hashlib.md5(html.encode()).hexdigest()
                print(f"[DEBUG] Homepage hash: {self.homepage_content_hash}")
        except:
            pass
    
    async def _detect_functionality(self) -> List[str]:
        """Detect apa yang website benar-benar lakukan"""
        functionality = []
        
        # Paths yang pasti ada untuk e-commerce
        ecommerce_paths = [
            ("/checkout", "checkout_system"),
            ("/cart", "shopping_cart"),
            ("/product", "product_catalog"),
            ("/customer/account", "user_account"),
            ("/api/products", "product_api"),
            ("/graphql", "graphql_api"),
        ]
        
        # Paths yang pasti ada untuk brochure
        brochure_paths = [
            ("/contact", "contact_form"),
            ("/about", "about_page"),
            ("/services", "services_page"),
        ]
        
        print(f"\n[DEBUG] Checking paths for {self.domain}...")
        print("[DEBUG] Using content comparison to detect catch-all routing")
        
        # Test e-commerce paths
        print("[DEBUG] E-commerce paths:")
        for path, func_type in ecommerce_paths:
            exists, reason = await self._path_actually_exists(path)
            print(f"  {path}: {exists} ({reason})")
            if exists:
                functionality.append(func_type)
                self.detected_paths.append(path)
        
        # Test brochure paths
        print("[DEBUG] Brochure paths:")
        for path, func_type in brochure_paths:
            exists, reason = await self._path_actually_exists(path)
            print(f"  {path}: {exists} ({reason})")
            if exists:
                functionality.append(func_type)
                self.detected_paths.append(path)
        
        return functionality
    
    async def _path_actually_exists(self, path: str) -> Tuple[bool, str]:
        """
        Check if path ACTUALLY exists (not catch-all)
        
        Returns: (bool, reason)
        - True jika path different dari homepage
        - False jika path = homepage (catch-all)
        """
        try:
            html, headers = await self._fetch_page(path)
            
            if not html:
                return False, "No content"
            
            # Hitung hash dari response
            content_hash = hashlib.md5(html.encode()).hexdigest()
            
            # Bandingkan dengan homepage hash
            if self.homepage_content_hash:
                if content_hash == self.homepage_content_hash:
                    return False, "Same as homepage (catch-all)"
                else:
                    # Content berbeda dari homepage = path likely exists
                    return True, "Different content"
            
            # Jika homepage hash tidak ada, gunakan heuristic:
            # - Jika content sangat kecil (< 500 bytes) = likely error page
            # - Jika content > 3000 bytes = likely homepage atau page valid
            
            if len(html) < 500:
                return False, f"Small content ({len(html)} bytes)"
            else:
                return True, f"Valid content ({len(html)} bytes)"
                
        except Exception as e:
            return False, f"Error: {str(e)[:30]}"
    
    async def _fetch_page(self, path: str) -> Tuple[str, dict]:
        """
        Fetch page content
        Returns: (content, headers)
        """
        try:
            url = f"{self.base_url}{path}"
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get(url, timeout=5, ssl=False, allow_redirects=True) as response:
                        content = await response.text()
                        return content, response.headers
                except asyncio.TimeoutError:
                    return None, {}
                except Exception as e:
                    return None, {}
        except Exception as e:
            return None, {}
    
    def _calculate_mismatch(self, platform: str, functionality: List[str]) -> int:
        """
        Calculate mismatch score 0-100
        """
        
        print(f"\n[DEBUG] Calculating mismatch for platform: {platform}")
        
        if platform == "magento":
            # Cek apakah ada e-commerce features
            ecommerce_features = [
                "checkout_system",
                "shopping_cart", 
                "product_catalog",
                "product_api",
                "graphql_api"
            ]
            
            has_ecommerce = any(feat in functionality for feat in ecommerce_features)
            
            print(f"[DEBUG] Has e-commerce features: {has_ecommerce}")
            print(f"[DEBUG] E-commerce detected: {[f for f in ecommerce_features if f in functionality]}")
            
            if not has_ecommerce:
                print("[DEBUG] Magento without e-commerce = 85% mismatch (CRITICAL)")
                return 85
            else:
                print("[DEBUG] Magento with e-commerce features detected = 20% mismatch")
                return 20
        
        return 50
    
    def _get_risk_level(self, score: int) -> str:
        """Convert score ke risk level"""
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 20:
            return "LOW"
        else:
            return "MINIMAL"
    
    def _generate_recommendations(self, platform: str, score: int, functionality: List[str]) -> List[str]:
        """Generate recommendations"""
        recommendations = []
        
        if platform == "magento" and score >= 70:
            recommendations.append("🔴 CRITICAL: Migrasi dari Magento ke static site generator (Next.js, Hugo, Jekyll)")
            recommendations.append("🔴 Remove unused Magento modules untuk reduce attack surface")
            recommendations.append("🔴 Hapus/secure admin panel jika tidak diperlukan (/admin)")
            recommendations.append("🔴 Reduce hosting costs - Magento overkill untuk brochure site")
        
        if platform == "magento" and "shopping_cart" not in functionality:
            recommendations.append("🟠 Remove e-commerce functionality jika tidak digunakan")
            recommendations.append("🟠 Disable payment gateway integrations")
        
        if score >= 60:
            recommendations.append("🟡 Conduct security audit untuk unused features")
            recommendations.append("🟡 Implement strict access controls di admin interfaces")
        
        return recommendations[:5]
    
    def _get_attack_vectors(self, platform: str, functionality: List[str]) -> List[str]:
        """Get potential attack vectors"""
        vectors = []
        
        if platform == "magento":
            vectors.extend([
                "Admin panel takeover (/admin, /admin123) - default credentials",
                "Magento SQL injection via product catalog",
                "File disclosure via media upload functionality",
                "Configuration file access (/app/etc/env.php)",
                "Unprotected GraphQL API (/graphql introspection)"
            ])
        
        return vectors
