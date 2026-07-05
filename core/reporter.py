"""
Reporter Module
Generate professional security reports
"""

import json
from datetime import datetime
from typing import Dict, List

class ReportGenerator:
    def __init__(self, scan_data: dict):
        self.scan_data = scan_data
    
    def generate(self) -> dict:
        """Generate comprehensive security report"""
        
        report = {
            "metadata": self._generate_metadata(),
            "executive_summary": self._generate_executive_summary(),
            "technical_findings": self._generate_technical_findings(),
            "risk_assessment": self._generate_risk_assessment(),
            "recommendations": self._generate_recommendations(),
            "evidence": self._collect_evidence()
        }
        
        return report
    
    def _generate_metadata(self) -> dict:
        """Generate report metadata"""
        return {
            "generated_at": datetime.now().isoformat(),
            "scanner_version": "1.0.0",
            "target_domain": self.scan_data.get("domain", "unknown"),
            "scan_duration": "N/A",
            "report_id": f"WSR-{datetime.now().strftime('%Y%m%d')}-001"
        }
    
    def _generate_executive_summary(self) -> dict:
        """Generate executive summary untuk non-technical audience"""
        
        platform_data = self.scan_data.get("phases", {}).get("platform_detection", {})
        mismatch_data = self.scan_data.get("phases", {}).get("mismatch_analysis", {})
        exploit_data = self.scan_data.get("phases", {}).get("smart_exploitation", {})
        
        platform = platform_data.get("platform", "unknown")
        mismatch_score = mismatch_data.get("mismatch_score", 0)
        risk_level = mismatch_data.get("risk_level", "UNKNOWN")
        
        summary = f"""
SECURITY ASSESSMENT REPORT
==========================

Target: {self.scan_data.get("domain", "unknown")}
Platform Detected: {platform.upper()}
Platform Mismatch Score: {mismatch_score}% ({risk_level})
Scan Date: {datetime.now().strftime('%Y-%m-%d')}

KEY FINDINGS:
"""
        
        # Add findings dari exploitation jika ada
        if exploit_data and not exploit_data.get("skipped"):
            exploits = exploit_data.get("exploits", [])
            successful = [e for e in exploits if e.get("success")]
            
            if successful:
                summary += f"- {len(successful)} successful exploitation attempts\n"
                
                for exploit in successful[:3]:  # Max 3
                    summary += f"  • {exploit.get('name', 'Unknown')} ({exploit.get('impact', 'MEDIUM')})\n"
        
        # Add dari mismatch analysis
        if mismatch_score >= 70:
            summary += f"- Critical platform mismatch detected\n"
            summary += f"- Using {platform} for simple website creates unnecessary risks\n"
        
        summary += f"\nOVERALL RISK LEVEL: {risk_level}"
        
        return {"text": summary.strip(), "risk_level": risk_level}
    
    def _generate_technical_findings(self) -> List[dict]:
        """Generate technical findings untuk technical audience"""
        findings = []
        
        # Platform detection findings
        platform_data = self.scan_data.get("phases", {}).get("platform_detection", {})
        if platform_data:
            findings.append({
                "category": "Platform Detection",
                "finding": f"Platform: {platform_data.get('platform', 'unknown')}",
                "confidence": f"{platform_data.get('confidence', 0)}%",
                "details": f"Detection methods: {', '.join(platform_data.get('detection_methods', []))}"
            })
        
        # Mismatch analysis findings
        mismatch_data = self.scan_data.get("phases", {}).get("mismatch_analysis", {})
        if mismatch_data:
            findings.append({
                "category": "Platform Mismatch",
                "finding": f"Mismatch Score: {mismatch_data.get('mismatch_score', 0)}%",
                "severity": mismatch_data.get("risk_level", "MEDIUM"),
                "details": f"Detected functionality: {', '.join(mismatch_data.get('detected_functionality', []))}"
            })
        
        # Exploitation findings
        exploit_data = self.scan_data.get("phases", {}).get("smart_exploitation", {})
        if exploit_data and not exploit_data.get("skipped"):
            exploits = exploit_data.get("exploits", [])
            
            for exploit in exploits:
                if exploit.get("success"):
                    findings.append({
                        "category": "Exploitation",
                        "finding": exploit.get("name", "Unknown"),
                        "severity": exploit.get("impact", "MEDIUM"),
                        "details": exploit.get("description", ""),
                        "target": exploit.get("target", "")
                    })
        
        return findings
    
    def _generate_risk_assessment(self) -> dict:
        """Generate risk assessment dengan CVSS-like scoring"""
        
        mismatch_data = self.scan_data.get("phases", {}).get("mismatch_analysis", {})
        exploit_data = self.scan_data.get("phases", {}).get("smart_exploitation", {})
        
        base_score = mismatch_data.get("mismatch_score", 0) / 10  # Convert to 0-10 scale
        
        # Adjust berdasarkan successful exploits
        if exploit_data and not exploit_data.get("skipped"):
            exploits = exploit_data.get("exploits", [])
            successful = [e for e in exploits if e.get("success")]
            
            for exploit in successful:
                impact = exploit.get("impact", "MEDIUM")
                if impact == "CRITICAL":
                    base_score += 2.0
                elif impact == "HIGH":
                    base_score += 1.5
                elif impact == "MEDIUM":
                    base_score += 1.0
                else:
                    base_score += 0.5
        
        # Cap pada 10.0
        final_score = min(10.0, base_score)
        
        # Determine severity
        if final_score >= 9.0:
            severity = "CRITICAL"
        elif final_score >= 7.0:
            severity = "HIGH"
        elif final_score >= 4.0:
            severity = "MEDIUM"
        elif final_score >= 2.0:
            severity = "LOW"
        else:
            severity = "INFO"
        
        return {
            "cvss_score": round(final_score, 1),
            "severity": severity,
            "factors": [
                f"Platform mismatch: {mismatch_data.get('mismatch_score', 0)}%",
                f"Successful exploits: {exploit_data.get('successful', 0) if exploit_data else 0}",
                f"Attack vectors: {len(mismatch_data.get('attack_vectors', []))}"
            ]
        }
    
    def _generate_recommendations(self) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []
        
        mismatch_data = self.scan_data.get("phases", {}).get("mismatch_analysis", {})
        
        # Add dari mismatch analysis
        if mismatch_data:
            recommendations.extend(mismatch_data.get("recommendations", []))
        
        # Generic recommendations
        platform = self.scan_data.get("phases", {}).get("platform_detection", {}).get("platform", "")
        
        if platform == "magento":
            recommendations.extend([
                "Implement Web Application Firewall (WAF)",
                "Regularly update Magento core and extensions",
                "Disable unused Magento modules",
                "Implement strong admin password policies",
                "Regular security audits by qualified professionals"
            ])
        elif platform == "wordpress":
            recommendations.extend([
                "Keep WordPress core and plugins updated",
                "Use strong authentication (2FA recommended)",
                "Implement security plugins like Wordfence",
                "Regular backups and disaster recovery plan",
                "Limit login attempts to prevent brute force"
            ])
        
        # Always include these
        recommendations.extend([
            "Implement HTTPS with proper SSL/TLS configuration",
            "Regular vulnerability scanning and penetration testing",
            "Security awareness training for staff",
            "Incident response plan preparation",
            "Monitor security advisories for used technologies"
        ])
        
        return list(dict.fromkeys(recommendations))[:10]  # Remove duplicates, limit to 10
    
    def _collect_evidence(self) -> List[dict]:
        """Collect evidence dari scan"""
        evidence = []
        
        # Platform detection evidence
        platform_data = self.scan_data.get("phases", {}).get("platform_detection", {})
        if platform_data.get("technologies"):
            evidence.append({
                "type": "technologies_detected",
                "data": platform_data.get("technologies", []),
                "description": "Technologies detected on the website"
            })
        
        # Mismatch evidence
        mismatch_data = self.scan_data.get("phases", {}).get("mismatch_analysis", {})
        if mismatch_data.get("detected_functionality"):
            evidence.append({
                "type": "functionality_detected",
                "data": mismatch_data.get("detected_functionality", []),
                "description": "Actual website functionality detected"
            })
        
        return evidence
