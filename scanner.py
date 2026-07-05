#!/usr/bin/env python3
"""
WEB SCANNER - Smart Context-Aware Security Scanner
Termux Compatible Version (Non-Root)
Author: @tanpabicara123
"""

import asyncio
import sys
import os
from datetime import datetime
from typing import Optional
import time

# Add path
current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, current_dir)

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich import box

# Import core modules
try:
    from core.platform_detector import PlatformDetector
    from core.mismatch_analyzer import MismatchAnalyzer
    from core.smart_exploiter import SmartExploiter
    from core.reporter import ReportGenerator
    from core.aggressive_scanner import AggressiveScanner  # ← TAMBAH INI
    MODULES_LOADED = True
except ImportError as e:
    print(f"[!] Error loading modules: {e}")
    MODULES_LOADED = False

console = Console()

def print_banner():
    """Print banner"""
    banner = """
╔════════════════════════════════════════════════════╗
║                                                    ║
║              🔍 WEB SCANNER v1.0 🔍               ║
║     Smart Context-Aware Security Scanner          ║
║                                                    ║
║           Termux Compatible Version                ║
║                                                    ║
╚════════════════════════════════════════════════════╝
    """
    console.print(banner, style="bold cyan")

def get_target_input() -> Optional[str]:
    """Get target from user"""
    console.print("\n" + "="*60)
    console.print("[bold cyan]📍 TARGET CONFIGURATION[/bold cyan]")
    console.print("="*60)
    
    while True:
        console.print("\n[bold]Masukkan target domain:[/bold]")
        console.print("[dim]Contoh: medanyoungcctv.id, example.com, google.com[/dim]")
        
        target = input("\n➜ Target: ").strip()
        
        if not target:
            console.print("[red]❌ Target tidak boleh kosong![/red]")
            continue
        
        # Validate domain
        if not _validate_domain(target):
            console.print("[red]❌ Format domain tidak valid![/red]")
            console.print("[dim]Format yang benar: domain.com atau subdomain.domain.com[/dim]")
            continue
        
        # Confirm
        console.print(f"\n[bold]Target yang dipilih:[/bold] [cyan]{target}[/cyan]")
        
        confirm = input("[bold]Lanjutkan? (y/N):[/bold] ").strip().lower()
        
        if confirm == 'y':
            return target
        else:
            console.print("[yellow]Input dibatalkan. Silakan masukkan target lagi.[/yellow]")

def _validate_domain(domain: str) -> bool:
    """Validate domain format"""
    import re
    pattern = r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return bool(re.match(pattern, domain))

def print_progress(stage: str, message: str, is_complete: bool = False):
    """Print progress message Termux-friendly"""
    if is_complete:
        console.print(f"[green]✓[/green] {message}")
    else:
        console.print(f"[cyan]...[/cyan] {message}")

def display_platform_info(platform_data: dict):
    """Display platform detection results"""
    console.print("\n" + "="*60)
    console.print("[bold cyan]🔍 HASIL DETEKSI PLATFORM[/bold cyan]")
    console.print("="*60)
    
    table = Table(show_header=True, header_style="bold cyan", box=box.ROUNDED)
    table.add_column("Aspek", style="yellow", width=20)
    table.add_column("Hasil", style="white", width=38)
    
    platform = platform_data.get("platform", "unknown").upper()
    confidence = platform_data.get("confidence", 0)
    
    # Color based on confidence
    if confidence >= 80:
        conf_style = "green"
    elif confidence >= 60:
        conf_style = "yellow"
    else:
        conf_style = "red"
    
    table.add_row("Platform", f"[bold cyan]{platform}[/bold cyan]")
    table.add_row("Confidence", f"[{conf_style}]{confidence}%[/{conf_style}]")
    table.add_row("Metode Deteksi", f"[dim]{', '.join(platform_data.get('detection_methods', []))}[/dim]")
    
    if platform_data.get("technologies"):
        tech_str = ", ".join(platform_data.get("technologies", []))
        table.add_row("Teknologi", f"[dim]{tech_str}[/dim]")
    
    console.print(table)

def display_mismatch_info(mismatch_data: dict):
    """Display mismatch analysis"""
    console.print("\n" + "="*60)
    console.print("[bold yellow]⚖️  ANALISIS PLATFORM MISMATCH[/bold yellow]")
    console.print("="*60)
    
    mismatch_score = mismatch_data.get("mismatch_score", 0)
    risk_level = mismatch_data.get("risk_level", "UNKNOWN")
    functionality = mismatch_data.get("detected_functionality", [])
    
    # Color mapping
    risk_colors = {
        "CRITICAL": "red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "green",
        "MINIMAL": "green"
    }
    
    risk_color = risk_colors.get(risk_level, "white")
    
    # Display score dengan visual bar
    console.print(f"\n[bold]Mismatch Score:[/bold]")
    bar_length = mismatch_score // 10
    empty_length = 10 - bar_length
    bar = "█" * bar_length + "░" * empty_length
    console.print(f"  [{risk_color}]{bar}[/{risk_color}] {mismatch_score}%")
    
    console.print(f"\n[bold]Risk Level:[/bold] [{risk_color}]{risk_level}[/{risk_color}]")
    
    # Functionality
    if functionality:
        console.print(f"\n[bold]Fitur Website yang Terdeteksi:[/bold]")
        for func in functionality:
            console.print(f"  • {func}")
    else:
        console.print(f"\n[bold]Fitur Website yang Terdeteksi:[/bold] [dim]Tidak ada[/dim]")
    
    # Recommendations
    recommendations = mismatch_data.get("recommendations", [])
    if recommendations:
        console.print(f"\n[bold]💡 Rekomendasi:[/bold]")
        for i, rec in enumerate(recommendations, 1):
            console.print(f"  {i}. {rec}")

def display_exploitation_results(exploit_data: dict):
    """Display exploitation results"""
    console.print("\n" + "="*60)
    console.print("[bold red]💀 HASIL SMART EXPLOITATION[/bold red]")
    console.print("="*60)
    
    if exploit_data.get("skipped"):
        console.print("[dim]Fase exploitation dilewati: " + exploit_data.get("reason", "") + "[/dim]")
        return
    
    exploits = exploit_data.get("exploits", [])
    total = len(exploits)
    successful = len([e for e in exploits if e.get("success")])
    
    # Summary
    console.print(f"\n[bold]Ringkasan:[/bold]")
    console.print(f"  Total Exploits: {total}")
    console.print(f"  Berhasil: [bold red]{successful}[/bold red]")
    console.print(f"  Gagal: {total - successful}")
    
    if successful == 0:
        console.print("\n[dim]Tidak ada exploitation yang berhasil.[/dim]")
        return
    
    # Exploit table
    console.print(f"\n[bold]Hasil Exploitation yang Berhasil:[/bold]")
    
    table = Table(show_header=True, header_style="bold red", box=box.ROUNDED)
    table.add_column("Nama Exploit", style="cyan", width=30)
    table.add_column("Target", style="white", width=20)
    table.add_column("Impact", style="red", width=10)
    
    for exploit in exploits:
        if exploit.get("success"):
            table.add_row(
                exploit.get("name", "Unknown")[:28],
                exploit.get("target", "")[:18],
                exploit.get("impact", "MEDIUM")
            )
    
    console.print(table)

def display_final_report(domain: str, platform_data: dict, mismatch_data: dict, exploit_data: dict):
    """Display final report"""
    console.print("\n" + "="*60)
    console.print("[bold green]📊 LAPORAN AKHIR[/bold green]")
    console.print("="*60)
    
    mismatch_score = mismatch_data.get("mismatch_score", 0)
    risk_level = mismatch_data.get("risk_level", "UNKNOWN")
    
    # Determine overall risk
    if mismatch_score >= 70:
        overall_risk = "CRITICAL"
        risk_emoji = "🚨"
    elif mismatch_score >= 50:
        overall_risk = "HIGH"
        risk_emoji = "⚠️"
    elif mismatch_score >= 30:
        overall_risk = "MEDIUM"
        risk_emoji = "⚡"
    else:
        overall_risk = "LOW"
        risk_emoji = "ℹ️"
    
    # Report
    report_text = f"""
{risk_emoji} OVERALL RISK LEVEL: [bold]{overall_risk}[/bold]

[bold]Target:[/bold] {domain}
[bold]Platform:[/bold] {platform_data.get('platform', 'Unknown').upper()}
[bold]Mismatch Score:[/bold] {mismatch_score}%
[bold]Waktu Report:[/bold] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

[bold cyan]REKOMENDASI:[/bold cyan]
"""
    
    recommendations = mismatch_data.get("recommendations", [])
    if recommendations:
        for i, rec in enumerate(recommendations[:5], 1):
            report_text += f"\n  {i}. {rec}"
    
    console.print(Panel(report_text.strip(), border_style="green", padding=(1, 2)))

async def scan_website(domain: str):
    """Main scan function"""
    
    if not MODULES_LOADED:
        console.print("[red]❌ Core modules tidak terload![/red]")
        return
    
    console.print(f"\n[bold]🔍 Memulai scan untuk:[/bold] [cyan]{domain}[/cyan]")
    console.print(f"[dim]Waktu: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]")
    
    results = {
        "domain": domain,
        "timestamp": datetime.now().isoformat(),
        "phases": {}
    }
    
    # ==================== PHASE 1: PLATFORM DETECTION ====================
    console.print("\n" + "="*60)
    console.print("[bold cyan]PHASE 1: DETEKSI PLATFORM[/bold cyan]")
    console.print("="*60)
    
    print_progress("1", "Mendeteksi platform website...")
    
    try:
        detector = PlatformDetector(domain)
        platform_data = await detector.detect()
        results["phases"]["platform_detection"] = platform_data
        print_progress("1", "Deteksi platform selesai!", True)
    except Exception as e:
        console.print(f"[red]❌ Error pada phase 1: {e}[/red]")
        return
    
    display_platform_info(platform_data)
    
    # ==================== PHASE 2: MISMATCH ANALYSIS ====================
    console.print("\n" + "="*60)
    console.print("[bold yellow]PHASE 2: ANALISIS MISMATCH[/bold yellow]")
    console.print("="*60)
    
    print_progress("2", "Menganalisis mismatch platform...")
    
    try:
        analyzer = MismatchAnalyzer(domain, platform_data)
        mismatch_data = await analyzer.analyze()
        results["phases"]["mismatch_analysis"] = mismatch_data
        print_progress("2", "Analisis mismatch selesai!", True)
    except Exception as e:
        console.print(f"[red]❌ Error pada phase 2: {e}[/red]")
        return
    
    display_mismatch_info(mismatch_data)
    
    # ==================== PHASE 3: SMART EXPLOITATION ====================
    mismatch_score = mismatch_data.get("mismatch_score", 0)
    
    if mismatch_score >= 50:
        console.print("\n" + "="*60)
        console.print("[bold red]PHASE 3: SMART EXPLOITATION[/bold red]")
        console.print("="*60)
        
        console.print(f"\n[bold yellow]⚠️  Mismatch score tinggi ({mismatch_score}%)![/bold yellow]")
        console.print("[dim]Melanjutkan dengan smart exploitation...[/dim]\n")
        
        print_progress("3", "Mengeksekusi smart exploits...")
        
        try:
            exploiter = SmartExploiter(domain, platform_data, mismatch_data)
            exploit_data = await exploiter.execute()
            results["phases"]["smart_exploitation"] = exploit_data
            print_progress("3", "Eksekusi smart exploits selesai!", True)
        except Exception as e:
            console.print(f"[red]❌ Error pada phase 3: {e}[/red]")
            exploit_data = {"skipped": True, "reason": str(e)}
            results["phases"]["smart_exploitation"] = exploit_data
        
        display_exploitation_results(exploit_data)
        
        # ==================== PHASE 3B: AGGRESSIVE SCAN ====================
        console.print("\n" + "="*60)
        console.print("[bold red]PHASE 3B: AGGRESSIVE SCAN FOR REAL VULNERABILITIES[/bold red]")
        console.print("="*60)
        
        print_progress("3B", "Scanning untuk real vulnerabilities...")
        
        try:
            aggressive = AggressiveScanner(domain)
            aggressive_results = await aggressive.scan()
            results["phases"]["aggressive_scan"] = aggressive_results
            print_progress("3B", "Aggressive scan selesai!", True)
            
            # Display summary
            console.print(f"\n[green]✓ Aggressive Scan Complete")
            console.print(f"  Total findings: {aggressive_results['total_findings']}")
            console.print(f"  CRITICAL: {aggressive_results['critical']}")
            console.print(f"  HIGH: {aggressive_results['high']}")
            
            # Display findings
            if aggressive_results['findings']:
                console.print(f"\n[bold red]🔴 VULNERABILITIES FOUND:[/bold red]")
                for finding in aggressive_results['findings'][:10]:
                    severity_color = "red" if finding['severity'] == "CRITICAL" else "yellow" if finding['severity'] == "HIGH" else "dim"
                    console.print(f"\n  [{severity_color}]{finding['severity']}[/{severity_color}] {finding['name']}")
                    console.print(f"    Path: {finding['path']}")
                    console.print(f"    {finding['description']}")
        
        except Exception as e:
            console.print(f"[red]❌ Error pada phase 3B: {e}[/red]")
            import traceback
            console.print(f"[dim]{traceback.format_exc()}[/dim]")
    
    else:
        console.print(f"\n[dim]ℹ️  Mismatch score rendah ({mismatch_score}%). Melewati fase exploitation.[/dim]")
        results["phases"]["smart_exploitation"] = {"skipped": True, "reason": "Low mismatch score"}

    
    # ==================== PHASE 4: REPORT GENERATION ====================
    console.print("\n" + "="*60)
    console.print("[bold green]PHASE 4: PEMBUATAN LAPORAN[/bold green]")
    console.print("="*60)
    
    print_progress("4", "Membuat laporan final...")
    
    try:
        reporter = ReportGenerator(results)
        report = reporter.generate()
        results["full_report"] = report
        print_progress("4", "Pembuatan laporan selesai!", True)
    except Exception as e:
        console.print(f"[red]❌ Error pada phase 4: {e}[/red]")
    
    # ==================== FINAL REPORT ====================
    display_final_report(domain, platform_data, mismatch_data, 
                        results["phases"].get("smart_exploitation", {}))
    
    # ==================== SAVE REPORT ====================
    safe_domain = domain.replace('.', '_')
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"reports/scan_{safe_domain}_{timestamp}.json"
    
    import json
    os.makedirs("reports", exist_ok=True)
    
    try:
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        console.print(f"\n[green]✅ Laporan lengkap tersimpan ke:[/green]")
        console.print(f"[bold cyan]   {filename}[/bold cyan]")
    except Exception as e:
        console.print(f"[red]❌ Gagal menyimpan laporan: {e}[/red]")
    
    return results

def main():
    """Main entry point"""
    print_banner()
    
    if not MODULES_LOADED:
        console.print("[red]❌ Core modules tidak terload![/red]")
        console.print("[yellow]Pastikan file-file ini ada di folder core/:[/yellow]")
        console.print("  • platform_detector.py")
        console.print("  • mismatch_analyzer.py")
        console.print("  • smart_exploiter.py")
        console.print("  • reporter.py")
        return
    
    # Get target
    target = get_target_input()
    
    if not target:
        console.print("[red]❌ Target tidak valid![/red]")
        return
    
    # Run scan
    try:
        asyncio.run(scan_website(target))
    except KeyboardInterrupt:
        console.print("\n[yellow]⚠️  Scan dihentikan oleh user.[/yellow]")
    except Exception as e:
        console.print(f"\n[red]❌ Error: {e}[/red]")

if __name__ == "__main__":
    main()
