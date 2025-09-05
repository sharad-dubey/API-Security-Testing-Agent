#!/usr/bin/env python3
"""
Complete API Discovery + Security Testing Pipeline
Runs both discovery and security testing in a single command
"""

import sys
import os
import json
import subprocess
import argparse
from datetime import datetime

def run_command(cmd, description):
    """Run a command and handle errors"""
    print(f"\n{'='*60}")
    print(f"🔄 {description}")
    print(f"{'='*60}")
    
    try:
        result = subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
        print(result.stdout)
        if result.stderr:
            print("STDERR:", result.stderr)
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ ERROR: {e}")
        print(f"STDOUT: {e.stdout}")
        print(f"STDERR: {e.stderr}")
        return False

def main():
    parser = argparse.ArgumentParser(description='Run complete API Discovery + Security Testing pipeline')
    parser.add_argument('--target', default='http://localhost:5000', help='Target URL (default: http://localhost:5000)')
    parser.add_argument('--output-dir', default='./output', help='Output directory (default: ./output)')
    parser.add_argument('--mode', default='direct', help='Discovery mode (default: direct)')
    args = parser.parse_args()

    print("🚀 API Discovery Agent - Complete Pipeline")
    print("=" * 60)
    print(f"Target: {args.target}")
    print(f"Output Directory: {args.output_dir}")
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    # Step 1: API Discovery
    discovery_cmd = f"python main.py --target {args.target} --mode {args.mode}"
    if not run_command(discovery_cmd, "Running API Discovery"):
        print("❌ API Discovery failed. Stopping pipeline.")
        return 1

    # Step 2: Security Testing with Report
    security_cmd = "python test_security_with_report.py"
    if not run_command(security_cmd, "Running Security Testing with Report Generation"):
        print("❌ Security Testing failed. Stopping pipeline.")
        return 1

    # Step 3: Summary
    print(f"\n{'='*60}")
    print("✅ PIPELINE COMPLETED SUCCESSFULLY!")
    print(f"{'='*60}")
    
    # List generated files
    try:
        import glob
        output_files = glob.glob(os.path.join(args.output_dir, "*"))
        if output_files:
            print("\n📁 Generated Files:")
            for file in sorted(output_files):
                file_size = os.path.getsize(file) if os.path.isfile(file) else 0
                file_type = "📄" if file.endswith(('.json', '.md', '.html')) else "📁"
                print(f"  {file_type} {os.path.basename(file)} ({file_size:,} bytes)")
        
        # Show latest reports
        latest_files = {
            'discovery_catalog': max([f for f in output_files if 'api_catalog_' in f and f.endswith('.json')], default=None, key=os.path.getctime),
            'discovery_report': max([f for f in output_files if 'discovery_report_' in f and f.endswith('.md')], default=None, key=os.path.getctime),
            'security_report': max([f for f in output_files if 'security_report_' in f and f.endswith('.html')], default=None, key=os.path.getctime),
            'security_results': max([f for f in output_files if 'security_results_' in f and f.endswith('.json')], default=None, key=os.path.getctime)
        }
        
        print(f"\n🎯 Latest Reports:")
        for report_type, file_path in latest_files.items():
            if file_path:
                print(f"  📊 {report_type.replace('_', ' ').title()}: {os.path.basename(file_path)}")
        
        # Load and display summary
        if latest_files['discovery_catalog']:
            try:
                with open(latest_files['discovery_catalog'], 'r') as f:
                    catalog = json.load(f)
                    endpoints = len(catalog.get('endpoints', []))
                    accuracy = catalog.get('discovery_summary', {}).get('accuracy_percentage', 0)
                    print(f"\n📈 Discovery Results:")
                    print(f"  🎯 Endpoints Found: {endpoints}")
                    print(f"  📊 Accuracy: {accuracy}%")
            except Exception as e:
                print(f"  ⚠️ Could not read discovery summary: {e}")
        
        if latest_files['security_results']:
            try:
                with open(latest_files['security_results'], 'r') as f:
                    security = json.load(f)
                    vulnerabilities = len(security.get('vulnerabilities', []))
                    print(f"\n🛡️ Security Results:")
                    print(f"  🚨 Vulnerabilities Found: {vulnerabilities}")
                    for vuln in security.get('vulnerabilities', []):
                        cvss = vuln.get('cvss_score', 'N/A')
                        print(f"    • {vuln.get('title', 'Unknown')} (CVSS: {cvss})")
            except Exception as e:
                print(f"  ⚠️ Could not read security summary: {e}")
                
    except Exception as e:
        print(f"⚠️ Could not list output files: {e}")

    print(f"\n🎉 Complete pipeline finished successfully!")
    print(f"📁 View reports in: {args.output_dir}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
