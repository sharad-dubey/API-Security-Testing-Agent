#!/usr/bin/env python3
"""
Security Testing Agent Main Script
Run comprehensive security testing on discovered API endpoints
"""
import argparse
import logging
import os
import sys
from datetime import datetime

# Add src to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.security_testing_agent import APISecurityTestingAgent
from config.settings import Config

def setup_logging(log_level="INFO"):
    """Setup logging configuration"""
    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(f'{Config.OUTPUT_DIR}/security_testing.log'),
            logging.StreamHandler(sys.stdout)
        ]
    )

def find_latest_discovery_catalog():
    """Find the latest API discovery catalog"""
    try:
        catalog_files = [f for f in os.listdir(Config.OUTPUT_DIR) if f.startswith('api_catalog_') and f.endswith('.json')]
        if not catalog_files:
            return None
        
        # Sort by modification time and get the latest
        catalog_files.sort(key=lambda f: os.path.getmtime(os.path.join(Config.OUTPUT_DIR, f)), reverse=True)
        return os.path.join(Config.OUTPUT_DIR, catalog_files[0])
    except:
        return None

def main():
    """Main function to run security testing"""
    parser = argparse.ArgumentParser(description='API Security Testing Agent')
    parser.add_argument('--target', '-t', default=Config.TARGET_BASE_URL,
                       help='Target API base URL')
    parser.add_argument('--catalog', '-c', 
                       help='Path to API discovery catalog JSON file')
    parser.add_argument('--output', '-o', default=Config.OUTPUT_DIR,
                       help='Output directory for reports')
    parser.add_argument('--log-level', default='INFO',
                       choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'],
                       help='Logging level')
    parser.add_argument('--mode', default='comprehensive',
                       choices=['comprehensive', 'auth', 'injection', 'business'],
                       help='Testing mode')
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.log_level)
    logger = logging.getLogger(__name__)
    
    print("🔒 API Security Testing Agent Starting...")
    print(f"Target: {args.target}")
    print(f"Output Directory: {args.output}")
    
    # Find discovery catalog if not provided
    catalog_path = args.catalog
    if not catalog_path:
        catalog_path = find_latest_discovery_catalog()
        if catalog_path:
            print(f"Using latest discovery catalog: {catalog_path}")
        else:
            logger.warning("No API discovery catalog found. Running without endpoint data.")
    
    # Ensure output directory exists
    os.makedirs(args.output, exist_ok=True)
    
    try:
        # Initialize security testing agent
        agent = APISecurityTestingAgent(
            target_url=args.target,
            discovery_catalog_path=catalog_path
        )
        
        print(f"\n📊 Starting {args.mode} security testing...")
        print(f"Number of endpoints to test: {len(agent.endpoints)}")
        
        # Run security tests based on mode
        if args.mode == 'comprehensive':
            results = agent.run_comprehensive_security_tests()
        elif args.mode == 'auth':
            results = {"test_summary": {}, "vulnerabilities": [], "endpoints": []}
            agent.test_authentication_mechanisms()
            agent.test_authorization_controls()
            results = agent.security_results
        elif args.mode == 'injection':
            results = {"test_summary": {}, "vulnerabilities": [], "endpoints": []}
            agent.test_input_validation()
            results = agent.security_results
        elif args.mode == 'business':
            results = {"test_summary": {}, "vulnerabilities": [], "endpoints": []}
            agent.test_business_logic()
            agent.test_rate_limiting()
            results = agent.security_results
        
        # Display results summary
        summary = results.get('test_summary', {})
        vulnerabilities = results.get('vulnerabilities', [])
        
        print(f"\n🎯 Security Testing Complete!")
        print(f"📈 Results Summary:")
        print(f"   Total Tests: {summary.get('total_tests', 0)}")
        print(f"   Vulnerabilities Found: {summary.get('vulnerabilities_found', 0)}")
        print(f"   Critical: {summary.get('critical_vulnerabilities', 0)}")
        print(f"   High: {summary.get('high_vulnerabilities', 0)}")
        print(f"   Medium: {summary.get('medium_vulnerabilities', 0)}")
        print(f"   Low: {summary.get('low_vulnerabilities', 0)}")
        
        # Display critical and high vulnerabilities
        critical_high_vulns = [v for v in vulnerabilities if v.get('severity') in ['Critical', 'High']]
        if critical_high_vulns:
            print(f"\n🚨 Critical & High Risk Vulnerabilities:")
            for vuln in critical_high_vulns:
                print(f"   {vuln.get('severity')} - {vuln.get('title')} at {vuln.get('endpoint')}")
        
        # Save reports
        print(f"\n💾 Saving security testing reports...")
        report_paths = agent.save_security_report(args.output)
        
        print(f"✅ Reports saved:")
        print(f"   JSON Report: {report_paths['json_report']}")
        print(f"   HTML Report: {report_paths['html_report']}")
        
        # Security recommendations
        if vulnerabilities:
            print(f"\n🔧 Security Recommendations:")
            print(f"   1. Address all critical and high severity vulnerabilities immediately")
            print(f"   2. Implement proper authentication and authorization controls")
            print(f"   3. Add input validation and sanitization")
            print(f"   4. Implement rate limiting and monitoring")
            print(f"   5. Regular security testing and code reviews")
        else:
            print(f"\n🎉 No vulnerabilities detected! The API appears to be secure.")
        
        print(f"\n📋 Security testing completed successfully!")
        
        return 0 if summary.get('vulnerabilities_found', 0) == 0 else 1
        
    except KeyboardInterrupt:
        logger.info("Security testing interrupted by user")
        return 1
    except Exception as e:
        logger.error(f"Security testing failed: {e}")
        return 1

if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)
