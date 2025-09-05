#!/usr/bin/env python3

import json
import sys
import os

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.security_testing_agent import APISecurityTestingAgent
from src.html_generator import HTMLGenerator

def test_security_with_report():
    print("=== Testing Security Agent with HTML Report ===")
    
    # Load the latest catalog
    catalog_file = './output/api_catalog_20250905_220518.json'
    
    # Create security agent
    security_agent = APISecurityTestingAgent("http://localhost:5000", catalog_file)
    
    # Run tests
    print("Running comprehensive security tests...")
    results = security_agent.run_comprehensive_security_tests()
    
    print(f"\nVulnerabilities found: {len(results['vulnerabilities'])}")
    for vuln in results['vulnerabilities']:
        print(f"- {vuln['id']}: {vuln['title']} (CVSS: {vuln.get('cvss_score', 'N/A')})")
    
    # Generate HTML report
    html_generator = HTMLGenerator()
    html_content = html_generator.generate_security_report(results)
    
    # Save HTML report
    html_file = './output/security_report_20250905.html'
    with open(html_file, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    print(f"\nHTML security report saved to: {html_file}")
    
    # Also save JSON results
    json_file = './output/security_results_20250905.json'
    with open(json_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2)
    
    print(f"JSON security results saved to: {json_file}")
    
    return results

if __name__ == "__main__":
    test_security_with_report()
