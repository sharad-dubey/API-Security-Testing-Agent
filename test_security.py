#!/usr/bin/env python3

import json
import sys
import os

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.security_testing_agent import APISecurityTestingAgent
from src.api_discovery_agent import APIDiscoveryAgent

def test_security():
    print("=== Testing Security Agent ===")
    
    # Load the latest catalog
    catalog_file = './output/api_catalog_20250905_215956.json'
    with open(catalog_file, 'r') as f:
        catalog = json.load(f)
    
    print(f"Loaded catalog with {len(catalog['endpoints'])} endpoints")
    
    # Create security agent
    security_agent = APISecurityTestingAgent("http://localhost:5000", catalog_file)
    
    # Run tests
    print("Running comprehensive security tests...")
    results = security_agent.run_comprehensive_security_tests()
    
    print(f"\nVulnerabilities found: {len(results['vulnerabilities'])}")
    for vuln in results['vulnerabilities']:
        print(f"- {vuln['id']}: {vuln['title']} (CVSS: {vuln.get('cvss_score', 'N/A')})")
    
    return results

if __name__ == "__main__":
    test_security()
