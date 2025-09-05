#!/usr/bin/env python3

import sys
import os
import requests

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.security_testing_agent import APISecurityTestingAgent

def test_specific_vulnerabilities():
    print("=== Testing Specific VAmPI Vulnerabilities ===")
    
    # Create security agent
    agent = APISecurityTestingAgent("http://localhost:5000")
    
    # Clear any existing vulnerabilities
    agent.security_results["vulnerabilities"] = []
    
    print("\n1. Testing SQL Injection Detection...")
    # Test direct response detection
    response = requests.get("http://localhost:5000/users/v1/1", timeout=10)
    print(f"   Response status: {response.status_code}")
    print(f"   Response length: {len(response.text)}")
    
    is_sql_vuln = agent.detect_sql_injection_response(response, "1")
    print(f"   SQL injection detected: {is_sql_vuln}")
    
    if is_sql_vuln:
        print("   ✓ SQL injection detection working!")
    else:
        print("   ✗ SQL injection detection failed!")
        # Show first 500 chars of response
        print(f"   Response preview: {response.text[:500]}...")
    
    print("\n2. Testing SQL Injection Method...")
    agent.test_sql_injection()
    sql_vulns = [v for v in agent.security_results["vulnerabilities"] if v["id"] == "SQLI_001"]
    print(f"   SQL injection vulnerabilities found: {len(sql_vulns)}")
    
    print("\n3. Testing BOLA (Broken Object Level Authorization)...")
    agent.test_broken_object_level_authorization()
    bola_vulns = [v for v in agent.security_results["vulnerabilities"] if v["id"] == "AUTHZ_001"]
    print(f"   BOLA vulnerabilities found: {len(bola_vulns)}")
    
    print("\n4. Testing Excessive Data Exposure...")
    agent.test_excessive_data_exposure()
    data_vulns = [v for v in agent.security_results["vulnerabilities"] if v["id"] == "DATA_001"]
    print(f"   Data exposure vulnerabilities found: {len(data_vulns)}")
    
    print("\n5. Testing Mass Assignment...")
    agent.test_mass_assignment()
    mass_vulns = [v for v in agent.security_results["vulnerabilities"] if v["id"] == "MASS_001"]
    print(f"   Mass assignment vulnerabilities found: {len(mass_vulns)}")
    
    print("\n6. Testing Broken Authentication...")
    agent.test_broken_user_authentication()
    auth_vulns = [v for v in agent.security_results["vulnerabilities"] if v["id"].startswith("AUTH_")]
    print(f"   Authentication vulnerabilities found: {len(auth_vulns)}")
    
    print("\n7. Testing Improper Assets Management...")
    agent.test_improper_assets_management()
    assets_vulns = [v for v in agent.security_results["vulnerabilities"] if v["id"] == "ASSETS_001"]
    print(f"   Assets management vulnerabilities found: {len(assets_vulns)}")
    
    print(f"\n=== TOTAL VULNERABILITIES FOUND: {len(agent.security_results['vulnerabilities'])} ===")
    for vuln in agent.security_results['vulnerabilities']:
        print(f"- {vuln['id']}: {vuln['title']} (CVSS: {vuln.get('cvss_score', 'N/A')})")
    
    return agent.security_results

if __name__ == "__main__":
    test_specific_vulnerabilities()
