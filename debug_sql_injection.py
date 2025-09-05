#!/usr/bin/env python3

import json
import sys
import os
import requests

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.security_testing_agent import APISecurityTestingAgent

def debug_sql_injection():
    print("=== Debug SQL Injection Detection ===")
    
    # Test the detection method directly
    agent = APISecurityTestingAgent("http://localhost:5000")
    
    # Test a direct request to VAmPI
    response = requests.get("http://localhost:5000/users/v1/1", timeout=10)
    print(f"Response status: {response.status_code}")
    print(f"Response text length: {len(response.text)}")
    
    # Test the detection method
    is_vulnerable = agent.detect_sql_injection_response(response, "1")
    print(f"Detection result: {is_vulnerable}")
    
    # Check if any SQL error indicators are in the response
    response_text = response.text.lower()
    sql_indicators = ['sqlite3.operationalerror', 'no such table', 'sql:', 'traceback', 'sqlite3']
    found_indicators = [indicator for indicator in sql_indicators if indicator in response_text]
    print(f"Found SQL indicators: {found_indicators}")
    
    # Now run the actual SQL injection test method
    print("\n=== Running SQL Injection Test Method ===")
    
    # Reset vulnerabilities
    agent.security_results["vulnerabilities"] = []
    
    # Run the test
    agent.test_sql_injection()
    
    print(f"Vulnerabilities after SQL injection test: {len(agent.security_results['vulnerabilities'])}")
    for vuln in agent.security_results['vulnerabilities']:
        print(f"- {vuln['id']}: {vuln['title']}")

if __name__ == "__main__":
    debug_sql_injection()
