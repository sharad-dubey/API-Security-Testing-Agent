#!/usr/bin/env python3

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src.security_testing_agent import APISecurityTestingAgent
import requests

def test_detection():
    agent = APISecurityTestingAgent()
    
    # Test SQL injection detection
    print("=== Testing SQL Injection Detection ===")
    response = requests.get("http://localhost:5000/users/v1/1", timeout=10)
    print(f"Response status: {response.status_code}")
    print(f"Response length: {len(response.text)}")
    print(f"Response text preview: {response.text[:200]}")
    
    # Test the detection method
    is_sql_vuln = agent.detect_sql_injection_response(response, "1")
    print(f"SQL injection detected: {is_sql_vuln}")
    
    # Test manual detection
    response_text = response.text.lower()
    sql_indicators = ['sql', 'sqlite', 'operationalerror', 'no such table']
    found = [ind for ind in sql_indicators if ind in response_text]
    print(f"Manual detection found: {found}")
    
    print("\n=== Testing Data Exposure Detection ===")
    response2 = requests.get("http://localhost:5000/users/v1", timeout=10)
    print(f"Response status: {response2.status_code}")
    print(f"Response text preview: {response2.text[:300]}")
    
    # Check for password exposure
    password_indicators = ['users.password', 'password as users_password']
    found_password = [ind for ind in password_indicators if ind in response2.text.lower()]
    print(f"Password exposure found: {found_password}")

if __name__ == "__main__":
    test_detection()
