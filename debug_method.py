#!/usr/bin/env python3

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src.security_testing_agent import APISecurityTestingAgent
import requests

def test_detection_debug():
    agent = APISecurityTestingAgent()
    
    # Test SQL injection detection with debug
    print("=== Testing SQL Injection Detection with Debug ===")
    response = requests.get("http://localhost:5000/users/v1/1", timeout=10)
    print(f"Response status: {response.status_code}")
    
    # Manually check the method logic
    response_text = response.text.lower()
    print(f"Response contains 'operationalerror': {'operationalerror' in response_text}")
    print(f"Response contains 'no such table': {'no such table' in response_text}")
    print(f"Response contains 'sqlite': {'sqlite' in response_text}")
    
    # Check if method exists and works
    print(f"Method exists: {hasattr(agent, 'detect_sql_injection_response')}")
    
    # Call the method
    result = agent.detect_sql_injection_response(response, "1")
    print(f"Method result: {result}")
    
    # Let's check the actual method code by importing and looking at source
    import inspect
    print("Method source:")
    print(inspect.getsource(agent.detect_sql_injection_response))

if __name__ == "__main__":
    test_detection_debug()
