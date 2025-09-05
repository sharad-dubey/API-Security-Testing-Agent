#!/usr/bin/env python3

import requests
import json

def test_endpoint(url, method="GET", data=None):
    print(f"\n=== Testing {method} {url} ===")
    try:
        if method == "GET":
            response = requests.get(url, timeout=10)
        elif method == "PUT":
            response = requests.put(url, json=data, headers={'Content-Type': 'application/json'}, timeout=10)
        elif method == "POST":
            response = requests.post(url, json=data, headers={'Content-Type': 'application/json'}, timeout=10)
        
        print(f"Status Code: {response.status_code}")
        print(f"Headers: {dict(response.headers)}")
        print(f"Response Length: {len(response.text)}")
        print(f"Response Text (first 500 chars): {response.text[:500]}")
        
        # Check for SQL injection indicators
        response_text = response.text.lower()
        sql_indicators = ['sql', 'sqlite', 'database', 'operationalerror', 'traceback', 'no such table']
        found_indicators = [indicator for indicator in sql_indicators if indicator in response_text]
        if found_indicators:
            print(f"SQL INJECTION INDICATORS FOUND: {found_indicators}")
            return True
        return False
        
    except Exception as e:
        print(f"Error: {e}")
        return False

if __name__ == "__main__":
    base_url = "http://localhost:5000"
    
    # Test SQL injection on user endpoint
    print("Testing SQL Injection...")
    sql_found = test_endpoint(f"{base_url}/users/v1/1")
    
    # Test SQL injection on email update
    print("\nTesting SQL Injection on email update...")
    sql_payload = {"email": "test' OR 1=1--"}
    sql_found2 = test_endpoint(f"{base_url}/users/v1/1/email", "PUT", sql_payload)
    
    # Test data exposure
    print("\nTesting Data Exposure...")
    data_found = test_endpoint(f"{base_url}/users/v1")
    
    # Test registration
    print("\nTesting Registration...")
    reg_data = {"username": "testuser", "password": "testpass", "email": "test@test.com"}
    reg_found = test_endpoint(f"{base_url}/users/v1/register", "POST", reg_data)
    
    print(f"\n=== SUMMARY ===")
    print(f"SQL Injection found: {sql_found or sql_found2}")
    print(f"Data exposure found: {data_found}")
    print(f"Registration response: {reg_found}")
