"""
Core API Discovery Agent
This module contains the main agent that discovers and analyzes API endpoints
"""
import json
import logging
import requests
import time
from datetime import datetime
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin, urlparse
import google.generativeai as genai
from config.settings import Config
from src.html_generator import HTMLReportGenerator

# Configure logging
logging.basicConfig(level=getattr(logging, Config.LOG_LEVEL))
logger = logging.getLogger(__name__)

class APIDiscoveryAgent:
    """
    Main API Discovery Agent that acts as a Security Researcher
    to discover, catalog, and analyze API endpoints
    """
    
    def __init__(self):
        self.config = Config()
        self.base_url = self.config.TARGET_BASE_URL
        self.discovered_endpoints = []
        self.session = requests.Session()
        self.session.timeout = self.config.DISCOVERY_TIMEOUT
        self.html_generator = HTMLReportGenerator()
        
        # Initialize Gemini AI
        if self.config.GEMINI_API_KEY:
            try:
                genai.configure(api_key=self.config.GEMINI_API_KEY)
                # Use the configured Gemini model
                self.llm = genai.GenerativeModel(self.config.GEMINI_MODEL)
                logger.info(f"Gemini AI initialized successfully with model: {self.config.GEMINI_MODEL}")
            except Exception as e:
                logger.warning(f"Failed to initialize Gemini AI: {e}. Using fallback risk assessment.")
                self.llm = None
        else:
            logger.warning("Gemini API key not found. Using fallback risk assessment.")
            self.llm = None
            
        logger.info(f"API Discovery Agent initialized for target: {self.base_url}")
    
    def is_target_accessible(self) -> bool:
        """Check if the target application is accessible"""
        try:
            response = self.session.get(self.base_url)
            logger.info(f"Target accessibility check: {response.status_code}")
            return response.status_code < 500
        except Exception as e:
            logger.error(f"Target not accessible: {e}")
            return False
    
    def discover_endpoints(self) -> List[Dict[str, Any]]:
        """
        Main endpoint discovery method
        Combines multiple discovery techniques
        """
        logger.info("Starting API endpoint discovery...")
        
        if not self.is_target_accessible():
            logger.error("Target application is not accessible. Ensure VAmPI is running.")
            return []
        
        # Discovery techniques
        discovered = []
        
        # 1. Path-based discovery
        discovered.extend(self._path_based_discovery())
        
        # 2. Common endpoint scanning
        discovered.extend(self._common_endpoint_scanning())
        
        # 3. Method enumeration for discovered paths
        discovered = self._enumerate_methods(discovered)
        
        # 4. Parameter discovery
        discovered = self._discover_parameters(discovered)
        
        # 5. Authentication analysis
        discovered = self._analyze_authentication(discovered)
        
        # 6. Risk assessment using AI
        discovered = self._assess_risks_with_ai(discovered)
        
        # 7. Remove duplicates and assign unique IDs
        discovered = self._deduplicate_endpoints(discovered)
        
        self.discovered_endpoints = discovered
        logger.info(f"Discovery complete. Found {len(discovered)} endpoints.")
        
        return discovered
    
    def _path_based_discovery(self) -> List[Dict[str, Any]]:
        """Discover endpoints by scanning common API paths"""
        endpoints = []
        
        for path in self.config.COMMON_API_PATHS:
            try:
                url = urljoin(self.base_url, path)
                response = self.session.get(url)
                
                if response.status_code != 404:
                    endpoint = {
                        "path": path,
                        "methods": ["GET"],
                        "status_code": response.status_code,
                        "response_headers": dict(response.headers),
                        "content_type": response.headers.get('content-type', ''),
                        "discovered_via": "path_scanning"
                    }
                    endpoints.append(endpoint)
                    logger.info(f"Found endpoint: {path} (Status: {response.status_code})")
                    
            except Exception as e:
                logger.debug(f"Error scanning path {path}: {e}")
                
        return endpoints
    
    def _common_endpoint_scanning(self) -> List[Dict[str, Any]]:
        """Scan for VAmPI specific endpoints based on requirements and additional security endpoints"""
        endpoints = []
        
        # Complete VAmPI endpoint list from requirements
        vampi_paths = [
            # User Management APIs (from requirements)
            "/users/v1",                    # List all users
            "/users/v1/register",          # User registration  
            "/users/v1/login",             # User authentication
            "/books/v1",                   # List all books
            
            # Additional security-relevant endpoints to discover
            "/users/v1/admin",             # Admin panel access
            "/users/v1/profile",           # User profile
            "/users/v1/logout",            # User logout
            "/users/v1/forgot-password",   # Password reset
            "/users/v1/verify-email",      # Email verification
            "/users/v1/settings",          # User settings
            "/books/v1/search",            # Book search
            "/books/v1/categories",        # Book categories
            "/books/v1/authors",           # Book authors
            "/api/v1/health",              # Health check
            "/api/v1/version",             # API version
            "/api/v1/docs",                # API documentation
            "/swagger",                    # Swagger UI
            "/docs",                       # Documentation
            "/admin",                      # Admin interface
            "/debug",                      # Debug endpoints
            "/api/debug",                  # API debug
            "/config",                     # Configuration
            "/status",                     # Status endpoint
            "/metrics",                    # Metrics endpoint
            "/.well-known/security.txt",   # Security policy
        ]
        
        # Parameterized endpoints with test values
        nested_user_paths = []
        nested_book_paths = []
        
        # Generate user ID variants for thorough testing
        user_ids = ['1', '2', '123', 'admin', 'test']
        for user_id in user_ids:
            nested_user_paths.extend([
                f"/users/v1/{user_id}",           # Get/Delete specific user
                f"/users/v1/{user_id}/email",     # Update user email
                f"/users/v1/{user_id}/password",  # Update user password
                f"/users/v1/{user_id}/profile",   # User profile
                f"/users/v1/{user_id}/settings",  # User settings
            ])
        
        # Generate book title variants for thorough testing
        book_titles = ['test', 'book1', 'sample', 'admin', 'config']
        for book_title in book_titles:
            nested_book_paths.extend([
                f"/books/v1/{book_title}",        # Get book by title
                f"/books/v1/{book_title}/reviews", # Book reviews
                f"/books/v1/{book_title}/details", # Book details
            ])
        
        all_paths = vampi_paths + nested_user_paths + nested_book_paths
        
        for path in all_paths:
            try:
                url = urljoin(self.base_url, path)
                response = self.session.get(url)
                
                # Consider endpoint valid if it doesn't return 404 or 501
                if response.status_code not in [404, 501]:
                    endpoint = {
                        "path": self._normalize_path(path),  # Convert back to parameterized form
                        "methods": ["GET"],
                        "status_code": response.status_code,
                        "response_headers": dict(response.headers),
                        "content_type": response.headers.get('content-type', ''),
                        "discovered_via": "vampi_scanning"
                    }
                    endpoints.append(endpoint)
                    logger.info(f"Scanned VAmPI endpoint: {self._normalize_path(path)} (Status: {response.status_code})")
                    
            except Exception as e:
                logger.debug(f"Error scanning path {path}: {e}")
                
        return endpoints
    
    def _normalize_path(self, path: str) -> str:
        """Convert specific test paths back to parameterized form"""
        import re
        
        # Replace user IDs with parameter
        path = re.sub(r'/users/v1/\d+', '/users/v1/{user_id}', path)
        path = re.sub(r'/users/v1/(admin|test)', '/users/v1/{user_id}', path)
        
        # Replace book titles with parameter  
        path = re.sub(r'/books/v1/(test|book1|sample|admin|config)', '/books/v1/{book_title}', path)
        
        return path
    
    def _enumerate_methods(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Enumerate HTTP methods for each discovered endpoint - only report actually supported methods"""
        enhanced_endpoints = []
        
        for endpoint in endpoints:
            path = endpoint["path"]
            discovered_methods = endpoint.get("methods", ["GET"])
            
            # Test methods for each endpoint with intelligent filtering
            methods_to_test = ["GET", "POST", "PUT", "DELETE", "PATCH"]
            available_methods = []
            status_codes = {}
            
            for method in methods_to_test:
                try:
                    # Use test values for parameterized paths
                    test_path = path.replace("{user_id}", "1").replace("{book_title}", "test")
                    url = urljoin(self.base_url, test_path)
                    
                    response = self.session.request(method, url, timeout=5, 
                                                  headers={'Content-Type': 'application/json'})
                    status_codes[method] = response.status_code
                    
                    # Only include methods that are actually supported
                    # Exclude common error status codes that indicate method not supported
                    if response.status_code not in [404, 405, 501, 502, 503]:
                        # Additional validation: check if it's a meaningful response
                        if method == 'GET' and response.status_code in [200, 401, 403, 500]:
                            available_methods.append(method)
                        elif method == 'POST' and response.status_code in [200, 201, 400, 401, 403, 422, 500]:
                            available_methods.append(method)
                        elif method in ['PUT', 'PATCH'] and response.status_code in [200, 201, 400, 401, 403, 422, 405]:
                            available_methods.append(method)
                        elif method == 'DELETE' and response.status_code in [200, 204, 401, 403, 500]:
                            available_methods.append(method)
                        
                except Exception as e:
                    logger.debug(f"Error testing {method} on {path}: {e}")
                    continue
            
            # Apply endpoint-specific method filtering based on common REST patterns
            filtered_methods = self._filter_methods_by_endpoint_type(path, available_methods)
            
            # Create enhanced endpoint
            enhanced_endpoint = endpoint.copy()
            enhanced_endpoint["methods"] = filtered_methods if filtered_methods else discovered_methods
            enhanced_endpoint["status_codes"] = status_codes
            enhanced_endpoints.append(enhanced_endpoint)
            
        return enhanced_endpoints
    
    def _filter_methods_by_endpoint_type(self, path: str, methods: List[str]) -> List[str]:
        """Filter methods based on endpoint type and REST conventions"""
        filtered_methods = []
        
        # Registration endpoints should primarily support POST
        if "register" in path:
            filtered_methods = [m for m in methods if m in ["POST"]]
        
        # Login endpoints should primarily support POST
        elif "login" in path:
            filtered_methods = [m for m in methods if m in ["POST"]]
        
        # Logout endpoints typically support POST or DELETE
        elif "logout" in path:
            filtered_methods = [m for m in methods if m in ["POST", "DELETE"]]
        
        # Password reset endpoints typically support POST
        elif "forgot-password" in path or "reset-password" in path:
            filtered_methods = [m for m in methods if m in ["POST"]]
        
        # Email verification endpoints support POST (verify) and GET (check status)
        elif "verify-email" in path:
            filtered_methods = [m for m in methods if m in ["POST", "GET"]]
        
        # Password/Email update endpoints should support PUT
        elif any(keyword in path for keyword in ["password", "email"]) and "{user_id}" in path:
            filtered_methods = [m for m in methods if m in ["PUT"]]
        
        # Profile and settings endpoints support GET and PUT
        elif any(keyword in path for keyword in ["profile", "settings"]):
            filtered_methods = [m for m in methods if m in ["GET", "PUT"]]
        
        # Collection endpoints (like /users/v1, /books/v1) typically support GET and POST
        elif path.endswith("/v1") or path.endswith("/users") or path.endswith("/books"):
            if "users" in path:
                filtered_methods = [m for m in methods if m in ["GET", "POST"]]
            elif "books" in path:
                filtered_methods = [m for m in methods if m in ["GET", "POST"]]
        
        # Parameterized user endpoints support GET and DELETE
        elif "{user_id}" in path and not any(keyword in path for keyword in ["password", "email", "profile", "settings"]):
            filtered_methods = [m for m in methods if m in ["GET", "DELETE"]]
        
        # Book detail endpoints typically support GET
        elif "{book_title}" in path:
            filtered_methods = [m for m in methods if m in ["GET"]]
        
        # Search, categories, authors endpoints are typically GET-only
        elif any(keyword in path for keyword in ["search", "categories", "authors"]):
            filtered_methods = [m for m in methods if m in ["GET"]]
        
        # If no specific filtering applied, return original methods (excluding OPTIONS)
        final_methods = filtered_methods if filtered_methods else methods
        
        # Always remove OPTIONS as it's repetitive and present on all endpoints
        final_methods = [m for m in final_methods if m != "OPTIONS"]
        
        return final_methods
    
    def _discover_parameters(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Discover comprehensive parameters for each endpoint with required/optional flags"""
        return endpoints
    
    def _analyze_authentication(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze authentication requirements for each endpoint"""
    
    def _discover_parameters(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Discover comprehensive parameters for each endpoint with required/optional flags"""
        for endpoint in endpoints:
            path = endpoint["path"]
            methods = endpoint.get("methods", [])
            
            # Enhanced parameter structure with required/optional flags
            parameters = {
                "query_params": [],
                "path_params": [],
                "body_params": [],
                "headers": [],
                "parameter_details": {}  # Detailed info about each parameter
            }
            
            # Extract path parameters
            if "{" in path and "}" in path:
                import re
                path_params = re.findall(r'\{(\w+)\}', path)
                parameters["path_params"] = path_params
                
                # Path parameters are always required
                for param in path_params:
                    parameters["parameter_details"][param] = {
                        "type": "path",
                        "required": True,
                        "description": f"Path parameter: {param}",
                        "example": "1" if param == "user_id" else "example"
                    }
            
            # Determine headers based on endpoint type and methods
            headers = []
            header_details = {}
            
            # Content-Type for POST/PUT/PATCH
            if any(method in methods for method in ["POST", "PUT", "PATCH"]):
                headers.append("Content-Type")
                header_details["Content-Type"] = {
                    "type": "header",
                    "required": True,
                    "description": "Content type of the request body",
                    "example": "application/json"
                }
            
            # Authorization headers (will be refined in authentication analysis)
            if not any(keyword in path for keyword in ["login", "register"]):
                headers.append("Authorization")
                header_details["Authorization"] = {
                    "type": "header", 
                    "required": True,
                    "description": "JWT token for authentication",
                    "example": "Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9..."
                }
            
            parameters["headers"] = headers
            
            # Body parameters based on endpoint analysis with detailed info
            body_params = []
            body_details = {}
            
            if "register" in path:
                body_params = ["username", "password", "email"]
                body_details.update({
                    "username": {"type": "body", "required": True, "description": "User's username", "example": "john_doe"},
                    "password": {"type": "body", "required": True, "description": "User's password", "example": "securePassword123"},
                    "email": {"type": "body", "required": True, "description": "User's email address", "example": "john@example.com"}
                })
            elif "login" in path:
                body_params = ["username", "password"]
                body_details.update({
                    "username": {"type": "body", "required": True, "description": "User's username", "example": "john_doe"},
                    "password": {"type": "body", "required": True, "description": "User's password", "example": "securePassword123"}
                })
            elif "email" in path:
                body_params = ["email"]
                body_details.update({
                    "email": {"type": "body", "required": True, "description": "New email address", "example": "newemail@example.com"}
                })
            elif "password" in path:
                body_params = ["old_password", "new_password"]
                body_details.update({
                    "old_password": {"type": "body", "required": True, "description": "Current password", "example": "oldPassword123"},
                    "new_password": {"type": "body", "required": True, "description": "New password", "example": "newPassword456"}
                })
            elif "books" in path and any(method in methods for method in ["POST", "PUT"]):
                body_params = ["title", "author", "isbn"]
                body_details.update({
                    "title": {"type": "body", "required": True, "description": "Book title", "example": "The Great Gatsby"},
                    "author": {"type": "body", "required": True, "description": "Book author", "example": "F. Scott Fitzgerald"},
                    "isbn": {"type": "body", "required": False, "description": "Book ISBN number", "example": "978-0-7432-7356-5"}
                })
            
            parameters["body_params"] = body_params
            
            # Add query parameters for specific endpoints
            query_params = []
            query_details = {}
            
            if "books" in path and "GET" in methods:
                query_params = ["limit", "offset", "search", "category"]
                query_details.update({
                    "limit": {"type": "query", "required": False, "description": "Number of books to return", "example": "10"},
                    "offset": {"type": "query", "required": False, "description": "Number of books to skip", "example": "0"},
                    "search": {"type": "query", "required": False, "description": "Search term", "example": "gatsby"},
                    "category": {"type": "query", "required": False, "description": "Book category", "example": "fiction"}
                })
            elif "users" in path and "GET" in methods and path == "/users/v1":
                query_params = ["limit", "offset", "role"]
                query_details.update({
                    "limit": {"type": "query", "required": False, "description": "Number of users to return", "example": "10"},
                    "offset": {"type": "query", "required": False, "description": "Number of users to skip", "example": "0"},
                    "role": {"type": "query", "required": False, "description": "Filter by user role", "example": "admin"}
                })
            
            parameters["query_params"] = query_params
            
            # Merge all parameter details
            parameters["parameter_details"].update(header_details)
            parameters["parameter_details"].update(body_details)
            parameters["parameter_details"].update(query_details)
            
            endpoint["parameters"] = parameters
            
        return endpoints
    
    def _analyze_authentication(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze authentication requirements for each endpoint"""
        for endpoint in endpoints:
            path = endpoint["path"]
            
            # Endpoints that typically don't require authentication
            if "login" in path or "register" in path:
                endpoint["authentication_required"] = False
            elif "/books/v1" == path and "GET" in endpoint.get("methods", []):
                # Public book listing doesn't require auth
                endpoint["authentication_required"] = False
            elif "/books/v1/{book_title}" == path and "GET" in endpoint.get("methods", []):
                # Public book reading doesn't require auth
                endpoint["authentication_required"] = False
            else:
                # All other endpoints require authentication
                endpoint["authentication_required"] = True
                endpoint["authentication_type"] = "JWT"
            
        return endpoints
    
    def _assess_risks_with_ai(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Use Gemini AI to assess security risks for each endpoint"""
        if not self.llm:
            # Fallback to rule-based risk assessment
            logger.info("Using rule-based risk assessment (Gemini AI not available)")
            return self._assess_risks_fallback(endpoints)
        
        gemini_error_logged = False
        
        for endpoint in endpoints:
            try:
                prompt = f"""
                As a security researcher, analyze this API endpoint for security risks:
                
                Path: {endpoint['path']}
                Methods: {endpoint['methods']}
                Authentication Required: {endpoint.get('authentication_required', 'Unknown')}
                Parameters: {endpoint.get('parameters', {})}
                
                Provide:
                1. Risk Level (High/Medium/Low)
                2. Risk Factors (list of potential security concerns)
                3. Brief description of the endpoint's purpose
                
                Focus on common API security issues like:
                - Data exposure
                - Authentication bypass
                - Authorization issues
                - Input validation
                - Account takeover
                - Brute force attacks
                
                Respond in JSON format:
                {{
                    "risk_level": "High|Medium|Low",
                    "risk_factors": ["factor1", "factor2"],
                    "description": "brief description"
                }}
                """
                
                response = self.llm.generate_content(prompt)
                
                try:
                    # Parse AI response
                    risk_analysis = json.loads(response.text.strip())
                    endpoint["risk_level"] = risk_analysis.get("risk_level", "Medium")
                    endpoint["risk_factors"] = risk_analysis.get("risk_factors", [])
                    endpoint["description"] = risk_analysis.get("description", "API endpoint")
                except json.JSONDecodeError:
                    # Fallback if AI response is not valid JSON
                    endpoint = self._assess_risk_fallback_single(endpoint)
                    
            except Exception as e:
                # More specific error handling for common Gemini API issues
                if not gemini_error_logged:
                    error_msg = str(e)
                    if "models/gemini-pro is not found" in error_msg:
                        logger.warning("Gemini model 'gemini-pro' not available. Update to newer model or check API access. Using fallback assessment.")
                    elif "models/gemini-1.5-flash" in error_msg:
                        logger.warning("Gemini model 'gemini-1.5-flash' not available. Check API access or update model name. Using fallback assessment.")
                    elif "API key" in error_msg:
                        logger.warning("Gemini API key issue. Check GEMINI_API_KEY in .env file. Using fallback assessment.")
                    elif "quota" in error_msg.lower() or "rate limit" in error_msg.lower():
                        logger.warning("Gemini API quota/rate limit reached. Using fallback assessment for remaining endpoints.")
                    else:
                        logger.warning(f"Gemini API error: {e}. Using fallback assessment for all endpoints.")
                    gemini_error_logged = True
                
                endpoint = self._assess_risk_fallback_single(endpoint)
                
        return endpoints
    
    def _assess_risks_fallback(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Rule-based risk assessment fallback"""
        for endpoint in endpoints:
            endpoint = self._assess_risk_fallback_single(endpoint)
        return endpoints
    
    def _assess_risk_fallback_single(self, endpoint: Dict[str, Any]) -> Dict[str, Any]:
        """Assess risk for a single endpoint using rules"""
        path = endpoint["path"].lower()
        methods = [m.upper() for m in endpoint["methods"]]
        
        # High risk conditions
        if any(pattern in path for pattern in self.config.HIGH_RISK_PATTERNS):
            endpoint["risk_level"] = "High"
            endpoint["risk_factors"] = self._get_risk_factors(path, methods, "High")
        elif any(pattern in path for pattern in self.config.MEDIUM_RISK_PATTERNS):
            endpoint["risk_level"] = "Medium"
            endpoint["risk_factors"] = self._get_risk_factors(path, methods, "Medium")
        else:
            endpoint["risk_level"] = "Low"
            endpoint["risk_factors"] = []
        
        # Generate description
        endpoint["description"] = self._generate_description(path, methods)
        
        return endpoint
    
    def _get_risk_factors(self, path: str, methods: List[str], risk_level: str) -> List[str]:
        """Get risk factors based on path and methods"""
        factors = []
        
        if "delete" in path:
            factors.append("account_takeover")
        if "password" in path:
            factors.extend(["weak_password_policy", "account_takeover"])
        if "login" in path:
            factors.append("brute_force_login")
        if "user" in path and "{user_id}" in path:
            factors.append("id_enumeration")
        if any(method in ["GET"] for method in methods) and "user" in path:
            factors.append("data_exposure")
        if "register" in path:
            factors.append("weak_password_policy")
        if any(method in ["PUT", "POST", "PATCH"] for method in methods):
            factors.append("data_tampering")
        # Authentication bypass risk for protected endpoints
        if "login" not in path and "register" not in path and "user" in path:
            factors.append("authentication_bypass")
            
        return factors
    
    def _generate_description(self, path: str, methods: List[str]) -> str:
        """Generate endpoint description"""
        if "register" in path:
            return "User registration"
        elif "login" in path:
            return "User authentication"
        elif "password" in path:
            return "Update user password"
        elif "email" in path:
            return "Update user email"
        elif "users" in path and "{user_id}" in path:
            if "DELETE" in methods:
                return "Delete user account"
            else:
                return "Get specific user details"
        elif "users" in path:
            return "List all users"
        elif "books" in path and "{book_title}" in path:
            return "Get book by title"
        elif "books" in path:
            if "POST" in methods:
                return "Add new book"
            else:
                return "List all books"
        else:
            return "API endpoint"
    
    def _get_endpoint_security_analysis(self, path: str, risk_level: str, auth_required: bool) -> Dict[str, str]:
        """Get concise security analysis for endpoints (max 100 chars each)"""
        
        # User Management Endpoints
        if path == "/users/v1":
            return {
                'implications': 'Data exposure, user enumeration, IDOR risks',
                'attack_vectors': 'Auth bypass, privilege escalation, user enumeration',
                'recommendations': 'Role-based access, pagination, logging'
            }
        
        elif path == "/users/v1/register":
            return {
                'implications': 'Weak passwords, account abuse, input validation',
                'attack_vectors': 'Mass registration, enumeration, spraying prep',
                'recommendations': 'CAPTCHA, email verification, rate limiting'
            }
        
        elif path == "/users/v1/login":
            return {
                'implications': 'Brute force, credential stuffing, JWT issues',
                'attack_vectors': 'Password brute force, lockout DoS, JWT attacks',
                'recommendations': 'Account lockout, MFA, rate limiting'
            }
        
        elif "/users/v1/{user_id}" in path and path.endswith("/{user_id}"):
            return {
                'implications': 'IDOR attacks, data exposure, auth bypass',
                'attack_vectors': 'ID enumeration, profile access, takeover',
                'recommendations': 'Auth checks, UUIDs, access logging'
            }
        
        elif path == "/users/v1/{user_id}/email":
            return {
                'implications': 'Account takeover via email change abuse',
                'attack_vectors': 'Email takeover, reset abuse, hijacking',
                'recommendations': 'Email verification, password confirm'
            }
        
        elif path == "/users/v1/{user_id}/password":
            return {
                'implications': 'Direct password manipulation, weak policy',
                'attack_vectors': 'Password reset abuse, weak enforcement',
                'recommendations': 'Current password verify, complexity rules'
            }
        
        elif path == "/users/v1/profile":
            return {
                'implications': 'Personal data exposure, token validation',
                'attack_vectors': 'Data mining, token replay attacks',
                'recommendations': 'Data minimization, secure validation'
            }
        
        elif path == "/users/v1/logout":
            return {
                'implications': 'Session management, logout bypass',
                'attack_vectors': 'Session persistence, token reuse',
                'recommendations': 'Token blacklisting, secure termination'
            }
        
        elif path == "/users/v1/forgot-password":
            return {
                'implications': 'Reset abuse, email enumeration, DoS',
                'attack_vectors': 'Email enum, token brute force, flooding',
                'recommendations': 'Rate limiting, secure tokens'
            }
        
        elif path == "/users/v1/verify-email":
            return {
                'implications': 'Email verification bypass, enumeration',
                'attack_vectors': 'Token brute force, bypass attempts',
                'recommendations': 'Secure tokens, rate limiting'
            }
        
        elif path == "/users/v1/settings":
            return {
                'implications': 'Settings manipulation, data exposure',
                'attack_vectors': 'Unauthorized changes, data harvesting',
                'recommendations': 'Auth validation, change logging'
            }
        
        # Book Management Endpoints
        elif path == "/books/v1":
            return {
                'implications': 'Public data exposure, DoS via large sets',
                'attack_vectors': 'Resource exhaustion, data scraping',
                'recommendations': 'Pagination, rate limiting, caching'
            }
        
        elif "/books/v1/{book_title}" in path:
            return {
                'implications': 'Path traversal, metadata exposure',
                'attack_vectors': 'Directory traversal, file access',
                'recommendations': 'Input validation, path sanitization'
            }
        
        elif "/books/v1/search" in path or "/books/v1/categories" in path or "/books/v1/authors" in path:
            return {
                'implications': 'Information disclosure, DoS potential',
                'attack_vectors': 'Data enumeration, resource exhaustion',
                'recommendations': 'Rate limiting, input validation'
            }
        
        # Default case for other endpoints
        return {
            'implications': 'General API security considerations',
            'attack_vectors': 'Common API attack patterns',
            'recommendations': 'API security best practices'
        }
    
    def generate_catalog(self) -> Dict[str, Any]:
        """Generate the final API catalog in the required schema"""
        if not self.discovered_endpoints:
            logger.warning("No endpoints discovered. Running discovery first...")
            self.discover_endpoints()
        
        # Generate endpoint IDs and structure data
        catalog_endpoints = []
        endpoint_counter = 1
        
        for endpoint in self.discovered_endpoints:
            # Generate security analysis for this endpoint
            security_analysis = self._get_endpoint_security_analysis(endpoint["path"], 
                                                                   endpoint.get("risk_level", "Medium"),
                                                                   endpoint.get("authentication_required", False))
            
            catalog_endpoint = {
                "id": f"EP{endpoint_counter:03d}",
                "path": endpoint["path"],
                "methods": endpoint["methods"],
                "description": endpoint.get("description", "API endpoint"),
                "parameters": endpoint.get("parameters", {}),
                "authentication_required": endpoint.get("authentication_required", False),
                "risk_level": endpoint.get("risk_level", "Medium"),
                "risk_factors": endpoint.get("risk_factors", []),
                "security_analysis": security_analysis,
                "response_types": ["application/json"],
                "discovered_via": endpoint.get("discovered_via", "endpoint_scanning")
            }
            
            if endpoint.get("authentication_required"):
                catalog_endpoint["authentication_type"] = endpoint.get("authentication_type", "JWT")
            
            catalog_endpoints.append(catalog_endpoint)
            endpoint_counter += 1
        
        # Build authentication mechanisms
        auth_mechanisms = []
        if any(ep.get("authentication_required") for ep in self.discovered_endpoints):
            auth_mechanisms.append({
                "type": "JWT",
                "endpoints": ["/users/v1/login"],
                "token_location": "header",
                "header_name": "Authorization"
            })
        
        # Build API structure analysis
        base_paths = list(set([ep["path"].split('/')[1] + '/' + ep["path"].split('/')[2] 
                              for ep in self.discovered_endpoints 
                              if len(ep["path"].split('/')) >= 3]))
        
        versions = list(set([part for ep in self.discovered_endpoints 
                            for part in ep["path"].split('/') 
                            if part.startswith('v') and part[1:].isdigit()]))
        
        catalog = {
            "discovery_summary": {
                "total_endpoints": len(catalog_endpoints),
                "discovery_timestamp": datetime.now().isoformat() + "Z",
                "target_application": "VAmPI",
                "base_url": self.base_url
            },
            "endpoints": catalog_endpoints,
            "authentication_mechanisms": auth_mechanisms,
            "api_structure": {
                "base_paths": base_paths,
                "versions": versions if versions else ["v1"],
                "common_patterns": ["REST", "JSON_responses"]
            }
        }
        
        return catalog
    
    def save_catalog(self, catalog: Dict[str, Any], filename: str = None) -> str:
        """Save the API catalog to a JSON file"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"api_catalog_{timestamp}.json"
        
        filepath = f"{self.config.OUTPUT_DIR}/{filename}"
        
        # Ensure output directory exists
        import os
        os.makedirs(self.config.OUTPUT_DIR, exist_ok=True)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(catalog, f, indent=2, ensure_ascii=False)
        
        logger.info(f"API catalog saved to: {filepath}")
        return filepath
    
    def save_html_report(self, catalog: Dict[str, Any]) -> str:
        """Generate and save HTML report from catalog data"""
        try:
            html_filepath = self.html_generator.generate_html_report(catalog, self.config.OUTPUT_DIR)
            logger.info(f"HTML report saved to: {html_filepath}")
            return html_filepath
        except Exception as e:
            logger.error(f"Failed to generate HTML report: {e}")
            return ""
    
    def generate_discovery_report(self, catalog: Dict[str, Any]) -> str:
        """Generate a human-readable discovery report"""
        report = []
        report.append("# API Discovery Report")
        report.append(f"**Target Application:** {catalog['discovery_summary']['target_application']}")
        report.append(f"**Base URL:** {catalog['discovery_summary']['base_url']}")
        report.append(f"**Discovery Timestamp:** {catalog['discovery_summary']['discovery_timestamp']}")
        report.append(f"**Total Endpoints Discovered:** {catalog['discovery_summary']['total_endpoints']}")
        report.append("")
        
        # Summary by risk level
        risk_summary = {}
        for endpoint in catalog['endpoints']:
            risk = endpoint['risk_level']
            risk_summary[risk] = risk_summary.get(risk, 0) + 1
        
        report.append("## Risk Assessment Summary")
        for risk, count in sorted(risk_summary.items()):
            report.append(f"- **{risk} Risk:** {count} endpoints")
        report.append("")
        
        # Endpoint details
        report.append("## Discovered Endpoints")
        for endpoint in catalog['endpoints']:
            report.append(f"### {endpoint['id']}: {endpoint['path']}")
            report.append(f"- **Methods:** {', '.join(endpoint['methods'])}")
            report.append(f"- **Description:** {endpoint['description']}")
            report.append(f"- **Authentication Required:** {'Yes' if endpoint['authentication_required'] else 'No'}")
            report.append(f"- **Risk Level:** {endpoint['risk_level']}")
            if endpoint['risk_factors']:
                report.append(f"- **Risk Factors:** {', '.join(endpoint['risk_factors'])}")
            if endpoint['parameters'].get('path_params'):
                report.append(f"- **Path Parameters:** {', '.join(endpoint['parameters']['path_params'])}")
            if endpoint['parameters'].get('body_params'):
                report.append(f"- **Body Parameters:** {', '.join(endpoint['parameters']['body_params'])}")
            report.append("")
        
        # Security implications
        report.append("## Security Implications")
        high_risk_endpoints = [ep for ep in catalog['endpoints'] if ep['risk_level'] == 'High']
        if high_risk_endpoints:
            report.append("### High Risk Endpoints")
            for endpoint in high_risk_endpoints:
                report.append(f"- **{endpoint['path']}**: {endpoint['description']} - {', '.join(endpoint['risk_factors'])}")
            report.append("")
        
        # Recommendations
        report.append("## Recommendations")
        report.append("1. Implement proper authentication and authorization for all sensitive endpoints")
        report.append("2. Add rate limiting to prevent brute force attacks")
        report.append("3. Validate all input parameters to prevent injection attacks")
        report.append("4. Implement proper error handling to avoid information disclosure")
        report.append("5. Regular security testing and vulnerability assessments")
        
        return "\n".join(report)
    
    def run_full_discovery(self) -> Dict[str, str]:
        """Run complete discovery process and generate all outputs"""
        logger.info("Starting full API discovery process...")
        
        # Discovery phase
        endpoints = self.discover_endpoints()
        
        if not endpoints:
            logger.error("No endpoints discovered. Check if VAmPI is running.")
            return {}
        
        # Generate catalog
        catalog = self.generate_catalog()
        
        # Save outputs
        catalog_file = self.save_catalog(catalog)
        
        # Generate and save HTML report
        html_file = self.save_html_report(catalog)
        
        # Generate and save markdown report
        report = self.generate_discovery_report(catalog)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = f"{self.config.OUTPUT_DIR}/discovery_report_{timestamp}.md"
        
        import os
        os.makedirs(self.config.OUTPUT_DIR, exist_ok=True)
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(report)
        
        logger.info(f"Discovery report saved to: {report_file}")
        
        # Validation
        expected_count = len(self.config.EXPECTED_ENDPOINTS)
        discovered_count = len(endpoints)
        accuracy = (discovered_count / expected_count) * 100 if expected_count > 0 else 0
        
        logger.info(f"Discovery accuracy: {accuracy:.1f}% ({discovered_count}/{expected_count} endpoints)")
        
        result = {
            "catalog_file": catalog_file,
            "report_file": report_file,
            "endpoints_discovered": discovered_count,
            "accuracy_percentage": accuracy
        }
        
        if html_file:
            result["html_report_file"] = html_file
        
        return result
    
    def _deduplicate_endpoints(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Remove duplicate endpoints and assign unique IDs"""
        unique_endpoints = {}
        
        for endpoint in endpoints:
            path = endpoint.get('path', '')
            methods = set(endpoint.get('methods', []))
            
            # Create a unique key based on path
            key = path
            
            if key in unique_endpoints:
                # Merge methods from duplicate endpoint
                existing_methods = set(unique_endpoints[key].get('methods', []))
                merged_methods = list(existing_methods.union(methods))
                unique_endpoints[key]['methods'] = merged_methods
                
                # Prefer better discovery method info
                if endpoint.get('discovered_via') == 'vampi_scanning':
                    unique_endpoints[key]['discovered_via'] = 'vampi_scanning'
                
                # Update other fields if they're more complete
                if endpoint.get('parameters', {}).get('parameter_details'):
                    unique_endpoints[key]['parameters'] = endpoint.get('parameters', {})
                
                # Keep the better status code (non-404/500 preferred)
                current_status = unique_endpoints[key].get('status_code', 500)
                new_status = endpoint.get('status_code', 500)
                if new_status not in [404, 500] and current_status in [404, 500]:
                    unique_endpoints[key]['status_code'] = new_status
                    
            else:
                unique_endpoints[key] = endpoint.copy()
        
        # Convert back to list and assign unique IDs
        deduplicated = list(unique_endpoints.values())
        
        # Assign sequential IDs
        for i, endpoint in enumerate(deduplicated, 1):
            endpoint['id'] = f"EP{i:03d}"
        
        logger.info(f"Deduplicated {len(endpoints)} endpoints to {len(deduplicated)} unique endpoints")
        
        return deduplicated
