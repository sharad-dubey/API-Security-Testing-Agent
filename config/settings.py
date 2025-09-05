"""
API Discovery Agent Configuration
"""
import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # API Configuration
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
    TARGET_BASE_URL = os.getenv("TARGET_BASE_URL", "http://localhost:5000")
    
    # Discovery Settings
    DISCOVERY_TIMEOUT = int(os.getenv("DISCOVERY_TIMEOUT", 30))
    MAX_RETRIES = int(os.getenv("MAX_RETRIES", 3))
    
    # Output Settings
    OUTPUT_DIR = os.getenv("OUTPUT_DIR", "./output")
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    
    # Common API paths to scan
    COMMON_API_PATHS = [
        "/api",
        "/v1",
        "/v2",
        "/users",
        "/books",
        "/admin",
        "/auth",
        "/login",
        "/register"
    ]
    
    # Common API methods
    HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]
    
    # Risk assessment criteria
    HIGH_RISK_PATTERNS = [
        "delete", "remove", "admin", "password", "secret", "key", "token", 
        "auth", "login", "user", "account", "profile", "sensitive"
    ]
    
    MEDIUM_RISK_PATTERNS = [
        "update", "modify", "edit", "change", "register", "create", "add"
    ]
    
    # Expected VAmPI endpoints for validation
    EXPECTED_ENDPOINTS = [
        "/users/v1",
        "/users/v1/register", 
        "/users/v1/login",
        "/users/v1/{user_id}",
        "/users/v1/{user_id}/email",
        "/users/v1/{user_id}/password",
        "/books/v1",
        "/books/v1/{book_title}"
    ]
