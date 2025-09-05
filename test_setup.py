"""
Test script to verify the API Discovery Agent setup and functionality
"""
import sys
import os
import json

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.utils import check_vampi_status, test_gemini_connection, validate_json_schema
from config.settings import Config

def test_environment():
    """Test environment setup and dependencies"""
    print("🔧 Testing Environment Setup...")
    
    # Test imports
    try:
        import requests
        import google.generativeai as genai
        from crewai import Agent
        print("✅ All required packages imported successfully")
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False
    
    return True

def test_vampi_connection():
    """Test VAmPI target application connection"""
    print("\n🎯 Testing VAmPI Connection...")
    
    config = Config()
    status = check_vampi_status(config.TARGET_BASE_URL)
    
    if status["accessible"]:
        print(f"✅ VAmPI accessible at {config.TARGET_BASE_URL}")
        print(f"   Status Code: {status['status_code']}")
        print(f"   Response Time: {status['response_time']:.2f}s")
    else:
        print(f"❌ VAmPI not accessible: {status['error']}")
        print("\n💡 To start VAmPI, run: docker run -p 5000:5000 erev0s/vampi")
        return False
    
    return True

def test_gemini_api():
    """Test Gemini API connection"""
    print("\n🤖 Testing Gemini API Connection...")
    
    config = Config()
    
    if not config.GEMINI_API_KEY:
        print("⚠️  Gemini API key not configured")
        print("   Set GEMINI_API_KEY in .env file")
        print("   Agent will use fallback risk assessment")
        return True  # Not critical for basic functionality
    
    if test_gemini_connection(config.GEMINI_API_KEY):
        print("✅ Gemini API connection successful")
        return True
    else:
        print("❌ Gemini API connection failed")
        print("   Check API key and network connection")
        return False

def test_basic_discovery():
    """Test basic discovery functionality"""
    print("\n🔍 Testing Basic Discovery...")
    
    try:
        from src.api_discovery_agent import APIDiscoveryAgent
        
        agent = APIDiscoveryAgent()
        
        # Test accessibility check
        if not agent.is_target_accessible():
            print("❌ Target not accessible for discovery test")
            return False
        
        print("✅ Basic agent initialization successful")
        print("✅ Target accessibility check passed")
        
        return True
        
    except Exception as e:
        print(f"❌ Basic discovery test failed: {e}")
        return False

def test_json_schema():
    """Test JSON schema validation"""
    print("\n📋 Testing JSON Schema Validation...")
    
    # Sample catalog structure
    sample_catalog = {
        "discovery_summary": {
            "total_endpoints": 1,
            "discovery_timestamp": "2025-01-20T10:30:00Z",
            "target_application": "VAmPI",
            "base_url": "http://localhost:5000"
        },
        "endpoints": [{
            "id": "EP001",
            "path": "/test",
            "methods": ["GET"],
            "description": "Test endpoint",
            "parameters": {},
            "authentication_required": False,
            "risk_level": "Low",
            "risk_factors": [],
            "response_types": ["application/json"],
            "discovered_via": "test"
        }],
        "authentication_mechanisms": [],
        "api_structure": {
            "base_paths": ["/test"],
            "versions": ["v1"],
            "common_patterns": ["REST"]
        }
    }
    
    if validate_json_schema(sample_catalog):
        print("✅ JSON schema validation working")
        return True
    else:
        print("❌ JSON schema validation failed")
        return False

def run_all_tests():
    """Run all tests"""
    print("🚀 Starting API Discovery Agent Tests")
    print("=" * 50)
    
    tests = [
        ("Environment Setup", test_environment),
        ("VAmPI Connection", test_vampi_connection),
        ("Gemini API", test_gemini_api),
        ("Basic Discovery", test_basic_discovery),
        ("JSON Schema", test_json_schema)
    ]
    
    passed = 0
    total = len(tests)
    
    for test_name, test_func in tests:
        try:
            if test_func():
                passed += 1
        except Exception as e:
            print(f"❌ {test_name} test crashed: {e}")
    
    print("\n" + "=" * 50)
    print(f"🎯 Test Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! Ready for discovery.")
    elif passed >= total - 1:
        print("⚠️  Minor issues detected but agent should work.")
    else:
        print("❌ Major issues detected. Please fix before proceeding.")
    
    return passed == total

if __name__ == "__main__":
    run_all_tests()
