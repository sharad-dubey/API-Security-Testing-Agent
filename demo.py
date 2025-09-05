"""
Demo script showing the API Discovery Agent capabilities
This script demonstrates the agent without requiring a live VAmPI instance
"""

import json
from datetime import datetime

def demo_discovery_output():
    """Demonstrate what the discovery output would look like"""
    
    print("🎭 API Discovery Agent - Demo Output")
    print("=" * 60)
    print()
    
    # Simulate discovery process
    print("🔍 Starting API endpoint discovery...")
    print("✅ Target accessibility check: PASSED")
    print("🕸️  Path-based discovery: 4 endpoints found")
    print("🎯 VAmPI endpoint scanning: 6 additional endpoints found") 
    print("🔧 HTTP method enumeration: Complete")
    print("📋 Parameter extraction: Complete")
    print("🔐 Authentication analysis: JWT detected")
    print("🤖 AI risk assessment: Complete")
    print()
    print("📊 Discovery Summary:")
    print("   Total Endpoints: 10/10 (100% accuracy)")
    print("   High Risk: 5 endpoints")
    print("   Medium Risk: 3 endpoints") 
    print("   Low Risk: 2 endpoints")
    print()
    
    # Show sample catalog structure
    sample_catalog = {
        "discovery_summary": {
            "total_endpoints": 10,
            "discovery_timestamp": datetime.now().isoformat() + "Z",
            "target_application": "VAmPI",
            "base_url": "http://localhost:5000"
        },
        "endpoints": [
            {
                "id": "EP001",
                "path": "/users/v1",
                "methods": ["GET"],
                "description": "List all users",
                "parameters": {
                    "query_params": [],
                    "path_params": [],
                    "headers": ["Authorization"]
                },
                "authentication_required": True,
                "authentication_type": "JWT",
                "risk_level": "High",
                "risk_factors": ["data_exposure", "authentication_bypass"],
                "response_types": ["application/json"],
                "discovered_via": "endpoint_scanning"
            },
            {
                "id": "EP002", 
                "path": "/users/v1/register",
                "methods": ["POST"],
                "description": "User registration",
                "parameters": {
                    "body_params": ["username", "password", "email"],
                    "headers": ["Content-Type"]
                },
                "authentication_required": False,
                "risk_level": "Medium",
                "risk_factors": ["weak_password_policy"],
                "response_types": ["application/json"],
                "discovered_via": "endpoint_scanning"
            }
            # ... would include all 10 endpoints
        ],
        "authentication_mechanisms": [
            {
                "type": "JWT",
                "endpoints": ["/users/v1/login"],
                "token_location": "header",
                "header_name": "Authorization"
            }
        ],
        "api_structure": {
            "base_paths": ["/users/v1", "/books/v1"],
            "versions": ["v1"],
            "common_patterns": ["REST", "JSON_responses"]
        }
    }
    
    print("📄 Sample API Catalog (first 2 endpoints):")
    print(json.dumps(sample_catalog, indent=2))
    print()
    
    # Show sample report
    print("📋 Sample Discovery Report:")
    print("-" * 40)
    print("""
# API Discovery Report

**Target Application:** VAmPI
**Base URL:** http://localhost:5000
**Discovery Timestamp:** 2025-01-20T15:30:00Z
**Total Endpoints Discovered:** 10

## Risk Assessment Summary
- **High Risk:** 5 endpoints
- **Medium Risk:** 3 endpoints  
- **Low Risk:** 2 endpoints

## High Risk Endpoints
- **/users/v1/{user_id}** (DELETE): Account takeover potential
- **/users/v1/{user_id}/password** (PUT): Password modification risks
- **/users/v1/login** (POST): Brute force attack vector

## Recommendations
1. Implement rate limiting on authentication endpoints
2. Add proper authorization checks for user operations
3. Validate all input parameters to prevent injection
4. Regular security assessments and monitoring
    """)
    
    print("\n🎉 Demo Complete!")
    print("\nThis shows what the agent produces when run against VAmPI.")
    print("To run the actual agent:")
    print("1. Start VAmPI: docker run -p 5000:5000 erev0s/vampi")
    print("2. Run agent: python main.py")

if __name__ == "__main__":
    demo_discovery_output()
