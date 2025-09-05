"""
Utility functions for the API Discovery Agent
"""
import json
import requests
import time
from datetime import datetime
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin

def generate_timestamp() -> str:
    """Generate timestamp string in YYYYMMDD_HHMMSS format"""
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def validate_json_schema(data: Dict[str, Any]) -> bool:
    """Validate if the generated catalog follows the required schema"""
    required_fields = [
        "discovery_summary",
        "endpoints", 
        "authentication_mechanisms",
        "api_structure"
    ]
    
    for field in required_fields:
        if field not in data:
            return False
    
    # Validate discovery_summary
    summary_fields = ["total_endpoints", "discovery_timestamp", "target_application", "base_url"]
    for field in summary_fields:
        if field not in data["discovery_summary"]:
            return False
    
    # Validate endpoints structure
    if not isinstance(data["endpoints"], list):
        return False
    
    for endpoint in data["endpoints"]:
        endpoint_fields = ["id", "path", "methods", "description", "parameters", 
                         "authentication_required", "risk_level", "risk_factors", 
                         "response_types", "discovered_via"]
        for field in endpoint_fields:
            if field not in endpoint:
                return False
    
    return True

def check_vampi_status(base_url: str) -> Dict[str, Any]:
    """Check if VAmPI is running and accessible"""
    try:
        response = requests.get(base_url, timeout=10)
        return {
            "accessible": True,
            "status_code": response.status_code,
            "response_time": response.elapsed.total_seconds(),
            "headers": dict(response.headers)
        }
    except requests.exceptions.ConnectionError:
        return {
            "accessible": False,
            "error": "Connection refused - VAmPI may not be running"
        }
    except requests.exceptions.Timeout:
        return {
            "accessible": False, 
            "error": "Request timeout - VAmPI may be slow or unresponsive"
        }
    except Exception as e:
        return {
            "accessible": False,
            "error": f"Unexpected error: {str(e)}"
        }

def calculate_discovery_accuracy(discovered_endpoints: List[str], expected_endpoints: List[str]) -> float:
    """Calculate discovery accuracy percentage"""
    if not expected_endpoints:
        return 100.0
    
    # Normalize paths for comparison
    discovered_normalized = [path.lower().replace("{user_id}", "{id}").replace("{book_title}", "{title}") 
                           for path in discovered_endpoints]
    expected_normalized = [path.lower().replace("{user_id}", "{id}").replace("{book_title}", "{title}") 
                         for path in expected_endpoints]
    
    matches = sum(1 for expected in expected_normalized if expected in discovered_normalized)
    return (matches / len(expected_endpoints)) * 100

def format_discovery_summary(results: Dict[str, Any]) -> str:
    """Format discovery results into a readable summary"""
    summary = []
    summary.append("=" * 50)
    summary.append("API DISCOVERY SUMMARY")
    summary.append("=" * 50)
    
    if "endpoints_discovered" in results:
        summary.append(f"Endpoints Discovered: {results['endpoints_discovered']}")
    
    if "accuracy_percentage" in results:
        accuracy = results["accuracy_percentage"]
        summary.append(f"Discovery Accuracy: {accuracy:.1f}%")
        
        if accuracy >= 90:
            summary.append("✅ SUCCESS: Met 90% accuracy requirement!")
        else:
            summary.append("⚠️  WARNING: Below 90% accuracy requirement")
    
    if "catalog_file" in results:
        summary.append(f"Catalog File: {results['catalog_file']}")
    
    if "report_file" in results:
        summary.append(f"Report File: {results['report_file']}")
    
    summary.append("=" * 50)
    return "\n".join(summary)

def test_gemini_connection(api_key: str) -> bool:
    """Test if Gemini API connection is working"""
    try:
        import google.generativeai as genai
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-pro')
        
        response = model.generate_content("Test connection")
        return bool(response.text)
    except Exception as e:
        print(f"Gemini connection test failed: {e}")
        return False

def export_endpoints_csv(endpoints: List[Dict[str, Any]], filename: str):
    """Export discovered endpoints to CSV format"""
    import csv
    
    with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
        fieldnames = ['id', 'path', 'methods', 'description', 'risk_level', 
                     'authentication_required', 'discovered_via']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        
        writer.writeheader()
        for endpoint in endpoints:
            row = {
                'id': endpoint.get('id', ''),
                'path': endpoint.get('path', ''),
                'methods': ', '.join(endpoint.get('methods', [])),
                'description': endpoint.get('description', ''),
                'risk_level': endpoint.get('risk_level', ''),
                'authentication_required': endpoint.get('authentication_required', False),
                'discovered_via': endpoint.get('discovered_via', '')
            }
            writer.writerow(row)
