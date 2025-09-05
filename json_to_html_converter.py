"""
JSON to HTML Converter Utility
Converts existing JSON catalog files to HTML reports
"""
import json
import sys
import os
from src.html_generator import HTMLReportGenerator

def convert_json_to_html(json_file_path: str, output_dir: str = None):
    """Convert a JSON catalog file to HTML report"""
    
    if not os.path.exists(json_file_path):
        print(f"❌ Error: JSON file not found: {json_file_path}")
        return False
    
    try:
        # Load JSON data
        with open(json_file_path, 'r', encoding='utf-8') as f:
            catalog_data = json.load(f)
        
        # Generate HTML report
        html_generator = HTMLReportGenerator()
        
        if output_dir is None:
            output_dir = os.path.dirname(json_file_path)
        
        html_file = html_generator.generate_html_report(catalog_data, output_dir)
        
        print(f"✅ Successfully converted JSON to HTML")
        print(f"📁 Input JSON: {json_file_path}")
        print(f"🌐 Output HTML: {html_file}")
        
        return True
        
    except json.JSONDecodeError as e:
        print(f"❌ Error: Invalid JSON file: {e}")
        return False
    except Exception as e:
        print(f"❌ Error during conversion: {e}")
        return False

def main():
    """Main function for command line usage"""
    if len(sys.argv) < 2:
        print("Usage: python json_to_html_converter.py <json_file_path> [output_directory]")
        print("\nExample:")
        print("  python json_to_html_converter.py output/api_catalog_20250820_193616.json")
        print("  python json_to_html_converter.py output/api_catalog_20250820_193616.json ./reports")
        return
    
    json_file = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else None
    
    print("🔄 Converting JSON catalog to HTML report...")
    success = convert_json_to_html(json_file, output_dir)
    
    if success:
        print("🎉 Conversion completed successfully!")
    else:
        print("💥 Conversion failed!")
        sys.exit(1)

if __name__ == "__main__":
    main()
