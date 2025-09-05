"""
Main entry point for the API Discovery Agent
"""
import os
import sys
import argparse
import logging
from datetime import datetime

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from src.api_discovery_agent import APIDiscoveryAgent
from src.crew_agent import APIDiscoveryCrewAgent
from config.settings import Config

def setup_logging():
    """Setup logging configuration"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler('api_discovery.log'),
            logging.StreamHandler()
        ]
    )

def main():
    """Main function to run the API Discovery Agent"""
    parser = argparse.ArgumentParser(description='API Discovery Agent for VAmPI Security Assessment')
    parser.add_argument('--mode', choices=['direct', 'crew'], default='direct',
                       help='Discovery mode: direct (standard) or crew (CrewAI framework)')
    parser.add_argument('--target', default='http://localhost:5000',
                       help='Target application URL')
    parser.add_argument('--output-dir', default='./output',
                       help='Output directory for results')
    parser.add_argument('--verbose', action='store_true',
                       help='Enable verbose logging')
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging()
    logger = logging.getLogger(__name__)
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    logger.info("Starting API Discovery Agent")
    logger.info(f"Target: {args.target}")
    logger.info(f"Mode: {args.mode}")
    logger.info(f"Output Directory: {args.output_dir}")
    
    # Update configuration
    os.environ['TARGET_BASE_URL'] = args.target
    os.environ['OUTPUT_DIR'] = args.output_dir
    
    try:
        if args.mode == 'crew':
            logger.info("Running CrewAI-based discovery...")
            crew_agent = APIDiscoveryCrewAgent()
            results = crew_agent.run_discovery_crew()
            
            print("\n" + "="*60)
            print("🤖 CREWAI DISCOVERY COMPLETED")
            print("="*60)
            print(f"Crew Result: {results['crew_result']}")
            print(f"Direct Results: {results['direct_results']}")
            
        else:
            logger.info("Running direct discovery...")
            agent = APIDiscoveryAgent()
            results = agent.run_full_discovery()
            
            print("\n" + "="*60)
            print("API DISCOVERY COMPLETED")
            print("="*60)
            
            if results:
                print(f"Endpoints Discovered: {results['endpoints_discovered']}")
                print(f"Discovery Accuracy: {results['accuracy_percentage']:.1f}%")
                print(f"Catalog File: {results['catalog_file']}")
                print(f"Report File: {results['report_file']}")
                if 'html_report_file' in results:
                    print(f"HTML Report: {results['html_report_file']}")
                
                # Check if we met the 90% accuracy requirement
                if results['accuracy_percentage'] >= 90:
                    print("SUCCESS: Met the 90% discovery accuracy requirement!")
                else:
                    print(f"WARNING: Discovery accuracy ({results['accuracy_percentage']:.1f}%) below 90% requirement")
            else:
                print("FAILED: No endpoints discovered. Check if VAmPI is running.")
                
    except Exception as e:
        logger.error(f"Discovery failed: {e}")
        print(f"\nERROR: {e}")
        sys.exit(1)
    
    print("\nAPI Discovery Agent execution completed!")

if __name__ == "__main__":
    main()
