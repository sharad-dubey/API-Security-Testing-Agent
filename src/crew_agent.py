"""
CrewAI Agent Implementation for API Discovery
This module integrates the API Discovery Agent with CrewAI framework
"""
from crewai import Agent, Task, Crew
from crewai.tools import tool
import json
from typing import Dict, Any
from src.api_discovery_agent import APIDiscoveryAgent
from config.settings import Config

class APIDiscoveryCrewAgent:
    """CrewAI implementation of the API Discovery Agent"""
    
    def __init__(self):
        self.config = Config()
        self.discovery_agent_instance = APIDiscoveryAgent()
        
    def create_security_researcher_agent(self) -> Agent:
        """Create the Security Researcher agent using CrewAI"""
        return Agent(
            role='Security Researcher',
            goal='Discover and analyze all API endpoints of the target application for security assessment',
            backstory="""You are an expert security researcher specializing in API reconnaissance and vulnerability assessment. 
            Your mission is to thoroughly discover all API endpoints, analyze their security implications, and provide 
            comprehensive risk assessments. You have extensive experience in penetration testing and API security.""",
            verbose=True,
            allow_delegation=False,
            tools=[
                self.endpoint_discovery_tool,
                self.risk_assessment_tool,
                self.catalog_generation_tool
            ]
        )
    
    @tool("Endpoint Discovery Tool")
    def endpoint_discovery_tool(query: str) -> str:
        """
        Discover API endpoints from the target application.
        Args:
            query: Description of the discovery task
        Returns:
            JSON string containing discovered endpoints
        """
        agent = APIDiscoveryAgent()
        endpoints = agent.discover_endpoints()
        return json.dumps(endpoints, indent=2)
    
    @tool("Risk Assessment Tool") 
    def risk_assessment_tool(endpoint_data: str) -> str:
        """
        Assess security risks for discovered endpoints.
        Args:
            endpoint_data: JSON string of endpoint data
        Returns:
            Risk assessment results
        """
        try:
            endpoints = json.loads(endpoint_data)
            agent = APIDiscoveryAgent()
            assessed_endpoints = agent._assess_risks_with_ai(endpoints)
            return json.dumps(assessed_endpoints, indent=2)
        except Exception as e:
            return f"Error in risk assessment: {str(e)}"
    
    @tool("Catalog Generation Tool")
    def catalog_generation_tool(endpoints_data: str) -> str:
        """
        Generate final API catalog in required schema format.
        Args:
            endpoints_data: JSON string of discovered and assessed endpoints
        Returns:
            Complete API catalog
        """
        try:
            agent = APIDiscoveryAgent()
            agent.discovered_endpoints = json.loads(endpoints_data)
            catalog = agent.generate_catalog()
            return json.dumps(catalog, indent=2)
        except Exception as e:
            return f"Error generating catalog: {str(e)}"
    
    def create_discovery_task(self) -> Task:
        """Create the main API discovery task"""
        return Task(
            description=f"""
            Conduct a comprehensive API discovery and security assessment of the VAmPI application running at {self.config.TARGET_BASE_URL}.
            
            Your objectives:
            1. Discover ALL API endpoints (target: at least 9 out of 10 known endpoints)
            2. Extract detailed metadata for each endpoint (methods, parameters, headers, authentication)
            3. Assess security risks and categorize each endpoint (High/Medium/Low risk)
            4. Generate a complete API catalog following the specified JSON schema
            
            Expected endpoints to discover:
            - /users/v1 (GET) - List all users
            - /users/v1/register (POST) - User registration  
            - /users/v1/login (POST) - User authentication
            - /users/v1/{{user_id}} (GET, DELETE) - User operations
            - /users/v1/{{user_id}}/email (PUT) - Update email
            - /users/v1/{{user_id}}/password (PUT) - Update password
            - /books/v1 (GET, POST) - Book operations
            - /books/v1/{{book_title}} (GET) - Get book by title
            
            Ensure to:
            - Test multiple HTTP methods for each endpoint
            - Identify authentication requirements (JWT-based)
            - Extract parameter information (path, query, body parameters)
            - Assess security risks using AI analysis
            - Generate comprehensive documentation
            """,
            expected_output="""
            A complete API discovery report containing:
            1. JSON catalog with all discovered endpoints following the specified schema
            2. Risk assessment for each endpoint with security implications
            3. Authentication mechanism analysis
            4. API structure and pattern analysis
            5. Discovery methodology summary
            """,
            agent=self.create_security_researcher_agent()
        )
    
    def run_discovery_crew(self) -> Dict[str, Any]:
        """Execute the API discovery using CrewAI"""
        # Create the crew
        crew = Crew(
            agents=[self.create_security_researcher_agent()],
            tasks=[self.create_discovery_task()],
            verbose=True
        )
        
        # Execute the crew
        result = crew.kickoff()
        
        # Also run the direct discovery for backup results
        direct_results = self.discovery_agent_instance.run_full_discovery()
        
        return {
            "crew_result": result,
            "direct_results": direct_results
        }
