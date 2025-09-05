# API Discovery Agent

A comprehensive API Discovery Agent that acts as a Security Researcher to discover, catalog, and analyze API endpoints of the VAmPI (Vulnerable API) application.

## 🚀 Quick Start

```bash
# 1. Setup environment
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

# 2. Start VAmPI target
docker run -p 5000:5000 erev0s/vampi

# 3. Run complete pipeline (SINGLE COMMAND)
python run_full_pipeline.py --target http://localhost:5000

# 4. View reports in ./output/ directory
```

## 🎯 Project Overview

This project implements an AI-powered API Discovery Agent that:
- **Discovers** all API endpoints of a target application
- **Catalogs** endpoint metadata (methods, parameters, authentication)
- **Analyzes** security risks using Google's Gemini LLM
- **Generates** comprehensive reports and JSON catalogs

## 🏗️ Architecture

### Core Components
- **APIDiscoveryAgent**: Main discovery engine with multiple scanning techniques
- **APISecurityTestingAgent**: Comprehensive security vulnerability testing
- **CrewAI Integration**: Multi-agent framework for collaborative discovery
- **Gemini LLM**: AI-powered risk assessment and pattern recognition
- **Risk Analyzer**: Security vulnerability assessment module
- **HTML Report Generator**: Interactive security and discovery reports

### Discovery Techniques
1. **Path-based Discovery**: Scans common API paths
2. **Endpoint Enumeration**: Tests VAmPI-specific endpoints
3. **Method Discovery**: Enumerates HTTP methods for each endpoint
4. **Parameter Extraction**: Identifies path, query, and body parameters
5. **Authentication Analysis**: Detects JWT and other auth mechanisms
6. **AI Risk Assessment**: Uses Gemini to classify security risks

### Security Testing Capabilities
1. **SQL Injection Testing**: Comprehensive SQL injection vulnerability detection
2. **BOLA/IDOR Testing**: Broken Object Level Authorization testing
3. **Excessive Data Exposure**: Sensitive data leakage detection
4. **Broken Authentication**: Authentication bypass and weakness testing
5. **Mass Assignment**: Parameter pollution and mass assignment testing
6. **Improper Assets Management**: API versioning and endpoint security
7. **Rate Limiting**: Brute force and DoS protection testing

## 📋 Requirements

### Target Application
- **VAmPI** (Vulnerable API for security testing)
- Run locally: `docker run -p 5000:5000 erev0s/vampi`

## � Synchronized Discovery + Security Testing Workflow

### Complete End-to-End Pipeline
```bash
# 1. Start VAmPI target application
docker run -p 5000:5000 erev0s/vampi

# 2. Run complete pipeline (SINGLE COMMAND)
python run_full_pipeline.py --target http://localhost:5000

# 3. View generated reports
# - Discovery: ./output/discovery_report_YYYYMMDD_HHMMSS.md
# - Security: ./output/security_report_YYYYMMDD.html
```

### Manual Step-by-Step Pipeline
```bash
# 1. Start VAmPI target application
docker run -p 5000:5000 erev0s/vampi

# 2. Run API Discovery
python main.py --target http://localhost:5000

# 3. Run Security Testing (automatically uses latest catalog)
python test_security_with_report.py

# 4. View generated reports
# - Discovery: ./output/discovery_report_YYYYMMDD_HHMMSS.md
# - Security: ./output/security_report_YYYYMMDD.html
```

### PowerShell-Compatible One-Command Pipeline
```powershell
# PowerShell version (Windows)
python main.py --target http://localhost:5000; python test_security_with_report.py
```

### One-Command Pipeline
```bash
# Run complete end-to-end pipeline (RECOMMENDED)
python run_full_pipeline.py --target http://localhost:5000

# With custom options
python run_full_pipeline.py --target http://localhost:5000 --output-dir ./custom_output --mode direct
```

### Individual Agent Commands
```bash
# API Discovery only
python main.py

# Security Testing only (requires existing catalog)
python test_security.py

# Security Testing with HTML report generation
python test_security_with_report.py
```

### Targeted Vulnerability Testing
The security agent tests for these specific VAmPI vulnerabilities:

**Currently Implemented & Working:**
- **SQL Injection** (CVSS: 8.1) - API8:2019 Injection
  - Tests: GET /users/v1/{user_id} with malicious IDs  
  - Detection: HTTP 500 responses with detailed SQL error messages
- **Rate Limiting** (CVSS: 5.3) - Brute force protection testing
  - Tests: Multiple rapid requests to /users/v1/login
  - Detection: Successful detection of missing rate limiting

**Under Development:**
- **BOLA/IDOR** (CVSS: 7.5) - API1:2019 Broken Object Level Authorization  
  - Tests: Access other users' data by changing user_id
  - Expected: Unauthorized access to user information
- **Excessive Data Exposure** (CVSS: 6.5) - API3:2019 Excessive Data Exposure
  - Tests: GET /users/v1 - Analyze response for sensitive data
  - Expected: Password hashes or sensitive information exposed
- **Broken User Authentication** (CVSS: 7.0) - API2:2019 Broken User Authentication
  - Tests: POST /users/v1/login - JWT token analysis and weak authentication
  - Expected: Weak tokens or authentication bypass
- **Mass Assignment** (CVSS: 6.0) - API6:2019 Mass Assignment
  - Tests: POST /users/v1/register with {"username":"test","password":"test","admin":true}
  - Expected: Privilege escalation through parameter injection
- **Improper Assets Management** (CVSS: 5.0) - API9:2019 Improper Assets Management
  - Tests: Compare security between different API versions
  - Expected: Inconsistent security controls across versions

## �🚀 Setup Instructions

### 1. Clone and Setup Environment
```bash
cd c:\Work\API-Agent
python -m venv venv
venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

### 2. Configure Environment
```bash
copy .env.example .env
# Edit .env and add your Gemini API key:
# GEMINI_API_KEY=your_api_key_here
```

### 3. Start VAmPI Target Application
```bash
docker run -p 5000:5000 erev0s/vampi
# Verify: curl http://localhost:5000
```

### 4. Run Discovery Agent
```bash
# Direct mode (recommended)
python main.py --mode direct --target http://localhost:5000

# CrewAI mode (multi-agent) // Not yet implemented
python main.py --mode crew --target http://localhost:5000 --verbose
```

### 5. Run Complete Discovery + Security Testing Pipeline
```bash
# Step 1: Run API Discovery
python main.py --target http://localhost:5000

# Step 2: Run Security Testing (using latest discovered catalog)
python test_security_with_report.py

# Or run individual security test
python test_security.py
```

## 📊 Output Files

### API Discovery Outputs
#### API Catalog (`output/api_catalog_YYYYMMDD_HHMMSS.json`)
Complete JSON catalog following the specified schema with:
- Discovery summary and metadata
- Detailed endpoint information
- Authentication mechanisms
- API structure analysis

#### Discovery Report (`output/discovery_report_YYYYMMDD_HHMMSS.md`)
Human-readable report containing:
- Risk assessment summary
- Endpoint descriptions
- Security implications
- Recommendations

### Security Testing Outputs
#### Security Report (`output/security_report_YYYYMMDD.html`)
Interactive HTML report containing:
- Executive Summary with CVSS scores
- Detailed vulnerability analysis
- Risk assessment and remediation roadmap
- Comprehensive security findings

#### Security Results (`output/security_results_YYYYMMDD.json`)
JSON format security test results with:
- Vulnerability details and CVSS scores
- Test execution metadata
- Attack scenarios and evidence
- Remediation recommendations

## 🔍 Usage Examples

### Basic Discovery
```bash
python main.py
```

### Custom Target
```bash
python main.py --target http://api.example.com:8080
```

### Complete Discovery + Security Testing Pipeline
```bash
# Run complete end-to-end testing (SINGLE COMMAND)
python run_full_pipeline.py --target http://localhost:5000

# Manual step-by-step approach
python main.py --target http://localhost:5000
python test_security_with_report.py

# PowerShell compatible (Windows)
python main.py --target http://localhost:5000; python test_security_with_report.py
```

### Security Testing Only (requires existing catalog)
```bash
# Test security using existing discovery catalog
python test_security.py

# Generate comprehensive security report
python test_security_with_report.py
```

### Verbose Mode with CrewAI
```bash
python main.py --mode crew --verbose --output-dir ./custom_output
```

## 🛡️ Security Risk Assessment

The agent classifies endpoints into three risk levels:

### High Risk
- User deletion, password changes
- Authentication endpoints
- Sensitive data exposure
- **Risk Factors**: account_takeover, brute_force_login, data_exposure

### Medium Risk  
- User registration, profile updates
- Data modification operations
- **Risk Factors**: weak_password_policy, data_tampering

### Low Risk
- Public data access (books listing)
- Read-only operations
- **Risk Factors**: None or minimal

## 🤖 AI-Powered Features

### Gemini LLM Integration
- **Risk Classification**: Intelligent risk level assessment
- **Pattern Recognition**: API structure and versioning analysis
- **Security Analysis**: Vulnerability identification
- **Description Generation**: Human-readable endpoint descriptions

### Fallback Mechanism
If Gemini API is unavailable, the agent uses rule-based assessment to ensure reliable operation.

## 📁 Project Structure

```
API-Discovery-Agent-main/
├── main.py                          # Main API discovery entry point
├── run_full_pipeline.py             # Complete end-to-end pipeline script
├── test_security.py                 # Security testing script
├── test_security_with_report.py     # Security testing with HTML report
├── requirements.txt                 # Python dependencies
├── .env.example                     # Environment template
├── config/
│   ├── __init__.py
│   └── settings.py                  # Configuration management
├── src/
│   ├── __init__.py
│   ├── api_discovery_agent.py       # Core discovery engine
│   ├── security_testing_agent.py    # Comprehensive security testing
│   ├── html_generator.py            # HTML report generation
│   ├── crew_agent.py                # CrewAI integration
│   └── utils.py                     # Utility functions
├── output/                          # Generated reports and catalogs
│   ├── api_catalog_*.json           # API discovery catalogs
│   ├── discovery_report_*.md        # Discovery reports
│   ├── security_report_*.html       # Interactive security reports
│   └── security_results_*.json     # Security test results
└── docs/                           # Documentation
    └── implementation_guide.md
```

## 🎯 Evaluation Criteria

- **40% Endpoint Discovery**: Must find ≥90% (9/10) endpoints
- **30% Metadata Extraction**: Methods, parameters, authentication
- **20% Risk Assessment**: Accurate security risk classification
- **10% Documentation**: Clear setup and usage instructions

## 🔧 Configuration Options

### Environment Variables
- `GEMINI_API_KEY`: Google Gemini API key
- `GEMINI_MODEL`: Gemini model to use (default: gemini-1.5-flash)
- `TARGET_BASE_URL`: Target application URL
- `DISCOVERY_TIMEOUT`: Request timeout (default: 30s)
- `MAX_RETRIES`: Maximum retry attempts (default: 3)
- `OUTPUT_DIR`: Output directory (default: ./output)

### Command Line Options
- `--mode`: Discovery mode (direct/crew)
- `--target`: Target application URL
- `--output-dir`: Custom output directory
- `--verbose`: Enable debug logging

## 🚨 Troubleshooting

### VAmPI Not Accessible
```bash
# Check if VAmPI is running
curl http://localhost:5000
# Restart VAmPI container
docker restart <container_id>
```

### No Endpoints Discovered
- Verify VAmPI is running and accessible
- Check firewall and network connectivity
- Review logs for error messages

### Gemini API Issues
- Verify API key is correctly set in .env
- Check API quotas and billing
- Agent will fallback to rule-based assessment

## 📈 Performance Metrics

The agent tracks and reports:
- **Discovery Accuracy**: Percentage of expected endpoints found
- **Response Times**: Average endpoint response times
- **Success Rates**: HTTP response success ratios
- **Coverage Analysis**: Endpoint method and parameter coverage

## 🤝 Contributing

This project follows security research best practices and ethical guidelines. Only use against applications you own or have explicit permission to test.

## 📄 License

Educational and research use only. Not for production security testing without proper authorization.

---

**Built for Assignment 2A: API Discovery Agent**
*Security Research & Vulnerability Assessment*
