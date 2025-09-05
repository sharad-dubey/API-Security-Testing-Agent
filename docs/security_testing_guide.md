# API Security Testing Agent

## Overview
The API Security Testing Agent is a comprehensive penetration testing tool designed to identify security vulnerabilities in REST APIs. It performs automated security assessments on discovered API endpoints, targeting known vulnerabilities specific to VAmPI (Vulnerable API) and general API security issues.

## Features

### 🔐 Authentication & Authorization Testing
- **JWT Secret Brute Force**: Tests common JWT secrets to identify weak cryptographic implementations
- **JWT Algorithm Confusion**: Tests for algorithm manipulation vulnerabilities (e.g., 'none' algorithm acceptance)
- **Authentication Bypass**: Tests for missing or improper authentication checks
- **Broken Object Level Authorization (BOLA/IDOR)**: Tests for unauthorized access to other users' data
- **Broken Function Level Authorization**: Tests for privilege escalation vulnerabilities
- **Mass Assignment**: Tests for privilege escalation through parameter manipulation

### 🛡️ Input Validation Testing
- **SQL Injection**: Tests for database injection vulnerabilities using common payloads
- **NoSQL Injection**: Tests for NoSQL database injection vulnerabilities
- **Cross-Site Scripting (XSS)**: Tests for script injection vulnerabilities
- **Input Validation Bypass**: Tests for improper input sanitization

### 📊 Business Logic Testing
- **Rate Limiting**: Tests for brute force protection and rate limiting mechanisms
- **Duplicate Registration**: Tests for user enumeration and duplicate account creation
- **Negative Value Handling**: Tests for proper validation of numeric inputs
- **Data Exposure**: Tests for excessive data disclosure in API responses

### 🚨 Known VAmPI Vulnerabilities
The agent specifically tests for vulnerabilities documented in VAmPI:
- AUTH_001: JWT Secret Brute Force
- AUTH_002: JWT Algorithm Confusion  
- AUTH_003: Authentication Bypass
- AUTHZ_001: Broken Object Level Authorization (BOLA/IDOR)
- AUTHZ_002: Broken Function Level Authorization
- AUTHZ_003: Privilege Escalation
- INJECT_001: SQL Injection
- INJECT_002: NoSQL Injection
- DATA_001: Excessive Data Exposure
- RATE_001: Lack of Rate Limiting

## Installation & Setup

### Prerequisites
- Python 3.7+
- VAmPI application running (Docker recommended)
- API Discovery Agent results (JSON catalog)

### Dependencies
```bash
pip install requests jwt python-jose cryptography
```

### Configuration
The agent uses the same configuration as the API Discovery Agent:
- Target URL: `http://localhost:5000` (VAmPI default)
- Output directory: `./output`
- Discovery catalog: Latest generated catalog or specified path

## Usage

### Basic Usage
```bash
python security_test.py
```

### Advanced Usage
```bash
# Specify target URL
python security_test.py --target http://localhost:5000

# Use specific discovery catalog
python security_test.py --catalog output/api_catalog_20240101_120000.json

# Specify output directory
python security_test.py --output ./security_reports

# Run specific test mode
python security_test.py --mode auth  # Authentication tests only
python security_test.py --mode injection  # Injection tests only
python security_test.py --mode business  # Business logic tests only
python security_test.py --mode comprehensive  # All tests (default)

# Set logging level
python security_test.py --log-level DEBUG
```

## Testing Modes

### Comprehensive Mode (Default)
Runs all security tests including:
- Authentication mechanism testing
- Authorization control testing  
- Input validation testing
- Business logic testing
- Rate limiting testing
- Data exposure testing

### Authentication Mode
Focuses on authentication and authorization:
- JWT security testing
- Authentication bypass
- Authorization controls
- Privilege escalation

### Injection Mode
Focuses on injection vulnerabilities:
- SQL injection testing
- NoSQL injection testing
- XSS testing
- Input validation bypass

### Business Logic Mode
Focuses on business logic flaws:
- Rate limiting testing
- Business logic bypass
- Data handling issues

## Output Reports

### JSON Report
Structured data format containing:
```json
{
  "test_summary": {
    "total_tests": 150,
    "vulnerabilities_found": 8,
    "critical_vulnerabilities": 2,
    "high_vulnerabilities": 3,
    "medium_vulnerabilities": 2,
    "low_vulnerabilities": 1
  },
  "vulnerabilities": [
    {
      "id": "AUTH_001",
      "vulnerability_id": "VULN_001",
      "title": "JWT Secret Brute Force",
      "severity": "Critical",
      "description": "JWT secret successfully brute forced",
      "endpoint": "/users/v1/login",
      "method": "POST",
      "payload": "Secret: test123",
      "evidence": "Successfully created admin token",
      "impact": "Complete authentication bypass",
      "remediation": "Use strong JWT secrets",
      "test_timestamp": "2024-01-01T12:00:00"
    }
  ],
  "test_timestamp": "2024-01-01T12:00:00",
  "target_application": "VAmPI",
  "base_url": "http://localhost:5000"
}
```

### HTML Report
Interactive web-based report featuring:
- Executive summary with vulnerability counts
- Visual charts showing severity distribution
- Detailed vulnerability descriptions
- Evidence and remediation guidance
- Test coverage metrics

## Vulnerability Severity Levels

### Critical
- Complete authentication bypass
- Full privilege escalation
- Remote code execution
- Database compromise

### High
- Unauthorized data access
- Partial privilege escalation
- Significant business logic bypass
- Sensitive data exposure

### Medium
- Limited data exposure
- Minor business logic flaws
- Rate limiting issues
- Information disclosure

### Low
- Minor configuration issues
- Non-sensitive information disclosure
- Performance issues

## Security Test Categories

### Authentication Tests
1. **JWT Secret Brute Force**
   - Tests common passwords against JWT tokens
   - Attempts to forge admin tokens
   - Validates token acceptance

2. **Algorithm Confusion**
   - Tests 'none' algorithm acceptance
   - Attempts algorithm manipulation
   - Validates signature verification

3. **Authentication Bypass**
   - Tests missing authentication headers
   - Tests malformed tokens
   - Tests expired tokens

### Authorization Tests
1. **BOLA/IDOR Testing**
   - Creates multiple test users
   - Attempts cross-user data access
   - Tests object ID enumeration

2. **Function Level Authorization**
   - Tests admin functions with user tokens
   - Validates role-based access
   - Tests privilege boundaries

3. **Mass Assignment**
   - Attempts privilege escalation via registration
   - Tests parameter pollution
   - Validates input filtering

### Injection Tests
1. **SQL Injection**
   - Tests common SQL payloads
   - Monitors for error messages
   - Tests time-based blind injection

2. **NoSQL Injection**
   - Tests MongoDB-style payloads
   - Tests JSON parameter injection
   - Monitors for data bypass

3. **XSS Testing**
   - Tests script injection payloads
   - Validates output encoding
   - Tests reflection detection

## Best Practices

### Running Tests Safely
- Always test against development/staging environments
- Implement proper rate limiting during testing
- Monitor target application performance
- Use dedicated test accounts
- Clean up test data after testing

### Interpreting Results
- Prioritize critical and high severity vulnerabilities
- Validate findings manually when possible
- Consider business context for risk assessment
- Document remediation progress
- Re-test after fixes

### Integration with CI/CD
```bash
# Example CI/CD integration
python security_test.py --mode comprehensive --output reports/
if [ $? -ne 0 ]; then
    echo "Security vulnerabilities detected - blocking deployment"
    exit 1
fi
```

## Remediation Guidance

### JWT Security
- Use cryptographically strong secrets (32+ characters)
- Implement proper key rotation
- Whitelist allowed algorithms
- Reject 'none' algorithm explicitly

### Input Validation
- Implement parameterized queries
- Use input sanitization libraries
- Validate all user inputs
- Implement output encoding

### Authorization
- Implement object-level access controls
- Use UUIDs instead of sequential IDs
- Validate user ownership for all operations
- Implement proper role-based access

### Rate Limiting
- Implement progressive delays
- Use account lockout mechanisms
- Monitor for suspicious patterns
- Implement CAPTCHA for high-risk operations

## Troubleshooting

### Common Issues
1. **Connection Errors**
   - Verify VAmPI is running on target port
   - Check network connectivity
   - Validate target URL format

2. **Missing Discovery Data**
   - Run API Discovery Agent first
   - Verify catalog file path
   - Check file permissions

3. **Authentication Failures**
   - Verify test user creation
   - Check VAmPI configuration
   - Validate endpoint responses

### Debug Mode
```bash
python security_test.py --log-level DEBUG
```

### Log Files
Security testing logs are saved to:
- `output/security_testing.log`

## Limitations

- Tests are designed primarily for VAmPI vulnerabilities
- Requires running target application
- May generate false positives requiring manual validation
- Limited to REST API testing (no GraphQL support)
- Does not test client-side vulnerabilities

## Contributing

When adding new security tests:
1. Follow the existing vulnerability ID scheme
2. Include proper severity assessment
3. Provide clear remediation guidance
4. Add appropriate test documentation
5. Validate against real vulnerabilities

## Security Considerations

- This tool is for authorized testing only
- Do not use against production systems without permission
- Be aware of legal implications of security testing
- Follow responsible disclosure practices
- Maintain confidentiality of discovered vulnerabilities

## Support

For issues and questions:
- Review logs for detailed error information
- Check VAmPI documentation for target setup
- Validate API Discovery Agent integration
- Ensure proper Python environment setup
