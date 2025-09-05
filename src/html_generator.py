"""
HTML Report Generator for API Discovery Agent
Converts JSON catalog and discovery data into interactive HTML reports
"""
import json
import os
from datetime import datetime
from typing import Dict, Any, List

class HTMLReportGenerator:
    """Generate HTML reports from API discovery data"""
    
    def __init__(self):
        self.html_template = self._get_html_template()
    
    def generate_html_report(self, catalog, output_dir):
        """Generate HTML report for API discovery results"""
        # Use the HTMLGenerator's method
        html_gen = HTMLGenerator()
        return html_gen.generate_html_report(catalog, output_dir)
    
    def _get_html_template(self) -> str:
        """Get the HTML template with CSS styling"""
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
        }}
        </style>
</head>
<body>
{body}
</body>
</html>
"""

class HTMLGenerator:
    """Generate HTML reports for both discovery and security testing"""
    
    def __init__(self):
        pass
    
    def generate_security_report(self, security_data: dict) -> str:
        """Generate HTML report for security testing results"""
        timestamp = security_data.get('test_timestamp', 'Unknown')
        vulnerabilities = security_data.get('vulnerabilities', [])
        summary = security_data.get('test_summary', {})
        
        # Calculate severity distribution
        severity_counts = {
            'Critical': summary.get('critical_vulnerabilities', 0),
            'High': summary.get('high_vulnerabilities', 0), 
            'Medium': summary.get('medium_vulnerabilities', 0),
            'Low': summary.get('low_vulnerabilities', 0)
        }
        
        # Calculate bar heights for chart
        max_value = max(severity_counts.values()) or 1
        critical_height = int((severity_counts['Critical'] / max_value) * 100) if max_value > 0 else 0
        high_height = int((severity_counts['High'] / max_value) * 100) if max_value > 0 else 0
        medium_height = int((severity_counts['Medium'] / max_value) * 100) if max_value > 0 else 0
        low_height = int((severity_counts['Low'] / max_value) * 100) if max_value > 0 else 0
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>API Security Testing Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background-color: #f5f5f5;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            text-align: center;
        }}
        
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        
        .header p {{
            font-size: 1.2em;
            opacity: 0.9;
        }}
        
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        
        .summary-card {{
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            text-align: center;
            border-left: 5px solid #667eea;
        }}
        
        .summary-card h3 {{
            color: #667eea;
            margin-bottom: 10px;
            font-size: 1.1em;
        }}
        
        .summary-card .number {{
            font-size: 2.5em;
            font-weight: bold;
            color: #333;
            margin-bottom: 5px;
        }}
        
        .summary-card .label {{
            color: #666;
            font-size: 0.9em;
        }}
        
        .severity-critical {{ border-left-color: #dc3545; }}
        .severity-high {{ border-left-color: #fd7e14; }}
        .severity-medium {{ border-left-color: #ffc107; }}
        .severity-low {{ border-left-color: #28a745; }}
        
        .section {{
            background: white;
            margin-bottom: 30px;
            border-radius: 10px;
            overflow: hidden;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
        }}
        
        .section-header {{
            background: #667eea;
            color: white;
            padding: 20px 30px;
            font-size: 1.3em;
            font-weight: bold;
        }}
        
        .section-content {{
            padding: 30px;
        }}
        
        .vulnerability-item {{
            background: #f8f9fa;
            border-left: 5px solid #dc3545;
            margin-bottom: 20px;
            border-radius: 5px;
            overflow: hidden;
        }}
        
        .vulnerability-item.high {{
            border-left-color: #fd7e14;
        }}
        
        .vulnerability-item.medium {{
            border-left-color: #ffc107;
        }}
        
        .vulnerability-item.low {{
            border-left-color: #28a745;
        }}
        
        .vulnerability-header {{
            background: white;
            padding: 20px;
            border-bottom: 1px solid #dee2e6;
        }}
        
        .vulnerability-title {{
            font-size: 1.2em;
            font-weight: bold;
            color: #333;
            margin-bottom: 5px;
        }}
        
        .vulnerability-meta {{
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
            color: #666;
            font-size: 0.9em;
        }}
        
        .vulnerability-details {{
            padding: 20px;
        }}
        
        .detail-row {{
            margin-bottom: 15px;
        }}
        
        .detail-label {{
            font-weight: bold;
            color: #333;
            margin-bottom: 5px;
        }}
        
        .detail-value {{
            color: #666;
            background: #f8f9fa;
            padding: 10px;
            border-radius: 5px;
            font-family: 'Courier New', monospace;
            word-break: break-all;
        }}
        
        .severity-badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.8em;
            font-weight: bold;
            text-transform: uppercase;
        }}
        
        .severity-critical {{
            background: #dc3545;
            color: white;
        }}
        
        .severity-high {{
            background: #fd7e14;
            color: white;
        }}
        
        .severity-medium {{
            background: #ffc107;
            color: #333;
        }}
        
        .severity-low {{
            background: #28a745;
            color: white;
        }}
        
        .chart-container {{
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            margin-bottom: 30px;
        }}
        
        .chart {{
            display: flex;
            height: 200px;
            background: #f8f9fa;
            border-radius: 10px;
            overflow: hidden;
            align-items: end;
            padding: 20px;
            gap: 20px;
        }}
        
        .chart-bar {{
            flex: 1;
            background: #667eea;
            border-radius: 5px 5px 0 0;
            position: relative;
            transition: all 0.3s ease;
        }}
        
        .chart-bar:hover {{
            opacity: 0.8;
        }}
        
        .chart-bar.critical {{
            background: #dc3545;
        }}
        
        .chart-bar.high {{
            background: #fd7e14;
        }}
        
        .chart-bar.medium {{
            background: #ffc107;
        }}
        
        .chart-bar.low {{
            background: #28a745;
        }}
        
        .chart-label {{
            position: absolute;
            bottom: -25px;
            left: 50%;
            transform: translateX(-50%);
            font-size: 0.8em;
            color: #666;
        }}
        
        .chart-value {{
            position: absolute;
            top: -25px;
            left: 50%;
            transform: translateX(-50%);
            font-weight: bold;
            color: #333;
        }}
        
        .footer {{
            text-align: center;
            color: #666;
            margin-top: 40px;
            padding: 20px;
            border-top: 1px solid #dee2e6;
        }}
        
        @media (max-width: 768px) {{
            .container {{
                padding: 10px;
            }}
            
            .header {{
                padding: 20px;
            }}
            
            .header h1 {{
                font-size: 2em;
            }}
            
            .summary-grid {{
                grid-template-columns: 1fr;
            }}
            
            .vulnerability-meta {{
                flex-direction: column;
                gap: 5px;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 API Security Testing Report</h1>
            <p>Comprehensive Security Assessment Results</p>
            <p>Generated on {timestamp}</p>
        </div>
        
        <div class="summary-grid">
            <div class="summary-card">
                <h3>Total Tests</h3>
                <div class="number">{summary.get('total_tests', 0)}</div>
                <div class="label">Security Tests Executed</div>
            </div>
            <div class="summary-card">
                <h3>Vulnerabilities Found</h3>
                <div class="number">{summary.get('vulnerabilities_found', 0)}</div>
                <div class="label">Security Issues Detected</div>
            </div>
            <div class="summary-card severity-critical">
                <h3>Critical</h3>
                <div class="number">{severity_counts['Critical']}</div>
                <div class="label">Critical Vulnerabilities</div>
            </div>
            <div class="summary-card severity-high">
                <h3>High</h3>
                <div class="number">{severity_counts['High']}</div>
                <div class="label">High Risk Issues</div>
            </div>
        </div>
        
        <div class="chart-container">
            <h3 style="margin-bottom: 20px; color: #333;">Vulnerability Distribution by Severity</h3>
            <div class="chart">
                <div class="chart-bar critical" style="height: {critical_height}%">
                    <div class="chart-value">{severity_counts['Critical']}</div>
                    <div class="chart-label">Critical</div>
                </div>
                <div class="chart-bar high" style="height: {high_height}%">
                    <div class="chart-value">{severity_counts['High']}</div>
                    <div class="chart-label">High</div>
                </div>
                <div class="chart-bar medium" style="height: {medium_height}%">
                    <div class="chart-value">{severity_counts['Medium']}</div>
                    <div class="chart-label">Medium</div>
                </div>
                <div class="chart-bar low" style="height: {low_height}%">
                    <div class="chart-value">{severity_counts['Low']}</div>
                    <div class="chart-label">Low</div>
                </div>
            </div>
        </div>
        
        <div class="section">
            <div class="section-header">
                🚨 Detected Vulnerabilities ({len(vulnerabilities)})
            </div>
            <div class="section-content">
"""
        
        if not vulnerabilities:
            html_content += """
                <div style="text-align: center; padding: 40px; color: #666;">
                    <h3>🎉 No vulnerabilities detected!</h3>
                    <p>All security tests passed successfully.</p>
                </div>
"""
        else:
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'Low').lower()
                html_content += f"""
                <div class="vulnerability-item {severity}">
                    <div class="vulnerability-header">
                        <div class="vulnerability-title">{vuln.get('title', 'Unknown Vulnerability')}</div>
                        <div class="vulnerability-meta">
                            <span><strong>ID:</strong> {vuln.get('id', 'N/A')}</span>
                            <span><strong>Endpoint:</strong> {vuln.get('endpoint', 'N/A')}</span>
                            <span><strong>Method:</strong> {vuln.get('method', 'N/A')}</span>
                            <span class="severity-badge severity-{severity}">{vuln.get('severity', 'Low')}</span>
                        </div>
                    </div>
                    <div class="vulnerability-details">
                        <div class="detail-row">
                            <div class="detail-label">Description</div>
                            <div class="detail-value">{vuln.get('description', 'No description available')}</div>
                        </div>
                        
                        {f'''
                        <div class="detail-row">
                            <div class="detail-label">Payload</div>
                            <div class="detail-value">{vuln.get('payload', 'N/A')}</div>
                        </div>
                        ''' if vuln.get('payload') else ''}
                        
                        {f'''
                        <div class="detail-row">
                            <div class="detail-label">Parameter</div>
                            <div class="detail-value">{vuln.get('parameter', 'N/A')}</div>
                        </div>
                        ''' if vuln.get('parameter') else ''}
                        
                        <div class="detail-row">
                            <div class="detail-label">Evidence</div>
                            <div class="detail-value">{vuln.get('evidence', 'No evidence provided')}</div>
                        </div>
                        
                        <div class="detail-row">
                            <div class="detail-label">Impact</div>
                            <div class="detail-value">{vuln.get('impact', 'Impact not specified')}</div>
                        </div>
                        
                        <div class="detail-row">
                            <div class="detail-label">Remediation</div>
                            <div class="detail-value">{vuln.get('remediation', 'No remediation advice provided')}</div>
                        </div>
                    </div>
                </div>
"""
        
        html_content += f"""
            </div>
        </div>
        
        <div class="section">
            <div class="section-header">
                📊 Test Summary
            </div>
            <div class="section-content">
                <div class="summary-grid">
                    <div class="summary-card">
                        <h3>Total Tests</h3>
                        <div class="number">{summary.get('total_tests', 0)}</div>
                    </div>
                    <div class="summary-card">
                        <h3>Passed Tests</h3>
                        <div class="number">{summary.get('passed_tests', 0)}</div>
                    </div>
                    <div class="summary-card">
                        <h3>Failed Tests</h3>
                        <div class="number">{summary.get('failed_tests', 0)}</div>
                    </div>
                    <div class="summary-card">
                        <h3>Test Coverage</h3>
                        <div class="number">{len(security_data.get('endpoints', []))}</div>
                        <div class="label">Endpoints Tested</div>
                    </div>
                </div>
            </div>
        </div>
        
        <div class="footer">
            <p>Report generated by API Security Testing Agent</p>
            <p>Target: {security_data.get('base_url', 'Unknown')}</p>
            <p>Application: {security_data.get('target_application', 'Unknown')}</p>
        </div>
    </div>
</body>
</html>
"""
        
        return html_content
    
    def generate_html_report(self, catalog_data: Dict[str, Any], output_dir: str = "./output") -> str:
        """Generate comprehensive HTML report from catalog data"""
        
        # Extract data
        summary = catalog_data.get("discovery_summary", {})
        endpoints = catalog_data.get("endpoints", [])
        auth_mechanisms = catalog_data.get("authentication_mechanisms", [])
        api_structure = catalog_data.get("api_structure", {})
        
        # Generate report sections
        summary_html = self._generate_summary_section(summary)
        risk_overview_html = self._generate_risk_overview(endpoints)
        endpoints_html = self._generate_endpoints_section(endpoints)
        auth_html = self._generate_auth_section(auth_mechanisms)
        security_html = self._generate_security_section(endpoints)
        api_structure_html = self._generate_api_structure_section(api_structure)
        
        # Combine all sections
        report_content = f"""
        {summary_html}
        {risk_overview_html}
        {endpoints_html}
        {auth_html}
        {security_html}
        {api_structure_html}
        """
        
        # Generate final HTML
        html_content = self.html_template.format(
            title="API Discovery Report - VAmPI",
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            content=report_content
        )
        
        # Save HTML file
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"api_discovery_report_{timestamp}.html"
        filepath = os.path.join(output_dir, filename)
        
        os.makedirs(output_dir, exist_ok=True)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return filepath
    
    def _generate_summary_section(self, summary: Dict[str, Any]) -> str:
        """Generate discovery summary section"""
        return f"""
        <div class="section">
            <h2><i class="icon">🔍</i> Discovery Summary</h2>
            <div class="summary-grid">
                <div class="summary-card">
                    <h3>Target Application</h3>
                    <p class="highlight">{summary.get('target_application', 'Unknown')}</p>
                </div>
                <div class="summary-card">
                    <h3>Base URL</h3>
                    <p class="url">{summary.get('base_url', 'Unknown')}</p>
                </div>
                <div class="summary-card">
                    <h3>Total Endpoints</h3>
                    <p class="number">{summary.get('total_endpoints', 0)}</p>
                </div>
                <div class="summary-card">
                    <h3>Discovery Time</h3>
                    <p class="timestamp">{summary.get('discovery_timestamp', 'Unknown')}</p>
                </div>
            </div>
        </div>
        """
    
    def _generate_risk_overview(self, endpoints: List[Dict[str, Any]]) -> str:
        """Generate risk assessment overview"""
        risk_counts = {}
        for endpoint in endpoints:
            risk = endpoint.get('risk_level', 'Unknown')
            risk_counts[risk] = risk_counts.get(risk, 0) + 1
        
        risk_cards = ""
        colors = {"High": "#ff4444", "Medium": "#ffaa00", "Low": "#44aa44"}
        
        for risk, count in risk_counts.items():
            color = colors.get(risk, "#666666")
            risk_cards += f"""
            <div class="risk-card" style="border-left: 4px solid {color};">
                <h3>{risk} Risk</h3>
                <p class="risk-count">{count}</p>
                <p>endpoints</p>
            </div>
            """
        
        return f"""
        <div class="section">
            <h2><i class="icon">🛡️</i> Risk Assessment Overview</h2>
            <div class="risk-grid">
                {risk_cards}
            </div>
        </div>
        """
    
    def _generate_endpoints_section(self, endpoints: List[Dict[str, Any]]) -> str:
        """Generate detailed endpoints section with categorization"""
        
        # Categorize endpoints
        user_endpoints = []
        book_endpoints = []
        other_endpoints = []
        
        for endpoint in endpoints:
            path = endpoint.get('path', '')
            if '/users/' in path:
                user_endpoints.append(endpoint)
            elif '/books/' in path:
                book_endpoints.append(endpoint)
            else:
                other_endpoints.append(endpoint)
        
        # Generate HTML for each category
        all_categories_html = ""
        
        # User Management APIs
        if user_endpoints:
            user_html = self._generate_category_html("👥 User Management APIs", user_endpoints)
            all_categories_html += user_html
        
        # Book Management APIs
        if book_endpoints:
            book_html = self._generate_category_html("📚 Book Management APIs", book_endpoints)
            all_categories_html += book_html
        
        # Other APIs (if any)
        if other_endpoints:
            other_html = self._generate_category_html("🔧 Other APIs", other_endpoints)
            all_categories_html += other_html
        
        return f"""
        <div class="section">
            <h2><i class="icon">📋</i> Discovered Endpoints</h2>
            {all_categories_html}
        </div>
        """
    
    def _generate_category_html(self, category_title: str, endpoints: List[Dict[str, Any]]) -> str:
        """Generate HTML for a category of endpoints"""
        endpoints_html = ""
        
        for endpoint in endpoints:
            # Risk level styling
            risk_level = endpoint.get('risk_level', 'Unknown')
            risk_class = f"risk-{risk_level.lower()}"
            
            # Methods badges
            methods = endpoint.get('methods', [])
            methods_html = ""
            for method in methods:
                method_class = f"method-{method.lower()}"
                methods_html += f'<span class="method-badge {method_class}">{method}</span>'
            
            # Enhanced parameters table
            params = endpoint.get('parameters', {})
            params_table_html = self._generate_parameters_table(params)
            
            # Security analysis for this endpoint
            security_analysis_html = self._generate_endpoint_security_analysis(endpoint)
            
            # Risk factors
            risk_factors = endpoint.get('risk_factors', [])
            risk_factors_html = ""
            if risk_factors:
                for factor in risk_factors:
                    risk_factors_html += f'<span class="risk-factor">{factor}</span>'
            
            # Authentication
            auth_required = endpoint.get('authentication_required', False)
            auth_html = f"""
            <div class="auth-status {'auth-required' if auth_required else 'auth-not-required'}">
                {'🔒 Required' if auth_required else '🔓 Not Required'}
            </div>
            """
            
            endpoints_html += f"""
            <div class="endpoint-card {risk_class}">
                <div class="endpoint-header">
                    <h3>{endpoint.get('id', 'Unknown')}: {endpoint.get('path', 'Unknown')}</h3>
                    <span class="risk-badge {risk_class}">{risk_level} Risk</span>
                </div>
                <div class="endpoint-details">
                    <div class="methods-section">
                        <strong>Methods:</strong> {methods_html}
                    </div>
                    <div class="description">
                        <strong>Description:</strong> {endpoint.get('description', 'No description')}
                    </div>
                    <div class="auth-section">
                        <strong>Authentication:</strong> {auth_html}
                    </div>
                    {params_table_html}
                    {security_analysis_html}
                    {f'<div class="risk-factors-section"><strong>Risk Factors:</strong><br>{risk_factors_html}</div>' if risk_factors_html else ''}
                </div>
            </div>
            """
        
        return f"""
        <div class="category-section">
            <h3 class="category-title">{category_title}</h3>
            <div class="endpoints-container">
                {endpoints_html}
            </div>
        </div>
        """
    
    def _generate_parameters_table(self, params: Dict[str, Any]) -> str:
        """Generate a detailed parameters table"""
        if not params:
            return ""
        
        parameter_details = params.get('parameter_details', {})
        if not parameter_details:
            # Fallback to old format if no detailed info available
            return self._generate_basic_params_html(params)
        
        table_html = """
        <div class="params-section">
            <strong>Parameters:</strong>
            <table class="params-table">
                <thead>
                    <tr>
                        <th>Parameter</th>
                        <th>Type</th>
                        <th>Required</th>
                        <th>Description</th>
                        <th>Example</th>
                    </tr>
                </thead>
                <tbody>
        """
        
        # Sort parameters by type and required status
        sorted_params = sorted(parameter_details.items(), 
                             key=lambda x: (x[1]['type'], not x[1]['required'], x[0]))
        
        for param_name, details in sorted_params:
            required_badge = "required" if details['required'] else "optional"
            required_class = "param-required" if details['required'] else "param-optional"
            
            table_html += f"""
                    <tr>
                        <td class="param-name">{param_name}</td>
                        <td class="param-type">{details['type']}</td>
                        <td class="param-required-cell">
                            <span class="param-badge {required_class}">{required_badge}</span>
                        </td>
                        <td class="param-description">{details['description']}</td>
                        <td class="param-example"><code>{details['example']}</code></td>
                    </tr>
            """
        
        table_html += """
                </tbody>
            </table>
        </div>
        """
        
        return table_html
    
    def _generate_endpoint_security_analysis(self, endpoint: Dict[str, Any]) -> str:
        """Generate detailed security analysis for each endpoint"""
        path = endpoint.get('path', '')
        risk_level = endpoint.get('risk_level', 'Unknown')
        auth_required = endpoint.get('authentication_required', False)
        
        # Define security analysis data based on endpoint path
        security_data = self._get_security_analysis_data(path, risk_level, auth_required)
        
        if not security_data:
            return ""
        
        # Generate HTML for security analysis
        security_html = f"""
        <div class="security-analysis">
            <h4 class="security-title">🔐 Security Analysis</h4>
            <div class="security-content">
                <div class="security-risk">
                    <strong>Risk Level:</strong> 
                    <span class="risk-badge risk-{risk_level.lower()}">{risk_level.upper()}</span>
                    {security_data.get('risk_indicator', '')}
                </div>
                
                <div class="security-implications">
                    <strong>Security Implications:</strong>
                    <ul class="security-list">
                        {self._format_security_list(security_data.get('implications', []))}
                    </ul>
                </div>
                
                <div class="attack-vectors">
                    <strong>Potential Attack Vectors:</strong>
                    <ul class="attack-list">
                        {self._format_security_list(security_data.get('attack_vectors', []))}
                    </ul>
                </div>
                
                <div class="recommendations">
                    <strong>Security Recommendations:</strong>
                    <ul class="recommendations-list">
                        {self._format_security_list(security_data.get('recommendations', []))}
                    </ul>
                </div>
            </div>
        </div>
        """
        
        return security_html
    
    def _get_security_analysis_data(self, path: str, risk_level: str, auth_required: bool) -> Dict[str, Any]:
        """Get security analysis data for specific endpoints"""
        
        # User Management Endpoints
        if path == "/users/v1":
            return {
                'risk_indicator': '⚠️',
                'implications': [
                    'Data exposure, user enumeration, IDOR risks'
                ],
                'attack_vectors': [
                    'Auth bypass, privilege escalation, user enumeration'
                ],
                'recommendations': [
                    'Role-based access, pagination, logging'
                ]
            }
        
        elif path == "/users/v1/register":
            return {
                'risk_indicator': '⚠️',
                'implications': [
                    'Weak passwords, account abuse, input validation'
                ],
                'attack_vectors': [
                    'Mass registration, enumeration, spraying prep'
                ],
                'recommendations': [
                    'CAPTCHA, email verification, rate limiting'
                ]
            }
        
        elif path == "/users/v1/login":
            return {
                'risk_indicator': '⚠️',
                'implications': [
                    'Brute force, credential stuffing, JWT issues'
                ],
                'attack_vectors': [
                    'Password brute force, lockout DoS, JWT attacks'
                ],
                'recommendations': [
                    'Account lockout, MFA, rate limiting'
                ]
            }
        
        elif "/users/v1/{user_id}" in path and path.endswith("/{user_id}"):
            return {
                'risk_indicator': '🚨' if 'DELETE' in str(path) else '⚠️',
                'implications': [
                    'IDOR attacks, data exposure, auth bypass'
                ],
                'attack_vectors': [
                    'ID enumeration, profile access, takeover'
                ],
                'recommendations': [
                    'Auth checks, UUIDs, access logging'
                ]
            }
        
        elif path == "/users/v1/{user_id}/email":
            return {
                'risk_indicator': '⚠️',
                'implications': [
                    'Account takeover via email change abuse'
                ],
                'attack_vectors': [
                    'Email takeover, reset abuse, hijacking'
                ],
                'recommendations': [
                    'Email verification, password confirm'
                ]
            }
        
        elif path == "/users/v1/{user_id}/password":
            return {
                'risk_indicator': '🚨',
                'implications': [
                    'Direct password manipulation, weak policy'
                ],
                'attack_vectors': [
                    'Password reset abuse, weak enforcement'
                ],
                'recommendations': [
                    'Current password verify, complexity rules'
                ]
            }
        
        elif path == "/users/v1/profile":
            return {
                'risk_indicator': '⚠️',
                'implications': [
                    'Personal data exposure, token validation'
                ],
                'attack_vectors': [
                    'Data mining, token replay attacks'
                ],
                'recommendations': [
                    'Data minimization, secure validation'
                ]
            }
        
        elif path == "/users/v1/logout":
            return {
                'risk_indicator': '⚠️',
                'implications': [
                    'Session management, logout bypass'
                ],
                'attack_vectors': [
                    'Session persistence, token reuse'
                ],
                'recommendations': [
                    'Token blacklisting, secure termination'
                ]
            }
        
        elif path == "/users/v1/forgot-password":
            return {
                'risk_indicator': '⚠️',
                'implications': [
                    'Reset abuse, email enumeration, DoS'
                ],
                'attack_vectors': [
                    'Email enum, token brute force, flooding'
                ],
                'recommendations': [
                    'Rate limiting, secure tokens'
                ]
            }
        
        # Book Management Endpoints
        elif path == "/books/v1":
            return {
                'risk_indicator': '✅',
                'implications': [
                    'Public data exposure, DoS via large sets'
                ],
                'attack_vectors': [
                    'Resource exhaustion, data scraping'
                ],
                'recommendations': [
                    'Pagination, rate limiting, caching'
                ]
            }
        
        elif "/books/v1/{book_title}" in path:
            return {
                'risk_indicator': '✅',
                'implications': [
                    'Path traversal, metadata exposure'
                ],
                'attack_vectors': [
                    'Directory traversal, file access'
                ],
                'recommendations': [
                    'Input validation, path sanitization'
                ]
            }
        
        # Default case for other endpoints
        return {
            'risk_indicator': '⚠️',
            'implications': [
                'General API security considerations'
            ],
            'attack_vectors': [
                'Common API attack patterns'
            ],
            'recommendations': [
                'API security best practices'
            ]
        }
    
    def _format_security_list(self, items: List[str]) -> str:
        """Format a list of security items as HTML list items"""
        if not items:
            return ""
        return ''.join([f'<li>{item}</li>' for item in items])
    
    def _generate_basic_params_html(self, params: Dict[str, Any]) -> str:
        """Generate basic parameters HTML (fallback)"""
        params_html = ""
        
        if params.get('path_params'):
            params_html += f"<div><strong>Path:</strong> {', '.join(params['path_params'])}</div>"
        if params.get('body_params'):
            params_html += f"<div><strong>Body:</strong> {', '.join(params['body_params'])}</div>"
        if params.get('headers'):
            params_html += f"<div><strong>Headers:</strong> {', '.join(params['headers'])}</div>"
        if params.get('query_params'):
            params_html += f"<div><strong>Query:</strong> {', '.join(params['query_params'])}</div>"
        
        if params_html:
            return f'<div class="params-section"><strong>Parameters:</strong><br>{params_html}</div>'
        
        return ""
    
    def _generate_auth_section(self, auth_mechanisms: List[Dict[str, Any]]) -> str:
        """Generate authentication mechanisms section"""
        if not auth_mechanisms:
            return ""
        
        auth_html = ""
        for auth in auth_mechanisms:
            auth_html += f"""
            <div class="auth-mechanism">
                <h3>{auth.get('type', 'Unknown')} Authentication</h3>
                <div class="auth-details">
                    <p><strong>Location:</strong> {auth.get('token_location', 'Unknown')}</p>
                    <p><strong>Header:</strong> {auth.get('header_name', 'Unknown')}</p>
                    <p><strong>Endpoints:</strong> {', '.join(auth.get('endpoints', []))}</p>
                </div>
            </div>
            """
        
        return f"""
        <div class="section">
            <h2><i class="icon">🔐</i> Authentication Mechanisms</h2>
            <div class="auth-container">
                {auth_html}
            </div>
        </div>
        """
    
    def _generate_security_section(self, endpoints: List[Dict[str, Any]]) -> str:
        """Generate security implications section"""
        high_risk_endpoints = [ep for ep in endpoints if ep.get('risk_level') == 'High']
        
        security_html = """
        <div class="recommendations">
            <h3>Security Recommendations</h3>
            <ul>
                <li>Implement proper authentication and authorization for all sensitive endpoints</li>
                <li>Add rate limiting to prevent brute force attacks</li>
                <li>Validate all input parameters to prevent injection attacks</li>
                <li>Implement proper error handling to avoid information disclosure</li>
                <li>Regular security testing and vulnerability assessments</li>
                <li>Use HTTPS for all API communications</li>
                <li>Implement proper session management</li>
                <li>Add request/response logging for security monitoring</li>
            </ul>
        </div>
        """
        
        if high_risk_endpoints:
            high_risk_html = "<div class='high-risk-list'><h3>High Risk Endpoints Requiring Immediate Attention</h3><ul>"
            for endpoint in high_risk_endpoints:
                risk_factors = ', '.join(endpoint.get('risk_factors', []))
                high_risk_html += f"<li><strong>{endpoint.get('path', 'Unknown')}</strong>: {risk_factors}</li>"
            high_risk_html += "</ul></div>"
            security_html = high_risk_html + security_html
        
        return f"""
        <div class="section">
            <h2><i class="icon">⚠️</i> Security Implications</h2>
            {security_html}
        </div>
        """
    
    def _generate_api_structure_section(self, api_structure: Dict[str, Any]) -> str:
        """Generate API structure analysis section"""
        base_paths = api_structure.get('base_paths', [])
        versions = api_structure.get('versions', [])
        patterns = api_structure.get('common_patterns', [])
        
        return f"""
        <div class="section">
            <h2><i class="icon">🏗️</i> API Structure Analysis</h2>
            <div class="structure-grid">
                <div class="structure-card">
                    <h3>Base Paths</h3>
                    <ul>
                        {' '.join([f'<li>/{path}</li>' for path in base_paths])}
                    </ul>
                </div>
                <div class="structure-card">
                    <h3>Versions</h3>
                    <ul>
                        {' '.join([f'<li>{version}</li>' for version in versions])}
                    </ul>
                </div>
                <div class="structure-card">
                    <h3>Patterns</h3>
                    <ul>
                        {' '.join([f'<li>{pattern}</li>' for pattern in patterns])}
                    </ul>
                </div>
            </div>
        </div>
        """
    
    def _get_html_template(self) -> str:
        """Get the HTML template with CSS styling"""
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 20px 40px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        
        .header {{
            background: linear-gradient(135deg, #2c3e50, #3498db);
            color: white;
            padding: 40px;
            text-align: center;
        }}
        
        .header h1 {{
            font-size: 2.5rem;
            margin-bottom: 10px;
            font-weight: 300;
        }}
        
        .header .subtitle {{
            font-size: 1.1rem;
            opacity: 0.9;
        }}
        
        .content {{
            padding: 40px;
        }}
        
        .section {{
            margin-bottom: 40px;
            padding: 30px;
            background: #f8f9fa;
            border-radius: 8px;
            border-left: 4px solid #3498db;
        }}
        
        .section h2 {{
            color: #2c3e50;
            margin-bottom: 20px;
            font-size: 1.8rem;
            font-weight: 600;
        }}
        
        .icon {{
            margin-right: 10px;
        }}
        
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}
        
        .summary-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            text-align: center;
        }}
        
        .summary-card h3 {{
            color: #666;
            font-size: 0.9rem;
            text-transform: uppercase;
            margin-bottom: 10px;
        }}
        
        .highlight {{
            color: #e74c3c;
            font-weight: bold;
            font-size: 1.2rem;
        }}
        
        .url {{
            color: #3498db;
            font-weight: bold;
            word-break: break-all;
        }}
        
        .number {{
            color: #27ae60;
            font-weight: bold;
            font-size: 2rem;
        }}
        
        .timestamp {{
            color: #666;
            font-size: 0.9rem;
        }}
        
        .risk-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}
        
        .risk-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            text-align: center;
        }}
        
        .risk-count {{
            font-size: 2.5rem;
            font-weight: bold;
            margin: 10px 0;
        }}
        
        .endpoints-container {{
            display: grid;
            gap: 20px;
            margin-top: 20px;
        }}
        
        .category-section {{
            margin-bottom: 40px;
        }}
        
        .category-title {{
            font-size: 1.5rem;
            color: #2c3e50;
            margin-bottom: 20px;
            padding: 15px 20px;
            background: linear-gradient(135deg, #f8f9fa, #e9ecef);
            border-left: 5px solid #3498db;
            border-radius: 8px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }}
        
        .endpoint-card {{
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        
        .endpoint-header {{
            padding: 20px;
            background: #f1f2f6;
            border-bottom: 1px solid #ddd;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        
        .endpoint-header h3 {{
            margin: 0;
            color: #2c3e50;
            font-size: 1.2rem;
        }}
        
        .endpoint-details {{
            padding: 20px;
        }}
        
        .endpoint-details > div {{
            margin-bottom: 15px;
        }}
        
        .method-badge {{
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: bold;
            margin-right: 5px;
            color: white;
        }}
        
        .method-get {{ background: #27ae60; }}
        .method-post {{ background: #3498db; }}
        .method-put {{ background: #f39c12; }}
        .method-delete {{ background: #e74c3c; }}
        .method-patch {{ background: #9b59b6; }}
        .method-options {{ background: #95a5a6; }}
        .method-head {{ background: #34495e; }}
        
        .risk-badge {{
            padding: 6px 12px;
            border-radius: 20px;
            font-size: 0.8rem;
            font-weight: bold;
            color: white;
        }}
        
        .risk-high {{ 
            background: #e74c3c;
            border-left-color: #e74c3c !important;
        }}
        .risk-medium {{ 
            background: #f39c12;
            border-left-color: #f39c12 !important;
        }}
        .risk-low {{ 
            background: #27ae60;
            border-left-color: #27ae60 !important;
        }}
        
        .auth-status {{
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.9rem;
            font-weight: bold;
        }}
        
        .auth-required {{
            background: #e74c3c;
            color: white;
        }}
        
        .auth-not-required {{
            background: #27ae60;
            color: white;
        }}
        
        .params-table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
            font-size: 0.9rem;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }}
        
        .params-table th {{
            background: #34495e;
            color: white;
            padding: 12px 8px;
            text-align: left;
            font-weight: 600;
        }}
        
        .params-table td {{
            padding: 10px 8px;
            border-bottom: 1px solid #ecf0f1;
        }}
        
        .params-table tr:nth-child(even) {{
            background: #f8f9fa;
        }}
        
        .params-table tr:hover {{
            background: #e8f4fd;
        }}
        
        .param-name {{
            font-weight: 600;
            color: #2c3e50;
        }}
        
        .param-type {{
            color: #7f8c8d;
            font-style: italic;
        }}
        
        .param-required-cell {{
            text-align: center;
        }}
        
        .param-badge {{
            padding: 4px 8px;
            border-radius: 12px;
            font-size: 0.75rem;
            font-weight: bold;
            text-transform: uppercase;
        }}
        
        .param-required {{
            background: #e74c3c;
            color: white;
        }}
        
        .param-optional {{
            background: #95a5a6;
            color: white;
        }}
        
        .param-description {{
            color: #34495e;
        }}
        
        .param-example {{
            font-family: 'Courier New', monospace;
            background: #f1f2f6;
            border-radius: 4px;
        }}
        
        .param-example code {{
            background: transparent;
            padding: 2px 4px;
            color: #e74c3c;
            font-size: 0.85rem;
        }}
        
        .security-analysis {{
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            padding: 20px;
            margin: 15px 0;
        }}
        
        .security-title {{
            color: #2c3e50;
            margin-bottom: 15px;
            font-size: 1.1rem;
            border-bottom: 2px solid #3498db;
            padding-bottom: 5px;
        }}
        
        .security-content > div {{
            margin-bottom: 15px;
        }}
        
        .security-risk {{
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 15px;
        }}
        
        .security-list, .attack-list, .recommendations-list {{
            margin: 8px 0;
            padding-left: 20px;
        }}
        
        .security-list li {{
            margin-bottom: 8px;
            color: #e74c3c;
            font-weight: 500;
        }}
        
        .attack-list li {{
            margin-bottom: 8px;
            color: #f39c12;
            font-weight: 500;
        }}
        
        .recommendations-list li {{
            margin-bottom: 8px;
            color: #27ae60;
            font-weight: 500;
        }}
        
        .security-implications strong,
        .attack-vectors strong,
        .recommendations strong {{
            color: #2c3e50;
            display: block;
            margin-bottom: 8px;
        }}
        
        .risk-factor {{
            display: inline-block;
            background: #e74c3c;
            color: white;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 0.8rem;
            margin: 2px;
        }}
        
        .structure-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}
        
        .structure-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        
        .structure-card h3 {{
            color: #2c3e50;
            margin-bottom: 15px;
        }}
        
        .structure-card ul {{
            list-style: none;
        }}
        
        .structure-card li {{
            padding: 5px 0;
            border-bottom: 1px solid #eee;
        }}
        
        .auth-container {{
            margin-top: 20px;
        }}
        
        .auth-mechanism {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            margin-bottom: 20px;
        }}
        
        .auth-details p {{
            margin: 5px 0;
        }}
        
        .recommendations {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            margin-bottom: 20px;
        }}
        
        .recommendations h3 {{
            color: #27ae60;
            margin-bottom: 15px;
        }}
        
        .recommendations ul {{
            padding-left: 20px;
        }}
        
        .recommendations li {{
            margin-bottom: 8px;
        }}
        
        .high-risk-list {{
            background: #fff5f5;
            border: 1px solid #fed7d7;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
        }}
        
        .high-risk-list h3 {{
            color: #e74c3c;
            margin-bottom: 15px;
        }}
        
        .high-risk-list ul {{
            padding-left: 20px;
        }}
        
        .high-risk-list li {{
            margin-bottom: 8px;
        }}
        
        .footer {{
            background: #2c3e50;
            color: white;
            text-align: center;
            padding: 20px;
            font-size: 0.9rem;
        }}
        
        @media (max-width: 768px) {{
            .summary-grid, .risk-grid, .structure-grid {{
                grid-template-columns: 1fr;
            }}
            
            .endpoint-header {{
                flex-direction: column;
                align-items: flex-start;
                gap: 10px;
            }}
            
            .header h1 {{
                font-size: 2rem;
            }}
            
            .content {{
                padding: 20px;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{title}</h1>
            <div class="subtitle">Generated on {timestamp}</div>
        </div>
        <div class="content">
            {content}
        </div>
        <div class="footer">
            <p>Generated by API Discovery Agent | Security Research & Vulnerability Assessment</p>
        </div>
    </div>
</body>
</html>
        """
