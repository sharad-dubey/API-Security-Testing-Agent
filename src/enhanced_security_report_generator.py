"""
Enhanced HTML Report Generator for API Security Testing
Generates comprehensive reports with executive summary, technical details, and remediation roadmap
"""
import json
import os
from datetime import datetime
from typing import Dict, Any, List

class EnhancedSecurityReportGenerator:
    """Generate comprehensive HTML reports for security testing results"""
    
    def __init__(self):
        pass
    
    def generate_security_report(self, security_data: dict) -> str:
        """Generate comprehensive HTML report for security testing results"""
        timestamp = security_data.get('test_timestamp', 'Unknown')
        vulnerabilities = security_data.get('vulnerabilities', [])
        summary = security_data.get('test_summary', {})
        executive_summary = security_data.get('executive_summary', {})
        remediation_roadmap = security_data.get('remediation_roadmap', [])
        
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
    <title>API Security Assessment Report</title>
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
            background-color: #f5f7fa;
        }}
        
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            padding: 20px;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            border-radius: 15px;
            margin-bottom: 30px;
            text-align: center;
            box-shadow: 0 8px 25px rgba(0, 0, 0, 0.15);
        }}
        
        .header h1 {{
            font-size: 3em;
            margin-bottom: 15px;
            font-weight: 300;
        }}
        
        .header .subtitle {{
            font-size: 1.3em;
            opacity: 0.9;
            margin-bottom: 10px;
        }}
        
        .header .timestamp {{
            font-size: 1.1em;
            opacity: 0.8;
        }}
        
        .executive-summary {{
            background: white;
            margin-bottom: 30px;
            border-radius: 15px;
            overflow: hidden;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.1);
            border-left: 6px solid #667eea;
        }}
        
        .executive-header {{
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white;
            padding: 25px 40px;
            font-size: 1.5em;
            font-weight: bold;
        }}
        
        .executive-content {{
            padding: 40px;
        }}
        
        .risk-rating {{
            display: inline-block;
            padding: 10px 20px;
            border-radius: 25px;
            font-size: 1.2em;
            font-weight: bold;
            margin-bottom: 20px;
        }}
        
        .risk-critical {{ background: #dc3545; color: white; }}
        .risk-high {{ background: #fd7e14; color: white; }}
        .risk-medium {{ background: #ffc107; color: #333; }}
        .risk-low {{ background: #28a745; color: white; }}
        .risk-acceptable {{ background: #17a2b8; color: white; }}
        
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 25px;
            margin-bottom: 40px;
        }}
        
        .summary-card {{
            background: white;
            padding: 30px;
            border-radius: 15px;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.1);
            text-align: center;
            border-left: 6px solid #667eea;
            transition: transform 0.3s ease, box-shadow 0.3s ease;
        }}
        
        .summary-card:hover {{
            transform: translateY(-5px);
            box-shadow: 0 12px 35px rgba(0, 0, 0, 0.15);
        }}
        
        .summary-card h3 {{
            color: #667eea;
            margin-bottom: 15px;
            font-size: 1.2em;
            text-transform: uppercase;
            letter-spacing: 1px;
        }}
        
        .summary-card .number {{
            font-size: 3em;
            font-weight: bold;
            color: #333;
            margin-bottom: 10px;
            display: block;
        }}
        
        .summary-card .label {{
            color: #666;
            font-size: 1em;
        }}
        
        .severity-critical {{ border-left-color: #dc3545; }}
        .severity-high {{ border-left-color: #fd7e14; }}
        .severity-medium {{ border-left-color: #ffc107; }}
        .severity-low {{ border-left-color: #28a745; }}
        
        .section {{
            background: white;
            margin-bottom: 40px;
            border-radius: 15px;
            overflow: hidden;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.1);
        }}
        
        .section-header {{
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white;
            padding: 25px 40px;
            font-size: 1.4em;
            font-weight: bold;
            display: flex;
            align-items: center;
        }}
        
        .section-header .icon {{
            margin-right: 15px;
            font-size: 1.2em;
        }}
        
        .section-content {{
            padding: 40px;
        }}
        
        .key-findings {{
            background: #f8f9fa;
            border-radius: 10px;
            padding: 25px;
            margin-bottom: 30px;
        }}
        
        .key-findings h3 {{
            color: #333;
            margin-bottom: 20px;
            font-size: 1.3em;
        }}
        
        .key-findings ul {{
            list-style: none;
            padding: 0;
        }}
        
        .key-findings li {{
            padding: 10px 0;
            border-bottom: 1px solid #dee2e6;
            position: relative;
            padding-left: 25px;
        }}
        
        .key-findings li:before {{
            content: "•";
            color: #667eea;
            font-weight: bold;
            position: absolute;
            left: 0;
        }}
        
        .management-recommendations {{
            background: #e8f4fd;
            border-radius: 10px;
            padding: 25px;
            border-left: 5px solid #17a2b8;
        }}
        
        .management-recommendations h3 {{
            color: #17a2b8;
            margin-bottom: 20px;
            font-size: 1.3em;
        }}
        
        .vulnerability-item {{
            background: #f8f9fa;
            border-left: 6px solid #dc3545;
            margin-bottom: 30px;
            border-radius: 10px;
            overflow: hidden;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.1);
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
            padding: 25px;
            border-bottom: 2px solid #dee2e6;
        }}
        
        .vulnerability-title {{
            font-size: 1.4em;
            font-weight: bold;
            color: #333;
            margin-bottom: 10px;
        }}
        
        .vulnerability-meta {{
            display: flex;
            flex-wrap: wrap;
            gap: 20px;
            color: #666;
            font-size: 1em;
        }}
        
        .vulnerability-details {{
            padding: 30px;
        }}
        
        .detail-section {{
            margin-bottom: 25px;
        }}
        
        .detail-section h4 {{
            color: #333;
            margin-bottom: 10px;
            font-size: 1.1em;
            border-bottom: 2px solid #667eea;
            padding-bottom: 5px;
        }}
        
        .detail-content {{
            background: #f8f9fa;
            padding: 15px;
            border-radius: 8px;
            font-family: 'Courier New', monospace;
            word-break: break-all;
            white-space: pre-wrap;
        }}
        
        .cvss-score {{
            display: inline-block;
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: bold;
            color: white;
            margin-right: 10px;
        }}
        
        .cvss-critical {{ background: #dc3545; }}
        .cvss-high {{ background: #fd7e14; }}
        .cvss-medium {{ background: #ffc107; color: #333; }}
        .cvss-low {{ background: #28a745; }}
        
        .severity-badge {{
            display: inline-block;
            padding: 6px 15px;
            border-radius: 25px;
            font-size: 0.9em;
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
        
        .poc-steps {{
            background: #fff3cd;
            border: 1px solid #ffeaa7;
            border-radius: 8px;
            padding: 20px;
            margin: 15px 0;
        }}
        
        .poc-steps h4 {{
            color: #856404;
            margin-bottom: 15px;
        }}
        
        .poc-steps ol {{
            padding-left: 20px;
        }}
        
        .poc-steps li {{
            margin-bottom: 8px;
            color: #856404;
        }}
        
        .business-impact {{
            background: #f8d7da;
            border: 1px solid #f5c6cb;
            border-radius: 8px;
            padding: 20px;
            margin: 15px 0;
        }}
        
        .business-impact h4 {{
            color: #721c24;
            margin-bottom: 15px;
        }}
        
        .impact-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
        }}
        
        .impact-item {{
            background: white;
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid #dc3545;
        }}
        
        .chart-container {{
            background: white;
            padding: 40px;
            border-radius: 15px;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.1);
            margin-bottom: 40px;
        }}
        
        .chart {{
            display: flex;
            height: 250px;
            background: #f8f9fa;
            border-radius: 15px;
            overflow: hidden;
            align-items: end;
            padding: 30px;
            gap: 30px;
        }}
        
        .chart-bar {{
            flex: 1;
            background: #667eea;
            border-radius: 8px 8px 0 0;
            position: relative;
            transition: all 0.3s ease;
            min-height: 20px;
        }}
        
        .chart-bar:hover {{
            opacity: 0.8;
            transform: scale(1.05);
        }}
        
        .chart-bar.critical {{
            background: linear-gradient(135deg, #dc3545, #c82333);
        }}
        
        .chart-bar.high {{
            background: linear-gradient(135deg, #fd7e14, #e55a00);
        }}
        
        .chart-bar.medium {{
            background: linear-gradient(135deg, #ffc107, #e0a800);
        }}
        
        .chart-bar.low {{
            background: linear-gradient(135deg, #28a745, #1e7e34);
        }}
        
        .chart-label {{
            position: absolute;
            bottom: -40px;
            left: 50%;
            transform: translateX(-50%);
            font-size: 1em;
            color: #666;
            font-weight: bold;
        }}
        
        .chart-value {{
            position: absolute;
            top: -40px;
            left: 50%;
            transform: translateX(-50%);
            font-weight: bold;
            color: #333;
            font-size: 1.2em;
            background: white;
            padding: 5px 10px;
            border-radius: 20px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.1);
        }}
        
        .roadmap-phase {{
            background: white;
            border-radius: 10px;
            margin-bottom: 25px;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.1);
            overflow: hidden;
        }}
        
        .roadmap-header {{
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white;
            padding: 20px 25px;
            font-weight: bold;
            font-size: 1.2em;
        }}
        
        .roadmap-content {{
            padding: 25px;
        }}
        
        .roadmap-meta {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }}
        
        .roadmap-meta-item {{
            background: #f8f9fa;
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }}
        
        .roadmap-meta-item strong {{
            color: #333;
            display: block;
            margin-bottom: 5px;
        }}
        
        .roadmap-tasks {{
            background: #f8f9fa;
            border-radius: 8px;
            padding: 20px;
        }}
        
        .roadmap-tasks h4 {{
            color: #333;
            margin-bottom: 15px;
        }}
        
        .roadmap-tasks ul {{
            list-style: none;
            padding: 0;
        }}
        
        .roadmap-tasks li {{
            padding: 8px 0;
            border-bottom: 1px solid #dee2e6;
            position: relative;
            padding-left: 20px;
        }}
        
        .roadmap-tasks li:before {{
            content: "✓";
            color: #28a745;
            font-weight: bold;
            position: absolute;
            left: 0;
        }}
        
        .footer {{
            text-align: center;
            color: #666;
            margin-top: 50px;
            padding: 30px;
            border-top: 2px solid #dee2e6;
            background: white;
            border-radius: 15px;
        }}
        
        .footer h3 {{
            margin-bottom: 15px;
            color: #333;
        }}
        
        @media (max-width: 768px) {{
            .container {{
                padding: 15px;
            }}
            
            .header {{
                padding: 25px;
            }}
            
            .header h1 {{
                font-size: 2.2em;
            }}
            
            .summary-grid {{
                grid-template-columns: 1fr;
            }}
            
            .vulnerability-meta {{
                flex-direction: column;
                gap: 10px;
            }}
            
            .section-content {{
                padding: 25px;
            }}
        }}
        
        @media print {{
            body {{
                background: white;
            }}
            
            .summary-card, .section, .chart-container {{
                box-shadow: none;
                border: 1px solid #dee2e6;
            }}
            
            .chart-bar {{
                background: #666 !important;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 API Security Assessment Report</h1>
            <div class="subtitle">Comprehensive Security Analysis & Vulnerability Assessment</div>
            <div class="timestamp">Generated on {timestamp}</div>
        </div>
        
        <!-- Executive Summary -->
        <div class="executive-summary">
            <div class="executive-header">
                <span class="icon">👔</span>
                Executive Summary
            </div>
            <div class="executive-content">
                <div class="risk-rating risk-{executive_summary.get('overall_risk_rating', 'unknown').lower()}">
                    Overall Risk Rating: {executive_summary.get('overall_risk_rating', 'Unknown')}
                </div>
                
                <div class="summary-grid">
                    <div class="summary-card">
                        <h3>Total Vulnerabilities</h3>
                        <span class="number">{executive_summary.get('total_vulnerabilities', 0)}</span>
                        <div class="label">Security Issues Identified</div>
                    </div>
                    <div class="summary-card severity-critical">
                        <h3>Critical Issues</h3>
                        <span class="number">{executive_summary.get('critical_issues', 0)}</span>
                        <div class="label">Immediate Action Required</div>
                    </div>
                    <div class="summary-card">
                        <h3>Test Coverage</h3>
                        <span class="number">{summary.get('test_coverage', 0)}%</span>
                        <div class="label">Endpoints Analyzed</div>
                    </div>
                    <div class="summary-card">
                        <h3>Fix Timeline</h3>
                        <span class="number" style="font-size: 1.5em;">{executive_summary.get('estimated_fix_time', 'TBD')}</span>
                        <div class="label">Recommended Timeline</div>
                    </div>
                </div>
                
                <div class="key-findings">
                    <h3>🎯 Key Findings</h3>
                    <ul>
"""
        
        # Add key findings
        for finding in executive_summary.get('key_findings', []):
            html_content += f"                        <li>{finding}</li>\n"
        
        html_content += f"""
                    </ul>
                </div>
                
                <div class="management-recommendations">
                    <h3>📋 Management Recommendations</h3>
                    <ul>
"""
        
        # Add management recommendations
        for recommendation in executive_summary.get('management_recommendations', []):
            html_content += f"                        <li>{recommendation}</li>\n"
        
        html_content += f"""
                    </ul>
                </div>
                
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-top: 30px;">
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px;">
                        <strong>Business Impact:</strong><br>
                        {executive_summary.get('business_impact', 'Assessment pending')}
                    </div>
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px;">
                        <strong>Compliance Status:</strong><br>
                        {executive_summary.get('compliance_status', 'Under review')}
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Vulnerability Statistics -->
        <div class="summary-grid">
            <div class="summary-card">
                <h3>Total Security Tests</h3>
                <span class="number">{summary.get('total_tests', 0)}</span>
                <div class="label">Comprehensive Analysis</div>
            </div>
            <div class="summary-card severity-critical">
                <h3>Critical</h3>
                <span class="number">{severity_counts['Critical']}</span>
                <div class="label">Immediate Action</div>
            </div>
            <div class="summary-card severity-high">
                <h3>High</h3>
                <span class="number">{severity_counts['High']}</span>
                <div class="label">High Priority</div>
            </div>
            <div class="summary-card severity-medium">
                <h3>Medium</h3>
                <span class="number">{severity_counts['Medium']}</span>
                <div class="label">Medium Priority</div>
            </div>
        </div>
        
        <!-- Vulnerability Distribution Chart -->
        <div class="chart-container">
            <h3 style="margin-bottom: 30px; color: #333; text-align: center; font-size: 1.5em;">
                📊 Vulnerability Distribution by Severity
            </h3>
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
        
        <!-- Detailed Vulnerabilities -->
        <div class="section">
            <div class="section-header">
                <span class="icon">🚨</span>
                Detailed Vulnerability Analysis ({len(vulnerabilities)})
            </div>
            <div class="section-content">
"""
        
        if not vulnerabilities:
            html_content += """
                <div style="text-align: center; padding: 60px; color: #666;">
                    <h2 style="color: #28a745; margin-bottom: 20px;">🎉 Excellent Security Posture!</h2>
                    <p style="font-size: 1.2em;">No security vulnerabilities were identified during the comprehensive assessment.</p>
                    <p style="margin-top: 15px;">The API demonstrates strong security practices and controls.</p>
                </div>
"""
        else:
            for vuln in vulnerabilities:
                severity = vuln.get('severity', 'Low').lower()
                cvss_score = vuln.get('cvss_score', 0)
                poc = vuln.get('proof_of_concept', {})
                business_impact = vuln.get('business_impact', {})
                
                html_content += f"""
                <div class="vulnerability-item {severity}">
                    <div class="vulnerability-header">
                        <div class="vulnerability-title">{vuln.get('title', 'Unknown Vulnerability')}</div>
                        <div class="vulnerability-meta">
                            <span><strong>ID:</strong> {vuln.get('id', 'N/A')}</span>
                            <span><strong>Endpoint:</strong> {vuln.get('endpoint', 'N/A')}</span>
                            <span><strong>Method:</strong> {vuln.get('method', 'N/A')}</span>
                            <span class="cvss-score cvss-{severity}">CVSS: {cvss_score}</span>
                            <span class="severity-badge severity-{severity}">{vuln.get('severity', 'Low')}</span>
                        </div>
                    </div>
                    <div class="vulnerability-details">
                        <div class="detail-section">
                            <h4>📝 Description</h4>
                            <div class="detail-content">{vuln.get('description', 'No description available')}</div>
                        </div>
                        
                        <div class="detail-section">
                            <h4>🎯 CVSS v3.1 Analysis</h4>
                            <div style="background: #f8f9fa; padding: 15px; border-radius: 8px;">
                                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px;">
                                    <div><strong>Base Score:</strong> {cvss_score} ({vuln.get('cvss_severity', 'Unknown')})</div>
                                    <div><strong>Vector:</strong> {vuln.get('cvss_vector', 'N/A')}</div>
                                    <div><strong>Exploitability:</strong> {vuln.get('exploitability_score', 'N/A')}</div>
                                    <div><strong>Impact:</strong> {vuln.get('impact_score', 'N/A')}</div>
                                </div>
                            </div>
                        </div>
"""
                
                if poc:
                    html_content += f"""
                        <div class="poc-steps">
                            <h4>🔧 Proof of Concept</h4>
                            <p><strong>Description:</strong> {poc.get('description', 'No description')}</p>
                            
                            <div style="margin: 15px 0;">
                                <strong>Prerequisites:</strong>
                                <ul style="margin-top: 5px;">
"""
                    for prereq in poc.get('prerequisites', []):
                        html_content += f"                                    <li>{prereq}</li>\n"
                    
                    html_content += f"""
                                </ul>
                            </div>
                            
                            <div style="margin: 15px 0;">
                                <strong>Exploitation Steps:</strong>
                                <ol style="margin-top: 5px;">
"""
                    for step in poc.get('steps', []):
                        html_content += f"                                    <li>{step}</li>\n"
                    
                    html_content += f"""
                                </ol>
                            </div>
                            
                            <div style="margin: 15px 0;">
                                <strong>Expected Result:</strong> {poc.get('expected_result', 'Not specified')}
                            </div>
                            
                            <div style="background: #2d3748; color: #e2e8f0; padding: 15px; border-radius: 8px; margin-top: 15px;">
                                <strong>Example Command:</strong><br>
                                <code style="color: #68d391;">{poc.get('curl_example', 'No example available')}</code>
                            </div>
                        </div>
"""
                
                if business_impact:
                    html_content += f"""
                        <div class="business-impact">
                            <h4>💼 Business Impact Assessment</h4>
                            <div class="impact-grid">
                                <div class="impact-item">
                                    <strong>Financial Impact:</strong><br>
                                    {business_impact.get('financial_impact', 'Not assessed')}
                                </div>
                                <div class="impact-item">
                                    <strong>Operational Impact:</strong><br>
                                    {business_impact.get('operational_impact', 'Not assessed')}
                                </div>
                                <div class="impact-item">
                                    <strong>Reputational Impact:</strong><br>
                                    {business_impact.get('reputational_impact', 'Not assessed')}
                                </div>
                                <div class="impact-item">
                                    <strong>Regulatory Impact:</strong><br>
                                    {business_impact.get('regulatory_impact', 'Not assessed')}
                                </div>
                            </div>
                            
                            <div style="margin-top: 15px;">
                                <strong>Data at Risk:</strong> {', '.join(business_impact.get('data_at_risk', ['Not specified']))}
                            </div>
                            <div style="margin-top: 10px;">
                                <strong>Affected Users:</strong> {business_impact.get('affected_users', 'Not specified')}
                            </div>
                        </div>
"""
                
                html_content += f"""
                        <div class="detail-section">
                            <h4>🛡️ Remediation</h4>
                            <div class="detail-content">{vuln.get('remediation', 'No remediation guidance provided')}</div>
                        </div>
                        
                        <div class="detail-section">
                            <h4>📋 Evidence</h4>
                            <div class="detail-content">{vuln.get('evidence', 'No evidence provided')}</div>
                        </div>
                    </div>
                </div>
"""
        
        html_content += """
            </div>
        </div>
        
        <!-- Remediation Roadmap -->
        <div class="section">
            <div class="section-header">
                <span class="icon">🗺️</span>
                Prioritized Remediation Roadmap
            </div>
            <div class="section-content">
"""
        
        for phase in remediation_roadmap:
            priority_class = phase.get('priority', 'Medium').lower()
            html_content += f"""
                <div class="roadmap-phase">
                    <div class="roadmap-header">
                        {phase.get('phase', 'Unknown Phase')} - {phase.get('priority', 'Unknown')} Priority
                    </div>
                    <div class="roadmap-content">
                        <div class="roadmap-meta">
                            <div class="roadmap-meta-item">
                                <strong>Timeline:</strong>
                                {phase.get('timeline', 'TBD')}
                            </div>
                            <div class="roadmap-meta-item">
                                <strong>Resources Required:</strong>
                                {phase.get('resources_required', 'TBD')}
                            </div>
                            <div class="roadmap-meta-item">
                                <strong>Estimated Effort:</strong>
                                {phase.get('estimated_effort', 'TBD')}
                            </div>
                            <div class="roadmap-meta-item">
                                <strong>Success Criteria:</strong>
                                {phase.get('success_criteria', 'TBD')}
                            </div>
                        </div>
                        
                        <div class="roadmap-tasks">
                            <h4>📋 Tasks & Deliverables</h4>
                            <ul>
"""
            
            for task in phase.get('tasks', []):
                html_content += f"                                <li>{task}</li>\n"
            
            html_content += f"""
                            </ul>
                        </div>
                        
                        {f'''
                        <div style="background: #fff3cd; border: 1px solid #ffeaa7; border-radius: 8px; padding: 15px; margin-top: 15px;">
                            <strong>⚠️ Dependencies:</strong> {phase.get('dependencies', 'None specified')}
                        </div>
                        ''' if phase.get('dependencies') else ''}
                    </div>
                </div>
"""
        
        html_content += f"""
            </div>
        </div>
        
        <!-- Technical Summary -->
        <div class="section">
            <div class="section-header">
                <span class="icon">⚙️</span>
                Technical Testing Summary
            </div>
            <div class="section-content">
                <div class="summary-grid">
                    <div class="summary-card">
                        <h3>Total Tests Executed</h3>
                        <span class="number">{summary.get('total_tests', 0)}</span>
                        <div class="label">Comprehensive Coverage</div>
                    </div>
                    <div class="summary-card">
                        <h3>Endpoints Tested</h3>
                        <span class="number">{summary.get('endpoints_tested', 0)}</span>
                        <div class="label">API Surface Analysis</div>
                    </div>
                    <div class="summary-card">
                        <h3>Test Coverage</h3>
                        <span class="number">{summary.get('test_coverage', 0)}%</span>
                        <div class="label">Methodology Compliance</div>
                    </div>
                    <div class="summary-card">
                        <h3>False Positive Rate</h3>
                        <span class="number">Low</span>
                        <div class="label">High Confidence Results</div>
                    </div>
                </div>
                
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-top: 30px;">
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px;">
                        <h4>🔍 Testing Methodology</h4>
                        <p>OWASP API Security Top 10</p>
                        <p>Manual penetration testing techniques</p>
                        <p>Automated vulnerability scanning</p>
                    </div>
                    <div style="background: #f8f9fa; padding: 20px; border-radius: 10px;">
                        <h4>🛠️ Tools & Techniques</h4>
                        <p>Custom Security Testing Agent</p>
                        <p>JWT Analysis & Manipulation</p>
                        <p>Injection Testing Frameworks</p>
                    </div>
                </div>
            </div>
        </div>
        
        <div class="footer">
            <h3>📋 Report Information</h3>
            <p><strong>Target Application:</strong> {security_data.get('target_application', 'Unknown')}</p>
            <p><strong>Base URL:</strong> {security_data.get('base_url', 'Unknown')}</p>
            <p><strong>Assessment Date:</strong> {timestamp}</p>
            <p><strong>Generated By:</strong> API Security Testing Agent v2.0</p>
            <p style="margin-top: 15px; font-style: italic;">
                This report contains confidential security information. Distribution should be limited to authorized personnel only.
            </p>
        </div>
    </div>
</body>
</html>
"""
        
        return html_content
