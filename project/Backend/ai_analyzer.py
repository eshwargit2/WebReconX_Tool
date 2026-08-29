from google import genai
from google.genai import types
import json
import os

class AIAnalyzer:
    def __init__(self, api_key=None):
        """Initialize Gemini AI analyzer"""
        self.api_key = api_key or os.getenv('GEMINI_API_KEY')
        print(f"[AI INIT] API Key received: {bool(self.api_key)} - First 20 chars: {self.api_key[:20] if self.api_key else 'NONE'}...")
        if self.api_key:
            self.client = genai.Client(api_key=self.api_key)
            print(f"[AI INIT] Client created successfully")
        else:
            self.client = None
            print("[AI] Warning: No Gemini API key provided")
    
    def analyze_security_results(self, scan_data):
        """Analyze scan results and generate AI recommendations"""
        if not self.client:
            print("[AI] Error: No Gemini API key configured")
            return None
        
        try:
            # Prepare scan summary for AI
            prompt = self._build_analysis_prompt(scan_data)
            
            # Get AI response with timeout handling
            print("[AI] Sending request to Gemini API...")
            response = self.client.models.generate_content(
                model='gemini-2.5-flash',  # Free tier model
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.7,
                    top_p=0.8,
                    top_k=40,
                    max_output_tokens=8192,  # Increased to 8K for complete responses
                    response_mime_type='application/json'  # Force JSON output without markdown
                )
            )
            print("[AI] Received response from Gemini API")
            print(f"[AI] Response text length: {len(response.text)}")
            
            # Check if response was complete
            finish_reason = None
            if hasattr(response, 'candidates') and response.candidates:
                candidate = response.candidates[0]
                if hasattr(candidate, 'finish_reason'):
                    finish_reason = candidate.finish_reason
                    # Convert enum to string for comparison
                    finish_reason_str = str(finish_reason).upper()
                    print(f"[AI] Finish reason: {finish_reason_str}")
            
            # Handle incomplete responses due to token limit
            if finish_reason and ("MAX_TOKENS" in str(finish_reason).upper() or "LENGTH" in str(finish_reason).upper()):
                print("[AI] Warning: Response truncated due to MAX_TOKENS. Retrying with simplified prompt...")
                # Retry with a simplified prompt asking for shorter responses
                simplified_prompt = self._build_simplified_prompt(scan_data)
                response = self.client.models.generate_content(
                    model='gemini-2.5-flash',  # Free tier model
                    contents=simplified_prompt,
                    config=types.GenerateContentConfig(
                        temperature=0.5,
                        max_output_tokens=8192,
                        response_mime_type='application/json'
                    )
                )
                print(f"[AI] Retry response length: {len(response.text)}")
            
            # Parse AI response
            ai_analysis = self._parse_ai_response(response.text)
            
            if ai_analysis is None:
                print("[AI] Warning: Parsing returned None")
            else:
                print("[AI] Successfully parsed AI analysis")
                # Apply weighted risk model based on scanner findings
                ai_analysis = self._apply_weighted_risk_model(ai_analysis, scan_data)
            
            return ai_analysis
            
        except Exception as e:
            error_msg = str(e)
            print(f"[AI] Error during analysis: {type(e).__name__}: {e}")
            
            # Handle quota/rate limit errors specifically
            if "429" in error_msg or "RESOURCE_EXHAUSTED" in error_msg or "quota" in error_msg.lower():
                print("[AI] ⚠️ Gemini API quota exceeded. Free tier limit: 20 requests/day")
                print("[AI] The scan will continue without AI analysis.")
                print("[AI] To get AI insights:")
                print("[AI]   - Wait for quota reset (usually 24 hours)")
                print("[AI]   - Or upgrade to paid plan at https://ai.google.dev/pricing")
                return {
                    "error": "quota_exceeded",
                    "risk_level": "Unknown",
                    "risk_score": 0,
                    "risk_summary": "AI analysis unavailable - API quota exceeded. Free tier allows 20 requests per day. Please wait for quota reset or upgrade your plan.",
                    "most_likely_attacks": [],
                    "port_analysis": [],
                    "vulnerabilities": [],
                    "security_recommendations": [],
                    "compliance_notes": "AI analysis requires API quota. Manual review recommended."
                }
            
            # Handle other errors
            import traceback
            traceback.print_exc()
            return None
    
    def _build_analysis_prompt(self, scan_data):
        """Build comprehensive prompt for AI analysis based on actual scan data"""
        
        # Extract key information
        url = scan_data.get('url', 'Unknown')
        open_ports = scan_data.get('open_ports', [])
        waf = scan_data.get('waf', {})
        technologies = scan_data.get('technologies', [])
        xss_scan = scan_data.get('xss_scan', {})
        sqli_scan = scan_data.get('sqli_scan', {})
        whois_data = scan_data.get('whois_info', {})
        security_headers = scan_data.get('security_headers', {})
        
        # Debug: Print what we received
        print(f"[AI PROMPT DEBUG] XSS vulnerabilities: {xss_scan.get('total_vulnerabilities', 0)}")
        print(f"[AI PROMPT DEBUG] SQLi vulnerabilities: {sqli_scan.get('total_vulnerabilities', 0)}")
        print(f"[AI PROMPT DEBUG] SQLi vulnerable params: {sqli_scan.get('vulnerable_params', [])}")
        if security_headers:
            sec_score = security_headers.get('total_score', 0)
            sec_max = security_headers.get('max_score', 80)
            sec_pct = int((sec_score / sec_max * 100)) if sec_max > 0 else 0
            print(f"[AI PROMPT DEBUG] Security Headers: Grade {security_headers.get('security_grade', 'N/A')}, Score: {sec_score}/{sec_max} ({sec_pct}%)")
        
        # Build detailed port information with services and versions
        port_details = []
        for p in open_ports:
            port_info = f"Port {p.get('port')}: {p.get('service', 'unknown')}"
            if p.get('version'):
                port_info += f" (v{p.get('version')})"
            port_details.append(port_info)
        
        # Build technology details with versions
        tech_details = []
        if isinstance(technologies, dict):
            # Technologies is a dict with categories
            for category, tech_list in technologies.items():
                if isinstance(tech_list, list):
                    for tech in tech_list:
                        if isinstance(tech, str):
                            tech_details.append(f"{tech} ({category})")
                        elif isinstance(tech, dict):
                            tech_info = tech.get('name', 'Unknown')
                            if tech.get('version'):
                                tech_info += f" v{tech.get('version')}"
                            tech_details.append(f"{tech_info} ({category})")
        elif isinstance(technologies, list):
            # Technologies is a list of dicts or strings
            for t in technologies:
                if isinstance(t, dict):
                    tech_info = t.get('name', 'Unknown')
                    if t.get('version'):
                        tech_info += f" v{t.get('version')}"
                    tech_details.append(tech_info)
                elif isinstance(t, str):
                    tech_details.append(t)
        
        # Build vulnerability details
        xss_details = []
        xss_count = xss_scan.get('total_vulnerabilities', 0)
        if xss_count > 0 and xss_scan.get('vulnerabilities'):
            for vuln in xss_scan.get('vulnerabilities', [])[:3]:  # Top 3 XSS issues
                xss_details.append(f"{vuln.get('parameter', 'unknown')} - {vuln.get('payload', '')[:50]}")
        
        sqli_details = []
        sqli_count = sqli_scan.get('total_vulnerabilities', 0)
        sqli_params = sqli_scan.get('vulnerable_params', [])
        if sqli_count > 0 and sqli_scan.get('vulnerabilities'):
            for vuln in sqli_scan.get('vulnerabilities', [])[:3]:  # Top 3 SQLi issues
                vuln_type = vuln.get('type', 'SQL Injection')
                param = vuln.get('param', vuln.get('parameter', 'unknown'))
                evidence = vuln.get('evidence', '')
                sqli_details.append(f"{param} - {vuln_type} ({evidence[:50]})")
        
        prompt = f"""You are a cybersecurity expert analyzing a web security scan. Provide a detailed security analysis in JSON format based ONLY on the actual scan results below.

Website: {url}

DETAILED SCAN RESULTS:

1. OPEN PORTS ({len(open_ports)} found):
{chr(10).join(['   - ' + pd for pd in port_details[:10]]) if port_details else '   No open ports detected'}

2. WEB APPLICATION FIREWALL:
   {'✓ DETECTED - ' + waf.get('name', 'Unknown') + (f" v{waf.get('version')}" if waf.get('version') else '') if waf.get('detected') else '✗ NOT DETECTED - No WAF protection found'}

3. TECHNOLOGIES DETECTED ({len(technologies)} found):
{chr(10).join(['   - ' + td for td in tech_details[:8]]) if tech_details else '   No technologies detected'}

4. XSS VULNERABILITIES:
   {f'✓ VULNERABLE - {xss_count} vulnerabilities found' if xss_count > 0 else '✗ NO XSS VULNERABILITIES DETECTED'}
{chr(10).join(['   - ' + xd for xd in xss_details]) if xss_details else ''}

5. SQL INJECTION VULNERABILITIES:
   {f'✓✓✓ CRITICAL - {sqli_count} SQL INJECTION VULNERABILITIES FOUND ✓✓✓' if sqli_count > 0 else '✗ NO SQLi VULNERABILITIES DETECTED'}
{chr(10).join(['   - ' + sd for sd in sqli_details]) if sqli_details else ''}
{f'   - Vulnerable parameters: {", ".join(sqli_params)}' if sqli_params else ''}

6. SECURITY HEADERS CONFIGURATION:
   Grade: {security_headers.get('security_grade', 'N/A')} | Score: {security_headers.get('total_score', 0)}/{security_headers.get('max_score', 80)} ({int((security_headers.get('total_score', 0) / security_headers.get('max_score', 80)) * 100) if security_headers.get('max_score', 0) > 0 else 0}%)
   {f'✓ {len(security_headers.get("headers_found", []))} headers present: {", ".join([h.get("header", "") for h in security_headers.get("headers_found", [])[:4]])}' if security_headers.get('headers_found') else ''}
   {f'✗ {len(security_headers.get("missing_headers", []))} headers missing:' if security_headers.get('missing_headers') else ''}
{chr(10).join(['   - ' + mh.get('header', 'Unknown') + f' ({mh.get("risk_level", "Unknown")} risk) - ' + mh.get('recommendation', '')[:80] for mh in security_headers.get('missing_headers', [])[:3]]) if security_headers.get('missing_headers') else ''}

CRITICAL ANALYSIS REQUIREMENTS:
- HIGHEST PRIORITY: If SQL INJECTION found (count > 0), this is a CRITICAL vulnerability
- SQL Injection = Database compromise, data theft, authentication bypass
- If SQLi count > 0: risk_level MUST be "Critical", risk_score MUST be 85-100
- If SQLi found: MUST include "SQL Injection Attack" in most_likely_attacks with "High" probability
- If SQLi found: MUST add SQLi vulnerability details to vulnerabilities array
- XSS is less severe than SQLi - prioritize SQLi in risk assessment

IMPORTANT INSTRUCTIONS:
- Base ALL analysis on the ACTUAL scan results shown above
- **SQL INJECTION IS THE MOST CRITICAL VULNERABILITY** - If found, it MUST dominate the analysis
- If SQLi vulnerabilities found (count > 0): risk_level = "Critical", risk_score = 90-100
- If XSS or SQLi vulnerabilities are DETECTED (count > 0), they MUST be mentioned in your analysis
- If WAF is NOT DETECTED, highlight this as a security risk
- If XSS found: risk_level should be at least "High", add XSS-related attacks to most_likely_attacks
- If SQLi found: risk_level should be "Critical", add "SQL Injection" as first attack in most_likely_attacks
- If NO WAF + vulnerabilities found: risk_level should be "Critical"
- **SECURITY HEADERS**: If grade is F or D (< 60%), mention missing critical headers (CSP, HSTS, X-Frame-Options)
- Missing critical security headers (CSP, HSTS) = increased risk for XSS, clickjacking, MITM attacks
- Low security headers grade (F/D) + no WAF = higher overall risk score
- If missing Content-Security-Policy: mention XSS attack risk increases
- If missing Strict-Transport-Security: mention MITM attack risk
- If missing X-Frame-Options: mention clickjacking risk
- Keep descriptions concise and actionable (under 150 chars)
- If WAF DETECTED, do NOT recommend adding WAF
- Focus on SQLI first if found, then XSS, then security headers, then other issues
- Limit port_analysis to 5 ports max
- Limit vulnerabilities to 5 items max
- Limit recommendations to 5 items max
- Do NOT say "no vulnerabilities" if XSS or SQLi count > 0
- SQL Injection summary MUST mention specific vulnerable parameters if found

Provide JSON response:
{{
  "risk_level": "Low|Medium|High|Critical",
  "risk_score": 0-100,
  "risk_summary": "Brief summary based on actual findings above",
  "most_likely_attacks": [
    {{
      "attack_type": "Specific attack based on vulnerabilities found (e.g., 'XSS via parameter injection')",
      "probability": "Low|Medium|High",
      "reason": "Based on specific findings (explain which vulnerability/port enables this attack)"
    }}
  ],
  "port_analysis": [
    {{
      "port": 80,
      "service": "HTTP",
      "version": "Apache 2.4.41",
      "security_status": "Outdated|Current|Vulnerable",
      "explanation": "Brief security assessment (max 150 chars)",
      "recommendation": "Specific action"
    }}
  ],
  "vulnerabilities": [
    {{
      "title": "Specific vulnerability name",
      "severity": "Low|Medium|High|Critical",
      "description": "Concise description (max 150 chars)",
      "attack_method": "How attacker exploits (max 100 chars)",
      "impact": "Impact summary (max 100 chars)",
      "fix": "Actionable fix (max 150 chars)"
    }}
  ],
  "security_recommendations": [
    {{
      "category": "Category based on findings",
      "priority": "Low|Medium|High|Critical",
      "recommendation": "Specific action (max 150 chars)",
      "implementation": "Implementation steps (max 200 chars)"
    }}
  ],
  "compliance_notes": "Brief compliance notes (max 200 chars)"
}}

Provide ONLY valid JSON, no markdown formatting or explanations."""

        # Debug: Print key parts of the prompt
        print(f"\n[AI PROMPT] XSS Section: {f'VULNERABLE - {xss_count} vulnerabilities' if xss_count > 0 else 'NO XSS DETECTED'}")
        print(f"[AI PROMPT] SQLi Section: {f'CRITICAL - {sqli_count} vulnerabilities' if sqli_count > 0 else 'NO SQLi DETECTED'}")
        if sqli_params:
            print(f"[AI PROMPT] SQLi Params: {sqli_params}")
        if security_headers:
            sec_score = security_headers.get('total_score', 0)
            sec_max = security_headers.get('max_score', 80)
            sec_pct = int((sec_score / sec_max * 100)) if sec_max > 0 else 0
            print(f"[AI PROMPT] Security Headers: Grade {security_headers.get('security_grade', 'N/A')} - {sec_score}/{sec_max} ({sec_pct}%)")
        
        return prompt
    
    def _build_simplified_prompt(self, scan_data):
        """Build a more concise prompt when the full prompt causes MAX_TOKENS"""
        url = scan_data.get('url', 'Unknown')
        open_ports = scan_data.get('open_ports', [])
        waf = scan_data.get('waf', {})
        technologies = scan_data.get('technologies', [])
        xss_scan = scan_data.get('xss_scan', {})
        sqli_scan = scan_data.get('sqli_scan', {})
        security_headers = scan_data.get('security_headers', {})
        
        # Build concise summary
        port_count = len(open_ports)
        waf_status = "Present" if waf.get('detected') else "Absent"
        tech_count = len(technologies) if isinstance(technologies, list) else len(technologies.keys()) if isinstance(technologies, dict) else 0
        xss_status = "Vulnerable" if xss_scan.get('vulnerable') else "Not Detected"
        sqli_status = "Vulnerable" if sqli_scan.get('vulnerable') else "Not Detected"
        headers_grade = security_headers.get('security_grade', 'N/A')
        headers_total = security_headers.get('total_score', 0)
        headers_max = security_headers.get('max_score', 80)
        headers_pct = int((headers_total / headers_max * 100)) if headers_max > 0 else 0
        
        prompt = f"""Analyze this web security scan for {url}. Provide concise JSON response.

SCAN SUMMARY:
- Open Ports: {port_count}
- WAF: {waf_status}
- Technologies: {tech_count} detected
- XSS: {xss_status}
- SQLi: {sqli_status}
- Security Headers: Grade {headers_grade} ({headers_total}/{headers_max}, {headers_pct}%)

Provide JSON with:
{{
  "risk_level": "Low|Medium|High|Critical",
  "risk_score": 0-100,
  "risk_summary": "Brief 2-sentence summary",
  "most_likely_attacks": [
    {{"attack_type": "string", "probability": "Low|Medium|High", "reason": "Brief reason"}}
  ],
  "port_analysis": [
    {{"port": number, "service": "string", "security_status": "string", "recommendation": "Brief action"}}
  ],
  "vulnerabilities": [
    {{"title": "string", "severity": "string", "description": "Brief description", "fix": "Brief fix"}}
  ],
  "security_recommendations": [
    {{"category": "string", "priority": "string", "recommendation": "Specific action"}}
  ],
  "compliance_notes": "Brief notes"
}}

Keep all descriptions concise (under 100 chars each). Focus on actionable findings."""

        return prompt
    
    def _parse_ai_response(self, response_text):
        """Parse AI response and ensure valid structure"""
        try:
            print(f"[AI] Parsing response... (length: {len(response_text)})")
            
            # With response_mime_type='application/json', the response should be clean JSON
            # But still handle markdown blocks as fallback
            if '```json' in response_text:
                response_text = response_text.split('```json')[1].split('```')[0]
                print("[AI] Removed ```json``` markdown blocks")
            elif '```' in response_text:
                response_text = response_text.split('```')[1].split('```')[0]
                print("[AI] Removed ``` markdown blocks")
            
            # Clean up the response text - remove any terminal line wrapping artifacts
            # The issue is that terminal output may have wrapped long lines with line breaks
            # This is just a display issue, the actual response from Gemini is valid JSON
            response_text = response_text.strip()
            
            # Parse JSON with strict=False to be more lenient
            analysis = json.loads(response_text, strict=False)
            print("[AI] Successfully parsed JSON")
            
            # Validate structure
            if not isinstance(analysis, dict):
                raise ValueError("Invalid response structure - not a dict")
            
            print(f"[AI] Validated structure. Keys: {list(analysis.keys())}")
            return analysis
            
        except json.JSONDecodeError as e:
            print(f"[AI] JSON parsing error: {e}")
            print(f"[AI] Attempting alternative parsing...")
            
            # Try to get the raw response object instead of text representation
            # The issue might be in how we're printing/displaying the response
            try:
                # If we got here, the response.text might have display issues
                # but the actual data should be fine. Let's try to work with it.
                import re
                # This is likely a display artifact - the actual JSON is probably fine
                # Just try parsing again without debug output interfering
                cleaned = response_text.strip()
                analysis = json.loads(cleaned, strict=False)
                print("[AI] Successfully parsed on retry")
                return analysis
            except:
                print(f"[AI] Alternative parsing also failed")
                print(f"[AI] Response text (repr): {repr(response_text[:300])}")
                return None
        except Exception as e:
            print(f"[AI] Error parsing response: {type(e).__name__}: {e}")
            return None

    def _apply_weighted_risk_model(self, ai_analysis, scan_data):
        """Apply weighted risk model based on user-defined security findings table."""
        if not ai_analysis or not isinstance(ai_analysis, dict):
            return ai_analysis

        # Inputs from scanners
        open_ports = scan_data.get('open_ports', []) or []
        waf_data = scan_data.get('waf', {}) or {}
        xss_scan = scan_data.get('xss_scan', {}) or {}
        sqli_scan = scan_data.get('sqli_scan', {}) or {}
        security_headers = scan_data.get('security_headers', {}) or {}
        directory_scan = scan_data.get('directory_scan', {}) or {}

        # Weighted model (from user table)
        weights = {
            'sqli_confirmed': 9,
            'xss_confirmed': 8,
            'no_waf': 6,
            'missing_csp': 5,
            'missing_hsts': 5,
            'sensitive_directories': 5,
            'high_risk_ports': 5,
            'missing_x_frame_options': 3,
            'missing_referrer_policy': 2,
            'missing_x_content_type_options': 2,
        }

        risk_points = 0
        factors = []

        # Confirmed SQLi vulnerability
        sqli_count = int(sqli_scan.get('total_vulnerabilities', 0) or 0)
        if sqli_count > 0:
            risk_points += weights['sqli_confirmed']
            factors.append(f"Confirmed SQL Injection vulnerability (+{weights['sqli_confirmed']})")

        # Confirmed XSS vulnerability
        xss_count = int(xss_scan.get('total_vulnerabilities', 0) or 0)
        if xss_count > 0:
            risk_points += weights['xss_confirmed']
            factors.append(f"Confirmed XSS vulnerability (+{weights['xss_confirmed']})")

        # No WAF protection detected
        if not waf_data.get('detected', False):
            risk_points += weights['no_waf']
            factors.append(f"No WAF protection detected (+{weights['no_waf']})")

        # Sensitive directories discovered (admin/config)
        categories = directory_scan.get('categories', {}) or {}
        admin_count = len(categories.get('admin', []) or [])
        config_count = len(categories.get('config', []) or [])
        if admin_count > 0 or config_count > 0:
            risk_points += weights['sensitive_directories']
            factors.append(f"Sensitive directories discovered (+{weights['sensitive_directories']})")

        # High-risk ports exposed (FTP/Telnet)
        high_risk_ports_found = False
        for p in open_ports:
            port_num = int(p.get('port', 0) or 0)
            service_name = (p.get('service_name') or p.get('service') or '').lower()
            if port_num in (21, 23) or 'ftp' in service_name or 'telnet' in service_name:
                high_risk_ports_found = True
                break
        if high_risk_ports_found:
            risk_points += weights['high_risk_ports']
            factors.append(f"High-risk ports exposed (FTP/Telnet) (+{weights['high_risk_ports']})")

        # Missing security headers
        missing_headers = security_headers.get('headers_missing') or security_headers.get('missing_headers') or []
        missing_header_names = set()
        for h in missing_headers:
            name = (h.get('name') or h.get('header') or '').strip().lower()
            if name:
                missing_header_names.add(name)

        if 'content-security-policy' in missing_header_names:
            risk_points += weights['missing_csp']
            factors.append(f"Missing Content-Security-Policy (+{weights['missing_csp']})")
        if 'strict-transport-security' in missing_header_names:
            risk_points += weights['missing_hsts']
            factors.append(f"Missing Strict-Transport-Security (+{weights['missing_hsts']})")
        if 'x-frame-options' in missing_header_names:
            risk_points += weights['missing_x_frame_options']
            factors.append(f"Missing X-Frame-Options (+{weights['missing_x_frame_options']})")
        if 'referrer-policy' in missing_header_names:
            risk_points += weights['missing_referrer_policy']
            factors.append(f"Missing Referrer-Policy (+{weights['missing_referrer_policy']})")
        if 'x-content-type-options' in missing_header_names:
            risk_points += weights['missing_x_content_type_options']
            factors.append(f"Missing X-Content-Type-Options (+{weights['missing_x_content_type_options']})")

        # Convert weighted points to percentage (max possible = 50)
        max_points = sum(weights.values())
        weighted_score_pct = int((risk_points / max_points) * 100) if max_points > 0 else 0

        # Keep score under 100 to avoid hard saturation
        adjusted_risk_score = max(0, min(99, weighted_score_pct))

        # Assign risk level
        if adjusted_risk_score <= 25:
            ai_analysis['risk_level'] = 'Low'
        elif adjusted_risk_score <= 50:
            ai_analysis['risk_level'] = 'Medium'
        elif adjusted_risk_score <= 75:
            ai_analysis['risk_level'] = 'High'
        else:
            ai_analysis['risk_level'] = 'Critical'

        ai_analysis['risk_score'] = adjusted_risk_score

        # Add model details for transparency
        ai_analysis['risk_model'] = {
            'model': 'weighted_findings_v1',
            'points_obtained': risk_points,
            'points_max': max_points,
            'factors': factors,
            'weights': weights
        }

        original_summary = ai_analysis.get('risk_summary', '')
        ai_analysis['risk_summary'] = (
            f"Risk model (weighted findings): {risk_points}/{max_points} points => {adjusted_risk_score}%. "
            f"Top factors: {', '.join(factors[:4]) if factors else 'No major weighted findings'}. "
            f"{original_summary}"
        ).strip()

        print(
            f"[AI RISK MODEL] POINTS={risk_points}/{max_points}, FINAL={adjusted_risk_score}, "
            f"FACTORS={len(factors)}"
        )

        return ai_analysis
