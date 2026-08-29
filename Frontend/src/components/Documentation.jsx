import React, { useState } from 'react';
import { Book, ChevronDown, ChevronRight, AlertTriangle, Shield, Search, Database, Globe, FolderOpen, Info, Zap, Wrench } from 'lucide-react';

const Documentation = () => {
  const [expandedSections, setExpandedSections] = useState({
    quickstart: true,
    features: false,
    websites: false,
    troubleshoot: false
  });

  const toggleSection = (section) => {
    setExpandedSections(prev => ({
      ...prev,
      [section]: !prev[section]
    }));
  };

  return (
    <div className="min-h-screen bg-[#0b0d13] text-slate-100 p-6 animate-fadeIn">
      <div className="max-w-4xl mx-auto space-y-8">
        
        {/* Header */}
        <div className="mb-8 flex items-center gap-4 border-b border-slate-800/80 pb-6">
          <div className="p-3 bg-[#ff5536]/10 rounded-2xl border border-[#ff5536]/25">
            <Book className="w-8 h-8 text-[#ff5536]" />
          </div>
          <div>
            <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-2">
              <span>Security Documentation</span>
            </h1>
            <p className="text-xs text-slate-500 font-bold uppercase tracking-wider mt-1">
              Complete Reference Guide & Audit Methodologies
            </p>
          </div>
        </div>

        {/* Quick Start */}
        <Section 
          title="Quick Start Guide" 
          icon={<Info className="w-4 h-4" />}
          expanded={expandedSections['quickstart']}
          onToggle={() => toggleSection('quickstart')}
        >
          <div className="space-y-4 text-xs">
            <h3 className="text-sm font-bold text-white uppercase tracking-wider">Diagnostic Workflow</h3>
            <ol className="space-y-3 list-decimal list-inside text-slate-400">
              <li>Specify your target domain in the homepage input bar (e.g. <code className="text-[#ff5536] font-mono font-bold">testphp.vulnweb.com</code>)</li>
              <li>Toggle parameters inside the <strong className="text-white">Security Tests Modal</strong> to configure scans</li>
              <li>Trigger <strong className="text-white">Start Scan</strong> to run automated diagnostics</li>
              <li>Examine AI-generated mitigation reports and predicted attack scenario files</li>
            </ol>
            
            <div className="bg-[#ff5536]/5 border border-[#ff5536]/20 rounded-xl p-4 mt-4">
              <h4 className="font-bold text-[#ff5536] uppercase tracking-wide text-[10px] mb-1">💡 Advanced Parameter Target</h4>
              <p className="text-slate-400 leading-relaxed">
                For database injection testing, always target parameterized endpoints:<br/>
                <code className="text-[#ff5536] font-mono font-bold">http://testphp.vulnweb.com/listproducts.php?cat=1</code>
              </p>
            </div>
          </div>
        </Section>

        {/* Features Overview */}
        <Section 
          title="Audit Capabilities" 
          icon={<Shield className="w-4 h-4" />}
          expanded={expandedSections['features']}
          onToggle={() => toggleSection('features')}
        >
          <div className="grid grid-cols-1 gap-4">
            <FeatureCard
              icon={<Search className="w-5 h-5 text-yellow-400" />}
              title="Cross-Site Scripting (XSS)"
              description="Tests parameter inputs and search blocks to identify scripts script exposure risks."
              details={[
                "Reflected script injection checks",
                "HTML element query injection payloads",
                "Interactive CSP header protection auditing"
              ]}
            />
            
            <FeatureCard
              icon={<Database className="w-5 h-5 text-red-400" />}
              title="SQL Injection Engine"
              description="Performs checks to identify database query validation errors."
              details={[
                "Error-based query execution logs",
                "Blind time delay verification tests",
                "Union and Boolean query statement audits"
              ]}
            />
            
            <FeatureCard
              icon={<FolderOpen className="w-5 h-5 text-[#ff5536]" />}
              title="Directory Finder"
              description="Automates endpoint search checks utilizing wordlists."
              details={[
                "robots.txt configuration file parsing",
                "Common administrative paths and file checks",
                "Hidden directory response logs (200 OK)"
              ]}
            />

            <FeatureCard
              icon={<Globe className="w-5 h-5 text-blue-400" />}
              title="Port Auditor"
              description="Audits commonly open port addresses on target servers."
              details={[
                "80+ ports inspected in parallel threads",
                "Software and service configuration flags",
                "Known vulnerability metadata matching"
              ]}
            />
          </div>
        </Section>

        {/* Recommended Test Websites */}
        <Section 
          title="Vulnerable Environments" 
          icon={<Globe className="w-4 h-4" />}
          expanded={expandedSections['websites']}
          onToggle={() => toggleSection('websites')}
        >
          <div className="space-y-5 text-xs">
            <div className="bg-red-500/5 border border-red-500/20 rounded-xl p-4">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-red-400 mt-0.5 flex-shrink-0" />
                <div>
                  <h4 className="font-bold text-red-400 uppercase tracking-wider text-[10px]">Security Warning</h4>
                  <p className="text-slate-400 leading-relaxed mt-1">
                    Execute penetration scans exclusively on targets that have issued written diagnostics clearance. Use the test sites below to experience scan logs.
                  </p>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <TestWebsiteCard
                category="Intentionally Vulnerable"
                icon={<Search className="w-4 h-4 text-[#ff5536]" />}
                websites={[
                  {
                    url: "http://testphp.vulnweb.com",
                    description: "Acunetix PHP test target. Vulnerable to SQLi and Reflected XSS.",
                    verified: true
                  },
                  {
                    url: "http://demo.testfire.net",
                    description: "Altoro Mutual bank simulation target. Vulnerable to XSS and headers configuration flaws.",
                    verified: true
                  }
                ]}
              />

              <TestWebsiteCard
                category="Remediation References"
                icon={<Shield className="w-4 h-4 text-green-400" />}
                websites={[
                  {
                    url: "https://owasp.org",
                    description: "Open Web Application Security Project. Reference for web app vulnerabilities.",
                    verified: false
                  },
                  {
                    url: "https://cwe.mitre.org",
                    description: "Common Weakness Enumeration database. Identifies common system weaknesses.",
                    verified: false
                  }
                ]}
              />
            </div>
          </div>
        </Section>

        {/* Troubleshooting */}
        <Section 
          title="Diagnostics Troubleshooting" 
          icon={<Wrench className="w-4 h-4" />}
          expanded={expandedSections['troubleshoot']}
          onToggle={() => toggleSection('troubleshoot')}
        >
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <TroubleshootCard
              issue="API Quota Exceeded (HTTP 429)"
              solutions={[
                "Gemini AI Free tiers allow 20 prompts daily.",
                "Verify API Key spelling inside Key manager.",
                "Insert private credentials to remove restrictions."
              ]}
            />
            <TroubleshootCard
              issue="Diagnostics Connection Failures"
              solutions={[
                "Confirm backend server is initialized (server.py).",
                "Ensure target URL supports HTTP/HTTPS queries.",
                "Verify target domain resolves properly in browser."
              ]}
            />
          </div>
        </Section>

        {/* Footer */}
        <div className="pt-6 border-t border-slate-800/80 text-center text-slate-650">
          <p className="text-xs">WebReconX v2.0.0 • Audit Documentation • January 2026</p>
        </div>
      </div>
    </div>
  );
};

// Section Component
const Section = ({ title, icon, children, expanded, onToggle }) => {
  return (
    <div className="bg-[#131620] border border-slate-800/80 rounded-2xl overflow-hidden shadow-md">
      <button
        onClick={onToggle}
        className="w-full flex items-center justify-between p-4.5 hover:bg-slate-900/40 transition-colors cursor-pointer"
      >
        <div className="flex items-center gap-3">
          <span className="text-[#ff5536]">{icon}</span>
          <h2 className="text-sm font-bold text-white uppercase tracking-wider">{title}</h2>
        </div>
        {expanded ? (
          <ChevronDown className="w-4 h-4 text-slate-500" />
        ) : (
          <ChevronRight className="w-4 h-4 text-slate-500" />
        )}
      </button>
      {expanded && (
        <div className="p-6 border-t border-slate-800/80 bg-[#0d0f15]/30">
          {children}
        </div>
      )}
    </div>
  );
};

// Feature Card Component
const FeatureCard = ({ icon, title, description, details }) => {
  return (
    <div className="bg-[#0d0f15]/60 border border-slate-850 rounded-xl p-4">
      <div className="flex items-start gap-3">
        <div className="mt-0.5 p-1.5 bg-slate-900 rounded-lg">{icon}</div>
        <div className="flex-1 min-w-0">
          <h4 className="font-bold text-slate-200 text-xs uppercase tracking-wider mb-1">{title}</h4>
          <p className="text-slate-400 text-xs mb-3 leading-relaxed">{description}</p>
          <ul className="space-y-1 text-slate-400 text-xs">
            {details.map((detail, index) => (
              <li key={index} className="flex items-start gap-2 leading-relaxed">
                <span className="text-[#ff5536] font-bold">•</span>
                <span>{detail}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
};

// Test Website Card Component
const TestWebsiteCard = ({ category, icon, websites }) => {
  return (
    <div className="bg-[#0d0f15]/60 border border-slate-850 rounded-xl p-4">
      <div className="flex items-center gap-2 mb-4">
        {icon}
        <h4 className="font-bold text-slate-300 text-xs uppercase tracking-wider">{category}</h4>
      </div>
      <div className="space-y-3">
        {websites.map((site, index) => (
          <div key={index} className="bg-slate-900/60 border border-slate-850 rounded-lg p-3">
            <div className="flex items-start justify-between gap-2 mb-1.5">
              <code className="text-[#ff5536] text-[11px] font-mono font-bold break-all">{site.url}</code>
              {site.verified && (
                <span className="text-[9px] font-bold bg-green-500/10 text-green-400 border border-green-500/20 px-2 py-0.5 rounded-full flex-shrink-0">
                  VERIFIED
                </span>
              )}
            </div>
            <p className="text-slate-500 text-[11px] leading-relaxed">{site.description}</p>
          </div>
        ))}
      </div>
    </div>
  );
};

// Troubleshoot Card Component
const TroubleshootCard = ({ issue, solutions }) => {
  return (
    <div className="bg-[#0d0f15]/60 border border-slate-850 rounded-xl p-4">
      <h4 className="font-bold text-[#ff5536] text-xs uppercase tracking-wider mb-3">{issue}</h4>
      <ul className="space-y-2">
        {solutions.map((solution, index) => (
          <li key={index} className="flex items-start gap-2 text-slate-400 text-xs leading-relaxed">
            <span className="text-[#ff5536] font-bold">→</span>
            <span>{solution}</span>
          </li>
        ))}
      </ul>
    </div>
  );
};

export default Documentation;
