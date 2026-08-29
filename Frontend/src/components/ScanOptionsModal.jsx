import React, { useState } from 'react';
import { X, Shield, Bug, Database, CheckCircle, Globe, FolderOpen, ShieldCheck } from 'lucide-react';

const ScanOptionsModal = ({ isOpen, onClose, onConfirm, url }) => {
  const [selectedTests, setSelectedTests] = useState({
    xss: false,
    sqli: false,
    ports: true,
    waf: true,
    tech: true,
    whois: true,
    directory: false,
    security_headers: false,
    ai_analysis: true  // Enable AI analysis by default
  });

  if (!isOpen) return null;

  const toggleTest = (test) => {
    setSelectedTests(prev => ({
      ...prev,
      [test]: !prev[test]
    }));
  };

  const handleConfirm = () => {
    onConfirm(selectedTests);
  };

  const tests = [
    {
      id: 'whois',
      name: 'Domain Lookup',
      description: 'Get domain registration information',
      icon: Globe,
      recommended: true
    },
    {
      id: 'ports',
      name: 'Port Scanning',
      description: 'Scan for open ports and services',
      icon: Shield,
      recommended: true
    },
    {
      id: 'waf',
      name: 'WAF Detection',
      description: 'Check for Web Application Firewall',
      icon: Shield,
      recommended: true
    },
    {
      id: 'tech',
      name: 'Technology Detection',
      description: 'Identify web technologies and frameworks',
      icon: Shield,
      recommended: true
    },
    {
      id: 'xss',
      name: 'XSS Vulnerability Test',
      description: 'Test for Cross-Site Scripting attacks',
      icon: Bug,
      recommended: false
    },
    {
      id: 'sqli',
      name: 'SQL Injection Test',
      description: 'Test for SQL injection vulnerabilities',
      icon: Database,
      recommended: false
    },
    {
      id: 'directory',
      name: 'Directory Enumeration',
      description: 'Scan for exposed directories (200 OK status)',
      icon: FolderOpen,
      recommended: false
    },
    {
      id: 'security_headers',
      name: 'Security Headers Analysis',
      description: 'Check HTTP security headers configuration',
      icon: ShieldCheck,
      recommended: false
    }
  ];

  const selectedCount = Object.values(selectedTests).filter(Boolean).length;

  return (
    <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-[#131620] rounded-2xl border border-slate-850 shadow-2xl max-w-2xl w-full max-h-[90vh] overflow-y-auto animate-fadeIn">
        {/* Header */}
        <div className="sticky top-0 bg-[#131620]/95 backdrop-blur-md border-b border-slate-800/80 p-6 flex items-center justify-between z-10">
          <div>
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
              <Shield className="w-5 h-5 text-[#ff5536]" />
              Select Security Tests
            </h2>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              Configure parameters to run on target: <span className="text-[#ff5536] font-mono break-all">{url}</span>
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 hover:bg-slate-800 rounded-lg transition"
          >
            <X className="w-5 h-5 text-slate-400 hover:text-white" />
          </button>
        </div>

        {/* Content list */}
        <div className="p-6 space-y-3">
          {tests.map((test) => {
            const IconComponent = test.icon;
            const isSelected = selectedTests[test.id];
            
            return (
              <button
                key={test.id}
                onClick={() => toggleTest(test.id)}
                className={`w-full text-left p-4 rounded-xl border transition-all duration-300 ${
                  isSelected
                    ? 'border-[#ff5536] bg-[#ff5536]/5'
                    : 'border-slate-800 bg-[#0d0f15]/50 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start gap-4">
                  <div className={`p-2 rounded-lg ${
                    isSelected ? 'bg-[#ff5536]/15' : 'bg-slate-800/50'
                  }`}>
                    <IconComponent className={`w-5 h-5 ${
                      isSelected ? 'text-[#ff5536]' : 'text-slate-500'
                    }`} />
                  </div>
                  
                  <div className="flex-1">
                    <div className="flex items-center gap-2">
                      <h3 className={`font-semibold text-sm ${
                        isSelected ? 'text-white' : 'text-slate-300'
                      }`}>
                        {test.name}
                      </h3>
                      {test.recommended && (
                        <span className="text-[10px] px-2 py-0.5 bg-green-500/10 text-green-400 border border-green-500/20 rounded-full font-bold">
                          Recommended
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-500 mt-1 leading-relaxed">
                      {test.description}
                    </p>
                  </div>

                  <div className={`mt-1 w-5 h-5 rounded border-2 flex items-center justify-center transition-all duration-300 ${
                    isSelected
                      ? 'bg-[#ff5536] border-[#ff5536]'
                      : 'border-slate-700'
                  }`}>
                    {isSelected && (
                      <CheckCircle className="w-3.5 h-3.5 text-white" />
                    )}
                  </div>
                </div>
              </button>
            );
          })}
        </div>

        {/* Footer actions */}
        <div className="sticky bottom-0 bg-[#131620] border-t border-slate-800/80 p-6 flex items-center justify-between">
          <div className="text-xs text-slate-400 font-semibold uppercase tracking-wider">
            <span className="text-white font-bold">{selectedCount}</span> active {selectedCount !== 1 ? 'scanners' : 'scanner'}
          </div>
          <div className="flex gap-3">
            <button
              onClick={onClose}
              className="px-5 py-2.5 bg-slate-900 border border-slate-800 hover:border-slate-750 text-slate-300 rounded-xl font-bold transition text-xs cursor-pointer"
            >
              Cancel
            </button>
            <button
              onClick={handleConfirm}
              disabled={selectedCount === 0}
              className="px-6 py-2.5 bg-[#ff5536] hover:bg-[#e04527] disabled:bg-slate-800 disabled:text-slate-600 disabled:border-slate-800 text-white rounded-xl font-bold transition text-xs flex items-center justify-center gap-2 cursor-pointer shadow-[0_4px_15px_rgba(255,85,54,0.15)]"
            >
              Start Scan
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ScanOptionsModal;
