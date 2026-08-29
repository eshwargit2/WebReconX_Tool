import React, { useState } from 'react';
import { Database, Shield, AlertTriangle, ChevronDown, ChevronUp, Bug, Lock, Copy, Check } from 'lucide-react';

const SQLInjection = ({ sqliData }) => {
  const [expanded, setExpanded] = useState(true); // Auto-expand when loaded
  const [showAllPayloads, setShowAllPayloads] = useState(false);
  const [copiedIndex, setCopiedIndex] = useState(null);

  if (!sqliData) {
    return null;
  }

  const totalVulns = sqliData.total_vulnerabilities || 0;
  const isVulnerable = totalVulns > 0;
  const vulnerableParams = sqliData.vulnerable_params || [];
  const vulnerabilities = sqliData.vulnerabilities || [];
  const vulnerabilityTypes = sqliData.vulnerability_types || {};
  const limitedScan = sqliData.limited_scan;
  const scanNote = sqliData.scan_note;
  const deepTestedPages = sqliData.deep_tested_pages || 0;
  const showLimitedState = !isVulnerable && limitedScan;

  const copyToClipboard = (text, index) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  const getSeverityColor = (type) => {
    if (type.includes('Time-based') || type.includes('Error-based')) {
      return 'bg-red-500/10 border border-red-500/20 text-red-400';
    } else if (type.includes('Union-based')) {
      return 'bg-[#ff5536]/10 border border-[#ff5536]/20 text-[#ff5536]';
    } else if (type.includes('Boolean-based')) {
      return 'bg-yellow-500/10 border border-yellow-500/20 text-yellow-400';
    }
    return 'bg-slate-500/10 border border-slate-500/20 text-slate-400';
  };

  const getBadgeColor = (type) => {
    if (type.includes('Time-based') || type.includes('Error-based')) {
      return 'bg-red-500/20 text-red-300 border border-red-500/35';
    } else if (type.includes('Union-based')) {
      return 'bg-[#ff5536]/20 text-[#ff5536] border border-[#ff5536]/35';
    } else if (type.includes('Boolean-based')) {
      return 'bg-yellow-500/20 text-yellow-350 border border-yellow-500/35';
    }
    return 'bg-slate-500/20 text-slate-350 border border-slate-700/35';
  };

  return (
    <div className="bg-[#131620]/30 backdrop-blur-sm border border-slate-850 rounded-xl p-4 mb-4">
      {/* SQL Injection Status */}
      <div className={`flex items-center justify-between p-3.5 rounded-xl border transition duration-300 ${
        isVulnerable 
          ? 'bg-red-500/5 border-red-500/25' 
          : showLimitedState
          ? 'bg-amber-500/5 border-amber-500/25'
          : 'bg-green-500/5 border-green-500/25'
      }`}>
        <div className="flex items-center gap-3">
          {isVulnerable ? (
            <Database className="w-5 h-5 text-red-400" />
          ) : showLimitedState ? (
            <AlertTriangle className="w-5 h-5 text-amber-400" />
          ) : (
            <Lock className="w-5 h-5 text-green-400" />
          )}
          <div>
            <div className={`font-bold text-sm ${
              isVulnerable ? 'text-red-400' : showLimitedState ? 'text-amber-400' : 'text-green-400'
            }`}>
              SQL Injection {isVulnerable ? 'Vulnerable' : showLimitedState ? 'Scan Limited' : 'Protected'}
            </div>
            <div className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
              {isVulnerable
                ? `${totalVulns} vulnerability ${totalVulns !== 1 ? 'flaws' : 'flaw'} detected`
                : limitedScan
                ? 'Injection requires parameter variables'
                : scanNote || 'No SQL vulnerabilities identified'
              }
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <div className={`px-2.5 py-0.5 rounded text-[10px] font-bold border uppercase tracking-wider ${
            isVulnerable 
              ? 'bg-red-500/10 border-red-500/20 text-red-400' 
              : showLimitedState
              ? 'bg-amber-500/10 border-amber-500/20 text-amber-300'
              : 'bg-green-500/10 border-green-500/20 text-green-400'
          }`}>
            {isVulnerable ? 'CRITICAL' : showLimitedState ? 'LIMITED' : 'SAFE'}
          </div>
          {isVulnerable && (
            <button
              onClick={() => setExpanded(!expanded)}
              className="p-1 hover:bg-slate-800 rounded transition"
            >
              {expanded ? (
                <ChevronUp className="w-4 h-4 text-slate-450" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-450" />
              )}
            </button>
          )}
        </div>
      </div>

      {/* Compact Summary - Only if vulnerable */}
      {isVulnerable && (
        <div className="grid grid-cols-3 gap-2.5 mt-3.5 text-xs">
          <div className="bg-[#0d0f15]/50 p-2.5 rounded-xl border border-slate-850 text-center">
            <div className="text-red-400 font-bold text-sm">{totalVulns}</div>
            <div className="text-slate-550 text-[10px] font-bold uppercase tracking-wider mt-0.5">Total Issues</div>
          </div>
          <div className="bg-[#0d0f15]/50 p-2.5 rounded-xl border border-slate-850 text-center">
            <div className="text-[#ff5536] font-bold text-sm">
              {vulnerableParams.length}
            </div>
            <div className="text-slate-550 text-[10px] font-bold uppercase tracking-wider mt-0.5">Parameters</div>
          </div>
          <div className="bg-[#0d0f15]/50 p-2.5 rounded-xl border border-slate-850 text-center">
            <div className="text-yellow-400 font-bold text-sm">
              {Object.keys(vulnerabilityTypes).length}
            </div>
            <div className="text-slate-550 text-[10px] font-bold uppercase tracking-wider mt-0.5">Types</div>
          </div>
        </div>
      )}

      {/* Vulnerable Parameters */}
      {vulnerableParams && vulnerableParams.length > 0 && (
        <div className="mt-3.5 p-3.5 bg-red-500/5 border border-red-500/15 rounded-xl text-xs">
          <div className="text-red-400 font-bold text-xs uppercase tracking-wider mb-2 flex items-center gap-1.5">
            <Bug className="w-3.5 h-3.5" />
            Vulnerable Target Parameters
          </div>
          <div className="flex flex-wrap gap-1.5">
            {vulnerableParams.map((param, index) => (
              <span
                key={index}
                className="px-2.5 py-0.5 bg-red-500/10 border border-red-500/20 text-red-300 rounded font-mono font-bold text-[11px]"
              >
                {param}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Vulnerability Types Summary */}
      {isVulnerable && Object.keys(vulnerabilityTypes).length > 0 && (
        <div className="mt-3.5 p-3.5 bg-[#0d0f15]/40 border border-slate-850 rounded-xl text-xs">
          <div className="text-slate-400 font-bold uppercase tracking-wider text-[10px] mb-2.5">Attack Types Profile:</div>
          <div className="space-y-2">
            {Object.entries(vulnerabilityTypes).map(([type, count]) => (
              <div key={type} className="flex justify-between items-center bg-[#0d0f15] p-2 rounded-lg border border-slate-850/80">
                <span className="text-slate-400 font-medium">{type}</span>
                <span className="px-2 py-0.5 bg-red-500/10 border border-red-500/20 text-red-400 font-bold rounded">
                  {count}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Expanded Vulnerability Details */}
      {expanded && isVulnerable && vulnerabilities.length > 0 && (
        <div className="mt-4 pt-4 border-t border-slate-800/80 space-y-3.5 animate-fadeIn">
          <div className="flex items-center justify-between">
            <div className="text-xs text-slate-400 font-bold uppercase tracking-wider">
              Diagnostic Payloads ({vulnerabilities.length}):
            </div>
            <button
              onClick={() => setShowAllPayloads(!showAllPayloads)}
              className="text-xs text-[#ff5536] hover:underline font-bold"
            >
              {showAllPayloads ? 'Show Less' : 'Show All'}
            </button>
          </div>

          <div className="space-y-3.5 max-h-[600px] overflow-y-auto pr-1">
            {(showAllPayloads ? vulnerabilities : vulnerabilities.slice(0, 10)).map((vuln, index) => (
              <div 
                key={index}
                className={`p-4 rounded-xl text-xs ${getSeverityColor(vuln.type)}`}
              >
                <div className="flex items-center justify-between mb-3.5">
                  <div className="flex items-center gap-2">
                    <div className={`px-2 py-0.5 rounded text-[9px] font-extrabold uppercase tracking-wide ${getBadgeColor(vuln.type)}`}>
                      {vuln.category?.toUpperCase() || 'SQLI'}
                    </div>
                    <div className="font-bold text-white text-xs">{vuln.type}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">{vuln.method}</span>
                    <button
                      onClick={() => copyToClipboard(vuln.payload, index)}
                      className="p-1 hover:bg-slate-800 rounded transition"
                      title="Copy payload"
                    >
                      {copiedIndex === index ? (
                        <Check className="w-3.5 h-3.5 text-green-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5 text-slate-500 hover:text-white" />
                      )}
                    </button>
                  </div>
                </div>
                <div className="space-y-3">
                  <div className="flex items-center gap-2">
                    <span className="text-slate-500 text-[10px] uppercase font-bold tracking-wider shrink-0">Param:</span>
                    <span className="font-mono bg-black/40 border border-slate-850 px-2 py-0.5 rounded text-[#ff5536] font-bold text-[11px]">
                      {vuln.param}
                    </span>
                  </div>
                  <div>
                    <div className="text-slate-500 text-[10px] uppercase font-bold tracking-wider mb-1.5">Executed Payload:</div>
                    <div className="font-mono bg-black/40 px-3 py-2 rounded-lg break-all text-[11px] border border-slate-850 leading-relaxed text-slate-300">
                      {vuln.payload}
                    </div>
                  </div>
                  {vuln.evidence && (
                    <div>
                      <div className="text-slate-500 text-[10px] uppercase font-bold tracking-wider mb-1.5">Diagnostic Evidence:</div>
                      <div className="bg-black/45 px-3 py-2 rounded-lg text-[11px] border border-slate-850 leading-relaxed font-mono text-red-300/90">
                        {vuln.evidence}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>

          {!showAllPayloads && vulnerabilities.length > 10 && (
            <div className="text-center py-2">
              <button
                onClick={() => setShowAllPayloads(true)}
                className="text-xs text-[#ff5536] font-bold hover:underline"
              >
                Expand {vulnerabilities.length - 10} Additional Vulnerabilities
              </button>
            </div>
          )}
        </div>
      )}

      {/* Recommendations */}
      {isVulnerable && (
        <div className="mt-3.5 p-3.5 bg-yellow-500/5 border border-yellow-500/15 rounded-xl text-xs leading-relaxed">
          <div className="text-yellow-400 font-bold uppercase tracking-wider mb-2 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5" />
            Remediation Countermeasures
          </div>
          <ul className="text-slate-400 space-y-1 ml-4 list-disc text-[11px]">
            <li>Deploy prepared statements and parameterized database queries</li>
            <li>Enforce input data-type validation filters (Whitelist sanitization)</li>
            <li>Limit backend application SQL privileges using low-user accounts</li>
            <li>Set up Web Application Firewall filters targeting database strings</li>
          </ul>
        </div>
      )}

      {!isVulnerable && limitedScan && scanNote && (
        <div className="mt-3.5 p-3.5 bg-amber-500/5 border border-amber-500/20 rounded-xl text-xs text-amber-300/90 leading-relaxed">
          {scanNote}
        </div>
      )}

      {deepTestedPages > 0 && (
        <div className="mt-3 text-[10px] font-semibold text-slate-500 uppercase tracking-wider">
          Auto Audit scanning completed on {deepTestedPages} authority endpoints.
        </div>
      )}
    </div>
  );
};

export default SQLInjection;
