import React, { useState } from 'react';
import { Shield, ShieldCheck, ShieldAlert, AlertTriangle, CheckCircle, XCircle, ChevronDown, ChevronUp, Info } from 'lucide-react';

const SecurityHeaders = ({ headersData }) => {
  const [expanded, setExpanded] = useState(false);

  if (!headersData || headersData.error) {
    return null;
  }

  const totalScore = headersData.total_score || 0;
  const maxScore = headersData.max_score || 0;
  const grade = headersData.security_grade || 'F';
  const headersFound = headersData.headers_found || [];
  const headersMissing = headersData.headers_missing || [];
  const percentage = maxScore > 0 ? Math.round((totalScore / maxScore) * 100) : 0;

  const getGradeColor = (grade) => {
    const colors = {
      'A': 'text-green-400 bg-green-500/10 border-green-500/30',
      'B': 'text-blue-400 bg-blue-500/10 border-blue-500/30',
      'C': 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
      'D': 'text-[#ff5536] bg-[#ff5536]/10 border-[#ff5536]/30',
      'F': 'text-red-400 bg-red-500/10 border-red-500/30'
    };
    return colors[grade] || colors['F'];
  };

  const getRiskBadge = (risk) => {
    const badges = {
      'Critical': 'bg-red-500/10 text-red-400 border border-red-500/20',
      'High': 'bg-[#ff5536]/10 text-[#ff5536] border border-[#ff5536]/20',
      'Medium': 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20',
      'Low': 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
    };
    return badges[risk] || 'bg-slate-500/10 text-slate-400 border border-slate-500/20';
  };

  return (
    <div className="bg-[#131620]/40 backdrop-blur-sm border border-slate-850 rounded-xl p-4 mb-6">
      {/* Header */}
      <div className={`flex items-center justify-between p-4 rounded-xl border transition-colors duration-300 ${getGradeColor(grade)}`}>
        <div className="flex items-center gap-3">
          {grade === 'A' || grade === 'B' ? (
            <ShieldCheck className="w-6 h-6" />
          ) : grade === 'F' ? (
            <ShieldAlert className="w-6 h-6 animate-pulse" />
          ) : (
            <Shield className="w-6 h-6" />
          )}
          <div>
            <h3 className="font-bold text-slate-100 text-sm tracking-wide uppercase">Security Headers Audit</h3>
            <p className="text-xs mt-1">
              Security Grade: <span className="font-extrabold text-base">{grade}</span>
              <span className="ml-2 text-slate-400">({totalScore}/{maxScore} pts • {percentage}%)</span>
            </p>
          </div>
        </div>
        <button
          onClick={() => setExpanded(!expanded)}
          className="p-1.5 hover:bg-slate-800/40 rounded-lg transition"
        >
          {expanded ? (
            <ChevronUp className="w-5 h-5 text-slate-450" />
          ) : (
            <ChevronDown className="w-5 h-5 text-slate-450" />
          )}
        </button>
      </div>

      {expanded && (
        <div className="mt-4 space-y-4 animate-fadeIn">
          {/* Summary Stats */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="bg-green-500/5 border border-green-500/20 rounded-xl p-3">
              <div className="flex items-center gap-1.5 mb-1">
                <CheckCircle className="w-3.5 h-3.5 text-green-400" />
                <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Present</span>
              </div>
              <div className="text-xl font-bold text-green-400">{headersFound.length}</div>
            </div>
            <div className="bg-red-500/5 border border-red-500/20 rounded-xl p-3">
              <div className="flex items-center gap-1.5 mb-1">
                <XCircle className="w-3.5 h-3.5 text-red-400" />
                <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Missing</span>
              </div>
              <div className="text-xl font-bold text-red-400">{headersMissing.length}</div>
            </div>
            <div className="bg-[#ff5536]/5 border border-[#ff5536]/20 rounded-xl p-3">
              <div className="flex items-center gap-1.5 mb-1">
                <Info className="w-3.5 h-3.5 text-[#ff5536]" />
                <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Score</span>
              </div>
              <div className="text-xl font-bold text-[#ff5536]">{percentage}%</div>
            </div>
            <div className={`border rounded-xl p-3 ${getGradeColor(grade)}`}>
              <div className="flex items-center gap-1.5 mb-1">
                <Shield className="w-3.5 h-3.5" />
                <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Grade</span>
              </div>
              <div className="text-xl font-bold">{grade}</div>
            </div>
          </div>

          {/* Headers Found */}
          {headersFound.length > 0 && (
            <div className="bg-[#0d0f15]/50 rounded-xl p-4 border border-slate-850">
              <h4 className="font-bold text-xs uppercase tracking-wider text-green-400 mb-3.5 flex items-center gap-2">
                <CheckCircle className="w-4 h-4" />
                Security Headers Configured ({headersFound.length})
              </h4>
              <div className="space-y-3">
                {headersFound.map((header, index) => (
                  <div key={index} className="bg-slate-900/60 rounded-xl p-3.5 border border-slate-850 hover:border-green-500/10 transition-colors">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2 mb-1.5">
                          <code className="text-green-400 font-bold text-xs font-mono">{header.name}</code>
                          <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-[#ff5536]/10 text-[#ff5536] border border-[#ff5536]/20">
                            {header.source}
                          </span>
                          {header.value && header.value.includes('Report-Only') && (
                            <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-yellow-500/10 text-yellow-400 border border-yellow-500/20">
                              Report Mode
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-slate-500 leading-normal mb-2.5">{header.description}</p>
                        <div className="bg-[#0d0f15] rounded-lg p-2.5 border border-slate-850">
                          <code className="text-[11px] text-slate-350 break-all font-mono">{header.value}</code>
                        </div>
                      </div>
                      <CheckCircle className="w-4 h-4 text-green-400 flex-shrink-0 mt-1" />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Headers Missing */}
          {headersMissing.length > 0 && (
            <div className="bg-[#0d0f15]/50 rounded-xl p-4 border border-slate-850">
              <h4 className="font-bold text-xs uppercase tracking-wider text-[#ff5536] mb-3.5 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4" />
                Missing Security Headers ({headersMissing.length})
              </h4>
              <div className="space-y-3">
                {headersMissing.map((header, index) => (
                  <div key={index} className="bg-slate-900/60 rounded-xl p-3.5 border border-slate-850 hover:border-[#ff5536]/10 transition-colors">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-2">
                          <code className="text-red-400 font-bold text-xs font-mono">{header.name}</code>
                          <span className={`text-[9px] px-2 py-0.5 rounded-full font-bold uppercase tracking-wider ${getRiskBadge(header.risk)}`}>
                            {header.risk} Risk
                          </span>
                        </div>
                        <p className="text-xs text-slate-400 leading-normal mb-2.5">
                          <strong className="text-slate-500 font-bold uppercase text-[9px] tracking-wide mr-1">Vulnerability:</strong> {header.description}
                        </p>
                        <div className="bg-[#ff5536]/5 border border-[#ff5536]/15 rounded-lg p-2.5">
                          <p className="text-[11px] text-[#ff5536]/90 leading-normal">
                            <strong className="font-bold uppercase text-[9px] tracking-wide mr-1">Remediation:</strong> {header.recommendation}
                          </p>
                        </div>
                      </div>
                      <XCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-1" />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Security Tips */}
          <div className="bg-[#ff5536]/5 border border-[#ff5536]/20 rounded-xl p-4">
            <h4 className="font-bold text-xs text-[#ff5536] mb-2.5 flex items-center gap-2 uppercase tracking-wide">
              <Info className="w-4 h-4" />
              Security Headers Overview
            </h4>
            <p className="text-xs text-slate-400 leading-relaxed mb-3">
              HTTP security headers instruct client-side web browsers how to protect user sessions, limit cross-site script executions, enforce strict HTTPS redirects, and mitigate clickjacking vectors.
            </p>
            <div className="bg-[#0d0f15]/80 border border-slate-850 rounded-lg p-3">
              <p className="text-[11px] text-slate-500 leading-normal">
                <strong className="text-[#ff5536]">Compliance Advisory:</strong> Note that major systems may utilize customized CDN scripts or reverse proxy policies that report missing headers false positives. Ensure proper testing in staging files.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default SecurityHeaders;
