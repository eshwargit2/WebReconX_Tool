import React, { useState } from 'react';
import { Globe, Calendar, Server, Shield, Building, MapPin, Copy, Check, ChevronDown, ChevronUp } from 'lucide-react';

const WhoisInfo = ({ whoisData }) => {
  const [copiedField, setCopiedField] = useState(null);
  const [showRaw, setShowRaw] = useState(false);

  if (!whoisData || !whoisData.success) {
    return null;
  }

  const copyToClipboard = (text, field) => {
    navigator.clipboard.writeText(text);
    setCopiedField(field);
    setTimeout(() => setCopiedField(null), 2000);
  };

  const InfoRow = ({ icon: Icon, label, value, field }) => {
    if (!value || value === 'Not available' || value === 'None') return null;
    
    return (
      <div className="flex items-start gap-3 p-3 bg-[#0d0f15]/60 rounded-xl border border-slate-850 hover:border-[#ff5536]/25 transition-all duration-300 group">
        <Icon className="w-4 h-4 text-[#ff5536] mt-0.5 flex-shrink-0" />
        <div className="flex-1 min-w-0">
          <div className="text-[10px] text-slate-500 font-bold uppercase tracking-wider mb-1">{label}</div>
          <div className="text-xs text-slate-350 font-mono break-all font-medium leading-normal">{value}</div>
        </div>
        {field && (
          <button
            onClick={() => copyToClipboard(value, field)}
            className="p-1 hover:bg-slate-800 rounded transition opacity-0 group-hover:opacity-100"
            title="Copy"
          >
            {copiedField === field ? (
              <Check size={12} className="text-green-400" />
            ) : (
              <Copy size={12} className="text-slate-500 hover:text-[#ff5536]" />
            )}
          </button>
        )}
      </div>
    );
  };

  return (
    <div className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 mb-8 shadow-lg animate-fadeIn">
      <div className="flex items-center gap-3 mb-6">
        <div className="p-2 bg-[#ff5536]/10 rounded-xl">
          <Globe className="w-5 h-5 text-[#ff5536]" />
        </div>
        <div>
          <h2 className="text-lg font-bold text-white">Domain Diagnostics</h2>
          <p className="text-xs text-slate-450 mt-1">Acquired DNS & Registrar Records</p>
        </div>
      </div>

      {/* Domain Name */}
      <div className="mb-4 p-4 bg-[#ff5536]/5 border border-[#ff5536]/20 rounded-xl">
        <div className="text-[10px] text-slate-550 font-bold uppercase tracking-wider mb-1">Target Authority</div>
        <div className="text-lg font-bold text-white font-mono">{whoisData.domain}</div>
      </div>

      {/* Grid Layout for Main Info */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-5">
        <InfoRow 
          icon={Building} 
          label="Domain Registrar" 
          value={whoisData.registrar} 
          field="registrar"
        />
        
        <InfoRow 
          icon={Calendar} 
          label="Creation Date" 
          value={whoisData.creation_date} 
          field="creation_date"
        />
        
        <InfoRow 
          icon={Calendar} 
          label="Expiration Target" 
          value={whoisData.expiration_date} 
          field="expiration_date"
        />
        
        <InfoRow 
          icon={Calendar} 
          label="Last Update Stamp" 
          value={whoisData.updated_date} 
          field="updated_date"
        />

        {whoisData.registrant_org && (
          <InfoRow 
            icon={Building} 
            label="Owning Organization" 
            value={whoisData.registrant_org} 
            field="registrant_org"
          />
        )}

        {whoisData.registrant_country && (
          <InfoRow 
            icon={MapPin} 
            label="Registrant Location" 
            value={whoisData.registrant_country} 
            field="registrant_country"
          />
        )}

        <InfoRow 
          icon={Shield} 
          label="DNSSEC Flag" 
          value={whoisData.dnssec} 
          field="dnssec"
        />
      </div>

      {/* Name Servers */}
      {whoisData.name_servers && whoisData.name_servers.length > 0 && (
        <div className="mb-5 pt-4 border-t border-slate-800/80">
          <div className="flex items-center gap-2 mb-3">
            <Server className="w-4 h-4 text-[#ff5536]" />
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">Configured Nameservers</h3>
            <span className="text-xs text-slate-550 font-bold">({whoisData.name_servers.length})</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {whoisData.name_servers.map((ns, idx) => (
              <div
                key={idx}
                className="p-2.5 bg-[#0d0f15]/50 border border-slate-850 rounded-xl text-xs font-mono text-slate-350 flex items-center justify-between group hover:border-[#ff5536]/20 transition-all duration-300"
              >
                <span className="truncate">{ns}</span>
                <button
                  onClick={() => copyToClipboard(ns, `ns-${idx}`)}
                  className="p-1 hover:bg-[#ff5536]/10 rounded transition opacity-0 group-hover:opacity-100 ml-2 flex-shrink-0"
                >
                  {copiedField === `ns-${idx}` ? (
                    <Check size={12} className="text-green-400" />
                  ) : (
                    <Copy size={12} className="text-slate-500 hover:text-[#ff5536]" />
                  )}
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Domain Status */}
      {whoisData.status && whoisData.status.length > 0 && (
        <div className="mb-4 pt-4 border-t border-slate-800/80">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="w-4 h-4 text-green-400" />
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">DNS Delegation Status</h3>
          </div>
          <div className="flex flex-wrap gap-2">
            {whoisData.status.map((status, idx) => (
              <span
                key={idx}
                className="px-3 py-1 bg-green-500/5 border border-green-500/20 rounded-xl text-[10px] text-green-400 font-mono font-bold"
              >
                {status}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Raw WHOIS Data (Collapsible) */}
      {whoisData.raw_whois && (
        <div className="mt-5 pt-4 border-t border-slate-800/80">
          <button
            onClick={() => setShowRaw(!showRaw)}
            className="flex items-center gap-2 text-xs font-bold text-slate-500 hover:text-[#ff5536] transition uppercase tracking-wider"
          >
            {showRaw ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
            <span>Show Raw Registrar Payload</span>
          </button>
          {showRaw && (
            <div className="relative mt-3.5 animate-fadeIn">
              <pre className="p-4 bg-[#0d0f15] border border-slate-850 rounded-xl text-[11px] text-slate-400 font-mono overflow-x-auto max-h-96 overflow-y-auto leading-relaxed">
                {whoisData.raw_whois}
              </pre>
              <button
                onClick={() => copyToClipboard(whoisData.raw_whois, 'raw')}
                className="absolute top-2.5 right-2.5 p-2 bg-slate-900 hover:bg-slate-850 rounded-lg border border-slate-800 transition"
                title="Copy raw records"
              >
                {copiedField === 'raw' ? (
                  <Check size={14} className="text-green-400" />
                ) : (
                  <Copy size={14} className="text-slate-550 hover:text-[#ff5536]" />
                )}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default WhoisInfo;
