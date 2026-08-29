import { Globe, Server, Lock, Shield, Network, Calendar, ShieldAlert } from "lucide-react"
import { useState } from "react"

export default function WebsiteOverview({ data, selectedTests }) {
  const [copiedIndex, setCopiedIndex] = useState(null)

  const handleCopy = (value, index) => {
    navigator.clipboard.writeText(value)
    setCopiedIndex(index)
    setTimeout(() => setCopiedIndex(null), 2000)
  }

  if (!data) {
    return (
      <div className="rounded-2xl bg-[#131620] border border-slate-800/80 p-6 shadow-md">
        <h2 className="text-lg font-bold text-white mb-4">Website Overview</h2>
        <p className="text-slate-500 text-xs font-medium">Enter a URL to perform an audit...</p>
      </div>
    )
  }

  const showPorts = selectedTests?.ports !== false;
  const showWAF = selectedTests?.waf !== false;

  const overviewItems = [
    { icon: Globe, label: "Website Target", value: data.url || "N/A", show: true },
    { icon: Server, label: "Resolved IP Address", value: data.ip_address || "N/A", show: true },
    { icon: Network, label: "Audit Hostname", value: data.hostname || data.url || "N/A", show: true },
    { icon: Shield, label: "Identified Open Ports", value: data.total_open_ports?.toString() || "0", show: showPorts },
    { icon: Lock, label: "Web Application Firewall", value: data.waf?.name || "None detected", show: showWAF },
    { icon: Calendar, label: "Audit Date / Time", value: data.scan_date || "N/A", show: true },
  ].filter(item => item.show !== false)

  return (
    <div className="rounded-2xl bg-[#131620] border border-slate-800/80 p-6 shadow-lg animate-fadeIn">
      <h2 className="text-lg font-bold text-white mb-6">Target Diagnostics</h2>
      <div className="space-y-3">
        {overviewItems.map((item, idx) => {
          const IconComponent = item.icon
          return (
            <div
              key={idx}
              className="flex items-center justify-between p-3 rounded-xl bg-[#0d0f15]/50 border border-slate-850/50 hover:border-[#ff5536]/20 transition-all duration-300 group"
            >
              <div className="flex items-center gap-3 flex-1 min-w-0">
                <div className="p-2 bg-slate-900 rounded-lg text-[#ff5536] group-hover:bg-[#ff5536]/10 transition-colors">
                  <IconComponent size={16} />
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-[10px] text-slate-500 font-semibold uppercase tracking-wider">{item.label}</p>
                  <p className="text-sm font-medium text-slate-200 break-all mt-0.5">{item.value}</p>
                </div>
              </div>
              <button 
                onClick={() => handleCopy(item.value, idx)}
                className="p-2 hover:bg-slate-800 rounded-lg transition ml-2 flex-shrink-0"
                title="Copy to clipboard"
              >
                {copiedIndex === idx ? (
                  <Check size={14} className="text-green-400" />
                ) : (
                  <Copy size={14} className="text-slate-500 hover:text-[#ff5536]" />
                )}
              </button>
            </div>
          )
        })}
      </div>

      {/* WAF Information */}
      {showWAF && data.waf && (
        <div className="mt-6 pt-6 border-t border-slate-800/80">
          <h3 className="text-sm font-bold text-white mb-4 flex items-center gap-2">
            <Lock size={16} className="text-[#ff5536]" />
            Firewall Rules Identification
          </h3>
          <div className="p-4 rounded-xl bg-[#0d0f15]/60 border border-slate-850/60">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-slate-500 text-xs font-medium">Detection Status</span>
                <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${
                  data.waf.detected 
                    ? 'bg-green-500/10 text-green-400 border-green-500/20' 
                    : 'bg-slate-900 text-slate-500 border-slate-800'
                }`}>
                  {data.waf.detected ? 'Active WAF Rules' : 'No Active WAF'}
                </span>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-slate-500 text-xs font-medium">Identified Signature</span>
                <span className="text-slate-200 font-bold text-sm">
                  {data.waf.full_name || data.waf.name}
                </span>
              </div>
              {data.waf.version && data.waf.version !== 'N/A' && (
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 text-xs font-medium">Rules Version</span>
                  <span className="text-[#ff5536] text-xs font-mono bg-slate-900 px-2 py-0.5 rounded border border-slate-850">
                    {data.waf.version}
                  </span>
                </div>
              )}
              {data.waf.confidence && (
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 text-xs font-medium">Signature Confidence</span>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    data.waf.confidence === 'High' ? 'bg-green-500/10 text-green-400' :
                    data.waf.confidence === 'Medium' ? 'bg-yellow-500/10 text-yellow-400' :
                    'bg-slate-900 text-slate-500'
                  }`}>
                    {data.waf.confidence}
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Open Ports Details */}
      {showPorts && data.open_ports && data.open_ports.length > 0 && (
        <div className="mt-6 pt-6 border-t border-slate-800/80">
          <h3 className="text-sm font-bold text-white mb-4">Port Bindings ({data.open_ports.length})</h3>
          <div className="space-y-3 max-h-80 overflow-y-auto pr-1">
            {data.open_ports.map((portInfo, idx) => (
              <div
                key={idx}
                className="p-3.5 rounded-xl bg-[#0d0f15]/60 border border-slate-850/60 hover:border-[#ff5536]/20 transition-all duration-300"
              >
                <div className="flex items-center justify-between mb-2.5">
                  <div className="flex items-center gap-2">
                    <span className="text-[#ff5536] font-mono font-bold text-sm bg-[#ff5536]/10 px-2.5 py-0.5 rounded border border-[#ff5536]/20">{portInfo.port}</span>
                    <span className="text-green-400 text-[10px] px-2 py-0.5 bg-green-500/10 border border-green-500/20 rounded font-bold uppercase tracking-wider">{portInfo.state}</span>
                  </div>
                  <button 
                    onClick={() => handleCopy(`Port ${portInfo.port}: ${portInfo.service_name || portInfo.service}`, `port-${idx}`)}
                    className="p-1 hover:bg-slate-800 rounded transition"
                    title="Copy port info"
                  >
                    {copiedIndex === `port-${idx}` ? (
                      <Check size={12} className="text-green-400" />
                    ) : (
                      <Copy size={12} className="text-slate-500 hover:text-[#ff5536]" />
                    )}
                  </button>
                </div>
                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between items-center">
                    <span className="text-slate-500 font-medium">Service Bind</span>
                    <span className="text-slate-350 font-bold">{portInfo.service_name || portInfo.service}</span>
                  </div>
                  {portInfo.version && (
                    <div className="flex justify-between items-center">
                      <span className="text-slate-500 font-medium">Service Version</span>
                      <span className="text-slate-400 font-mono text-[11px]">{portInfo.version}</span>
                    </div>
                  )}
                  {portInfo.product && (
                    <div className="flex justify-between items-center">
                      <span className="text-slate-500 font-medium">Software / Product</span>
                      <span className="text-slate-450 font-medium">{portInfo.product}</span>
                    </div>
                  )}
                  {portInfo.ai_analysis && (
                    <div className="mt-2.5 p-2.5 bg-[#ff5536]/5 border border-[#ff5536]/15 rounded-lg">
                      <p className="text-[11px] text-slate-400 leading-normal">
                        <span className="font-bold text-[#ff5536] uppercase tracking-wider text-[9px] mr-1">Risk Advisory:</span> {portInfo.ai_analysis}
                      </p>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

function Copy({ size = 16, className = "" }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" className={className}>
      <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"></path>
      <rect x="8" y="2" width="8" height="4" rx="1" ry="1"></rect>
    </svg>
  )
}

function Check({ size = 16, className = "" }) {
  return (
    <svg 
      width={size} 
      height={size} 
      viewBox="0 0 24 24" 
      fill="none" 
      stroke="currentColor" 
      strokeWidth="2.5"
      className={className}
    >
      <polyline points="20 6 9 17 4 12"></polyline>
    </svg>
  )
}
