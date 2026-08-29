import { AlertCircle, CheckCircle2, AlertTriangle, ChevronRight, Lightbulb, Wrench } from "lucide-react"

export default function IssuesRecommendations({ data }) {
  const aiAnalysis = data?.ai_analysis
  const vulnerabilities = aiAnalysis?.vulnerabilities || []
  const recommendations = aiAnalysis?.security_recommendations || []
  const complianceNotes = aiAnalysis?.compliance_notes || ""
  const isQuotaError = aiAnalysis?.error === 'quota_exceeded'

  const getSeverityConfig = (severity) => {
    const sev = severity?.toLowerCase()
    if (sev === "critical") 
      return { bg: "bg-red-500/10", badge: "bg-red-650", border: "border-red-500/25", icon: "text-red-400", iconComp: AlertCircle }
    if (sev === "high") 
      return { bg: "bg-orange-500/10", badge: "bg-[#ff5536]", border: "border-[#ff5536]/25", icon: "text-[#ff5536]", iconComp: AlertTriangle }
    if (sev === "medium") 
      return { bg: "bg-yellow-500/10", badge: "bg-yellow-650", border: "border-yellow-500/25", icon: "text-yellow-400", iconComp: AlertTriangle }
    return { bg: "bg-blue-500/10", badge: "bg-blue-650", border: "border-blue-500/25", icon: "text-blue-400", iconComp: AlertCircle }
  }

  const getPriorityConfig = (priority) => {
    const pri = priority?.toLowerCase()
    if (pri === "critical") 
      return { badge: "bg-red-500/20 text-red-400 border border-red-500/30", text: "CRITICAL" }
    if (pri === "high") 
      return { badge: "bg-[#ff5536]/20 text-[#ff5536] border border-[#ff5536]/30", text: "HIGH" }
    if (pri === "medium") 
      return { badge: "bg-yellow-500/20 text-yellow-400 border border-yellow-500/30", text: "MEDIUM" }
    return { badge: "bg-blue-500/20 text-blue-400 border border-blue-500/30", text: "LOW" }
  }

  return (
    <div className="space-y-6">
      {/* Vulnerabilities Section */}
      {vulnerabilities && vulnerabilities.length > 0 && (
        <div className="rounded-2xl bg-[#131620] border border-slate-800/80 p-6 shadow-lg animate-fadeIn">
          <h2 className="text-lg font-bold text-white mb-5 flex items-center gap-2">
            <AlertCircle className="w-5 h-5 text-red-400" />
            AI-Identified Core Vulnerabilities
          </h2>

          <div className="space-y-3">
            {vulnerabilities.map((vuln, idx) => {
              const config = getSeverityConfig(vuln.severity)
              const IconComponent = config.iconComp

              return (
                <div
                  key={idx}
                  className={`${config.bg} rounded-xl p-4 border ${config.border} hover:border-[#ff5536]/30 transition-all duration-300`}
                >
                  <div className="flex items-start gap-3">
                    <div className={`${config.badge} rounded-full p-2 flex-shrink-0 text-white`}>
                      <IconComponent size={16} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-start justify-between gap-4 mb-2">
                        <h3 className="font-semibold text-white text-sm">{vuln.title}</h3>
                        <span className={`text-[10px] px-2 py-0.5 rounded-full font-bold border ${config.border} ${config.icon} uppercase tracking-wider`}>
                          {vuln.severity}
                        </span>
                      </div>
                      <p className="text-xs text-slate-350 leading-relaxed mb-3">{vuln.description}</p>
                      
                      {vuln.attack_method && (
                        <div className="bg-red-950/20 rounded-lg p-2.5 mb-2.5 border border-red-500/20">
                          <p className="text-[11px] text-red-300">
                            <span className="font-bold text-red-400">Attack Method:</span> {vuln.attack_method}
                          </p>
                        </div>
                      )}
                      {vuln.impact && (
                        <div className="bg-slate-900/50 rounded-lg p-2.5 mb-2.5">
                          <p className="text-[11px] text-slate-400">
                            <span className="font-bold text-[#ff5536]">Impact Profile:</span> {vuln.impact}
                          </p>
                        </div>
                      )}
                      {vuln.fix && (
                        <div className="bg-[#ff5536]/5 border border-[#ff5536]/20 rounded-lg p-2.5">
                          <p className="text-[11px] text-[#ff5536]/90">
                            <span className="font-bold">Mitigation Fix:</span> {vuln.fix}
                          </p>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Recommendations Section */}
      {recommendations && recommendations.length > 0 && (
        <div className="rounded-2xl bg-[#131620] border border-slate-800/80 p-6 shadow-lg animate-fadeIn">
          <h2 className="text-lg font-bold text-white mb-5 flex items-center gap-2">
            <Lightbulb className="w-5 h-5 text-yellow-400" />
            AI Remediation Recommendations
          </h2>

          <div className="space-y-3">
            {recommendations.map((rec, idx) => {
              const config = getPriorityConfig(rec.priority)

              return (
                <div
                  key={idx}
                  className="bg-[#0d0f15]/50 rounded-xl p-4 border border-slate-850 hover:border-[#ff5536]/20 transition-all duration-300 group cursor-pointer"
                >
                  <div className="flex items-start gap-3">
                    <div className="bg-[#ff5536]/15 rounded-xl p-2 flex-shrink-0 text-[#ff5536]">
                      <Wrench size={16} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-start justify-between gap-4 mb-2">
                        <div>
                          <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider block">{rec.category}</span>
                          <h3 className="font-semibold text-white text-sm mt-0.5 leading-snug">{rec.recommendation}</h3>
                        </div>
                        <span className={`text-[10px] px-2 py-0.5 rounded-full font-bold uppercase tracking-wider ${config.badge}`}>
                          {config.text}
                        </span>
                      </div>
                      {rec.implementation && (
                        <div className="bg-slate-900/60 rounded-lg p-2.5 mt-2.5">
                          <p className="text-[11px] text-slate-400 leading-normal">
                            <span className="font-bold text-[#ff5536]">Implementation:</span> {rec.implementation}
                          </p>
                        </div>
                      )}
                    </div>
                    <ChevronRight size={18} className="text-slate-700 group-hover:text-[#ff5536] transition flex-shrink-0 mt-2" />
                  </div>
                </div>
              )
            })}
          </div>

          {complianceNotes && (
            <div className="mt-4 bg-[#ff5536]/5 border border-[#ff5536]/20 rounded-xl p-4">
              <p className="text-xs text-[#ff5536] leading-relaxed">
                <span className="font-bold uppercase tracking-wider text-[9px] mr-1">Compliance Notes:</span> {complianceNotes}
              </p>
            </div>
          )}
        </div>
      )}

      {/* Empty state if no AI data */}
      {(!vulnerabilities || vulnerabilities.length === 0) && (!recommendations || recommendations.length === 0) && (
        <div className="rounded-2xl bg-[#131620] border border-slate-800/80 p-8 shadow-lg text-center">
          {isQuotaError ? (
            <>
              <AlertCircle className="w-12 h-12 text-[#ff5536] mx-auto mb-3" />
              <h3 className="text-base font-bold text-white mb-2">AI Analysis Quota Exceeded</h3>
              <p className="text-slate-500 text-xs mb-3">
                Gemini API free tier limits reached (20 requests/day).
              </p>
              <p className="text-slate-400 text-xs leading-relaxed max-w-md mx-auto">
                The scanner has compiled target results successfully. Please check back later or verify your backend AI configuration.
              </p>
            </>
          ) : (
            <>
              <CheckCircle2 className="w-12 h-12 text-green-400 mx-auto mb-3" />
              <h3 className="text-base font-bold text-white mb-2">No Vulnerabilities Identified</h3>
              <p className="text-slate-500 text-xs max-w-sm mx-auto leading-relaxed">
                No SQLi, XSS, WAF or port security flags were triggered. Activate Gemini AI analysis for comprehensive intelligence checks.
              </p>
            </>
          )}
        </div>
      )}
    </div>
  )
}
