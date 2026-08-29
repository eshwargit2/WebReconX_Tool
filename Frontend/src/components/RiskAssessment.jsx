import { PieChart, Pie, Cell, ResponsiveContainer } from "recharts"
import { AlertTriangle, Shield, TrendingUp } from "lucide-react"

export default function RiskAssessment({ data }) {
  const aiAnalysis = data?.ai_analysis
  const riskScore = aiAnalysis?.risk_score || data?.data?.risk_score || 0
  const riskLevel = aiAnalysis?.risk_level || "Unknown"
  const riskSummary = aiAnalysis?.risk_summary || ""
  const mostLikelyAttacks = aiAnalysis?.most_likely_attacks || []
  const openPortsCount = data?.total_open_ports || 0
  const isQuotaError = aiAnalysis?.error === 'quota_exceeded'
  
  // Calculate risk level based on score and AI analysis
  const getRiskLevel = () => {
    const level = riskLevel.toLowerCase()
    if (level === "critical" || riskScore >= 80) 
      return { label: "Critical Risk", color: "text-red-500", bg: "from-red-650 to-red-750", icon: AlertTriangle }
    if (level === "high" || riskScore >= 60) 
      return { label: "High Risk", color: "text-[#ff5536]", bg: "from-[#ff5536] to-red-600", icon: AlertTriangle }
    if (level === "medium" || riskScore >= 40) 
      return { label: "Medium Risk", color: "text-yellow-400", bg: "from-yellow-500 to-[#ff5536]", icon: Shield }
    return { label: "Low Risk", color: "text-green-400", bg: "from-green-500 to-emerald-500", icon: Shield }
  }

  const risk = getRiskLevel()
  const RiskIcon = risk.icon
  const riskData = [
    { name: "Risk", value: riskScore },
    { name: "Remaining", value: 100 - riskScore }
  ]

  const getProbabilityColor = (prob) => {
    const p = prob?.toLowerCase()
    if (p === "high") return "text-red-400 bg-red-500/10 border border-red-500/20"
    if (p === "medium") return "text-yellow-400 bg-yellow-500/10 border border-yellow-500/20"
    return "text-blue-400 bg-blue-500/10 border border-blue-500/20"
  }

  return (
    <div className="rounded-2xl bg-[#131620] border border-slate-800/80 p-8 shadow-lg animate-fadeIn">
      <h2 className="text-lg font-bold text-white mb-6 flex items-center gap-2">
        <TrendingUp className="w-5 h-5 text-[#ff5536]" />
        AI Threat Matrix Risk Assessment
      </h2>

      <div className="flex flex-col items-center gap-6">
        <div className="relative w-56 h-56">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={riskData}
                cx="50%"
                cy="50%"
                innerRadius={65}
                outerRadius={85}
                dataKey="value"
                startAngle={90}
                endAngle={-270}
              >
                {/* Visual score matches exact MetaBlock circular metrics: vibrant orange/red against slate track */}
                <Cell fill="#ff5536" />
                <Cell fill="#1a1d29" />
              </Pie>
            </PieChart>
          </ResponsiveContainer>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="text-5xl font-extrabold text-white tracking-tight">{riskScore}</span>
            <span className="text-slate-500 text-xs font-bold uppercase tracking-wider mt-1">Score Index</span>
          </div>
        </div>

        <div className="text-center">
          <div className={`flex items-center justify-center gap-2 mb-2`}>
            <RiskIcon className={`w-5 h-5 ${risk.color}`} />
            <p className={`text-xl font-bold uppercase tracking-wide ${risk.color}`}>{risk.label}</p>
          </div>
          {isQuotaError && (
            <div className="bg-orange-500/5 border border-orange-500/20 rounded-xl p-4 mb-3">
              <p className="text-orange-400 text-xs font-bold mb-1">⚠️ Gemini API Quota Exceeded</p>
              <p className="text-slate-500 text-[11px]">Free tier limits reached. Switch API credentials in Setup menu.</p>
            </div>
          )}
          {riskSummary && (
            <p className="text-slate-400 text-sm max-w-md leading-relaxed mt-2">{riskSummary}</p>
          )}
        </div>

        <div className="w-full h-1.5 bg-slate-900 rounded-full overflow-hidden">
          <div 
            className={`h-full bg-gradient-to-r ${risk.bg} rounded-full transition-all duration-500`}
            style={{ width: `${riskScore}%` }}
          ></div>
        </div>

        <div className="w-full grid grid-cols-2 gap-3">
          <div className="flex flex-col items-center justify-center p-3.5 bg-[#0d0f15]/50 border border-slate-850 rounded-xl">
            <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Ports Opened</span>
            <span className="text-xl font-bold text-white mt-1">{openPortsCount}</span>
          </div>
          <div className="flex flex-col items-center justify-center p-3.5 bg-[#0d0f15]/50 border border-slate-850 rounded-xl">
            <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Flaws Detected</span>
            <span className="text-xl font-bold text-white mt-1">{data?.total_vulnerabilities || data?.data?.vulnerabilities_found || 0}</span>
          </div>
        </div>

        {/* Most Likely Attacks */}
        {mostLikelyAttacks && mostLikelyAttacks.length > 0 && (
          <div className="w-full mt-4 pt-4 border-t border-slate-800/80">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-[#ff5536]" />
              Predicted Threat Attack Paths
            </h3>
            <div className="space-y-3">
              {mostLikelyAttacks.slice(0, 3).map((attack, idx) => (
                <div key={idx} className="bg-[#0d0f15]/60 border border-slate-850/80 rounded-xl p-4">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-white text-xs font-bold">{attack.attack_type}</span>
                    <span className={`text-[10px] px-2 py-0.5 rounded-full font-bold uppercase tracking-wide ${getProbabilityColor(attack.probability)}`}>
                      {attack.probability} Probability
                    </span>
                  </div>
                  <p className="text-slate-400 text-xs leading-normal">{attack.reason}</p>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
