import { useEffect, useState } from "react"
import { FileText, Calendar, Globe, ShieldAlert, RefreshCw, Eye } from "lucide-react"
import { getScanHistory, getScanHistoryItem } from "../services/api"

export default function ReportHistory({ onOpenReport }) {
  const [historyItems, setHistoryItems] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [openingId, setOpeningId] = useState(null)

  const loadHistory = async () => {
    setLoading(true)
    setError(null)
    try {
      const response = await getScanHistory()
      setHistoryItems(response.history || [])
    } catch (err) {
      setError(err?.message || "Failed to load scan history")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadHistory()
  }, [])

  const handleOpenReport = async (scanId) => {
    setOpeningId(scanId)
    try {
      const response = await getScanHistoryItem(scanId)
      const report = response.analysis_result || {}
      const selectedTests = response.selected_tests || {}
      onOpenReport(report, selectedTests)
    } catch (err) {
      setError(err?.message || "Failed to open report")
    } finally {
      setOpeningId(null)
    }
  }

  const riskBadgeClass = (level) => {
    const value = (level || "").toLowerCase()
    if (value === "critical") return "bg-red-500/10 text-red-400 border-red-500/20"
    if (value === "high") return "bg-[#ff5536]/10 text-[#ff5536] border-[#ff5536]/20"
    if (value === "medium") return "bg-yellow-500/10 text-yellow-400 border-yellow-500/20"
    if (value === "low") return "bg-green-500/10 text-green-400 border-green-500/20"
    return "bg-slate-900 text-slate-500 border-slate-800"
  }

  return (
    <div className="min-h-[calc(100vh-73px)] px-4 py-8 animate-fadeIn">
      <div className="container mx-auto max-w-4xl">
        <div className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 shadow-lg">
          <div className="flex items-center justify-between gap-3 mb-6 pb-6 border-b border-slate-800/80">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-[#ff5536]/10 rounded-xl">
                <FileText className="text-[#ff5536] w-5 h-5" />
              </div>
              <div>
                <h2 className="text-lg font-bold text-white">Diagnostics Archive</h2>
                <p className="text-xs text-slate-550 mt-1">Select any saved audit profile to examine diagnostic details</p>
              </div>
            </div>
            <button
              onClick={loadHistory}
              disabled={loading}
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl border border-slate-800 text-xs font-bold text-slate-450 hover:text-white hover:border-slate-750 hover:bg-[#ff5536]/5 disabled:opacity-50 transition cursor-pointer"
            >
              <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
              Refresh Archive
            </button>
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-xl border border-red-500/20 bg-red-500/5 text-red-400 text-xs">
              {error}
            </div>
          )}

          {loading ? (
            <div className="text-slate-500 text-xs py-8 text-center uppercase tracking-wider font-semibold">Acquiring diagnostic metadata...</div>
          ) : historyItems.length === 0 ? (
            <div className="text-slate-550 text-xs py-12 text-center uppercase tracking-wider font-bold">No saved audit profiles detected. Run a scan.</div>
          ) : (
            <div className="space-y-3">
              {historyItems.map((item) => (
                <button
                  key={item.scan_id}
                  onClick={() => handleOpenReport(item.scan_id)}
                  className="w-full text-left p-4 rounded-xl border border-slate-850 bg-[#0d0f15]/40 hover:bg-[#0d0f15]/75 hover:border-[#ff5536]/25 transition duration-300 group"
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 text-[#ff5536] mb-1.5">
                        <Globe size={14} />
                        <span className="font-bold text-xs truncate font-mono">{item.url}</span>
                      </div>
                      <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-500 mb-2 truncate">{item.hostname || "Unknown host"}</div>
                      <div className="flex items-center gap-3 text-[10px] text-slate-500 font-bold uppercase tracking-wider">
                        <span className="inline-flex items-center gap-1"><Calendar size={11} /> {item.scan_date}</span>
                        <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border ${riskBadgeClass(item.risk_level)}`}>
                          <ShieldAlert size={11} /> {item.risk_level || "Unknown"}
                        </span>
                        <span>Index: {item.risk_score ?? 0}%</span>
                      </div>
                    </div>
                    
                    <span className="inline-flex items-center gap-1 text-xs font-bold text-slate-350 border border-slate-800 group-hover:border-[#ff5536] group-hover:text-white px-3 py-1.5 rounded-xl transition duration-300 bg-slate-900/60">
                      <Eye size={12} className="text-[#ff5536]" />
                      {openingId === item.scan_id ? "Loading..." : "View"}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
