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
    if (value === "critical") return "bg-red-500/20 text-red-300 border-red-500/40"
    if (value === "high") return "bg-orange-500/20 text-orange-300 border-orange-500/40"
    if (value === "medium") return "bg-yellow-500/20 text-yellow-300 border-yellow-500/40"
    if (value === "low") return "bg-green-500/20 text-green-300 border-green-500/40"
    return "bg-slate-500/20 text-slate-300 border-slate-500/40"
  }

  return (
    <div className="min-h-[calc(100vh-73px)] px-4 py-8">
      <div className="container mx-auto">
        <div className="bg-slate-800/50 backdrop-blur-sm border border-slate-700/50 rounded-xl p-6">
          <div className="flex items-center justify-between gap-3 mb-6">
            <div className="flex items-center gap-3">
              <FileText className="text-cyan-400" />
              <div>
                <h2 className="text-2xl font-bold text-white">Report History</h2>
                <p className="text-sm text-slate-400">Click any scanned website to open that saved report</p>
              </div>
            </div>
            <button
              onClick={loadHistory}
              disabled={loading}
              className="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-600 text-slate-200 hover:bg-slate-700/50 disabled:opacity-50"
            >
              <RefreshCw size={16} className={loading ? "animate-spin" : ""} />
              Refresh
            </button>
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-red-300 text-sm">
              {error}
            </div>
          )}

          {loading ? (
            <div className="text-slate-300">Loading scan history...</div>
          ) : historyItems.length === 0 ? (
            <div className="text-slate-400">No scans saved yet. Run a scan first.</div>
          ) : (
            <div className="space-y-3">
              {historyItems.map((item) => (
                <button
                  key={item.scan_id}
                  onClick={() => handleOpenReport(item.scan_id)}
                  className="w-full text-left p-4 rounded-lg border border-slate-700 bg-slate-900/40 hover:bg-slate-900/70 transition"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-cyan-300 mb-1">
                        <Globe size={16} />
                        <span className="font-semibold truncate">{item.url}</span>
                      </div>
                      <div className="text-xs text-slate-400 mb-2 truncate">{item.hostname || "Unknown host"}</div>
                      <div className="flex items-center gap-3 text-xs text-slate-400">
                        <span className="inline-flex items-center gap-1"><Calendar size={13} /> {item.scan_date}</span>
                        <span className={`inline-flex items-center gap-1 px-2 py-1 rounded border ${riskBadgeClass(item.risk_level)}`}>
                          <ShieldAlert size={13} /> {item.risk_level || "Unknown"}
                        </span>
                        <span>Risk: {item.risk_score ?? 0}%</span>
                      </div>
                    </div>
                    <span className="inline-flex items-center gap-1 text-sm text-slate-200 border border-slate-600 px-2 py-1 rounded">
                      <Eye size={14} />
                      {openingId === item.scan_id ? "Opening..." : "Open"}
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
