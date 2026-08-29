"use client"

import { useState } from "react"
import { Search } from "lucide-react"

export default function SearchSection({ onAnalyze, loading }) {
  const [url, setUrl] = useState("")

  const handleAnalyze = () => {
    if (url.trim()) {
      onAnalyze(url)
    }
  }

  const handleKeyPress = (e) => {
    if (e.key === 'Enter') {
      handleAnalyze()
    }
  }

  return (
    <div className="mb-12 max-w-4xl">
      <div className="flex flex-col sm:flex-row gap-3 bg-[#131620] p-2 rounded-2xl border border-slate-800 focus-within:border-[#ff5536]/50 transition duration-300 shadow-xl">
        <input
          type="text"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={handleKeyPress}
          placeholder="Enter website target URL (e.g. testphp.vulnweb.com)"
          className="flex-1 bg-transparent px-4 py-3 text-white placeholder-slate-500 focus:outline-none text-base font-medium rounded-xl"
          disabled={loading}
        />
        <button
          onClick={handleAnalyze}
          disabled={loading || !url.trim()}
          className="rounded-xl bg-[#ff5536] hover:bg-[#e04527] px-8 py-3.5 font-bold text-white transition-all duration-300 flex items-center justify-center gap-2 disabled:opacity-30 disabled:cursor-not-allowed shadow-[0_4px_20px_rgba(255,85,54,0.2)] hover:shadow-[0_4px_25px_rgba(255,85,54,0.4)] cursor-pointer"
        >
          <Search size={18} />
          <span>{loading ? 'Running Recon...' : 'Scan Security'}</span>
        </button>
      </div>
      <p className="mt-3.5 text-xs font-semibold text-slate-500 tracking-wide uppercase px-2">
        ⚡ Auditing: WAF rules, Port services, Framework components, SQLi vulnerabilities, and XSS parameter payloads
      </p>
    </div>
  )
}
