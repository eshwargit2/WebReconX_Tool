"use client"

import { useState } from "react"
import { Search, Globe, Shield, Sparkles } from "lucide-react"

export default function SearchSection({ onAnalyze, loading }) {
  const [url, setUrl] = useState("")

  const handleAnalyze = () => {
    if (url.trim()) {
      onAnalyze(url.trim())
    }
  }

  const handleKeyPress = (e) => {
    if (e.key === 'Enter') {
      handleAnalyze()
    }
  }

  return (
    <div className="w-full max-w-4xl mx-auto text-center py-6 sm:py-10 flex flex-col items-center justify-center">
      {/* Title & Badge */}
      <div className="flex items-center gap-2 mb-3">
        <span className="text-[10px] font-black uppercase tracking-[0.3em] text-[#ff5536] bg-[#ff5536]/10 border border-[#ff5536]/20 px-3 py-1 rounded-full flex items-center gap-1.5">
          <Shield size={12} className="text-[#ff5536]" />
          Target Reconnaissance
        </span>
      </div>

      <h1 className="text-3xl sm:text-4xl lg:text-5xl font-black text-white tracking-tight mb-3">
        Enter Target <span className="bg-gradient-to-r from-[#ff5536] via-[#ff6b50] to-orange-400 bg-clip-text text-transparent">Website URL</span>
      </h1>
      
      <p className="text-slate-400 text-xs sm:text-sm max-w-lg mb-8 leading-relaxed">
        Provide an authorized domain or web endpoint to run multi-threaded port scans, WAF fingerprinting, SQLi, and XSS assessments.
      </p>

      {/* Centered Input Box */}
      <div className="w-full max-w-3xl">
        <div className="flex flex-col sm:flex-row gap-3 bg-[#111420]/90 backdrop-blur-md p-2.5 rounded-2xl border border-slate-800 focus-within:border-[#ff5536]/60 transition-all duration-300 shadow-[0_10px_35px_rgba(0,0,0,0.5)] focus-within:shadow-[0_10px_40px_rgba(255,85,54,0.15)]">
          <div className="flex items-center gap-3 flex-1 px-3">
            <Globe size={20} className="text-slate-500 flex-shrink-0" />
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              onKeyDown={handleKeyPress}
              placeholder="e.g. testphp.vulnweb.com or https://example.com"
              className="w-full bg-transparent py-2.5 text-white placeholder-slate-500 focus:outline-none text-sm sm:text-base font-medium"
              disabled={loading}
            />
          </div>

          <button
            onClick={handleAnalyze}
            disabled={loading || !url.trim()}
            className="rounded-xl bg-gradient-to-r from-[#ff5536] to-[#ff3b19] hover:from-[#e04527] hover:to-[#e02e0d] px-7 py-3 font-bold text-white transition-all duration-300 flex items-center justify-center gap-2 disabled:opacity-30 disabled:cursor-not-allowed shadow-[0_4px_20px_rgba(255,85,54,0.3)] hover:shadow-[0_6px_25px_rgba(255,85,54,0.5)] cursor-pointer text-sm flex-shrink-0"
          >
            <Search size={16} />
            <span>{loading ? 'Running Recon...' : 'Scan Security'}</span>
          </button>
        </div>

        {/* Diagnostic tags below input */}
        <div className="mt-4 flex flex-wrap items-center justify-center gap-3 text-[11px] text-slate-500 font-medium">
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            WAF Detection
          </span>
          <span className="text-slate-700">•</span>
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-blue-400" />
            Port Scanning
          </span>
          <span className="text-slate-700">•</span>
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-orange-400" />
            XSS & SQLi Probes
          </span>
          <span className="text-slate-700">•</span>
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-purple-400" />
            Gemini AI Insights
          </span>
        </div>
      </div>
    </div>
  )
}
