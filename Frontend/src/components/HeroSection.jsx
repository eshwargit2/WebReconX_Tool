import React from "react";
import { Shield, ArrowRight, Activity, Cpu, Lock, Terminal, Globe, Award, Sparkles, CheckCircle } from "lucide-react";

export default function HeroSection({ onStartScan }) {
  return (
    <div className="relative overflow-hidden pt-12 pb-8 lg:pt-16 lg:pb-12 animate-fadeIn">
      {/* Background ambient glow */}
      <div className="absolute top-1/4 right-1/4 w-[450px] h-[450px] bg-[#ff5536]/5 rounded-full blur-[120px] pointer-events-none" />
      <div className="absolute bottom-10 left-10 w-[300px] h-[300px] bg-red-600/5 rounded-full blur-[90px] pointer-events-none" />

      <div className="max-w-7xl mx-auto px-6 lg:px-10">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
          
          {/* Left Column: Text & CTAs */}
          <div className="lg:col-span-6 space-y-6 text-left z-10">
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900/90 border border-[#ff5536]/30 text-xs font-semibold tracking-wider text-[#ff5536] uppercase">
              <Award size={14} className="text-[#ff5536]" />
              <span>WebReconX Reconnaissance Platform v2.0</span>
            </div>

            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-black text-white leading-[1.1] tracking-tight">
              Next-Gen Web <br />
              <span className="text-transparent bg-clip-text bg-gradient-to-r from-[#ff5536] via-[#ff6b50] to-[#ff3b19] drop-shadow-sm">
                Vulnerability & Recon
              </span> <br />
              Intelligence.
            </h1>

            <p className="text-slate-400 text-sm sm:text-base max-w-xl leading-relaxed">
              Automated multi-threaded security reconnaissance combining blackbox payload auditing with Google Gemini AI for instant vulnerability diagnosis, WAF mapping, and remediation.
            </p>

            {/* CTAs */}
            <div className="flex flex-wrap items-center gap-4 pt-2">
              <button
                onClick={onStartScan}
                className="px-8 py-3.5 bg-gradient-to-r from-[#ff5536] to-[#ff3b19] hover:from-[#e04527] hover:to-[#e02e0d] text-white font-bold rounded-xl transition-all duration-300 shadow-[0_4px_25px_rgba(255,85,54,0.35)] hover:shadow-[0_6px_35px_rgba(255,85,54,0.55)] transform hover:-translate-y-0.5 flex items-center gap-2 cursor-pointer text-sm"
              >
                <span>Launch Security Audit</span>
                <ArrowRight size={16} />
              </button>

              <div className="flex items-center gap-2 text-xs text-slate-400 font-medium px-2 py-1">
                <CheckCircle size={14} className="text-emerald-400" />
                <span>Zero Installation Required</span>
              </div>
            </div>

            {/* Micro stats banner */}
            <div className="grid grid-cols-3 gap-6 pt-6 border-t border-slate-800/80">
              <div>
                <p className="text-2xl font-black text-white">13+</p>
                <p className="text-xs text-slate-500 font-medium mt-0.5">Vector Probes</p>
              </div>
              <div>
                <p className="text-2xl font-black text-white">30+</p>
                <p className="text-xs text-slate-500 font-medium mt-0.5">WAF Signatures</p>
              </div>
              <div>
                <p className="text-2xl font-black text-white">80+</p>
                <p className="text-xs text-slate-500 font-medium mt-0.5">Ports Scanned</p>
              </div>
            </div>
          </div>

          {/* Right Column: Visual Interactive Dashboard Mockup */}
          <div className="lg:col-span-6 relative flex justify-center items-center">
            
            {/* The Main Hub Panel */}
            <div className="relative w-full max-w-[540px] rounded-3xl bg-[#111420]/90 backdrop-blur-md border border-slate-800 shadow-[0_20px_50px_rgba(0,0,0,0.6)] overflow-hidden p-6">
              
              {/* Top Bar Decoration */}
              <div className="flex justify-between items-center mb-5 pb-3 border-b border-slate-800/60">
                <div className="flex items-center gap-2">
                  <div className="flex gap-1.5">
                    <div className="w-2.5 h-2.5 rounded-full bg-red-500/80" />
                    <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/80" />
                    <div className="w-2.5 h-2.5 rounded-full bg-green-500/80" />
                  </div>
                  <span className="text-[10px] font-mono text-slate-400 ml-2">live_recon_telemetry.json</span>
                </div>
                <div className="flex items-center gap-1.5 text-[10px] font-bold text-emerald-400 bg-emerald-950/40 border border-emerald-500/30 px-2 py-0.5 rounded-full">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                  <span>ENGINE ACTIVE</span>
                </div>
              </div>

              {/* Grid content */}
              <div className="grid grid-cols-12 gap-4">
                
                {/* Left Mini Column: Probe Icons */}
                <div className="col-span-4 flex flex-col justify-between gap-3">
                  <div className="p-3 rounded-2xl bg-[#ff5536]/15 border border-[#ff5536]/40 flex items-center gap-2.5 text-[#ff5536]">
                    <Shield size={18} />
                    <div className="text-[10px] font-bold">
                      <p className="text-white leading-tight">WAF</p>
                      <p className="text-[#ff5536] text-[8px]">Protected</p>
                    </div>
                  </div>

                  <div className="p-3 rounded-2xl bg-slate-900 border border-slate-800 flex items-center gap-2.5 text-blue-400">
                    <Globe size={18} />
                    <div className="text-[10px] font-bold">
                      <p className="text-white leading-tight">Network</p>
                      <p className="text-slate-500 text-[8px]">80+ Ports</p>
                    </div>
                  </div>

                  <div className="p-3 rounded-2xl bg-slate-900 border border-slate-800 flex items-center gap-2.5 text-purple-400">
                    <Cpu size={18} />
                    <div className="text-[10px] font-bold">
                      <p className="text-white leading-tight">AI Model</p>
                      <p className="text-slate-500 text-[8px]">Gemini 1.5</p>
                    </div>
                  </div>
                </div>

                {/* Right Mini Column: Stats and Threat meters */}
                <div className="col-span-8 space-y-3">
                  
                  {/* Risk Metric Card */}
                  <div className="rounded-2xl bg-[#171b2b] border border-slate-800/90 p-3.5">
                    <div className="flex justify-between items-center">
                      <div>
                        <span className="text-[9px] text-slate-500 font-bold uppercase tracking-wider block">Security Risk Score</span>
                        <span className="text-xl font-black text-white block mt-0.5">High (86%)</span>
                        <span className="text-[10px] text-[#ff5536] font-semibold block mt-0.5">12 Target Vulnerabilities</span>
                      </div>
                      
                      {/* Donut Chart Indicator */}
                      <div className="relative w-14 h-14 flex items-center justify-center">
                        <svg className="w-full h-full transform -rotate-90">
                          <circle cx="28" cy="28" r="22" stroke="#1f243a" strokeWidth="5" fill="transparent" />
                          <circle cx="28" cy="28" r="22" stroke="#ff5536" strokeWidth="5" fill="transparent" strokeDasharray="138" strokeDashoffset="19" />
                        </svg>
                        <span className="absolute text-[10px] font-black text-white">86%</span>
                      </div>
                    </div>
                  </div>

                  {/* Audit Diagnostic Wave / Bar Panel */}
                  <div className="rounded-2xl bg-[#171b2b] border border-slate-800/90 p-3.5">
                    <div className="flex justify-between items-center mb-2">
                      <span className="text-[9px] text-slate-500 font-bold uppercase tracking-wider">Severity Breakdown</span>
                      <span className="text-xs font-bold text-[#ff5536]">8.6 / 10 Index</span>
                    </div>

                    {/* Bar graphic */}
                    <div className="flex items-end justify-between gap-1.5 h-12 pt-1">
                      <div className="w-full bg-slate-800 rounded-t h-[40%]" />
                      <div className="w-full bg-slate-800 rounded-t h-[65%]" />
                      <div className="w-full bg-[#ff5536] rounded-t h-[90%] shadow-[0_0_10px_rgba(255,85,54,0.4)]" />
                      <div className="w-full bg-slate-800 rounded-t h-[50%]" />
                      <div className="w-full bg-slate-800 rounded-t h-[75%]" />
                      <div className="w-full bg-slate-800 rounded-t h-[35%]" />
                    </div>
                  </div>

                </div>

              </div>

            </div>

          </div>

        </div>
      </div>
    </div>
  );
}
