import React from "react";
import { Shield, Play, ArrowRight, Activity, Cpu, Lock, Terminal, Globe, Award } from "lucide-react";

export default function HeroSection({ onStartScan, onShowDemo }) {
  return (
    <div className="relative overflow-hidden py-16 lg:py-24 animate-fadeIn">
      {/* Background radial glow */}
      <div className="absolute top-0 right-1/4 w-[500px] h-[500px] bg-red-500/5 rounded-full blur-[120px] pointer-events-none"></div>
      <div className="absolute bottom-10 left-10 w-[300px] h-[300px] bg-red-600/5 rounded-full blur-[80px] pointer-events-none"></div>

      <div className="container mx-auto px-4 max-w-7xl">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-8 items-center">
          
          {/* Left Column: Text & CTAs */}
          <div className="lg:col-span-5 space-y-8 text-left z-10">
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-[#ff5536]/20 text-xs font-semibold tracking-wider text-[#ff5536] uppercase animate-pulse">
              <Award size={14} />
              Introducing WebReconX version 2.0
            </div>

            <h1 className="text-5xl lg:text-6xl font-extrabold text-white leading-tight tracking-tight">
              Improve <br />
              <span className="text-transparent bg-clip-text bg-gradient-to-r from-[#ff5536] via-[#ff6b50] to-[#ff3b19] drop-shadow-md">
                the way you
              </span> <br />
              work security.
            </h1>

            <p className="text-slate-400 text-base lg:text-lg max-w-lg leading-relaxed">
              An advanced AI-powered web security reconnaissance and vulnerability analysis tool. Automate WAF detection, technology audits, SQLi, and XSS assessments instantly.
            </p>

            <div className="flex flex-wrap gap-4 pt-2">
              <button
                onClick={onStartScan}
                className="px-6 py-3.5 bg-[#ff5536] hover:bg-[#e04527] text-white font-bold rounded-xl transition duration-300 shadow-[0_4px_20px_rgba(255,85,54,0.3)] hover:shadow-[0_6px_30px_rgba(255,85,54,0.5)] transform hover:-translate-y-0.5 flex items-center gap-2 cursor-pointer"
              >
                <span>Try it free</span>
                <ArrowRight size={18} />
              </button>

              <button
                onClick={onShowDemo}
                className="px-6 py-3.5 bg-slate-900/60 hover:bg-[#ff5536]/10 text-white font-semibold rounded-xl border border-slate-700 hover:border-[#ff5536] transition duration-300 transform hover:-translate-y-0.5 flex items-center gap-2 cursor-pointer"
              >
                <Play size={16} fill="currentColor" className="text-[#ff5536]" />
                <span>Show me the demo</span>
              </button>
            </div>

            {/* Micro stats banner */}
            <div className="grid grid-cols-3 gap-4 pt-6 border-t border-slate-800/80">
              <div>
                <p className="text-2xl font-bold text-white">13+</p>
                <p className="text-xs text-slate-500">Attack Vectors</p>
              </div>
              <div>
                <p className="text-2xl font-bold text-white">30+</p>
                <p className="text-xs text-slate-500">WAF Types</p>
              </div>
              <div>
                <p className="text-2xl font-bold text-white">80+</p>
                <p className="text-xs text-slate-500">Common Ports</p>
              </div>
            </div>
          </div>

          {/* Right Column: Visual Dashboard Mockup */}
          <div className="lg:col-span-7 relative flex justify-center items-center py-6">
            
            {/* The Main Hub Panel */}
            <div className="relative w-full max-w-[500px] aspect-[4/3] rounded-3xl bg-[#111420] border border-slate-800 shadow-[0_20px_50px_rgba(0,0,0,0.5)] overflow-hidden p-6 glow-border-red">
              
              {/* Header decoration */}
              <div className="flex justify-between items-center mb-6">
                <div className="flex gap-1.5">
                  <div className="w-3 h-3 rounded-full bg-red-500/60"></div>
                  <div className="w-3 h-3 rounded-full bg-yellow-500/60"></div>
                  <div className="w-3 h-3 rounded-full bg-green-500/60"></div>
                </div>
                <div className="text-[10px] font-mono text-slate-600 bg-slate-900/50 px-2 py-0.5 rounded">
                  dashboard_v2.json
                </div>
              </div>

              {/* Main mock container */}
              <div className="grid grid-cols-12 gap-4 h-[calc(100%-32px)]">
                
                {/* Column Left: Dotted Slots & Orbit Icons */}
                <div className="col-span-4 flex flex-col justify-between py-2 relative">
                  
                  {/* Floating Circular Scanner Icons */}
                  <div className="w-12 h-12 rounded-2xl bg-[#ff5536]/20 border border-[#ff5536]/60 flex items-center justify-center text-[#ff5536] shadow-[0_0_15px_rgba(255,85,54,0.2)] animate-float cursor-pointer">
                    <Shield size={22} />
                  </div>
                  
                  <div className="w-12 h-12 rounded-2xl bg-slate-900 border border-slate-700/60 flex items-center justify-center text-slate-400 hover:text-[#ff5536] hover:border-[#ff5536]/50 transition duration-300 animate-float-delayed cursor-pointer">
                    <Globe size={22} />
                  </div>

                  <div className="w-12 h-12 rounded-2xl bg-slate-900 border border-slate-700/60 flex items-center justify-center text-slate-400 hover:text-[#ff5536] hover:border-[#ff5536]/50 transition duration-300 animate-float cursor-pointer">
                    <Terminal size={22} />
                  </div>

                  {/* Dot connects */}
                  <svg className="absolute left-6 top-12 w-0.5 h-36 border-l-2 border-dashed border-slate-800 -z-10"></svg>
                </div>

                {/* Column Right: Stats Widget Cards */}
                <div className="col-span-8 space-y-4 flex flex-col justify-between">
                  
                  {/* Earnings / Vulnerabilities Card */}
                  <div className="rounded-2xl bg-[#171b2b] border border-slate-800 p-4 relative overflow-hidden group hover:border-[#ff5536]/30 transition duration-300">
                    <div className="flex justify-between items-start">
                      <div>
                        <span className="text-[10px] text-slate-500 font-semibold uppercase tracking-wider block">Risk Rating</span>
                        <span className="text-2xl font-bold text-white block mt-1">$4017.50</span>
                        <span className="text-[11px] text-[#ff5536] font-medium block mt-0.5">+25% from yesterday</span>
                      </div>
                      
                      {/* Donut Chart Indicator */}
                      <div className="relative w-16 h-16 flex items-center justify-center">
                        <svg className="w-full h-full transform -rotate-90">
                          <circle cx="32" cy="32" r="26" stroke="#1f243a" strokeWidth="6" fill="transparent" />
                          <circle cx="32" cy="32" r="26" stroke="#ff5536" strokeWidth="6" fill="transparent" strokeDasharray="163" strokeDashoffset="40" />
                        </svg>
                        <span className="absolute text-[11px] font-bold text-white">25%</span>
                      </div>
                    </div>
                  </div>

                  {/* Bar Chart Panel */}
                  <div className="rounded-2xl bg-[#171b2b] border border-slate-800 p-4 flex flex-col justify-between flex-1 hover:border-[#ff5536]/30 transition duration-300">
                    <div className="flex justify-between items-center">
                      <span className="text-[10px] text-slate-500 font-semibold uppercase tracking-wider">Average Points</span>
                      <span className="text-lg font-bold text-white">8.6</span>
                    </div>

                    {/* Bar graphic */}
                    <div className="flex items-end justify-between gap-1.5 h-16 pt-2">
                      <div className="w-3 bg-slate-800 rounded-t h-[40%] hover:bg-[#ff5536] transition duration-300"></div>
                      <div className="w-3 bg-slate-800 rounded-t h-[70%] hover:bg-[#ff5536] transition duration-300"></div>
                      <div className="w-3 bg-[#ff5536] rounded-t h-[90%] shadow-[0_0_10px_rgba(255,85,54,0.3)]"></div>
                      <div className="w-3 bg-slate-800 rounded-t h-[50%] hover:bg-[#ff5536] transition duration-300"></div>
                      <div className="w-3 bg-slate-800 rounded-t h-[80%] hover:bg-[#ff5536] transition duration-300"></div>
                      <div className="w-3 bg-slate-800 rounded-t h-[30%] hover:bg-[#ff5536] transition duration-300"></div>
                    </div>
                  </div>

                </div>

              </div>

            </div>

            {/* Vertical Coral Dock Selector */}
            <div className="absolute right-0 lg:-right-6 top-1/2 -translate-y-1/2 flex flex-col gap-4 p-2 bg-[#ff5536] rounded-2xl shadow-[0_8px_30px_rgba(255,85,54,0.3)] z-20">
              <button className="p-2 hover:bg-white/20 rounded-xl transition text-white" title="Dashboard">
                <Shield size={20} />
              </button>
              <button className="p-2 hover:bg-white/20 rounded-xl transition text-white" title="Technologies">
                <Cpu size={20} />
              </button>
              <button className="p-2 hover:bg-white/20 rounded-xl transition text-white" title="WAF">
                <Lock size={20} />
              </button>
              <button className="p-2 hover:bg-white/20 rounded-xl transition text-white" title="Vulnerabilities">
                <Activity size={20} />
              </button>
            </div>

            {/* Graphic Accents: Triangles & Dots */}
            <div className="absolute -top-4 right-10 flex gap-1 pointer-events-none">
              <div className="w-1.5 h-1.5 rounded-full bg-slate-700"></div>
              <div className="w-1.5 h-1.5 rounded-full bg-slate-700"></div>
              <div className="w-1.5 h-1.5 rounded-full bg-[#ff5536]"></div>
            </div>
            <div className="absolute bottom-6 left-12 flex flex-col gap-1 pointer-events-none">
              <div className="w-0 h-0 border-l-[6px] border-l-transparent border-r-[6px] border-r-transparent border-b-[10px] border-b-[#ff5536] transform rotate-45"></div>
              <div className="w-0 h-0 border-l-[6px] border-l-transparent border-r-[6px] border-r-transparent border-b-[10px] border-b-slate-700 transform rotate-180"></div>
            </div>

          </div>

        </div>
      </div>
    </div>
  );
}
