import { Shield, User, X, Menu, Home, FileText, Settings, Info, BookOpen, Globe, Layers, TrendingUp, Lightbulb, Bug, ChevronRight, Download, FolderOpen, Search } from "lucide-react"
import { useState } from "react"

export default function Header({ onSidebarToggle, sidebarOpen, currentPage }) {
  const handleSidebarToggle = () => {
    if (onSidebarToggle) {
      onSidebarToggle(!sidebarOpen)
    }
  }

  const scanMenuItems = [
    { icon: Globe, label: 'Domain Information', href: '#domain-info' },
    { icon: Globe, label: 'Website Overview', href: '#website-overview' },
    { icon: Layers, label: 'Technology Stack', href: '#tech-stack' },
    { icon: FolderOpen, label: 'Endpoint Discovery', href: '#endpoint-discovery' },
    { icon: TrendingUp, label: 'Risk Assessment', href: '#risk-assessment' },
    { icon: Lightbulb, label: 'Recommendations', href: '#recommendations' },
    { icon: Bug, label: 'Vulnerabilities', href: '#vulnerabilities' }
  ]

  const scrollToSection = (href) => {
    const element = document.querySelector(href)
    if (element) {
      element.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }

  return (
    <>
      {/* Top Header - Restyled with orange-red Accent line */}
      <header className="border-b border-slate-800/80 bg-[#0d0f15]/80 backdrop-blur-md sticky top-0 z-40">
        <div className="flex items-center justify-between px-6 lg:px-10 py-4 max-w-7xl mx-auto">
          {/* Logo Section */}
          <div className="flex items-center gap-3">
            {currentPage !== 'home' && (
              <button 
                onClick={handleSidebarToggle}
                className="p-2 rounded-lg hover:bg-slate-800/60 transition text-slate-400 hover:text-white"
                title="Toggle Menu"
              >
                <Menu size={20} />
              </button>
            )}
            
            {/* Custom Slanted lines inspired by MetaBlock Logo */}
            <div className="flex gap-1.5 items-center justify-center mr-1">
              <span className="w-1 h-5 bg-[#ff5536] transform skew-x-[-15deg] rounded-full"></span>
              <span className="w-1 h-5 bg-[#ff5536] transform skew-x-[-15deg] rounded-full opacity-80"></span>
              <span className="w-1 h-5 bg-[#ff5536] transform skew-x-[-15deg] rounded-full opacity-60"></span>
            </div>
            
            <a href="/" className="text-xl font-bold text-white tracking-tight flex items-center gap-1.5">
              <span>WebReconX</span>
              <span className="text-[10px] bg-[#ff5536]/20 text-[#ff5536] font-mono px-2 py-0.5 rounded border border-[#ff5536]/30">v2.0</span>
            </a>
          </div>

          {/* Center Navigation Links */}
          {currentPage !== 'home' && (
            <div className="hidden md:flex items-center gap-8 text-sm">
              <a href="#" onClick={(e) => { e.preventDefault(); window.location.hash = ''; }} className="font-semibold text-white hover:text-[#ff5536] transition">Home</a>
              <a href="#scan" onClick={(e) => { e.preventDefault(); window.location.hash = 'scan'; }} className="font-medium text-slate-400 hover:text-white transition">Scan</a>
              <a href="#about" onClick={(e) => { e.preventDefault(); window.location.hash = 'about'; }} className="font-medium text-slate-400 hover:text-white transition">About Us</a>
              <a href="#documentation" onClick={(e) => { e.preventDefault(); window.location.hash = 'documentation'; }} className="font-medium text-slate-400 hover:text-white transition">Docs</a>
              <a href="#history" onClick={(e) => { e.preventDefault(); window.location.hash = 'history'; }} className="font-medium text-slate-400 hover:text-white transition">History</a>
            </div>
          )}

          {/* Right Actions */}
          <div className="flex items-center gap-3">
            {/* Profile Avatar Button on non-home pages */}
            {currentPage !== 'home' && (
              <button className="flex items-center justify-center rounded-xl bg-slate-900 border border-slate-800 p-2 hover:border-[#ff5536]/30 transition text-slate-450 hover:text-white">
                <User size={16} />
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Sidebar Navigation */}
      <aside className={`fixed left-0 top-[73px] h-[calc(100vh-73px)] bg-[#0d0f15]/95 backdrop-blur-md border-r border-slate-800/80 transition-transform duration-300 z-30 w-64 ${
        sidebarOpen ? 'translate-x-0' : '-translate-x-full'
      }`}>
        <nav className="flex flex-col h-full p-4 overflow-y-auto">
          {/* Main Menu */}
          <div className="space-y-2 mb-6">
            <p className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-3 px-3">Main Menu</p>
            <a href="#" onClick={() => { window.location.hash = ''; if(onSidebarToggle) onSidebarToggle(false); }} className="flex items-center gap-3 px-3 py-2.5 rounded-xl text-slate-300 hover:text-white hover:bg-slate-800/40 transition group">
              <Home size={20} className="text-[#ff5536] group-hover:scale-110 transition-transform" />
              <span className="font-semibold">Home</span>
            </a>

            <a href="#scan" onClick={() => { window.location.hash = 'scan'; if(onSidebarToggle) onSidebarToggle(false); }} className="flex items-center gap-3 px-3 py-2.5 rounded-xl text-slate-300 hover:text-white hover:bg-slate-800/40 transition group">
              <Search size={20} className="text-slate-500 group-hover:text-[#ff5536] group-hover:scale-110 transition-transform" />
              <span className="font-semibold">Scan Workspace</span>
            </a>
            
            <a href="#history" onClick={() => { window.location.hash = 'history'; if(onSidebarToggle) onSidebarToggle(false); }} className="flex items-center gap-3 px-3 py-2.5 rounded-xl text-slate-300 hover:text-white hover:bg-slate-800/40 transition group">
              <FileText size={20} className="text-slate-500 group-hover:text-[#ff5536] group-hover:scale-110 transition-transform" />
              <span className="font-medium">Report History</span>
            </a>
            
            <button
              onClick={() => { scrollToSection('#report-download'); if(onSidebarToggle) onSidebarToggle(false); }}
              className="w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-slate-300 hover:text-white hover:bg-slate-800/40 transition group text-left"
            >
              <Download size={20} className="text-slate-500 group-hover:text-[#ff5536] group-hover:scale-110 transition-transform" />
              <span className="font-medium">Download Report</span>
            </button>
          </div>

          {/* Scan Sections */}
          <div className="space-y-2 mb-6">
            <p className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-3 px-3">Scan Sections</p>
            {scanMenuItems.map((item) => (
              <button
                key={item.label}
                onClick={() => { scrollToSection(item.href); if(onSidebarToggle) onSidebarToggle(false); }}
                className="w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-slate-300 hover:text-white hover:bg-slate-800/40 transition group text-left"
              >
                <item.icon size={20} className="text-slate-500 group-hover:text-[#ff5536] group-hover:scale-110 transition-transform" />
                <span className="font-medium">{item.label}</span>
                <ChevronRight size={16} className="ml-auto opacity-0 group-hover:opacity-100 transition-opacity" />
              </button>
            ))}
          </div>

          {/* Bottom Menu */}
          <div className="mt-auto space-y-2 pt-6 border-t border-slate-800/80">
            <a href="#documentation" onClick={(e) => { e.preventDefault(); window.location.hash = 'documentation'; if(onSidebarToggle) onSidebarToggle(false); }} className="flex items-center gap-3 px-3 py-2.5 rounded-xl text-slate-300 hover:text-white hover:bg-slate-800/40 transition group">
              <BookOpen size={20} className="text-slate-500 group-hover:text-[#ff5536] transition-transform" />
              <span className="font-medium">Documentation</span>
            </a>
            <a href="#about" onClick={(e) => { e.preventDefault(); window.location.hash = 'about'; if(onSidebarToggle) onSidebarToggle(false); }} className="flex items-center gap-3 px-3 py-2.5 rounded-xl text-slate-300 hover:text-white hover:bg-slate-800/40 transition group">
              <Info size={20} className="text-slate-500 group-hover:text-[#ff5536] transition-transform" />
              <span className="font-medium">About</span>
            </a>
          </div>
        </nav>
      </aside>

      {/* Overlay for mobile */}
      {sidebarOpen && (
        <div 
          className="fixed inset-0 bg-black/60 z-20 lg:hidden top-[73px]"
          onClick={() => handleSidebarToggle()}
        ></div>
      )}
    </>
  )
}
