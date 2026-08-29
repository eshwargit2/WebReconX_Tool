"use client"

import { useState, useEffect } from "react"
import Header from "./components/Header"
import HeroSection from "./components/HeroSection"
import FeaturesGrid from "./components/FeaturesGrid"
import SearchSection from "./components/SearchSection"
import Dashboard from "./components/Dashboard"
import LoadingSection from "./components/LoadingSection"
import XSSVulnerability from "./components/XSSVulnerability"
import SQLInjection from "./components/SQLInjection"
import ScanOptionsModal from "./components/ScanOptionsModal"
import WhoisInfo from "./components/WhoisInfo"
import DirectoryScan from "./components/DirectoryScan"
import Documentation from "./components/Documentation"
import About from "./components/About"
import SecurityHeaders from "./components/SecurityHeaders"
import ReportDownload from "./components/ReportDownload"
import ReportHistory from "./components/ReportHistory"

import { Shield, FolderOpen, Bug, Download, Search as SearchIcon } from "lucide-react"
import { analyzeWebsite } from "./services/api"

function App() {
  const [analyzed, setAnalyzed] = useState(false)
  const [loading, setLoading] = useState(false)
  const [currentOperation, setCurrentOperation] = useState('')
  const [scanProgress, setScanProgress] = useState(0)
  const [analysisData, setAnalysisData] = useState(null)
  const [error, setError] = useState(null)
  const [showModal, setShowModal] = useState(false)
  const [pendingUrl, setPendingUrl] = useState('')
  const [selectedTests, setSelectedTests] = useState(null)
  const [sidebarOpen, setSidebarOpen] = useState(false) // default sidebar closed for clean landing page
  const [currentPage, setCurrentPage] = useState('home')

  // Handle hash changes for navigation
  useEffect(() => {
    const handleHashChange = () => {
      const hash = window.location.hash.slice(1)
      if (hash === 'documentation' || hash === 'docs') {
        setCurrentPage('documentation')
      } else if (hash === 'about') {
        setCurrentPage('about')
      } else if (hash === 'history') {
        setCurrentPage('history')
      } else if (hash === 'scan') {
        setCurrentPage('scan')
      } else {
        setCurrentPage('home')
      }
    }

    handleHashChange()
    window.addEventListener('hashchange', handleHashChange)
    return () => window.removeEventListener('hashchange', handleHashChange)
  }, [])


  const handleAnalyze = async (url) => {
    setPendingUrl(url)
    setShowModal(true)
  }

  const handleConfirmScan = async (selectedTestsFromModal) => {
    setShowModal(false)
    setLoading(true)
    setError(null)
    setAnalyzed(false)
    setScanProgress(0)
    setSelectedTests(selectedTestsFromModal)

    const url = pendingUrl

    try {
      // Calculate total steps based on selected tests
      const steps = [
        { name: 'Resolving hostname', duration: 500, condition: true },
        { name: 'Performing Domain lookup', duration: 800, condition: selectedTestsFromModal.whois },
        { name: 'Scanning open ports', duration: 1500, condition: selectedTestsFromModal.ports },
        { name: 'Detecting WAF protection', duration: 800, condition: selectedTestsFromModal.waf },
        { name: 'Detecting technologies', duration: 800, condition: selectedTestsFromModal.tech },
        { name: 'Testing XSS vulnerabilities', duration: 1000, condition: selectedTestsFromModal.xss },
        { name: 'Testing SQL injection', duration: 1000, condition: selectedTestsFromModal.sqli },
        { name: 'Scanning hidden directories', duration: 800, condition: selectedTestsFromModal.directory },
        { name: 'Analyzing security headers', duration: 600, condition: selectedTestsFromModal.security_headers },
        { name: 'Generating AI security report', duration: 2000, condition: selectedTestsFromModal.ai_analysis !== false },
      ].filter(step => step.condition);

      const totalSteps = steps.length;
      let currentStep = 0;

      // Update progress for each step
      for (const step of steps) {
        setCurrentOperation(step.name)
        setScanProgress(Math.round((currentStep / totalSteps) * 100))
        await new Promise(resolve => setTimeout(resolve, step.duration))
        currentStep++
      }

      setScanProgress(95)

      const data = await analyzeWebsite(url, selectedTestsFromModal)

      setScanProgress(100)
      setAnalysisData(data)
      setAnalyzed(true)
    } catch (err) {
      setError(err.message || 'Failed to analyze website. Please check if the backend server is running.')
      console.error('Analysis error:', err)
    } finally {
      setLoading(false)
      setCurrentOperation('')
      setScanProgress(0)
    }
  }

  const handleOpenSavedReport = (savedAnalysisResult, savedSelectedTests) => {
    setAnalysisData(savedAnalysisResult)
    setSelectedTests(savedSelectedTests)
    setAnalyzed(true)
    setError(null)
    setCurrentPage('scan')
    window.location.hash = 'scan'
  }

  return (
    <div className="min-h-screen bg-[#0b0d13] text-slate-100 selection:bg-[#ff5536] selection:text-white">
      <LoadingSection
        isLoading={loading}
        currentOperation={currentOperation}
        selectedTests={selectedTests}
      />
      <ScanOptionsModal
        isOpen={showModal}
        progress={scanProgress}
        onClose={() => setShowModal(false)}
        onConfirm={handleConfirmScan}
        url={pendingUrl}
      />
      <Header onSidebarToggle={setSidebarOpen} sidebarOpen={sidebarOpen} currentPage={currentPage} />

      {/* Conditional rendering based on current page */}
      {currentPage === 'documentation' ? (
        <main className={`transition-all duration-300 ${sidebarOpen ? 'lg:ml-64' : 'lg:ml-0'}`}>
          <Documentation />
        </main>
      ) : currentPage === 'about' ? (
        <main className={`transition-all duration-300 ${sidebarOpen ? 'lg:ml-64' : 'lg:ml-0'}`}>
          <About />
        </main>
      ) : currentPage === 'history' ? (
        <main className={`transition-all duration-300 ${sidebarOpen ? 'lg:ml-64' : 'lg:ml-0'}`}>
          <ReportHistory onOpenReport={handleOpenSavedReport} />
        </main>
      ) : currentPage === 'scan' ? (
        <main className={`transition-all duration-300 px-4 py-8 ${sidebarOpen ? 'lg:ml-64' : 'lg:ml-0'}`}>
          <div className="container mx-auto max-w-7xl">

            {/* Dedicated search box view */}
            <div id="search-box-section" className="scroll-mt-24 pt-4 mb-8">
              <SearchSection
                onAnalyze={handleAnalyze}
                loading={loading}
              />
            </div>

            {error && (
              <div className="mb-8 p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 animate-fadeIn text-xs font-semibold">
                <p className="font-bold uppercase tracking-wider text-red-500 mb-1">Audit Failure Alert</p>
                <p>{error}</p>
              </div>
            )}

            {analyzed && !loading && analysisData && (
              <div className="space-y-8 animate-fadeIn">
                {/* Domain Information Section */}
                {selectedTests?.whois && analysisData.whois && analysisData.whois.success && (
                  <div id="domain-info" className="scroll-mt-24">
                    <WhoisInfo whoisData={analysisData.whois} />
                  </div>
                )}

                {/* Website Overview & Technology Stack Section */}
                <div id="website-overview" className="scroll-mt-24">
                  <Dashboard data={analysisData} selectedTests={selectedTests} />
                </div>

                {/* Security Configuration Section */}
                {selectedTests?.security_headers && analysisData.security_headers && (
                  <div id="security-config" className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 mb-8 scroll-mt-24 shadow-md">
                    <div className="flex items-center gap-3 mb-6 border-b border-slate-800 pb-4">
                      <div className="p-2 bg-[#ff5536]/10 rounded-xl border border-[#ff5536]/20">
                        <Shield className="w-5 h-5 text-[#ff5536]" />
                      </div>
                      <div>
                        <h2 className="text-sm font-bold text-white uppercase tracking-wider">Security Configuration</h2>
                        <p className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold mt-0.5 font-mono">HTTP Headers Policy Analysis</p>
                      </div>
                    </div>
                    <SecurityHeaders headersData={analysisData.security_headers} />
                  </div>
                )}

                {/* Reconnaissance & Information Gathering Section */}
                {selectedTests?.directory && analysisData.directory_scan && (
                  <div id="endpoint-discovery" className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 mb-8 scroll-mt-24 shadow-md">
                    <div className="flex items-center gap-3 mb-6 border-b border-slate-800 pb-4">
                      <div className="p-2 bg-[#ff5536]/10 rounded-xl border border-[#ff5536]/20">
                        <FolderOpen className="w-5 h-5 text-[#ff5536]" />
                      </div>
                      <div>
                        <h2 className="text-sm font-bold text-white uppercase tracking-wider">Reconnaissance & Endpoint Discovery</h2>
                        <p className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold mt-0.5 font-mono">Exposed folder path matches</p>
                      </div>
                    </div>
                    <DirectoryScan directoryData={analysisData.directory_scan} />
                  </div>
                )}

                {/* Vulnerabilities Section */}
                {((selectedTests?.xss && analysisData.xss_scan) || (selectedTests?.sqli && analysisData.sqli_scan)) && (
                  <div id="vulnerabilities" className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 mb-8 scroll-mt-24 shadow-md">
                    <div className="flex items-center gap-3 mb-6 border-b border-slate-800 pb-4">
                      <div className="p-2 bg-red-500/10 rounded-xl border border-red-500/20">
                        <Bug className="w-5 h-5 text-red-400" />
                      </div>
                      <div>
                        <h2 className="text-sm font-bold text-white uppercase tracking-wider">Vulnerability Assessment</h2>
                        <p className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold mt-0.5 font-mono">SQL Injection & XSS exploitation checks</p>
                      </div>
                    </div>
                    {selectedTests?.xss && analysisData.xss_scan && (
                      <XSSVulnerability xssData={analysisData.xss_scan} />
                    )}
                    {selectedTests?.sqli && analysisData.sqli_scan && (
                      <SQLInjection sqliData={analysisData.sqli_scan} />
                    )}
                  </div>
                )}

                {/* Report Download Section */}
                <div id="report-download" className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 mb-8 shadow-md">
                  <div className="flex items-center gap-3 mb-6 border-b border-slate-800 pb-4">
                    <div className="p-2 bg-[#ff5536]/10 rounded-xl border border-[#ff5536]/20">
                      <Download className="w-5 h-5 text-[#ff5536]" />
                    </div>
                    <div>
                      <h2 className="text-sm font-bold text-white uppercase tracking-wider">Export Report</h2>
                      <p className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold mt-0.5 font-mono">Audit artifact compilation</p>
                    </div>
                  </div>
                  <ReportDownload analysisData={analysisData} selectedTests={selectedTests} />
                </div>
              </div>
            )}
          </div>
        </main>
      ) : (
        /* Home page */
        <main className={`transition-all duration-300 ${sidebarOpen ? 'lg:ml-64' : 'lg:ml-0'}`}>
          <HeroSection
            onStartScan={() => {
              setCurrentPage('scan');
              window.location.hash = 'scan';
            }}
          />
          <FeaturesGrid />
        </main>
      )}
    </div>
  )
}

export default App
