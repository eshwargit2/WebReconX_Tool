"use client"

import { useState, useEffect } from "react"
import Header from "./components/Header"
import HeroSection from "./components/HeroSection"
import SearchSection from "./components/SearchSection"
import Dashboard from "./components/Dashboard"
import LoadingSection from "./components/LoadingSection"
import XSSVulnerability from "./components/XSSVulnerability"
import SQLInjection from "./components/SQLInjection"
import SQLInjectionTester from "./components/SQLInjectionTester"
import ScanOptionsModal from "./components/ScanOptionsModal"
import WhoisInfo from "./components/WhoisInfo"
import DirectoryScan from "./components/DirectoryScan"
import Documentation from "./components/Documentation"
import About from "./components/About"
import SecurityHeaders from "./components/SecurityHeaders"
import ReportDownload from "./components/ReportDownload"
import ReportHistory from "./components/ReportHistory"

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

  // Triggered when "Show me the demo" is clicked:
  // runs a simulated scan with realistic vulnerability details
  const handleRunDemo = async () => {
    setLoading(true)
    setError(null)
    setAnalyzed(false)
    setScanProgress(0)
    
    const demoTests = {
      whois: true,
      ports: true,
      waf: true,
      tech: true,
      xss: true,
      sqli: true,
      directory: true,
      security_headers: true,
      ai_analysis: true
    }
    setSelectedTests(demoTests)

    const steps = [
      { name: 'Resolving hostname', duration: 400 },
      { name: 'Performing Domain lookup', duration: 500 },
      { name: 'Scanning open ports', duration: 700 },
      { name: 'Detecting WAF protection', duration: 400 },
      { name: 'Detecting technologies', duration: 400 },
      { name: 'Testing XSS vulnerabilities', duration: 700 },
      { name: 'Testing SQL injection', duration: 700 },
      { name: 'Scanning hidden directories', duration: 400 },
      { name: 'Analyzing security headers', duration: 400 },
      { name: 'Generating AI security report', duration: 1200 },
    ];

    const totalSteps = steps.length;
    let currentStep = 0;

    for (const step of steps) {
      setCurrentOperation(step.name)
      setScanProgress(Math.round((currentStep / totalSteps) * 100))
      await new Promise(resolve => setTimeout(resolve, step.duration))
      currentStep++
    }

    // High fidelity mockup scan result payload matching backend output format
    const mockData = {
      url: "http://testphp.vulnweb.com/listproducts.php?cat=1",
      ip_address: "44.228.249.3",
      hostname: "testphp.vulnweb.com",
      scan_date: new Date().toLocaleDateString() + " " + new Date().toLocaleTimeString(),
      total_open_ports: 2,
      open_ports: [
        { port: 80, state: "open", service: "http", service_name: "HTTP", version: "nginx/1.19.0", product: "nginx" },
        { port: 443, state: "open", service: "https", service_name: "HTTPS", version: "nginx/1.19.0", product: "nginx" }
      ],
      waf: {
        detected: false,
        name: "None detected",
        full_name: "None",
        confidence: "Low",
        method: "No blocking response headers"
      },
      technologies: {
        "Frontend": ["HTML5", "jQuery 1.12.4"],
        "CSS Framework": ["None"],
        "JS Framework": ["None"],
        "Backend": ["PHP 7.4.3", "MySQL"],
        "Server": ["nginx 1.19.0", "Ubuntu Linux"]
      },
      whois: {
        success: true,
        domain: "vulnweb.com",
        registrar: "SafeNames Ltd.",
        creation_date: "2000-05-18",
        expiration_date: "2027-05-18",
        updated_date: "2025-04-12",
        registrant_org: "Acunetix Ltd."
      },
      security_headers: {
        total_score: 10,
        max_score: 80,
        security_grade: "F",
        headers_found: [
          { name: "Server", value: "nginx/1.19.0" }
        ],
        headers_missing: [
          { name: "Content-Security-Policy", risk: "High", description: "Protects against XSS attacks" },
          { name: "Strict-Transport-Security", risk: "Medium", description: "Enforces SSL/TLS connection" },
          { name: "X-Frame-Options", risk: "Medium", description: "Protects against clickjacking" },
          { name: "X-Content-Type-Options", risk: "Low", description: "Prevents mime-sniffing" }
        ]
      },
      directory_scan: {
        total_directories: 3,
        directories: [
          { path: "/admin/", status: 200, size: 2314, category: "admin" },
          { path: "/config.php", status: 200, size: 456, category: "config" },
          { path: "/api/v1/", status: 200, size: 1024, category: "api" }
        ],
        categories: {
          admin: [{ path: "/admin/", status: 200, size: 2314, category: "admin" }],
          config: [{ path: "/config.php", status: 200, size: 456, category: "config" }],
          api: [{ path: "/api/v1/", status: 200, size: 1024, category: "api" }]
        }
      },
      xss_scan: {
        vulnerable: true,
        total_vulnerabilities: 1,
        vulnerabilities: [
          {
            parameter: "cat",
            payload: "<script>alert('XSS')</script>",
            type: "Reflected XSS",
            url: "http://testphp.vulnweb.com/listproducts.php?cat=%3Cscript%3Ealert%28%27XSS%27%29%3C/script%3E"
          }
        ]
      },
      sqli_scan: {
        vulnerable: true,
        total_vulnerabilities: 2,
        vulnerabilities: [
          {
            parameter: "cat",
            payload: "1' OR 1=1 -- -",
            type: "Error-based SQLi",
            evidence: "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
          },
          {
            parameter: "cat",
            payload: "1 AND SLEEP(5)",
            type: "Time-based SQLi",
            evidence: "Server response delayed by 5.02 seconds"
          }
        ]
      },
      ai_analysis: {
        risk_score: 92,
        risk_level: "Critical",
        risk_summary: "The target website exposes critical flaws. SQL Injection vulnerabilities allow full database takeover. XSS exposes user sessions. Missing security headers lower client protection.",
        most_likely_attacks: [
          { attack_type: "Database Takeover", probability: "High", reason: "SQL injection found in param 'cat'." },
          { attack_type: "Session Hijacking", probability: "High", reason: "Reflected XSS script triggers execution." },
          { attack_type: "Clickjacking / Phishing", probability: "Medium", reason: "X-Frame-Options header is missing." }
        ]
      }
    }

    setScanProgress(100)
    setAnalysisData(mockData)
    setAnalyzed(true)
    setLoading(false)
    setCurrentOperation('')
  }

  const handleOpenSavedReport = (savedAnalysisResult, savedSelectedTests) => {
    setAnalysisData(savedAnalysisResult)
    setSelectedTests(savedSelectedTests)
    setAnalyzed(true)
    setError(null)
    setCurrentPage('home')
    window.location.hash = ''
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
      <Header onSidebarToggle={setSidebarOpen} sidebarOpen={sidebarOpen} />
      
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
      ) : (
        /* Main content with sidebar offset */
        <main className={`transition-all duration-300 px-4 py-8 ${sidebarOpen ? 'lg:ml-64' : 'lg:ml-0'}`}>
          <div className="container mx-auto max-w-7xl">
            
            {/* Show HeroSection landing page as home view when not actively showing scan results */}
            {!analyzed && !loading && (
              <HeroSection 
                onStartScan={() => {
                  const element = document.getElementById("search-box-section");
                  if (element) {
                    element.scrollIntoView({ behavior: 'smooth' });
                  }
                }}
                onShowDemo={handleRunDemo}
              />
            )}

            <div id="search-box-section" className="scroll-mt-24 pt-4">
              <SearchSection 
                onAnalyze={handleAnalyze} 
                loading={loading}
              />
            </div>
          
            {error && (
              <div className="mb-8 p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 animate-fadeIn">
                <p className="font-semibold">Error:</p>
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
                    <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                      <span className="text-[#ff5536]">🛡️</span>
                      Security Configuration
                    </h2>
                    <SecurityHeaders headersData={analysisData.security_headers} />
                  </div>
                )}
                
                {/* Reconnaissance & Information Gathering Section */}
                {selectedTests?.directory && analysisData.directory_scan && (
                  <div id="endpoint-discovery" className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 mb-8 scroll-mt-24 shadow-md">
                    <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                      <span className="text-[#ff5536]">🔍</span>
                      Reconnaissance & Endpoint Discovery
                    </h2>
                    <DirectoryScan directoryData={analysisData.directory_scan} />
                  </div>
                )}
                
                {/* Vulnerabilities Section */}
                {((selectedTests?.xss && analysisData.xss_scan) || (selectedTests?.sqli && analysisData.sqli_scan)) && (
                  <div id="vulnerabilities" className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 mb-8 scroll-mt-24 shadow-md">
                    <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                      <span className="text-[#ff5536]">⚡</span>
                      Vulnerability Assessment
                    </h2>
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
                  <h2 className="text-2xl font-bold text-white mb-4 text-center flex items-center justify-center gap-2">
                    <span className="text-[#ff5536]">📥</span>
                    Export Report
                  </h2>
                  <ReportDownload analysisData={analysisData} selectedTests={selectedTests} />
                </div>
              </div>
            )}
          </div>
        </main>
      )}
    </div>
  )
}

export default App
