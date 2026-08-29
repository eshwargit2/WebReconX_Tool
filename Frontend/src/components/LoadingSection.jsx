import { Loader2, Shield, Search, Globe, Lock, Bug, Database, FileText, FolderOpen, ShieldCheck } from "lucide-react"

export default function LoadingSection({ isLoading, currentOperation = "Initializing scan...", progress = 0, selectedTests = null }) {
  if (!isLoading) return null

  const allScanSteps = [
    { icon: Globe, label: "Resolving hostname", id: 'hostname', weight: 8, testKey: null },
    { icon: FileText, label: "Performing Domain lookup", id: 'whois', weight: 8, testKey: 'whois' },
    { icon: Search, label: "Scanning open ports", id: 'ports', weight: 20, testKey: 'ports' },
    { icon: Shield, label: "Detecting WAF protection", id: 'waf', weight: 12, testKey: 'waf' },
    { icon: Lock, label: "Detecting technologies", id: 'tech', weight: 12, testKey: 'tech' },
    { icon: Bug, label: "Testing XSS vulnerabilities", id: 'xss', weight: 15, testKey: 'xss' },
    { icon: Database, label: "Testing SQL injection", id: 'sqli', weight: 12, testKey: 'sqli' },
    { icon: FolderOpen, label: "Scanning hidden directories", id: 'directory', weight: 10, testKey: 'directory' },
    { icon: ShieldCheck, label: "Analyzing security headers", id: 'security_headers', weight: 8, testKey: 'security_headers' },
    { icon: Shield, label: "Generating AI security report", id: 'ai', weight: 13, testKey: 'ai_analysis', isAI: true },
  ]

  // Filter steps based on selected tests
  const scanSteps = selectedTests 
    ? allScanSteps.filter(step => !step.testKey || selectedTests[step.testKey] === true)
    : allScanSteps;

  // Calculate total weight of active steps
  const totalWeight = scanSteps.reduce((sum, step) => sum + step.weight, 0);

  // Calculate progress based on current operation
  const calculateProgress = () => {
    if (progress > 0 && progress <= 100) return progress;
    
    let completedWeight = 0;
    const currentStepIndex = scanSteps.findIndex(s => 
      currentOperation.toLowerCase().includes(s.label.toLowerCase())
    );
    
    if (currentStepIndex === -1) return 5;
    
    for (let i = 0; i < currentStepIndex; i++) {
      completedWeight += scanSteps[i].weight;
    }
    
    completedWeight += scanSteps[currentStepIndex].weight / 2;
    
    return Math.min(Math.round((completedWeight / totalWeight) * 100), 95);
  };

  const isStepCompleted = (label) => {
    const stepIndex = scanSteps.findIndex(s => s.label === label);
    const currentIndex = scanSteps.findIndex(s => 
      currentOperation.toLowerCase().includes(s.label.toLowerCase())
    );
    return currentIndex > stepIndex;
  };

  const currentProgress = calculateProgress();

  return (
    <div className="fixed inset-0 bg-[#0d0f15]/95 backdrop-blur-md z-50 flex items-center justify-center p-4">
      <div className="max-w-md w-full max-h-[90vh] overflow-hidden flex flex-col">
        <div className="rounded-2xl bg-[#131620] border border-slate-850 shadow-2xl overflow-y-auto">
          <div className="p-8">
            {/* Animated Logo/Icon */}
            <div className="flex justify-center mb-8">
              <div className="relative">
                <Loader2 size={64} className="text-[#ff5536] animate-spin" />
                <div className="absolute inset-0 flex items-center justify-center">
                  <Shield size={28} className="text-[#ff5536]/80 animate-pulse" />
                </div>
              </div>
            </div>

            {/* Title */}
            <h2 className="text-xl font-bold text-white text-center mb-2">
              Analyzing Website Security
            </h2>
            <p className="text-xs text-slate-400 text-center mb-5 tracking-wide">
              {currentOperation}
            </p>

            {/* Progress Bar with Percentage */}
            <div className="mb-6">
              <div className="flex justify-between items-center mb-2">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Overall Progress</span>
                <span className="text-sm font-bold text-[#ff5536]">{Math.round(currentProgress)}%</span>
              </div>
              <div className="h-1.5 bg-slate-850 rounded-full overflow-hidden">
                <div 
                  className="h-full bg-gradient-to-r from-[#ff5536] via-[#ff6b50] to-[#ff5536] rounded-full transition-all duration-500 ease-out relative"
                  style={{ width: `${currentProgress}%` }}
                >
                  <div className="absolute inset-0 bg-white/10 animate-pulse"></div>
                </div>
              </div>
            </div>

            {/* Progress Steps - Scrollable */}
            <div className="space-y-2 mb-6 max-h-60 overflow-y-auto pr-1">
              {scanSteps.map((step, idx) => {
                const IconComponent = step.icon
                const isActive = currentOperation.toLowerCase().includes(step.label.toLowerCase())
                const isCompleted = isStepCompleted(step.label)
                
                return (
                  <div
                    key={idx}
                    className={`flex items-center gap-3 p-3 rounded-xl border transition-all duration-300 ${
                      isActive ? 'bg-[#ff5536]/10 border-[#ff5536]/30' : 
                      isCompleted ? 'bg-green-500/5 border-green-500/20' :
                      'bg-[#0d0f15]/40 border-slate-900'
                    }`}
                  >
                    <div className={`p-1.5 rounded-lg ${
                      isActive ? 'bg-[#ff5536]/20' : 
                      isCompleted ? 'bg-green-500/20' :
                      'bg-slate-900/60'
                    }`}>
                      <IconComponent size={16} className={
                        isActive ? 'text-[#ff5536] animate-pulse' : 
                        isCompleted ? 'text-green-400' :
                        'text-slate-650'
                      } />
                    </div>
                    <div className="flex-1">
                      <span className={`text-xs block ${
                        isActive ? 'text-white font-bold' : 
                        isCompleted ? 'text-green-400/80 font-medium' :
                        'text-slate-500'
                      }`}>
                        {step.label}
                      </span>
                      {isActive && step.isAI && (
                        <span className="text-[10px] text-[#ff5536] block mt-0.5 animate-pulse font-mono">
                          Invoking Google Gemini AI Models...
                        </span>
                      )}
                    </div>
                    {isActive && (
                      <Loader2 size={14} className="text-[#ff5536] animate-spin" />
                    )}
                    {isCompleted && (
                      <span className="text-green-400 text-xs font-bold">✓</span>
                    )}
                  </div>
                )
              })}
            </div>

            {/* Status Message */}
            <div className="text-center pt-2">
              <div className="flex items-center justify-center gap-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wider">
                <span className="animate-pulse text-[#ff5536]">●</span>
                <span>Security audit executing</span>
              </div>
              {currentOperation.toLowerCase().includes('ai') && (
                <div className="mt-3.5 p-3.5 bg-[#ff5536]/5 border border-[#ff5536]/25 rounded-xl">
                  <p className="text-[11px] text-[#ff5536] font-medium flex items-center justify-center gap-2 leading-relaxed">
                    <Loader2 size={12} className="animate-spin" />
                    Analyzing scan metadata. Estimating attack scenarios...
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
