import React from 'react';
import { Github, Linkedin, Mail, Globe, Shield, Code, Zap, Users, Heart, ExternalLink } from 'lucide-react';

const About = () => {
  return (
    <div className="min-h-screen bg-[#0b0d13] text-slate-100 p-6 animate-fadeIn">
      <div className="max-w-4xl mx-auto space-y-8">
        
        {/* Header */}
        <div className="text-center pt-8">
          <div className="flex justify-center mb-4">
            <div className="p-4 bg-[#ff5536]/10 rounded-3xl border border-[#ff5536]/25 shadow-[0_0_30px_rgba(255,85,54,0.1)]">
              <Shield className="w-16 h-16 text-[#ff5536]" />
            </div>
          </div>
          <h1 className="text-4xl font-extrabold text-white tracking-tight flex items-center justify-center gap-2">
            <span>WebReconX</span>
            <span className="text-[10px] bg-[#ff5536]/20 text-[#ff5536] font-mono px-2 py-0.5 rounded border border-[#ff5536]/30">v2.0</span>
          </h1>
          <p className="text-sm text-slate-500 font-bold uppercase tracking-wider mt-2">
            Advanced Intelligence Recon & Vulnerability Audit Tool
          </p>
          <p className="text-xs text-slate-500 mt-1">January 2026</p>
        </div>

        {/* Project Description */}
        <div className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 shadow-md hover:border-[#ff5536]/20 transition-all duration-300">
          <h2 className="text-base font-bold text-white mb-4 uppercase tracking-wider flex items-center gap-2">
            <Info className="w-4 h-4 text-[#ff5536]" />
            About the Project
          </h2>
          <p className="text-slate-400 text-xs leading-relaxed mb-3">
            WebReconX integrates automated penetration testing scans with artificial intelligence to deliver high-quality vulnerability reports. Designed to support modern web app configurations, it checks headers, directory logs, firewalls, ports, XSS scripts, and SQL injection payloads in seconds.
          </p>
          <p className="text-slate-400 text-xs leading-relaxed">
            By leveraging Google Gemini AI models, scanned indicators are contextually analyzed to generate predicted attack targets and real remediation fixes, improving security postures across the digital ecosystem.
          </p>
        </div>

        {/* Features */}
        <div className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 shadow-md">
          <h2 className="text-base font-bold text-white mb-5 uppercase tracking-wider flex items-center gap-2">
            <Zap className="w-4 h-4 text-yellow-400" />
            Key Auditing Engines
          </h2>
          <div className="grid md:grid-cols-2 gap-3">
            <FeatureItem 
              icon={<Shield className="w-4 h-4 text-[#ff5536]" />}
              text="Reflected & DOM XSS Scanners"
            />
            <FeatureItem 
              icon={<Shield className="w-4 h-4 text-red-400" />}
              text="Boolean, Error, Time SQLi Audit"
            />
            <FeatureItem 
              icon={<Globe className="w-4 h-4 text-purple-400" />}
              text="Automated Directory Finder"
            />
            <FeatureItem 
              icon={<Shield className="w-4 h-4 text-green-400" />}
              text="Firewall (WAF) Signature Match"
            />
            <FeatureItem 
              icon={<Shield className="w-4 h-4 text-blue-400" />}
              text="HTTP Headers Audit A-F Indexing"
            />
            <FeatureItem 
              icon={<Code className="w-4 h-4 text-yellow-400" />}
              text="Component Technology Analysis"
            />
            <FeatureItem 
              icon={<Zap className="w-4 h-4 text-[#ff5536]" />}
              text="Google Gemini Threat Modeling"
            />
            <FeatureItem 
              icon={<Globe className="w-4 h-4 text-orange-400" />}
              text="Multi-Threaded Port Inspector"
            />
          </div>
        </div>

        {/* Technology Stack */}
        <div className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 shadow-md">
          <h2 className="text-base font-bold text-white mb-5 uppercase tracking-wider flex items-center gap-2">
            <Code className="w-4 h-4 text-[#ff5536]" />
            Technology Stack
          </h2>
          <div className="grid md:grid-cols-2 gap-6">
            <div>
              <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">Frontend Client</h3>
              <ul className="space-y-2 text-slate-350 text-xs">
                <li className="flex items-center gap-2 bg-[#0d0f15]/50 p-2 rounded-lg border border-slate-850">
                  <span className="w-1.5 h-1.5 bg-[#ff5536] rounded-full"></span>
                  React 18 & Vite
                </li>
                <li className="flex items-center gap-2 bg-[#0d0f15]/50 p-2 rounded-lg border border-slate-850">
                  <span className="w-1.5 h-1.5 bg-[#ff5536] rounded-full"></span>
                  Tailwind CSS (V4 styling)
                </li>
                <li className="flex items-center gap-2 bg-[#0d0f15]/50 p-2 rounded-lg border border-slate-850">
                  <span className="w-1.5 h-1.5 bg-[#ff5536] rounded-full"></span>
                  Lucide React Vectors
                </li>
              </ul>
            </div>
            <div>
              <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3">Backend Engine</h3>
              <ul className="space-y-2 text-slate-350 text-xs">
                <li className="flex items-center gap-2 bg-[#0d0f15]/50 p-2 rounded-lg border border-slate-850">
                  <span className="w-1.5 h-1.5 bg-green-500 rounded-full"></span>
                  Python Flask API
                </li>
                <li className="flex items-center gap-2 bg-[#0d0f15]/50 p-2 rounded-lg border border-slate-850">
                  <span className="w-1.5 h-1.5 bg-green-500 rounded-full"></span>
                  Google Gemini AI SDK
                </li>
                <li className="flex items-center gap-2 bg-[#0d0f15]/50 p-2 rounded-lg border border-slate-850">
                  <span className="w-1.5 h-1.5 bg-green-500 rounded-full"></span>
                  BeautifulSoup & Wafw00f Scanners
                </li>
              </ul>
            </div>
          </div>
        </div>

        {/* Author Section */}
        <div className="bg-gradient-to-br from-[#131620] to-[#181c2b] border border-slate-800/80 rounded-2xl p-6 shadow-lg">
          <h2 className="text-base font-bold text-white mb-5 uppercase tracking-wider flex items-center gap-2">
            <Users className="w-4 h-4 text-[#ff5536]" />
            Project Creator
          </h2>
          <div className="flex flex-col md:flex-row items-center gap-6">
            <div className="flex-shrink-0">
              <div className="w-20 h-20 bg-gradient-to-br from-[#ff5536] to-red-600 rounded-2xl flex items-center justify-center shadow-[0_4px_15px_rgba(255,85,54,0.3)] rotate-3 hover:rotate-0 transition duration-300">
                <Users className="w-10 h-10 text-white" />
              </div>
            </div>
            <div className="flex-1 text-center md:text-left space-y-2">
              <h3 className="text-xl font-bold text-slate-100">Soundhareshwaran S.R</h3>
              <p className="text-slate-400 text-xs font-semibold">Ethical Hacker, Full Stack Developer & IoT Systems Creator</p>
              <p className="text-slate-400 text-xs leading-relaxed pt-1">
                A college mini project focused on creating open source utility tools that empower developers to secure their web interfaces against common OWASP Top 10 vulnerabilities.
              </p>
              
              {/* Social Links */}
              <div className="flex flex-wrap gap-2.5 pt-3 justify-center md:justify-start">
                <SocialLink 
                  href="https://github.com/eshwargit2" 
                  icon={<Github className="w-4 h-4" />}
                  label="GitHub"
                  color="hover:bg-slate-800"
                />
                <SocialLink 
                  href="https://in.linkedin.com/in/soundhareshwaran-s-r-85a1012a7" 
                  icon={<Linkedin className="w-4 h-4" />}
                  label="LinkedIn"
                  color="hover:bg-blue-900"
                />
                <SocialLink 
                  href="mailto:msselectronic57@gmail.com" 
                  icon={<Mail className="w-4 h-4" />}
                  label="Email"
                  color="hover:bg-red-950"
                />
                <SocialLink 
                  href="https://www.soundharesh.me" 
                  icon={<Globe className="w-4 h-4" />}
                  label="Website"
                  color="hover:bg-purple-950"
                />
              </div>
            </div>
          </div>
        </div>

        {/* GitHub Repository */}
        <div className="bg-[#131620] border border-slate-800/80 rounded-2xl p-6 shadow-md">
          <h2 className="text-base font-bold text-white mb-4 uppercase tracking-wider flex items-center gap-2">
            <Github className="w-4 h-4 text-[#ff5536]" />
            GitHub Repository
          </h2>
          <p className="text-slate-400 text-xs mb-5 leading-relaxed">
            Fork, star, or submit pull request tickets for WebReconX directly on our main GitHub community repository.
          </p>
          <a 
            href="https://github.com/eshwargit2/WebReconX_Tool" 
            target="_blank" 
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 px-5 py-3 bg-slate-900 hover:bg-[#ff5536]/15 hover:border-[#ff5536] border border-slate-850 rounded-xl transition duration-300 group font-bold text-xs cursor-pointer text-white"
          >
            <Github className="w-4 h-4" />
            <span>View Source on GitHub</span>
            <ExternalLink className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
          </a>
        </div>

        {/* Educational Purpose */}
        <div className="bg-yellow-500/5 border border-yellow-500/20 rounded-2xl p-6 shadow-md">
          <h2 className="text-sm font-bold text-yellow-400 mb-2 uppercase tracking-wide flex items-center gap-2">
            ⚠️ Authorized Audit Policy Advisory
          </h2>
          <p className="text-slate-400 text-xs leading-relaxed">
            This system must be utilized for <strong>educational testing purposes only</strong>. Run tests strictly on domains you own or have explicit written diagnostic authorization to audit.
          </p>
        </div>

        {/* License */}
        <div className="text-center text-slate-600 py-6 border-t border-slate-800/50">
          <p className="text-xs">© 2026 WebReconX Security. MIT License. Created with <Heart className="w-3.5 h-3.5 inline text-red-500" /> for developers.</p>
        </div>
      </div>
    </div>
  );
};

// Helper Components
const FeatureItem = ({ icon, text }) => (
  <div className="flex items-center gap-3 p-3 bg-[#0d0f15]/50 rounded-xl border border-slate-850 text-xs font-semibold">
    {icon}
    <span className="text-slate-300">{text}</span>
  </div>
);

const SocialLink = ({ href, icon, label, color }) => (
  <a
    href={href}
    target="_blank"
    rel="noopener noreferrer"
    className={`flex items-center gap-2 px-4 py-2 bg-slate-900 border border-slate-850 rounded-xl transition group text-slate-300 hover:text-white ${color}`}
  >
    {icon}
    <span className="text-xs font-bold">{label}</span>
    <ExternalLink className="w-3 h-3 opacity-0 group-hover:opacity-100 transition" />
  </a>
);

const Info = ({ className }) => (
  <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
  </svg>
);

export default About;
