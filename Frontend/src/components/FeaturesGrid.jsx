import React, { useState } from "react";
import { Database, Bug, Search, Shield, FolderOpen, ShieldCheck, Globe, Layers, Cpu } from "lucide-react";

const scannerEngines = [
  {
    icon: Database,
    title: "SQL Injection Auditing",
    subtitle: "Payload Injection Engine",
    description: "Detects SQL Injection vulnerabilities using Union-based, Error-based, Time-based, and Boolean testing techniques across all parameters.",
    color: "#f87171", // red
    badge: "SQLI AUDIT",
    stat: "98%",
    statLabel: "Detection Rate",
    tags: ["Union-Based", "Error-Based", "Boolean"]
  },
  {
    icon: Bug,
    title: "Cross-Site Scripting (XSS)",
    subtitle: "Script Injection Probe",
    description: "Automates Reflected and DOM-based XSS payload injections through form handlers and query variables to check execution boundaries.",
    color: "#fb923c", // orange
    badge: "XSS PROBE",
    stat: "95%",
    statLabel: "Coverage Depth",
    tags: ["Reflected", "DOM-Based", "Form Fuzzing"]
  },
  {
    icon: Search,
    title: "Multi-Thread Port Scanner",
    subtitle: "Network Reconnaissance",
    description: "Inspects 80+ standard server ports concurrently using banner grabbing to extract active service protocols and software versions.",
    color: "#60a5fa", // blue
    badge: "PORT SCAN",
    stat: "80+",
    statLabel: "Standard Ports",
    tags: ["Banner Grab", "Concurrent", "Protocol ID"]
  },
  {
    icon: Shield,
    title: "WAF & Firewall Detection",
    subtitle: "Defense Fingerprinting",
    description: "Identifies 30+ Web Application Firewall signatures including Cloudflare, AWS WAF, and Akamai through behavioral response analysis.",
    color: "#4ade80", // green
    badge: "WAF PROBE",
    stat: "30+",
    statLabel: "Signatures",
    tags: ["Cloudflare", "AWS WAF", "Akamai"]
  },
  {
    icon: FolderOpen,
    title: "Directory & Path Crawler",
    subtitle: "Endpoint Discovery",
    description: "Performs crawler discoveries via robots.txt, sitemaps, extracted JavaScript endpoints, and targeted wordlist fuzzing checks.",
    color: "#ff5536", // coral
    badge: "PATH CRAWLER",
    stat: "1K+",
    statLabel: "Target Paths",
    tags: ["robots.txt", "Sitemaps", "JS Endpoints"]
  },
  {
    icon: ShieldCheck,
    title: "HTTP Security Headers",
    subtitle: "Policy Compliance",
    description: "Evaluates 8 critical security headers (CSP, HSTS, X-Frame-Options, XSS-Protection) and applies an A–F grading index with fixes.",
    color: "#facc15", // yellow
    badge: "HEADER AUDIT",
    stat: "A–F",
    statLabel: "Grading Scale",
    tags: ["CSP", "HSTS", "X-Frame-Options"]
  },
  {
    icon: Globe,
    title: "Domain & DNS Intelligence",
    subtitle: "Whois Reconnaissance",
    description: "Extracts registrar data, nameservers, IP geolocations, ASN numbers, and domain expiration timestamps with network graphs.",
    color: "#2dd4bf", // teal
    badge: "WHOIS RECON",
    stat: "DNS",
    statLabel: "IP & ASN Map",
    tags: ["Registrar", "Nameservers", "GeoIP"]
  },
  {
    icon: Layers,
    title: "Technology Stack Profiler",
    subtitle: "Framework Detection",
    description: "Identifies underlying server technologies, CMS platforms, backend runtimes, web frameworks, and JavaScript dependencies.",
    color: "#818cf8", // indigo
    badge: "TECH STACK",
    stat: "50+",
    statLabel: "Frameworks",
    tags: ["Server ID", "CMS", "Libraries"]
  },
  {
    icon: Cpu,
    title: "Gemini AI Threat Modeling",
    subtitle: "LLM Security Intelligence",
    description: "Leverages Google Gemini AI to analyze raw diagnostic records, mapping predicted attack vectors with code-level remediation steps.",
    color: "#c084fc", // purple
    badge: "AI POWERED",
    stat: "LLM",
    statLabel: "AI Intelligence",
    tags: ["Gemini 1.5", "Attack Chains", "Code Fixes"]
  }
];

function EngineCard({ engine }) {
  const [hovered, setHovered] = useState(false);
  const Icon = engine.icon;

  return (
    <div
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      className="relative rounded-2xl overflow-hidden bg-[#111420]/90 backdrop-blur-sm border border-slate-800 transition-all duration-300 flex flex-col justify-between p-6 hover:-translate-y-1.5 h-full group"
      style={{
        boxShadow: hovered
          ? `0 16px 40px -10px ${engine.color}25, 0 0 0 1px ${engine.color}35`
          : "0 4px 20px rgba(0,0,0,0.35), 0 0 0 1px rgba(255,255,255,0.04)"
      }}
    >
      {/* Top Accent Color Line */}
      <div
        className="absolute top-0 left-0 right-0 h-[2px] transition-opacity duration-300"
        style={{
          background: `linear-gradient(90deg, transparent, ${engine.color}, transparent)`,
          opacity: hovered ? 1 : 0.4
        }}
      />

      {/* Glow highlight */}
      <div
        className="absolute -top-10 -right-10 w-32 h-32 rounded-full blur-2xl pointer-events-none transition-opacity duration-300"
        style={{
          backgroundColor: engine.color,
          opacity: hovered ? 0.12 : 0.02
        }}
      />

      {/* Card Content Top */}
      <div>
        {/* Icon & Badge Header */}
        <div className="flex items-start justify-between gap-2 mb-4">
          <div
            className="w-11 h-11 rounded-xl flex items-center justify-center flex-shrink-0 transition-transform duration-300 group-hover:scale-105"
            style={{
              background: `${engine.color}15`,
              border: `1px solid ${engine.color}30`
            }}
          >
            <Icon size={20} style={{ color: engine.color }} />
          </div>

          <span
            className="text-[9px] font-black uppercase tracking-widest px-2.5 py-1 rounded-lg"
            style={{
              color: engine.color,
              background: `${engine.color}12`,
              border: `1px solid ${engine.color}25`
            }}
          >
            {engine.badge}
          </span>
        </div>

        {/* Subtitle & Title */}
        <p className="text-[10px] uppercase tracking-widest font-bold text-slate-500 mb-1">
          {engine.subtitle}
        </p>
        <h3 className="text-white font-extrabold text-base tracking-tight mb-2.5">
          {engine.title}
        </h3>

        {/* Description */}
        <p className="text-slate-400 text-xs leading-relaxed group-hover:text-slate-300 transition-colors duration-200">
          {engine.description}
        </p>

        {/* Tech tags */}
        <div className="flex flex-wrap gap-1.5 mt-4">
          {engine.tags.map((tag, i) => (
            <span
              key={i}
              className="text-[9px] font-semibold text-slate-400 bg-slate-900/90 border border-slate-800 px-2 py-0.5 rounded-md"
            >
              {tag}
            </span>
          ))}
        </div>
      </div>

      {/* Card Content Bottom: Stat footer */}
      <div className="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between">
        <span className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold">
          {engine.statLabel}
        </span>
        <span className="text-xl font-black tabular-nums" style={{ color: engine.color }}>
          {engine.stat}
        </span>
      </div>
    </div>
  );
}

export default function FeaturesGrid() {
  return (
    <section className="py-14 relative overflow-hidden border-t border-slate-800/70">
      {/* Background ambient lighting */}
      <div className="absolute top-1/2 left-1/4 w-96 h-96 bg-[#ff5536]/3 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-10 right-1/4 w-96 h-96 bg-purple-600/3 rounded-full blur-3xl pointer-events-none" />

      <div className="relative max-w-7xl mx-auto px-6 lg:px-10">
        
        {/* Section Header */}
        <div className="flex flex-col items-center text-center mb-12">
          <div className="flex items-center gap-3 mb-3">
            <div className="h-px w-10 bg-gradient-to-r from-transparent to-[#ff5536]/60" />
            <span className="text-[10px] font-black uppercase tracking-[0.3em] text-[#ff5536] bg-[#ff5536]/10 border border-[#ff5536]/20 px-3 py-1 rounded-full">
              Scanner Scope
            </span>
            <div className="h-px w-10 bg-gradient-to-l from-transparent to-[#ff5536]/60" />
          </div>
          <h2 className="text-3xl sm:text-4xl font-black text-white tracking-tight">
            Core Auditing{" "}
            <span className="bg-gradient-to-r from-[#ff5536] via-[#ff6b50] to-orange-400 bg-clip-text text-transparent">
              Engines
            </span>
          </h2>
          <p className="mt-2.5 text-slate-400 text-xs sm:text-sm max-w-xl leading-relaxed">
            WebReconX integrates multi-layered penetration testing engines to pinpoint vulnerabilities across every exposed vector.
          </p>
        </div>

        {/* Strict 3-Column Desktop Grid (3 cards per row: 3 x 3 = 9 cards) */}
        <div className="recon-3col-grid grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 w-full">
          {scannerEngines.map((engine, idx) => (
            <EngineCard key={idx} engine={engine} />
          ))}
        </div>

      </div>
    </section>
  );
}
