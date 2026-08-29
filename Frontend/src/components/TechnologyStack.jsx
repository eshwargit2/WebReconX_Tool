import { Code, Layers, Server, Palette, Box } from "lucide-react"

export default function TechnologyStack({ data }) {
  if (!data || !data.technologies) {
    return null
  }

  const { technologies } = data

  const categoryIcons = {
    "Frontend": Code,
    "CSS Framework": Palette,
    "JS Framework": Layers,
    "Backend": Server,
    "Server": Box
  }

  return (
    <div className="rounded-2xl bg-[#131620] border border-slate-800/80 p-6 shadow-lg animate-fadeIn">
      <h2 className="text-lg font-bold text-white mb-6">Audited Technologies</h2>
      
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {Object.entries(technologies).map(([category, techs]) => {
          const IconComponent = categoryIcons[category] || Code
          
          return (
            <div key={category} className="space-y-3 p-4 bg-[#0d0f15]/50 border border-slate-850 rounded-xl hover:border-[#ff5536]/25 transition duration-300 group">
              <div className="flex items-center gap-2.5">
                <div className="p-1.5 bg-slate-900 rounded-lg text-[#ff5536] group-hover:bg-[#ff5536]/10 transition-colors">
                  <IconComponent size={16} />
                </div>
                <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">{category}</h3>
              </div>
              
              <div className="space-y-1.5 pt-1">
                {techs.map((tech, idx) => (
                  <div
                    key={idx}
                    className="flex items-center gap-2 p-2 rounded-lg bg-slate-900/60 border border-slate-850/60"
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-[#ff5536] shadow-[0_0_8px_rgba(255,85,54,0.6)]"></span>
                    <span className="text-xs font-medium text-slate-350">{tech}</span>
                  </div>
                ))}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
