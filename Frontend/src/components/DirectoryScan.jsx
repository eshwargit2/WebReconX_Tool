import React, { useState } from 'react';
import { FolderOpen, FolderLock, Shield, AlertTriangle, ChevronDown, ChevronUp, ExternalLink, Copy, Check } from 'lucide-react';

const DirectoryScan = ({ directoryData }) => {
  const [expanded, setExpanded] = useState(false);
  const [copiedIndex, setCopiedIndex] = useState(null);
  const [activeCategory, setActiveCategory] = useState('all');

  if (!directoryData) {
    return null;
  }

  const totalDirs = directoryData.total_directories || 0;
  const directories = directoryData.directories || [];
  const categories = directoryData.categories || {};

  const copyToClipboard = (text, index) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  const formatFileSize = (bytes) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  };

  const getCategoryColor = (category) => {
    const colors = {
      admin: 'bg-red-500/10 border border-red-500/25 text-red-400',
      config: 'bg-[#ff5536]/10 border border-[#ff5536]/25 text-[#ff5536]',
      backup: 'bg-yellow-500/10 border border-yellow-500/25 text-yellow-400',
      api: 'bg-blue-500/10 border border-blue-500/25 text-blue-400',
      content: 'bg-purple-500/10 border border-purple-500/25 text-purple-400',
      other: 'bg-slate-500/10 border border-slate-500/25 text-slate-400'
    };
    return colors[category] || colors.other;
  };

  const getCategoryIcon = (category) => {
    if (category === 'admin' || category === 'config') {
      return <FolderLock className="w-4 h-4 text-[#ff5536]" />;
    }
    return <FolderOpen className="w-4 h-4 text-slate-400" />;
  };

  const getCategoryLabel = (category) => {
    const labels = {
      admin: 'Admin Console',
      config: 'Config Files',
      backup: 'Backup Store',
      api: 'API Modules',
      content: 'Content & Files',
      other: 'Other Paths'
    };
    return labels[category] || category;
  };

  const filteredDirectories = activeCategory === 'all' 
    ? directories 
    : categories[activeCategory] || [];

  return (
    <div className="bg-[#131620]/40 backdrop-blur-sm border border-slate-850 rounded-xl p-4 mb-6">
      {/* Header */}
      <div className={`flex items-center justify-between p-3.5 rounded-xl border transition duration-300 ${
        totalDirs > 0 
          ? 'bg-[#ff5536]/5 border-[#ff5536]/30' 
          : 'bg-green-500/5 border-green-500/25'
      }`}>
        <div className="flex items-center gap-3">
          {totalDirs > 0 ? (
            <FolderOpen className="w-5 h-5 text-[#ff5536]" />
          ) : (
            <Shield className="w-5 h-5 text-green-400" />
          )}
          <div>
            <h3 className="font-bold text-slate-100 text-sm">Directory Discoveries</h3>
            <p className={`text-xs mt-1 ${totalDirs > 0 ? 'text-[#ff5536]' : 'text-green-400'}`}>
              {totalDirs > 0 
                ? `${totalDirs} public directory ${totalDirs === 1 ? 'path' : 'paths'} identified` 
                : 'Zero exposed system folders found'}
            </p>
          </div>
        </div>
        <button
          onClick={() => setExpanded(!expanded)}
          className="p-1.5 hover:bg-slate-800/40 rounded-lg transition"
        >
          {expanded ? (
            <ChevronUp className="w-5 h-5 text-slate-450" />
          ) : (
            <ChevronDown className="w-5 h-5 text-slate-450" />
          )}
        </button>
      </div>

      {/* Content */}
      {expanded && totalDirs > 0 && (
        <div className="mt-4 space-y-4 animate-fadeIn">
          {/* Category Filter */}
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => setActiveCategory('all')}
              className={`px-3 py-1.5 rounded-xl text-xs font-bold uppercase transition ${
                activeCategory === 'all'
                  ? 'bg-[#ff5536]/20 text-[#ff5536] border border-[#ff5536]/30'
                  : 'bg-slate-900 border border-slate-850 text-slate-400 hover:border-slate-800 hover:text-slate-300'
              }`}
            >
              All ({totalDirs})
            </button>
            {Object.entries(categories).map(([category, dirs]) => (
              dirs.length > 0 && (
                <button
                  key={category}
                  onClick={() => setActiveCategory(category)}
                  className={`px-3 py-1.5 rounded-xl text-xs font-bold uppercase transition flex items-center gap-1.5 ${
                    activeCategory === category
                      ? getCategoryColor(category)
                      : 'bg-slate-900 border border-slate-850 text-slate-400 hover:border-slate-800'
                  }`}
                >
                  {getCategoryIcon(category)}
                  {getCategoryLabel(category)} ({dirs.length})
                </button>
              )
            ))}
          </div>

          {/* Critical Warning */}
          {(categories.admin?.length > 0 || categories.config?.length > 0) && (
            <div className="bg-red-500/5 border border-red-500/20 rounded-xl p-4">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-red-400 mt-0.5 flex-shrink-0" />
                <div>
                  <p className="text-red-400 font-bold text-xs">Exposed Sensitive Folders</p>
                  <p className="text-slate-400 text-xs mt-1 leading-relaxed">
                    Administrative panels or configuration paths are returning a 200 OK status publicly. Secure folder access permissions.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* Directory List */}
          <div className="space-y-2">
            {filteredDirectories.map((dir, index) => {
              const category = Object.keys(categories).find(cat => 
                categories[cat].some(d => d.path === dir.path)
              ) || 'other';
              
              return (
                <div
                  key={index}
                  className="bg-[#0d0f15]/50 border border-slate-850 rounded-xl p-3.5 hover:border-[#ff5536]/20 transition-all duration-300 group"
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1.5 flex-wrap">
                        {getCategoryIcon(category)}
                        <code className="text-xs text-white font-mono break-all leading-normal font-bold">
                          {dir.path}
                        </code>
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase tracking-wider ${getCategoryColor(category)}`}>
                          {getCategoryLabel(category)}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-500 font-semibold tracking-wide uppercase">
                        <span>Status: <span className="text-green-400">200 OK</span></span>
                        {dir.size > 0 && <span>Size: <span className="text-slate-400">{formatFileSize(dir.size)}</span></span>}
                        {dir.content_type && dir.content_type !== 'discovered' && <span className="truncate">Type: {dir.content_type}</span>}
                      </div>
                    </div>
                    
                    <div className="flex items-center gap-1.5 flex-shrink-0">
                      <button
                        onClick={() => copyToClipboard(dir.url, index)}
                        className="p-1.5 hover:bg-slate-800 rounded-lg text-slate-500 hover:text-[#ff5536] transition"
                        title="Copy Path URL"
                      >
                        {copiedIndex === index ? (
                          <Check className="w-4 h-4 text-green-400" />
                        ) : (
                          <Copy className="w-4 h-4" />
                        )}
                      </button>
                      <a
                        href={dir.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-1.5 hover:bg-slate-800 rounded-lg text-slate-500 hover:text-white transition"
                        title="Open Target"
                      >
                        <ExternalLink className="w-4 h-4" />
                      </a>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Statistics */}
          <div className="bg-[#0d0f15]/80 border border-slate-850 rounded-xl p-4">
            <h4 className="text-xs font-bold text-slate-400 mb-3 uppercase tracking-wider">Audit Matrix Breakdown</h4>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs leading-normal">
              <div>
                <p className="text-slate-500 font-medium">Total Folders</p>
                <p className="text-white font-bold text-sm mt-0.5">{totalDirs}</p>
              </div>
              {Object.entries(categories).map(([category, dirs]) => (
                dirs.length > 0 && (
                  <div key={category}>
                    <p className="text-slate-500 font-medium">{getCategoryLabel(category)}</p>
                    <p className="text-white font-bold text-sm mt-0.5">{dirs.length}</p>
                  </div>
                )
              ))}
            </div>
          </div>
        </div>
      )}

      {/* No directories found */}
      {expanded && totalDirs === 0 && (
        <div className="mt-4 text-center py-8 animate-fadeIn">
          <Shield className="w-10 h-10 text-green-400/30 mx-auto mb-3" />
          <p className="text-slate-350 text-xs font-medium">No publicly exposed folders detected</p>
          <p className="text-slate-550 text-[10px] uppercase tracking-wider font-semibold mt-1">Directory permissions secure</p>
        </div>
      )}
    </div>
  );
};

export default DirectoryScan;
