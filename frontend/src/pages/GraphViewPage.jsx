/**
 * =============================================================
 * PAGE - Graph View
 * =============================================================
 * Interactive force-directed graph showing relationships between
 * IOCs, threat actors, campaigns, and attack patterns.
 *
 * Uses Cytoscape.js for graph rendering with custom cyber styling.
 * Click any node to see its details in the sidebar panel.
 * =============================================================
 */

import React, { useState, useEffect, useRef } from 'react'
import { motion } from 'framer-motion'
import { GitGraph, Info, X, ZoomIn, ZoomOut, Maximize2 } from 'lucide-react'
import { graphApi } from '../utils/api'

// Node colors by type
const NODE_COLORS = {
  threat_actor: '#ef4444',   // Red - most dangerous
  campaign: '#f59e0b',       // Amber
  ioc: '#06b6d4',            // Cyan
  ip: '#06b6d4',
  domain: '#8b5cf6',
  hash: '#f59e0b',
  url: '#10b981',
  infrastructure: '#6b7280', // Gray
  technique: '#ec4899',      // Pink
}

export default function GraphViewPage() {
  const cyRef = useRef(null)       // Cytoscape instance
  const containerRef = useRef(null) // DOM container for Cytoscape
  const [graphData, setGraphData] = useState(null)
  const [stats, setStats] = useState(null)
  const [selectedNode, setSelectedNode] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    // Load graph data from API
    Promise.all([graphApi.getData(), graphApi.getStats()])
      .then(([data, s]) => { setGraphData(data); setStats(s) })
      .catch(console.error)
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    // Initialize Cytoscape.js when graph data is ready
    if (!graphData || !containerRef.current) return

    // Dynamic import of Cytoscape (it's a large library)
    import('cytoscape').then(({ default: cytoscape }) => {
      // Destroy previous instance if exists
      if (cyRef.current) cyRef.current.destroy()

      cyRef.current = cytoscape({
        container: containerRef.current,
        elements: graphData.elements,

        // --- LAYOUT ---
        // Cose-Bilkent layout: force-directed, good for hierarchical graphs
        layout: {
          name: 'cose',          // Built-in force-directed layout
          animate: true,          // Animate nodes settling into position
          animationDuration: 800,
          randomize: false,
          nodeRepulsion: 4500,   // How much nodes repel each other
          idealEdgeLength: 120,  // Target edge length
          gravity: 0.3,
        },

        // --- VISUAL STYLE ---
        style: [
          {
            selector: 'node',
            style: {
              'background-color': (ele) => NODE_COLORS[ele.data('type')] || '#6b7280',
              'label': 'data(label)',
              'color': '#e2e8f0',
              'font-family': 'JetBrains Mono, monospace',
              'font-size': '10px',
              'text-valign': 'bottom',
              'text-halign': 'center',
              'text-margin-y': 6,
              'width': (ele) => {
                // Larger nodes for more important types
                const sizeMap = { threat_actor: 50, campaign: 40, ioc: 30, ip: 28, domain: 28 }
                return sizeMap[ele.data('type')] || 25
              },
              'height': (ele) => {
                const sizeMap = { threat_actor: 50, campaign: 40, ioc: 30, ip: 28, domain: 28 }
                return sizeMap[ele.data('type')] || 25
              },
              'border-width': 2,
              'border-color': (ele) => NODE_COLORS[ele.data('type')] || '#6b7280',
              'border-opacity': 0.6,
              'background-opacity': 0.9,
              'text-wrap': 'wrap',
              'text-max-width': '80px',
            }
          },
          {
            selector: 'node:selected',  // Selected node style
            style: {
              'border-width': 3,
              'border-color': '#ffffff',
              'border-opacity': 1,
              'background-opacity': 1,
            }
          },
          {
            selector: 'edge',
            style: {
              'width': 1.5,
              'line-color': '#1f2937',
              'target-arrow-color': '#374151',
              'target-arrow-shape': 'triangle',
              'curve-style': 'bezier',
              'label': 'data(relationship)',
              'font-size': '8px',
              'color': '#4b5563',
              'font-family': 'JetBrains Mono, monospace',
              'text-rotation': 'autorotate',
              'opacity': 0.7,
            }
          },
          {
            selector: 'edge:selected',
            style: { 'line-color': '#06b6d4', 'opacity': 1 }
          }
        ],

        // Disable user panning with context menu (touch-friendly)
        userZoomingEnabled: true,
        userPanningEnabled: true,
        boxSelectionEnabled: false,
        wheelSensitivity: 0.3,  // Slow down scroll zoom
      })

      // Click handler: show node details in sidebar
      cyRef.current.on('tap', 'node', (evt) => {
        const node = evt.target
        setSelectedNode({
          id: node.id(),
          ...node.data()
        })
      })

      // Click on background: deselect
      cyRef.current.on('tap', (evt) => {
        if (evt.target === cyRef.current) setSelectedNode(null)
      })
    })

    return () => {
      if (cyRef.current) cyRef.current.destroy()
    }
  }, [graphData])

  const handleZoomIn = () => cyRef.current?.zoom({ level: cyRef.current.zoom() * 1.3 })
  const handleZoomOut = () => cyRef.current?.zoom({ level: cyRef.current.zoom() * 0.7 })
  const handleFitView = () => cyRef.current?.fit(undefined, 40)

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white font-mono">
            Threat <span className="text-purple-400">Graph</span>
          </h1>
          <p className="text-gray-500 text-sm font-mono mt-1">
            {stats ? `${stats.total_nodes} nodes · ${stats.total_edges} relationships` : 'Loading...'}
          </p>
        </div>

        {/* Legend */}
        <div className="flex flex-wrap gap-3">
          {Object.entries({ 'Threat Actor': '#ef4444', 'Campaign': '#f59e0b', 'IOC': '#06b6d4', 'Infrastructure': '#6b7280', 'Technique': '#ec4899' }).map(([label, color]) => (
            <div key={label} className="flex items-center gap-1.5">
              <div className="w-3 h-3 rounded-full" style={{ background: color }} />
              <span className="text-gray-400 text-xs font-mono">{label}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="flex gap-4" style={{ height: 'calc(100vh - 220px)' }}>
        {/* Graph canvas */}
        <div className="glass-card flex-1 relative overflow-hidden">
          {/* Graph controls */}
          <div className="absolute top-3 right-3 z-10 flex flex-col gap-1.5">
            {[
              { icon: ZoomIn, action: handleZoomIn, title: 'Zoom in' },
              { icon: ZoomOut, action: handleZoomOut, title: 'Zoom out' },
              { icon: Maximize2, action: handleFitView, title: 'Fit view' },
            ].map(({ icon: Icon, action, title }) => (
              <button
                key={title}
                onClick={action}
                title={title}
                className="w-8 h-8 bg-black/60 hover:bg-black/80 border border-gray-700 hover:border-cyan-400/50 text-gray-400 hover:text-cyan-400 rounded-lg flex items-center justify-center transition-all"
              >
                <Icon size={14} />
              </button>
            ))}
          </div>

          {loading ? (
            <div className="absolute inset-0 flex items-center justify-center">
              <div className="flex flex-col items-center gap-3">
                <div className="w-10 h-10 border-2 border-purple-400 border-t-transparent rounded-full animate-spin" />
                <p className="text-purple-400 font-mono text-sm">Building threat graph...</p>
              </div>
            </div>
          ) : (
            // Cytoscape mounts here - MUST have explicit dimensions
            <div ref={containerRef} className="w-full h-full" style={{ background: 'transparent' }} />
          )}
        </div>

        {/* Node detail sidebar */}
        {selectedNode && (
          <motion.div
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            className="glass-card w-72 p-5 flex-shrink-0 overflow-y-auto"
            style={{ border: `1px solid ${NODE_COLORS[selectedNode.type] || '#1f2937'}40` }}
          >
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <Info size={14} style={{ color: NODE_COLORS[selectedNode.type] || '#6b7280' }} />
                <span className="text-white font-mono text-sm font-bold">Node Details</span>
              </div>
              <button onClick={() => setSelectedNode(null)} className="text-gray-500 hover:text-white">
                <X size={14} />
              </button>
            </div>

            <div className="space-y-3">
              <div className="p-3 rounded-lg" style={{ background: `${NODE_COLORS[selectedNode.type] || '#6b7280'}15`, border: `1px solid ${NODE_COLORS[selectedNode.type] || '#6b7280'}30` }}>
                <p className="text-white font-mono text-sm font-bold break-all">{selectedNode.label}</p>
                <span className="text-xs font-mono uppercase mt-1 inline-block" style={{ color: NODE_COLORS[selectedNode.type] || '#6b7280' }}>
                  {selectedNode.type?.replace('_', ' ')}
                </span>
              </div>

              {selectedNode.risk_score !== undefined && (
                <div className="flex items-center justify-between p-3 bg-black/30 rounded-lg">
                  <span className="text-gray-400 font-mono text-xs">Risk Score</span>
                  <span className={`font-mono text-lg font-bold ${selectedNode.risk_score >= 80 ? 'text-red-400' : selectedNode.risk_score >= 50 ? 'text-amber-400' : 'text-green-400'}`}>
                    {selectedNode.risk_score}
                  </span>
                </div>
              )}

              <div className="p-3 bg-black/30 rounded-lg">
                <p className="text-gray-500 font-mono text-xs mb-1">Node ID</p>
                <code className="text-gray-300 font-mono text-xs">{selectedNode.id}</code>
              </div>

              <div className="p-3 bg-black/30 rounded-lg">
                <p className="text-gray-500 font-mono text-xs mb-1">Group</p>
                <span className="text-cyan-400 font-mono text-xs">{selectedNode.group || selectedNode.type}</span>
              </div>
            </div>
          </motion.div>
        )}
      </div>

      {/* Most connected nodes */}
      {stats?.most_connected?.length > 0 && (
        <div className="glass-card p-4">
          <p className="text-gray-400 font-mono text-xs uppercase tracking-wider mb-3">Most Connected Nodes (by PageRank)</p>
          <div className="flex gap-3 flex-wrap">
            {stats.most_connected.map(node => (
              <div key={node.id} className="flex items-center gap-2 px-3 py-1.5 bg-black/30 rounded-lg border border-gray-800">
                <div className="w-2 h-2 rounded-full" style={{ background: NODE_COLORS[node.id.split('_')[0]] || '#6b7280' }} />
                <span className="text-gray-300 font-mono text-xs">{node.label}</span>
                <span className="text-gray-600 font-mono text-xs">{node.score}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
