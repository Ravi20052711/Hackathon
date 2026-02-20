/**
 * =============================================================
 * PAGE - Alert Center
 * =============================================================
 * View and manage enriched SIEM alerts.
 * Submit raw log lines for AI-powered enrichment.
 * =============================================================
 */

import React, { useState, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Bell, ChevronDown, ChevronUp, Plus, Send, Cpu } from 'lucide-react'
import { alertApi } from '../utils/api'
import toast from 'react-hot-toast'

const SEV_STYLES = {
  critical: 'border-red-500/40 bg-red-500/5',
  high: 'border-amber-500/40 bg-amber-500/5',
  medium: 'border-blue-500/40 bg-blue-500/5',
  low: 'border-green-500/40 bg-green-500/5',
}
const SEV_BADGE = {
  critical: 'bg-red-400/20 text-red-400',
  high: 'bg-amber-400/20 text-amber-400',
  medium: 'bg-blue-400/20 text-blue-400',
  low: 'bg-green-400/20 text-green-400',
}

function AlertCard({ alert }) {
  const [expanded, setExpanded] = useState(false)
  const sev = alert.severity?.toLowerCase() || 'medium'

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className={`glass-card border ${SEV_STYLES[sev] || SEV_STYLES.medium}`}
    >
      <div
        className="flex items-center gap-3 p-4 cursor-pointer"
        onClick={() => setExpanded(!expanded)}
      >
        <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${SEV_BADGE[sev]}`}>
          <Bell size={16} />
        </div>

        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <span className={`text-xs font-mono px-2 py-0.5 rounded font-bold uppercase ${SEV_BADGE[sev]}`}>
              {sev}
            </span>
            <span className="text-gray-500 text-xs font-mono">Risk: {alert.risk_score}</span>
            <span className="text-gray-600 text-xs font-mono">• {alert.source_system}</span>
          </div>
          <p className="text-white text-sm font-mono mt-0.5 truncate">{alert.raw_log?.substring(0, 80)}...</p>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-gray-600 text-xs font-mono">{new Date(alert.created_at).toLocaleTimeString()}</span>
          {expanded ? <ChevronUp size={16} className="text-gray-500" /> : <ChevronDown size={16} className="text-gray-500" />}
        </div>
      </div>

      <AnimatePresence>
        {expanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden border-t border-gray-800"
          >
            <div className="p-4 space-y-4">
              {/* AI Summary */}
              {alert.llm_summary && (
                <div className="p-3 bg-purple-500/10 border border-purple-500/20 rounded-lg">
                  <div className="flex items-center gap-2 mb-2">
                    <Cpu size={12} className="text-purple-400" />
                    <span className="text-purple-400 text-xs font-mono font-bold">AI THREAT ANALYSIS</span>
                  </div>
                  <p className="text-gray-300 text-sm">{alert.llm_summary}</p>
                </div>
              )}

              {/* Extracted IOCs */}
              {alert.extracted_iocs?.length > 0 && (
                <div>
                  <p className="text-gray-500 text-xs font-mono mb-2 uppercase">Extracted IOCs</p>
                  <div className="flex flex-wrap gap-2">
                    {alert.extracted_iocs.map(ioc => (
                      <code key={ioc} className="text-cyan-400 text-xs font-mono bg-cyan-400/10 px-2 py-1 rounded">{ioc}</code>
                    ))}
                  </div>
                </div>
              )}

              {/* MITRE Techniques */}
              {alert.mitre_techniques?.length > 0 && (
                <div>
                  <p className="text-gray-500 text-xs font-mono mb-2 uppercase">MITRE ATT&CK</p>
                  <div className="flex flex-wrap gap-2">
                    {alert.mitre_techniques.map(t => (
                      <span key={t} className="text-amber-400 text-xs font-mono bg-amber-400/10 px-2 py-1 rounded">{t}</span>
                    ))}
                  </div>
                </div>
              )}

              {/* Recommendations */}
              {alert.recommended_actions?.length > 0 && (
                <div>
                  <p className="text-gray-500 text-xs font-mono mb-2 uppercase">Recommended Actions</p>
                  <div className="space-y-1">
                    {alert.recommended_actions.map((action, i) => (
                      <p key={i} className="text-gray-300 text-xs font-mono">{action}</p>
                    ))}
                  </div>
                </div>
              )}

              {/* Raw log */}
              <div>
                <p className="text-gray-500 text-xs font-mono mb-1 uppercase">Raw Log</p>
                <pre className="text-gray-400 text-xs font-mono bg-black/30 p-3 rounded-lg overflow-x-auto">{alert.raw_log}</pre>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  )
}

export default function AlertsPage() {
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [showSubmit, setShowSubmit] = useState(false)
  const [rawLog, setRawLog] = useState('')
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    alertApi.list(20).then(setAlerts).catch(() => {}).finally(() => setLoading(false))
  }, [])

  const handleSubmit = async (e) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      const enriched = await alertApi.submit({ raw_log: rawLog, source_system: 'Manual', severity: 'medium' })
      setAlerts(prev => [enriched, ...prev])
      setRawLog('')
      setShowSubmit(false)
      toast.success('Alert enriched successfully!')
    } catch {
      toast.error('Enrichment failed')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white font-mono">Alert <span className="text-amber-400">Center</span></h1>
          <p className="text-gray-500 text-sm font-mono mt-1">AI-enriched SIEM alerts</p>
        </div>
        <button
          onClick={() => setShowSubmit(!showSubmit)}
          className="flex items-center gap-2 px-4 py-2 bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/30 text-amber-400 font-mono text-sm rounded-lg transition-all"
        >
          <Plus size={16} />
          Submit Log
        </button>
      </div>

      {showSubmit && (
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="glass-card p-5 border border-amber-500/20">
          <h3 className="text-white font-mono text-sm mb-3">Submit Raw Log for AI Enrichment</h3>
          <form onSubmit={handleSubmit} className="space-y-3">
            <textarea
              value={rawLog}
              onChange={e => setRawLog(e.target.value)}
              placeholder="Paste raw SIEM log line here...&#10;Example: 2024-06-20 10:23:45 DENY TCP 185.220.101.45:443 -> 10.0.0.5:8080"
              rows={4}
              className="w-full bg-black/40 border border-gray-700 rounded-lg px-4 py-3 text-white font-mono text-sm focus:outline-none focus:border-amber-400 resize-none"
              required
            />
            <button
              type="submit"
              disabled={submitting}
              className="flex items-center gap-2 px-4 py-2 bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-black font-mono text-sm font-bold rounded-lg transition-all"
            >
              {submitting ? <span className="animate-spin">⟳</span> : <Send size={14} />}
              {submitting ? 'Enriching with AI...' : 'Enrich Alert'}
            </button>
          </form>
        </motion.div>
      )}

      <div className="space-y-3">
        {loading ? (
          <div className="text-center py-12 text-gray-600 font-mono">Loading alerts...</div>
        ) : alerts.map(alert => (
          <AlertCard key={alert.id} alert={alert} />
        ))}
      </div>
    </div>
  )
}
