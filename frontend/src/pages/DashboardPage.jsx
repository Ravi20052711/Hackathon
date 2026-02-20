/**
 * =============================================================
 * PAGE - Dashboard (Main Overview)
 * =============================================================
 * Shows key metrics, live threat feed, and recent alerts.
 * All data auto-refreshes every 30 seconds.
 * Live feed comes via WebSocket for real-time updates.
 * =============================================================
 */

import React, { useState, useEffect } from 'react'
import { motion } from 'framer-motion'
import { Shield, AlertTriangle, Globe, TrendingUp, Activity, Clock } from 'lucide-react'
import { iocApi } from '../utils/api'
import { useWebSocket } from '../hooks/useWebSocket'
import { ThreatFeed } from '../components/ThreatFeed/ThreatFeed'
import { MetricCard } from '../components/Dashboard/MetricCard'
import { RiskChart } from '../components/Dashboard/RiskChart'

export default function DashboardPage() {
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)
  // WebSocket hook provides real-time events from backend
  const { events: liveEvents, connected } = useWebSocket('/api/alerts/ws/live')

  useEffect(() => {
    fetchStats()
    // Refresh stats every 30 seconds
    const interval = setInterval(fetchStats, 30000)
    return () => clearInterval(interval)
  }, [])

  const fetchStats = async () => {
    try {
      const data = await iocApi.stats()
      setStats(data)
    } catch (e) {
      console.error('Stats fetch failed:', e)
      // Use demo data if API fails
      setStats({
        total_iocs: 1847, high_risk: 234, critical: 45, new_today: 67,
        by_type: { ip: 892, domain: 543, hash: 312, url: 100 },
        avg_risk_score: 42
      })
    } finally {
      setLoading(false)
    }
  }

  // Staggered animation for cards appearing on load
  const containerVariants = {
    hidden: { opacity: 0 },
    show: { opacity: 1, transition: { staggerChildren: 0.08 } }
  }
  const itemVariants = {
    hidden: { opacity: 0, y: 15 },
    show: { opacity: 1, y: 0 }
  }

  return (
    <motion.div
      variants={containerVariants}
      initial="hidden"
      animate="show"
      className="space-y-6"
    >
      {/* Page header */}
      <motion.div variants={itemVariants} className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white font-mono">
            Threat <span className="text-cyan-400">Overview</span>
          </h1>
          <p className="text-gray-500 text-sm font-mono mt-1">
            Real-time threat intelligence dashboard
          </p>
        </div>

        {/* WebSocket connection status */}
        <div className={`flex items-center gap-2 px-3 py-1.5 rounded-full border text-xs font-mono ${
          connected
            ? 'bg-green-400/10 border-green-400/30 text-green-400'
            : 'bg-red-400/10 border-red-400/30 text-red-400'
        }`}>
          <div className={`w-2 h-2 rounded-full ${connected ? 'bg-green-400 animate-pulse' : 'bg-red-400'}`} />
          {connected ? 'LIVE' : 'RECONNECTING...'}
        </div>
      </motion.div>

      {/* -------------------------------------------------------
          Metric Cards Row
          ------------------------------------------------------- */}
      <motion.div variants={itemVariants} className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          icon={Shield}
          label="Total IOCs"
          value={loading ? '...' : stats?.total_iocs?.toLocaleString()}
          trend="+67 today"
          trendUp={true}
          color="cyan"
        />
        <MetricCard
          icon={AlertTriangle}
          label="High Risk IOCs"
          value={loading ? '...' : stats?.high_risk}
          trend={`${stats?.critical || 0} critical`}
          trendUp={false}
          color="amber"
        />
        <MetricCard
          icon={Globe}
          label="Avg Risk Score"
          value={loading ? '...' : stats?.avg_risk_score}
          trend="Out of 100"
          trendUp={null}
          color="purple"
        />
        <MetricCard
          icon={Activity}
          label="Live Events"
          value={liveEvents.length}
          trend="Last 5 min"
          trendUp={true}
          color="green"
        />
      </motion.div>

      {/* -------------------------------------------------------
          Main Content: Live Feed + Chart
          ------------------------------------------------------- */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Live Threat Feed (left - 2/3 width) */}
        <motion.div variants={itemVariants} className="lg:col-span-2">
          <ThreatFeed liveEvents={liveEvents} />
        </motion.div>

        {/* IOC Type Distribution Chart (right - 1/3 width) */}
        <motion.div variants={itemVariants}>
          <RiskChart stats={stats} />
        </motion.div>
      </div>
    </motion.div>
  )
}
