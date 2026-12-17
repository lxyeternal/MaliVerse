import React, { useState, useEffect } from 'react'
import { Select, Segmented, Spin, message } from 'antd'
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Area, AreaChart } from 'recharts'
import axios from 'axios'

const { Option } = Select

const ThreatTrendsChart = () => {
  const [loading, setLoading] = useState(true)
  const [trendsData, setTrendsData] = useState([])
  const [packageManager, setPackageManager] = useState('all')
  const [totalThreats, setTotalThreats] = useState(0)
  // The 2025-11 bulk import (~143k) flattens every other month in the all-time view,
  // so the chart opens on the last 12 months.
  const [range, setRange] = useState('12m')

  const fetchTrends = async (pm) => {
    setLoading(true)
    try {
      const params = pm && pm !== 'all' ? { package_manager: pm } : {}
      const response = await axios.get('/api/threats/trends', { params })

      if (response.data && response.data.trends) {
        setTrendsData(response.data.trends)
        setTotalThreats(response.data.total_threats || 0)
      } else {
        setTrendsData([])
        setTotalThreats(0)
      }
    } catch (error) {
      console.error('Failed to fetch threat trends:', error)
      message.error('Failed to fetch trend data')
      setTrendsData([])
      setTotalThreats(0)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchTrends(packageManager)
  }, [packageManager])

  const CustomTooltip = ({ active, payload }) => {
    if (active && payload && payload.length) {
      return (
        <div className="trends-chart-tooltip">
          <div className="trends-chart-tooltip__date">{payload[0].payload.date}</div>
          <div className="trends-chart-tooltip__row">
            <span className="trends-chart-tooltip__label">Threats</span>
            <span className="trends-chart-tooltip__value">{payload[0].value.toLocaleString()}</span>
          </div>
        </div>
      )
    }
    return null
  }

  const shown = range === '12m' ? trendsData.slice(-12) : trendsData
  const shownTotal = range === '12m' ? shown.reduce((n, d) => n + (d.count || 0), 0) : totalThreats
  const compact = (v) => (v >= 1000 ? `${+(v / 1000).toFixed(v >= 10000 ? 0 : 1)}k` : v)

  return (
    <div className="trends-chart">
      <div className="trends-chart__header">
        <div className="trends-chart__total">
          <span className="trends-chart__total-label">{range === '12m' ? 'Last 12 months' : 'Total since 2020'}</span>
          <span className="trends-chart__total-value">{shownTotal.toLocaleString()}</span>
        </div>
        <div className="trends-chart__controls">
        <Segmented
          size="small"
          value={range}
          onChange={setRange}
          options={[{ label: '12M', value: '12m' }, { label: 'All', value: 'all' }]}
          className="trends-chart__range"
        />
        <Select
          value={packageManager}
          onChange={setPackageManager}
          size="small"
          className="trends-chart__filter"
          dropdownMatchSelectWidth={120}
        >
          <Option value="all">All registries</Option>
          <Option value="pypi">PyPI</Option>
          <Option value="npm">NPM</Option>
        </Select>
        </div>
      </div>

      {loading ? (
        <div className="trends-chart__loading">
          <Spin />
        </div>
      ) : trendsData.length === 0 ? (
        <div className="trends-chart__empty">No trend data available</div>
      ) : (
        <div className="trends-chart__plot">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart
            data={shown}
            margin={{ top: 8, right: 8, left: 0, bottom: 28 }}
          >
            <defs>
              <linearGradient id="trendsFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#3D7BFD" stopOpacity={0.18} />
                <stop offset="100%" stopColor="#3D7BFD" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="0" stroke="#EFF0F3" vertical={false} />
            <XAxis
              dataKey="date"
              tick={{ fontSize: 10, fill: '#9CA3AF', fontFamily: 'Geist Mono, monospace' }}
              tickLine={false}
              axisLine={{ stroke: '#E5E7EB' }}
              interval={range === '12m' ? 1 : 0}
              tickFormatter={(value) => {
                const [y, m] = value.split('-')
                if (range === '12m') {
                  return new Date(+y, +m - 1).toLocaleString('en', { month: 'short' })
                }
                return m === '01' ? y : ''
              }}
            />
            <YAxis
              tick={{ fontSize: 10, fill: '#9CA3AF', fontFamily: 'Geist Mono, monospace' }}
              tickLine={false}
              axisLine={false}
              width={40}
              tickFormatter={compact}
              allowDecimals={false}
            />
            <Tooltip content={<CustomTooltip />} cursor={{ stroke: '#3D7BFD', strokeWidth: 1 }} />
            <Area
              type="monotone"
              dataKey="count"
              stroke="#3D7BFD"
              strokeWidth={1.5}
              fill="url(#trendsFill)"
              dot={false}
              activeDot={{ r: 4, fill: '#3D7BFD', stroke: '#fff', strokeWidth: 2 }}
            />
          </AreaChart>
        </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}

export default ThreatTrendsChart
