import React, { useMemo } from 'react'
import { useQuery } from 'react-query'
import { Card, Row, Col, Statistic, Typography, Spin, Progress, Tag } from 'antd'
import {
  BarChartOutlined,
  DatabaseOutlined,
  SecurityScanOutlined,
  BugOutlined,
  SafetyCertificateOutlined,
  GlobalOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  ExclamationCircleOutlined,
  ClockCircleOutlined,
  RadarChartOutlined,
  ExperimentOutlined,
  ThunderboltOutlined
} from '@ant-design/icons'
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Legend
} from 'recharts'
import { getStatistics, getPkgGuardStatistics, getSkillGuardStatistics } from '../services/api'
import './Statistics.css'

const { Title, Text } = Typography

// Color constants
const COLORS = {
  primary: '#3b82f6',
  success: '#22c55e',
  warning: '#f59e0b',
  error: '#ef4444',
  purple: '#8b5cf6',
  cyan: '#06b6d4',
  pink: '#ec4899'
}

const PACKAGE_MANAGER_COLORS = {
  npm: '#cb3837',
  pypi: '#3776ab',
  maven: '#f89820',
  nuget: '#004880',
  unknown: '#64748b'
}

const PIE_COLORS = ['#3b82f6', '#22c55e', '#f59e0b', '#ef4444', '#8b5cf6']

const Statistics = () => {
  // Fetch IntelliRadar statistics
  const {
    data: intelliRadarStats,
    isLoading: intelliRadarLoading
  } = useQuery('intelliradar-statistics', getStatistics, {
    refetchInterval: 60000
  })

  // Fetch PyGuard statistics
  const {
    data: pyguardStats,
    isLoading: pyguardLoading
  } = useQuery('pyguard-statistics', getPkgGuardStatistics, {
    refetchInterval: 60000
  })

  // Fetch SkillGuard statistics
  const {
    data: skillguardStats,
    isLoading: skillguardLoading
  } = useQuery('skillguard-statistics', getSkillGuardStatistics, {
    refetchInterval: 60000
  })

  const isLoading = intelliRadarLoading || pyguardLoading || skillguardLoading

  // All useMemo hooks MUST be before any conditional return (Rules of Hooks)
  const packageManagerData = useMemo(() =>
    intelliRadarStats?.package_managers
      ?.filter(pm => ['npm', 'pypi', 'maven', 'nuget'].includes(pm._id?.toLowerCase()))
      ?.slice(0, 5)
      ?.map(pm => ({
        name: pm._id?.toUpperCase() || 'Unknown',
        value: pm.count,
        color: PACKAGE_MANAGER_COLORS[pm._id?.toLowerCase()] || '#64748b'
      })) || []
  , [intelliRadarStats?.package_managers])

  const confidenceData = useMemo(() => [
    { name: 'High', value: intelliRadarStats?.confidence_distribution?.high || 0, color: COLORS.success },
    { name: 'Medium', value: intelliRadarStats?.confidence_distribution?.medium || 0, color: COLORS.warning },
    { name: 'Low', value: intelliRadarStats?.confidence_distribution?.low || 0, color: COLORS.error }
  ], [intelliRadarStats?.confidence_distribution])

  const dataSourcesData = useMemo(() =>
    intelliRadarStats?.data_sources?.slice(0, 8)?.map(ds => ({
      name: ds._id,
      count: ds.count
    })) || []
  , [intelliRadarStats?.data_sources])

  const pyguardResultData = useMemo(() => [
    { name: 'Benign', value: pyguardStats?.clean_detections || 0, color: COLORS.success },
    { name: 'Malicious', value: pyguardStats?.malicious_detections || 0, color: COLORS.error },
    { name: 'Timeout', value: pyguardStats?.timeout_detections || 0, color: COLORS.warning },
    { name: 'Error', value: pyguardStats?.error_detections || 0, color: '#64748b' }
  ], [pyguardStats])

  const skillguardResultData = useMemo(() => [
    { name: 'Benign', value: skillguardStats?.clean_detections || 0, color: COLORS.success },
    { name: 'Malicious', value: skillguardStats?.malicious_detections || 0, color: COLORS.error },
    { name: 'Timeout', value: skillguardStats?.timeout_detections || 0, color: COLORS.warning },
    { name: 'Error', value: skillguardStats?.error_detections || 0, color: '#64748b' }
  ], [skillguardStats])

  const totalConfidence = useMemo(() => confidenceData.reduce((sum, d) => sum + d.value, 0), [confidenceData])
  const totalPyguardDetections = useMemo(() => pyguardResultData.reduce((sum, d) => sum + d.value, 0), [pyguardResultData])
  const totalSkillguardDetections = useMemo(() => skillguardResultData.reduce((sum, d) => sum + d.value, 0), [skillguardResultData])

  // Polished donut: rounded segments, total in the center, custom legend
  // with value + percent. No overlapping outer labels.
  const renderDonut = (data, total, centerLabel = 'Detections') => {
    const filtered = data.filter(d => d.value > 0)
    return (
      <div className="donut-wrap">
        <div className="donut-chart">
          <ResponsiveContainer width="100%" height={232}>
            <PieChart>
              <Pie
                data={filtered}
                cx="50%"
                cy="50%"
                innerRadius={70}
                outerRadius={96}
                paddingAngle={3}
                cornerRadius={6}
                dataKey="value"
                stroke="none"
              >
                {filtered.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                formatter={(value, name) => [value.toLocaleString(), name]}
                contentStyle={{ background: '#fff', border: '1px solid #e2e8f0', borderRadius: 10, boxShadow: '0 6px 20px rgba(15,23,42,0.12)' }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="donut-center">
            <div className="donut-center-value">{total.toLocaleString()}</div>
            <div className="donut-center-label">{centerLabel}</div>
          </div>
        </div>
        <div className="donut-legend">
          {data.map((d, index) => {
            const pct = total > 0 ? ((d.value / total) * 100).toFixed(1) : '0.0'
            return (
              <div className="donut-legend-item" key={index}>
                <span className="donut-legend-dot" style={{ background: d.color }} />
                <span className="donut-legend-name">{d.name}</span>
                <span className="donut-legend-val">{d.value.toLocaleString()}</span>
                <span className="donut-legend-pct">{pct}%</span>
              </div>
            )
          })}
        </div>
      </div>
    )
  }

  if (isLoading) {
    return (
      <div className="statistics-page">
        <div className="statistics-loading">
          <Spin size="large" tip="Loading statistics..." />
        </div>
      </div>
    )
  }

  return (
    <div className="statistics-page">
      {/* Header */}
      <div className="unified-hero">
        <h2 className="unified-hero-title">
          <BarChartOutlined /> Statistics Dashboard
        </h2>
        <p className="unified-hero-subtitle">
          Comprehensive analytics for threat intelligence and malicious package detection
        </p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">All Engines</span>
        </div>
      </div>

      <div className="statistics-content">
        {/* IntelliRadar Section */}
        <div className="statistics-section">
          <div className="section-title-row">
            <div className="section-title-content">
              <RadarChartOutlined className="section-icon intelliradar-icon" />
              <div>
                <Title level={2} className="section-title">IntelliRadar</Title>
                <Text className="section-subtitle">Threat Intelligence Platform</Text>
              </div>
            </div>
            <Tag color="blue" className="section-tag">Intelligence Collection</Tag>
          </div>

          {/* IntelliRadar Core Metrics */}
          <Row gutter={[20, 20]} className="metrics-row">
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card intelliradar-card">
                <Statistic
                  title="Total Threats"
                  value={intelliRadarStats?.total_threats || 0}
                  prefix={<BugOutlined />}
                  valueStyle={{ color: COLORS.error }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card intelliradar-card">
                <Statistic
                  title="High Confidence"
                  value={intelliRadarStats?.confidence_distribution?.high || 0}
                  prefix={<CheckCircleOutlined />}
                  valueStyle={{ color: COLORS.success }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card intelliradar-card">
                <Statistic
                  title="Data Sources"
                  value={intelliRadarStats?.data_sources?.length || 0}
                  prefix={<GlobalOutlined />}
                  valueStyle={{ color: COLORS.primary }}
                  suffix="+"
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card intelliradar-card">
                <Statistic
                  title="Source Code Collected"
                  value={intelliRadarStats?.source_code_stats?.packages_with_source || 0}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: COLORS.purple }}
                />
              </Card>
            </Col>
          </Row>

          {/* IntelliRadar Charts */}
          <Row gutter={[20, 20]} className="charts-row">
            <Col xs={24} lg={8}>
              <Card className="chart-card" title={<><SafetyCertificateOutlined /> Confidence Distribution</>}>
                <div className="progress-list">
                  {confidenceData.map((item, index) => {
                    const percentage = totalConfidence > 0 ? ((item.value / totalConfidence) * 100).toFixed(1) : 0
                    return (
                      <div key={index} className="progress-item">
                        <div className="progress-header">
                          <Text strong>{item.name}</Text>
                          <Text>{item.value.toLocaleString()} ({percentage}%)</Text>
                        </div>
                        <Progress
                          percent={parseFloat(percentage)}
                          strokeColor={item.color}
                          showInfo={false}
                        />
                      </div>
                    )
                  })}
                </div>
              </Card>
            </Col>

            <Col xs={24} lg={8}>
              <Card className="chart-card" title={<><DatabaseOutlined /> Package Managers</>}>
                <div className="progress-list">
                  {packageManagerData.map((item, index) => {
                    const total = packageManagerData.reduce((sum, d) => sum + d.value, 0)
                    const percentage = total > 0 ? ((item.value / total) * 100).toFixed(1) : 0
                    return (
                      <div key={index} className="progress-item">
                        <div className="progress-header">
                          <div className="progress-label">
                            <span className="color-dot" style={{ backgroundColor: item.color }} />
                            <Text strong>{item.name}</Text>
                          </div>
                          <Text>{item.value.toLocaleString()}</Text>
                        </div>
                        <Progress
                          percent={parseFloat(percentage)}
                          strokeColor={item.color}
                          showInfo={false}
                        />
                      </div>
                    )
                  })}
                </div>
              </Card>
            </Col>

            <Col xs={24} lg={8}>
              <Card className="chart-card" title={<><GlobalOutlined /> Top Data Sources</>}>
                <ResponsiveContainer width="100%" height={300}>
                  <BarChart data={dataSourcesData} layout="vertical" margin={{ left: 8, right: 28, top: 4, bottom: 4 }} barCategoryGap="28%">
                    <defs>
                      <linearGradient id="dsBarGradient" x1="0" y1="0" x2="1" y2="0">
                        <stop offset="0%" stopColor="#3D7BFD" />
                        <stop offset="100%" stopColor="#7C3AED" />
                      </linearGradient>
                    </defs>
                    <CartesianGrid horizontal={false} stroke="#eef2f7" />
                    <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis dataKey="name" type="category" tick={{ fill: '#475569', fontSize: 12, fontWeight: 500 }} width={92} axisLine={false} tickLine={false} />
                    <Tooltip
                      cursor={{ fill: 'rgba(61,123,253,0.06)' }}
                      formatter={(value) => [value.toLocaleString(), 'Records']}
                      contentStyle={{ background: '#fff', border: '1px solid #e2e8f0', borderRadius: 10, boxShadow: '0 6px 20px rgba(15,23,42,0.12)' }}
                    />
                    <Bar dataKey="count" fill="url(#dsBarGradient)" radius={[0, 6, 6, 0]} barSize={16} />
                  </BarChart>
                </ResponsiveContainer>
              </Card>
            </Col>
          </Row>
        </div>

        {/* Divider */}
        <div className="section-divider" />

        {/* PyGuard Section */}
        <div className="statistics-section">
          <div className="section-title-row">
            <div className="section-title-content">
              <ExperimentOutlined className="section-icon pyguard-icon" />
              <div>
                <Title level={2} className="section-title">PkgGuard</Title>
                <Text className="section-subtitle">Malicious Package Detection Engine</Text>
              </div>
            </div>
            <Tag color="green" className="section-tag">Detection Analysis</Tag>
          </div>

          {/* PyGuard Core Metrics */}
          <Row gutter={[20, 20]} className="metrics-row">
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card pyguard-card">
                <Statistic
                  title="Total Packages Scanned"
                  value={pyguardStats?.total_packages || 0}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: COLORS.primary }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card pyguard-card">
                <Statistic
                  title="Malicious Detected"
                  value={pyguardStats?.malicious_packages || 0}
                  prefix={<CloseCircleOutlined />}
                  valueStyle={{ color: COLORS.error }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card pyguard-card">
                <Statistic
                  title="Benign Packages"
                  value={pyguardStats?.benign_packages || 0}
                  prefix={<CheckCircleOutlined />}
                  valueStyle={{ color: COLORS.success }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card pyguard-card">
                <Statistic
                  title="Total Detections"
                  value={pyguardStats?.total_detections || 0}
                  prefix={<SecurityScanOutlined />}
                  valueStyle={{ color: COLORS.purple }}
                />
              </Card>
            </Col>
          </Row>

          {/* PyGuard Charts */}
          <Row gutter={[20, 20]} className="charts-row">
            <Col xs={24} lg={12}>
              <Card className="chart-card" title={<><SecurityScanOutlined /> Detection Results Distribution</>}>
                <div className="progress-list">
                  {pyguardResultData.map((item, index) => {
                    const percentage = totalPyguardDetections > 0 ? ((item.value / totalPyguardDetections) * 100).toFixed(1) : 0
                    return (
                      <div key={index} className="progress-item">
                        <div className="progress-header">
                          <div className="progress-label">
                            <span className="color-dot" style={{ backgroundColor: item.color }} />
                            <Text strong>{item.name}</Text>
                          </div>
                          <Text>{item.value.toLocaleString()} ({percentage}%)</Text>
                        </div>
                        <Progress
                          percent={parseFloat(percentage)}
                          strokeColor={item.color}
                          showInfo={false}
                        />
                      </div>
                    )
                  })}
                </div>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card className="chart-card" title={<><BarChartOutlined /> Detection Overview</>}>
                {renderDonut(pyguardResultData, totalPyguardDetections)}
              </Card>
            </Col>
          </Row>

          {/* PyGuard Tool Statistics */}
          <Row gutter={[20, 20]} className="tool-row-extra">
            <Col xs={24}>
              <Card className="chart-card" title={<><ExperimentOutlined /> Detection Tool Performance</>}>
                <div className="tool-stats-grid">
                  {[
                    { name: 'PyGuard LLM', icon: <ExperimentOutlined />, color: COLORS.purple },
                    { name: 'Bandit4Mal', icon: <SecurityScanOutlined />, color: COLORS.primary },
                    { name: 'GuardDog', icon: <SafetyCertificateOutlined />, color: COLORS.success },
                    { name: 'OSSGadget', icon: <DatabaseOutlined />, color: COLORS.warning },
                    { name: 'PyPIWarehouse', icon: <BugOutlined />, color: COLORS.error }
                  ].map((tool, index) => (
                    <div key={index} className="tool-stat-card" style={{ borderColor: tool.color }}>
                      <div className="tool-icon" style={{ color: tool.color }}>
                        {tool.icon}
                      </div>
                      <Text strong className="tool-name">{tool.name}</Text>
                      <Text type="secondary" className="tool-count">
                        ~{Math.floor((pyguardStats?.total_detections || 0) / 5).toLocaleString()} detections
                      </Text>
                    </div>
                  ))}
                </div>
              </Card>
            </Col>
          </Row>
        </div>

        {/* Divider */}
        <div className="section-divider" />

        {/* SkillGuard Section */}
        <div className="statistics-section">
          <div className="section-title-row">
            <div className="section-title-content">
              <ThunderboltOutlined className="section-icon skillguard-icon" />
              <div>
                <Title level={2} className="section-title">SkillGuard</Title>
                <Text className="section-subtitle">Claude Skills Security Scanner</Text>
              </div>
            </div>
            <Tag color="orange" className="section-tag">AI Security</Tag>
          </div>

          {/* SkillGuard Core Metrics */}
          <Row gutter={[20, 20]} className="metrics-row">
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card skillguard-card">
                <Statistic
                  title="Total Skills Scanned"
                  value={skillguardStats?.total_skills || 0}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: COLORS.warning }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card skillguard-card">
                <Statistic
                  title="Malicious Detected"
                  value={skillguardStats?.malicious_skills || 0}
                  prefix={<CloseCircleOutlined />}
                  valueStyle={{ color: COLORS.error }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card skillguard-card">
                <Statistic
                  title="Benign Skills"
                  value={skillguardStats?.benign_skills || 0}
                  prefix={<CheckCircleOutlined />}
                  valueStyle={{ color: COLORS.success }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="metric-card skillguard-card">
                <Statistic
                  title="Total Detections"
                  value={skillguardStats?.total_detections || 0}
                  prefix={<SecurityScanOutlined />}
                  valueStyle={{ color: COLORS.purple }}
                />
              </Card>
            </Col>
          </Row>

          {/* SkillGuard Charts */}
          <Row gutter={[20, 20]} className="charts-row">
            <Col xs={24} lg={12}>
              <Card className="chart-card" title={<><SecurityScanOutlined /> Detection Results Distribution</>}>
                <div className="progress-list">
                  {skillguardResultData.map((item, index) => {
                    const percentage = totalSkillguardDetections > 0 ? ((item.value / totalSkillguardDetections) * 100).toFixed(1) : 0
                    return (
                      <div key={index} className="progress-item">
                        <div className="progress-header">
                          <div className="progress-label">
                            <span className="color-dot" style={{ backgroundColor: item.color }} />
                            <Text strong>{item.name}</Text>
                          </div>
                          <Text>{item.value.toLocaleString()} ({percentage}%)</Text>
                        </div>
                        <Progress
                          percent={parseFloat(percentage)}
                          strokeColor={item.color}
                          showInfo={false}
                        />
                      </div>
                    )
                  })}
                </div>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card className="chart-card" title={<><BarChartOutlined /> Detection Overview</>}>
                {renderDonut(skillguardResultData, totalSkillguardDetections)}
              </Card>
            </Col>
          </Row>

          {/* SkillGuard Tool Statistics */}
          <Row gutter={[20, 20]} className="tool-row-extra">
            <Col xs={24}>
              <Card className="chart-card" title={<><ExperimentOutlined /> Detection Tool Performance</>}>
                <div className="tool-stats-grid">
                  {[
                    { key: 'skill_security_scan', name: 'Skill Security Scan', icon: <SecurityScanOutlined />, color: COLORS.primary },
                    { key: 'llm_guard', name: 'LLM Guard', icon: <ExperimentOutlined />, color: COLORS.purple },
                    { key: 'skillguard_scan', name: 'SkillGuard Scan', icon: <SafetyCertificateOutlined />, color: COLORS.warning }
                  ].map((tool, index) => {
                    const ts = skillguardStats?.tool_stats?.[tool.key]
                    return (
                      <div key={index} className="tool-stat-card tool-stat-card-wide" style={{ borderColor: tool.color }}>
                        <div className="tool-icon" style={{ color: tool.color }}>
                          {tool.icon}
                        </div>
                        <Text strong className="tool-name">{tool.name}</Text>
                        <Text type="secondary" className="tool-count">
                          {ts ? `${ts.malicious} malicious / ${ts.total} total` : '0 detections'}
                        </Text>
                      </div>
                    )
                  })}
                </div>
              </Card>
            </Col>
          </Row>
        </div>
      </div>
    </div>
  )
}

export default Statistics
