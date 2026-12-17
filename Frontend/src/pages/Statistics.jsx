import React, { useMemo } from 'react'
import { useQuery } from 'react-query'
import { Link } from 'react-router-dom'
import { Spin, Tooltip, Row, Col, Card, Statistic, Table, Tag } from 'antd'
import {
  BarChartOutlined,
  DatabaseOutlined,
  WarningOutlined,
  SafetyCertificateOutlined,
  BugOutlined,
  GlobalOutlined,
  CloudServerOutlined,
  FileSearchOutlined,
  PieChartOutlined,
  ThunderboltOutlined,
  RadarChartOutlined,
  ArrowRightOutlined,
} from '@ant-design/icons'
import { getStatistics, getPkgGuardStatistics, getSkillGuardStatistics } from '../services/api'
import './Statistics.css'

// Display names for the raw values stored by the collectors and scanners.
const ECOSYSTEM_NAMES = {
  npm: 'npm', pypi: 'PyPI', maven: 'Maven', nuget: 'NuGet', rubygem: 'RubyGems',
  go: 'Go', crates: 'crates.io', packagist: 'Packagist', vscode: 'VS Code',
  chrome: 'Chrome', mcp: 'MCP', skill: 'Agent skills', wordpress: 'WordPress',
}
const SOURCE_NAMES = {
  osv: 'OSV', github: 'GitHub Advisories', aikido: 'Aikido', snykdb: 'Snyk',
  phylum: 'Phylum', socketdev: 'Socket', sonatype: 'Sonatype', medium: 'Medium',
  checkmarx: 'Checkmarx', bleepingcomputer: 'BleepingComputer', jfrog: 'JFrog',
  reversinglabs: 'ReversingLabs', qianxin: 'QiAnXin', rhisac: 'RH-ISAC', datadoghq: 'Datadog', thehackernews: 'The Hacker News',
}
const TOOL_NAMES = {
  skill_security_scan: 'Skill Security Scan',
  cisco_skill_scanner: 'Cisco Skill Scanner',
  llm_guard: 'LLM Guard',
  clawdex: 'Clawdex',
  skillguard_scan: 'SkillGuard Scan',
}
// Tools no longer run on new skills; their rows are history.
const RETIRED_TOOLS = new Set(['llm_guard'])

const fmt = (n) => (n ?? 0).toLocaleString('en-US')
const pct = (part, whole, digits = 1) => (whole > 0 ? ((part / whole) * 100).toFixed(digits) : '0.0')

/** One bar split by verdict; the legend underneath carries the numbers. */
function VerdictStrip({ parts, total, label }) {
  const shown = parts.filter((p) => p.value > 0)
  return (
    <div className="stx-strip" aria-label={label}>
      <div className="stx-strip__bar">
        {shown.map((p) => (
          <Tooltip key={p.key} title={`${p.name}: ${fmt(p.value)} (${pct(p.value, total, 2)}%)`}>
            <span className={`stx-strip__seg stx-tone-${p.key}`} style={{ flexGrow: p.value }} />
          </Tooltip>
        ))}
      </div>
      <div className="stx-strip__legend">
        {parts.map((p) => (
          <div key={p.key} className="stx-legend-item">
            <i className={`stx-dot stx-tone-${p.key}`} />
            <span className="stx-legend-name">{p.name}</span>
            <span className="stx-legend-value">{fmt(p.value)}</span>
            <span className="stx-legend-pct">{pct(p.value, total)}%</span>
          </div>
        ))}
      </div>
    </div>
  )
}

/** Ranked horizontal bars: label, bar scaled to the largest row, value. */
function RankedBars({ rows, unit }) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  return (
    <div className="stx-ranked">
      {rows.map((r, i) => (
        <div key={r.key} className="stx-ranked__row">
          <span className="stx-ranked__name">{r.name}</span>
          <span className="stx-ranked__track">
            <span
              className="stx-ranked__fill"
              style={{ width: `${Math.max(0.8, (r.value / max) * 100)}%`, background: BAR_COLORS[i % BAR_COLORS.length] }}
            />
          </span>
          <span className="stx-ranked__value" title={`${fmt(r.value)} ${unit}`}>{fmt(r.value)}</span>
        </div>
      ))}
    </div>
  )
}

const BAR_COLORS = ['#1890ff', '#13c2c2', '#722ed1', '#2f54eb', '#eb2f96', '#fa8c16', '#52c41a', '#faad14', '#08979c', '#597ef7', '#9254de', '#f759ab', '#36cfc9']

/** A row of four headline numbers, same cards as the PkgGuard / SkillGuard pages. */
function StatRow({ items }) {
  return (
    <Row gutter={[16, 16]} className="stx-stat-row">
      {items.map((it) => (
        <Col key={it.title} xs={24} sm={12} lg={6}>
          <Card className="stx-stat-card">
            <Statistic title={it.title} value={it.value ?? 0} prefix={it.icon} valueStyle={{ color: it.color }} />
          </Card>
        </Col>
      ))}
    </Row>
  )
}

/** Engine heading: icon, name, one-line description, link to its database page. */
function SectionHead({ icon, name, summary, link }) {
  return (
    <div className="stx-section-head">
      <div>
        <h3 className="stx-section-title">{icon} {name}</h3>
        <p className="stx-section-summary">{summary}</p>
      </div>
      {link && (
        <Link to={link.to} className="stx-section-link">
          {link.label} <ArrowRightOutlined />
        </Link>
      )}
    </div>
  )
}

const verdictParts = (s) => [
  { key: 'malicious', name: 'Malicious', value: s?.malicious_detections || 0 },
  { key: 'benign', name: 'Benign', value: s?.clean_detections || 0 },
  { key: 'timeout', name: 'Timed out', value: s?.timeout_detections || 0 },
  { key: 'error', name: 'Error', value: s?.error_detections || 0 },
]

const Statistics = () => {
  const { data: intel, isLoading: l1 } = useQuery('intelliradar-statistics', getStatistics, { refetchInterval: 60000 })
  const { data: pkg, isLoading: l2 } = useQuery('pyguard-statistics', getPkgGuardStatistics, { refetchInterval: 60000 })
  const { data: skill, isLoading: l3 } = useQuery('skillguard-statistics', getSkillGuardStatistics, { refetchInterval: 60000 })

  const ecosystems = useMemo(
    () => (intel?.package_managers || [])
      .filter((r) => r._id)
      .map((r) => ({ key: r._id, name: ECOSYSTEM_NAMES[r._id] || r._id, value: r.count }))
      .sort((a, b) => b.value - a.value),
    [intel?.package_managers]
  )
  const sources = useMemo(
    () => (intel?.data_sources || [])
      .filter((r) => r._id)
      .slice(0, 10)
      .map((r) => ({ key: r._id, name: SOURCE_NAMES[r._id] || r._id, value: r.count })),
    [intel?.data_sources]
  )
  const confidence = intel?.confidence_distribution || {}
  const confidenceTotal = (confidence.high || 0) + (confidence.medium || 0) + (confidence.low || 0)

  const pkgParts = useMemo(() => verdictParts(pkg), [pkg])
  const pkgTotal = pkgParts.reduce((n, p) => n + p.value, 0)
  const skillParts = useMemo(() => verdictParts(skill), [skill])
  const skillTotal = skillParts.reduce((n, p) => n + p.value, 0)

  const tools = useMemo(
    () => Object.entries(skill?.tool_stats || {})
      .map(([key, t]) => ({ key, name: TOOL_NAMES[key] || key, retired: RETIRED_TOOLS.has(key), ...t }))
      .sort((a, b) => (a.retired - b.retired) || (b.total - a.total)),
    [skill?.tool_stats]
  )

  if (l1 || l2 || l3) {
    return (
      <div className="statistics-page stx-loading">
        <Spin size="large" />
      </div>
    )
  }

  const toolColumns = [
    {
      title: 'Scanner',
      dataIndex: 'name',
      key: 'name',
      render: (name, t) => (
        <span className="stx-tool-name">
          {name}
          {t.retired && <Tag style={{ marginLeft: 8 }}>retired</Tag>}
        </span>
      ),
    },
    { title: 'Skills scanned', dataIndex: 'total', key: 'total', align: 'right', render: fmt },
    {
      title: 'Malicious',
      dataIndex: 'malicious',
      key: 'malicious',
      align: 'right',
      render: (v) => <span style={{ color: '#ff4d4f', fontWeight: 600 }}>{fmt(v)}</span>,
    },
    { title: 'Benign', dataIndex: 'benign', key: 'benign', align: 'right', render: (v) => <span style={{ color: '#52c41a' }}>{fmt(v)}</span> },
    {
      title: 'Flag rate',
      key: 'rate',
      width: 220,
      render: (_, t) => {
        const rate = t.total > 0 ? t.malicious / t.total : 0
        return (
          <span className="stx-rate">
            <span className="stx-rate__track">
              <span className="stx-rate__fill" style={{ width: `${rate * 100}%` }} />
            </span>
            <span className="stx-rate__value">{(rate * 100).toFixed(1)}%</span>
          </span>
        )
      },
    },
  ]

  return (
    <div className="statistics-page">
      <div className="unified-hero">
        <h2 className="unified-hero-title"><BarChartOutlined /> Platform Statistics</h2>
        <p className="unified-hero-subtitle">
          {fmt(intel?.total_threats)} malicious packages tracked across {ecosystems.length} ecosystems,{' '}
          {fmt(pkg?.total_packages)} packages and {fmt(skill?.total_skills)} agent skills scanned
        </p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">IntelliRadar + PkgGuard + SkillGuard</span>
        </div>
      </div>

      <div className="database-content stx-content">
        {/* IntelliRadar */}
        <SectionHead
          icon={<RadarChartOutlined />}
          name="IntelliRadar"
          summary="Known malicious packages, merged from advisory databases and security research feeds"
          link={{ to: '/database', label: 'View database' }}
        />
        <StatRow items={[
          { title: 'Malicious Packages', value: intel?.total_threats, icon: <WarningOutlined />, color: '#ff4d4f' },
          { title: 'High Confidence', value: confidence.high, icon: <SafetyCertificateOutlined />, color: '#52c41a' },
          { title: 'Data Sources', value: intel?.data_sources?.length, icon: <CloudServerOutlined />, color: '#1890ff' },
          { title: "Today's Discoveries", value: intel?.today_threats_count, icon: <FileSearchOutlined />, color: '#722ed1' },
        ]} />
        <Row gutter={[16, 16]} className="stx-chart-row">
          <Col xs={24} lg={12}>
            <Card className="stx-chart-card" title={<><GlobalOutlined /> Threats by Ecosystem</>}>
              <RankedBars rows={ecosystems} unit="packages" />
            </Card>
          </Col>
          <Col xs={24} lg={12}>
            <Card className="stx-chart-card" title={<><DatabaseOutlined /> Records by Source (Top 10)</>}>
              <RankedBars rows={sources} unit="records" />
              <p className="stx-note">A package reported by several sources counts once per source.</p>
            </Card>
          </Col>
        </Row>
        <Card className="stx-chart-card stx-block" title={<><PieChartOutlined /> Confidence Distribution</>}>
          <VerdictStrip
            label="Confidence distribution"
            total={confidenceTotal}
            parts={[
              { key: 'high', name: 'High', value: confidence.high || 0 },
              { key: 'medium', name: 'Medium', value: confidence.medium || 0 },
              { key: 'low', name: 'Low', value: confidence.low || 0 },
            ]}
          />
        </Card>

        {/* PkgGuard */}
        <SectionHead
          icon={<BugOutlined />}
          name="PkgGuard"
          summary="New npm and PyPI releases, scanned by several independent detectors shortly after publication"
          link={{ to: '/pyguard', label: 'View packages' }}
        />
        <StatRow items={[
          { title: 'Total Packages', value: pkg?.total_packages, icon: <DatabaseOutlined />, color: '#1890ff' },
          { title: 'Malicious Packages', value: pkg?.malicious_packages, icon: <WarningOutlined />, color: '#ff4d4f' },
          { title: 'Benign Packages', value: pkg?.benign_packages, icon: <SafetyCertificateOutlined />, color: '#52c41a' },
          { title: 'Total Detections', value: pkg?.total_detections, icon: <BugOutlined />, color: '#722ed1' },
        ]} />
        <Card className="stx-chart-card stx-block" title={<><PieChartOutlined /> Detector Verdicts</>}>
          <VerdictStrip label="PkgGuard detector verdicts" total={pkgTotal} parts={pkgParts} />
          <p className="stx-note">
            One run per detector per package. Detectors often disagree, so a package can be
            flagged by one and cleared by another.
          </p>
        </Card>

        {/* SkillGuard */}
        <SectionHead
          icon={<ThunderboltOutlined />}
          name="SkillGuard"
          summary="Agent skills from ClawHub, SkillsMP, SkillHub and skills.sh, scanned after download"
          link={{ to: '/skillguard', label: 'View skills' }}
        />
        <StatRow items={[
          { title: 'Total Skills', value: skill?.total_skills, icon: <DatabaseOutlined />, color: '#1890ff' },
          { title: 'Malicious Skills', value: skill?.malicious_skills, icon: <WarningOutlined />, color: '#ff4d4f' },
          { title: 'Benign Skills', value: skill?.benign_skills, icon: <SafetyCertificateOutlined />, color: '#52c41a' },
          { title: 'Total Detections', value: skill?.total_detections, icon: <ThunderboltOutlined />, color: '#722ed1' },
        ]} />
        <Row gutter={[16, 16]} className="stx-chart-row">
          <Col xs={24} lg={10}>
            <Card className="stx-chart-card" title={<><PieChartOutlined /> Scanner Verdicts</>}>
              <VerdictStrip label="SkillGuard scanner verdicts" total={skillTotal} parts={skillParts} />
            </Card>
          </Col>
          <Col xs={24} lg={14}>
            <Card className="stx-chart-card stx-table-card" title={<><BarChartOutlined /> By Scanner</>}>
              <Table
                dataSource={tools}
                columns={toolColumns}
                rowKey="key"
                pagination={false}
                size="small"
                rowClassName={(t) => (t.retired ? 'stx-retired' : '')}
              />
            </Card>
          </Col>
        </Row>

        <p className="stx-foot">Figures refresh every few minutes.</p>
      </div>
    </div>
  )
}

export default Statistics
