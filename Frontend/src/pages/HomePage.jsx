import React, { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
import { Row, Col, Tag, Table, Spin } from 'antd'
import {
  ArrowRightOutlined,
  DatabaseOutlined,
  SafetyCertificateOutlined,
  GlobalOutlined,
  BugOutlined,
  CloudUploadOutlined,
  RocketOutlined,
  ClockCircleOutlined,
  FireOutlined,
  TrophyOutlined,
  CheckCircleOutlined,
  EyeOutlined,
  ExperimentOutlined,
  ThunderboltOutlined
} from '@ant-design/icons'
import { getStatistics, getLatestThreats, getPkgGuardStatistics } from '../services/api'
import { getSkillGuardStatistics } from '../services/skillguardApi'
import ThreatTrendsChart from '../components/ThreatTrendsChart'
import './HomePage.css'

const HomePage = () => {
  const [statistics, setStatistics] = useState({
    total_threats: 0,
    package_managers: [],
    confidence_distribution: {},
    data_sources: [],
    today_threats_count: 0,
    source_code_stats: {
      packages_with_source: 0,
      total_versions: 0
    }
  })
  const [latestPackages, setLatestPackages] = useState([])
  const [loading, setLoading] = useState(true)
  const [latestPackagesLoading, setLatestPackagesLoading] = useState(true)
  const [pyguardStats, setPyguardStats] = useState(null)
  const [skillguardStats, setSkillguardStats] = useState(null)

  useEffect(() => {
    const fetchStatistics = async () => {
      try {
        const data = await getStatistics()
        setStatistics(data)
      } catch (error) {
        console.error('Failed to fetch statistics:', error)
      } finally {
        setLoading(false)
      }
    }

    const fetchLatestPackages = async () => {
      try {
        const data = await getLatestThreats()
        setLatestPackages(data.latest_packages || [])
      } catch (error) {
        console.error('Failed to fetch latest packages:', error)
      } finally {
        setLatestPackagesLoading(false)
      }
    }

    const fetchPyguardStats = async () => {
      try {
        const data = await getPkgGuardStatistics()
        setPyguardStats(data)
      } catch (error) {
        console.error('Failed to fetch PyGuard statistics:', error)
      }
    }

    const fetchSkillguardStats = async () => {
      try {
        const data = await getSkillGuardStatistics()
        setSkillguardStats(data)
      } catch (error) {
        console.error('Failed to fetch SkillGuard statistics:', error)
      }
    }

    fetchStatistics()
    fetchLatestPackages()
    fetchPyguardStats()
    fetchSkillguardStats()
  }, [])

  const formatNumber = (num) => {
    if (num >= 1e6) return (num / 1e6).toFixed(2).replace(/\.?0+$/, '') + 'M+'
    if (num >= 1000) {
      return (num / 1000).toFixed(1) + 'K+'
    }
    return num?.toLocaleString() || '0'
  }

  const formatDate = (dateString) => {
    if (!dateString) return 'Unknown'
    try {
      const date = new Date(dateString)
      const now = new Date()
      const diff = now - date
      const minutes = Math.floor(diff / 60000)
      const hours = Math.floor(diff / 3600000)
      const days = Math.floor(diff / 86400000)

      if (minutes < 60) return `${minutes}m ago`
      if (hours < 24) return `${hours}h ago`
      if (days < 7) return `${days}d ago`
      return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
    } catch {
      return 'Unknown'
    }
  }

  const getConfidenceColor = (confidence) => {
    switch (confidence?.toLowerCase()) {
      case 'high': return 'success'
      case 'medium': return 'warning'
      case 'low': return 'error'
      default: return 'default'
    }
  }

  const getPackageManagerColor = (pm) => {
    const colors = {
      'pypi': '#3776ab',
      'npm': '#cb3837',
      'maven': '#f58220',
      'nuget': '#004880',
      'rubygem': '#cc342d',
      'go': '#00add8'
    }
    return colors[pm?.toLowerCase()] || '#64748b'
  }

  // AI ecosystems are highlighted on the top row; traditional registries sit below.
  const aiEcosystems = [
    { name: 'MCP', logo: '/logos/mcp.svg', active: true, badge: 'AI' },
    { name: 'Skills', icon: '⚡', active: true, badge: 'AI' },
  ]
  const traditionalEcosystems = [
    { name: 'PyPI', logo: '/logos/pypi.svg', active: true },
    { name: 'NPM', logo: '/logos/npm.svg', active: true },
    { name: 'Maven', logo: '/logos/maven.svg', active: true },
    { name: 'Go', logo: '/logos/Golang.svg', active: true },
    { name: 'NuGet', icon: '🔮', active: true },
    { name: 'RubyGems', logo: '/logos/rubygems.svg', active: true },
  ]

  const renderEcosystem = (eco, index) => (
    <div key={index} className={`ecosystem-item ${eco.active ? 'active' : ''}`}>
      {eco.logo ? (
        <img src={eco.logo} alt={eco.name} className="ecosystem-logo" />
      ) : (
        <span className="ecosystem-icon">{eco.icon}</span>
      )}
      <span className="ecosystem-name">{eco.name}</span>
      {eco.badge && <Tag color="cyan" className="ecosystem-badge">{eco.badge}</Tag>}
    </div>
  )

  const latestColumns = [
    {
      title: 'Package',
      dataIndex: 'package_name',
      key: 'package_name',
      render: (name, record) => (
        <Link to={`/threats/${record.id}`} className="package-link">
          {name}
        </Link>
      ),
    },
    {
      title: 'Registry',
      dataIndex: 'package_manager',
      key: 'package_manager',
      render: (pm) => (
        <Tag className={`pm-tag pm-tag-${pm?.toLowerCase() || 'unknown'}`}>
          {pm?.toUpperCase()}
        </Tag>
      ),
    },
    {
      title: 'Confidence',
      dataIndex: 'confidence_level',
      key: 'confidence_level',
      render: (level) => (
        <Tag color={getConfidenceColor(level)}>
          {level?.toUpperCase() || 'UNKNOWN'}
        </Tag>
      ),
    },
    {
      title: 'Discovered',
      dataIndex: 'collected_time',
      key: 'collected_time',
      render: (time) => (
        <span className="time-text">{formatDate(time)}</span>
      ),
    },
    {
      title: '',
      key: 'action',
      width: 60,
      render: (_, record) => (
        <Link to={`/threats/${record.id}`} className="view-link">
          <EyeOutlined />
        </Link>
      ),
    },
  ]

  return (
    <div className="home-page">
      {/* Hero Section */}
      <section className="hero-section">
        <div className="hero-bg">
          <div className="hero-gradient" />
          <div className="hero-grid" />
          {/* Animated decorative elements */}
          <div className="hero-orb hero-orb-1" />
          <div className="hero-orb hero-orb-2" />
          <div className="hero-orb hero-orb-3" />
          <div className="hero-scanline" />
        </div>
        <div className="hero-container">
          <div className="hero-content">
            <div className="hero-badge">
              <TrophyOutlined />
              <span>CCF Software Conference - 1st Prize (Top 2)</span>
            </div>
            <h1 className="hero-title">
              Knowledge-Driven
              <span className="hero-title-accent"> Supply Chain Security</span>
            </h1>
            <p className="hero-subtitle">
              Protecting AI and Software Ecosystems with Real-time Threat Intelligence
            </p>
            <p className="hero-description">
              Comprehensive malicious package detection platform powered by PhD researchers.
              Monitor 24+ intelligence sources with 97.91% precision.
            </p>
            <div className="hero-actions">
              <Link to="/database" className="btn-hero-primary">
                Explore Platform
                <ArrowRightOutlined />
              </Link>
              <Link to="/about" className="btn-hero-secondary">
                View Research
              </Link>
            </div>
          </div>
          <div className="hero-stats">
            <div className="hero-stat">
              <div className="hero-stat-value">
                {loading ? '...' : formatNumber(statistics.total_threats)}
              </div>
              <div className="hero-stat-label">Threats Detected</div>
            </div>
            <div className="hero-stat-divider" />
            <div className="hero-stat">
              <div className="hero-stat-value">
                {loading ? '...' : (statistics.data_sources?.length || 24) + '+'}
              </div>
              <div className="hero-stat-label">Data Sources</div>
            </div>
            <div className="hero-stat-divider" />
            <div className="hero-stat">
              <div className="hero-stat-value">97.91%</div>
              <div className="hero-stat-label">Precision</div>
            </div>
          </div>
        </div>
      </section>

      {/* Products Section */}
      <section className="products-section">
        <div className="section-container">
          <div className="section-header">
            <span className="section-badge">Our Products</span>
            <h2 className="section-title">Comprehensive Security Platform</h2>
            <p className="section-subtitle">
              End-to-end supply chain security for traditional and AI ecosystems
            </p>
          </div>

          <Row gutter={[24, 24]} className="products-grid">
            <Col xs={24} md={12} lg={8}>
              <div className="product-card product-intelliradar">
                <div className="product-icon">
                  <DatabaseOutlined />
                </div>
                <div className="product-badge">Intelligence Platform</div>
                <h3 className="product-title">IntelliRadar</h3>
                <p className="product-description">
                  LLM-powered threat intelligence collection from 24+ unstructured sources.
                  Real-time monitoring with multi-source validation.
                </p>
                <ul className="product-features">
                  <li><CheckCircleOutlined /> {loading ? '…' : formatNumber(statistics.total_threats)} malicious packages</li>
                  <li><CheckCircleOutlined /> 7x24 real-time monitoring</li>
                  <li><CheckCircleOutlined /> Multi-source validation</li>
                </ul>
                <Link to="/database" className="product-link">
                  Explore Database <ArrowRightOutlined />
                </Link>
              </div>
            </Col>

            <Col xs={24} md={12} lg={8}>
              <div className="product-card product-pyguard">
                <div className="product-icon">
                  <BugOutlined />
                </div>
                <div className="product-badge">Detection Platform</div>
                <h3 className="product-title">PkgGuard</h3>
                <p className="product-description">
                  Knowledge-mining framework for detecting malicious packages.
                  Multi-tool integration with automated analysis pipeline.
                </p>
                <ul className="product-features">
                  <li><CheckCircleOutlined /> 5 detection tools integrated</li>
                  <li><CheckCircleOutlined /> PyPI, NPM, Maven support</li>
                  <li><CheckCircleOutlined /> Automated pipeline</li>
                </ul>
                <Link to="/pyguard" className="product-link">
                  View Monitor <ArrowRightOutlined />
                </Link>
              </div>
            </Col>

            <Col xs={24} md={12} lg={8}>
              <div className="product-card product-ai">
                <div className="product-icon">
                  <ThunderboltOutlined />
                </div>
                <div className="product-badge">AI Security</div>
                <h3 className="product-title">SkillGuard</h3>
                <p className="product-description">
                  Security scanning for Claude Skills marketplace.
                  Automated GitHub download and multi-tool detection pipeline.
                </p>
                <ul className="product-features">
                  <li><CheckCircleOutlined /> Claude Skills scanning</li>
                  <li><CheckCircleOutlined /> GitHub repo analysis</li>
                  <li><CheckCircleOutlined /> Automated detection pipeline</li>
                </ul>
                <Link to="/skillguard" className="product-link">
                  View Skills <ArrowRightOutlined />
                </Link>
              </div>
            </Col>
          </Row>

          <div className="products-extra">
            <Link to="/userdetect" className="extra-card">
              <CloudUploadOutlined className="extra-icon" />
              <div className="extra-content">
                <h4>User Detection</h4>
                <p>Upload packages for on-demand security scanning</p>
              </div>
              <ArrowRightOutlined className="extra-arrow" />
            </Link>
            <Link to="/pipeline-monitor" className="extra-card">
              <RocketOutlined className="extra-icon" />
              <div className="extra-content">
                <h4>Pipeline Monitor</h4>
                <p>Track real-time detection task progress</p>
              </div>
              <ArrowRightOutlined className="extra-arrow" />
            </Link>
          </div>
        </div>
      </section>

      {/* Live Data Section */}
      <section className="data-section">
        <div className="section-container">
          <div className="section-header">
            <span className="section-badge">
              <FireOutlined /> Live Data
            </span>
            <h2 className="section-title">Real-time Threat Intelligence</h2>
            <p className="section-subtitle">
              Latest discoveries from our continuous monitoring system
            </p>
          </div>

          <Row gutter={[24, 24]}>
            <Col xs={24} lg={14}>
              <div className="data-card">
                <div className="data-card-header">
                  <h3><FireOutlined /> Latest Malicious Packages</h3>
                  <Link to="/database" className="data-card-link">
                    View All <ArrowRightOutlined />
                  </Link>
                </div>
                <div className="data-card-body">
                  {latestPackagesLoading ? (
                    <div className="data-loading">
                      <Spin />
                    </div>
                  ) : (
                    <Table
                      dataSource={latestPackages.slice(0, 10)}
                      columns={latestColumns}
                      rowKey="id"
                      pagination={false}
                      size="small"
                      className="latest-table"
                    />
                  )}
                </div>
              </div>
            </Col>

            <Col xs={24} lg={10}>
              <div className="data-card">
                <div className="data-card-header">
                  <h3><ClockCircleOutlined /> Threat Discovery Trends</h3>
                </div>
                <div className="data-card-body chart-body">
                  <ThreatTrendsChart />
                </div>
              </div>
            </Col>
          </Row>

          <Row gutter={[24, 24]} className="stats-row">
            <Col xs={12} sm={6}>
              <div className="stat-card">
                <div className="stat-icon stat-icon-threats">
                  <SafetyCertificateOutlined />
                </div>
                <div className="stat-content">
                  <div className="stat-value">
                    {loading ? '...' : formatNumber(statistics.total_threats)}
                  </div>
                  <div className="stat-label">Total Threats</div>
                </div>
              </div>
            </Col>
            <Col xs={12} sm={6}>
              <div className="stat-card">
                <div className="stat-icon stat-icon-sources">
                  <GlobalOutlined />
                </div>
                <div className="stat-content">
                  <div className="stat-value">
                    {loading ? '...' : (statistics.package_managers?.length || 6)}
                  </div>
                  <div className="stat-label">Ecosystems</div>
                </div>
              </div>
            </Col>
            <Col xs={12} sm={6}>
              <div className="stat-card">
                <div className="stat-icon stat-icon-today">
                  <RocketOutlined />
                </div>
                <div className="stat-content">
                  <div className="stat-value">
                    {loading ? '...' : statistics.today_threats_count || 0}
                  </div>
                  <div className="stat-label">Today's Discoveries</div>
                </div>
              </div>
            </Col>
            <Col xs={12} sm={6}>
              <div className="stat-card">
                <div className="stat-icon stat-icon-precision">
                  <CheckCircleOutlined />
                </div>
                <div className="stat-content">
                  <div className="stat-value">
                    {loading ? '...' : formatNumber(statistics.source_code_stats?.total_versions || 0)}
                  </div>
                  <div className="stat-label">Source Versions</div>
                </div>
              </div>
            </Col>
          </Row>
        </div>
      </section>

      {/* PyGuard & SkillGuard Overview */}
      <section className="detection-overview-section">
        <div className="section-container">
          <Row gutter={[24, 24]}>
            {/* PyGuard Overview */}
            <Col xs={24} lg={12}>
              <div className="data-card detection-overview-card">
                <div className="data-card-header">
                  <h3><BugOutlined /> PkgGuard Detection Overview</h3>
                  <Link to="/pyguard" className="data-card-link">
                    View Details <ArrowRightOutlined />
                  </Link>
                </div>
                <div className="data-card-body">
                  {pyguardStats ? (
                    <Row gutter={[16, 20]}>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#f59e0b' }}>
                            {formatNumber(pyguardStats.total_packages || 0)}
                          </div>
                          <div className="detection-stat-label">Total Packages</div>
                        </div>
                      </Col>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#ff4d4f' }}>
                            {formatNumber(pyguardStats.malicious_packages || 0)}
                          </div>
                          <div className="detection-stat-label">Malicious</div>
                        </div>
                      </Col>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#52c41a' }}>
                            {formatNumber(pyguardStats.benign_packages || 0)}
                          </div>
                          <div className="detection-stat-label">Benign</div>
                        </div>
                      </Col>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#722ed1' }}>
                            {formatNumber(pyguardStats.total_detections || 0)}
                          </div>
                          <div className="detection-stat-label">Total Detections</div>
                        </div>
                      </Col>
                    </Row>
                  ) : (
                    <div className="data-loading"><Spin /></div>
                  )}
                </div>
              </div>
            </Col>

            {/* SkillGuard Overview */}
            <Col xs={24} lg={12}>
              <div className="data-card detection-overview-card">
                <div className="data-card-header">
                  <h3><ThunderboltOutlined /> SkillGuard Detection Overview</h3>
                  <Link to="/skillguard" className="data-card-link">
                    View Details <ArrowRightOutlined />
                  </Link>
                </div>
                <div className="data-card-body">
                  {skillguardStats ? (
                    <Row gutter={[16, 20]}>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#f59e0b' }}>
                            {formatNumber(skillguardStats.total_skills || 0)}
                          </div>
                          <div className="detection-stat-label">Total Skills</div>
                        </div>
                      </Col>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#ff4d4f' }}>
                            {formatNumber(skillguardStats.malicious_skills || 0)}
                          </div>
                          <div className="detection-stat-label">Malicious</div>
                        </div>
                      </Col>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#52c41a' }}>
                            {formatNumber(skillguardStats.benign_skills || 0)}
                          </div>
                          <div className="detection-stat-label">Benign</div>
                        </div>
                      </Col>
                      <Col span={12}>
                        <div className="detection-stat">
                          <div className="detection-stat-value" style={{ color: '#722ed1' }}>
                            {formatNumber(skillguardStats.total_detections || 0)}
                          </div>
                          <div className="detection-stat-label">Total Detections</div>
                        </div>
                      </Col>
                    </Row>
                  ) : (
                    <div className="data-loading"><Spin /></div>
                  )}
                </div>
              </div>
            </Col>
          </Row>
        </div>
      </section>

      {/* Ecosystem Coverage */}
      <section className="ecosystem-section">
        <div className="section-container">
          <div className="section-header">
            <span className="section-badge">Coverage</span>
            <h2 className="section-title">7x24 Real-time Monitoring</h2>
            <p className="section-subtitle">
              Comprehensive coverage across package ecosystems
            </p>
          </div>

          <div className="ecosystem-grid ecosystem-grid-ai">
            {aiEcosystems.map(renderEcosystem)}
          </div>
          <div className="ecosystem-grid ecosystem-grid-traditional">
            {traditionalEcosystems.map(renderEcosystem)}
          </div>
        </div>
      </section>

      {/* Threat Intelligence Reports */}
      <section className="reports-section">
        <div className="section-container">
          <div className="section-header">
            <span className="section-badge">
              <ExperimentOutlined /> Intelligence
            </span>
            <h2 className="section-title">Threat Intelligence Reports</h2>
            <p className="section-subtitle">
              In-depth analysis and insights from our security research team
            </p>
          </div>

          <Row gutter={[24, 24]} className="reports-grid">
            <Col xs={24} md={8}>
              <Link to="/database" className="report-card">
                <div className="report-card-accent report-accent-danger" />
                <div className="report-meta">
                  <span className="report-category">Threat Analysis</span>
                  <span className="report-date">Ongoing</span>
                </div>
                <h3 className="report-title">Malicious Package Landscape: PyPI & NPM Ecosystem Threats</h3>
                <p className="report-excerpt">
                  Comprehensive analysis of supply chain attack vectors across major package registries, including typosquatting and dependency confusion patterns.
                </p>
                <span className="report-read-more">
                  Explore Database <ArrowRightOutlined />
                </span>
              </Link>
            </Col>

            <Col xs={24} md={8}>
              <Link to="/skillguard" className="report-card">
                <div className="report-card-accent report-accent-purple" />
                <div className="report-meta">
                  <span className="report-category">AI Security</span>
                  <span className="report-date">New</span>
                </div>
                <h3 className="report-title">Securing the AI Agent Ecosystem: Claude Skills Analysis</h3>
                <p className="report-excerpt">
                  First-of-its-kind security audit of AI agent skill marketplaces, uncovering prompt injection and data exfiltration risks in skill definitions.
                </p>
                <span className="report-read-more">
                  View Report <ArrowRightOutlined />
                </span>
              </Link>
            </Col>

            <Col xs={24} md={8}>
              <Link to="/statistics" className="report-card">
                <div className="report-card-accent report-accent-cyan" />
                <div className="report-meta">
                  <span className="report-category">Detection Metrics</span>
                  <span className="report-date">Real-time</span>
                </div>
                <h3 className="report-title">Detection Performance: Multi-Tool Analysis Pipeline Benchmarks</h3>
                <p className="report-excerpt">
                  Performance benchmarks across our integrated detection tools, comparing precision, recall, and execution time across ecosystems.
                </p>
                <span className="report-read-more">
                  View Statistics <ArrowRightOutlined />
                </span>
              </Link>
            </Col>
          </Row>
        </div>
      </section>

      {/* Research Section */}
      <section className="research-section">
        <div className="section-container">
          <div className="research-card">
            <div className="research-content">
              <div className="research-badge">
                <TrophyOutlined /> Research Achievement
              </div>
              <h2 className="research-title">
                CCF China Software Conference
                <br />
                Prototype Competition 1st Prize
              </h2>
              <p className="research-description">
                Our platform is powered by cutting-edge research published at top-tier academic conferences (CCF-A),
                backed by PhD researchers.
              </p>
              <div className="research-venues">
                <div className="venue-tag">
                  <span className="venue-indicator venue-indicator-blue" />
                  <span>USENIX Security 2026</span>
                </div>
                <div className="venue-tag">
                  <span className="venue-indicator venue-indicator-cyan" />
                  <span>ICSE 2026</span>
                </div>
                <div className="venue-tag">
                  <span className="venue-indicator venue-indicator-green" />
                  <span>WWW 2026</span>
                </div>
                <div className="venue-tag">
                  <span className="venue-indicator venue-indicator-amber" />
                  <span>ASE 2023</span>
                </div>
              </div>
              <Link to="/about" className="research-link">
                Learn More About Our Research <ArrowRightOutlined />
              </Link>
            </div>
            <div className="research-visual">
              <div className="research-papers-grid">
                <div className="paper-card-new">
                  <div className="paper-venue-new">USENIX</div>
                  <div className="paper-title-new">PyGuard</div>
                </div>
                <div className="paper-card-new">
                  <div className="paper-venue-new">ICSE</div>
                  <div className="paper-title-new">IntelliRadar</div>
                </div>
                <div className="paper-card-new">
                  <div className="paper-venue-new">WWW</div>
                  <div className="paper-title-new">IntelGuard</div>
                </div>
                <div className="paper-card-new">
                  <div className="paper-venue-new">ASE</div>
                  <div className="paper-title-new">Empirical Study</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* CTA Section */}
      <section className="cta-section">
        <div className="section-container">
          <div className="cta-content">
            <h2 className="cta-title">Start Protecting Your Supply Chain</h2>
            <p className="cta-description">
              Join organizations worldwide using MaliVerse for supply chain security
            </p>
            <div className="cta-actions">
              <Link to="/database" className="btn-cta-primary">
                Explore Database
                <ArrowRightOutlined />
              </Link>
              <a href="mailto:maliverse.dev@gmail.com" className="btn-cta-secondary">
                Contact Us
              </a>
            </div>
          </div>
        </div>
      </section>
    </div>
  )
}

export default HomePage
