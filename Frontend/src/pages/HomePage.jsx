import React, { useState, useEffect } from 'react'
import { Card, Row, Col, Statistic, Button, Typography, Space, Progress, Tag, List, Timeline, Table } from 'antd'
import { Link } from 'react-router-dom'
import { 
  DatabaseOutlined, 
  SafetyOutlined, 
  WarningOutlined, 
  TrophyOutlined,
  ArrowRightOutlined,
  ThunderboltOutlined,
  GlobalOutlined,
  ClockCircleOutlined,
  FireOutlined,
  SafetyCertificateOutlined,
  BugOutlined,
  SearchOutlined,
  BarChartOutlined,
  EyeOutlined,
  SecurityScanOutlined,
  RocketOutlined,
  CodeOutlined,
  FileTextOutlined,
  CheckCircleOutlined
} from '@ant-design/icons'
import { getStatistics, getLatestThreats } from '../services/api'
import ThreatTrendsChart from '../components/ThreatTrendsChart'
import './HomePage.css'

const { Title, Paragraph, Text } = Typography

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

    fetchStatistics()
    fetchLatestPackages()
  }, [])

  const getHighConfidenceCount = () => {
    return statistics.confidence_distribution?.high || 0
  }

  const getMediumConfidenceCount = () => {
    return statistics.confidence_distribution?.medium || 0
  }

  const getDataSourcesCount = () => {
    return statistics.data_sources?.length || 0
  }

  const getLowConfidenceCount = () => {
    return statistics.confidence_distribution?.low || 0
  }

  const getTopPackageManagers = () => {
    if (!statistics.package_managers) return []
    return statistics.package_managers.slice(0, 5).map(pm => ({
      name: pm._id,
      count: pm.count,
      percentage: Math.round((pm.count / statistics.total_threats) * 100)
    }))
  }

  const getTopDataSources = () => {
    if (!statistics.data_sources) return []
    return statistics.data_sources.slice(0, 5).map(ds => ({
      name: ds._id,
      count: ds.count,
      percentage: Math.round((ds.count / statistics.total_threats) * 100)
    }))
  }

  const getRecentThreatsCount = () => {
    // Assuming we have recent threats data
    return statistics.recent_threats_count || Math.floor(statistics.total_threats * 0.15)
  }

  const formatDate = (dateString) => {
    if (!dateString) return 'Unknown'
    try {
      const date = new Date(dateString)
      return date.toLocaleDateString('en-US', {
        year: 'numeric',
        month: 'short',
        day: 'numeric'
      })
    } catch {
      return 'Unknown'
    }
  }

  const getConfidenceColor = (confidence) => {
    switch (confidence?.toLowerCase()) {
      case 'high': return '#52c41a'
      case 'medium': return '#faad14'
      case 'low': return '#ff4d4f'
      default: return '#d9d9d9'
    }
  }

  const getPackageManagerColor = (pm) => {
    const colors = {
      'pypi': '#3776ab',
      'npm': '#cb3837',
      'maven': '#f58220',
      'nuget': '#004880',
      'rubygems': '#cc342d',
      'packagist': '#777bb4',
      'crates.io': '#ce422b',
      'go': '#00add8'
    }
    return colors[pm?.toLowerCase()] || '#1890ff'
  }

  return (
    <div className="homepage">
      <div className="hero-section">
        <div className="hero-content">
          <Title level={1} className="hero-title">
            🛡️ MaliVerse
          </Title>
          <Title level={2} className="hero-subtitle">
            Malicious Package Intelligence Platform
          </Title>
          <Paragraph className="hero-description">
            Comprehensive threat intelligence database for malicious packages across 
            multiple package managers. Stay protected with real-time security insights 
            and detailed vulnerability information.
          </Paragraph>
          <Space size="large" className="hero-actions">
            <Link to="/database">
              <Button type="primary" size="large" icon={<DatabaseOutlined />}>
                Explore Database
                <ArrowRightOutlined />
              </Button>
            </Link>
          </Space>
        </div>
      </div>

      <div className="stats-section">
        <Row gutter={[24, 24]}>
          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card" loading={loading}>
              <Statistic
                title="Total Threats"
                value={statistics.total_threats}
                prefix={<WarningOutlined style={{ color: '#ff4d4f' }} />}
                valueStyle={{ color: '#ff4d4f', fontSize: '32px', fontWeight: 'bold' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card" loading={loading}>
              <Statistic
                title="High Confidence"
                value={getHighConfidenceCount()}
                prefix={<SafetyOutlined style={{ color: '#52c41a' }} />}
                valueStyle={{ color: '#52c41a', fontSize: '32px', fontWeight: 'bold' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card" loading={loading}>
              <Statistic
                title="Data Sources"
                value={getDataSourcesCount()}
                prefix={<GlobalOutlined style={{ color: '#1890ff' }} />}
                valueStyle={{ color: '#1890ff', fontSize: '32px', fontWeight: 'bold' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card" loading={loading}>
              <Statistic
                title="Today's Discoveries"
                value={statistics.today_threats_count || 0}
                prefix={<RocketOutlined style={{ color: '#13c2c2' }} />}
                valueStyle={{ color: '#13c2c2', fontSize: '32px', fontWeight: 'bold' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card" loading={loading}>
              <Statistic
                title="Packages with Source Code"
                value={statistics.source_code_stats?.packages_with_source || 0}
                prefix={<CodeOutlined style={{ color: '#722ed1' }} />}
                valueStyle={{ color: '#722ed1', fontSize: '32px', fontWeight: 'bold' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card" loading={loading}>
              <Statistic
                title="Source Code Versions"
                value={statistics.source_code_stats?.total_versions || 0}
                prefix={<FileTextOutlined style={{ color: '#eb2f96' }} />}
                valueStyle={{ color: '#eb2f96', fontSize: '32px', fontWeight: 'bold' }}
              />
            </Card>
          </Col>
        </Row>
      </div>

      {/* Latest Malicious Packages */}
      <div className="latest-packages-section">
        <Card 
          title={
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <FireOutlined style={{ color: '#ff4d4f' }} />
              <span>Latest Malicious Packages</span>
            </div>
          }
          className="latest-packages-card"
          loading={latestPackagesLoading}
        >
          <Table
            dataSource={latestPackages}
            rowKey="id"
            pagination={false}
            size="middle"
            className="latest-packages-table"
            columns={[
              {
                title: 'Package Name',
                dataIndex: 'package_name',
                key: 'package_name',
                render: (name, record) => (
                  <Link 
                    to={`/threats/${record.id}`}
                    className="package-name-link"
                  >
                    {name}
                  </Link>
                ),
                width: '25%',
              },
              {
                title: 'Package Manager',
                dataIndex: 'package_manager',
                key: 'package_manager',
                render: (pm) => (
                  <Tag 
                    color={getPackageManagerColor(pm)}
                    className="package-manager-tag"
                  >
                    {pm?.toUpperCase()}
                  </Tag>
                ),
                width: '15%',
                align: 'center',
              },
              {
                title: 'Version',
                dataIndex: 'version',
                key: 'version',
                render: (version) => {
                  if (!version || version === 'Unknown') {
                    return <Text type="secondary">N/A</Text>;
                  }
                  // 如果是数组，直接转换成字符串显示整个列表
                  if (Array.isArray(version)) {
                    return <Text code>{JSON.stringify(version)}</Text>;
                  }
                  // 如果是字符串，直接显示
                  return <Text code>{version}</Text>;
                },
                width: '20%',
                align: 'left',
              },
              {
                title: 'Confidence',
                dataIndex: 'confidence_level',
                key: 'confidence_level',
                render: (confidence) => (
                  <Tag 
                    color={getConfidenceColor(confidence)}
                    className="confidence-tag"
                  >
                    {confidence?.toUpperCase() || 'UNKNOWN'}
                  </Tag>
                ),
                width: '15%',
                align: 'center',
              },
              {
                title: 'Last Updated',
                dataIndex: 'collected_time',
                key: 'collected_time',
                render: (time) => (
                  <Space>
                    <ClockCircleOutlined style={{ color: '#8c8c8c' }} />
                    <Text type="secondary">{formatDate(time)}</Text>
                  </Space>
                ),
                width: '20%',
                align: 'center',
              },
              {
                title: 'Action',
                key: 'action',
                render: (_, record) => (
                  <Link to={`/threats/${record.id}`}>
                    <Button type="link" size="small" icon={<EyeOutlined />}>
                      View
                    </Button>
                  </Link>
                ),
                width: '10%',
                align: 'center',
              },
            ]}
            locale={{
              emptyText: latestPackagesLoading ? 'Loading...' : 'No recent packages found'
            }}
          />
          <div style={{ textAlign: 'center', marginTop: '16px' }}>
            <Link to="/database">
              <Button type="primary" icon={<DatabaseOutlined />}>
                View All Packages
                <ArrowRightOutlined />
              </Button>
            </Link>
          </div>
        </Card>
      </div>

      {/* Threat Trends Chart */}
      <div className="trends-section">
        <ThreatTrendsChart />
      </div>

      <div className="detailed-stats-section">
        <Row gutter={[24, 24]} className="detail-row">
          {/* Confidence Distribution */}
          <Col xs={24} md={12} lg={8} className="detail-col">
            <Card 
              title={<><SafetyCertificateOutlined /> Confidence Distribution</>} 
              className="detail-card"
              loading={loading}
            >
              <div className="detail-card-body confidence-card">
                <div className="confidence-item">
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                    <Text strong style={{ color: '#52c41a' }}>High Confidence</Text>
                    <Text>{getHighConfidenceCount()}</Text>
                  </div>
                  <Progress 
                    percent={Math.round((getHighConfidenceCount() / statistics.total_threats) * 100)} 
                    strokeColor="#52c41a"
                    showInfo={false}
                  />
                </div>
                <div className="confidence-item">
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                    <Text strong style={{ color: '#faad14' }}>Medium Confidence</Text>
                    <Text>{getMediumConfidenceCount()}</Text>
                  </div>
                  <Progress 
                    percent={Math.round((getMediumConfidenceCount() / statistics.total_threats) * 100)} 
                    strokeColor="#faad14"
                    showInfo={false}
                  />
                </div>
                <div className="confidence-item">
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                    <Text strong style={{ color: '#ff4d4f' }}>Low Confidence</Text>
                    <Text>{getLowConfidenceCount()}</Text>
                  </div>
                  <Progress 
                    percent={Math.round((getLowConfidenceCount() / statistics.total_threats) * 100)} 
                    strokeColor="#ff4d4f"
                    showInfo={false}
                  />
                </div>
              </div>
            </Card>
          </Col>

          {/* Top Package Managers */}
          <Col xs={24} md={12} lg={8} className="detail-col">
            <Card 
              title={<><DatabaseOutlined /> Top Package Managers</>} 
              className="detail-card"
              loading={loading}
            >
              <div className="detail-card-body">
                <List
                  size="small"
                  dataSource={getTopPackageManagers()}
                  className="detail-card-list"
                  renderItem={(item) => (
                    <List.Item>
                      <div className="detail-list-row">
                        <Space>
                          <Tag color="blue">{item.name?.toUpperCase() || 'UNKNOWN'}</Tag>
                        </Space>
                        <Space>
                          <Text strong>{item.count}</Text>
                          <Text type="secondary">({item.percentage}%)</Text>
                        </Space>
                      </div>
                    </List.Item>
                  )}
                />
              </div>
            </Card>
          </Col>

          {/* Top Data Sources */}
          <Col xs={24} md={12} lg={8} className="detail-col">
            <Card 
              title={<><GlobalOutlined /> Top Data Sources</>} 
              className="detail-card"
              loading={loading}
            >
              <div className="detail-card-body">
                <List
                  size="small"
                  dataSource={getTopDataSources()}
                  className="detail-card-list"
                  renderItem={(item) => (
                    <List.Item>
                      <div className="detail-list-row">
                        <Space>
                          <Tag color="green">{item.name?.toUpperCase() || 'UNKNOWN'}</Tag>
                        </Space>
                        <Space>
                          <Text strong>{item.count}</Text>
                          <Text type="secondary">({item.percentage}%)</Text>
                        </Space>
                      </div>
                    </List.Item>
                  )}
                />
              </div>
            </Card>
          </Col>
        </Row>
      </div>

      {/* Core Platforms Section */}
      <div className="platforms-section">
        <div className="section-header">
          <Title level={2} className="section-title">
            Core Platforms
          </Title>
          <Paragraph className="section-description">
            Comprehensive threat intelligence ecosystem powered by automated detection and real-time intelligence gathering
          </Paragraph>
        </div>
        
        <Row gutter={[32, 32]} justify="center" className="platforms-row">
          {/* IntelliRadar Platform */}
          <Col xs={24} lg={8} className="platform-col">
            <Card className="platform-card intelliradar-card" hoverable>
              <div className="platform-badge">
                <Tag color="#722ed1">🚀 AI-Powered</Tag>
              </div>
              <div className="platform-icon intelliradar-icon">
                <BarChartOutlined />
              </div>
              <div className="platform-card-body">
                <Title level={3}>IntelliRadar</Title>
                <Text className="platform-subtitle">LLM-Based Intelligence Platform</Text>
                <Paragraph className="platform-description">
                  Revolutionize threat detection with AI-powered intelligence gathering from 24+ sources (Twitter, blogs, forums). 
                  Extract and verify malicious packages in real-time, reducing intelligence lag from weeks to hours.
                </Paragraph>
                <div className="platform-features">
                  <div className="platform-feature-item">
                    <ThunderboltOutlined /> <Text>Real-time Intelligence</Text>
                  </div>
                  <div className="platform-feature-item">
                    <GlobalOutlined /> <Text>24+ Information Sources</Text>
                  </div>
                  <div className="platform-feature-item">
                    <SafetyCertificateOutlined /> <Text>Multi-source Validation</Text>
                  </div>
                </div>
                <Link to="/database">
                  <Button type="primary" size="large" block icon={<ArrowRightOutlined />} className="platform-button">
                    Explore IntelliRadar
                  </Button>
                </Link>
              </div>
            </Card>
          </Col>

          {/* Monitor Platform */}
          <Col xs={24} lg={8} className="platform-col">
            <Card className="platform-card monitor-card" hoverable>
              <div className="platform-badge">
                <Tag color="#13c2c2">⚡ Active Detection</Tag>
              </div>
              <div className="platform-icon monitor-icon">
                <SecurityScanOutlined />
              </div>
              <div className="platform-card-body">
                <Title level={3}>Monitor</Title>
                <Text className="platform-subtitle">Automated Detection Pipeline</Text>
                <Paragraph className="platform-description">
                  Continuous monitoring of newly published PyPI packages using advanced detection methods. 
                  Automated analysis pipeline ensures comprehensive coverage of emerging threats.
                </Paragraph>
                <div className="platform-features">
                  <div className="platform-feature-item">
                    <EyeOutlined /> <Text>Continuous Monitoring</Text>
                  </div>
                  <div className="platform-feature-item">
                    <BugOutlined /> <Text>Real-time Analysis</Text>
                  </div>
                  <div className="platform-feature-item">
                    <RocketOutlined /> <Text>Automated Pipeline</Text>
                  </div>
                </div>
                <Link to="/pyguard">
                  <Button type="primary" size="large" block icon={<ArrowRightOutlined />} className="platform-button">
                    View Pipeline Status
                  </Button>
                </Link>
              </div>
            </Card>
          </Col>

          {/* Pipeline Task */}
          <Col xs={24} lg={8} className="platform-col">
            <Card className="platform-card database-card" hoverable>
              <div className="platform-badge">
                <Tag color="#1890ff">🔄 Pipeline Tasks</Tag>
              </div>
              <div className="platform-icon database-icon">
                <DatabaseOutlined />
              </div>
              <div className="platform-card-body">
                <Title level={3}>Pipeline Task</Title>
                <Text className="platform-subtitle">Automated Task Management</Text>
                <Paragraph className="platform-description">
                  Monitor and manage automated detection pipeline tasks in real-time. 
                  Track task execution, review results, and manage the detection workflow.
                </Paragraph>
                <div className="platform-features">
                  <div className="platform-feature-item">
                    <ClockCircleOutlined /> <Text>Real-time Monitoring</Text>
                  </div>
                  <div className="platform-feature-item">
                    <RocketOutlined /> <Text>Task Management</Text>
                  </div>
                  <div className="platform-feature-item">
                    <CheckCircleOutlined /> <Text>Status Tracking</Text>
                  </div>
                </div>
                <Link to="/pipeline-monitor">
                  <Button type="primary" size="large" block icon={<ArrowRightOutlined />} className="platform-button">
                    View Pipeline Tasks
                  </Button>
                </Link>
              </div>
            </Card>
          </Col>
        </Row>
      </div>

      {/* Value Proposition Section */}
      <div className="value-section">
        <Row gutter={[48, 48]} align="middle" className="value-row">
          <Col xs={24} lg={12} className="value-text-col">
            <div className="value-content">
              <Tag color="red" className="value-tag">
                <FireOutlined /> Critical Challenge
              </Tag>
              <Title level={2} className="value-title">
                Closing the Intelligence Gap
              </Title>
              <Paragraph className="value-description">
                Traditional security databases suffer from <Text strong style={{color: '#ff4d4f'}}>weeks to months</Text> of delay 
                between threat discovery and database inclusion. During this gap, malicious packages can be downloaded 
                <Text strong style={{color: '#ff4d4f'}}> thousands of times</Text>.
              </Paragraph>
              <Paragraph className="value-description">
                <Text strong style={{color: '#52c41a'}}>MaliVerse IntelliRadar</Text> bridges this gap by automatically 
                monitoring 24+ unstructured intelligence sources (Twitter, blogs, forums) and using LLM-powered analysis 
                to extract and verify threats in real-time.
              </Paragraph>
              <div className="value-stats">
                <div className="value-stat-item">
                  <Title level={3} style={{color: '#ff4d4f', marginBottom: 0}}>72.4%</Title>
                  <Text type="secondary">Malicious packages remain in mirrors after removal</Text>
                </div>
                <div className="value-stat-item">
                  <Title level={3} style={{color: '#1890ff', marginBottom: 0}}>24+</Title>
                  <Text type="secondary">Intelligence sources monitored</Text>
                </div>
                <div className="value-stat-item">
                  <Title level={3} style={{color: '#52c41a', marginBottom: 0}}>Real-time</Title>
                  <Text type="secondary">Intelligence extraction with LLM</Text>
                </div>
              </div>
            </div>
          </Col>
          <Col xs={24} lg={12} className="value-visual-col">
            <Card className="timeline-card">
              <Title level={4} style={{marginBottom: 24, textAlign: 'center'}}>
                Traditional vs. IntelliRadar Response Time
              </Title>
              <Timeline mode="left" className="value-timeline">
                <Timeline.Item color="red" label="Day 0">
                  <Text strong>Malicious Package Published</Text>
                  <br />
                  <Text type="secondary">Attacker uploads malware to registry</Text>
                </Timeline.Item>
                <Timeline.Item color="orange" label="Day 1-7">
                  <Text strong>First Discovery & Disclosure</Text>
                  <br />
                  <Text type="secondary">Researchers post on Twitter/blogs</Text>
                  <br />
                  <Tag color="green" style={{marginTop: 8}}>✓ IntelliRadar detects here</Tag>
                </Timeline.Item>
                <Timeline.Item color="blue" label="Day 7-30">
                  <Text strong>Security Reports Published</Text>
                  <br />
                  <Text type="secondary">Companies release formal analysis</Text>
                </Timeline.Item>
                <Timeline.Item color="gray" label="Day 30-60">
                  <Text strong>Database Inclusion</Text>
                  <br />
                  <Text type="secondary">Traditional databases finally updated</Text>
                  <br />
                  <Tag color="red" style={{marginTop: 8}}>⚠ Weeks of exposure</Tag>
                </Timeline.Item>
              </Timeline>
            </Card>
          </Col>
        </Row>
      </div>
    </div>
  )
}

export default HomePage
