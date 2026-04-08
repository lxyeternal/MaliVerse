import React, { useState, useEffect, useMemo } from 'react'
import {
  Table,
  Card,
  Input,
  Select,
  Button,
  Space,
  Tag,
  Typography,
  Row,
  Col,
  message,
  Tooltip,
  Statistic,
  Progress,
  Spin,
  Empty
} from 'antd'
import { Link, useSearchParams } from 'react-router-dom'
import {
  SearchOutlined,
  ReloadOutlined,
  EyeOutlined,
  SafetyCertificateOutlined,
  WarningOutlined,
  DatabaseOutlined,
  GithubOutlined,
  StarOutlined,
  FireOutlined,
  UserOutlined,
  FundOutlined,
  PieChartOutlined,
  BarChartOutlined,
  BranchesOutlined,
  SyncOutlined,
  AimOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  ExperimentOutlined
} from '@ant-design/icons'
import {
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid,
  Tooltip as RechartsTooltip, Legend, ResponsiveContainer
} from 'recharts'
import {
  getClawHubStatistics,
  getSkillGuardSkills,
  searchSkillGuardSkills
} from '../services/skillguardApi'
import './ClawHubAnalysis.css'

const { Title, Text } = Typography
const { Option } = Select

const COLORS = {
  malicious: '#EF4444',
  benign: '#10B981',
  timeout: '#F59E0B',
  error: '#F97316',
  not_scanned: '#94A3B8',
}

const RISK_COLORS = ['#10B981', '#22D3EE', '#3B82F6', '#F59E0B', '#EF4444', '#DC2626']

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div className="clawhub-chart-tooltip">
      <p className="tooltip-label">{label}</p>
      {payload.map((entry, index) => (
        <p key={index} style={{ color: entry.color || entry.fill }}>
          {entry.name}: {entry.value.toLocaleString()}
        </p>
      ))}
    </div>
  )
}

const ClawHubAnalysis = () => {
  const [searchParams, setSearchParams] = useSearchParams()
  const [statistics, setStatistics] = useState(null)
  const [skills, setSkills] = useState([])
  const [loading, setLoading] = useState(false)
  const [statsLoading, setStatsLoading] = useState(true)

  const getInitialSearchQuery = () => searchParams.get('search') || ''
  const getInitialFilters = () => ({
    detection_result: searchParams.get('result') || null,
  })
  const getInitialPage = () => parseInt(searchParams.get('page')) || 1
  const getInitialPageSize = () => parseInt(searchParams.get('page_size')) || 20

  const [searchQuery, setSearchQuery] = useState(getInitialSearchQuery())
  const [filters, setFilters] = useState(getInitialFilters())
  const [currentPage, setCurrentPage] = useState(getInitialPage())
  const [pageSize, setPageSize] = useState(getInitialPageSize())

  const updateURLParams = (query = searchQuery, currentFilters = filters, page = currentPage, size = pageSize) => {
    const params = {}
    if (query) params.search = query
    if (currentFilters.detection_result) params.result = currentFilters.detection_result
    if (page !== 1) params.page = page.toString()
    if (size !== 20) params.page_size = size.toString()
    setSearchParams(params)
  }

  const fetchStatistics = async () => {
    setStatsLoading(true)
    try {
      const stats = await getClawHubStatistics()
      setStatistics(stats)
    } catch (error) {
      console.error('Failed to fetch ClawHub statistics:', error)
      message.error('Failed to load ClawHub statistics')
    } finally {
      setStatsLoading(false)
    }
  }

  const fetchSkills = async () => {
    setLoading(true)
    try {
      const params = { platform: 'ClawHub', limit: 1000 }
      if (filters.detection_result === 'malicious') {
        params.tool_filter = 'skillguard_scan'
      } else if (filters.detection_result === 'benign') {
        params.detection_result = 'benign'
      }
      const data = await getSkillGuardSkills(params)
      // Filter to only show skills that have skillguard_scan results
      const filtered = filters.detection_result
        ? data.filter(s => s.detection_results?.skillguard_scan !== undefined)
        : data
      setSkills(filtered)
    } catch (error) {
      console.error('Failed to fetch skills:', error)
      message.error('Failed to load skill data')
    } finally {
      setLoading(false)
    }
  }

  const handleSearch = async () => {
    setCurrentPage(1)
    updateURLParams(searchQuery, filters, 1, pageSize)
    if (!searchQuery.trim()) {
      fetchSkills()
      return
    }
    setLoading(true)
    try {
      const result = await searchSkillGuardSkills(searchQuery, {})
      const resultSkills = (result.skills || []).filter(s => s.platform === 'ClawHub')
      setSkills(resultSkills)
      message.success(`Found ${resultSkills.length} ClawHub skill(s)`)
    } catch (error) {
      console.error('Search failed:', error)
      message.error('Search failed')
    } finally {
      setLoading(false)
    }
  }

  const handleReset = () => {
    setSearchQuery('')
    setFilters({ detection_result: null })
    setCurrentPage(1)
    setPageSize(20)
    setSearchParams({})
    fetchSkills()
  }

  useEffect(() => {
    fetchStatistics()
    if (searchQuery) {
      handleSearch()
    } else {
      fetchSkills()
    }
  }, [])

  useEffect(() => {
    if (!searchQuery) {
      updateURLParams('', filters, currentPage, pageSize)
      fetchSkills()
    }
  }, [filters])

  // Chart data
  const scanResultPieData = useMemo(() => {
    if (!statistics) return []
    return [
      { name: 'Malicious', value: statistics.sg_malicious, color: COLORS.malicious },
      { name: 'Benign', value: statistics.sg_benign, color: COLORS.benign },
      { name: 'Error', value: statistics.sg_error, color: COLORS.error },
      { name: 'Timeout', value: statistics.sg_timeout, color: COLORS.timeout },
    ].filter(d => d.value > 0)
  }, [statistics])

  const progressPieData = useMemo(() => {
    if (!statistics) return []
    return [
      { name: 'Scanned', value: statistics.scanned, color: '#8B5CF6' },
      { name: 'Pending', value: statistics.not_scanned - statistics.download_failed, color: '#94A3B8' },
      { name: 'Download Failed', value: statistics.download_failed, color: '#6B7280' },
    ].filter(d => d.value > 0)
  }, [statistics])

  const riskDistData = useMemo(() => {
    if (!statistics?.risk_distribution) return []
    return statistics.risk_distribution
  }, [statistics])

  const topAuthorsData = useMemo(() => {
    if (!statistics?.top_malicious_authors) return []
    return statistics.top_malicious_authors.slice(0, 6)
  }, [statistics])

  const scanProgress = useMemo(() => {
    if (!statistics) return 0
    const scannable = statistics.total_skills - statistics.download_failed
    return scannable > 0 ? ((statistics.scanned / scannable) * 100).toFixed(1) : 0
  }, [statistics])

  const maliciousRate = useMemo(() => {
    if (!statistics) return 0
    return statistics.scanned > 0 ? ((statistics.sg_malicious / statistics.scanned) * 100).toFixed(1) : 0
  }, [statistics])

  // skillguard_scan verdict for a skill
  const getSgScanVerdict = (record) => {
    const sgResult = record.detection_results?.skillguard_scan
    if (sgResult === undefined) return { label: 'NOT SCANNED', color: 'default' }
    if (sgResult === 1) return { label: 'MALICIOUS', color: 'red' }
    if (sgResult === 0) return { label: 'BENIGN', color: 'green' }
    if (sgResult === 2) return { label: 'TIMEOUT', color: 'orange' }
    return { label: 'ERROR', color: 'volcano' }
  }

  const columns = [
    {
      title: 'Skill Name',
      dataIndex: 'name',
      key: 'name',
      width: 240,
      ellipsis: { showTitle: false },
      render: (text) => (
        <Tooltip placement="topLeft" title={text}>
          <Text strong style={{ color: '#2d3748' }}>{text}</Text>
        </Tooltip>
      ),
    },
    {
      title: 'Author',
      dataIndex: 'author',
      key: 'author',
      width: 140,
      ellipsis: true,
      render: (author) => <Text type="secondary">{author || '-'}</Text>,
    },
    {
      title: 'GitHub',
      dataIndex: 'github_url',
      key: 'github_url',
      width: 70,
      align: 'center',
      render: (url) => url ? (
        <a href={url} target="_blank" rel="noopener noreferrer">
          <GithubOutlined style={{ fontSize: 16 }} />
        </a>
      ) : '-',
    },
    {
      title: 'Stars',
      dataIndex: 'stars',
      key: 'stars',
      width: 80,
      align: 'center',
      sorter: (a, b) => (a.stars || 0) - (b.stars || 0),
      render: (stars) => (
        <Space size={4}>
          <StarOutlined style={{ color: '#f59e0b' }} />
          <Text>{stars || 0}</Text>
        </Space>
      ),
    },
    {
      title: 'SkillGuard Scan',
      key: 'sg_scan',
      width: 150,
      align: 'center',
      filters: [
        { text: 'Malicious', value: 1 },
        { text: 'Benign', value: 0 },
        { text: 'Not Scanned', value: -1 },
      ],
      onFilter: (value, record) => {
        const sgResult = record.detection_results?.skillguard_scan
        if (value === -1) return sgResult === undefined
        return sgResult === value
      },
      sorter: (a, b) => {
        const aVal = a.detection_results?.skillguard_scan ?? -1
        const bVal = b.detection_results?.skillguard_scan ?? -1
        return aVal - bVal
      },
      render: (_, record) => {
        const { label, color } = getSgScanVerdict(record)
        return <Tag color={color}>{label}</Tag>
      },
    },
    {
      title: 'Risk Score',
      dataIndex: 'risk_score',
      key: 'risk_score',
      width: 100,
      align: 'center',
      sorter: (a, b) => (a.risk_score || 0) - (b.risk_score || 0),
      render: (score, record) => {
        const hasSg = record.detection_results?.skillguard_scan !== undefined
        if (!hasSg) return <Text type="secondary">-</Text>
        const color = score >= 60 ? '#ff4d4f' : score >= 40 ? '#faad14' : score >= 20 ? '#1890ff' : '#52c41a'
        return <Text strong style={{ color }}>{score || 0}</Text>
      },
    },
    {
      title: 'Overall Flag',
      dataIndex: 'detection_flag',
      key: 'detection_flag',
      width: 110,
      align: 'center',
      render: (flag, record) => {
        const sgResult = record.detection_results?.skillguard_scan
        let effectiveFlag = flag
        if (sgResult !== undefined) {
          effectiveFlag = sgResult === 1 ? 'malicious' : sgResult === 0 ? 'benign' : sgResult === 2 ? 'timeout' : 'error'
        }
        const colorMap = { malicious: 'red', benign: 'green', timeout: 'orange', error: 'volcano' }
        return <Tag color={colorMap[effectiveFlag] || 'default'}>{effectiveFlag?.toUpperCase() || 'PENDING'}</Tag>
      },
    },
    {
      title: 'Discovered',
      dataIndex: 'discovered_at',
      key: 'discovered_at',
      width: 120,
      render: (time) => (
        <Tooltip title={time ? new Date(time).toLocaleString() : 'Unknown'}>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {time ? new Date(time).toLocaleDateString() : '-'}
          </Text>
        </Tooltip>
      ),
      sorter: (a, b) => new Date(a.discovered_at) - new Date(b.discovered_at),
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 90,
      fixed: 'right',
      render: (_, record) => (
        <Link to={`/skillguard/${encodeURIComponent(record.sg_id)}`}>
          <Button type="primary" size="small" icon={<EyeOutlined />}>
            Detail
          </Button>
        </Link>
      ),
    },
  ]

  const renderPieLabel = ({ name, percent }) => `${name} ${(percent * 100).toFixed(1)}%`

  return (
    <div className="clawhub-analysis">
      {/* Header */}
      <div className="clawhub-header">
        <div className="clawhub-header-content">
          <div className="clawhub-header-left">
            <Title level={2}>
              <BranchesOutlined /> ClawHub Security Analysis
            </Title>
            <Text className="clawhub-subtitle">
              SkillGuard deep security scanning of the ClawHub open-source skill ecosystem
            </Text>
          </div>
          <div className="clawhub-header-badge">
            <div className="badge-icon"><ExperimentOutlined /></div>
            <div className="badge-text">
              <span className="badge-label">Powered by</span>
              <span className="badge-value">SkillGuard Scan</span>
            </div>
          </div>
        </div>
      </div>

      <div className="clawhub-content">
        {statsLoading ? (
          <div className="clawhub-loading">
            <Spin size="large" tip="Loading ClawHub analytics..." />
          </div>
        ) : statistics && (
          <>
            {/* Overview Statistics - focused on skillguard_scan */}
            <Row gutter={[16, 16]} className="clawhub-stats-row">
              <Col xs={12} sm={8} md={6} lg={4}>
                <Card className="clawhub-stat-card">
                  <Statistic
                    title="ClawHub Skills"
                    value={statistics.total_skills}
                    prefix={<DatabaseOutlined />}
                    valueStyle={{ color: '#8B5CF6' }}
                  />
                </Card>
              </Col>
              <Col xs={12} sm={8} md={6} lg={4}>
                <Card className="clawhub-stat-card">
                  <Statistic
                    title="Scanned"
                    value={statistics.scanned}
                    prefix={<AimOutlined />}
                    valueStyle={{ color: '#06B6D4' }}
                  />
                </Card>
              </Col>
              <Col xs={12} sm={8} md={6} lg={4}>
                <Card className="clawhub-stat-card stat-malicious">
                  <Statistic
                    title="Malicious"
                    value={statistics.sg_malicious}
                    prefix={<CloseCircleOutlined />}
                    valueStyle={{ color: '#EF4444' }}
                  />
                </Card>
              </Col>
              <Col xs={12} sm={8} md={6} lg={4}>
                <Card className="clawhub-stat-card stat-benign">
                  <Statistic
                    title="Benign"
                    value={statistics.sg_benign}
                    prefix={<CheckCircleOutlined />}
                    valueStyle={{ color: '#10B981' }}
                  />
                </Card>
              </Col>
              <Col xs={12} sm={8} md={6} lg={4}>
                <Card className="clawhub-stat-card">
                  <Statistic
                    title="Scan Progress"
                    value={scanProgress}
                    suffix="%"
                    prefix={<SyncOutlined spin={statistics.not_scanned > statistics.download_failed} />}
                    valueStyle={{ color: '#8B5CF6' }}
                  />
                </Card>
              </Col>
              <Col xs={12} sm={8} md={6} lg={4}>
                <Card className="clawhub-stat-card">
                  <Statistic
                    title="Malicious Rate"
                    value={maliciousRate}
                    suffix="%"
                    prefix={<FireOutlined />}
                    valueStyle={{ color: '#F59E0B' }}
                  />
                </Card>
              </Col>
            </Row>

            {/* Scan Progress Bar */}
            <Card className="clawhub-progress-card" style={{ marginBottom: 24 }}>
              <div className="progress-header">
                <Text strong style={{ fontSize: 16 }}>
                  <ExperimentOutlined /> SkillGuard Scan Progress
                </Text>
                <Text type="secondary">
                  {statistics.scanned.toLocaleString()} / {(statistics.total_skills - statistics.download_failed).toLocaleString()} scannable skills completed
                </Text>
              </div>
              <Progress
                percent={parseFloat(scanProgress)}
                strokeColor={{
                  '0%': '#8B5CF6',
                  '100%': '#06B6D4',
                }}
                trailColor="rgba(139, 92, 246, 0.1)"
                strokeWidth={14}
                format={(pct) => `${pct}%`}
              />
              <Row gutter={16} className="progress-detail-row">
                <Col xs={12} sm={6}>
                  <div className="progress-detail-item">
                    <span className="detail-dot" style={{ background: '#8B5CF6' }}></span>
                    <span>Scanned: {statistics.scanned.toLocaleString()}</span>
                  </div>
                </Col>
                <Col xs={12} sm={6}>
                  <div className="progress-detail-item">
                    <span className="detail-dot" style={{ background: '#94A3B8' }}></span>
                    <span>Pending: {(statistics.not_scanned - statistics.download_failed).toLocaleString()}</span>
                  </div>
                </Col>
                <Col xs={12} sm={6}>
                  <div className="progress-detail-item">
                    <span className="detail-dot" style={{ background: '#6B7280' }}></span>
                    <span>Download Failed: {statistics.download_failed.toLocaleString()}</span>
                  </div>
                </Col>
                <Col xs={12} sm={6}>
                  <div className="progress-detail-item">
                    <span className="detail-dot" style={{ background: '#F97316' }}></span>
                    <span>Errors: {statistics.sg_error.toLocaleString()}</span>
                  </div>
                </Col>
              </Row>
            </Card>

            {/* Charts Row 1: Scan Results + Risk Score */}
            <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
              <Col xs={24} lg={12}>
                <Card className="clawhub-chart-card" title={<><PieChartOutlined /> SkillGuard Scan Results</>}>
                  <div className="chart-container" style={{ height: 320 }}>
                    {scanResultPieData.length > 0 ? (
                      <ResponsiveContainer width="100%" height={320}>
                        <PieChart>
                          <Pie
                            data={scanResultPieData}
                            cx="50%"
                            cy="50%"
                            outerRadius={110}
                            innerRadius={60}
                            dataKey="value"
                            label={renderPieLabel}
                            labelLine={true}
                          >
                            {scanResultPieData.map((entry, index) => (
                              <Cell key={index} fill={entry.color} />
                            ))}
                          </Pie>
                          <RechartsTooltip content={<CustomTooltip />} />
                          <Legend />
                        </PieChart>
                      </ResponsiveContainer>
                    ) : (
                      <Empty description="No scan data yet" />
                    )}
                  </div>
                  {/* Key insight */}
                  <div className="chart-insight">
                    <SafetyCertificateOutlined style={{ color: '#10B981' }} />
                    <Text type="secondary">
                      SkillGuard Scan identified <Text strong style={{ color: '#EF4444' }}>{statistics.sg_malicious.toLocaleString()}</Text> malicious
                      out of <Text strong>{statistics.scanned.toLocaleString()}</Text> scanned skills
                      ({maliciousRate}% threat rate)
                    </Text>
                  </div>
                </Card>
              </Col>
              <Col xs={24} lg={12}>
                <Card className="clawhub-chart-card" title={<><BarChartOutlined /> Risk Score Distribution</>}>
                  <div className="chart-container" style={{ height: 320 }}>
                    {riskDistData.length > 0 ? (
                      <ResponsiveContainer width="100%" height={320}>
                        <BarChart data={riskDistData} margin={{ top: 5, right: 20, left: 10, bottom: 5 }}>
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(139, 92, 246, 0.1)" />
                          <XAxis dataKey="range" tick={{ fontSize: 11 }} />
                          <YAxis tick={{ fontSize: 11 }} />
                          <RechartsTooltip content={<CustomTooltip />} />
                          <Bar dataKey="count" name="Skills" radius={[6, 6, 0, 0]}>
                            {riskDistData.map((entry, index) => (
                              <Cell key={index} fill={RISK_COLORS[index] || '#8B5CF6'} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    ) : (
                      <Empty description="No risk data yet" />
                    )}
                  </div>
                  <div className="chart-insight">
                    <WarningOutlined style={{ color: '#F59E0B' }} />
                    <Text type="secondary">
                      Risk scores reflect the proportion of detection tools flagging a skill as malicious
                    </Text>
                  </div>
                </Card>
              </Col>
            </Row>

            {/* Charts Row 2: Scan Coverage + Top Authors */}
            <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
              <Col xs={24} lg={10}>
                <Card className="clawhub-chart-card" title={<><FundOutlined /> Scan Coverage</>}>
                  <div className="chart-container" style={{ height: 300 }}>
                    <ResponsiveContainer width="100%" height={300}>
                      <PieChart>
                        <Pie
                          data={progressPieData}
                          cx="50%"
                          cy="50%"
                          outerRadius={100}
                          innerRadius={55}
                          dataKey="value"
                          label={renderPieLabel}
                          labelLine={true}
                        >
                          {progressPieData.map((entry, index) => (
                            <Cell key={index} fill={entry.color} />
                          ))}
                        </Pie>
                        <RechartsTooltip content={<CustomTooltip />} />
                        <Legend />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                </Card>
              </Col>
              <Col xs={24} lg={14}>
                <Card className="clawhub-chart-card" title={<><UserOutlined /> Top Threat Authors (by SkillGuard Scan)</>}>
                  <div className="top-authors-list">
                    {topAuthorsData.length > 0 ? topAuthorsData.map((author, index) => (
                      <div key={author.author} className="author-item">
                        <div className="author-rank">
                          <span className={`rank-badge ${index < 3 ? 'rank-top' : ''}`}>
                            {index + 1}
                          </span>
                        </div>
                        <div className="author-info">
                          <Text strong ellipsis className="author-name">{author.author}</Text>
                          <div className="author-bar-wrapper">
                            <div
                              className="author-bar"
                              style={{
                                width: `${(author.count / topAuthorsData[0].count) * 100}%`,
                                background: index < 3 ? 'linear-gradient(90deg, #EF4444, #F97316)' : 'linear-gradient(90deg, #8B5CF6, #A78BFA)',
                              }}
                            />
                          </div>
                        </div>
                        <div className="author-count">
                          <Tag color="red">{author.count.toLocaleString()}</Tag>
                        </div>
                      </div>
                    )) : (
                      <Empty description="No malicious authors detected yet" />
                    )}
                  </div>
                </Card>
              </Col>
            </Row>

            {/* Skills Table Section */}
            <Card
              className="clawhub-table-section"
              title={
                <div className="table-section-header">
                  <span><DatabaseOutlined /> ClawHub Skills Database</span>
                  <Text type="secondary" style={{ fontWeight: 'normal', fontSize: 14 }}>
                    {skills.length.toLocaleString()} skills loaded
                  </Text>
                </div>
              }
            >
              {/* Search and Filters */}
              <div className="clawhub-search-bar">
                <Row gutter={[12, 12]}>
                  <Col xs={24} md={10} lg={8}>
                    <Input
                      placeholder="Search ClawHub skills..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      onPressEnter={handleSearch}
                      prefix={<SearchOutlined />}
                      allowClear
                    />
                  </Col>
                  <Col xs={12} sm={8} md={5} lg={4}>
                    <Select
                      placeholder="SkillGuard Result"
                      value={filters.detection_result}
                      onChange={(value) => setFilters({ ...filters, detection_result: value })}
                      allowClear
                      style={{ width: '100%' }}
                    >
                      <Option value="malicious">Malicious (SkillGuard)</Option>
                      <Option value="benign">Benign</Option>
                    </Select>
                  </Col>
                  <Col xs={24} sm={8} md={4} lg={4}>
                    <Space>
                      <Button
                        type="primary"
                        icon={<SearchOutlined />}
                        onClick={handleSearch}
                        loading={loading}
                      >
                        Search
                      </Button>
                      <Button icon={<ReloadOutlined />} onClick={handleReset}>
                        Reset
                      </Button>
                    </Space>
                  </Col>
                </Row>
              </div>

              <Table
                columns={columns}
                dataSource={skills}
                rowKey={(record) => record.sg_id}
                loading={loading}
                pagination={{
                  current: currentPage,
                  pageSize: pageSize,
                  showSizeChanger: true,
                  showQuickJumper: true,
                  pageSizeOptions: ['10', '20', '50', '100'],
                  showTotal: (total, range) => `${range[0]}-${range[1]} of ${total} skills`,
                  onChange: (page, size) => {
                    setCurrentPage(page)
                    setPageSize(size)
                    updateURLParams(searchQuery, filters, page, size)
                  },
                }}
                scroll={{ x: 1100 }}
                size="middle"
              />
            </Card>
          </>
        )}
      </div>
    </div>
  )
}

export default ClawHubAnalysis
