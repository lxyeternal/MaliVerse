import React, { useState, useEffect, useRef } from 'react'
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
  Statistic
} from 'antd'
import { Link, useSearchParams } from 'react-router-dom'
import {
  SearchOutlined,
  ReloadOutlined,
  EyeOutlined,
  ThunderboltOutlined,
  SafetyCertificateOutlined,
  WarningOutlined,
  ClockCircleOutlined,
  DatabaseOutlined,
  GithubOutlined,
  LinkOutlined,
  StarOutlined,
  CloudOutlined
} from '@ant-design/icons'
import {
  getSkillGuardSkills,
  getSkillGuardSkillsCount,
  getSkillGuardStatistics,
  searchSkillGuardSkills
} from '../services/skillguardApi'
import './SkillGuardDatabase.css'

const PLATFORM_COLOR = { SkillsMP: 'cyan', ClawHub: 'purple', SkillHub: 'geekblue', 'skills.sh': 'gold' }
const PLATFORMS = Object.keys(PLATFORM_COLOR)

const { Title, Text } = Typography

// Deep skip() on 1.6M rows takes seconds, so paging stops here;
// filters and search reach everything else.
const MAX_BROWSE_ROWS = 10000
const { Option } = Select

const SkillGuardDatabase = () => {
  const [searchParams, setSearchParams] = useSearchParams()
  const [skills, setSkills] = useState([])
  const [statistics, setStatistics] = useState(null)
  const [loading, setLoading] = useState(false)
  const [total, setTotal] = useState(0)          // rows matching the filters (server)
  const [isSearchResult, setIsSearchResult] = useState(false)
  const isInitialMount = useRef(true)

  const getInitialSearchQuery = () => searchParams.get('search') || ''
  const getInitialFilters = () => ({
    detection_result: searchParams.get('result') || null,
    selected_tool: searchParams.get('tool') || null,
    platform: searchParams.get('platform') || null,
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
    if (currentFilters.selected_tool) params.tool = currentFilters.selected_tool
    if (currentFilters.platform) params.platform = currentFilters.platform
    if (page !== 1) params.page = page.toString()
    if (size !== 20) params.page_size = size.toString()
    setSearchParams(params)
  }

  const fetchStatistics = async () => {
    try {
      const stats = await getSkillGuardStatistics()
      setStatistics(stats)
    } catch (error) {
      console.error('Failed to fetch statistics:', error)
    }
  }

  const fetchSkills = async (page = currentPage, size = pageSize, currentFilters = filters) => {
    setLoading(true)
    try {
      const params = {}
      if (currentFilters.detection_result) params.detection_result = currentFilters.detection_result
      if (currentFilters.selected_tool) params.tool_filter = currentFilters.selected_tool
      if (currentFilters.platform) params.platform = currentFilters.platform

      const [data, count] = await Promise.all([
        getSkillGuardSkills({ ...params, skip: (page - 1) * size, limit: size }),
        getSkillGuardSkillsCount(params).catch(() => null),
      ])
      setIsSearchResult(false)
      setSkills(data)
      // null = the server is still counting (first time for these filters)
      setTotal(count && typeof count.total === 'number' ? count.total : null)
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
      fetchSkills(1, pageSize)
      return
    }

    setLoading(true)
    try {
      const searchApiParams = {}
      if (filters.selected_tool) {
        searchApiParams.tool_filter = filters.selected_tool
      }

      const result = await searchSkillGuardSkills(searchQuery, searchApiParams)
      const resultSkills = result.skills || []

      setIsSearchResult(true)
      setSkills(resultSkills)
      message.success(`Found ${result.total_results || resultSkills.length} skill(s)`)
    } catch (error) {
      console.error('Search failed:', error)
      message.error('Search failed')
    } finally {
      setLoading(false)
    }
  }

  const handleReset = () => {
    setSearchQuery('')
    const resetFilters = {
      detection_result: null,
      selected_tool: null,
      platform: null,
    }
    setFilters(resetFilters)
    setCurrentPage(1)
    setPageSize(20)
    setSearchParams({})
    // the [filters] effect below fetches page 1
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
    // Skip the initial mount (already fetched in the [] useEffect above)
    if (isInitialMount.current) {
      isInitialMount.current = false
      return
    }
    if (!searchQuery) {
      setCurrentPage(1)
      updateURLParams('', filters, 1, pageSize)
      fetchSkills(1, pageSize, filters)
    }
  }, [filters])  // eslint-disable-line react-hooks/exhaustive-deps

  const getFlagColor = (flag) => {
    switch (flag) {
      case 'malicious': return 'red'
      case 'benign': return 'green'
      case 'timeout': return 'orange'
      case 'error': return 'volcano'
      default: return 'default'
    }
  }

  const columns = [
    {
      title: 'Skill Name',
      dataIndex: 'name',
      key: 'name',
      width: 220,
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
      render: (author) => (
        <Text type="secondary">{author || '-'}</Text>
      ),
    },
    {
      title: 'Platform',
      dataIndex: 'platform',
      key: 'platform',
      width: 110,
      align: 'center',
      render: (platform) => {
        const color = PLATFORM_COLOR[platform] || 'cyan'
        return (
          <Tag color={color} icon={<CloudOutlined />}>
            {platform || 'Unknown'}
          </Tag>
        )
      },
      filters: PLATFORMS.map((p) => ({ text: p, value: p })),
      onFilter: (value, record) => record.platform === value,
    },
    {
      title: 'Source',
      dataIndex: 'github_url',
      key: 'github_url',
      width: 80,
      align: 'center',
      render: (url) => url ? (
        <a href={url} target="_blank" rel="noopener noreferrer">
          {url.includes('github.com')
            ? <GithubOutlined style={{ fontSize: 16 }} />
            : <LinkOutlined style={{ fontSize: 16 }} />}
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
      title: 'Detection',
      dataIndex: 'detection_flag',
      key: 'detection_flag',
      width: 120,
      align: 'center',
      render: (flag) => (
        <Tag color={getFlagColor(flag)}>
          {flag?.toUpperCase() || 'UNKNOWN'}
        </Tag>
      ),
    },
    {
      title: 'Risk Score',
      dataIndex: 'risk_score',
      key: 'risk_score',
      width: 100,
      align: 'center',
      sorter: (a, b) => (a.risk_score || 0) - (b.risk_score || 0),
      render: (score) => {
        const color = score >= 60 ? '#ff4d4f' : score >= 40 ? '#faad14' : score >= 20 ? '#1890ff' : '#52c41a'
        return <Text strong style={{ color }}>{score || 0}</Text>
      },
    },
    {
      title: 'Discovered',
      dataIndex: 'discovered_at',
      key: 'discovered_at',
      width: 160,
      render: (time) => (
        <Tooltip title={time ? new Date(time).toLocaleString() : 'Unknown'}>
          <Text type="secondary">
            <ClockCircleOutlined /> {time ? new Date(time).toLocaleDateString() : '-'}
          </Text>
        </Tooltip>
      ),
      sorter: (a, b) => new Date(a.discovered_at) - new Date(b.discovered_at),
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 100,
      fixed: 'right',
      render: (_, record) => (
        <Link to={`/skillguard/${encodeURIComponent(record.sg_id)}`}>
          <Button type="primary" size="small" icon={<EyeOutlined />}>
            Details
          </Button>
        </Link>
      ),
    },
  ]

  return (
    <div className="skillguard-database">
      <div className="unified-hero">
        <h2 className="unified-hero-title"><ThunderboltOutlined /> Claude Skills Security Monitor</h2>
        <p className="unified-hero-subtitle">Security scanning and analysis for Claude Code custom skills</p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">SkillGuard</span>
        </div>
      </div>

      <div className="database-content">
        {/* Statistics Cards */}
        {statistics && (
          <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card>
                <Statistic
                  title="Total Skills"
                  value={statistics.total_skills}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: '#f59e0b' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card>
                <Statistic
                  title="Malicious Skills"
                  value={statistics.malicious_skills}
                  prefix={<WarningOutlined />}
                  valueStyle={{ color: '#ff4d4f' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card>
                <Statistic
                  title="Benign Skills"
                  value={statistics.benign_skills}
                  prefix={<SafetyCertificateOutlined />}
                  valueStyle={{ color: '#52c41a' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card>
                <Statistic
                  title="Total Detections"
                  value={statistics.total_detections}
                  prefix={<ThunderboltOutlined />}
                  valueStyle={{ color: '#722ed1' }}
                />
              </Card>
            </Col>
          </Row>
        )}

        {/* Search and Filters */}
        <Card className="search-card" style={{ marginBottom: 16 }}>
          <Row gutter={[16, 16]}>
            <Col xs={24} md={12} lg={8}>
              <Input
                size="large"
                placeholder="Search by skill name..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onPressEnter={handleSearch}
                prefix={<SearchOutlined />}
                allowClear
              />
            </Col>
            <Col xs={24} sm={12} md={6} lg={4}>
              <Select
                size="large"
                placeholder="Detection Result"
                value={filters.detection_result}
                onChange={(value) => setFilters({ ...filters, detection_result: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="malicious">Malicious</Option>
                <Option value="benign">Benign</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={6} lg={4}>
              <Select
                size="large"
                placeholder="Detection Tool"
                value={filters.selected_tool}
                onChange={(value) => setFilters({ ...filters, selected_tool: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="skill_security_scan">Security Scan</Option>
                <Option value="cisco_skill_scanner">Cisco Skill Scanner</Option>
                <Option value="clawdex">Clawdex</Option>
                <Option value="skillguard_scan">SkillGuard Scan</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={6} lg={4}>
              <Select
                size="large"
                placeholder="Platform"
                value={filters.platform}
                onChange={(value) => setFilters({ ...filters, platform: value })}
                allowClear
                style={{ width: '100%' }}
              >
                {PLATFORMS.map((p) => <Option key={p} value={p}>{p}</Option>)}
              </Select>
            </Col>
            <Col xs={24} md={12} lg={4}>
              <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
                <Button
                  size="large"
                  type="primary"
                  icon={<SearchOutlined />}
                  onClick={handleSearch}
                  loading={loading}
                >
                  Search
                </Button>
                <Button
                  size="large"
                  icon={<ReloadOutlined />}
                  onClick={handleReset}
                >
                  Reset
                </Button>
              </Space>
            </Col>
          </Row>
        </Card>

        {/* Skills Table */}
        <Card className="table-card">
          <Table
            columns={columns}
            dataSource={skills}
            rowKey={(record) => record.sg_id}
            loading={loading}
            pagination={{
              current: currentPage,
              pageSize: pageSize,
              // server paging: tell the table how many rows exist (capped); search
              // results are a plain list and are paged in the browser
              ...(isSearchResult ? {} : { total: total === null ? MAX_BROWSE_ROWS : Math.min(total, MAX_BROWSE_ROWS) }),
              showSizeChanger: true,
              showQuickJumper: true,
              pageSizeOptions: ['10', '20', '50', '100'],
              showTotal: (shown, range) => {
                if (isSearchResult) return `${range[0]}-${range[1]} of ${shown} skills`
                if (total === null) return `${range[0]}-${range[1]} of ${MAX_BROWSE_ROWS.toLocaleString()}+ skills (total still being counted)`
                const more = total > MAX_BROWSE_ROWS
                  ? ` (newest ${MAX_BROWSE_ROWS.toLocaleString()} can be paged; use filters or search for older ones)`
                  : ''
                return `${range[0]}-${range[1]} of ${total.toLocaleString()} skills${more}`
              },
              onChange: (page, size) => {
                const newPage = size !== pageSize ? 1 : page
                setCurrentPage(newPage)
                setPageSize(size)
                updateURLParams(searchQuery, filters, newPage, size)
                if (!isSearchResult) fetchSkills(newPage, size)
              },
            }}
            scroll={{ x: 1210 }}
          />
        </Card>
      </div>
    </div>
  )
}

export default SkillGuardDatabase
