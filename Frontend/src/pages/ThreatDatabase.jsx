import React, { useState, useEffect } from 'react'
import { 
  Table, 
  Card, 
  Input, 
  Select, 
  DatePicker, 
  Button, 
  Space, 
  Tag, 
  Typography,
  Row,
  Col,
  message,
  Tooltip,
  Alert,
  Statistic
} from 'antd'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import dayjs from 'dayjs'
import { 
  SearchOutlined, 
  ReloadOutlined, 
  EyeOutlined,
  CalendarOutlined,
  FilterOutlined,
  DatabaseOutlined,
  AppstoreOutlined,
  GlobalOutlined,
  ClockCircleOutlined
} from '@ant-design/icons'
import { getThreats, getStatistics } from '../services/api'
import { useAuth } from '../context/AuthContext.jsx'
import './ThreatDatabase.css'

const { Title, Text } = Typography
const { RangePicker } = DatePicker
const { Option } = Select

const ThreatDatabase = () => {
  const [threats, setThreats] = useState([])
  const [statistics, setStatistics] = useState(null)
  const [loading, setLoading] = useState(false)
  const [restriction, setRestriction] = useState(null)

  const navigate = useNavigate()
  const { isAuthenticated } = useAuth()
  const [searchParams, setSearchParams] = useSearchParams()
  
  // Initialize state from URL parameters
  const getInitialFilters = () => {
    const dateFrom = searchParams.get('date_from')
    const dateTo = searchParams.get('date_to')
    
    return {
      package_name: searchParams.get('package_name') || '',
      package_manager: searchParams.get('package_manager') || '',
      data_source: searchParams.get('data_source') || '',
      confidence_level: searchParams.get('confidence_level') || '',
      date_range: (dateFrom && dateTo) ? [dayjs(dateFrom), dayjs(dateTo)] : null,
    }
  }

  const getInitialPagination = () => ({
    current: parseInt(searchParams.get('page')) || 1,
    pageSize: parseInt(searchParams.get('page_size')) || 20,
    total: 0,
  })
  
  // Search filter state
  const [filters, setFilters] = useState(getInitialFilters())
  const [pagination, setPagination] = useState(getInitialPagination())

  const packageManagerOptions = [
    { value: 'npm', label: 'NPM', color: '#cb3837' },
    { value: 'pypi', label: 'PyPI', color: '#3776ab' },
    { value: 'rubygems', label: 'RubyGems', color: '#701516' },
    { value: 'nuget', label: 'NuGet', color: '#004880' },
    { value: 'skill', label: 'Skill', color: '#722ed1' },
    { value: 'maven', label: 'Maven', color: '#f89820' },
    { value: 'vscode', label: 'VSCode', color: '#007acc' },
    { value: 'github', label: 'GitHub', color: '#333333' },
    { value: 'go', label: 'Go', color: '#00add8' },
    { value: 'docker', label: 'Docker', color: '#2496ed' },
    { value: 'crates.io', label: 'Crates.io', color: '#dea584' },
    { value: 'composer', label: 'Composer', color: '#885630' },
    { value: 'mcp', label: 'MCP', color: '#eb2f96' },
  ]

  const confidenceLevels = [
    { value: 'high', label: 'High', color: '#52c41a' },
    { value: 'medium', label: 'Medium', color: '#faad14' },
    { value: 'low', label: 'Low', color: '#ff4d4f' },
  ]

  const dataSourceOptions = [
    { value: 'snykdb', label: 'SnykDB' },
    { value: 'github', label: 'GitHub' },
    { value: 'sonatype', label: 'Sonatype' },
    { value: 'phylum', label: 'Phylum' },
    { value: 'thehackernews', label: 'The Hacker News' },
    { value: 'tuxcare', label: 'TuxCare' },
    { value: 'medium', label: 'Medium' },
    { value: 'checkpoint', label: 'Check Point' },
    { value: 'qianxin', label: 'Qianxin' },
    { value: 'fortinet', label: 'Fortinet' },
    { value: 'rhisac', label: 'RH-ISAC' },
    { value: 'checkmarx', label: 'Checkmarx' },
    { value: 'cybersecuritynews', label: 'Cybersecurity News' },
    { value: 'jfrog', label: 'JFrog' },
    { value: 'socket', label: 'Socket' },
    { value: 'snyk', label: 'Snyk' },
    { value: 'bleepingcomputer', label: 'BleepingComputer' },
    { value: 'reversinglabs', label: 'ReversingLabs' },
    { value: 'datadoghq', label: 'Datadog' },
    { value: 'securityaffairs', label: 'Security Affairs' },
    { value: 'securityweek', label: 'SecurityWeek' },
    { value: 'xmirror', label: 'XMirror' },
  ]

  // Update URL with current search parameters
  const updateURLParams = (newFilters, newPagination) => {
    const params = new URLSearchParams()
    
    // Add filters to URL
    if (newFilters.package_name) params.set('package_name', newFilters.package_name)
    if (newFilters.package_manager) params.set('package_manager', newFilters.package_manager)
    if (newFilters.data_source) params.set('data_source', newFilters.data_source)
    if (newFilters.confidence_level) params.set('confidence_level', newFilters.confidence_level)
    
    // Add date range to URL
    if (newFilters.date_range && newFilters.date_range.length === 2) {
      params.set('date_from', newFilters.date_range[0].toISOString())
      params.set('date_to', newFilters.date_range[1].toISOString())
    }
    
    // Add pagination to URL
    if (newPagination.current) params.set('page', newPagination.current.toString())
    if (newPagination.pageSize) params.set('page_size', newPagination.pageSize.toString())
    
    setSearchParams(params, { replace: true })
  }

  const parseErrorDetail = (error) => {
    if (error?.body) {
      try {
        const parsed = JSON.parse(error.body)
        return parsed?.detail || error.message
      } catch (err) {
        return error.message
      }
    }
    return error?.message || 'Request failed'
  }

  const renderRestrictionNotice = () => {
    if (!restriction) return null
    const isFreeLimit = restriction.type === 'limit-free' || restriction.type === 'unauthenticated'
    const alertType = restriction.type === 'limit-authed' ? 'info' : 'warning'
    const description = restriction.detail || restriction.message

    return (
      <Alert
        showIcon
        type={alertType}
        message={restriction.message}
        description={description}
        action={
          !isAuthenticated ? (
            <Button type="primary" size="small" onClick={() => navigate('/login', { state: { from: '/database' } })}>
              Sign in
            </Button>
          ) : null
        }
        style={{ marginBottom: 16 }}
      />
    )
  }

  // Render access info banner
  const renderAccessInfoBanner = () => {
    if (!isAuthenticated) {
      return (
        <Alert
          type="info"
          showIcon
          message="Limited Access"
          description={
            <span>
              You are viewing a limited preview (first 200 items). 
              <Button 
                type="link" 
                onClick={() => navigate('/login', { state: { from: '/database' } })}
                style={{ padding: '0 4px' }}
              >
                Sign in
              </Button>
              or
              <Button 
                type="link" 
                onClick={() => navigate('/register')}
                style={{ padding: '0 4px' }}
              >
                register
              </Button>
              to access more threat intelligence data.
            </span>
          }
          style={{ marginBottom: 16 }}
        />
      )
    } else {
      return (
        <Alert
          type="success"
          showIcon
          message="Full Access Enabled"
          description="Need more access or enterprise features? Contact us for business inquiries."
          style={{ marginBottom: 16 }}
        />
      )
    }
  }

  // Fetch statistics
  const fetchStatistics = async () => {
    try {
      const stats = await getStatistics()
      setStatistics(stats)
    } catch (error) {
      console.error('Failed to fetch statistics:', error)
    }
  }

  // Fetch threat data
  const fetchThreats = async (page = 1, pageSize = 20, filtersToUse = filters) => {
    setLoading(true)
    setRestriction(null)
    try {
      const safePageSize = Math.min(pageSize, 20)
      const params = {
        page,
        page_size: safePageSize,
        ...filtersToUse,
      }

      // Handle date range
      if (filtersToUse.date_range && filtersToUse.date_range.length === 2) {
        params.date_from = filtersToUse.date_range[0].toISOString()
        params.date_to = filtersToUse.date_range[1].toISOString()
      }

      const response = await getThreats(params)
      setThreats(response.threats)
      const newPagination = {
        current: response.page,
        pageSize: response.page_size,
        total: response.total,
      }
      setPagination(newPagination)
      
      // Update URL parameters
      updateURLParams(filtersToUse, newPagination)
    } catch (error) {
      console.error('Failed to fetch threats:', error)
      const detail = parseErrorDetail(error)
      if (error.status === 401) {
        setRestriction({
          type: 'unauthenticated',
          message: 'Please sign in to continue exploring the database.',
          detail,
        })
      } else if (error.status === 403) {
        setRestriction({
          type: isAuthenticated ? 'limit-authed' : 'limit-free',
          message: detail || 'Viewing limit reached.',
          detail,
        })
      } else {
        message.error('Failed to load threat data')
      }
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchStatistics()
    // Use current filters and pagination from URL on initial load
    const initialFilters = getInitialFilters()
    const initialPagination = getInitialPagination()
    setFilters(initialFilters)
    fetchThreats(initialPagination.current, initialPagination.pageSize, initialFilters)
  }, [isAuthenticated])

  // Handle search
  const handleSearch = () => {
    setPagination(prev => ({ ...prev, current: 1 }))
    fetchThreats(1, 20)
  }

  // Reset search
  const handleReset = () => {
    const resetFilters = {
      package_name: '',
      package_manager: '',
      data_source: '',
      confidence_level: '',
      date_range: null,
    }
    setFilters(resetFilters)
    setPagination(prev => ({ ...prev, current: 1 }))
    setSearchParams({}, { replace: true }) // Clear URL parameters
    fetchThreats(1, 20, resetFilters)
  }

  // Handle pagination change
  const handleTableChange = (paginationInfo) => {
    fetchThreats(paginationInfo.current, Math.min(paginationInfo.pageSize, 20))
  }

  // Format version information
  const formatVersions = (versions) => {
    if (!versions) return 'N/A'
    if (typeof versions === 'string') return versions
    if (Array.isArray(versions)) {
      const displayVersions = versions.slice(0, 3)
      return displayVersions.join(', ') + (versions.length > 3 ? '...' : '')
    }
    return 'N/A'
  }

  // Format data source
  const formatDataSources = (credit) => {
    if (!credit?.sources) return 'N/A'
    const sources = credit.sources.map(s => s.data_source).filter(Boolean)
    const uniqueSources = [...new Set(sources)]
    return uniqueSources.slice(0, 2).join(', ') + (uniqueSources.length > 2 ? '...' : '')
  }

  // Table column definitions
  const columns = [
    {
      title: 'Package Name',
      dataIndex: 'package_name',
      key: 'package_name',
      width: 200,
      render: (text) => (
        <span style={{ fontWeight: 600, color: '#2d3748' }}>{text}</span>
      ),
    },
    {
      title: 'Package Manager',
      dataIndex: 'package_manager',
      key: 'package_manager',
      width: 150,
      render: (manager) => {
        const option = packageManagerOptions.find(opt => opt.value === manager)
        return (
          <Tag color={option?.color || 'default'}>
            {option?.label || manager}
          </Tag>
        )
      },
    },
    {
      title: 'Versions',
      dataIndex: 'package_versions',
      key: 'package_versions',
      width: 200,
      render: (versions) => (
        <Tooltip title={Array.isArray(versions) ? versions.join(', ') : versions}>
          <span style={{ color: '#64748b' }}>{formatVersions(versions)}</span>
        </Tooltip>
      ),
    },
    {
      title: 'Confidence',
      dataIndex: ['metadata', 'confidence_level'],
      key: 'confidence_level',
      width: 120,
      render: (level) => {
        const conf = confidenceLevels.find(c => c.value === level)
        return (
          <Tag color={conf?.color || 'default'}>
            {conf?.label || level}
          </Tag>
        )
      },
    },
    {
      title: 'Data Sources',
      dataIndex: 'credit',
      key: 'data_sources',
      width: 150,
      render: (credit) => (
        <span style={{ color: '#64748b' }}>{formatDataSources(credit)}</span>
      ),
    },
    {
      title: 'Last Updated',
      dataIndex: ['metadata', 'last_updated'],
      key: 'last_updated',
      width: 150,
      render: (date) => (
        <span style={{ color: '#64748b' }}>
          {new Date(date).toLocaleDateString()}
        </span>
      ),
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 120,
      render: (_, record) => (
        <Link to={`/threats/${record.id}`}>
          <Button type="primary" size="small" icon={<EyeOutlined />}>
            Details
          </Button>
        </Link>
      ),
    },
  ]

  return (
    <div className="threat-database">
      <div className="unified-hero">
        <h2 className="unified-hero-title">🛡️ MaliVerse Database</h2>
        <p className="unified-hero-subtitle">Comprehensive threat intelligence across multiple package ecosystems</p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">IntelliRadar</span>
        </div>
      </div>

      <div className="database-content">
        {/* Statistics Cards */}
        {statistics && (
          <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="Total Threats"
                  value={statistics.total_threats || 0}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: '#1890ff' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="Package Managers"
                  value={statistics.package_managers?.length || 0}
                  prefix={<AppstoreOutlined />}
                  valueStyle={{ color: '#52c41a' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="Data Sources"
                  value={statistics.data_sources?.length || 0}
                  prefix={<GlobalOutlined />}
                  valueStyle={{ color: '#faad14' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="Recent Updates"
                  value={statistics.recent_updates?.length || 0}
                  prefix={<ClockCircleOutlined />}
                  valueStyle={{ color: '#722ed1' }}
                />
              </Card>
            </Col>
          </Row>
        )}

        <Card className="search-card">
          <Row gutter={[16, 16]}>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Input
                placeholder="Search package name..."
                value={filters.package_name}
                onChange={(e) => setFilters({ ...filters, package_name: e.target.value })}
                prefix={<SearchOutlined />}
                allowClear
              />
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Select
                placeholder="Package Manager"
                value={filters.package_manager}
                onChange={(value) => setFilters({ ...filters, package_manager: value })}
                allowClear
                style={{ width: '100%' }}
              >
                {packageManagerOptions.map(option => (
                  <Option key={option.value} value={option.value}>
                    <Tag color={option.color} style={{ margin: 0 }}>
                      {option.label}
                    </Tag>
                  </Option>
                ))}
              </Select>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Select
                placeholder="Data Source"
                value={filters.data_source}
                onChange={(value) => setFilters({ ...filters, data_source: value })}
                allowClear
                style={{ width: '100%' }}
              >
                {dataSourceOptions.map(option => (
                  <Option key={option.value} value={option.value}>
                    {option.label}
                  </Option>
                ))}
              </Select>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Select
                placeholder="Confidence Level"
                value={filters.confidence_level}
                onChange={(value) => setFilters({ ...filters, confidence_level: value })}
                allowClear
                style={{ width: '100%' }}
              >
                {confidenceLevels.map(level => (
                  <Option key={level.value} value={level.value}>
                    <Tag color={level.color} style={{ margin: 0 }}>
                      {level.label}
                    </Tag>
                  </Option>
                ))}
              </Select>
            </Col>
            <Col xs={24} md={12}>
              <RangePicker
                placeholder={['Start Date', 'End Date']}
                value={filters.date_range}
                onChange={(dates) => setFilters({ ...filters, date_range: dates })}
                style={{ width: '100%' }}
                prefix={<CalendarOutlined />}
              />
            </Col>
            <Col xs={24} md={12}>
              <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
                <Button
                  type="primary"
                  icon={<FilterOutlined />}
                  onClick={handleSearch}
                  loading={loading}
                >
                  Search
                </Button>
                <Button
                  icon={<ReloadOutlined />}
                  onClick={handleReset}
                >
                  Reset
                </Button>
              </Space>
            </Col>
          </Row>
        </Card>

        {renderAccessInfoBanner()}
        {renderRestrictionNotice()}

        <Card className="table-card">
          <Table
            columns={columns}
            dataSource={threats}
            rowKey={(record) => record.id || record.mongo_id || record._id}
            loading={loading}
            pagination={{
              ...pagination,
              pageSize: pagination.pageSize || 20,
              showSizeChanger: false,
              showQuickJumper: true,
              pageSizeOptions: ['20'],
              showTotal: (total, range) =>
                `${range[0]}-${range[1]} of ${total} threats`,
            }}
            onChange={handleTableChange}
            scroll={{ x: 1200 }}
          />
        </Card>
      </div>
    </div>
  )
}

export default ThreatDatabase
