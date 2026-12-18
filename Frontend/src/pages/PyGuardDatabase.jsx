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
  BugOutlined,
  SafetyCertificateOutlined,
  WarningOutlined,
  ClockCircleOutlined,
  DatabaseOutlined
} from '@ant-design/icons'
import {
  getPkgGuardPackages,
  getPkgGuardPackagesCount,
  getPkgGuardStatistics,
  searchPkgGuardPackages
} from '../services/pkgguardApi'
import './PyGuardDatabase.css'

const { Title, Text } = Typography

// Deep skip() on millions of rows takes seconds to minutes, so paging stops here;
// filters and search reach everything else.
const MAX_BROWSE_ROWS = 10000
const { Option } = Select

const PyGuardDatabase = () => {
  const [searchParams, setSearchParams] = useSearchParams()
  const [packages, setPackages] = useState([])
  const [statistics, setStatistics] = useState(null)
  const [loading, setLoading] = useState(false)
  const [total, setTotal] = useState(0)          // rows matching the filters (server)
  const [isSearchResult, setIsSearchResult] = useState(false)
  
  // Initialize from URL parameters
  const getInitialSearchQuery = () => searchParams.get('search') || ''
  const getInitialFilters = () => ({
    pyguard_result: searchParams.get('result') ? parseInt(searchParams.get('result')) : null,
    package_manager: searchParams.get('pm') || '',
    selected_tool: searchParams.get('tool') || null,
  })
  const getInitialPage = () => parseInt(searchParams.get('page')) || 1
  const getInitialPageSize = () => parseInt(searchParams.get('page_size')) || 20
  
  const [searchQuery, setSearchQuery] = useState(getInitialSearchQuery())
  
  // Filters
  const [filters, setFilters] = useState(getInitialFilters())
  
  // Pagination
  const [currentPage, setCurrentPage] = useState(getInitialPage())
  const [pageSize, setPageSize] = useState(getInitialPageSize())
  const isInitialMount = useRef(true)

  // Update URL parameters
  const updateURLParams = (query = searchQuery, currentFilters = filters, page = currentPage, size = pageSize) => {
    const params = {}
    
    if (query) params.search = query
    if (currentFilters.pyguard_result !== null && currentFilters.pyguard_result !== undefined) {
      params.result = currentFilters.pyguard_result.toString()
    }
    if (currentFilters.package_manager) params.pm = currentFilters.package_manager
    if (currentFilters.selected_tool) params.tool = currentFilters.selected_tool
    if (page !== 1) params.page = page.toString()
    if (size !== 20) params.page_size = size.toString()
    
    setSearchParams(params)
  }
  
  // Fetch statistics
  const fetchStatistics = async () => {
    try {
      const stats = await getPkgGuardStatistics()
      setStatistics(stats)
    } catch (error) {
      console.error('Failed to fetch statistics:', error)
    }
  }

  // Fetch one page from the server
  const fetchPackages = async (page = currentPage, size = pageSize, currentFilters = filters) => {
    setLoading(true)
    try {
      const params = { ...currentFilters }
      if (currentFilters.selected_tool) {
        params.tool_filter = currentFilters.selected_tool
      }
      delete params.selected_tool
      Object.keys(params).forEach(key => {
        if (params[key] === '' || params[key] === null || params[key] === undefined) {
          delete params[key]
        }
      })

      const [data, count] = await Promise.all([
        getPkgGuardPackages({ ...params, skip: (page - 1) * size, limit: size }),
        getPkgGuardPackagesCount(params).catch(() => null),
      ])
      setIsSearchResult(false)
      setPackages(data)
      // null = the server is still counting (first time for these filters)
      setTotal(count && typeof count.total === 'number' ? count.total : null)
    } catch (error) {
      console.error('Failed to fetch packages:', error)
      message.error('Failed to load package data')
    } finally {
      setLoading(false)
    }
  }

  // Handle search
  const handleSearch = async () => {
    // Reset to page 1 when searching
    setCurrentPage(1)
    updateURLParams(searchQuery, filters, 1, pageSize)
    
    if (!searchQuery.trim()) {
      fetchPackages(1, pageSize)
      return
    }

    setLoading(true)
    try {
      // 构建搜索参数，包含 tool_filter
      const searchParams = {}
      if (filters.selected_tool) {
        searchParams.tool_filter = filters.selected_tool
      }
      if (filters.package_manager) {
        searchParams.package_manager = filters.package_manager
      }
      
      // 后端会直接返回过滤后的数据，前端不需要再过滤
      const result = await searchPkgGuardPackages(searchQuery, searchParams)
      const packages = result.packages || []

      setIsSearchResult(true)
      setPackages(packages)
      if (filters.selected_tool) {
        message.success(`Found ${packages.length} package(s) detected as malicious by ${filters.selected_tool}`)
      } else {
        message.success(`Found ${result.total_results || packages.length} package(s)`)
      }
    } catch (error) {
      console.error('Search failed:', error)
      message.error('Search failed')
    } finally {
      setLoading(false)
    }
  }

  // Reset filters
  const handleReset = () => {
    setSearchQuery('')
    const resetFilters = {
      pyguard_result: null,
      package_manager: '',
      selected_tool: null, // 重置为不选择任何工具
    }
    setFilters(resetFilters)
    setCurrentPage(1)
    setPageSize(20)
    setSearchParams({}) // Clear URL parameters
    // the [filters] effect below fetches page 1
  }

  useEffect(() => {
    fetchStatistics()
    // Load from URL parameters on initial mount
    if (searchQuery) {
      handleSearch()
    } else {
      fetchPackages()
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
      fetchPackages(1, pageSize, filters)
    }
  }, [filters])  // eslint-disable-line react-hooks/exhaustive-deps

  // Get detection flag color
  const getFlagColor = (flag) => {
    switch (flag) {
      case 'malicious':
        return 'red'
      case 'benign':
        return 'green'
      case 'timeout':
        return 'orange'
      case 'error':
        return 'volcano'
      default:
        return 'default'
    }
  }

  // Get PyGuard detection result text (0=benign, 1=malicious, 2=timeout, 3=error)
  const getPyGuardResultText = (result) => {
    if (result === 1) return 'MALICIOUS'
    if (result === 0) return 'BENIGN'
    if (result === 2) return 'TIMEOUT'
    if (result === 3) return 'ERROR'
    return 'UNKNOWN'
  }

  // Get PyGuard detection result color (0=benign, 1=malicious, 2=timeout, 3=error)
  const getPyGuardResultColor = (result) => {
    if (result === 1) return 'red'      // malicious
    if (result === 0) return 'green'    // benign
    if (result === 2) return 'orange'   // timeout
    if (result === 3) return 'volcano'  // error
    return 'default'                     // undefined/null
  }

  // Table columns
  const columns = [
    {
      title: 'Package Name',
      dataIndex: 'package_name',
      key: 'package_name',
      width: 200,
      render: (text) => (
        <Text strong style={{ color: '#2d3748' }}>{text}</Text>
      ),
    },
    {
      title: 'Version',
      dataIndex: 'version',
      key: 'version',
      width: 150,
      ellipsis: {
        showTitle: false,
      },
      render: (text) => (
        <Tooltip placement="topLeft" title={text}>
          <Tag style={{ fontFamily: 'Monaco, monospace', maxWidth: '100%' }}>{text}</Tag>
        </Tooltip>
      ),
    },
    {
      title: 'Package Manager',
      dataIndex: 'package_manager',
      key: 'package_manager',
      width: 120,
      render: (manager) => (
        <Tag color="blue">{manager?.toUpperCase()}</Tag>
      ),
    },
    {
      title: 'Detection',
      key: 'tool_detection',
      width: 120,
      render: (_, record) => {
        const selectedTool = filters.selected_tool || 'pyguard'
        const toolResult = record.detection_results?.[selectedTool]
        if (toolResult !== undefined) {
          return (
            <Tag color={getPyGuardResultColor(toolResult)}>
              {getPyGuardResultText(toolResult)}
            </Tag>
          )
        }
        const flag = record.detection_flag || 'unknown'
        return (
          <Tag color={getDetectionFlagColor(flag)}>
            {flag.toUpperCase()}
          </Tag>
        )
      },
    },
    {
      title: 'Detection Time',
      dataIndex: 'detection_time',
      key: 'detection_time',
      width: 180,
      render: (time) => (
        <Tooltip title={new Date(time).toLocaleString()}>
          <Text type="secondary">
            <ClockCircleOutlined /> {new Date(time).toLocaleDateString()}
          </Text>
        </Tooltip>
      ),
      sorter: (a, b) => new Date(a.detection_time) - new Date(b.detection_time),
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 120,
      fixed: 'right',
      render: (_, record) => {
        const encodedName = encodeURIComponent(record.package_name)
        const encodedVersion = encodeURIComponent(record.version)
        const encodedManager = encodeURIComponent(record.package_manager)
        return (
        <Link to={`/pyguard/${encodedName}/${encodedVersion}?pm=${encodedManager}`}>
          <Button type="primary" size="small" icon={<EyeOutlined />}>
            Details
          </Button>
        </Link>
        )
      },
    },
  ]

  return (
    <div className="pyguard-database">
      <div className="unified-hero">
        <h2 className="unified-hero-title">🔍 PyPI Release Packages Monitor</h2>
        <p className="unified-hero-subtitle">Real-time monitoring and analysis of PyPI and NPM package releases</p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">PkgGuard</span>
        </div>
      </div>

      <div className="database-content">
        {/* Statistics Cards */}
        {statistics && (
          <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card>
                <Statistic
                  title="Total Packages"
                  value={statistics.total_packages}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: '#1890ff' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card>
                <Statistic
                  title="Malicious Packages"
                  value={statistics.malicious_packages}
                  prefix={<WarningOutlined />}
                  valueStyle={{ color: '#ff4d4f' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card>
                <Statistic
                  title="Benign Packages"
                  value={statistics.benign_packages}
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
                  prefix={<BugOutlined />}
                  valueStyle={{ color: '#722ed1' }}
                />
              </Card>
            </Col>
          </Row>
        )}

        {/* Search and Filters */}
        <Card className="search-card" style={{ marginBottom: 16 }}>
          <Row gutter={[16, 16]}>
            <Col xs={24} md={12} lg={7}>
              <Input
                size="large"
                placeholder="Search by package name..."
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
                placeholder="Select Detection Tool"
                value={filters.selected_tool}
                onChange={(value) => setFilters({ ...filters, selected_tool: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="pyguard">Our Method</Option>
                <Option value="bandit4mal">Bandit4Mal</Option>
                <Option value="guarddog">GuardDog</Option>
                <Option value="ossgadget">OSSGadget</Option>
                <Option value="pypiwarehouse">PyPI Warehouse</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={6} lg={3}>
              <Select
                size="large"
                placeholder="Detection Result"
                value={filters.pyguard_result}
                onChange={(value) => setFilters({ ...filters, pyguard_result: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value={1}>Malicious</Option>
                <Option value={0}>Benign</Option>
                <Option value={2}>Timeout</Option>
                <Option value={3}>Error</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={6} lg={3}>
              <Select
                size="large"
                placeholder="Package Manager"
                value={filters.package_manager}
                onChange={(value) => setFilters({ ...filters, package_manager: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="pypi">PyPI</Option>
                <Option value="npm">NPM</Option>
                <Option value="maven">Maven</Option>
              </Select>
            </Col>
            <Col xs={24} md={12} lg={7}>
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

        {/* Packages Table */}
        <Card className="table-card">
          <Table
            columns={columns}
            dataSource={packages}
            rowKey={(record) => record.id}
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
                if (isSearchResult) return `${range[0]}-${range[1]} of ${shown} packages`
                if (total === null) return `${range[0]}-${range[1]} of ${MAX_BROWSE_ROWS.toLocaleString()}+ packages (total still being counted)`
                const more = total > MAX_BROWSE_ROWS
                  ? ` (newest ${MAX_BROWSE_ROWS.toLocaleString()} can be paged; use filters or search for older ones)`
                  : ''
                return `${range[0]}-${range[1]} of ${total.toLocaleString()} packages${more}`
              },
              onChange: (page, size) => {
                const newPage = size !== pageSize ? 1 : page
                setCurrentPage(newPage)
                setPageSize(size)
                updateURLParams(searchQuery, filters, newPage, size)
                if (!isSearchResult) fetchPackages(newPage, size)
              },
            }}
            scroll={{ x: 1200 }}
          />
        </Card>
      </div>
    </div>
  )
}

export default PyGuardDatabase

