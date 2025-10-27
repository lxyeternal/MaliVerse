import React, { useState, useEffect } from 'react'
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
  Progress
} from 'antd'
import { Link } from 'react-router-dom'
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
  getPyGuardPackages, 
  getPyGuardStatistics,
  searchPyGuardPackages 
} from '../services/pyguardApi'
import './PyGuardDatabase.css'

const { Title, Text } = Typography
const { Option } = Select

const PyGuardDatabase = () => {
  const [packages, setPackages] = useState([])
  const [statistics, setStatistics] = useState(null)
  const [loading, setLoading] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')
  
  // Filters
  const [filters, setFilters] = useState({
    detection_flag: '',
    package_manager: '',
    min_risk_score: '',
    tool_name: '',
  })

  // Fetch statistics
  const fetchStatistics = async () => {
    try {
      const stats = await getPyGuardStatistics()
      setStatistics(stats)
    } catch (error) {
      console.error('Failed to fetch statistics:', error)
    }
  }

  // Fetch packages
  const fetchPackages = async () => {
    setLoading(true)
    try {
      const params = {
        limit: 100,
        ...filters,
      }
      
      // Remove empty filters
      Object.keys(params).forEach(key => {
        if (params[key] === '' || params[key] === null || params[key] === undefined) {
          delete params[key]
        }
      })

      const data = await getPyGuardPackages(params)
      setPackages(data)
    } catch (error) {
      console.error('Failed to fetch packages:', error)
      message.error('Failed to load package data')
    } finally {
      setLoading(false)
    }
  }

  // Handle search
  const handleSearch = async () => {
    if (!searchQuery.trim()) {
      fetchPackages()
      return
    }

    setLoading(true)
    try {
      const result = await searchPyGuardPackages(searchQuery)
      setPackages(result.packages || [])
      message.success(`Found ${result.total_results} package(s)`)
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
    setFilters({
      detection_flag: '',
      package_manager: '',
      min_risk_score: '',
      tool_name: '',
    })
    fetchPackages()
  }

  useEffect(() => {
    fetchStatistics()
    fetchPackages()
  }, [])

  useEffect(() => {
    if (!searchQuery) {
      fetchPackages()
    }
  }, [filters])

  // Get risk level color
  const getRiskColor = (score) => {
    if (score >= 60) return '#ff4d4f'
    if (score >= 40) return '#faad14'
    if (score >= 20) return '#1890ff'
    return '#52c41a'
  }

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
      width: 180,
      render: (text) => (
        <Tag style={{ fontFamily: 'Monaco, monospace' }}>{text}</Tag>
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
      dataIndex: 'detection_flag',
      key: 'detection_flag',
      width: 120,
      render: (flag) => (
        <Tag color={getFlagColor(flag)}>
          {flag?.toUpperCase()}
        </Tag>
      ),
    },
    {
      title: 'Risk Score',
      dataIndex: 'risk_score',
      key: 'risk_score',
      width: 150,
      render: (score) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Progress
            percent={score}
            size="small"
            strokeColor={getRiskColor(score)}
            style={{ width: '80px', margin: 0 }}
          />
          <Text strong style={{ color: getRiskColor(score) }}>{score}</Text>
        </div>
      ),
      sorter: (a, b) => a.risk_score - b.risk_score,
    },
    {
      title: 'Tools',
      key: 'tools',
      width: 150,
      render: (_, record) => (
        <Space size="small">
          <Tooltip title="Malicious detections">
            <Tag color="red" icon={<BugOutlined />}>
              {record.malicious_tool_count}
            </Tag>
          </Tooltip>
          <Tooltip title="Benign detections">
            <Tag color="green" icon={<SafetyCertificateOutlined />}>
              {record.benign_tool_count}
            </Tag>
          </Tooltip>
        </Space>
      ),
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
      render: (_, record) => (
        <Link to={`/pyguard/${record.package_name}/${record.version}?pm=${record.package_manager}`}>
          <Button type="primary" size="small" icon={<EyeOutlined />}>
            Details
          </Button>
        </Link>
      ),
    },
  ]

  return (
    <div className="pyguard-database">
      <div className="database-header">
        <Title level={2} style={{ color: 'white', textAlign: 'center', margin: '40px 0' }}>
          🔍 PyGuard Package Detection
        </Title>
      </div>

      <div className="database-content">
        {/* Statistics Cards */}
        {statistics && (
          <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
            <Col xs={24} sm={12} md={6}>
              <Card>
                <Statistic
                  title="Total Packages"
                  value={statistics.total_packages}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: '#1890ff' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={6}>
              <Card>
                <Statistic
                  title="Malicious Packages"
                  value={statistics.malicious_packages}
                  prefix={<WarningOutlined />}
                  valueStyle={{ color: '#ff4d4f' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={6}>
              <Card>
                <Statistic
                  title="Benign Packages"
                  value={statistics.benign_packages}
                  prefix={<SafetyCertificateOutlined />}
                  valueStyle={{ color: '#52c41a' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={6}>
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
            <Col xs={24} md={6}>
              <Input
                placeholder="Search by package name..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onPressEnter={handleSearch}
                prefix={<SearchOutlined />}
                allowClear
              />
            </Col>
            <Col xs={24} sm={12} md={3}>
              <Select
                placeholder="Detection Result"
                value={filters.detection_flag}
                onChange={(value) => setFilters({ ...filters, detection_flag: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="malicious">Malicious</Option>
                <Option value="benign">Benign</Option>
                <Option value="timeout">Timeout</Option>
                <Option value="error">Error</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={3}>
              <Select
                placeholder="Detection Tool"
                value={filters.tool_name}
                onChange={(value) => setFilters({ ...filters, tool_name: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="pyguard">PYGUARD</Option>
                <Option value="bandit4mal">BANDIT4MAL</Option>
                <Option value="pypiwarehouse">PyPI WAREHOUSE</Option>
                <Option value="ossgadget">OSSGADGET</Option>
                <Option value="guarddog">GUARDDOG</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={3}>
              <Select
                placeholder="Package Manager"
                value={filters.package_manager}
                onChange={(value) => setFilters({ ...filters, package_manager: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="pypi">PyPI</Option>
                <Option value="npm">npm</Option>
                <Option value="maven">Maven</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={3}>
              <Select
                placeholder="Min Risk Score"
                value={filters.min_risk_score}
                onChange={(value) => setFilters({ ...filters, min_risk_score: value })}
                allowClear
                style={{ width: '100%' }}
              >
                <Option value="20">≥ 20 (Low)</Option>
                <Option value="40">≥ 40 (Medium)</Option>
                <Option value="60">≥ 60 (High)</Option>
                <Option value="80">≥ 80 (Critical)</Option>
              </Select>
            </Col>
            <Col xs={24} md={6}>
              <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
                <Button
                  type="primary"
                  icon={<SearchOutlined />}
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

        {/* Packages Table */}
        <Card className="table-card">
          <Table
            columns={columns}
            dataSource={packages}
            rowKey={(record) => record.id}
            loading={loading}
            pagination={{
              pageSize: 20,
              showSizeChanger: true,
              showQuickJumper: true,
              pageSizeOptions: ['10', '20', '50', '100'],
              showTotal: (total, range) =>
                `${range[0]}-${range[1]} of ${total} packages`,
            }}
            scroll={{ x: 1400 }}
          />
        </Card>
      </div>
    </div>
  )
}

export default PyGuardDatabase

