import React, { useState, useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import {
  Card,
  Typography,
  Table,
  Tag,
  Space,
  Row,
  Col,
  Statistic,
  Button,
  Select,
  message,
  Modal,
  Input,
  Radio,
  Tooltip,
  Alert,
  Spin,
  Descriptions,
  Divider,
  Progress
} from 'antd'
import {
  SafetyCertificateOutlined,
  WarningOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  ExclamationCircleOutlined,
  ClockCircleOutlined,
  ReloadOutlined,
  EyeOutlined,
  UserOutlined,
  AuditOutlined,
  FileSearchOutlined,
  ExportOutlined,
  PercentageOutlined,
  ToolOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import {
  getPendingVerifications,
  getPackageDetails,
  verifyPackage,
  getVerificationStats,
  exportVerifiedData
} from '../services/adminApi'
import './AdminVerify.css'

const { Title, Text, Paragraph } = Typography
const { Option } = Select
const { TextArea } = Input

// Available tools list
const AVAILABLE_TOOLS = [
  { value: 'pyguard', label: 'PyGuard' },
  { value: 'bandit4mal', label: 'Bandit4Mal' },
  { value: 'guarddog', label: 'GuardDog' },
  { value: 'packj', label: 'Packj' },
  { value: 'maloss', label: 'Maloss' }
]

// Verification status options
const VERIFICATION_STATUS_OPTIONS = [
  { value: 'pending', label: 'Pending', color: 'orange' },
  { value: 'confirmed', label: 'Confirmed', color: 'green' },
  { value: 'false_positive', label: 'False Positive', color: 'red' },
  { value: 'false_negative', label: 'False Negative', color: 'volcano' },
  { value: 'all', label: 'All', color: 'default' }
]

const AdminVerify = () => {
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const { isAuthenticated, user, loading: authLoading, token } = useAuth()

  const [pendingList, setPendingList] = useState([])
  const [statistics, setStatistics] = useState(null)
  const [loading, setLoading] = useState(false)
  const [statsLoading, setStatsLoading] = useState(false)

  // Read filters from URL params, with default tool = pyguard
  const getInitialPage = () => parseInt(searchParams.get('page')) || 1
  const getInitialPageSize = () => parseInt(searchParams.get('pageSize')) || 20
  const getInitialDetectionFilter = () => searchParams.get('detection') || null
  const getInitialPmFilter = () => searchParams.get('pm') || null
  const getInitialToolFilter = () => searchParams.get('tool') || 'pyguard'
  const getInitialStatusFilter = () => searchParams.get('status') || 'pending'

  const [currentPage, setCurrentPage] = useState(getInitialPage)
  const [pageSize, setPageSize] = useState(getInitialPageSize)
  const [total, setTotal] = useState(0)

  // Filters - default tool is pyguard, default status is pending
  const [detectionFilter, setDetectionFilter] = useState(getInitialDetectionFilter)
  const [pmFilter, setPmFilter] = useState(getInitialPmFilter)
  const [toolFilter, setToolFilter] = useState(getInitialToolFilter)
  const [statusFilter, setStatusFilter] = useState(getInitialStatusFilter)

  // Detail modal
  const [detailModalVisible, setDetailModalVisible] = useState(false)
  const [selectedPackage, setSelectedPackage] = useState(null)
  const [packageDetails, setPackageDetails] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)

  // Verify modal
  const [verifyModalVisible, setVerifyModalVisible] = useState(false)
  const [verifyStatus, setVerifyStatus] = useState('confirmed')
  const [actualLabel, setActualLabel] = useState(null)
  const [verifyNote, setVerifyNote] = useState('')
  const [verifying, setVerifying] = useState(false)

  // Update URL when filters change
  const updateUrlParams = (updates) => {
    const newParams = new URLSearchParams(searchParams)

    Object.entries(updates).forEach(([key, value]) => {
      if (value !== null && value !== undefined && value !== '') {
        newParams.set(key, value)
      } else {
        newParams.delete(key)
      }
    })

    setSearchParams(newParams, { replace: true })
  }

  // Handle filter changes with URL update
  const handleDetectionFilterChange = (value) => {
    setDetectionFilter(value)
    setCurrentPage(1)
    updateUrlParams({ detection: value, page: 1 })
  }

  const handlePmFilterChange = (value) => {
    setPmFilter(value)
    setCurrentPage(1)
    updateUrlParams({ pm: value, page: 1 })
  }

  const handleToolFilterChange = (value) => {
    setToolFilter(value)
    setCurrentPage(1)
    updateUrlParams({ tool: value, page: 1 })
  }

  const handleStatusFilterChange = (value) => {
    setStatusFilter(value)
    setCurrentPage(1)
    updateUrlParams({ status: value, page: 1 })
  }

  const handlePageChange = (page, size) => {
    setCurrentPage(page)
    setPageSize(size)
    updateUrlParams({ page, pageSize: size })
  }

  // Fetch pending list
  const fetchPendingList = async () => {
    if (!isAuthenticated && !token) return

    setLoading(true)
    try {
      const data = await getPendingVerifications({
        page: currentPage,
        pageSize: pageSize,
        detectionFlag: detectionFilter,
        packageManager: pmFilter,
        toolName: toolFilter,
        verificationStatus: statusFilter
      })
      setPendingList(data.items || [])
      setTotal(data.total || 0)
    } catch (error) {
      console.error('Failed to fetch pending list:', error)
      message.error('Failed to load pending verifications')
    } finally {
      setLoading(false)
    }
  }

  // Fetch statistics
  const fetchStatistics = async () => {
    if (!isAuthenticated && !token) return

    setStatsLoading(true)
    try {
      const stats = await getVerificationStats()
      setStatistics(stats)
    } catch (error) {
      console.error('Failed to fetch statistics:', error)
    } finally {
      setStatsLoading(false)
    }
  }

  useEffect(() => {
    if (isAuthenticated || token) {
      fetchPendingList()
      fetchStatistics()
    }
  }, [isAuthenticated, token, currentPage, pageSize, detectionFilter, pmFilter, toolFilter, statusFilter])

  // View package details
  const handleViewDetails = async (record) => {
    setSelectedPackage(record)
    setDetailModalVisible(true)
    setDetailLoading(true)

    try {
      const details = await getPackageDetails(record.id)
      setPackageDetails(details)
    } catch (error) {
      console.error('Failed to fetch package details:', error)
      message.error('Failed to load package details')
    } finally {
      setDetailLoading(false)
    }
  }

  // Open verify modal
  const handleOpenVerifyModal = (record) => {
    setSelectedPackage(record)
    setVerifyStatus('confirmed')
    setActualLabel(record.detection_flag === 'malicious' ? 'malicious' : 'benign')
    setVerifyNote('')
    setVerifyModalVisible(true)
  }

  // Submit verification
  const handleVerify = async () => {
    if (!selectedPackage) return

    setVerifying(true)
    try {
      await verifyPackage(selectedPackage.id, {
        verificationStatus: verifyStatus,
        actualLabel: actualLabel,
        verificationNote: verifyNote
      })
      message.success('Verification submitted successfully')
      setVerifyModalVisible(false)
      setDetailModalVisible(false)
      fetchPendingList()
      fetchStatistics()
    } catch (error) {
      console.error('Verification failed:', error)
      message.error(error.message || 'Verification failed')
    } finally {
      setVerifying(false)
    }
  }

  // Export data
  const handleExport = async (status = null) => {
    try {
      const data = await exportVerifiedData(status)
      // Download as JSON
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `verified_data_${new Date().toISOString().slice(0, 10)}.json`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(url)
      message.success(`Exported ${data.total} records`)
    } catch (error) {
      console.error('Export failed:', error)
      message.error('Export failed')
    }
  }

  // Get detection tag
  const getDetectionTag = (flag) => {
    if (flag === 'malicious') {
      return <Tag icon={<WarningOutlined />} color="red">MALICIOUS</Tag>
    }
    return <Tag icon={<SafetyCertificateOutlined />} color="green">BENIGN</Tag>
  }

  // Get verification status tag
  const getVerificationStatusTag = (status) => {
    const statusOption = VERIFICATION_STATUS_OPTIONS.find(s => s.value === status)
    if (!statusOption) return <Tag>{status}</Tag>
    return <Tag color={statusOption.color}>{statusOption.label}</Tag>
  }

  // Get result tag based on numeric result
  const getResultTag = (result) => {
    switch (result) {
      case 1:
        return <Tag color="red">Malicious</Tag>
      case 0:
        return <Tag color="green">Benign</Tag>
      case 2:
        return <Tag color="orange">Error</Tag>
      case 3:
        return <Tag color="default">Timeout</Tag>
      default:
        return <Tag color="default">Unknown</Tag>
    }
  }

  // Table columns
  const columns = [
    {
      title: 'Package Name',
      dataIndex: 'package_name',
      key: 'package_name',
      width: 180,
      render: (text) => <Text strong>{text}</Text>
    },
    {
      title: 'Version',
      dataIndex: 'version',
      key: 'version',
      width: 120,
      render: (text) => <Tag style={{ fontFamily: 'Monaco, monospace' }}>{text}</Tag>
    },
    {
      title: 'Package Manager',
      dataIndex: 'package_manager',
      key: 'package_manager',
      width: 100,
      render: (pm) => <Tag color="blue">{pm?.toUpperCase()}</Tag>
    },
    {
      title: 'Detection Result',
      dataIndex: 'detection_flag',
      key: 'detection_flag',
      width: 140,
      render: (flag) => getDetectionTag(flag)
    },
    {
      title: 'Tools',
      key: 'tools',
      width: 150,
      render: (_, record) => (
        <Tooltip title={`${record.malicious_count} malicious / ${record.benign_count} benign`}>
          <Space>
            <Tag color="red">{record.malicious_count}</Tag>
            <span>/</span>
            <Tag color="green">{record.benign_count}</Tag>
            <span>of {record.tool_count}</span>
          </Space>
        </Tooltip>
      )
    },
    {
      title: 'Detection Time',
      dataIndex: 'detection_time',
      key: 'detection_time',
      width: 160,
      render: (time) => {
        if (!time) return <Text type="secondary">-</Text>
        const date = new Date(time)
        if (isNaN(date.getTime())) return <Text type="secondary">-</Text>
        return (
          <Tooltip title={date.toLocaleString()}>
            <Text type="secondary">
              <ClockCircleOutlined /> {date.toLocaleDateString()}
            </Text>
          </Tooltip>
        )
      }
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 180,
      fixed: 'right',
      render: (_, record) => (
        <Space>
          <Button
            type="default"
            size="small"
            icon={<EyeOutlined />}
            onClick={() => handleViewDetails(record)}
          >
            Details
          </Button>
          <Button
            type="primary"
            size="small"
            icon={<CheckCircleOutlined />}
            onClick={() => handleOpenVerifyModal(record)}
          >
            Verify
          </Button>
        </Space>
      )
    }
  ]

  // Show loading while checking auth
  if (authLoading) {
    return (
      <div className="admin-verify">
        <div className="admin-header">
          <Title level={2} style={{ color: 'white', textAlign: 'center', margin: '40px 0' }}>
            <AuditOutlined /> Admin Verification
          </Title>
        </div>
        <div className="admin-content" style={{ display: 'flex', justifyContent: 'center', paddingTop: 100 }}>
          <Spin size="large" tip="Loading..." />
        </div>
      </div>
    )
  }

  // Check authentication and admin role
  if (!isAuthenticated && !token) {
    return (
      <div className="admin-verify">
        <div className="admin-header">
          <Title level={2} style={{ color: 'white', textAlign: 'center', margin: '40px 0' }}>
            <AuditOutlined /> Admin Verification
          </Title>
        </div>
        <div className="admin-content">
          <Card className="auth-required-card">
            <Alert
              message="Authentication Required"
              description="You need to sign in as admin to access this page."
              type="warning"
              showIcon
              icon={<UserOutlined />}
            />
            <div style={{ textAlign: 'center', marginTop: 24 }}>
              <Button type="primary" size="large" onClick={() => navigate('/login', { state: { from: '/admin' } })}>
                Sign In
              </Button>
            </div>
          </Card>
        </div>
      </div>
    )
  }

  // Check admin role
  if (user && user.role !== 'admin') {
    return (
      <div className="admin-verify">
        <div className="admin-header">
          <Title level={2} style={{ color: 'white', textAlign: 'center', margin: '40px 0' }}>
            <AuditOutlined /> Admin Verification
          </Title>
        </div>
        <div className="admin-content">
          <Card className="auth-required-card">
            <Alert
              message="Access Denied"
              description="You don't have permission to access this page. Admin privileges required."
              type="error"
              showIcon
              icon={<CloseCircleOutlined />}
            />
            <div style={{ textAlign: 'center', marginTop: 24 }}>
              <Button type="primary" onClick={() => navigate('/')}>
                Go to Home
              </Button>
            </div>
          </Card>
        </div>
      </div>
    )
  }

  return (
    <div className="admin-verify">
      <div className="admin-header">
        <Title level={2} style={{ color: 'white', textAlign: 'center', margin: '40px 0' }}>
          <AuditOutlined /> Admin Verification
        </Title>
      </div>

      <div className="admin-content">
        {/* Statistics Cards */}
        <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
          <Col xs={24} sm={12} md={4}>
            <Card loading={statsLoading}>
              <Statistic
                title="Total Detections"
                value={statistics?.total_detections || 0}
                prefix={<FileSearchOutlined />}
                valueStyle={{ color: '#1890ff' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} md={4}>
            <Card loading={statsLoading}>
              <Statistic
                title="Pending"
                value={statistics?.pending || 0}
                prefix={<ClockCircleOutlined />}
                valueStyle={{ color: '#faad14' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} md={4}>
            <Card loading={statsLoading}>
              <Statistic
                title="Confirmed"
                value={statistics?.confirmed || 0}
                prefix={<CheckCircleOutlined />}
                valueStyle={{ color: '#52c41a' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} md={4}>
            <Card loading={statsLoading}>
              <Statistic
                title="False Positive"
                value={statistics?.false_positive || 0}
                prefix={<ExclamationCircleOutlined />}
                valueStyle={{ color: '#ff4d4f' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} md={4}>
            <Card loading={statsLoading}>
              <Statistic
                title="False Negative"
                value={statistics?.false_negative || 0}
                prefix={<CloseCircleOutlined />}
                valueStyle={{ color: '#ff7a45' }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={12} md={4}>
            <Card loading={statsLoading}>
              <Statistic
                title="Accuracy Rate"
                value={statistics?.accuracy_rate || 0}
                suffix="%"
                prefix={<PercentageOutlined />}
                valueStyle={{ color: statistics?.accuracy_rate >= 80 ? '#52c41a' : statistics?.accuracy_rate >= 60 ? '#faad14' : '#ff4d4f' }}
              />
            </Card>
          </Col>
        </Row>

        {/* Filters and Actions */}
        <Card className="filter-card" style={{ marginBottom: 24 }}>
          <Row gutter={[16, 12]} align="middle">
            <Col xs={24} sm={12} md={4}>
              <Select
                style={{ width: '100%' }}
                placeholder="Verification Status"
                value={statusFilter}
                onChange={handleStatusFilterChange}
              >
                {VERIFICATION_STATUS_OPTIONS.map(status => (
                  <Option key={status.value} value={status.value}>
                    <Tag color={status.color} style={{ marginRight: 4 }}>{status.label}</Tag>
                  </Option>
                ))}
              </Select>
            </Col>
            <Col xs={24} sm={12} md={4}>
              <Select
                style={{ width: '100%' }}
                placeholder="Filter by Tool"
                value={toolFilter}
                onChange={handleToolFilterChange}
                suffixIcon={<ToolOutlined />}
              >
                {AVAILABLE_TOOLS.map(tool => (
                  <Option key={tool.value} value={tool.value}>{tool.label}</Option>
                ))}
              </Select>
            </Col>
            <Col xs={24} sm={12} md={4}>
              <Select
                style={{ width: '100%' }}
                placeholder="Filter by Detection"
                allowClear
                value={detectionFilter}
                onChange={handleDetectionFilterChange}
              >
                <Option value="malicious">Malicious</Option>
                <Option value="benign">Benign</Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={4}>
              <Select
                style={{ width: '100%' }}
                placeholder="Filter by Package Manager"
                allowClear
                value={pmFilter}
                onChange={handlePmFilterChange}
              >
                <Option value="pypi">PyPI</Option>
                <Option value="npm">NPM</Option>
              </Select>
            </Col>
            <Col xs={24} sm={24} md={8}>
              <Space style={{ float: 'right' }}>
                <Button
                  icon={<ReloadOutlined />}
                  onClick={() => {
                    fetchPendingList()
                    fetchStatistics()
                  }}
                  loading={loading}
                >
                  Refresh
                </Button>
                <Button
                  icon={<ExportOutlined />}
                  onClick={() => handleExport()}
                >
                  Export Verified
                </Button>
              </Space>
            </Col>
          </Row>
        </Card>

        {/* Verification List */}
        <Card
          className="pending-card"
          title={
            <Space>
              <ClockCircleOutlined />
              <span>Verifications</span>
              {statusFilter && <Tag color={VERIFICATION_STATUS_OPTIONS.find(s => s.value === statusFilter)?.color || 'default'}>
                {VERIFICATION_STATUS_OPTIONS.find(s => s.value === statusFilter)?.label || statusFilter}
              </Tag>}
              {toolFilter && <Tag color="purple">{AVAILABLE_TOOLS.find(t => t.value === toolFilter)?.label || toolFilter}</Tag>}
              <Tag color="blue">{total}</Tag>
            </Space>
          }
        >
          <Table
            columns={columns}
            dataSource={pendingList}
            rowKey={(record) => `${record.package_name}-${record.version}`}
            loading={loading}
            pagination={{
              current: currentPage,
              pageSize: pageSize,
              total: total,
              showSizeChanger: true,
              showQuickJumper: true,
              pageSizeOptions: ['10', '20', '50', '100'],
              showTotal: (total, range) => `${range[0]}-${range[1]} of ${total} packages`,
              onChange: handlePageChange
            }}
            scroll={{ x: 1100 }}
          />
        </Card>
      </div>

      {/* Detail Modal */}
      <Modal
        title={
          <Space>
            <FileSearchOutlined />
            <span>Package Detection Details</span>
          </Space>
        }
        open={detailModalVisible}
        onCancel={() => setDetailModalVisible(false)}
        width={800}
        footer={[
          <Button key="close" onClick={() => setDetailModalVisible(false)}>
            Close
          </Button>,
          <Button
            key="verify"
            type="primary"
            icon={<CheckCircleOutlined />}
            onClick={() => {
              setDetailModalVisible(false)
              handleOpenVerifyModal(selectedPackage)
            }}
          >
            Verify This Package
          </Button>
        ]}
      >
        {detailLoading ? (
          <div style={{ textAlign: 'center', padding: 40 }}>
            <Spin size="large" />
          </div>
        ) : packageDetails ? (
          <div>
            <Descriptions bordered column={2} size="small">
              <Descriptions.Item label="Package Name" span={1}>
                <Text strong>{selectedPackage?.package_name}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="Version" span={1}>
                <Tag>{selectedPackage?.version}</Tag>
              </Descriptions.Item>
              <Descriptions.Item label="Package Manager" span={1}>
                <Tag color="blue">{selectedPackage?.package_manager?.toUpperCase()}</Tag>
              </Descriptions.Item>
              <Descriptions.Item label="Detection Result" span={1}>
                {getDetectionTag(selectedPackage?.detection_flag)}
              </Descriptions.Item>
            </Descriptions>

            <Divider>Tool Detection Results</Divider>

            <Table
              dataSource={packageDetails.detection_details || []}
              rowKey={(r) => `${r.tool_name}-${r.id}`}
              size="small"
              pagination={false}
              columns={[
                {
                  title: 'Tool',
                  dataIndex: 'tool_name',
                  key: 'tool_name',
                  render: (name) => <Text strong>{name}</Text>
                },
                {
                  title: 'Result',
                  dataIndex: 'result',
                  key: 'result',
                  render: (result) => getResultTag(result)
                },
                {
                  title: 'Report',
                  dataIndex: 'report',
                  key: 'report',
                  render: (report) => (
                    <Tooltip title={report}>
                      <Text ellipsis style={{ maxWidth: 300 }}>{report || '-'}</Text>
                    </Tooltip>
                  )
                }
              ]}
            />
          </div>
        ) : (
          <Alert message="No details available" type="info" />
        )}
      </Modal>

      {/* Verify Modal */}
      <Modal
        title={
          <Space>
            <CheckCircleOutlined />
            <span>Verify Package</span>
          </Space>
        }
        open={verifyModalVisible}
        onCancel={() => setVerifyModalVisible(false)}
        onOk={handleVerify}
        confirmLoading={verifying}
        okText="Submit Verification"
      >
        <div style={{ marginBottom: 16 }}>
          <Text strong>Package: </Text>
          <Text>{selectedPackage?.package_name} @ {selectedPackage?.version}</Text>
        </div>
        <div style={{ marginBottom: 16 }}>
          <Text strong>Current Detection: </Text>
          {getDetectionTag(selectedPackage?.detection_flag)}
        </div>

        <Divider />

        <div style={{ marginBottom: 16 }}>
          <Text strong>Verification Status:</Text>
          <Radio.Group
            value={verifyStatus}
            onChange={(e) => setVerifyStatus(e.target.value)}
            style={{ display: 'block', marginTop: 8 }}
          >
            <Space direction="vertical">
              <Radio value="confirmed">
                <Tag color="green">Confirmed</Tag>
                <Text type="secondary"> - Detection is correct</Text>
              </Radio>
              <Radio value="false_positive">
                <Tag color="red">False Positive</Tag>
                <Text type="secondary"> - Detected as malicious but actually benign</Text>
              </Radio>
              <Radio value="false_negative">
                <Tag color="orange">False Negative</Tag>
                <Text type="secondary"> - Detected as benign but actually malicious</Text>
              </Radio>
            </Space>
          </Radio.Group>
        </div>

        <div style={{ marginBottom: 16 }}>
          <Text strong>Actual Label:</Text>
          <Radio.Group
            value={actualLabel}
            onChange={(e) => setActualLabel(e.target.value)}
            style={{ display: 'block', marginTop: 8 }}
          >
            <Radio value="malicious">
              <Tag icon={<WarningOutlined />} color="red">Malicious</Tag>
            </Radio>
            <Radio value="benign">
              <Tag icon={<SafetyCertificateOutlined />} color="green">Benign</Tag>
            </Radio>
          </Radio.Group>
        </div>

        <div>
          <Text strong>Verification Note:</Text>
          <TextArea
            value={verifyNote}
            onChange={(e) => setVerifyNote(e.target.value)}
            placeholder="Add any notes about this verification..."
            rows={3}
            style={{ marginTop: 8 }}
          />
        </div>
      </Modal>
    </div>
  )
}

export default AdminVerify
