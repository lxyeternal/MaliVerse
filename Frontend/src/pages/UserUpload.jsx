import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Card,
  Typography,
  Upload,
  Button,
  Input,
  Select,
  Form,
  Table,
  Tag,
  Space,
  Row,
  Col,
  Statistic,
  message,
  Modal,
  Tooltip,
  Progress,
  Alert,
  Spin
} from 'antd'
import {
  UploadOutlined,
  InboxOutlined,
  CloudUploadOutlined,
  EyeOutlined,
  DeleteOutlined,
  ReloadOutlined,
  FileZipOutlined,
  SafetyCertificateOutlined,
  WarningOutlined,
  ClockCircleOutlined,
  CheckCircleOutlined,
  SyncOutlined,
  ExclamationCircleOutlined,
  UserOutlined,
  DatabaseOutlined,
  BugOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import {
  uploadFileForDetection,
  getUserUploads,
  getUploadDetail,
  deleteUpload,
  getUserDetectStatistics
} from '../services/userDetectApi'
import './UserUpload.css'

const { Title, Text, Paragraph } = Typography
const { Dragger } = Upload
const { Option } = Select

const UserUpload = () => {
  const navigate = useNavigate()
  const { isAuthenticated, user, loading: authLoading, token } = useAuth()

  const [form] = Form.useForm()
  const [uploading, setUploading] = useState(false)
  const [fileList, setFileList] = useState([])
  const [uploads, setUploads] = useState([])
  const [statistics, setStatistics] = useState(null)
  const [loading, setLoading] = useState(false)
  const [currentPage, setCurrentPage] = useState(1)
  const [pageSize, setPageSize] = useState(10)

  // Fetch user uploads
  const fetchUploads = async () => {
    if (!isAuthenticated && !token) return

    setLoading(true)
    try {
      const data = await getUserUploads({ limit: 100 })
      // API returns { uploads: [], total: 0, ... }
      const rawUploads = data.uploads || data || []

      // Normalize data fields to match table columns
      const normalizedUploads = rawUploads.map(u => ({
        ...u,
        id: u.upload_id || u.id,
        version: u.package_version || u.version,
        upload_time: u.uploaded_at || u.upload_time,
        is_malicious: u.detection_flag === 'malicious' ? true : u.detection_flag === 'benign' ? false : null
      }))

      setUploads(normalizedUploads)
    } catch (error) {
      console.error('Failed to fetch uploads:', error)
      message.error('Failed to load upload history')
    } finally {
      setLoading(false)
    }
  }

  // Fetch statistics
  const fetchStatistics = async () => {
    if (!isAuthenticated && !token) return

    try {
      const stats = await getUserDetectStatistics()
      setStatistics(stats)
    } catch (error) {
      console.error('Failed to fetch statistics:', error)
    }
  }

  useEffect(() => {
    if (isAuthenticated || token) {
      fetchUploads()
      fetchStatistics()
    }
  }, [isAuthenticated, token])

  // Auto-refresh when there are processing uploads
  useEffect(() => {
    const hasProcessing = uploads.some(u => u.status === 'processing' || u.status === 'pending')

    if (hasProcessing && (isAuthenticated || token)) {
      const interval = setInterval(() => {
        fetchUploads()
        fetchStatistics()
      }, 5000) // Refresh every 5 seconds

      return () => clearInterval(interval)
    }
  }, [uploads, isAuthenticated, token])

  // Handle file upload
  const handleUpload = async (values) => {
    if (fileList.length === 0) {
      message.error('Please select a file to upload')
      return
    }

    const file = fileList[0]
    setUploading(true)

    try {
      const result = await uploadFileForDetection(
        file,
        values.package_name,
        values.version,
        values.package_manager
      )

      // Show success message with detection status
      if (result.status === 'completed') {
        if (result.detection_flag === 'malicious') {
          message.warning({
            content: `Detection completed! Package "${values.package_name}" is detected as MALICIOUS (Risk Score: ${result.risk_score}%)`,
            duration: 5
          })
        } else {
          message.success({
            content: `Detection completed! Package "${values.package_name}" is BENIGN`,
            duration: 5
          })
        }
      } else {
        message.success({
          content: `File uploaded successfully! Detection is in progress...`,
          duration: 3
        })
      }

      // Clear form
      form.resetFields()
      setFileList([])

      // Refresh list to show new upload and statistics
      await fetchUploads()
      await fetchStatistics()

      // Stay on the upload page - do NOT navigate away
      // The user can see the new upload in the history table
      // and click "Details" if they want to see more

    } catch (error) {
      console.error('Upload failed:', error)
      message.error(error.message || 'Upload failed')
    } finally {
      setUploading(false)
    }
  }

  // Handle delete
  const handleDelete = async (uploadId) => {
    Modal.confirm({
      title: 'Confirm Delete',
      content: 'Are you sure you want to delete this upload record?',
      okText: 'Delete',
      okType: 'danger',
      cancelText: 'Cancel',
      onOk: async () => {
        try {
          await deleteUpload(uploadId)
          message.success('Deleted successfully')
          fetchUploads()
          fetchStatistics()
        } catch (error) {
          message.error('Delete failed')
        }
      }
    })
  }

  // Upload props
  const uploadProps = {
    name: 'file',
    multiple: false,
    fileList: fileList,
    beforeUpload: (file) => {
      // Check file extension
      const allowedExtensions = ['.tar.gz', '.tgz', '.zip', '.whl', '.py']
      const fileName = file.name.toLowerCase()
      const isAllowed = allowedExtensions.some(ext => fileName.endsWith(ext))

      if (!isAllowed) {
        message.error('Only .tar.gz, .tgz, .zip, .whl, .py files are allowed')
        return Upload.LIST_IGNORE
      }

      // Check file size (max 50MB)
      const isLt50M = file.size / 1024 / 1024 < 50
      if (!isLt50M) {
        message.error('File must be smaller than 50MB')
        return Upload.LIST_IGNORE
      }

      setFileList([file])
      return false // Prevent auto upload
    },
    onRemove: () => {
      setFileList([])
    }
  }

  // Get status color and icon
  const getStatusTag = (status) => {
    switch (status) {
      case 'completed':
        return <Tag icon={<CheckCircleOutlined />} color="success">Completed</Tag>
      case 'detecting':
      case 'processing':
        return <Tag icon={<SyncOutlined spin />} color="processing">Processing</Tag>
      case 'pending':
        return <Tag icon={<ClockCircleOutlined />} color="default">Pending</Tag>
      case 'failed':
        return <Tag icon={<ExclamationCircleOutlined />} color="error">Failed</Tag>
      default:
        return <Tag color="default">{status}</Tag>
    }
  }

  // Get result tag
  const getResultTag = (isMalicious) => {
    if (isMalicious === null || isMalicious === undefined) {
      return <Tag color="default">-</Tag>
    }
    if (isMalicious) {
      return <Tag icon={<WarningOutlined />} color="red">MALICIOUS</Tag>
    }
    return <Tag icon={<SafetyCertificateOutlined />} color="green">BENIGN</Tag>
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
      render: (pm) => {
        const colorMap = { pypi: 'blue', npm: 'green', skill: 'purple' }
        const labelMap = { pypi: 'PYPI', npm: 'NPM', skill: 'MCP SKILL' }
        return <Tag color={colorMap[pm] || 'blue'}>{labelMap[pm] || pm?.toUpperCase()}</Tag>
      }
    },
    {
      title: 'Status',
      dataIndex: 'status',
      key: 'status',
      width: 120,
      render: (status) => getStatusTag(status)
    },
    {
      title: 'Result',
      dataIndex: 'is_malicious',
      key: 'is_malicious',
      width: 120,
      render: (isMalicious) => getResultTag(isMalicious)
    },
    {
      title: 'Risk Score',
      dataIndex: 'risk_score',
      key: 'risk_score',
      width: 100,
      render: (score) => {
        if (score === null || score === undefined) return '-'
        const color = score >= 70 ? '#ff4d4f' : score >= 40 ? '#faad14' : '#52c41a'
        return (
          <Progress
            percent={score}
            size="small"
            strokeColor={color}
            format={(percent) => `${percent}`}
          />
        )
      }
    },
    {
      title: 'Upload Time',
      dataIndex: 'upload_time',
      key: 'upload_time',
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
      },
      sorter: (a, b) => new Date(a.upload_time || 0) - new Date(b.upload_time || 0),
      defaultSortOrder: 'descend'
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 150,
      fixed: 'right',
      render: (_, record) => (
        <Space>
          <Button
            type="primary"
            size="small"
            icon={<EyeOutlined />}
            onClick={() => navigate(`/userdetect/${record.id}`)}
          >
            Details
          </Button>
          <Button
            type="text"
            danger
            size="small"
            icon={<DeleteOutlined />}
            onClick={() => handleDelete(record.id)}
          />
        </Space>
      )
    }
  ]

  // Show loading while checking auth
  if (authLoading) {
    return (
      <div className="user-upload">
        <div className="unified-hero">
          <h2 className="unified-hero-title">
            <CloudUploadOutlined /> User Upload Detection
          </h2>
          <p className="unified-hero-subtitle">
            Upload your packages for malware detection analysis
          </p>
          <div className="unified-hero-badge">
            <span className="unified-hero-badge-label">Powered by</span>
            <span className="unified-hero-badge-value">PkgGuard + SkillGuard</span>
          </div>
        </div>
        <div className="upload-content">
          <div className="upload-loading">
            <Spin size="large" />
            <Text style={{ marginTop: 16, color: 'var(--color-primary-500)' }}>Loading...</Text>
          </div>
        </div>
      </div>
    )
  }

  // Require authentication - only show if not loading and definitely not authenticated
  if (!isAuthenticated && !token) {
    return (
      <div className="user-upload">
        <div className="unified-hero">
          <h2 className="unified-hero-title">
            <CloudUploadOutlined /> User Upload Detection
          </h2>
          <p className="unified-hero-subtitle">
            Upload your packages for malware detection analysis
          </p>
          <div className="unified-hero-badge">
            <span className="unified-hero-badge-label">Powered by</span>
            <span className="unified-hero-badge-value">PkgGuard + SkillGuard</span>
          </div>
        </div>
        <div className="upload-content">
          <Card className="auth-required-card">
            <div className="auth-card-header">
              <div className="auth-card-icon">
                <UserOutlined />
              </div>
              <Title level={3} className="auth-card-title">
                Sign In Required
              </Title>
              <Text className="auth-card-subtitle">
                Create an account to start detecting malware
              </Text>
            </div>
            <div className="auth-card-body">
              <div className="auth-card-features">
                <div className="auth-feature-item">
                  <CloudUploadOutlined />
                  <span>Upload packages for instant malware analysis</span>
                </div>
                <div className="auth-feature-item">
                  <SafetyCertificateOutlined />
                  <span>Multi-tool cascade detection for accuracy</span>
                </div>
                <div className="auth-feature-item">
                  <DatabaseOutlined />
                  <span>Track your detection history and results</span>
                </div>
                <div className="auth-feature-item">
                  <BugOutlined />
                  <span>Detailed analysis reports with LLM insights</span>
                </div>
              </div>
              <div className="auth-card-actions">
                <Button type="primary" size="large" onClick={() => navigate('/login', { state: { from: '/userdetect' } })}>
                  Sign In
                </Button>
                <Button size="large" onClick={() => navigate('/register', { state: { from: '/userdetect' } })}>
                  Create Account
                </Button>
              </div>
            </div>
          </Card>
        </div>
      </div>
    )
  }

  return (
    <div className="user-upload">
      <div className="unified-hero">
        <h2 className="unified-hero-title">
          <CloudUploadOutlined /> User Upload Detection
        </h2>
        <p className="unified-hero-subtitle">
          Upload your packages for multi-tool malware detection analysis
        </p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">PkgGuard + SkillGuard</span>
        </div>
      </div>

      <div className="upload-content">
        {/* Statistics Cards */}
        {statistics && (
          <Row gutter={[16, 16]} className="stats-row">
            <Col xs={24} sm={12} md={6}>
              <Card className="stat-card">
                <Statistic
                  title="My Uploads"
                  value={statistics.total_uploads}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: '#3b82f6' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={6}>
              <Card className="stat-card">
                <Statistic
                  title="Malicious Found"
                  value={statistics.malicious_count}
                  prefix={<WarningOutlined />}
                  valueStyle={{ color: '#ef4444' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={6}>
              <Card className="stat-card">
                <Statistic
                  title="Benign"
                  value={statistics.benign_count}
                  prefix={<SafetyCertificateOutlined />}
                  valueStyle={{ color: '#22c55e' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={6}>
              <Card className="stat-card">
                <Statistic
                  title="Remaining Quota"
                  value={statistics.detection_quota ?? '-'}
                  prefix={<ClockCircleOutlined />}
                  valueStyle={{ color: (statistics.detection_quota ?? 0) > 0 ? '#3b82f6' : '#ef4444' }}
                />
              </Card>
            </Col>
          </Row>
        )}

        {/* Upload Form */}
        <Card
          className="upload-form-card"
          title={
            <Space>
              <UploadOutlined />
              <span>Upload Package for Detection</span>
            </Space>
          }
        >
          <Form
            form={form}
            layout="vertical"
            onFinish={handleUpload}
            initialValues={{
              package_manager: 'pypi'
            }}
          >
            <Row gutter={24}>
              <Col xs={24} md={12}>
                <Form.Item
                  name="package_name"
                  label="Package Name"
                  rules={[{ required: true, message: 'Please enter package name' }]}
                >
                  <Input
                    placeholder="e.g., my-package"
                    size="large"
                  />
                </Form.Item>
              </Col>
              <Col xs={24} md={6}>
                <Form.Item
                  name="version"
                  label="Version"
                  rules={[{ required: true, message: 'Please enter version' }]}
                >
                  <Input
                    placeholder="e.g., 1.0.0"
                    size="large"
                  />
                </Form.Item>
              </Col>
              <Col xs={24} md={6}>
                <Form.Item
                  name="package_manager"
                  label="Package Manager"
                  rules={[{ required: true, message: 'Please select package manager' }]}
                >
                  <Select size="large">
                    <Option value="pypi">PyPI (Python)</Option>
                    <Option value="npm">NPM (JavaScript)</Option>
                    <Option value="skill">MCP Skill</Option>
                  </Select>
                </Form.Item>
              </Col>
            </Row>

            <Form.Item label="Package File">
              <Dragger {...uploadProps}>
                <p className="ant-upload-drag-icon">
                  <InboxOutlined />
                </p>
                <p className="ant-upload-text">Click or drag file to this area to upload</p>
                <p className="ant-upload-hint">
                  Supports .tar.gz, .tgz, .zip, .whl, .py files (max 50MB)
                </p>
              </Dragger>
            </Form.Item>

            <Form.Item>
              <Button
                type="primary"
                htmlType="submit"
                size="large"
                icon={<CloudUploadOutlined />}
                loading={uploading}
                disabled={fileList.length === 0}
                style={{ width: '100%' }}
              >
                {uploading ? 'Uploading & Detecting...' : 'Upload and Start Detection'}
              </Button>
            </Form.Item>
          </Form>
        </Card>

        {/* Upload History */}
        <Card
          className="history-card"
          title={
            <Space>
              <FileZipOutlined />
              <span>My Upload History</span>
            </Space>
          }
          extra={
            <Button
              icon={<ReloadOutlined />}
              onClick={() => {
                fetchUploads()
                fetchStatistics()
              }}
              loading={loading}
            >
              Refresh
            </Button>
          }
        >
          <Table
            columns={columns}
            dataSource={uploads}
            rowKey={(record) => record.id}
            loading={loading}
            pagination={{
              current: currentPage,
              pageSize: pageSize,
              showSizeChanger: true,
              showQuickJumper: true,
              pageSizeOptions: ['10', '20', '50'],
              showTotal: (total, range) => `${range[0]}-${range[1]} of ${total} uploads`,
              onChange: (page, size) => {
                setCurrentPage(page)
                setPageSize(size)
              }
            }}
            scroll={{ x: 1100 }}
          />
        </Card>
      </div>
    </div>
  )
}

export default UserUpload
